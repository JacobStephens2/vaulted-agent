//! The launcher's side: ask the gate for a session, get stand-ins back.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Command, Stdio};

use crate::error::{Error, Result};
use crate::secret::SecretValue;

/// What to launch, in the words `gate serve` takes.
pub enum Want<'a> {
    Harness {
        name: &'a str,
        manifest: Option<&'a str>,
    },
    Run {
        manifest: &'a str,
        backend: &'a str,
    },
}

impl Want<'_> {
    fn argv(&self) -> Vec<&str> {
        match self {
            Want::Harness { name, manifest } => {
                let mut v = vec!["gate", "serve", name];
                if let Some(m) = manifest {
                    v.extend(["-m", m]);
                }
                v
            }
            Want::Run { manifest, backend } => {
                vec!["gate", "serve", "--backend", backend, "-m", manifest]
            }
        }
    }
}

/// Start a gate session that lives as long as this process (which `exec` turns
/// into the agent), and return its answer for [`accept`].
pub fn open(
    gate_user: &str,
    want: &Want<'_>,
    manager_token: Option<(&str, &str)>,
) -> Result<serde_json::Value> {
    let launcher = super::account::launcher();
    // A group of its own, so Ctrl-C meant for the agent never reaches it.
    let mut child = {
        use std::os::unix::process::CommandExt;
        Command::new("sudo")
            .args(["-n", "-u", gate_user, "--"])
            .arg(&launcher)
            .args(want.argv())
            .process_group(0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| Error::Message(format!("cannot start sudo for the gate: {e}")))?
    };
    let mut ask = serde_json::json!({ "pid": std::process::id() });
    if let Some((var, token)) = manager_token {
        ask["token"] = serde_json::json!({ var: token });
    }
    if let Some(mut stdin) = child.stdin.take() {
        // A gate that refused early has closed its end; its message is the one
        // worth showing, so a write error is not reported here.
        let _ = writeln!(stdin, "{ask}");
    }
    let mut line = String::new();
    if let Some(out) = child.stdout.take() {
        let _ = BufReader::new(out.take(1 << 24)).read_line(&mut line);
    }
    let status = child
        .wait()
        .map_err(|e| Error::Message(format!("gate: {e}")))?;
    match serde_json::from_str(&line) {
        Ok(v) if status.success() => Ok(v),
        _ => Err(Error::Message(format!(
            "the gate did not start as {gate_user}, so nothing was launched. \
             If the line above mentions sudo, run: sudo vaulted-agent setup gate"
        ))),
    }
}

/// Act on the gate's answer. Returns the child environment: stand-ins, never
/// keys.
pub fn accept(answer: serde_json::Value) -> Result<HashMap<String, SecretValue>> {
    for n in answer["notes"].as_array().into_iter().flatten() {
        if let Some(n) = n.as_str() {
            eprintln!("vaulted-agent: gate: {n}");
        }
    }
    trust_hosts(&answer["known_hosts"]);
    let env = answer["env"]
        .as_object()
        .ok_or_else(|| Error::Message("the gate answered without an environment".into()))?;
    Ok(env
        .iter()
        .filter_map(|(k, v)| Some((k.clone(), SecretValue::new(v.as_str()?))))
        .collect())
}

/// `ssh` looks in the account's home as the system knows it, not in `$HOME`.
fn trust_hosts(lines: &serde_json::Value) {
    let lines: Vec<String> = lines
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|l| Some(l.as_str()?.to_string()))
        .collect();
    if lines.is_empty() {
        return;
    }
    let done = crate::privilege::account_home(&crate::privilege::current_user())
        .ok_or(std::io::ErrorKind::NotFound.into())
        .and_then(|home| super::ssh::trust(&home, &lines));
    match done {
        Ok(unpinned) if unpinned.is_empty() => {}
        Ok(unpinned) => eprintln!(
            "vaulted-agent: gate: ssh here knows more host keys of {} than gate.conf pins, and \
             will use one the gate refuses. Pin the host's ed25519 key too (known_host =), \
             taken from the host itself, not from this account's known_hosts.",
            unpinned.join(", ")
        ),
        Err(e) => eprintln!(
            "vaulted-agent: gate: cannot add the pinned ssh host keys to ~/.ssh/known_hosts \
             ({e}), so ssh may ask whether to trust the host."
        ),
    }
}
