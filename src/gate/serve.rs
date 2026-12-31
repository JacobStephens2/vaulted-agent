//! `gate serve`: the process that holds the keys, under the gate account.

use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use super::conf::GateConf;
use super::core::Scheme;
use super::{account, http, mysql, net, plan, postgres, redis, ssh, Ctx, Shared};
use crate::auth::{TokenCache, TokenSource};
use crate::backend::{self, ResolveInput};
use crate::config::{Backend, Harness, Paths};
use crate::defaults::Defaults;
use crate::error::{Error, Result};
use crate::inventory::Binding;
use crate::secret::SecretValue;

/// Entry point for `gate serve NAME [-m M]` and `gate serve --backend B -m M`.
///
/// Returns in the parent once the session is up (or refused). The session
/// itself is a detached child that ends with the agent.
pub fn cmd(args: &[String]) -> Result<()> {
    let Some((first, args)) = args.split_first() else {
        return Err(usage());
    };
    if first != "serve" {
        return Err(usage());
    }
    account::harden()?;
    // Never the caller's idea of a config directory: always the machine's.
    let paths = Paths::from_config_dir("/etc/vaulted-agent");
    let agent_uid = account::agent_uid()?;
    account::detach(|| session(&paths, args, agent_uid))
}

fn usage() -> Error {
    Error::Message(
        "gate serve NAME [-m MANIFEST] is started by the launcher; to set the gate up, run: \
         sudo vaulted-agent setup gate"
            .into(),
    )
}

struct Ask {
    pid: u32,
}

fn read_ask() -> Result<Ask> {
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| Error::Message(format!("gate: {e}")))?;
    let v: serde_json::Value = serde_json::from_str(&line)
        .map_err(|_| Error::Message("gate serve is started by the launcher, not by hand".into()))?;
    let pid = v["pid"]
        .as_u64()
        .and_then(|p| u32::try_from(p).ok())
        .ok_or_else(|| Error::Message("gate: no launcher pid".into()))?;
    // auth_mode = prompt: the person typed the Manager token at the launcher.
    for name in crate::env_scrub::MANAGER_TOKEN_VARS {
        if let Some(t) = v["token"][name].as_str() {
            std::env::set_var(name, t);
        }
    }
    Ok(Ask { pid })
}

/// Set up one session and serve it until the agent is gone. `ready` tells the
/// waiting parent that the answer has been written.
fn session(paths: &Paths, args: &[String], agent_uid: u32) -> Result<account::Serving> {
    let ask = read_ask()?;
    let agent = account::Watch::new(ask.pid, agent_uid)?;
    account::trusted(&paths.defaults_file, agent_uid)?;
    let defaults = Defaults::load(paths)?;
    let (binding, aliases) = select(paths, &defaults, args, agent_uid)?;
    let conf_file = paths.config_dir.join("gate.conf");
    let conf = match std::fs::read_to_string(&conf_file) {
        Ok(t) => {
            account::trusted(&conf_file, agent_uid)?;
            GateConf::parse(&t)?
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => GateConf::default(),
        Err(e) => {
            return Err(Error::Io {
                path: conf_file,
                source: e,
            })
        }
    };
    let secrets = resolve(paths, &defaults, &binding)?;
    let literals = literals(&binding);

    let mut random = |n: usize| hex(n);
    let mut p = plan::plan(&secrets, &literals, &aliases, &conf, &mut random)?;
    drop(secrets);

    let dir = SessionDir::new()?;
    let ca = http::Ca::new()?;
    let net = net::Net::new(conf)?;
    let bundle = dir.0.join("ca.pem");
    let own = dir.0.join("gate-ca.pem");
    write_public(&own, &ca.pem())?;
    write_public(&bundle, &format!("{}{}", ca.pem(), net.roots_pem()))?;

    let ctx: Shared = Arc::new(Ctx {
        patterns: p.ring.scrubber(),
        ring: std::mem::take(&mut p.ring),
        net,
        local_tls: ca.local_config()?,
        agent_uid,
    });

    let mut ports = Vec::new();
    for l in &p.locals {
        let (listener, port) = listen()?;
        ports.push(port);
        let (ctx, l) = (ctx.clone(), l.clone());
        std::thread::spawn(move || match l.bind.dest.scheme {
            Scheme::Postgres => postgres::serve(ctx, listener, l),
            Scheme::Mysql => mysql::serve(ctx, listener, l),
            _ => redis::serve(ctx, listener, l),
        });
    }
    plan::finish(&mut p, &ports, &aliases);

    let mut known_hosts = Vec::new();
    if !p.ssh.is_empty() {
        let sock = dir.0.join("agent.sock");
        let started = ssh::start(ctx.clone(), &sock, &p.ssh)?;
        p.env.extend(started.env);
        p.notes.extend(started.notes);
        known_hosts = started.known_hosts;
        // The variable that held the private key names nothing useful now.
        for (var, _) in &p.ssh {
            p.env.remove(var);
        }
    }

    let (listener, port) = listen()?;
    {
        let ctx = ctx.clone();
        std::thread::spawn(move || http::serve(ctx, listener, ca));
    }
    let direct = http::no_proxy(ctx.net.conf());
    web_env(&mut p.env, port, &direct, &own, &bundle);

    let answer = serde_json::json!({ "env": p.env, "notes": p.notes, "known_hosts": known_hosts });
    let mut out = std::io::stdout().lock();
    writeln!(out, "{answer}")
        .and_then(|()| out.flush())
        .map_err(|e| Error::Message(format!("gate: {e}")))?;
    drop(out);
    Ok(account::Serving::new(move || {
        while agent.alive() {
            std::thread::sleep(Duration::from_millis(500));
        }
        drop(dir);
    }))
}

/// Which Manifest, resolved by which Backend. Everything it depends on has to
/// be out of the agent's reach, because a Manifest decides which keys are read.
fn select(
    paths: &Paths,
    defaults: &Defaults,
    args: &[String],
    agent_uid: u32,
) -> Result<(Binding, Vec<(String, String)>)> {
    let (mut name, mut backend, mut manifest) = (None, None, None);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-m" => manifest = Some(it.next().ok_or_else(usage)?.clone()),
            "--backend" => backend = Some(it.next().ok_or_else(usage)?.parse::<Backend>()?),
            s if s.starts_with('-') || name.is_some() => return Err(usage()),
            s => name = Some(s.to_string()),
        }
    }
    let (backend, manifest, aliases) = match (name, backend, manifest) {
        (Some(name), None, m) => {
            let h = Harness::load(paths, &name)?;
            account::trusted(&paths.harness_conf(&name), agent_uid)?;
            (h.backend, m.unwrap_or(h.manifest), h.aliases)
        }
        (None, Some(b), Some(m)) if defaults.allow_run || defaults.service_user.is_none() => {
            (Some(b), m, Vec::new())
        }
        _ => return Err(usage()),
    };
    let manifest = paths.resolve_manifest(manifest);
    account::trusted(&manifest, agent_uid)?;
    Ok((
        Binding {
            backend: backend.unwrap_or(defaults.default_backend),
            manifest,
        },
        aliases,
    ))
}

fn resolve(
    paths: &Paths,
    defaults: &Defaults,
    binding: &Binding,
) -> Result<HashMap<String, SecretValue>> {
    let source = TokenSource::from_configured_mode(defaults.auth_mode, false);
    let got = backend::resolve_with(
        ResolveInput::Launch(binding),
        paths,
        &mut TokenCache::for_launch(paths, source, defaults.gate_user.as_deref()),
    );
    for name in crate::env_scrub::MANAGER_TOKEN_VARS {
        std::env::remove_var(name);
    }
    got.inspect_err(|e| {
        if let Error::Resolve(failure) = e {
            for b in failure.blame_lines() {
                eprintln!("    {b}");
            }
        }
    })
}

/// Lines of a 1Password refs file with no `op://` in them hold plain text the
/// operator wrote there (a region, a URL). Those are not secrets.
fn literals(binding: &Binding) -> Vec<String> {
    if binding.backend != Backend::OnePassword {
        return Vec::new();
    }
    crate::validate::validate_manifest_file(binding)
        .map(|c| {
            c.into_entries()
                .into_iter()
                .filter(|(_, v)| !v.contains("op://"))
                .map(|(k, _)| k)
                .collect()
        })
        .unwrap_or_default()
}

fn listen() -> Result<(TcpListener, u16)> {
    let l = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| Error::Message(format!("gate: cannot listen on loopback: {e}")))?;
    let port = l
        .local_addr()
        .map_err(|e| Error::Message(format!("gate: {e}")))?
        .port();
    Ok((l, port))
}

/// Point every common client at the gate, and make it accept the gate's
/// certificate. Programs that ignore these reach the service directly and hold
/// only a stand-in there.
fn web_env(
    env: &mut std::collections::BTreeMap<String, String>,
    port: u16,
    direct: &str,
    own: &Path,
    bundle: &Path,
) {
    let proxy = format!("http://127.0.0.1:{port}");
    for k in ["HTTPS_PROXY", "https_proxy"] {
        env.insert(k.into(), proxy.clone());
    }
    for k in ["NO_PROXY", "no_proxy"] {
        env.insert(k.into(), direct.into());
    }
    let bundle = bundle.display().to_string();
    for k in [
        "SSL_CERT_FILE",
        "CURL_CA_BUNDLE",
        "REQUESTS_CA_BUNDLE",
        "GIT_SSL_CAINFO",
        "AWS_CA_BUNDLE",
        "PIP_CERT",
        "CARGO_HTTP_CAINFO",
        "CODEX_CA_CERTIFICATE",
        "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH",
        "DENO_CERT",
    ] {
        env.insert(k.into(), bundle.clone());
    }
    env.insert("NODE_EXTRA_CA_CERTS".into(), own.display().to_string());
    env.insert("NODE_USE_ENV_PROXY".into(), "1".into());
}

fn write_public(path: &Path, text: &str) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, text)
        .and_then(|()| std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)))
        .map_err(|e| Error::Io {
            path: path.into(),
            source: e,
        })
}

/// Holds the session's certificate and ssh socket. Removed at the end.
struct SessionDir(PathBuf);

impl SessionDir {
    fn new() -> Result<Self> {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::Builder::new()
            .prefix("va-gate-")
            .tempdir_in("/tmp")
            .and_then(|d| {
                std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o755))?;
                Ok(d.keep())
            })
            .map_err(|e| Error::Message(format!("gate: cannot make a session directory: {e}")))?;
        Ok(Self(dir))
    }
}

impl Drop for SessionDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `n` random hex characters from the operating system.
pub fn hex(n: usize) -> String {
    use ring::rand::SecureRandom;
    let mut b = vec![0u8; n.div_ceil(2)];
    // A gate without randomness must not make guessable stand-ins.
    #[allow(clippy::expect_used)]
    ring::rand::SystemRandom::new()
        .fill(&mut b)
        .expect("the operating system's random source failed");
    let mut s: String = b.iter().map(|x| format!("{x:02x}")).collect();
    s.truncate(n);
    s
}
