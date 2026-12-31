//! Launch a named Harness or a `run` command after routing and any Service-user
//! hop. Select and check one Backend and Manifest, resolve Secret values, drop
//! Manager tokens, preflight the Workdir, then build and hand off the Launch plan.

use std::collections::HashMap;
use std::env;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};

use crate::auth::{TokenCache, TokenKind, TokenRoute, TokenSource};
use crate::backend::{self, ResolveInput};
use crate::config::{Backend, Harness, Paths};
use crate::defaults::Defaults;
use crate::env_scrub::{parent_env_snapshot, MANAGER_TOKEN_VARS};
use crate::error::{Error, Result};
use crate::gate::account;
use crate::gate::client::{self, Want};
use crate::inventory::Binding;
use crate::launch_plan::{self, LaunchCommand, LaunchFacts, LaunchPlan};
use crate::secret::SecretValue;
use crate::workdir::{self, CallerContext};

/// How to hand off to the agent process.
enum HandoffMode {
    /// Replace the launcher process (production).
    Exec,
    /// Spawn and wait (CLI acceptance tests).
    Spawn,
}

impl HandoffMode {
    fn from_env() -> Self {
        match env::var("VAULTED_AGENT_HANDOFF").as_deref() {
            Ok("spawn") | Ok("test") => Self::Spawn,
            _ => Self::Exec,
        }
    }
}

struct SelectedLaunch<'a> {
    binding: Binding,
    /// What to ask the gate for, when the machine has one.
    want: Want<'a>,
    command: LaunchCommand,
    workdir: Option<&'a str>,
    extra_args: &'a [String],
}

enum ManifestRequest<'a> {
    Named(&'a str),
    Override { harness: &'a str, name: &'a str },
}

/// Delegated launches need an explicit grant before the caller can choose a
/// command with `run` or a file of Secret values with a Manifest override.
fn restricted_service_user(defaults: &Defaults) -> Option<&str> {
    defaults
        .service_user
        .as_deref()
        .filter(|_| !defaults.allow_run)
}

fn select_binding(
    paths: &Paths,
    defaults: &Defaults,
    backend: Option<Backend>,
    request: ManifestRequest<'_>,
) -> Result<Binding> {
    let backend = backend.unwrap_or(defaults.default_backend);
    let name = match request {
        ManifestRequest::Named(name) => name,
        ManifestRequest::Override { harness, name } => {
            if let Some(svc) =
                restricted_service_user(defaults).filter(|_| backend.manifest_holds_secret_values())
            {
                return Err(Error::Message(format!(
                    "-m is refused on {backend} harness '{harness}' while service_user={svc} and run is disabled: \
                     the override names a file of secret values and does not change the backend, \
                     so it is rejected before that file is resolved. Point the harness at a refs \
                     backend (bitwarden, onepassword, pass), or set `allow_run = yes` in defaults.conf \
                     if you intend the caller to choose that file."
                )));
            }
            name
        }
    };
    let manifest = paths.resolve_manifest(name);
    if manifest.is_file() {
        return Ok(Binding { backend, manifest });
    }
    Err(match request {
        ManifestRequest::Override { .. } => Error::Message(format!(
            "no manifest at {} (-m takes a file in {} or an absolute path)",
            manifest.display(),
            paths.manifest_dir.display()
        )),
        ManifestRequest::Named(_) => Error::Io {
            path: manifest,
            source: std::io::Error::new(std::io::ErrorKind::NotFound, "manifest not found"),
        },
    })
}

/// Launch one Harness after the route has checked Conductor entitlement and
/// taken any Service-user hop.
pub fn named(
    paths: &Paths,
    name: &str,
    extra_args: &[String],
    prompt_auth: bool,
    manifest_override: Option<&str>,
) -> Result<()> {
    let defaults = Defaults::load(paths)?;
    let harness = Harness::load(paths, name)?;
    let request = match manifest_override {
        Some(manifest) => ManifestRequest::Override {
            harness: name,
            name: manifest,
        },
        None => ManifestRequest::Named(&harness.manifest),
    };
    let binding = select_binding(paths, &defaults, harness.backend, request)?;
    if let Some(manifest) = manifest_override {
        eprintln!(
            "vaulted-agent: {name} launching with manifest '{manifest}' instead of its configured one"
        );
    }

    execute(
        paths,
        &defaults,
        prompt_auth,
        SelectedLaunch {
            binding,
            want: Want::Harness {
                name,
                manifest: manifest_override,
            },
            command: LaunchCommand {
                argv: harness.command,
                bin_dir: harness.bin_dir,
                labels: harness.labels,
                keep: harness.keep,
                aliases: harness.aliases,
                env_sets: harness.env_sets,
            },
            workdir: harness.workdir.as_deref(),
            extra_args,
        },
    )
}

/// Run a caller-supplied command after checking the machine's grant.
pub fn run(paths: &Paths, args: &[String], prompt_auth: bool) -> Result<()> {
    let defaults = Defaults::load(paths)?;
    if let Some(svc) = restricted_service_user(&defaults) {
        return Err(Error::Message(format!(
            "run is disabled while service_user={svc} is configured: it takes its command from the caller, so a grant of this launcher would also carry `run -- /bin/sh` as {svc}. Set `allow_run = yes` in defaults.conf to re-enable it."
        )));
    }
    let mut manifest = None;
    let mut backend = None;
    let mut workdir = "caller";
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                println!(
                    "usage: vaulted-agent run -m MANIFEST [--backend NAME] [--workdir DIR] -- cmd [args...]\n\
                     Inject vault-resolved secrets into any command (no harness file)."
                );
                return Ok(());
            }
            "-m" | "--manifest" => {
                i += 1;
                manifest = Some(
                    args.get(i)
                        .ok_or_else(|| Error::Message("run: -m needs a path".into()))?
                        .as_str(),
                );
            }
            s if s.starts_with("--manifest=") => {
                manifest = Some(&s["--manifest=".len()..]);
            }
            "--backend" => {
                i += 1;
                let name = args
                    .get(i)
                    .ok_or_else(|| Error::Message("run: --backend needs a name".into()))?;
                backend = Some(name.parse()?);
            }
            s if s.starts_with("--backend=") => {
                backend = Some(s["--backend=".len()..].parse()?);
            }
            "--workdir" => {
                i += 1;
                workdir = args
                    .get(i)
                    .ok_or_else(|| Error::Message("run: --workdir needs a path".into()))?;
            }
            s if s.starts_with("--workdir=") => {
                workdir = &s["--workdir=".len()..];
            }
            "--" => {
                i += 1;
                break;
            }
            s if s.starts_with('-') => {
                return Err(Error::Message(format!("run: unknown option '{s}'")));
            }
            _ => break,
        }
        i += 1;
    }
    let command = &args[i..];
    if command.is_empty() {
        return Err(Error::Message(
            "run: missing command after options (try: run -m MANIFEST -- cmd)".into(),
        ));
    }
    let manifest = manifest.ok_or_else(|| Error::Message("run: need -m/--manifest".into()))?;
    let binding = select_binding(paths, &defaults, backend, ManifestRequest::Named(manifest))?;
    let backend_name = binding.backend.as_str();
    execute(
        paths,
        &defaults,
        prompt_auth,
        SelectedLaunch {
            binding,
            want: Want::Run {
                manifest,
                backend: backend_name,
            },
            command: LaunchCommand {
                argv: command.to_vec(),
                ..LaunchCommand::default()
            },
            workdir: Some(workdir),
            extra_args: &[],
        },
    )
}

fn execute(
    paths: &Paths,
    defaults: &Defaults,
    prompt_auth: bool,
    mut launch: SelectedLaunch<'_>,
) -> Result<()> {
    let service_user = defaults.service_user.as_deref();
    let token_source = TokenSource::from_configured_mode(defaults.auth_mode, prompt_auth);
    if let Some(gate_user) = defaults.gate_user.as_deref() {
        let secrets = through_gate(paths, defaults, gate_user, token_source, &launch)?;
        // The gate has applied them; its answer already names every variable.
        launch.command.aliases.clear();
        return hand_over(launch, service_user, secrets);
    }
    let resolved = backend::resolve_with(
        ResolveInput::Launch(&launch.binding),
        paths,
        &mut TokenCache::for_launch(paths, token_source, service_user),
    );

    // A resolver failure names what the vault could not find — an item title,
    // or a reference its scanner could not read — and the operator needs the
    // variable, which is what they will grep the manifest for. `op inject`
    // also fails the whole file at the first bad reference, so the message
    // alone gives no sense of how much is broken. Say which entries are at
    // fault and name the command that confirms a fix, then fail as before.
    //
    // The common cause is an item renamed in the vault since the manifest was
    // written: the reference stays well-formed and stops resolving, so nothing
    // offline can catch it.
    let secrets = match resolved {
        Ok(s) => s,
        Err(e) => {
            let blamed = match &e {
                Error::Resolve(failure) => failure.blame_lines(),
                _ => Vec::new(),
            };
            if !blamed.is_empty() {
                eprintln!(
                    "vaulted-agent: could not resolve {} reference(s) in {}:",
                    blamed.len(),
                    launch.binding.manifest.display()
                );
                for b in &blamed {
                    eprintln!("    {b}");
                }
                eprintln!(
                    "  An item may have been renamed or removed in the vault. \
                         Confirm with: vaulted-agent secrets validate"
                );
            }
            return Err(e);
        }
    };

    hand_over(launch, service_user, secrets)
}

/// Ask the gate account for a session (ADR 0007). What comes back are stand-ins
/// and loopback addresses; no key and no Manager token on disk is ever within
/// this account's reach. A token typed at the prompt is the one exception: it
/// passes through on its way to the gate, before any agent runs.
fn through_gate(
    paths: &Paths,
    defaults: &Defaults,
    gate_user: &str,
    source: TokenSource,
    launch: &SelectedLaunch<'_>,
) -> Result<HashMap<String, SecretValue>> {
    let kind = match launch.binding.backend {
        Backend::Bitwarden => Some(TokenKind::Bws),
        Backend::OnePassword => Some(TokenKind::Op),
        _ => None,
    };
    if let Some(k) = kind.filter(|k| env::var(k.env_var()).is_ok_and(|v| !v.is_empty())) {
        eprintln!(
            "vaulted-agent: WARNING: {} is exported in this shell, where every program of \
             this account can read it, the agent included. The gate has its own copy: \
             unset {0} and rotate it.",
            k.env_var()
        );
    }
    let typed = match kind {
        // Anything but the token file is this side's to ask for: the gate has
        // no terminal, and its environment starts empty.
        Some(k)
            if source.route(env::var(k.env_var()).is_ok_and(|v| !v.is_empty()))
                != TokenRoute::File =>
        {
            // Not typed for an account that is refused anyway.
            account::check_agent_account(gate_user)?;
            // Agents launched earlier may be running as this account.
            account::close_memory();
            let mut tokens =
                TokenCache::for_launch(paths, source, defaults.service_user.as_deref());
            Some((k.env_var(), tokens.get(k)?.clone()))
        }
        _ => None,
    };
    // sudo is most of the time a launch takes, so the check runs beside the
    // gate's start. What the gate answers is of use only if both succeed.
    std::thread::scope(|s| {
        let fit = s.spawn(|| account::check_agent_account(gate_user));
        let answer = client::open(
            gate_user,
            &launch.want,
            typed.as_ref().map(|(var, t)| (*var, t.expose())),
        );
        fit.join()
            .map_err(|_| Error::Message("cannot check the agent's account".into()))??;
        client::accept(answer?)
    })
}

/// Workdir, plan, and the handoff to the agent.
fn hand_over(
    launch: SelectedLaunch<'_>,
    service_user: Option<&str>,
    secrets: HashMap<String, SecretValue>,
) -> Result<()> {
    // The resolver's cache has dropped the token it loaded. Clear the
    // manager-token vars from the launcher process env too.
    // Residual plaintext in this process's heap is out of scope for the threat
    // model (explicit child env is the boundary that matters).
    for &name in MANAGER_TOKEN_VARS {
        env::remove_var(name);
    }

    // After the privilege hop (if any) this process *is* the effective launch
    // account. Fail here with a clear remedy rather than a bare exec EACCES
    // (issue #56).
    let caller = CallerContext::from_env();
    let workdir = workdir::preflight(launch.workdir, &caller, service_user)?;

    // Snapshot after the token clear above, so the launcher holds no ambient
    // token; the plan strips manager tokens from the child regardless.
    let plan = launch_plan::plan(
        &launch.command,
        secrets,
        LaunchFacts {
            workdir,
            home: caller.home,
            parent_env: parent_env_snapshot(),
            extra_args: launch.extra_args.to_vec(),
        },
    )?;
    run_plan(&plan, HandoffMode::from_env())
}

/// Run a plan via exec (production) or spawn (tests).
fn run_plan(plan: &LaunchPlan, handoff: HandoffMode) -> Result<()> {
    let mut cmd = Command::new(&plan.program);
    cmd.args(&plan.args)
        .current_dir(&plan.workdir)
        .env_clear()
        .envs(&plan.env)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    match handoff {
        HandoffMode::Spawn => {
            let status = cmd
                .status()
                .map_err(|e| Error::Message(format!("failed to spawn {}: {e}", plan.program)))?;
            if status.success() {
                Ok(())
            } else {
                Err(Error::Message(format!("command exited with {status}")))
            }
        }
        HandoffMode::Exec => {
            let err = cmd.exec();
            Err(Error::Message(format!("exec {}: {err}", plan.program)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn launch_binding_uses_the_selected_backend_manifest_and_grant() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::from_config_dir(tmp.path().join("etc"));
        fs::create_dir_all(&paths.manifest_dir).unwrap();
        let configured = tmp.path().join("etc/manifests/configured.env");
        let replacement = tmp.path().join("etc/manifests/replacement.env");
        let absolute = tmp.path().join("absolute.env");
        for file in [&configured, &replacement, &absolute] {
            fs::write(file, "# empty\n").unwrap();
        }

        let delegated = Defaults {
            service_user: Some("conductor".into()),
            default_backend: Backend::Sops,
            ..Defaults::default()
        };
        let granted = Defaults {
            allow_run: true,
            ..delegated.clone()
        };
        let single_operator = Defaults {
            service_user: None,
            ..delegated.clone()
        };
        let override_for_agent = |name| ManifestRequest::Override {
            harness: "agent",
            name,
        };
        let cases = [
            (
                &delegated,
                None,
                ManifestRequest::Named("configured.env"),
                Ok((Backend::Sops, &configured)),
            ),
            (
                &delegated,
                Some(Backend::Pass),
                override_for_agent("replacement.env"),
                Ok((Backend::Pass, &replacement)),
            ),
            (
                &delegated,
                None,
                override_for_agent("missing.env"),
                Err("-m is refused on sops harness 'agent'"),
            ),
            (
                &delegated,
                Some(Backend::Plainfile),
                override_for_agent("replacement.env"),
                Err("-m is refused on plainfile harness 'agent'"),
            ),
            (
                &granted,
                Some(Backend::Plainfile),
                override_for_agent(absolute.to_str().unwrap()),
                Ok((Backend::Plainfile, &absolute)),
            ),
            (
                &single_operator,
                None,
                override_for_agent("replacement.env"),
                Ok((Backend::Sops, &replacement)),
            ),
            (
                &delegated,
                Some(Backend::Pass),
                override_for_agent("missing.env"),
                Err("no manifest at "),
            ),
        ];
        for (defaults, backend, request, expected) in cases {
            let actual = select_binding(&paths, defaults, backend, request);
            match expected {
                Ok((backend, manifest)) => {
                    let actual = actual.unwrap();
                    assert_eq!(actual.backend, backend);
                    assert_eq!(&actual.manifest, manifest);
                }
                Err(prefix) => {
                    let err = actual.unwrap_err().to_string();
                    assert!(err.starts_with(prefix), "{err}");
                }
            }
        }
    }
}
