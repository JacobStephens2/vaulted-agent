//! Service-user privilege hop: pure plan + thin sudo adapter.

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::config::Paths;
use crate::defaults::Defaults;
use crate::error::{Error, Result};

/// Pure decision for whether to re-exec under `service_user`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReexecDecision {
    Skip,
    Reexec {
        service: String,
        launcher: PathBuf,
        /// Original argv as typed (after argv0), for sudoers fidelity.
        argv: Vec<String>,
    },
}

/// Facts for planning re-exec (all injectable for unit tests).
#[derive(Debug, Clone)]
pub struct ReexecFacts {
    pub current_user: String,
    pub service_user: Option<String>,
    pub no_reexec: bool,
    pub argv0: String,
    pub bin_dir: String,
    pub caller_cwd: String,
    pub config_dir: Option<String>,
    /// Original operator argv (without argv0).
    pub orig_argv: Vec<String>,
}

/// The account this process is running as, empty if nothing can say.
pub fn current_user() -> String {
    // SAFETY: no arguments, cannot fail.
    match account(Who::Uid(unsafe { libc::geteuid() })) {
        Some(a) => a.name,
        None => current_user_by_id(),
    }
}

/// The same from `id -un`, the answer an operator would get. Slower, so for
/// messages about a launch that failed and not for the launch itself.
pub fn current_user_by_id() -> String {
    Command::new("id")
        .arg("-un")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

/// What the account database says about one account.
pub struct Account {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
}

pub enum Who<'a> {
    Uid(u32),
    Name(&'a str),
}

/// Ask the C library, which is much cheaper than a run of `id`. `None` is not
/// a final answer: the static release build knows `/etc/passwd` only, not a
/// directory server's accounts, so callers go on to ask `id` or `getent`.
pub fn account(who: Who<'_>) -> Option<Account> {
    use std::ffi::{CStr, CString};
    let mut buf = vec![0 as libc::c_char; 1 << 16];
    // SAFETY: an all-zero passwd is valid, being integers and null pointers.
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found = std::ptr::null_mut();
    // SAFETY: every pointer is valid for the call, and `buf` has the length given.
    let failed = unsafe {
        match who {
            Who::Uid(uid) => {
                libc::getpwuid_r(uid, &mut entry, buf.as_mut_ptr(), buf.len(), &mut found)
            }
            Who::Name(name) => {
                let name = CString::new(name).ok()?;
                libc::getpwnam_r(
                    name.as_ptr(),
                    &mut entry,
                    buf.as_mut_ptr(),
                    buf.len(),
                    &mut found,
                )
            }
        }
    };
    if failed != 0 || found.is_null() || entry.pw_name.is_null() || entry.pw_dir.is_null() {
        return None;
    }
    // SAFETY: a found entry's strings are in `buf`, which is still there.
    let text = |p| unsafe { CStr::from_ptr(p) }.to_str().ok().map(String::from);
    Some(Account {
        name: text(entry.pw_name)?,
        uid: entry.pw_uid,
        gid: entry.pw_gid,
        home: text(entry.pw_dir)?,
    })
}

/// Where the launcher is installed: `VAULTED_AGENT_BIN_DIR`, else
/// `/usr/local/bin`. Read by the Service-user hop and by `uninstall`.
pub fn bin_dir() -> PathBuf {
    env::var_os("VAULTED_AGENT_BIN_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/usr/local/bin"))
}

/// The home directory the account database records for `user`, if it is
/// absolute. `getent passwd` on Linux, `dscl` on macOS. The account name is
/// passed as an argument, never interpolated into a shell command.
pub fn account_home(user: &str) -> Option<PathBuf> {
    if let Some(a) = account(Who::Name(user)) {
        let home = PathBuf::from(a.home);
        return home.is_absolute().then_some(home);
    }
    let output = if cfg!(target_os = "macos") {
        Command::new("dscl")
            .args([".", "-read", &format!("/Users/{user}"), "NFSHomeDirectory"])
            .output()
            .ok()?
    } else {
        Command::new("getent")
            .args(["passwd", user])
            .output()
            .ok()?
    };
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let home = if cfg!(target_os = "macos") {
        text.trim().strip_prefix("NFSHomeDirectory:")?.trim()
    } else {
        // name:x:uid:gid:gecos:home:shell
        text.trim().split(':').nth(5)?
    };
    Path::new(home).is_absolute().then(|| PathBuf::from(home))
}

impl ReexecFacts {
    /// Fails when `defaults.conf` does not load: skipping the hop would run
    /// the agent as the caller.
    pub fn from_runtime(paths: &Paths, argv0: &str, orig_argv: &[String]) -> Result<Self> {
        let current_user = current_user();
        let service_user = Defaults::load(paths)?.service_user;
        let caller_cwd = env::var("VAULTED_AGENT_CALLER_CWD").unwrap_or_else(|_| {
            env::current_dir()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| ".".into())
        });
        let bin_dir = bin_dir().display().to_string();
        let config_dir = env::var("VAULTED_AGENT_CONFIG_DIR").ok();
        Ok(Self {
            current_user,
            service_user,
            no_reexec: env::var_os("VAULTED_AGENT_NO_REEXEC").is_some(),
            argv0: argv0.to_string(),
            bin_dir,
            caller_cwd,
            config_dir,
            orig_argv: orig_argv.to_vec(),
        })
    }
}

fn resolve_launcher(argv0: &str, bin_dir: &str) -> PathBuf {
    let invoked = Path::new(argv0)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("vaulted-agent");
    let launcher = PathBuf::from(bin_dir).join(invoked);
    if launcher.is_file() {
        launcher
    } else {
        PathBuf::from(argv0)
    }
}

/// Pure planning: no process spawn.
pub fn plan_service_user_reexec(facts: &ReexecFacts) -> ReexecDecision {
    let Some(service) = facts
        .service_user
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return ReexecDecision::Skip;
    };
    if facts.current_user == service {
        return ReexecDecision::Skip;
    }
    if facts.no_reexec {
        return ReexecDecision::Skip;
    }

    let launcher = resolve_launcher(&facts.argv0, &facts.bin_dir);

    // Nothing is forwarded across the hop, deliberately.
    //
    // VAULTED_AGENT_CONFIG_DIR must not cross it. Forwarding it let a caller
    // point the elevated side at a config directory they control, and a harness
    // file there names its own `command =`. That turns any grant of this
    // launcher into arbitrary execution as the service account, no matter which
    // harness the grant was meant to allow. sudo's env_reset drops the variable
    // on its own; the fix is simply not to put it back. The elevated side always
    // reads the machine config directory.
    //
    // VAULTED_AGENT_CALLER_CWD does not need forwarding: sudo leaves the working
    // directory alone, so the re-executed process starts in the caller's cwd and
    // main derives the value from it exactly as it did on the first pass.
    ReexecDecision::Reexec {
        service: service.to_string(),
        launcher,
        argv: facts.orig_argv.clone(),
    }
}

/// Apply decision: Skip is a no-op; Reexec replaces the process via sudo.
pub fn apply_reexec(decision: ReexecDecision) -> Result<()> {
    match decision {
        ReexecDecision::Skip => Ok(()),
        ReexecDecision::Reexec {
            service,
            launcher,
            argv,
        } => {
            // The command handed to sudo is the launcher itself, so a sudoers
            // rule can name it. Prefixing `env KEY=val` made the matched command
            // /usr/bin/env instead, so a rule naming this binary never matched:
            // it appeared to work only for callers who already held blanket
            // sudo, and the obvious repair -- granting `env` to the service
            // account -- is a root shell for the asking.
            let mut cmd = Command::new("sudo");
            cmd.arg("-u").arg(&service);
            cmd.arg(&launcher);
            for a in &argv {
                cmd.arg(a);
            }
            let err = {
                use std::os::unix::process::CommandExt;
                cmd.exec()
            };
            Err(Error::Message(format!("sudo re-exec failed: {err}")))
        }
    }
}

/// Runtime entry used by main/commands: plan from live facts, then apply.
pub fn maybe_reexec_service_user(paths: &Paths, argv0: &str, orig_argv: &[String]) -> Result<()> {
    let facts = ReexecFacts::from_runtime(paths, argv0, orig_argv)?;
    apply_reexec(plan_service_user_reexec(&facts))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_facts() -> ReexecFacts {
        ReexecFacts {
            current_user: "alice".into(),
            service_user: Some("conductor".into()),
            no_reexec: false,
            argv0: "/usr/local/bin/vaulted-agent".into(),
            bin_dir: "/usr/local/bin".into(),
            caller_cwd: "/work".into(),
            config_dir: Some("/etc/vaulted-agent".into()),
            orig_argv: vec!["claude".into(), "--resume".into(), "x".into()],
        }
    }

    #[test]
    fn skip_when_no_service_user() {
        let mut f = base_facts();
        f.service_user = None;
        assert_eq!(plan_service_user_reexec(&f), ReexecDecision::Skip);
    }

    #[test]
    fn skip_when_already_service_user() {
        let mut f = base_facts();
        f.current_user = "conductor".into();
        assert_eq!(plan_service_user_reexec(&f), ReexecDecision::Skip);
    }

    #[test]
    fn skip_when_no_reexec_flag() {
        let mut f = base_facts();
        f.no_reexec = true;
        assert_eq!(plan_service_user_reexec(&f), ReexecDecision::Skip);
    }

    #[test]
    fn reexec_preserves_argv_exactly() {
        let f = base_facts();
        match plan_service_user_reexec(&f) {
            ReexecDecision::Reexec {
                service,
                launcher,
                argv,
            } => {
                assert_eq!(service, "conductor");
                assert_eq!(launcher, PathBuf::from("/usr/local/bin/vaulted-agent"));
                // argv reaches sudo unchanged and unprefixed, so a sudoers rule
                // can name the launcher and even a single harness.
                assert_eq!(argv, vec!["claude", "--resume", "x"]);
            }
            other => panic!("expected Reexec, got {other:?}"),
        }
    }

    #[test]
    fn caller_config_dir_does_not_cross_the_hop() {
        // A caller-supplied config dir must not reach the elevated side: a
        // harness file there names its own `command =`, which would make any
        // grant of this launcher arbitrary execution as the service account.
        let mut f = base_facts();
        f.config_dir = Some("/tmp/attacker-controlled".into());
        match plan_service_user_reexec(&f) {
            ReexecDecision::Reexec { argv, .. } => {
                assert!(!argv.iter().any(|a| a.contains("attacker-controlled")));
                assert_eq!(argv, vec!["claude", "--resume", "x"]);
            }
            other => panic!("expected Reexec, got {other:?}"),
        }
    }

    #[test]
    fn skip_empty_service_user() {
        let mut f = base_facts();
        f.service_user = Some("  ".into());
        assert_eq!(plan_service_user_reexec(&f), ReexecDecision::Skip);
    }
}
