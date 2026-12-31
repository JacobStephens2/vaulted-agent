//! What must be true of the two accounts for the gate to mean anything, and
//! the system calls that make it so.

use std::ffi::CString;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::Command;

use crate::error::{Error, Result};

fn err(what: &str) -> Error {
    Error::Message(format!("gate: {what}: {}", std::io::Error::last_os_error()))
}

/// Run once, first thing, in the gate process: nobody else may read its memory,
/// and nothing the caller set may steer it.
pub fn harden() -> Result<()> {
    // SAFETY: plain system calls on integers and a local struct.
    unsafe {
        let zero = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::setrlimit(libc::RLIMIT_CORE, &zero) != 0 {
            return Err(err("cannot turn off core dumps"));
        }
        #[cfg(target_os = "linux")]
        if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
            return Err(err("cannot close this process to others"));
        }
        #[cfg(target_os = "macos")]
        libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0);
        libc::umask(0o077);
    }
    let agent = std::env::var_os("SUDO_UID");
    let home = crate::privilege::account_home(&crate::privilege::current_user());
    for (k, _) in std::env::vars_os() {
        std::env::remove_var(k);
    }
    if let Some(a) = agent {
        std::env::set_var("SUDO_UID", a);
    }
    std::env::set_var("HOME", home.unwrap_or_else(|| "/nonexistent".into()));
    std::env::set_var("LANG", "C.UTF-8");
    std::env::set_var(
        "PATH",
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    );
    std::env::set_current_dir("/").map_err(|e| Error::Message(format!("gate: {e}")))
}

/// The account that asked, as sudo recorded it. Root is refused: an agent
/// running as root can read any process.
pub fn agent_uid() -> Result<u32> {
    let uid: u32 = std::env::var("SUDO_UID")
        .ok()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| {
            Error::Message("gate serve is started by the launcher through sudo, not by hand".into())
        })?;
    // SAFETY: no arguments, cannot fail.
    let own = unsafe { libc::geteuid() };
    if own == 0 || uid == 0 || uid == own {
        return Err(Error::Message(
            "the gate needs three different accounts: root for the configuration, \
             the gate account for the keys, and an ordinary account for the agent"
                .into(),
        ));
    }
    Ok(uid)
}

/// The file must be out of the agent's reach: it and every directory above it
/// owned by root or the gate, and writable by no one else.
pub fn trusted(path: &Path, agent_uid: u32) -> Result<()> {
    let real = path.canonicalize().map_err(|e| Error::Io {
        path: path.into(),
        source: e,
    })?;
    // SAFETY: no arguments, cannot fail.
    let own = unsafe { libc::geteuid() };
    for p in real.ancestors() {
        let m = std::fs::metadata(p).map_err(|e| Error::Io {
            path: p.into(),
            source: e,
        })?;
        let bad = if m.uid() == agent_uid || (m.uid() != 0 && m.uid() != own) {
            "is owned by another account"
        } else if m.mode() & 0o022 != 0 && m.mode() & 0o1000 == 0 {
            "can be written by others"
        } else {
            continue;
        };
        return Err(Error::Message(format!(
            "gate: {} {bad}, so the agent could change where keys go. \
             It must belong to root and be writable by root only.",
            p.display()
        )));
    }
    Ok(())
}

/// Watches the launcher's pid, which `exec` hands to the agent.
pub struct Watch {
    pid: u32,
    born: Option<String>,
}

impl Watch {
    /// The pid must be a live process of the agent's account, so a session
    /// cannot be tied to one that never ends.
    pub fn new(pid: u32, agent_uid: u32) -> Result<Self> {
        let owner = Command::new("ps")
            .args(["-o", "uid=", "-p", &pid.to_string()])
            .output()
            .ok()
            .and_then(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .trim()
                    .parse::<u32>()
                    .ok()
            });
        if owner != Some(agent_uid) {
            return Err(Error::Message(
                "gate: the launcher is not a process of the asking account".into(),
            ));
        }
        Ok(Self {
            pid,
            born: born(pid),
        })
    }

    pub fn alive(&self) -> bool {
        // SAFETY: signal 0 only asks whether the pid exists.
        let gone = unsafe { libc::kill(self.pid as i32, 0) } != 0
            && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
        !gone && born(self.pid) == self.born
    }
}

/// Start time of a pid, so a reused number is not mistaken for the agent. A
/// zombie counts as gone.
fn born(pid: u32) -> Option<String> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after = stat.rsplit_once(')')?.1;
    let mut f = after.split_whitespace();
    if f.next()? == "Z" {
        return None;
    }
    f.nth(18).map(str::to_string)
}

/// The running half of a session, handed back by its set-up.
pub struct Serving(Box<dyn FnOnce()>);

impl Serving {
    pub fn new(f: impl FnOnce() + 'static) -> Self {
        Self(Box::new(f))
    }
}

/// Run `setup` in a detached child of its own session. The parent, which holds
/// nothing, returns once set-up has succeeded or failed, so sudo ends and the
/// launcher can go on.
pub fn detach(setup: impl FnOnce() -> Result<Serving>) -> Result<()> {
    let mut fds = [0i32; 2];
    // SAFETY: single-threaded here; the child only continues ordinary Rust
    // code after `fork`, and both sides use their own end of the pipe.
    unsafe {
        if libc::pipe(fds.as_mut_ptr()) != 0 {
            return Err(err("pipe"));
        }
        match libc::fork() {
            -1 => Err(err("fork")),
            0 => {
                libc::close(fds[0]);
                libc::setsid();
                match setup() {
                    Ok(serving) => {
                        // Let go of the launcher's pipes and terminal.
                        if let Ok(null) = CString::new("/dev/null") {
                            let n = libc::open(null.as_ptr(), libc::O_RDWR);
                            for fd in 0..3 {
                                libc::dup2(n, fd);
                            }
                        }
                        libc::write(fds[1], [1u8].as_ptr().cast(), 1);
                        libc::close(fds[1]);
                        (serving.0)();
                        std::process::exit(0);
                    }
                    Err(e) => {
                        eprintln!("vaulted-agent: {e}");
                        std::process::exit(1);
                    }
                }
            }
            _ => {
                libc::close(fds[1]);
                let mut b = [0u8; 1];
                let n = libc::read(fds[0], b.as_mut_ptr().cast(), 1);
                libc::close(fds[0]);
                if n == 1 {
                    Ok(())
                } else {
                    std::process::exit(1)
                }
            }
        }
    }
}

/// The launcher's check of its own account before it hands over to the agent:
/// one that can become root, or the gate, could read the keys.
pub fn check_agent_account(gate_user: &str) -> Result<()> {
    // SAFETY: no arguments, cannot fail.
    if unsafe { libc::geteuid() } == 0 {
        return Err(Error::Message(
            "the agent would run as root, and root can read the gate. \
             Launch from an ordinary account, or set service_user in defaults.conf."
                .into(),
        ));
    }
    // Forget a password typed a moment ago in this terminal.
    let quiet = |args: &[&str]| {
        Command::new("sudo")
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    };
    quiet(&["-k"]);
    for who in ["root", gate_user] {
        if quiet(&["-n", "-u", who, "--", "true"]) {
            return Err(Error::Message(format!(
                "this account can become {who} without a password (sudo), so an agent here \
                 could read every key. Set service_user in defaults.conf to an account \
                 without sudo, or remove that sudo rule."
            )));
        }
    }
    Ok(())
}
