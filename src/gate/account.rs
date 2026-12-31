//! What must be true of the two accounts for the gate to mean anything, and
//! the system calls that make it so.

use std::ffi::{CString, OsString};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use crate::error::{Error, Result};
use crate::privilege::{self, Who};

fn err(what: &str) -> Error {
    Error::Message(format!("gate: {what}: {}", std::io::Error::last_os_error()))
}

/// Directories only root can write on any sane machine. Enough to find `id`
/// and friends before anything has been checked.
const SYSTEM_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin:/run/current-system/sw/bin";

/// Where an administrator installs vault programs. Used only if [`trusted`].
const LOCAL_PATH: &[&str] = &["/usr/local/bin", "/usr/local/sbin", "/opt/homebrew/bin"];

/// Run once, first thing, in the gate process: nothing the caller set may steer
/// it, and nobody else may read its memory.
pub fn harden() -> Result<()> {
    let agent = std::env::var_os("SUDO_UID");
    for (k, _) in std::env::vars_os() {
        std::env::remove_var(k);
    }
    // Before any program is run: sudo without `secure_path` hands over the
    // caller's PATH, and with it the caller's idea of `id`.
    std::env::set_var("PATH", SYSTEM_PATH);
    std::env::set_var("LANG", "C.UTF-8");
    if let Some(a) = agent {
        std::env::set_var("SUDO_UID", a);
    }
    std::env::set_current_dir("/").map_err(|e| Error::Message(format!("gate: {e}")))?;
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
    let home = privilege::account_home(&privilege::current_user());
    std::env::set_var("HOME", home.unwrap_or_else(|| "/nonexistent".into()));
    Ok(())
}

/// Close this process's memory to the rest of its account while it holds a
/// Manager token. `exec` opens it again, for the agent.
pub fn close_memory() {
    #[cfg(target_os = "linux")]
    // SAFETY: a plain system call on integers.
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
}

/// The PATH the gate finds vault programs on: a directory the agent's account
/// can write is left out, or it could plant its own `op` and be handed the
/// Manager token.
pub fn gate_path(agent_uid: u32, gate_uid: u32) -> String {
    let mut dirs: Vec<&str> = LOCAL_PATH
        .iter()
        .copied()
        .filter(|d| trusted_by(Path::new(d), agent_uid, gate_uid).is_ok())
        .collect();
    dirs.push(SYSTEM_PATH);
    dirs.join(":")
}

/// Where on `path` the gate finds `tool`, checked like the configuration.
pub fn gate_tool(tool: &str, path: &str, agent_uid: u32, gate_uid: u32) -> Result<PathBuf> {
    let found = path
        .split(':')
        .map(|d| Path::new(d).join(tool))
        .find(|p| p.is_file())
        .ok_or_else(|| {
            Error::Message(format!(
                "gate: no `{tool}` where only root can put programs ({path}). A copy in a home \
                 directory does not count, because the agent could replace it. Install it for \
                 the machine: sudo install -m 0755 \"$(command -v {tool})\" /usr/local/bin/{tool}"
            ))
        })?;
    trusted_by(&found, agent_uid, gate_uid)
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

/// [`trusted_by`] for the gate process itself.
pub fn trusted(path: &Path, agent_uid: u32) -> Result<PathBuf> {
    // SAFETY: no arguments, cannot fail.
    trusted_by(path, agent_uid, unsafe { libc::geteuid() })
}

/// The file must be out of the agent's reach: it, every directory above it, and
/// every symlink on the way owned by root or the gate, and writable by no one
/// else. Returns the real path.
pub fn trusted_by(path: &Path, agent_uid: u32, gate_uid: u32) -> Result<PathBuf> {
    walk(path, &mut |p, m| match fault(p, m, agent_uid, gate_uid) {
        None => Ok(()),
        Some(why) => Err(Error::Message(format!(
            "gate: {} {why}, so the agent could change where keys go. \
             It must belong to root and be writable by root only. \
             To repair it: sudo vaulted-agent setup gate",
            p.display()
        ))),
    })
}

/// The real path of a file whose owner or mode root is about to change. Its own
/// may be wrong, which is what is being put right. Everything on the way must
/// be out of others' reach, or an account could put a link to `/etc/shadow`
/// there and be given that instead.
pub fn fixable(path: &Path, gate_uid: u32) -> Result<PathBuf> {
    let last = std::fs::canonicalize(path).map_err(|source| Error::Io {
        path: path.into(),
        source,
    })?;
    walk(path, &mut |p, m| {
        let why = if p != last || m.is_symlink() {
            // No account has this number: anyone but root and the gate counts.
            fault(p, m, u32::MAX, gate_uid)
        } else {
            (m.is_file() && m.nlink() > 1).then_some("has another name elsewhere (a hard link)")
        };
        match why {
            None => Ok(()),
            Some(why) => Err(Error::Message(format!(
                "setup gate: {} {why}, so it is not safe to change who owns {}. Move the file \
                 to where only root can write, such as /etc/vaulted-agent/manifests, and name \
                 it there",
                p.display(),
                path.display()
            ))),
        }
    })
}

/// Why this one file or directory is within others' reach, if it is.
pub fn fault(
    path: &Path,
    m: &std::fs::Metadata,
    agent_uid: u32,
    gate_uid: u32,
) -> Option<&'static str> {
    if m.uid() == agent_uid || (m.uid() != 0 && m.uid() != gate_uid) {
        return Some("is owned by another account");
    }
    // A symlink's own mode means nothing. In a sticky directory only an
    // entry's owner can replace it. With an access list, the group bits show
    // the most any named account or group may do, so they cover those too.
    let sticky = m.is_dir() && m.mode() & 0o1000 != 0;
    if !m.is_symlink() && m.mode() & 0o022 != 0 && !sticky {
        return Some("can be written by others");
    }
    acl_allows(path).then_some("has an access list that lets others in")
}

/// macOS access lists do not show in the mode bits. Its own entries only deny.
#[cfg(target_os = "macos")]
fn acl_allows(path: &Path) -> bool {
    Command::new("/bin/ls")
        .arg("-lde")
        .arg(path)
        .output()
        .map_or(true, |o| {
            String::from_utf8_lossy(&o.stdout).contains(" allow ")
        })
}

#[cfg(not(target_os = "macos"))]
fn acl_allows(_: &Path) -> bool {
    false
}

/// Follow `path` from the root one step at a time, showing `judge` each
/// directory, symlink and file on the way.
fn walk(
    path: &Path,
    judge: &mut dyn FnMut(&Path, &std::fs::Metadata) -> Result<()>,
) -> Result<PathBuf> {
    let steps = |p: &Path| -> Vec<OsString> {
        let mut v: Vec<OsString> = p
            .components()
            .filter(|c| matches!(c, Component::Normal(_) | Component::ParentDir))
            .map(|c| c.as_os_str().to_owned())
            .collect();
        v.reverse();
        v
    };
    let io = |p: &Path, source| Error::Io {
        path: p.into(),
        source,
    };
    if !path.is_absolute() {
        return Err(Error::Message(format!(
            "gate: {} is not an absolute path",
            path.display()
        )));
    }
    let mut real = PathBuf::from("/");
    judge(&real, &std::fs::metadata(&real).map_err(|e| io(&real, e))?)?;
    let mut todo = steps(path);
    let mut links = 0;
    while let Some(step) = todo.pop() {
        if step == ".." {
            real.pop();
            continue;
        }
        let next = real.join(step);
        let m = std::fs::symlink_metadata(&next).map_err(|e| io(&next, e))?;
        judge(&next, &m)?;
        if !m.is_symlink() {
            real = next;
            continue;
        }
        links += 1;
        if links > 40 {
            return Err(Error::Message(format!(
                "gate: too many symlinks in {}",
                path.display()
            )));
        }
        let target = std::fs::read_link(&next).map_err(|e| io(&next, e))?;
        if target.is_absolute() {
            real = PathBuf::from("/");
        }
        todo.extend(steps(&target));
    }
    Ok(real)
}

/// May an account read this file (or use this directory), going by owner,
/// group and mode? An access list can allow more than this knows of.
pub fn may_read(m: &std::fs::Metadata, uid: u32, gid: u32) -> bool {
    let bit = if m.is_dir() { 0o1 } else { 0o4 };
    let class = if m.uid() == uid {
        6
    } else if m.gid() == gid {
        3
    } else {
        0
    };
    m.mode() & (bit << class) != 0
}

/// Is this file readable by the gate's account alone? Group bits count even
/// for a harmless group: they may stand for an access list.
pub fn is_closed(m: &std::fs::Metadata, gate_uid: u32) -> bool {
    m.uid() == gate_uid && m.mode() & 0o077 == 0
}

/// A file that holds keys, if it exists, must be [`is_closed`].
pub fn closed(path: &Path) -> Result<()> {
    let m = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(Error::Io {
                path: path.into(),
                source: e,
            })
        }
    };
    // SAFETY: no arguments, cannot fail.
    if is_closed(&m, unsafe { libc::geteuid() }) {
        return Ok(());
    }
    Err(Error::Message(format!(
        "gate: {} holds keys and is not closed to other accounts. \
         To close it: sudo vaulted-agent setup gate",
        path.display()
    )))
}

/// Watches the launcher's pid, which `exec` hands to the agent.
pub struct Watch {
    pid: u32,
    /// Refers to this very process, whatever later gets its number.
    #[cfg(target_os = "linux")]
    fd: Option<std::os::fd::OwnedFd>,
    born: Option<String>,
}

impl Watch {
    /// The pid must be a live process of the agent's account, so a session
    /// cannot be tied to one that never ends.
    pub fn new(pid: u32, agent_uid: u32) -> Result<Self> {
        let refused =
            || Error::Message("gate: the launcher is not a process of the asking account".into());
        if pid <= 1 || pid > i32::MAX as u32 {
            return Err(refused());
        }
        let watch = Self {
            pid,
            #[cfg(target_os = "linux")]
            fd: pidfd(pid),
            born: born(pid),
        };
        let known = match owner(pid) {
            Some(uid) => uid == agent_uid,
            // `hidepid` hides other accounts' processes from this one. The
            // number then only has to be in use.
            None => hides_processes() && exists(pid),
        };
        if !known {
            return Err(refused());
        }
        Ok(watch)
    }

    /// Block until the process is gone. A zombie counts as gone.
    pub fn wait(&self) {
        #[cfg(target_os = "linux")]
        if let Some(fd) = &self.fd {
            use std::os::fd::AsRawFd;
            let mut p = libc::pollfd {
                fd: fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one valid pollfd that outlives the call.
            while unsafe { libc::poll(&mut p, 1, -1) } <= 0 {
                if std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                    break;
                }
            }
            if p.revents & libc::POLLIN != 0 {
                return;
            }
        }
        // Asking for the start time costs a `ps` on macOS, so less often.
        let polls = if cfg!(target_os = "macos") { 10 } else { 1 };
        while born(self.pid) == self.born {
            for _ in 0..polls {
                if !exists(self.pid) {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(500));
            }
        }
    }
}

fn exists(pid: u32) -> bool {
    // SAFETY: signal 0 only asks whether the pid exists.
    let answer = unsafe { libc::kill(pid as i32, 0) };
    answer == 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

#[cfg(target_os = "linux")]
fn pidfd(pid: u32) -> Option<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd;
    // SAFETY: the call returns a new descriptor that nothing else owns.
    unsafe {
        let fd = libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0);
        (fd >= 0).then(|| std::os::fd::OwnedFd::from_raw_fd(fd as i32))
    }
}

#[cfg(target_os = "linux")]
fn owner(pid: u32) -> Option<u32> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let line = status.lines().find_map(|l| l.strip_prefix("Uid:"))?;
    line.split_whitespace().next()?.parse().ok()
}

#[cfg(target_os = "linux")]
fn hides_processes() -> bool {
    std::fs::read("/proc/1/status").is_err() && std::fs::read("/proc/self/status").is_ok()
}

/// Start time of a pid, so a reused number is not mistaken for the agent.
/// `None` for a zombie.
#[cfg(target_os = "linux")]
fn born(pid: u32) -> Option<String> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after = stat.rsplit_once(')')?.1;
    let mut f = after.split_whitespace();
    if f.next()? == "Z" {
        return None;
    }
    f.nth(18).map(str::to_string)
}

#[cfg(not(target_os = "linux"))]
fn ps(format: &str, pid: u32) -> Option<String> {
    let out = Command::new("/bin/ps")
        .args(["-o", format, "-p", &pid.to_string()])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!text.is_empty()).then_some(text)
}

#[cfg(not(target_os = "linux"))]
fn owner(pid: u32) -> Option<u32> {
    ps("uid=", pid)?.parse().ok()
}

#[cfg(not(target_os = "linux"))]
fn hides_processes() -> bool {
    false
}

#[cfg(not(target_os = "linux"))]
fn born(pid: u32) -> Option<String> {
    if ps("stat=", pid)?.starts_with('Z') {
        return None;
    }
    ps("lstart=", pid)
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
        // A helper that a vault program leaves behind must not hold it open.
        for fd in fds {
            libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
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

/// Groups whose members can become root, and how.
const ROOT_GROUPS: &[(&str, &str)] = &[
    ("docker", "can start a container that mounts the whole disk"),
    ("lxd", "can start a container that mounts the whole disk"),
    ("incus", "can start a container that mounts the disk"),
    (
        "incus-admin",
        "can start a container that mounts the whole disk",
    ),
    (
        "libvirt",
        "can start a virtual machine that mounts the whole disk",
    ),
    ("disk", "can read the raw disk"),
    ("kmem", "can read the machine's memory"),
];

/// Sockets of services that do as root what they are asked.
const ROOT_SOCKETS: &[&str] = &[
    "/run/docker.sock",
    "/run/containerd/containerd.sock",
    "/run/podman/podman.sock",
    "/var/lib/lxd/unix.socket",
    "/var/snap/lxd/common/lxd/unix.socket",
    "/var/lib/incus/unix.socket",
];

/// Commands that hand over the account they run as when the caller picks the
/// arguments.
const OPEN_ENDED: &[&str] = &[
    "sh",
    "bash",
    "dash",
    "zsh",
    "ksh",
    "fish",
    "busybox",
    "env",
    "su",
    "sudo",
    "doas",
    "python",
    "python3",
    "perl",
    "ruby",
    "node",
    "php",
    "lua",
    "find",
    "xargs",
    "awk",
    "gawk",
    "sed",
    "tee",
    "cp",
    "mv",
    "dd",
    "ln",
    "cat",
    "chmod",
    "chown",
    "install",
    "tar",
    "rsync",
    "docker",
    "podman",
    "nerdctl",
    "lxc",
    "nsenter",
    "unshare",
    "chroot",
    "strace",
    "gdb",
    "visudo",
    "systemd-run",
    "systemctl",
    "mount",
    "crontab",
    "apt",
    "apt-get",
    "dpkg",
    "rpm",
    "dnf",
    "yum",
    "pip",
    "pip3",
    "npm",
    "snap",
    "make",
    "git",
    "ssh",
    "openssl",
    "setpriv",
    "runuser",
    "machinectl",
];

/// Commands that open a shell from the inside, whatever their arguments.
const SHELL_INSIDE: &[&str] = &[
    "vi",
    "vim",
    "vim.basic",
    "vim.tiny",
    "nvim",
    "nano",
    "emacs",
    "ed",
    "less",
    "more",
    "man",
    "sudoedit",
];

/// One thing `sudo` lets an account do without a password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub runas: String,
    pub command: String,
}

/// Read the passwordless grants out of `sudo -l` (in the C locale).
pub fn grants(listing: &str) -> Vec<Grant> {
    let mut out = Vec::new();
    for line in listing.lines() {
        let Some((runas, rest)) = line
            .trim()
            .strip_prefix('(')
            .and_then(|l| l.split_once(") "))
        else {
            continue;
        };
        let mut free = false;
        for item in rest.split(", ") {
            let mut item = item.trim();
            // Tags carry over to the commands after them.
            while let Some((tag, after)) = item.split_once(": ") {
                if tag.is_empty() || !tag.bytes().all(|b| b.is_ascii_uppercase() || b == b'_') {
                    break;
                }
                match tag {
                    "NOPASSWD" => free = true,
                    "PASSWD" => free = false,
                    _ => {}
                }
                item = after.trim();
            }
            if free {
                out.push(Grant {
                    runas: runas.to_string(),
                    command: item.to_string(),
                });
            }
        }
    }
    out
}

impl Grant {
    fn runs_as(&self, user: &str) -> bool {
        // `(user : group)`: the part before the colon is the account.
        self.runas
            .split(':')
            .next()
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .any(|r| r == user || r == "ALL" || (user == "root" && r == "#0"))
    }

    /// The one grant the gate needs.
    pub fn is_gate_rule(&self, gate_user: &str, launcher: &Path) -> bool {
        self.runas == gate_user && self.command == format!("{} gate serve *", launcher.display())
    }

    /// Is this as good as being the account it runs as?
    fn is_open(&self) -> bool {
        let mut words = self.command.split_whitespace();
        let program = words.next().unwrap_or_default();
        let name = program.rsplit('/').next().unwrap_or_default();
        let args: Vec<&str> = words.collect();
        let free_args = args.is_empty() || args.iter().any(|a| a.contains('*'));
        program == "ALL"
            || name.contains('*')
            || program.ends_with('/')
            || SHELL_INSIDE.contains(&name)
            || (free_args && OPEN_ENDED.contains(&name))
    }
}

/// What makes an account unfit to run agents, and what is worth a warning.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Verdict {
    pub refuse: Vec<String>,
    pub warn: Vec<String>,
}

/// Judge an account by its passwordless `sudo` grants, groups, and the root
/// services that let it in.
pub fn judge(
    grants: &[Grant],
    groups: &[String],
    sockets: &[String],
    gate_user: &str,
    launcher: &Path,
) -> Verdict {
    let mut v = Verdict::default();
    for g in grants {
        if g.is_gate_rule(gate_user, launcher) {
            continue;
        }
        if g.runs_as(gate_user) && !g.runs_as("root") {
            v.refuse.push(format!(
                "sudo lets it run {} as {gate_user}, which holds the keys",
                g.command
            ));
        } else if g.runs_as("root") && g.is_open() {
            v.refuse.push(format!(
                "sudo lets it run {} as root without a password",
                g.command
            ));
        } else if g.runs_as("root") {
            v.warn.push(format!(
                "it may run `{}` as root without a password; if that can start a shell or \
                 read any file, it can read the keys",
                g.command
            ));
        }
    }
    for (group, how) in ROOT_GROUPS {
        if groups.iter().any(|g| g == group) {
            v.refuse
                .push(format!("it is in the group {group}, whose members {how}"));
        }
    }
    for s in sockets {
        // Usually the same fact as the group.
        if v.refuse.iter().all(|r| !r.contains("container")) {
            v.refuse.push(format!(
                "it may write to {s}, a service that acts as root for it"
            ));
        }
    }
    v
}

/// `sudo -l` for this account, or as root for another. Empty when sudo would
/// ask for a password first: then nothing is granted without one.
pub fn sudo_listing(other: Option<&str>) -> String {
    let mut c = Command::new("sudo");
    c.args(["-n", "-l"]);
    if let Some(u) = other {
        c.args(["-U", u]);
    }
    c.env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}

pub fn group_names(user: Option<&str>) -> Vec<String> {
    if let (None, Some(names)) = (user, own_groups()) {
        return names;
    }
    Command::new("id")
        .arg("-Gn")
        .args(user)
        .output()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .split_whitespace()
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(target_os = "macos")]
type GroupId = libc::c_int;
#[cfg(not(target_os = "macos"))]
type GroupId = libc::gid_t;

/// The groups this process is in, and those its account is in: a member who
/// has not logged in again needs only `sg` to join. `None` if one has no name
/// here, so that `id` is asked.
fn own_groups() -> Option<Vec<String>> {
    use std::ffi::CStr;
    const MOST: usize = 1024;
    let me = privilege::account(Who::Uid(unsafe { libc::geteuid() }))?;
    let name = CString::new(me.name).ok()?;
    let mut now = [0 as libc::gid_t; MOST];
    let mut listed = [0 as GroupId; MOST];
    let mut n = MOST as libc::c_int;
    // SAFETY: both arrays have the length given.
    let (have, ok) = unsafe {
        (
            libc::getgroups(n, now.as_mut_ptr()),
            libc::getgrouplist(
                name.as_ptr(),
                me.gid as GroupId,
                listed.as_mut_ptr(),
                &mut n,
            ),
        )
    };
    if have < 0 || ok < 0 || n < 0 {
        return None;
    }
    let mut ids: Vec<libc::gid_t> = now[..have as usize].to_vec();
    ids.push(unsafe { libc::getegid() });
    ids.extend(listed[..n as usize].iter().map(|g| *g as libc::gid_t));
    ids.sort_unstable();
    ids.dedup();
    let mut buf = vec![0 as libc::c_char; 1 << 18];
    ids.into_iter()
        .map(|id| {
            // SAFETY: as in `privilege::account`.
            unsafe {
                let mut entry: libc::group = std::mem::zeroed();
                let mut found = std::ptr::null_mut();
                let failed =
                    libc::getgrgid_r(id, &mut entry, buf.as_mut_ptr(), buf.len(), &mut found);
                if failed != 0 || found.is_null() || entry.gr_name.is_null() {
                    return None;
                }
                Some(CStr::from_ptr(entry.gr_name).to_string_lossy().into_owned())
            }
        })
        .collect()
}

/// Root-run sockets this process may write to. A rootless service's socket
/// belongs to an ordinary account and gives nothing away.
pub fn open_sockets() -> Vec<String> {
    ROOT_SOCKETS
        .iter()
        .filter(|s| {
            std::fs::metadata(s).is_ok_and(|m| m.uid() == 0)
                && CString::new(**s).is_ok_and(|c| {
                    // SAFETY: a valid C string that outlives the call.
                    unsafe { libc::access(c.as_ptr(), libc::W_OK) == 0 }
                })
        })
        .map(|s| s.to_string())
        .collect()
}

/// Is starting the gate all that sudo allows? Anything unfamiliar in the
/// listing counts as no.
fn only_gate_rule(listing: &str, gate_user: &str, launcher: &Path) -> bool {
    let rules: Vec<&str> = listing
        .lines()
        .skip_while(|l| !l.contains("may run the following commands"))
        .skip(1)
        .filter(|l| !l.trim().is_empty())
        .collect();
    !rules.is_empty()
        && rules.iter().all(|l| {
            let g = grants(l);
            g.len() == 1 && !l.contains(", ") && g[0].is_gate_rule(gate_user, launcher)
        })
}

/// The refusal, with the way out.
pub fn unfit(user: &str, reasons: &[String]) -> Error {
    Error::Message(format!(
        "the account {user} is as good as root, and root can read every key:\n  - {}\n  \
         Either take that away, or give agents an account of their own:\n  \
         sudo vaulted-agent setup gate --agent-user va-agent",
        reasons.join("\n  - ")
    ))
}

/// The launcher's check of its own account before it hands over to the agent:
/// one that can become root, or the gate, could read the keys.
pub fn check_agent_account(gate_user: &str) -> Result<()> {
    // SAFETY: no arguments, cannot fail.
    if unsafe { libc::geteuid() } == 0 {
        return Err(Error::Message(
            "the agent would run as root, and root can read the gate. \
             Launch from an ordinary account, or give agents one of their own: \
             sudo vaulted-agent setup gate --agent-user va-agent"
                .into(),
        ));
    }
    let sudo = |args: &[&str]| {
        Command::new("sudo")
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    };
    let user = privilege::current_user();
    let launcher = launcher();
    let listing = sudo_listing(None);
    let mut verdict = judge(
        &grants(&listing),
        &group_names(None),
        &open_sockets(),
        gate_user,
        &launcher,
    );
    // With the gate's rule and no other, sudo gives nothing more, password or
    // not. Otherwise the listing is not the last word (`Defaults !authenticate`
    // frees every rule in it), so try. `-k` with a command: as if no password had been
    // typed yet. `-K`: forget those that were, in this terminal or another one
    // the agent's account could reach into.
    if verdict.refuse.is_empty() && !only_gate_rule(&listing, gate_user, &launcher) {
        let gets = |who| sudo(&["-k", "-n", "-u", who, "--", "true"]);
        let (root, gate) = std::thread::scope(|s| {
            s.spawn(|| sudo(&["-K"]));
            let root = s.spawn(|| gets("root"));
            let gate = gets(gate_user);
            // No answer counts as the bad one.
            (root.join().unwrap_or(true), gate)
        });
        for (who, can) in [("root", root), (gate_user, gate)] {
            if can {
                verdict
                    .refuse
                    .push(format!("sudo lets it become {who} without a password"));
            }
        }
    }
    if verdict.refuse.is_empty() {
        Ok(())
    } else {
        Err(unfit(&user, &verdict.refuse))
    }
}

/// The installed launcher, as the sudoers rule names it.
pub fn launcher() -> PathBuf {
    privilege::bin_dir().join("vaulted-agent")
}

/// The uid of a named account.
pub fn uid_of(user: &str) -> Option<u32> {
    match privilege::account(Who::Name(user)) {
        Some(a) => Some(a.uid),
        None => id_number("-u", user),
    }
}

pub fn gid_of(user: &str) -> Option<u32> {
    match privilege::account(Who::Name(user)) {
        Some(a) => Some(a.gid),
        None => id_number("-g", user),
    }
}

fn id_number(flag: &str, user: &str) -> Option<u32> {
    let o = Command::new("id").args([flag, user]).output().ok()?;
    if !o.status.success() {
        return None;
    }
    String::from_utf8_lossy(&o.stdout).trim().parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn me() -> u32 {
        // SAFETY: no arguments, cannot fail.
        unsafe { libc::geteuid() }
    }

    /// Judge only what is below the test's own directory: what is above it
    /// belongs to the machine.
    fn check(root: &Path, path: &Path, agent: u32) -> std::result::Result<PathBuf, String> {
        let root = root.canonicalize().unwrap();
        walk(path, &mut |p, m| match fault(p, m, agent, me()) {
            Some(why) if p.starts_with(&root) => {
                Err(Error::Message(format!("{} {why}", p.display())))
            }
            _ => Ok(()),
        })
        .map_err(|e| e.to_string())
    }

    #[test]
    fn a_file_others_can_swap_is_not_given_a_new_owner() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().canonicalize().unwrap();
        let mode = |p: &Path, m| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        };
        // What is above the test's directory belongs to the machine.
        let faults = |p: &Path| {
            let e = fixable(p, me()).err().map(|e| e.to_string());
            e.filter(|e| e.contains(root.to_str().unwrap()))
        };
        let (shared, victim) = (root.join("shared"), root.join("victim"));
        std::fs::create_dir(&shared).unwrap();
        std::fs::write(&victim, "root:x").unwrap();
        // Its own mode is what is being repaired.
        mode(&victim, 0o666);
        assert_eq!(faults(&victim), None);
        symlink(&victim, shared.join("keys.env")).unwrap();
        mode(&shared, 0o755);
        assert_eq!(faults(&shared.join("keys.env")), None);
        mode(&shared, 0o777);
        let why = faults(&shared.join("keys.env")).unwrap();
        assert!(why.contains("shared can be written by others"), "{why}");
        mode(&shared, 0o755);
        std::fs::hard_link(&victim, shared.join("hard.env")).unwrap();
        assert!(faults(&shared.join("hard.env"))
            .unwrap()
            .contains("another name"));
    }

    #[test]
    fn a_file_is_trusted_only_with_everything_on_the_way_to_it() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().canonicalize().unwrap();
        let mode = |p: &Path, m| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        };
        let dir = root.join("etc");
        std::fs::create_dir(&dir).unwrap();
        mode(&dir, 0o755);
        let f = dir.join("gate.conf");
        std::fs::write(&f, "").unwrap();
        mode(&f, 0o644);
        let other = me() + 1;
        assert_eq!(check(&root, &f, other).unwrap(), f);
        // Owned by the account that asks.
        assert!(check(&root, &f, me()).unwrap_err().contains("owned"));
        // Writable, itself or its directory. Sticky saves a directory only.
        for (p, m, ok) in [
            (&f, 0o664, false),
            (&f, 0o1666, false),
            (&dir, 0o775, false),
            (&dir, 0o1777, true),
        ] {
            let before = std::fs::metadata(p).unwrap().mode();
            mode(p, m);
            assert_eq!(check(&root, &f, other).is_ok(), ok, "{m:o}");
            mode(p, before & 0o7777);
        }
        // A symlink that sits in a directory others can write, although both
        // ends are fine.
        let loose = root.join("loose");
        std::fs::create_dir(&loose).unwrap();
        symlink(&dir, loose.join("middle")).unwrap();
        symlink(loose.join("middle"), root.join("entry")).unwrap();
        let via = root.join("entry/../etc/gate.conf");
        assert_eq!(check(&root, &via, other).unwrap(), f);
        mode(&loose, 0o777);
        let e = check(&root, &via, other).unwrap_err();
        assert!(e.contains("loose"), "{e}");
        symlink("loop", root.join("loop")).unwrap();
        assert!(check(&root, &root.join("loop"), other).is_err());
    }

    const LISTING: &str = "\
Matching Defaults entries for dev on vm:
    env_reset, use_pty

User dev may run the following commands on vm:
    (ALL : ALL) ALL
    (va-gate) NOPASSWD: /usr/local/bin/vaulted-agent gate serve *
    (root) NOPASSWD: /usr/bin/systemctl restart web, SETENV: /usr/bin/less /var/log/x, PASSWD: /bin/bash
    (conductor) NOPASSWD: /usr/local/bin/vaulted-agent
";

    fn verdict(listing: &str, groups: &[&str]) -> Verdict {
        let groups: Vec<String> = groups.iter().map(|g| g.to_string()).collect();
        judge(
            &grants(listing),
            &groups,
            &[],
            "va-gate",
            Path::new("/usr/local/bin/vaulted-agent"),
        )
    }

    #[test]
    fn only_passwordless_grants_count() {
        let g: Vec<String> = grants(LISTING).into_iter().map(|g| g.command).collect();
        assert_eq!(
            g,
            [
                "/usr/local/bin/vaulted-agent gate serve *",
                "/usr/bin/systemctl restart web",
                "/usr/bin/less /var/log/x",
                "/usr/local/bin/vaulted-agent",
            ]
        );
        let v = verdict(LISTING, &["dev", "sudo"]);
        assert_eq!(v.refuse.len(), 1, "{v:?}");
        assert!(v.refuse[0].contains("less"));
        assert_eq!(v.warn.len(), 1);
        assert!(v.warn[0].contains("systemctl restart web"));
    }

    #[test]
    fn an_account_as_good_as_root_or_the_gate_is_refused() {
        for (line, groups) in [
            ("(ALL) NOPASSWD: ALL", vec![]),
            ("(ALL : ALL) NOPASSWD: ALL", vec![]),
            ("(root) NOPASSWD: /bin/bash", vec![]),
            ("(root) NOPASSWD: /usr/bin/systemctl", vec![]),
            ("(root) NOPASSWD: /usr/bin/tar *", vec![]),
            ("(root) NOPASSWD: /opt/tools/", vec![]),
            ("(va-gate) NOPASSWD: /usr/local/bin/vaulted-agent", vec![]),
            ("(va-gate) NOPASSWD: /usr/local/bin/vaulted-agent *", vec![]),
            ("", vec!["docker"]),
            ("", vec!["lxd"]),
            ("", vec!["disk"]),
        ] {
            assert!(!verdict(line, &groups).refuse.is_empty(), "{line}");
        }
        for ok in ["(ALL) ALL", "(postgres) NOPASSWD: ALL", ""] {
            assert_eq!(verdict(ok, &["sudo", "wheel"]), Verdict::default(), "{ok}");
        }
    }

    #[test]
    fn a_watch_ends_with_its_process_and_takes_no_one_elses() {
        assert!(Watch::new(1, me()).is_err());
        assert!(Watch::new(std::process::id(), me() + 1).is_err());
        let mut child = Command::new("sleep").arg("60").spawn().unwrap();
        let w = Watch::new(child.id(), me()).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            w.wait();
            let _ = tx.send(());
        });
        assert!(rx
            .recv_timeout(std::time::Duration::from_millis(700))
            .is_err());
        child.kill().unwrap();
        child.wait().unwrap();
        rx.recv_timeout(std::time::Duration::from_secs(10)).unwrap();
    }

    #[test]
    fn only_the_bare_gate_rule_spares_the_other_questions() {
        let l = Path::new("/usr/local/bin/vaulted-agent");
        let head = "Matching Defaults entries for a on h:\n    env_reset\n\n\
                    User a may run the following commands on h:\n";
        let rule = "    (va-gate) NOPASSWD: /usr/local/bin/vaulted-agent gate serve *\n";
        let only = |rules: &str| only_gate_rule(&format!("{head}{rules}"), "va-gate", l);
        assert!(only(rule));
        assert!(only(&format!("{rule}{rule}")));
        for more in [
            "    (ALL : ALL) ALL\n",
            "    (root) /usr/bin/make\n",
            "    (va-gate) /bin/sh\n",
            "        /usr/bin/a-wrapped-line\n",
        ] {
            assert!(!only(&format!("{rule}{more}")), "{more}");
        }
        assert!(!only(&format!("{}, /bin/sh\n", rule.trim_end())));
        assert!(!only(""));
        assert!(!only_gate_rule("", "va-gate", l));
        assert!(!only_gate_rule(rule, "va-gate", l));
    }

    #[test]
    fn groups_are_those_that_id_names() {
        let mut ours = group_names(None);
        let out = Command::new("id").arg("-Gn").output().unwrap().stdout;
        let theirs = String::from_utf8(out).unwrap();
        ours.sort();
        for g in theirs.split_whitespace() {
            assert!(ours.iter().any(|o| o == g), "{g} is missing from {ours:?}");
        }
    }

    #[test]
    fn who_may_read_goes_by_the_first_class_that_fits() {
        let t = tempfile::tempdir().unwrap();
        let f = t.path().join("f");
        std::fs::write(&f, "x").unwrap();
        let can = |p: &Path, mode, own, grp| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
            let m = std::fs::metadata(p).unwrap();
            let uid = if own { m.uid() } else { m.uid() + 1 };
            let gid = if grp { m.gid() } else { m.gid() + 1 };
            may_read(&m, uid, gid)
        };
        assert!(can(&f, 0o600, true, false));
        assert!(!can(&f, 0o600, false, true));
        assert!(can(&f, 0o640, false, true));
        assert!(!can(&f, 0o640, false, false));
        assert!(can(&f, 0o604, false, false));
        assert!(!can(&f, 0o604, false, true));
        assert!(!can(&t.path().join("."), 0o744, false, false));
        assert!(can(&t.path().join("."), 0o711, false, false));
    }
}
