//! The gate's ssh agent. It signs an agent in to the hosts a key is bound to,
//! and signs nothing else.
//!
//! The agent protocol alone does not say what a signature is for. OpenSSH 8.9
//! and newer do: before anything else, `ssh` sends the server's host key with
//! that server's signature over the session's identifier ("session-bind"). The
//! gate checks both against the pinned host key, then signs only a login
//! request that carries the same identifier. Such a signature is worthless on
//! any other connection. A client that does not send this is refused.
//!
//! The protocol has no room for a reason, only "failure". `ssh` does print the
//! comment of the key it could not use, so the comment says the rule.

pub mod key;

use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use super::conf::{normal_host, Bind};
use super::core::{Dest, Scheme};
use super::scrub::{b64, unb64};
use super::{known, Shared};
use crate::error::{Error, Result};
use key::{put, Private, Reader};

/// What the agent's account needs to use the ssh agent.
pub struct Started {
    pub env: Vec<(String, String)>,
    pub notes: Vec<String>,
    /// `known_hosts` lines for the pinned hosts.
    pub known_hosts: Vec<String>,
}

/// One permitted login: this key, as this user, at the host with this host key.
struct Login {
    var: String,
    public: Vec<u8>,
    comment: String,
    /// `None`: any user name.
    user: Option<String>,
    to: Dest,
    host_key: Vec<u8>,
}

struct Agent {
    ctx: Shared,
    logins: Vec<Login>,
}

/// Open the agent socket at `sock`. A key that cannot be used is a note, not an
/// error: the others still work.
pub fn start(ctx: Shared, sock: &Path, keys: &[(String, Bind)]) -> Result<Started> {
    let (logins, mut notes) = logins(&ctx, keys)?;
    let mut known_hosts: Vec<String> = Vec::new();
    for l in &logins {
        let line = known_hosts_line(&l.to, &l.host_key);
        if !known_hosts.contains(&line) {
            known_hosts.push(line);
        }
    }
    if !logins.is_empty() {
        notes.extend(old_client());
    }
    let io_err = |source| Error::Io {
        path: sock.into(),
        source,
    };
    let listener = UnixListener::bind(sock).map_err(io_err)?;
    // The agent is another account, so the mode cannot name it; `serve` asks
    // the kernel who is calling.
    std::fs::set_permissions(sock, std::fs::Permissions::from_mode(0o666)).map_err(io_err)?;
    let agent = Arc::new(Agent { ctx, logins });
    std::thread::spawn(move || serve(&agent, &listener));
    Ok(Started {
        env: vec![("SSH_AUTH_SOCK".into(), sock.display().to_string())],
        notes,
        known_hosts,
    })
}

fn logins(ctx: &Shared, keys: &[(String, Bind)]) -> Result<(Vec<Login>, Vec<String>)> {
    let (mut logins, mut notes) = (Vec::new(), Vec::new());
    let mut pins = Vec::new();
    for line in &ctx.net.conf().known_hosts {
        pins.push(
            Pin::parse(line)
                .map_err(|why| Error::Message(format!("gate.conf: known_host = {line}: {why}")))?,
        );
    }
    let built_in: Vec<Pin> = known::HOST_KEYS
        .iter()
        .filter_map(|l| Pin::parse(l).ok())
        .collect();
    for (var, bind) in keys {
        // Read once now for the public half, and again for each signature: the
        // keyring stays the only place that holds the key.
        let public = match private(ctx, &bind.dest, var) {
            Ok(k) => k.public(),
            Err(why) => {
                let note = format!("{var} cannot be used for ssh: {why}.");
                if !notes.contains(&note) {
                    notes.push(note);
                }
                continue;
            }
        };
        let find = |pins: &[Pin]| -> Vec<(Dest, Vec<u8>)> {
            pins.iter()
                .flat_map(|p| p.names(&bind.dest).map(|to| (to, p.key.clone())))
                .collect()
        };
        // Lines in gate.conf replace the built-in ones for that host.
        let mut found = find(&pins);
        if found.is_empty() {
            found = find(&built_in);
        }
        found.retain(|(_, key)| Reader(key).string().is_some_and(key::can_verify));
        if found.is_empty() {
            let name = written(&bind.dest);
            notes.push(format!(
                "{var} cannot be used at {name}: no host key the gate can check is pinned for it. Add to gate.conf: \
                 known_host = {name} ssh-ed25519 AAAA... (the host's own \
                 /etc/ssh/ssh_host_ed25519_key.pub; RSA and nistp256/384 also work)."
            ));
        }
        let comment = comment(var, keys);
        for (to, host_key) in found {
            logins.push(Login {
                var: var.clone(),
                public: public.clone(),
                comment: comment.clone(),
                user: bind.user.clone(),
                to,
                host_key,
            });
        }
    }
    Ok((logins, notes))
}

fn private(ctx: &Shared, to: &Dest, var: &str) -> std::result::Result<Private, &'static str> {
    let text = ctx.ring.unlock_var(to, var).unwrap_or_default();
    Private::read(&String::from_utf8_lossy(text))
}

fn comment(var: &str, keys: &[(String, Bind)]) -> String {
    let places: Vec<String> = keys
        .iter()
        .filter(|(v, _)| v == var)
        .map(|(_, b)| match &b.user {
            Some(u) => format!("{u}@{}", written(&b.dest)),
            None => written(&b.dest),
        })
        .collect();
    format!(
        "{var} (vaulted-agent: only for {}, by OpenSSH 8.9 or newer, not forwarded)",
        places.join(", ")
    )
}

/// A note when the machine's `ssh` cannot say which host it talks to.
fn old_client() -> Option<String> {
    let out = std::process::Command::new("ssh").arg("-V").output().ok()?;
    let text = String::from_utf8_lossy(&out.stderr);
    let version = version(&text)?;
    (version < (8, 9)).then(|| {
        format!(
            "ssh on this machine is OpenSSH {}.{}. The gate signs in only for 8.9 or newer, \
             which prove to it which host they are talking to.",
            version.0, version.1
        )
    })
}

fn version(text: &str) -> Option<(u32, u32)> {
    let mut n = text
        .split_once("OpenSSH_")?
        .1
        .split(|c: char| !c.is_ascii_digit());
    Some((n.next()?.parse().ok()?, n.next()?.parse().ok()?))
}

/// One line in the format of `known_hosts`.
struct Pin {
    names: Vec<Name>,
    key: Vec<u8>,
}

enum Name {
    Plain(Dest),
    /// No port written, which is also right for a port bound in `gate.conf`.
    AnyPort(String),
    Hashed {
        salt: Vec<u8>,
        hash: Vec<u8>,
    },
}

fn ssh_at(host: &str, port: u16) -> Dest {
    Dest {
        scheme: Scheme::Ssh,
        host: normal_host(host),
        port,
    }
}

/// How `known_hosts` names a host.
fn written(d: &Dest) -> String {
    match d.port {
        22 => d.host.clone(),
        p => format!("[{}]:{p}", d.host),
    }
}

fn known_hosts_line(to: &Dest, key: &[u8]) -> String {
    let kind = Reader(key).string().unwrap_or_default();
    format!(
        "{} {} {}",
        written(to),
        String::from_utf8_lossy(kind),
        String::from_utf8_lossy(&b64(key))
    )
}

impl Pin {
    fn parse(line: &str) -> std::result::Result<Self, &'static str> {
        let mut f = line.split_whitespace();
        let (Some(names), Some(kind), Some(key)) = (f.next(), f.next(), f.next()) else {
            return Err("expected HOST KEYTYPE KEY");
        };
        if names.starts_with('@') {
            return Err("@cert-authority and @revoked are not supported; pin the host's own key");
        }
        let key = unb64(key.as_bytes()).ok_or("the key is not base64")?;
        if Reader(&key).string() != Some(kind.as_bytes()) {
            return Err("the key is not of the type named before it");
        }
        Ok(Self {
            names: names
                .split(',')
                .map(Name::parse)
                .collect::<Option<_>>()
                .ok_or(
                    "expected host, [host]:port, *.domain or a hashed name (|1|...) before the key",
                )?,
            key,
        })
    }

    /// The order in which `ssh` picks among the keys it knows for a host.
    fn rank(&self) -> usize {
        match Reader(&self.key).string() {
            Some(b"ssh-ed25519") => 0,
            Some(k) if k.starts_with(b"ecdsa-") => 1,
            _ => 2,
        }
    }

    /// The hosts this line names among those `bind` covers.
    fn names<'a>(&'a self, bind: &'a Dest) -> impl Iterator<Item = Dest> + 'a {
        self.names.iter().filter_map(|n| n.within(bind))
    }
}

impl Name {
    fn parse(s: &str) -> Option<Self> {
        if let Some(hashed) = s.strip_prefix("|1|") {
            let (salt, hash) = hashed.split_once('|')?;
            return Some(Name::Hashed {
                salt: unb64(salt.as_bytes())?,
                hash: unb64(hash.as_bytes())?,
            });
        }
        let (host, port) = match s.strip_prefix('[') {
            Some(s) => {
                let (h, p) = s.split_once("]:")?;
                (h, Some(p.parse().ok()?))
            }
            None => (s, None),
        };
        let plain = host.strip_prefix("*.").unwrap_or(host);
        if plain.is_empty() || plain.contains(['*', '?', '!', '|', '[', ']']) {
            return None;
        }
        Some(match port {
            Some(p) => Name::Plain(ssh_at(host, p)),
            None => Name::AnyPort(host.into()),
        })
    }

    fn within(&self, bind: &Dest) -> Option<Dest> {
        let name = match self {
            Name::Plain(d) => d.clone(),
            Name::AnyPort(h) => ssh_at(h, bind.port),
            Name::Hashed { salt, hash } => {
                use ring::hmac;
                let salt = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, salt);
                return [&written(bind), &bind.host]
                    .iter()
                    .any(|n| hmac::verify(&salt, n.as_bytes(), hash).is_ok())
                    .then(|| bind.clone());
            }
        };
        if name.covers(bind) {
            Some(bind.clone())
        } else {
            bind.covers(&name).then_some(name)
        }
    }
}

/// Make the account's `ssh` trust the pinned hosts, so that a first connection
/// does not stop to ask. Runs in the launcher, as the agent's account: ssh has
/// no variable for this, and `scp`, `rsync` or Ansible would not see an option
/// given to git alone. Adds only what is missing.
///
/// Returns the hosts for which the file also holds a key that `ssh` will prefer
/// and the gate has not pinned. `ssh` learns such keys by itself over time, and
/// from then on the gate refuses it.
pub fn trust(home: &Path, lines: &[String]) -> io::Result<Vec<String>> {
    let dir = home.join(".ssh");
    let file = dir.join("known_hosts");
    let old = match std::fs::read(&file) {
        Ok(t) => String::from_utf8_lossy(&t).into_owned(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e),
    };
    let have: Vec<Pin> = old.lines().filter_map(|l| Pin::parse(l).ok()).collect();
    let pins: Vec<(Dest, Pin)> = lines
        .iter()
        .filter_map(|l| {
            let pin = Pin::parse(l).ok()?;
            let to = match pin.names.first()? {
                Name::Plain(d) => d.clone(),
                Name::AnyPort(h) => ssh_at(h, 22),
                Name::Hashed { .. } => return None,
            };
            Some((to, pin))
        })
        .collect();
    let mut add = String::new();
    let mut unpinned = Vec::new();
    for (to, pin) in &pins {
        let known = || have.iter().filter(|p| p.names(to).any(|d| d == *to));
        if !known().any(|p| p.key == pin.key) {
            add.push_str(&known_hosts_line(to, &pin.key));
            add.push('\n');
        }
        let ours = pins.iter().filter(|(d, _)| d == to);
        let best = ours.map(|(_, p)| p.rank()).min();
        let name = written(to);
        if known().any(|k| Some(k.rank()) < best) && !unpinned.contains(&name) {
            unpinned.push(name);
        }
    }
    if add.is_empty() {
        return Ok(unpinned);
    }
    if !old.is_empty() && !old.ends_with('\n') {
        add.insert(0, '\n');
    }
    if !dir.is_dir() {
        std::fs::create_dir(&dir)?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    }
    std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(&file)?
        .write_all(add.as_bytes())?;
    Ok(unpinned)
}

fn serve(agent: &Arc<Agent>, listener: &UnixListener) {
    loop {
        let Ok((stream, _)) = listener.accept() else {
            // Out of file descriptors, most likely. Let some close.
            std::thread::sleep(Duration::from_millis(100));
            continue;
        };
        if peer_uid(&stream) != Some(agent.ctx.agent_uid) {
            continue;
        }
        let agent = agent.clone();
        // Without a thread to spare the connection is dropped, and ssh says so.
        let _ = std::thread::Builder::new().spawn(move || talk(&agent, stream));
    }
}

#[cfg(target_os = "linux")]
fn peer_uid(s: &UnixStream) -> Option<u32> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `cred` and `len` outlive the call and `len` is the size of `cred`.
    let ok = unsafe {
        libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast(),
            &mut len,
        )
    };
    (ok == 0).then_some(cred.uid)
}

#[cfg(not(target_os = "linux"))]
fn peer_uid(s: &UnixStream) -> Option<u32> {
    let (mut uid, mut gid) = (u32::MAX, u32::MAX);
    // SAFETY: both pointers are to locals that outlive the call.
    let ok = unsafe { libc::getpeereid(s.as_raw_fd(), &mut uid, &mut gid) };
    (ok == 0).then_some(uid)
}

const FAILURE: u8 = 5;
const SUCCESS: u8 = 6;
const LIST: u8 = 11;
const LIST_ANSWER: u8 = 12;
const SIGN: u8 = 13;
const SIGN_ANSWER: u8 = 14;
const EXTENSION: u8 = 27;

/// Real requests are a few kilobytes.
const LONGEST: usize = 64 * 1024;

/// What is known about the far end of one connection to the agent socket. It
/// is settled once; a second claim makes the connection useless.
enum Far {
    /// Nothing said yet, or a client too old to say.
    Unknown,
    /// The host holding this key has signed this session.
    Host { session: Vec<u8>, host_key: Vec<u8> },
    /// Not one of ours, or not proved.
    Other,
    /// The requests come from another machine, through a forwarded agent.
    Forwarded,
}

fn talk(agent: &Agent, mut s: UnixStream) {
    let mut far = Far::Unknown;
    loop {
        let mut len = [0u8; 4];
        if s.read_exact(&mut len).is_err() {
            return;
        }
        let len = u32::from_be_bytes(len) as usize;
        if len == 0 || len > LONGEST {
            return;
        }
        let mut msg = vec![0; len];
        if s.read_exact(&mut msg).is_err() {
            return;
        }
        let answer = agent.answer(&mut far, &msg).unwrap_or(vec![FAILURE]);
        let mut out = Vec::new();
        put(&mut out, &answer);
        if s.write_all(&out).is_err() {
            return;
        }
    }
}

impl Agent {
    /// The answer to one message, or `None` for a refusal. Everything but the
    /// three requests below (adding keys, removing them, locking) is refused.
    fn answer(&self, far: &mut Far, msg: &[u8]) -> Option<Vec<u8>> {
        let mut r = Reader(msg);
        match r.u8()? {
            LIST if r.done() => Some(self.list(far)),
            SIGN => self.sign(far, r),
            EXTENSION if r.string()? == b"session-bind@openssh.com" => {
                *far = match far {
                    Far::Unknown => self.bind(&mut r).unwrap_or(Far::Other),
                    Far::Forwarded => Far::Forwarded,
                    _ => Far::Other,
                };
                matches!(far, Far::Host { .. }).then(|| vec![SUCCESS])
            }
            _ => None,
        }
    }

    fn bind(&self, r: &mut Reader) -> Option<Far> {
        let (host_key, session, signature) = (r.string()?, r.string()?, r.string()?);
        let forwarded = r.u8()?;
        if !r.done() {
            return None;
        }
        if forwarded != 0 {
            return Some(Far::Forwarded);
        }
        // An identifier is a hash; a host key signs other, longer things too.
        let ours = matches!(session.len(), 20 | 32 | 48 | 64)
            && self.logins.iter().any(|l| l.host_key == host_key)
            && key::verify(host_key, session, signature);
        ours.then(|| Far::Host {
            session: session.to_vec(),
            host_key: host_key.to_vec(),
        })
    }

    /// Public keys and comments. At a known host only the keys for it, because
    /// servers give up after a few wrong ones. Elsewhere all of them, so that
    /// `ssh` can print the comment that says why it was refused.
    fn list(&self, far: &Far) -> Vec<u8> {
        let mut seen: Vec<&[u8]> = Vec::new();
        let mut body = Vec::new();
        for l in &self.logins {
            let show = match far {
                Far::Unknown | Far::Other => true,
                Far::Host { host_key, .. } => l.host_key == *host_key,
                Far::Forwarded => false,
            };
            if show && !seen.contains(&l.public.as_slice()) {
                seen.push(&l.public);
                put(&mut body, &l.public);
                put(&mut body, l.comment.as_bytes());
            }
        }
        let mut out = vec![LIST_ANSWER];
        out.extend_from_slice(&(seen.len() as u32).to_be_bytes());
        out.extend(body);
        out
    }

    fn sign(&self, far: &Far, mut r: Reader) -> Option<Vec<u8>> {
        let Far::Host { session, host_key } = far else {
            return None;
        };
        let (public, data, flags) = (r.string()?, r.string()?, r.u32()?);
        if !r.done() {
            return None;
        }
        let ask = Request::parse(data)?;
        if ask.session != session
            || ask.public != public
            || ask.host_key.is_some_and(|k| k != host_key)
        {
            return None;
        }
        let login = self.logins.iter().find(|l| {
            l.public == public
                && l.host_key == *host_key
                && l.user.as_ref().is_none_or(|u| u.as_bytes() == ask.user)
        })?;
        let key = private(&self.ctx, &login.to, &login.var).ok()?;
        if key.algorithm(flags)?.as_bytes() != ask.algorithm {
            return None;
        }
        let mut out = vec![SIGN_ANSWER];
        put(&mut out, &key.sign(flags, data)?);
        Some(out)
    }
}

/// What a client signs to log in with a key (RFC 4252, section 7).
struct Request<'a> {
    session: &'a [u8],
    user: &'a [u8],
    algorithm: &'a [u8],
    public: &'a [u8],
    /// Only in OpenSSH's variant, which repeats the server's host key.
    host_key: Option<&'a [u8]>,
}

impl<'a> Request<'a> {
    /// `None` unless `data` is such a request from its first byte to its last.
    fn parse(data: &'a [u8]) -> Option<Self> {
        const USERAUTH_REQUEST: u8 = 50;
        let mut r = Reader(data);
        let session = r.string()?;
        if r.u8()? != USERAUTH_REQUEST {
            return None;
        }
        let (user, service, method) = (r.string()?, r.string()?, r.string()?);
        let repeats_host = match method {
            b"publickey" => false,
            b"publickey-hostbound-v00@openssh.com" => true,
            _ => return None,
        };
        if service != b"ssh-connection" || r.u8()? != 1 {
            return None;
        }
        let (algorithm, public) = (r.string()?, r.string()?);
        let host_key = if repeats_host {
            Some(r.string()?)
        } else {
            None
        };
        r.done().then_some(Self {
            session,
            user,
            algorithm,
            public,
            host_key,
        })
    }
}

#[cfg(test)]
mod tests;
