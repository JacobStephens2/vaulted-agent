//! What the MySQL and Redis listeners share: reaching the server safely, and
//! carrying bytes both ways once the login is done.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::Duration;

use super::core::Dest;
use super::net::{self, Net, Proof};
use super::scrub::Patterns;
use super::{conf, Ctx};

/// How long either side may take over one step of a login.
pub const LOGIN: Duration = Duration::from_secs(30);
/// Read size, and how much may wait for a slow reader before its source is
/// left alone.
const READ: usize = 64 * 1024;
const ROOM: usize = 256 * 1024;

/// Run `each` on a thread of its own for every connection from account `uid`.
/// Any other account is turned away before the gate does anything for it, such
/// as connecting to the server.
pub fn accept(listener: TcpListener, uid: u32, each: impl Fn(TcpStream) + Send + Sync + 'static) {
    let each = Arc::new(each);
    for s in listener.incoming() {
        let Ok(s) = s else {
            // Out of descriptors, most likely. Let some close.
            std::thread::sleep(Duration::from_millis(50));
            continue;
        };
        if !net::is_from(&s, uid) {
            continue;
        }
        let _ = s.set_nodelay(true);
        let _ = s.set_read_timeout(Some(LOGIN));
        let _ = s.set_write_timeout(Some(LOGIN));
        let each = each.clone();
        let _ = std::thread::Builder::new().spawn(move || each(s));
    }
}

/// A connection to either side.
pub enum Link {
    Plain(TcpStream),
    Tls(Box<(rustls::Connection, TcpStream)>),
}

/// Does the way to `host` stay inside this machine?
pub fn is_here(net: &Net, host: &str) -> bool {
    match net.conf().resolve.get(host) {
        Some(ip) => ip.is_loopback(),
        None => conf::is_loopback(host),
    }
}

/// What the options of the URL say about TLS: `Some(true)` for any form of
/// "on", `Some(false)` for "off", `None` when they leave it to the gate. The
/// gate knows no unverified TLS, so `require` and `verify-full` are the same.
pub fn tls_option(query: &str) -> Option<bool> {
    query.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        match k.to_ascii_lowercase().as_str() {
            "ssl" | "sslmode" | "ssl-mode" | "ssl_mode" | "usessl" | "tls" => {}
            _ => return None,
        }
        match v.to_ascii_lowercase().as_str() {
            "disable" | "disabled" | "false" | "off" | "no" | "0" => Some(false),
            "prefer" | "preferred" | "allow" => None,
            _ => Some(true),
        }
    })
}

/// Open the TCP connection. Nothing is sent on it.
pub fn dial(ctx: &Ctx, dest: &Dest) -> Result<TcpStream, String> {
    let s = ctx
        .net
        .tcp(&dest.host, dest.port)
        .map_err(|e| format!("cannot reach {}:{}: {e}", dest.host, dest.port))?;
    let _ = s.set_read_timeout(Some(LOGIN));
    let _ = s.set_write_timeout(Some(LOGIN));
    Ok(s)
}

/// Turn `s` into a connection a key may use: TLS to a server that proved its
/// name. With `or_ours`, one on this machine that is not the agent's will do.
pub fn secured(ctx: &Ctx, dest: &Dest, s: TcpStream, or_ours: bool) -> Result<Link, String> {
    let at = format!("{}:{}", dest.host, dest.port);
    // A server that speaks no TLS may just wait for more. Say so while the
    // agent's client is still there to hear it.
    let _ = s.set_read_timeout(Some(Duration::from_secs(8)));
    let (t, proof) = ctx.net.tls_judged(&dest.host, s).map_err(|e| {
        let e = match e.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => "no answer in time".into(),
            _ => e.to_string(),
        };
        format!(
            "{at} did not answer in TLS ({e}), and it gets no password without. Turn TLS on at \
             the server, or name its TLS port"
        )
    })?;
    let (conn, s) = t.into_parts();
    let _ = s.set_read_timeout(Some(LOGIN));
    let why = match proof {
        Proof::Name => return Ok(Link::Tls(Box::new((conn.into(), s)))),
        Proof::Chain => "its certificate is for another name".to_string(),
        Proof::Nothing(why) => format!(
            "its certificate is not trusted: {why}. If it comes from a CA of your own, name that \
             in gate.conf: ca = /path/to/ca.pem"
        ),
    };
    if or_ours && ours(ctx, dest, &s).is_ok() {
        return Ok(Link::Tls(Box::new((conn.into(), s))));
    }
    Err(format!("{at} gets no password, because {why}"))
}

/// The other way: unencrypted, on this machine only.
pub fn plain(ctx: &Ctx, dest: &Dest, s: TcpStream) -> Result<Link, String> {
    ours(ctx, dest, &s).map(|()| Link::Plain(s))
}

/// Is this server on this machine and not the agent's? Its address does not
/// say: while the real server is down, the agent could listen on its port and
/// be sent the password. So the account at the other end has to be known.
fn ours(ctx: &Ctx, dest: &Dest, s: &TcpStream) -> Result<(), String> {
    let at = format!("{}:{}", dest.host, dest.port);
    if !is_here(&ctx.net, &dest.host) {
        return Err(format!(
            "a password for {at} goes over verified TLS only; turn TLS on at the server"
        ));
    }
    // It has no owner until the server picks the connection up.
    let mut wait = Duration::from_millis(1);
    let owner = loop {
        let owner = ctx.net.local_owner(&dest.host, s);
        if owner.is_some() || !cfg!(target_os = "linux") || wait > Duration::from_secs(2) {
            break owner;
        }
        std::thread::sleep(wait);
        wait *= 2;
    };
    match owner {
        Some(uid) if uid != ctx.agent_uid => Ok(()),
        Some(_) => Err(format!(
            "the program listening at {at} runs under the agent's own account, so it gets no \
             password. Run the server under another account, or give it TLS"
        )),
        None => Err(format!(
            "cannot tell which account runs the server at {at}, so it gets no password \
             unencrypted. Give the server TLS and turn it on in the binding"
        )),
    }
}

impl Read for Link {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        let (conn, sock) = match self {
            Link::Plain(s) => return s.read(b),
            Link::Tls(t) => (&mut t.0, &mut t.1),
        };
        loop {
            match conn.reader().read(b) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                r => return r,
            }
            let n = conn.read_tls(sock)?;
            conn.process_new_packets().map_err(io::Error::other)?;
            if n == 0 {
                return Ok(0);
            }
        }
    }
}

impl Write for Link {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        match self {
            Link::Plain(s) => s.write(b),
            Link::Tls(t) => {
                let n = t.0.writer().write(b)?;
                self.flush()?;
                Ok(n)
            }
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        if let Link::Tls(t) = self {
            while t.0.wants_write() {
                t.0.write_tls(&mut t.1)?;
            }
        }
        Ok(())
    }
}

/// The agent's client insists on TLS.
pub fn tls_for_agent(ctx: &Ctx, mut s: TcpStream) -> io::Result<Link> {
    let mut c = rustls::ServerConnection::new(ctx.local_tls.clone()).map_err(io::Error::other)?;
    while c.is_handshaking() {
        c.complete_io(&mut s)?;
    }
    Ok(Link::Tls(Box::new((c.into(), s))))
}

/// What one round of reading brought.
enum Got {
    /// All there is for now.
    Some,
    /// There may be more that `poll` will not report.
    More,
    End,
}

impl Link {
    pub fn is_tls(&self) -> bool {
        matches!(self, Link::Tls(_))
    }

    fn sock(&self) -> &TcpStream {
        match self {
            Link::Plain(s) => s,
            Link::Tls(t) => &t.1,
        }
    }

    fn wants_write(&self) -> bool {
        match self {
            Link::Plain(_) => false,
            Link::Tls(t) => t.0.wants_write(),
        }
    }

    fn pull(&mut self, scratch: &mut [u8], into: &mut Vec<u8>) -> io::Result<Got> {
        let (conn, sock) = match self {
            Link::Plain(s) => return pull(s, scratch, into),
            Link::Tls(t) => (&mut t.0, &mut t.1),
        };
        let mut n = 0;
        loop {
            match conn.reader().read(scratch) {
                Ok(0) => return Ok(Got::End),
                Ok(got) => {
                    into.extend_from_slice(&scratch[..got]);
                    n += got;
                    if n >= READ {
                        return Ok(Got::More);
                    }
                    continue;
                }
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(Got::End),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
            match conn.read_tls(sock) {
                Ok(0) => return Ok(Got::End),
                Ok(_) => {
                    conn.process_new_packets().map_err(io::Error::other)?;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(Got::Some),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }

    fn push(&mut self, q: &mut Queue) -> io::Result<()> {
        let (conn, sock) = match self {
            Link::Plain(s) => return push(s, q),
            Link::Tls(t) => (&mut t.0, &mut t.1),
        };
        loop {
            while conn.wants_write() {
                match conn.write_tls(sock) {
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(e),
                }
            }
            if q.is_empty() {
                return Ok(());
            }
            let n = conn.writer().write(q.rest())?;
            q.skip(n);
        }
    }

    fn close_write(&mut self) {
        if let Link::Tls(t) = self {
            t.0.send_close_notify();
            let _ = t.0.write_tls(&mut t.1);
        }
        let _ = self.sock().shutdown(Shutdown::Write);
    }
}

fn pull(mut s: &TcpStream, scratch: &mut [u8], into: &mut Vec<u8>) -> io::Result<Got> {
    match s.read(scratch) {
        Ok(0) => Ok(Got::End),
        Ok(n) => {
            into.extend_from_slice(&scratch[..n]);
            Ok(Got::Some)
        }
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) =>
        {
            Ok(Got::Some)
        }
        Err(e) => Err(e),
    }
}

fn push(mut s: &TcpStream, q: &mut Queue) -> io::Result<()> {
    while !q.is_empty() {
        match s.write(q.rest()) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => q.skip(n),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Bytes on their way out.
#[derive(Default)]
struct Queue {
    buf: Vec<u8>,
    at: usize,
}

impl Queue {
    fn rest(&self) -> &[u8] {
        &self.buf[self.at..]
    }
    fn is_empty(&self) -> bool {
        self.at == self.buf.len()
    }
    fn full(&self) -> bool {
        self.buf.len() - self.at >= ROOM
    }
    fn skip(&mut self, n: usize) {
        self.at += n;
        if self.is_empty() {
            self.buf.clear();
            self.at = 0;
        } else if self.at >= ROOM {
            self.buf.drain(..self.at);
            self.at = 0;
        }
    }
}

/// A protocol's view of the bytes. Each call takes what it can from the front
/// of `from`, leaves the rest for next time, and adds what may leave to `to`.
pub trait Filter {
    /// Agent to server.
    fn up(&mut self, from: &mut Vec<u8>, to: &mut Vec<u8>) -> io::Result<()>;
    /// Server to agent: this is where keys are masked.
    fn down(&mut self, from: &mut Vec<u8>, to: &mut Vec<u8>) -> io::Result<()>;
    /// The filter wants the connection to itself for a while.
    fn paused(&self) -> bool {
        false
    }
    /// Bytes are held back although the message they belong to may be over.
    fn holding(&self) -> bool {
        false
    }
    /// Nothing more came for a moment, or ever: let go of them.
    fn settle(&mut self, _to: &mut Vec<u8>) {}
}

/// Carry bytes until the server hangs up (`None`) or the filter pauses, which
/// gives back what the agent sent beyond that point. `first` is what the agent
/// has sent already.
///
/// One thread serves both directions, because a TLS connection cannot be split.
pub fn relay(
    agent: &mut Link,
    up: &mut Link,
    f: &mut dyn Filter,
    first: Vec<u8>,
) -> io::Result<Option<Vec<u8>>> {
    agent.sock().set_nonblocking(true)?;
    up.sock().set_nonblocking(true)?;
    let end = carry(agent, up, f, first)?;
    agent.sock().set_nonblocking(false)?;
    up.sock().set_nonblocking(false)?;
    Ok(end)
}

fn carry(
    agent: &mut Link,
    up: &mut Link,
    f: &mut dyn Filter,
    mut from_agent: Vec<u8>,
) -> io::Result<Option<Vec<u8>>> {
    let mut scratch = vec![0u8; READ];
    let mut from_up = Vec::new();
    let (mut to_agent, mut to_up) = (Queue::default(), Queue::default());
    let (mut agent_open, mut told_up, mut up_open) = (true, false, true);
    // TLS may already hold decrypted bytes that `poll` knows nothing about.
    let (mut more, mut agent_more) = (true, true);
    loop {
        if !from_agent.is_empty() && !to_up.full() {
            f.up(&mut from_agent, &mut to_up.buf)?;
        }
        if up_open {
            up.push(&mut to_up)?;
        }
        agent.push(&mut to_agent)?;
        let told = to_agent.is_empty() && !agent.wants_write();
        if !up_open && told {
            agent.close_write();
            return Ok(None);
        }
        let sent = to_up.is_empty() && !up.wants_write();
        if f.paused() && sent && told {
            return Ok(Some(from_agent));
        }
        if !agent_open && !told_up && sent {
            told_up = true;
            up.close_write();
        }

        let want = |r: bool, w: bool| {
            (if r { libc::POLLIN } else { 0 }) | (if w { libc::POLLOUT } else { 0 })
        };
        let read_up = up_open && !to_agent.full();
        let read_agent = agent_open && !f.paused() && !to_up.full();
        let mut fds = [
            poll_fd(agent.sock(), want(read_agent, !told)),
            poll_fd(up.sock(), want(read_up, up_open && !sent)),
        ];
        let wait = if more && read_up || agent_more && read_agent {
            0
        } else if f.holding() {
            20
        } else {
            -1
        };
        // SAFETY: `fds` is a local array of the length given.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, wait) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        let [a, u] = fds.map(|p| p.revents);
        if n == 0 && wait > 0 {
            f.settle(&mut to_agent.buf);
        }
        if read_agent && (agent_more || a & libc::POLLIN != 0) {
            let got = agent.pull(&mut scratch, &mut from_agent)?;
            agent_more = matches!(got, Got::More);
            agent_open = !matches!(got, Got::End);
        } else if a & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            return Ok(None);
        }
        if read_up && (more || u & !libc::POLLOUT != 0) {
            let got = up.pull(&mut scratch, &mut from_up)?;
            more = matches!(got, Got::More);
            f.down(&mut from_up, &mut to_agent.buf)?;
            if let Got::End = got {
                up_open = false;
                f.settle(&mut to_agent.buf);
            }
        }
    }
}

/// `poll` ignores a negative descriptor, but reports hang-ups on any other,
/// asked for or not, which would spin.
fn poll_fd(s: &TcpStream, events: libc::c_short) -> libc::pollfd {
    libc::pollfd {
        fd: if events == 0 { -1 } else { s.as_raw_fd() },
        events,
        revents: 0,
    }
}

/// How far the end of an incomplete unit stays behind. Far more than the
/// longest run of characters `scrub` looks for, and always the same: if it
/// depended on whether the last bytes could begin a key, an agent could try
/// one character after the other and watch how much comes back.
const LAG: usize = 1024;

/// Masks keys one unit at a time, a unit being a run of bytes within which a
/// key could stand: a packet's payload, a string. A unit that is complete
/// leaves completely, so no reply waits for bytes that never come. The end of
/// an incomplete one can wait, because so does the client.
pub struct Masker<'p> {
    patterns: &'p Patterns,
    /// Masks the forms in which this server keeps passwords (`stored`).
    pub stored: fn(&mut [u8]),
    /// Of a unit that comes in several parts, the end as it came: what is held
    /// back, and before that as much again that has left already, so that a
    /// match reaching into the rest is still seen.
    end: Vec<u8>,
    held: usize,
    open: bool,
}

impl<'p> Masker<'p> {
    pub fn new(patterns: &'p Patterns) -> Self {
        Self {
            patterns,
            stored: |_| {},
            end: Vec::new(),
            held: 0,
            open: false,
        }
    }

    pub fn is_open(&self) -> bool {
        self.open
    }

    fn mask(&self, b: &mut [u8]) {
        self.patterns.mask_all(b);
        (self.stored)(b);
    }

    /// The next bytes of a unit. `ends` says they are its last.
    pub fn unit(&mut self, part: &mut [u8], ends: bool, to: &mut Vec<u8>) {
        if ends && !self.open {
            self.mask(part);
            to.extend_from_slice(part);
            return;
        }
        let mut b = std::mem::take(&mut self.end);
        let gone = b.len() - self.held;
        b.extend_from_slice(part);
        let upto = if ends {
            b.len()
        } else {
            gone.max(b.len().saturating_sub(LAG))
        };
        if !ends {
            self.end = b[upto.saturating_sub(LAG)..].to_vec();
        }
        self.held = b.len() - upto;
        self.open = !ends;
        self.mask(&mut b);
        to.extend_from_slice(&b[gone..upto]);
    }
}

#[cfg(test)]
pub mod tests {
    use super::super::conf::{split_url, GateConf};
    use super::super::core::Keyring;
    use super::super::plan::Local;
    use super::super::Shared;
    use super::*;

    pub const KEY: &str = "R3al-Database-Passw0rd-9fQ2zR7Lm4";
    pub const STAND_IN: &str = "va0123456789abcdef0123456789abcdef";

    /// A session with one binding, `url` (with a password or for `KEY`), whose
    /// agent runs as `agent_uid`.
    pub fn session(url: &str, agent_uid: u32) -> (Shared, Local) {
        let (ctx, mut all) = session_of(&[url], "", agent_uid);
        (ctx, all.remove(0))
    }

    /// The same with several, `DB` (for `STAND_IN`), `DB1` and so on, and with
    /// this `gate.conf`.
    pub fn session_of(urls: &[&str], conf: &str, agent_uid: u32) -> (Shared, Vec<Local>) {
        let mut ring = Keyring::new();
        let mut all = Vec::new();
        for (i, url) in urls.iter().enumerate() {
            let (bind, key) = split_url(url).unwrap();
            let (var, stand_in) = match i {
                0 => ("DB".into(), STAND_IN.into()),
                _ => (format!("DB{i}"), format!("va{i:032x}")),
            };
            ring.add(
                &var,
                stand_in.clone().into(),
                key.unwrap_or(KEY.into()).into(),
                vec![bind.dest.clone()],
                bind.slots.clone(),
            );
            all.push(Local {
                var,
                bind,
                stand_in,
                was_url: None,
            });
        }
        let ctx = Ctx {
            patterns: ring.scrubber(),
            ring,
            net: Net::new(GateConf::parse(conf).unwrap()).unwrap(),
            local_tls: super::super::http::Ca::new()
                .unwrap()
                .local_config()
                .unwrap(),
            agent_uid,
        };
        (Arc::new(ctx), all)
    }

    pub fn me() -> u32 {
        // SAFETY: no arguments, cannot fail.
        unsafe { libc::geteuid() }
    }

    #[test]
    fn tls_options_of_every_dialect() {
        for (q, want) in [
            ("", None),
            ("charset=utf8", None),
            ("ssl-mode=PREFERRED", None),
            ("ssl-mode=DISABLED", Some(false)),
            ("tls=false", Some(false)),
            ("a=b&sslmode=verify-full", Some(true)),
            ("tls=skip-verify", Some(true)),
            ("ssl=true", Some(true)),
        ] {
            assert_eq!(tls_option(q), want, "{q}");
        }
    }

    #[test]
    fn an_unencrypted_server_must_be_here_and_not_the_agents() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let url = format!("redis://127.0.0.1:{port}");
        let try_as = |url: &str, agent: u32| {
            let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
            let _picked_up = l.accept().unwrap();
            let (ctx, b) = session(url, agent);
            plain(&ctx, &b.bind.dest, s).map(|_| ())
        };
        let e = try_as(&url, me()).unwrap_err();
        assert!(e.contains("account"), "{e}");
        assert_eq!(try_as(&url, me() + 1).is_ok(), cfg!(target_os = "linux"));
        let e = try_as("redis://cache.example", me() + 1).unwrap_err();
        assert!(e.contains("verified TLS only"), "{e}");
    }

    #[test]
    fn a_complete_unit_leaves_at_once() {
        let (ctx, _) = session("redis://127.0.0.1", 1);
        let mut m = Masker::new(&ctx.patterns);
        let mut out = Vec::new();
        m.unit(&mut KEY.as_bytes()[..5].to_vec(), true, &mut out);
        assert_eq!(out, &KEY.as_bytes()[..5]);
    }

    #[test]
    fn a_unit_in_parts_is_masked_the_same_and_held_back_by_length_alone() {
        let (ctx, _) = session("redis://127.0.0.1", 1);
        let text = |key: &str| {
            let mut t = "x".repeat(900);
            for _ in 0..70 {
                t.push_str(key);
                t.push_str(" and so on ");
            }
            t.into_bytes()
        };
        let (with, without) = (text(KEY), text(&KEY.to_lowercase()));
        let mut whole = with.clone();
        ctx.patterns.mask_all(&mut whole);
        assert_ne!(whole, with);
        for size in [1, 7, 500, 1023, 1024, 1025, 3000] {
            let run = |text: &[u8]| {
                let mut m = Masker::new(&ctx.patterns);
                let (mut out, mut sizes) = (Vec::new(), Vec::new());
                let parts = text.chunks(size).count();
                for (i, c) in text.chunks(size).enumerate() {
                    m.unit(&mut c.to_vec(), i + 1 == parts, &mut out);
                    sizes.push(out.len());
                }
                (out, sizes)
            };
            let (got, sizes) = run(&with);
            assert!(got == whole, "parts of {size}");
            assert_eq!(sizes, run(&without).1);
        }
    }
}
