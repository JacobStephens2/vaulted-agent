//! MySQL and MariaDB on a loopback port.
//!
//! The server speaks first in this protocol, and its greeting names the thread
//! a client must name to cancel a query. So the gate connects to the server at
//! once and shows the agent that greeting, with a challenge of its own in it.
//! It sends the server nothing until the agent has answered that challenge
//! with the stand-in. Then it logs in with the key, and from there on carries
//! packets.
//!
//! Both sides must have agreed on the same options, or they would read the
//! packets that follow differently. So the agent is offered what the server
//! offers, less what the gate cannot carry ([`CARRIED`]), and the server is
//! told what the agent chose.
//!
//! The server decides how an account logs in, and so what it gets to see:
//!
//! | login                   | shows the server     | used                      |
//! |-------------------------|----------------------|---------------------------|
//! | `mysql_native_password` | a proof              | always                    |
//! | `caching_sha2_password` | a proof, and the key | the proof always, the key |
//! |                         | if it asks           | in trusted TLS            |
//! | `sha256_password`       | the key              | in trusted TLS            |
//! | `mysql_clear_password`  | the key, to pass on  | in trusted TLS, and only  |
//! |                         | (to LDAP, PAM, ...)  | with                      |
//! |                         |                      | `require_auth=password`   |
//!
//! Trusted is a certificate for the right name, or a server on this machine that
//! is known not to run as the agent.
//!
//! An account may be allowed to read `mysql.user`, where the password stands in
//! a form that gives a short one away. Every such form is masked ([`stored`]),
//! but SQL can turn a text around first, so such an account gets no connection
//! if its password is short ([`grants`]).

use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};

use ring::digest;

use super::conf;
use super::grants::{self, Rights};
use super::plan::{refusal, Local};
use super::relay::{self, Filter, Link, Masker};
use super::scrub::{secret_part, Patterns, BYTES};
use super::stored;
use super::{Ctx, Shared};

const LONG_PASSWORD: u32 = 1;
const CONNECT_WITH_DB: u32 = 1 << 3;
const PROTOCOL_41: u32 = 1 << 9;
const SSL: u32 = 1 << 11;
const SECURE_CONNECTION: u32 = 1 << 15;
const PLUGIN_AUTH: u32 = 1 << 19;
const CONNECT_ATTRS: u32 = 1 << 20;
const LENENC_AUTH: u32 = 1 << 21;

/// Options that pass between the two sides: bits 0 to 25 and 27 (query
/// attributes). Not among them are TLS, which each side has or has not; both kinds of
/// compression, which would hide a key in a reply; and logins with several
/// factors. An option newer than this list is not offered.
const CARRIED: u32 = (((1 << 26) - 1) | (1 << 27)) & !(1 << 5) & !SSL;
/// The same for MariaDB's own options (progress, bulk statements, metadata).
/// Not bit 1, which puts several commands in one packet: the gate would look at
/// the first only.
const MARIADB_CARRIED: u32 = 0x3d;

/// Most a packet may be before the login is done.
const LOGIN_PACKET: usize = 256 * 1024;
const CHALLENGE: usize = 20;

const NATIVE: &str = "mysql_native_password";
const SHA2: &str = "caching_sha2_password";

/// Serve one binding on its loopback port until the process ends.
pub fn serve(ctx: Shared, listener: TcpListener, local: Local) {
    relay::accept(listener, ctx.agent_uid, handler(ctx, local));
}

fn handler(ctx: Shared, local: Local) -> impl Fn(TcpStream) + Send + Sync + 'static {
    let dest = &local.bind.dest;
    let mut patterns = ctx.ring.scrubber_for(dest);
    let key = ctx.ring.unlock(dest, local.stand_in.as_bytes());
    if let Some(form) = key.and_then(unsalted) {
        patterns = patterns.and(&Patterns::new(std::iter::once(form.as_bytes())));
    }
    move |s| {
        if waits(&s).unwrap_or(false) {
            let _ = session(&ctx, &patterns, &local, s);
        }
    }
}

/// What `mysql_native_password` stores, without its star. Not for a short
/// password, where a mask of just this would answer guesses.
fn unsalted(key: &[u8]) -> Option<String> {
    let long = secret_part(key).len() >= BYTES;
    let hash = long.then(|| sha1(&[&sha1(&[key])]))?;
    Some(hash.iter().map(|c| format!("{c:02X}")).collect())
}

/// Is the client there, waiting for the greeting? Once it has hung up nobody can
/// tell its account, and it must not make the gate connect to the server.
fn waits(s: &TcpStream) -> io::Result<bool> {
    s.set_nonblocking(true)?;
    let quiet = matches!(s.peek(&mut [0]), Err(e) if e.kind() == io::ErrorKind::WouldBlock);
    s.set_nonblocking(false)?;
    Ok(quiet)
}

/// Packets of a login: numbered, and small.
struct Chan<S> {
    s: S,
    seq: u8,
}

impl<S: Read + Write> Chan<S> {
    fn read(&mut self) -> io::Result<Vec<u8>> {
        let mut head = [0u8; 4];
        self.s.read_exact(&mut head)?;
        let len = u32::from_le_bytes([head[0], head[1], head[2], 0]) as usize;
        if len > LOGIN_PACKET {
            return Err(io::Error::other("not a MySQL login packet"));
        }
        self.seq = head[3].wrapping_add(1);
        let mut b = vec![0u8; len];
        self.s.read_exact(&mut b)?;
        Ok(b)
    }

    fn write(&mut self, payload: &[u8]) -> io::Result<()> {
        self.write_all(&[payload])
    }

    fn write_all(&mut self, payloads: &[&[u8]]) -> io::Result<()> {
        let mut b = Vec::new();
        for p in payloads {
            b.extend_from_slice(&(p.len() as u32).to_le_bytes()[..3]);
            b.push(self.seq);
            b.extend_from_slice(p);
            self.seq = self.seq.wrapping_add(1);
        }
        self.s.write_all(&b)?;
        self.s.flush()
    }

    fn refuse(&mut self, code: u16, state: &str, text: &str) -> io::Result<()> {
        let mut b = vec![0xff];
        b.extend_from_slice(&code.to_le_bytes());
        b.push(b'#');
        b.extend_from_slice(state.as_bytes());
        b.extend_from_slice(text.as_bytes());
        self.write(&b)
    }

    /// The same before the options are agreed on, when an error has no state.
    fn fail_early(&mut self, text: &str) -> io::Result<()> {
        let code = 1105u16.to_le_bytes();
        let text = format!("vaulted-agent gate: {text}");
        self.write(&[&[0xff], &code[..], text.as_bytes()].concat())
    }

    /// An error of the gate's own.
    fn fail(&mut self, text: &str) -> io::Result<()> {
        self.refuse(1105, "HY000", &format!("vaulted-agent gate: {text}"))
    }
}

/// Why a login did not end in the server's own answer.
enum Stop {
    /// The server wants the password itself, on a connection without TLS.
    NeedsTls,
    Said(String),
}

impl From<io::Error> for Stop {
    fn from(e: io::Error) -> Self {
        Stop::Said(format!("the login at the server broke off: {e}"))
    }
}

/// A server's greeting.
struct Greeting {
    version: Vec<u8>,
    thread: [u8; 4],
    challenge: Vec<u8>,
    caps: u32,
    mariadb_caps: u32,
    charset: u8,
    status: [u8; 2],
    plugin: String,
}

/// What the agent asks for, in its first packet or to change user.
struct Ask {
    caps: u32,
    max_packet: [u8; 4],
    charset: Vec<u8>,
    mariadb_caps: u32,
    user: Vec<u8>,
    answer: Vec<u8>,
    db: Vec<u8>,
    plugin: Vec<u8>,
    /// Attributes as sent, with their length.
    attrs: Vec<u8>,
}

/// Reads fields from the front of a packet. Running out gives `None`.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, b) = (self.0.get(..n)?, self.0.get(n..)?);
        self.0 = b;
        Some(a)
    }
    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.bytes(N)?.try_into().ok()
    }
    fn byte(&mut self) -> Option<u8> {
        self.array::<1>().map(|b| b[0])
    }
    fn u16(&mut self) -> Option<u32> {
        self.array().map(|b| u32::from(u16::from_le_bytes(b)))
    }
    fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_le_bytes)
    }
    /// Up to a zero byte, or to the end where a sender left it out.
    fn text(&mut self) -> &'a [u8] {
        let n = self.0.iter().position(|&c| c == 0);
        let got = &self.0[..n.unwrap_or(self.0.len())];
        self.0 = n.map_or(&[], |n| &self.0[n + 1..]);
        got
    }
    fn lenenc(&mut self) -> Option<usize> {
        let n = match self.byte()? {
            n @ 0..=250 => u64::from(n),
            0xfc => u64::from(self.u16()?),
            0xfd => self
                .array::<3>()
                .map(|b| u64::from(u32::from_le_bytes([b[0], b[1], b[2], 0])))?,
            0xfe => u64::from_le_bytes(self.array()?),
            _ => return None,
        };
        usize::try_from(n).ok()
    }
}

impl Greeting {
    fn parse(b: &[u8]) -> Option<Self> {
        let mut f = Fields(b);
        if f.byte()? != 10 {
            return None;
        }
        let version = f.text().to_vec();
        let thread = f.array()?;
        let mut challenge = f.bytes(8)?.to_vec();
        f.byte()?;
        let low = f.u16()?;
        let charset = f.byte()?;
        let status = f.array()?;
        let caps = low | f.u16()? << 16;
        let len = f.byte()? as usize;
        f.bytes(6)?;
        let ext = f.u32()?;
        let rest = f.bytes(len.saturating_sub(8).max(13).min(f.0.len()))?;
        challenge.extend_from_slice(rest.strip_suffix(&[0]).unwrap_or(rest));
        challenge.truncate(CHALLENGE);
        let plugin = String::from_utf8_lossy(f.text()).into_owned();
        Some(Self {
            version,
            thread,
            challenge,
            caps,
            mariadb_caps: if caps & LONG_PASSWORD == 0 { ext } else { 0 },
            charset,
            status,
            plugin: if plugin.is_empty() {
                NATIVE.into()
            } else {
                plugin
            },
        })
    }

    /// The same greeting for the agent: another challenge, fewer options.
    fn show(&self, challenge: &[u8], plugin: &str) -> Vec<u8> {
        // For clients that insist on it: TLS with the gate, on this last step.
        let caps = (self.offered() | SSL).to_le_bytes();
        let mut b = vec![10];
        b.extend_from_slice(&self.version);
        b.push(0);
        b.extend_from_slice(&self.thread);
        b.extend_from_slice(&challenge[..8]);
        b.push(0);
        b.extend_from_slice(&caps[..2]);
        b.push(self.charset);
        b.extend_from_slice(&self.status);
        b.extend_from_slice(&caps[2..]);
        b.push(CHALLENGE as u8 + 1);
        b.extend_from_slice(&[0; 6]);
        b.extend_from_slice(&(self.mariadb_caps & MARIADB_CARRIED).to_le_bytes());
        b.extend_from_slice(&challenge[8..]);
        b.push(0);
        b.extend_from_slice(plugin.as_bytes());
        b.push(0);
        b
    }

    fn offered(&self) -> u32 {
        self.caps & CARRIED | PROTOCOL_41 | SECURE_CONNECTION | PLUGIN_AUTH
    }

    /// The way of proving a password to ask of the agent: the server's own if
    /// the gate can check it, since the agent's client suits that server.
    fn agent_plugin(&self) -> &'static str {
        if self.plugin == SHA2 {
            SHA2
        } else {
            NATIVE
        }
    }
}

impl Ask {
    /// For a login of the gate's own.
    fn new(user: Vec<u8>, db: Vec<u8>) -> Self {
        Ask {
            caps: LONG_PASSWORD,
            max_packet: [0, 0, 0, 1],
            // latin1, which every server knows.
            charset: vec![8],
            mariadb_caps: 0,
            user,
            answer: Vec::new(),
            db,
            plugin: Vec::new(),
            attrs: Vec::new(),
        }
    }

    fn parse(b: &[u8]) -> Option<Self> {
        let mut f = Fields(b);
        let caps = f.u32()?;
        if caps & PROTOCOL_41 == 0 {
            return None;
        }
        let max_packet = f.array()?;
        let charset = f.bytes(1)?.to_vec();
        f.bytes(19)?;
        let ext = f.u32()?;
        let user = f.text().to_vec();
        let answer = if caps & LENENC_AUTH != 0 {
            let n = f.lenenc()?;
            f.bytes(n)?
        } else if caps & SECURE_CONNECTION != 0 {
            let n = f.byte()?;
            f.bytes(n as usize)?
        } else {
            f.text()
        };
        let db = if caps & CONNECT_WITH_DB != 0 {
            f.text()
        } else {
            &[]
        };
        let plugin = if caps & PLUGIN_AUTH != 0 {
            f.text()
        } else {
            &[]
        };
        Some(Self {
            caps,
            max_packet,
            charset,
            mariadb_caps: if caps & LONG_PASSWORD == 0 { ext } else { 0 },
            user,
            answer: answer.to_vec(),
            db: db.to_vec(),
            plugin: plugin.to_vec(),
            attrs: attrs(f.0, caps)?,
        })
    }

    /// `COM_CHANGE_USER`, sent on a connection with the options `caps`.
    fn parse_change(b: &[u8], caps: u32) -> Option<Self> {
        let mut f = Fields(b);
        f.byte()?;
        let user = f.text().to_vec();
        let n = f.byte()?;
        let answer = f.bytes(n as usize)?.to_vec();
        let db = f.text().to_vec();
        let charset = f.bytes(2.min(f.0.len()))?.to_vec();
        let plugin = f.text().to_vec();
        Some(Self {
            caps,
            max_packet: [0; 4],
            charset,
            mariadb_caps: 0,
            user,
            answer,
            db,
            plugin,
            attrs: attrs(f.0, caps)?,
        })
    }
}

/// The attributes at the front of `b`, checked to be all there.
fn attrs(b: &[u8], caps: u32) -> Option<Vec<u8>> {
    if caps & CONNECT_ATTRS == 0 || b.is_empty() {
        return Some(Vec::new());
    }
    let mut f = Fields(b);
    let n = f.lenenc()?;
    f.bytes(n)?;
    Some(b[..b.len() - f.0.len()].to_vec())
}

fn sha1(parts: &[&[u8]]) -> Vec<u8> {
    hash(&digest::SHA1_FOR_LEGACY_USE_ONLY, parts)
}

fn sha256(parts: &[&[u8]]) -> Vec<u8> {
    hash(&digest::SHA256, parts)
}

fn hash(how: &'static digest::Algorithm, parts: &[&[u8]]) -> Vec<u8> {
    let mut c = digest::Context::new(how);
    for p in parts {
        c.update(p);
    }
    c.finish().as_ref().to_vec()
}

fn xor(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b).map(|(a, b)| a ^ b).collect()
}

/// The answer to `challenge` that proves `password`, for the two methods that
/// do not send it. An empty password has an empty answer.
fn prove(plugin: &str, password: &[u8], challenge: &[u8]) -> Option<Vec<u8>> {
    Some(match plugin {
        _ if password.is_empty() => Vec::new(),
        NATIVE => {
            let once = sha1(&[password]);
            xor(&once, &sha1(&[challenge, &sha1(&[&once])]))
        }
        SHA2 => {
            let once = sha256(&[password]);
            xor(&once, &sha256(&[&sha256(&[&once]), challenge]))
        }
        _ => return None,
    })
}

/// Printable, because some clients treat a challenge as text.
fn challenge() -> io::Result<Vec<u8>> {
    use ring::rand::SecureRandom;
    let mut b = vec![0u8; CHALLENGE];
    ring::rand::SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| io::Error::other("no randomness"))?;
    for c in &mut b {
        *c = b'0' + (*c & 63);
    }
    Ok(b)
}

fn switch(plugin: &str, challenge: &[u8]) -> Vec<u8> {
    [&[0xfe], plugin.as_bytes(), &[0], challenge, &[0]].concat()
}

/// The two connections of one session, once the agent has shown the stand-in.
struct Session<'a> {
    ctx: &'a Ctx,
    patterns: &'a Patterns,
    local: &'a Local,
    key: &'a [u8],
}

/// Log in once, to tell the operator if agents will be refused. `None` also when
/// the server lets the login in only later, or when the binding names no user.
pub fn warn(ctx: &Ctx, local: &Local) -> Option<String> {
    let session = Session {
        ctx,
        patterns: &ctx.patterns,
        local,
        key: ctx
            .ring
            .unlock(&local.bind.dest, local.stand_in.as_bytes())?,
    };
    if !session.is_short() {
        return None;
    }
    let ask = Ask::new(local.bind.user.clone()?.into(), Vec::new());
    session.refusal(&ask, session.rights(&ask).ok()?)
}

fn session(ctx: &Ctx, patterns: &Patterns, local: &Local, s: TcpStream) -> io::Result<()> {
    let mut agent = Chan {
        s: Link::Plain(s),
        seq: 0,
    };
    let dest = &local.bind.dest;
    let greeted = relay::dial(ctx, dest).and_then(|s| {
        let mut up = Chan { s, seq: 0 };
        match up.read() {
            Ok(b) => Ok((up, b)),
            Err(e) => Err(format!(
                "no MySQL greeting from {}:{}: {e}",
                dest.host, dest.port
            )),
        }
    });
    let (up, hello) = match greeted {
        Ok(g) => g,
        Err(e) => return agent.fail_early(&e),
    };
    if hello.first() == Some(&0xff) {
        // "Too many connections", "Host is blocked".
        return agent.write(&hello);
    }
    let Some(hello) = Greeting::parse(&hello) else {
        return agent.fail_early(&format!("{} does not speak MySQL", dest.host));
    };

    let plugin = hello.agent_plugin();
    let mine = challenge()?;
    agent.write(&hello.show(&mine, plugin))?;
    let mut b = agent.read()?;
    if let ([a, b, c, d, ..], 32) = (b.as_slice(), b.len()) {
        // Only the start of a login: the client goes on in TLS.
        if u32::from_le_bytes([*a, *b, *c, *d]) & SSL != 0 {
            let Link::Plain(s) = agent.s else {
                return Ok(());
            };
            agent.s = relay::tls_for_agent(ctx, s)?;
        }
    }
    if matches!(agent.s, Link::Tls(_)) {
        b = agent.read()?;
    }
    let Some(mut ask) = Ask::parse(&b) else {
        return agent.fail("the client sent a login the gate cannot read");
    };
    // The first bit is no option but says which family the client is of.
    ask.caps &= hello.offered() | LONG_PASSWORD;
    ask.mariadb_caps &= hello.mariadb_caps & MARIADB_CARRIED;
    let Some(proof) = check(&mut agent, local, &ask, Some(&mine), plugin)? else {
        return Ok(());
    };
    let Some(key) = ctx.ring.unlock(dest, local.stand_in.as_bytes()) else {
        return agent.fail("no password for this server");
    };
    let session = Session {
        ctx,
        patterns,
        local,
        key,
    };
    let version = hello.version.clone();
    let (mut up, answer) = match session.log_in(up, hello, &ask) {
        Ok(x) => x,
        Err(e) => return agent.fail(&e),
    };
    if let Some(why) = session.forbidden(&answer, &ask) {
        return agent.fail(&why);
    }
    if !session.pass_answer(&mut agent, &answer, proof)? {
        return Ok(());
    }

    let mut f = Packets::new(patterns, &version, &session.db(&ask));
    let mut first = Vec::new();
    while let Some(rest) = relay::relay(&mut agent.s, &mut up.s, &mut f, first)? {
        first = rest;
        let Some(b) = f.change.take() else {
            return Ok(());
        };
        agent.seq = 1;
        if !session.change_user(&mut agent, &mut up, &b, ask.caps)? {
            return Ok(());
        }
        if let Some(ask) = Ask::parse_change(&b, ask.caps) {
            f.in_db(&session.db(&ask));
        }
    }
    Ok(())
}

/// Has the agent proved the stand-in? If so, returns what has to go before the
/// final OK. If not, it has been told and the connection is over. Without a
/// `challenge` that it has answered it is sent one.
fn check(
    agent: &mut Chan<Link>,
    local: &Local,
    ask: &Ask,
    challenge: Option<&[u8]>,
    offered: &'static str,
) -> io::Result<Option<&'static [u8]>> {
    let pw = local.stand_in.as_bytes();
    let its = match ask.plugin.as_slice() {
        b"" if ask.answer.len() == 32 => Some(SHA2),
        b"" => Some(NATIVE),
        p => [SHA2, NATIVE].into_iter().find(|m| m.as_bytes() == p),
    };
    let plugin = its.unwrap_or(offered);
    let mut answer = ask.answer.clone();
    let want = match challenge {
        // An empty answer by the method offered means: no password.
        Some(c) if its == Some(offered) || (its.is_some() && !answer.is_empty()) => {
            prove(plugin, pw, c)
        }
        // The client has another method in mind. Ask again, by that one if the
        // gate can check it.
        _ => {
            let fresh = self::challenge()?;
            agent.write(&switch(plugin, &fresh))?;
            answer = agent.read()?;
            prove(plugin, pw, &fresh)
        }
    };
    if want.is_some_and(|w| w == answer) {
        return Ok(Some(if plugin == SHA2 { &[1, 3] } else { &[] }));
    }
    let user: String = String::from_utf8_lossy(&ask.user)
        .chars()
        .take(80)
        .collect();
    let using = if answer.is_empty() { "NO" } else { "YES" };
    agent.refuse(
        1045,
        "28000",
        &format!(
            "Access denied for user '{user}'@'localhost' (using password: {using}). This is the \
             vaulted-agent gate: the password here is the value of {} in the agent's environment",
            local.var
        ),
    )?;
    Ok(None)
}

impl Session<'_> {
    /// Log in at the server with the key. Gives back the connection and the
    /// server's final answer, which may be an error.
    fn log_in(
        &self,
        up: Chan<TcpStream>,
        hello: Greeting,
        ask: &Ask,
    ) -> Result<(Chan<Link>, Vec<u8>), String> {
        let dest = &self.local.bind.dest;
        let tls = relay::tls_option(&self.local.bind.query);
        if tls == Some(true) || (tls.is_none() && !relay::is_here(&self.ctx.net, &dest.host)) {
            return self.over_tls(up, &hello, ask);
        }
        let mut up = Chan {
            s: relay::plain(self.ctx, dest, up.s)?,
            seq: up.seq,
        };
        match self.sign_in(&mut up, &hello, ask) {
            Ok(answer) => return Ok((up, answer)),
            Err(Stop::Said(e)) => return Err(e),
            Err(Stop::NeedsTls) => {}
        }
        // MySQL 8 wants the password itself the first time an account logs in
        // after a start, and takes it in TLS only. Later logins need no second
        // try. The agent was shown the thread of the first connection, so it
        // cannot cancel a query on this one.
        relay::dial(self.ctx, dest)
            .and_then(|s| {
                let mut up = Chan { s, seq: 0 };
                let hello = up.read().map_err(|e| e.to_string())?;
                let hello = Greeting::parse(&hello).ok_or("no greeting")?;
                self.over_tls(up, &hello, ask)
            })
            .map_err(|e| {
                format!(
                    "{}:{} asks for the password itself, not for a proof of it, and the gate \
                     sends that in TLS only. Turn TLS on at the server, or use an account with \
                     mysql_native_password. ({e})",
                    dest.host, dest.port
                )
            })
    }

    fn over_tls(
        &self,
        mut up: Chan<TcpStream>,
        hello: &Greeting,
        ask: &Ask,
    ) -> Result<(Chan<Link>, Vec<u8>), String> {
        let dest = &self.local.bind.dest;
        if hello.caps & SSL == 0 {
            return Err(format!(
                "{}:{} offers no TLS, so it gets no password. Turn TLS on at the server",
                dest.host, dest.port
            ));
        }
        // MySQL makes its own certificate at the first start, which proves
        // nothing. On this machine that will do, unless the URL asks for more.
        let query = self.local.bind.query.to_ascii_lowercase();
        let strict = query.contains("=verify");
        // The first 32 bytes of a login, without a name: go on in TLS.
        up.write(&self.login(hello, ask, SSL, &[], "")[..32])
            .map_err(|e| e.to_string())?;
        let mut up = Chan {
            s: relay::secured(self.ctx, dest, up.s, !strict)?,
            seq: up.seq,
        };
        match self.sign_in(&mut up, hello, ask) {
            Ok(answer) => Ok((up, answer)),
            Err(Stop::Said(e)) => Err(e),
            Err(Stop::NeedsTls) => Err("the server asks for more than the gate can give".into()),
        }
    }

    fn sign_in(&self, up: &mut Chan<Link>, hello: &Greeting, ask: &Ask) -> Result<Vec<u8>, Stop> {
        let tls = if up.s.is_tls() { SSL } else { 0 };
        let plugin = hello.agent_plugin();
        let proof = prove(plugin, self.key, &hello.challenge).unwrap_or_default();
        up.write(&self.login(hello, ask, tls, &proof, plugin))?;
        self.finish(up, plugin)
    }

    fn user<'s>(&'s self, ask: &'s Ask) -> &'s [u8] {
        match &self.local.bind.user {
            Some(u) => u.as_bytes(),
            None => &ask.user,
        }
    }

    fn db(&self, ask: &Ask) -> Vec<u8> {
        if ask.db.is_empty() {
            let path = conf::unpercent(&self.local.bind.path);
            path.unwrap_or_default().into_bytes()
        } else {
            ask.db.clone()
        }
    }

    /// Has the operator said that this server may have the password in clear?
    fn may_send_clear(&self) -> bool {
        let methods = self.local.bind.option("require_auth");
        methods.is_some_and(|l| l.split(',').any(|m| m == "password"))
    }

    /// The login packet: the agent's choices, the binding's account.
    fn login(&self, hello: &Greeting, ask: &Ask, tls: u32, proof: &[u8], plugin: &str) -> Vec<u8> {
        let db = self.db(ask);
        let mut caps = ask.caps & !(CONNECT_WITH_DB | LENENC_AUTH | PLUGIN_AUTH);
        caps |= PROTOCOL_41 | SECURE_CONNECTION | tls | hello.caps & PLUGIN_AUTH;
        if !db.is_empty() {
            caps |= CONNECT_WITH_DB;
        }
        let mut b = caps.to_le_bytes().to_vec();
        b.extend_from_slice(&ask.max_packet);
        b.extend_from_slice(&ask.charset);
        b.extend_from_slice(&[0; 19]);
        b.extend_from_slice(&ask.mariadb_caps.to_le_bytes());
        b.extend_from_slice(self.user(ask));
        b.push(0);
        b.push(proof.len() as u8);
        b.extend_from_slice(proof);
        if !db.is_empty() {
            b.extend_from_slice(&db);
            b.push(0);
        }
        if caps & PLUGIN_AUTH != 0 {
            b.extend_from_slice(plugin.as_bytes());
            b.push(0);
        }
        add_attrs(ask, &mut b);
        b
    }

    /// Answer what the server asks until it says yes or no.
    fn finish(&self, up: &mut Chan<Link>, plugin: &str) -> Result<Vec<u8>, Stop> {
        let tls = up.s.is_tls();
        let mut plugin = plugin.to_string();
        // An honest server needs three rounds at most.
        for _ in 0..8 {
            let turn = up.seq;
            let b = up.read()?;
            // After a change of user, what the server still had to say to an
            // earlier command could come first. The agent may have chosen it.
            if up.seq != turn.wrapping_add(1) {
                break;
            }
            match b.as_slice() {
                [0 | 0xff, ..] => return Ok(b),
                [0xfe, rest @ ..] if !rest.is_empty() => {
                    let mut f = Fields(rest);
                    plugin = String::from_utf8_lossy(f.text()).into_owned();
                    let challenge = f.0.strip_suffix(&[0]).unwrap_or(f.0);
                    let answer = match plugin.as_str() {
                        "mysql_clear_password" if !self.may_send_clear() => {
                            return Err(Stop::Said(format!(
                                "the server asks for the password in clear text, which the \
                                 binding of {} does not allow. If that is how this server works, \
                                 add require_auth=password to the binding's URL",
                                self.local.var
                            )));
                        }
                        "mysql_clear_password" | "sha256_password" if tls => {
                            [self.key, &[0]].concat()
                        }
                        "mysql_clear_password" | "sha256_password" => return Err(Stop::NeedsTls),
                        p => prove(p, self.key, challenge).ok_or_else(|| {
                            let p: String = p.chars().take(60).collect();
                            Stop::Said(format!(
                                "the server wants this account to log in by '{p}', which the \
                                 gate does not know. Use caching_sha2_password or \
                                 mysql_native_password for it"
                            ))
                        })?,
                    };
                    up.write(&answer)?;
                }
                // The proof was right, and the server had the account in memory.
                [1, 3] if plugin == SHA2 => {}
                // It had not, and wants the password itself.
                [1, 4] if plugin == SHA2 && tls => up.write(&[self.key, &[0]].concat())?,
                [1, 4] if plugin == SHA2 => return Err(Stop::NeedsTls),
                _ => break,
            }
        }
        Err(Stop::Said(
            "the server went on in a way the gate does not know".into(),
        ))
    }

    /// Could the password be guessed from its stored form?
    fn is_short(&self) -> bool {
        secret_part(self.key).len() < BYTES
    }

    /// Why the agent may not have this login although the server said yes. No
    /// mask holds against SQL that computes on a stored password, so a login
    /// that can read a short one gets no connection.
    fn forbidden(&self, answer: &[u8], ask: &Ask) -> Option<String> {
        if answer.first() != Some(&0) || !self.is_short() {
            return None;
        }
        self.refusal(ask, self.rights(ask).unwrap_or(Rights::Unclear))
    }

    fn refusal(&self, ask: &Ask, rights: Rights) -> Option<String> {
        let user = String::from_utf8_lossy(self.user(ask));
        let reader = match rights {
            Rights::Ordinary => return None,
            Rights::Reads => format!("the user {user}"),
            Rights::Unclear => format!("for all the gate can tell, the user {user}"),
        };
        Some(refusal(
            &self.local.var,
            &reader,
            &format!("this one has fewer than {BYTES} characters"),
            "bind an ordinary user, or use a long random password",
        ))
    }

    /// What this login may do. Asked on a connection of its own, because that
    /// changes settings. `Err` if the server does not let it in.
    fn rights(&self, ask: &Ask) -> Result<Rights, String> {
        let s = relay::dial(self.ctx, &self.local.bind.dest)?;
        let mut up = Chan { s, seq: 0 };
        let hello = up.read().map_err(|e| e.to_string())?;
        let hello = Greeting::parse(&hello).ok_or("no greeting")?;
        let mariadb = has(&hello.version, b"mariadb");
        let own = Ask::new(self.user(ask).to_vec(), self.db(ask));
        let (mut up, answer) = self.log_in(up, hello, &own)?;
        if answer.first() != Some(&0) {
            return Err("no login".into());
        }
        Ok(grants::rights(mariadb, &mut |sql| query(&mut up, sql)))
    }

    /// Hand the server's answer to the agent. Was it a yes?
    fn pass_answer(
        &self,
        agent: &mut Chan<Link>,
        answer: &[u8],
        before: &[u8],
    ) -> io::Result<bool> {
        let mut b = answer.to_vec();
        self.patterns.mask_all(&mut b);
        let yes = b.first() == Some(&0);
        if yes && !before.is_empty() {
            agent.write_all(&[before, &b])?;
        } else {
            agent.write(&b)?;
        }
        Ok(yes)
    }

    /// `COM_CHANGE_USER`: a second login on the same connection. PHP does this
    /// each time it takes a persistent connection up again.
    fn change_user(
        &self,
        agent: &mut Chan<Link>,
        up: &mut Chan<Link>,
        b: &[u8],
        caps: u32,
    ) -> io::Result<bool> {
        let Some(ask) = Ask::parse_change(b, caps) else {
            agent.fail("cannot read this change of user")?;
            return Ok(false);
        };
        let Some(before) = check(agent, self.local, &ask, None, NATIVE)? else {
            return Ok(false);
        };
        // Names no method the server knows, so that it sends a new challenge.
        let mut m = vec![0x11];
        m.extend_from_slice(self.user(&ask));
        m.extend_from_slice(&[0, 0]);
        m.extend_from_slice(&self.db(&ask));
        m.push(0);
        m.extend_from_slice(&ask.charset);
        if caps & PLUGIN_AUTH != 0 {
            m.extend_from_slice(b"none\0");
            add_attrs(&ask, &mut m);
        }
        up.seq = 0;
        up.write(&m)?;
        let e = match self.finish(up, "") {
            Ok(answer) => match self.forbidden(&answer, &ask) {
                None => return self.pass_answer(agent, &answer, before),
                Some(why) => why,
            },
            Err(Stop::Said(e)) => e,
            Err(Stop::NeedsTls) => {
                "the server wants the password itself, which goes over verified TLS only".into()
            }
        };
        agent.fail(&e)?;
        Ok(false)
    }
}

/// Run a query on a connection of the gate's own (see [`Ask::new`]).
fn query(up: &mut Chan<Link>, sql: &str) -> Option<grants::Answer> {
    up.seq = 0;
    up.write(&[&[3], sql.as_bytes()].concat()).ok()?;
    let mut columns = match up.read().ok()?.as_slice() {
        [0, ..] => return Some(Ok(Vec::new())),
        [0xff, a, b, ..] => return Some(Err(u16::from_le_bytes([*a, *b]))),
        [n @ 1..=250] => *n,
        _ => return None,
    };
    let is_end = |b: &[u8]| b.len() < 9 && b.first() == Some(&0xfe);
    while columns > 0 {
        up.read().ok()?;
        columns -= 1;
    }
    is_end(&up.read().ok()?).then_some(())?;
    let mut rows = Vec::new();
    while rows.len() < 10_000 {
        let b = up.read().ok()?;
        if is_end(&b) {
            return Some(Ok(rows));
        }
        let mut f = Fields(&b);
        let n = f.lenenc()?;
        rows.push(String::from_utf8(f.bytes(n)?.to_vec()).ok()?);
    }
    None
}

fn add_attrs(ask: &Ask, b: &mut Vec<u8>) {
    if ask.caps & CONNECT_ATTRS != 0 {
        if ask.attrs.is_empty() {
            b.push(0);
        }
        b.extend_from_slice(&ask.attrs);
    }
}

/// Packets once the login is done. They pass as they are, except that keys are
/// masked in what the server sends. That goes packet by packet: a key across
/// two packets of one message of 16 MB is missed, but SQL that arranges for that
/// could as well ask for half of the key at a time.
struct Packets<'a> {
    /// Bytes left of the current packet, each way.
    up_left: usize,
    down_left: usize,
    /// The server is inside a message, or a packet's header.
    down_goes_on: bool,
    last_seq: u8,
    /// The agent's last packet had the greatest length there is, so the next
    /// one goes on with its message.
    goes_on: bool,
    /// A `COM_CHANGE_USER` to be answered by [`Session::change_user`].
    change: Option<Vec<u8>>,
    /// The start of the agent's command, if this is a MariaDB.
    asking: Option<Vec<u8>>,
    mask: Masker<'a>,
}

impl<'a> Packets<'a> {
    fn new(patterns: &'a Patterns, version: &[u8], db: &[u8]) -> Self {
        let mut mask = Masker::new(patterns);
        mask.stored = stored::mysql;
        let mut new = Packets {
            up_left: 0,
            down_left: 0,
            down_goes_on: false,
            last_seq: 0,
            goes_on: false,
            change: None,
            asking: has(version, b"mariadb").then(Vec::new),
            mask,
        };
        new.in_db(db);
        new
    }

    /// The agent works in this database now.
    fn in_db(&mut self, db: &[u8]) {
        let mariadb = self.asking.is_some() && db.eq_ignore_ascii_case(b"mysql");
        self.mask.stored = if mariadb {
            stored::mariadb
        } else {
            stored::mysql
        };
    }

    /// Does the command in `asking` read stored passwords?
    fn consider(&mut self) {
        let Some(sent) = self.asking.as_mut().map(std::mem::take) else {
            return;
        };
        if let [0x02, db @ ..] = sent.as_slice() {
            return self.in_db(db);
        }
        let words: Vec<_> = sent
            .split(u8::is_ascii_whitespace)
            .filter(|w| !w.is_empty())
            .collect();
        let sent = words.join(&b' ');
        if ASKING.iter().any(|w| has(&sent, w)) {
            self.mask.stored = stored::mariadb;
        }
    }
}

/// Part of every ordinary way to MariaDB's stored passwords.
const ASKING: &[&[u8]] = &[
    b"authentication_string",
    b"global_priv",
    b"ed25519",
    b"mysql.",
    b"`mysql`",
    b"use mysql",
    b"create user",
    b"show grants",
];

fn has(text: &[u8], word: &[u8]) -> bool {
    text.windows(word.len())
        .any(|w| w.eq_ignore_ascii_case(word))
}

fn packet_len(b: &[u8]) -> usize {
    u32::from_le_bytes([b[0], b[1], b[2], 0]) as usize
}

/// A client changes user when it has read the whole answer to its last command.
/// One that does not wait would have the gate take the rest of that answer, say
/// a text the agent selected, for the server's request for the password. And the
/// server could be reading what the gate then sends into a table (`LOAD DATA`).
fn mid_answer() -> io::Error {
    io::Error::other("a change of user in the middle of an answer")
}

impl Filter for Packets<'_> {
    fn up(&mut self, from: &mut Vec<u8>, to: &mut Vec<u8>) -> io::Result<()> {
        let mut at = 0;
        while at < from.len() && self.change.is_none() {
            let b = &from[at..];
            if self.up_left > 0 {
                let n = b.len().min(self.up_left);
                to.extend_from_slice(&b[..n]);
                self.up_left -= n;
                at += n;
                if let Some(sent) = &mut self.asking {
                    let room = LOGIN_PACKET.saturating_sub(sent.len());
                    sent.extend_from_slice(&b[..n.min(room)]);
                }
                if self.up_left == 0 {
                    self.consider();
                }
                continue;
            }
            if b.len() < 4 || (b.len() == 4 && packet_len(b) > 0) {
                break;
            }
            let (len, seq) = (packet_len(b), b[3]);
            // Commands are numbered 0, and so is every 256th packet of a file
            // the agent uploads.
            let command = seq == 0 && self.last_seq != 255 && !self.goes_on;
            if command && len > 0 && b[4] == 0x11 {
                if len > LOGIN_PACKET {
                    return Err(io::Error::other("too long a change of user"));
                }
                if self.down_left > 0 || self.down_goes_on {
                    return Err(mid_answer());
                }
                if let Some(whole) = b.get(4..4 + len) {
                    self.change = Some(whole.to_vec());
                    at += 4 + len;
                }
                break;
            }
            self.last_seq = seq;
            self.up_left = len;
            self.goes_on = len == 0xff_ffff;
            to.extend_from_slice(&b[..4]);
            at += 4;
        }
        from.drain(..at);
        Ok(())
    }

    fn down(&mut self, from: &mut Vec<u8>, to: &mut Vec<u8>) -> io::Result<()> {
        if self.change.is_some() && !from.is_empty() {
            return Err(mid_answer());
        }
        let mut at = 0;
        while at < from.len() {
            if self.down_left > 0 {
                let n = (from.len() - at).min(self.down_left);
                self.down_left -= n;
                self.mask
                    .unit(&mut from[at..at + n], self.down_left == 0, to);
                at += n;
                continue;
            }
            let b = &from[at..];
            if b.len() < 4 {
                self.down_goes_on = true;
                break;
            }
            // It is not reading a file, so number 0 is a command again.
            self.last_seq = 0;
            self.down_left = packet_len(b);
            self.down_goes_on = self.down_left == 0xff_ffff;
            to.extend_from_slice(&b[..4]);
            at += 4;
        }
        from.drain(..at);
        Ok(())
    }

    fn paused(&self) -> bool {
        self.change.is_some()
    }
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    use super::super::relay::tests::KEY;
    use super::super::relay::tests::{me, session as gate_session, STAND_IN};
    use super::*;

    const SERVER: &[u8] = b"8.0.1-test";
    const THEIRS: &[u8; CHALLENGE] = b"abcdefgh01234567ABCD";

    fn greeting(caps: u32) -> Vec<u8> {
        let g = Greeting {
            version: SERVER.into(),
            thread: [7, 0, 0, 0],
            challenge: Vec::new(),
            caps,
            mariadb_caps: 0,
            charset: 45,
            status: [2, 0],
            plugin: SHA2.into(),
        };
        let mut b = g.show(THEIRS, SHA2);
        // `show` leaves out what the gate cannot carry; a server has it.
        let at = 1 + SERVER.len() + 1 + 4 + 8 + 1;
        b[at..at + 2].copy_from_slice(&caps.to_le_bytes()[..2]);
        b[at + 5..at + 7].copy_from_slice(&caps.to_le_bytes()[2..]);
        b
    }

    fn login(password: &str, plugin: &str, challenge: &[u8]) -> Vec<u8> {
        let caps = PROTOCOL_41 | SECURE_CONNECTION | PLUGIN_AUTH;
        let proof = prove(plugin, password.as_bytes(), challenge).unwrap();
        let mut b = caps.to_le_bytes().to_vec();
        b.extend_from_slice(&[0, 0, 0, 1, 45]);
        b.extend_from_slice(&[0; 23]);
        b.extend_from_slice(b"me\0");
        b.push(proof.len() as u8);
        b.extend_from_slice(&proof);
        b.extend_from_slice(plugin.as_bytes());
        b.push(0);
        b
    }

    fn agent_at(gate: std::net::SocketAddr) -> Chan<TcpStream> {
        Chan {
            s: TcpStream::connect(gate).unwrap(),
            seq: 0,
        }
    }

    /// A gate in front of a server that greets with `caps` and then hands its
    /// connection to `server`.
    fn start<T: Send + 'static>(
        url: &str,
        caps: u32,
        server: impl FnOnce(Chan<TcpStream>) -> T + Send + 'static,
    ) -> (std::net::SocketAddr, std::thread::JoinHandle<T>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let fake = std::thread::spawn(move || {
            let mut c = Chan {
                s: l.accept().unwrap().0,
                seq: 0,
            };
            c.write(&greeting(caps)).unwrap();
            server(c)
        });
        let gate = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = gate.local_addr().unwrap();
        let (ctx, local) = gate_session(&url.replace("PORT", &port.to_string()), me() + 1);
        std::thread::spawn(move || relay::accept(gate, me(), handler(ctx, local)));
        (at, fake)
    }

    /// All the bytes a server gets until the gate hangs up.
    fn everything(mut c: Chan<TcpStream>) -> Vec<u8> {
        let mut b = Vec::new();
        let _ = c.s.read_to_end(&mut b);
        b
    }

    #[test]
    fn the_agent_is_offered_only_what_the_gate_can_carry() {
        let all = greeting(u32::MAX);
        let g = Greeting::parse(&all).unwrap();
        assert_eq!((g.challenge.as_slice(), g.caps), (&THEIRS[..], u32::MAX));
        let shown = Greeting::parse(&g.show(&[b'x'; CHALLENGE], SHA2)).unwrap();
        assert_eq!(g.offered() & SSL, 0);
        for bit in [5, 26, 28, 29] {
            assert_eq!(shown.caps & 1 << bit, 0, "bit {bit}");
        }
        assert_ne!(shown.caps & 1 << 24, 0);
        assert_eq!(shown.challenge, [b'x'; CHALLENGE]);
        assert_eq!((shown.thread, shown.version), (g.thread, g.version));
    }

    #[test]
    fn no_stand_in_no_login() {
        for plugin in [NATIVE, SHA2] {
            let url = "mysql://app@127.0.0.1:PORT/shop";
            let (gate, server) = start(url, CARRIED, everything);
            let mut c = agent_at(gate);
            let g = Greeting::parse(&c.read().unwrap()).unwrap();
            assert_ne!(g.challenge, THEIRS);
            c.write(&login("wrong", plugin, &g.challenge)).unwrap();
            let e = String::from_utf8_lossy(&c.read().unwrap()).into_owned();
            assert!(e.contains("Access denied for user 'me'") && e.contains("DB"));
            assert_eq!(server.join().unwrap(), b"");
        }
    }

    #[test]
    fn a_server_elsewhere_without_tls_gets_nothing() {
        let url = "mysql://app@127.0.0.1:PORT/shop?ssl-mode=REQUIRED";
        let (gate, server) = start(url, CARRIED, everything);
        let mut c = agent_at(gate);
        let g = Greeting::parse(&c.read().unwrap()).unwrap();
        c.write(&login(STAND_IN, SHA2, &g.challenge)).unwrap();
        let e = String::from_utf8_lossy(&c.read().unwrap()).into_owned();
        assert!(e.contains("offers no TLS"), "{e}");
        assert_eq!(server.join().unwrap(), b"");
    }

    #[test]
    #[cfg(target_os = "linux")] // elsewhere the owner of the server is unknown
    fn the_key_logs_in_and_does_not_come_back() {
        let url = "mysql://app@127.0.0.1:PORT/my%20shop";
        let (gate, server) = start(url, CARRIED, |mut c| {
            let ask = Ask::parse(&c.read().unwrap()).unwrap();
            assert_eq!(
                (ask.user.as_slice(), ask.db.as_slice()),
                (&b"app"[..], &b"my shop"[..])
            );
            assert_eq!(Some(ask.answer), prove(SHA2, KEY.as_bytes(), THEIRS));
            // This account uses the other method.
            c.write(&switch(NATIVE, &[b'n'; CHALLENGE])).unwrap();
            let answer = c.read().unwrap();
            assert_eq!(
                Some(answer),
                prove(NATIVE, KEY.as_bytes(), &[b'n'; CHALLENGE])
            );
            c.write(&[0, 0, 0, 2, 0, 0, 0]).unwrap();
            let query = c.read().unwrap();
            c.write(KEY.as_bytes()).unwrap();
            // A second login, as PHP does.
            assert_eq!(&c.read().unwrap()[..5], b"\x11app\0");
            c.write(&switch(SHA2, &[b's'; CHALLENGE])).unwrap();
            let answer = c.read().unwrap();
            assert_eq!(
                Some(answer),
                prove(SHA2, KEY.as_bytes(), &[b's'; CHALLENGE])
            );
            c.write_all(&[&[1, 3], &[0, 0, 0, 2, 0, 0, 0]]).unwrap();
            query
        });
        let mut c = agent_at(gate);
        let g = Greeting::parse(&c.read().unwrap()).unwrap();
        assert_eq!(g.thread, [7, 0, 0, 0]);
        c.write(&login(STAND_IN, SHA2, &g.challenge)).unwrap();
        assert_eq!(c.read().unwrap(), [1, 3]);
        assert_eq!(c.read().unwrap()[0], 0);
        assert_eq!(c.seq, 4);

        c.seq = 0;
        c.write(b"\x03select 1").unwrap();
        assert_eq!(c.read().unwrap(), vec![b'*'; KEY.len()]);

        c.seq = 0;
        c.write(b"\x11me\0\0\0\x2d\0mysql_native_password\0")
            .unwrap();
        let b = c.read().unwrap();
        assert_eq!(b[0], 0xfe);
        let fresh = &b[1 + NATIVE.len() + 1..][..CHALLENGE];
        c.write(&prove(NATIVE, STAND_IN.as_bytes(), fresh).unwrap())
            .unwrap();
        assert_eq!(c.read().unwrap()[0], 0);
        assert_eq!(c.seq, 4);
        assert_eq!(server.join().unwrap(), b"\x03select 1");
    }

    #[cfg(target_os = "linux")]
    const HASH: &str = "*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19";
    const ED: &str = "ZIgUREUg5PVgQ6LskhXmO+eZLS0nC8be6HPjYWR4YJY";

    /// Also of a login whose password is short.
    #[test]
    #[cfg(target_os = "linux")]
    fn the_stored_form_of_a_password_does_not_come_back() {
        let url = "mysql://app@127.0.0.1:PORT/shop";
        let (gate, server) = start(url, CARRIED, |mut c| {
            c.read().unwrap();
            c.write(&[0, 0, 0, 2, 0, 0, 0]).unwrap();
            for part in [HASH.len(), 9] {
                c.read().unwrap();
                let row = [&[HASH.len() as u8], HASH.as_bytes(), b"\x01N"].concat();
                c.s.write_all(&[row.len() as u8, 0, 0, 1]).unwrap();
                for piece in row.chunks(part + 1) {
                    c.s.write_all(piece).unwrap();
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
            }
        });
        let mut c = agent_at(gate);
        let g = Greeting::parse(&c.read().unwrap()).unwrap();
        c.write(&login(STAND_IN, SHA2, &g.challenge)).unwrap();
        c.read().unwrap();
        c.read().unwrap();
        for _ in 0..2 {
            c.seq = 0;
            c.write(b"\x03select it").unwrap();
            let row = format!("{}*{}\x01N", HASH.len() as u8 as char, "*".repeat(40));
            assert_eq!(c.read().unwrap(), row.as_bytes());
        }
        server.join().unwrap();
    }

    #[test]
    fn base64_is_a_stored_password_only_where_one_is_asked_for() {
        let (ctx, _) = gate_session("mysql://127.0.0.1", me());
        let shown = |version: &str, db: &[u8], sent: &[&[u8]]| {
            let mut f = Packets::new(&ctx.patterns, version.as_bytes(), db);
            let mut to = Vec::new();
            for s in sent {
                let packet = [&[s.len() as u8, 0, 0, 0], *s].concat();
                for half in packet.chunks(9) {
                    f.up(&mut half.to_vec(), &mut to).unwrap();
                }
            }
            to.clear();
            let row = [&[44, 0, 0, 1, 43], ED.as_bytes()].concat();
            f.down(&mut row.clone(), &mut to).unwrap();
            assert_eq!(to.len(), row.len());
            to == row
        };
        let maria = "5.5.5-10.11.14-MariaDB";
        let ask = b"\x03select hex(Authentication_String) x from t";
        assert!(!shown(maria, b"", &[ask]));
        assert!(!shown(maria, b"", &[ask, b"\x03select 1"]));
        assert!(!shown(maria, b"", &[b"\x03show  CREATE  user"]));
        assert!(!shown(maria, b"", &[b"\x03show grants"]));
        assert!(!shown(maria, b"mysql", &[b"\x03select password from user"]));
        assert!(!shown(maria, b"", &[b"\x02mysql"]));
        assert!(shown(maria, b"", &[b"\x02mysql", b"\x02shop"]));
        assert!(shown(maria, b"", &[b"\x03select token from sessions"]));
        assert!(shown("8.0.46", b"", &[ask]));
    }

    #[test]
    fn only_a_long_password_is_known_by_its_unsalted_form() {
        // SELECT PASSWORD('0123456789password')
        assert_eq!(unsalted(b"short1"), None);
        let known = "F1FF959637D8DF25B78F036A277D6338780879E0";
        assert_eq!(unsalted(b"0123456789password").as_deref(), Some(known));
    }

    /// A server for any number of connections, whose `SHOW GRANTS` has `line`.
    #[cfg(target_os = "linux")]
    fn server_with(line: &'static str) -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || loop {
            let mut c = Chan {
                s: l.accept().unwrap().0,
                seq: 0,
            };
            std::thread::spawn(move || {
                let ok = [0, 0, 0, 2, 0, 0, 0];
                let end = [0xfe, 0, 0, 2, 0];
                c.write(&greeting(CARRIED)).unwrap();
                c.read().unwrap();
                c.write(&ok).unwrap();
                loop {
                    c.seq = 0;
                    let Ok(q) = c.read() else { return };
                    let row = [&[line.len() as u8], line.as_bytes()].concat();
                    let sent = if q[0] == 0x11 || has(&q, b"set ") {
                        c.write(&ok)
                    } else if has(&q, b"from mysql.") {
                        c.write(b"\xff\x76\x04#42000denied")
                    } else {
                        c.write_all(&[&[1], b"column", &end, &row, &end])
                    };
                    sent.unwrap();
                }
            });
        });
        port
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn a_short_password_is_refused_to_a_login_that_can_read_stored_ones() {
        const ADMIN: &str = "GRANT SELECT ON *.* TO `root`@`%`";
        const USER: &str = "GRANT USAGE ON *.* TO `root`@`%`";
        for (grants, key, good) in [
            (USER, "tiger7", true),
            (ADMIN, "tiger7", false),
            (ADMIN, "a-long-password-0123456789", true),
        ] {
            let url = format!("mysql://root:{key}@127.0.0.1:{}/shop", server_with(grants));
            let (ctx, local) = gate_session(&url, me() + 1);
            let warning = warn(&ctx, &local);
            assert_eq!(warning.is_none(), good);
            let gate = TcpListener::bind("127.0.0.1:0").unwrap();
            let at = gate.local_addr().unwrap();
            std::thread::spawn(move || relay::accept(gate, me(), handler(ctx, local)));
            let mut c = agent_at(at);
            let g = Greeting::parse(&c.read().unwrap()).unwrap();
            c.write(&login(STAND_IN, SHA2, &g.challenge)).unwrap();
            if good {
                assert_eq!(c.read().unwrap(), [1, 3]);
                assert_eq!(c.read().unwrap()[0], 0);
                continue;
            }
            let b = c.read().unwrap();
            assert_eq!(b[0], 0xff);
            // Clients cut an error at 512 bytes.
            let text = String::from_utf8(b[9..].to_vec()).unwrap();
            assert!(
                text.len() < 512 && text.ends_with(&warning.unwrap()),
                "{text}"
            );
            for part in ["root", "open = DB", "ordinary user", "long random"] {
                assert!(text.contains(part), "{text}");
            }
            assert!(!text.contains(key));
            assert!(c.read().is_err());
        }
    }

    /// A server hands a clear password on to where it likes.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_password_goes_in_clear_only_on_request_and_in_tls() {
        for (asked, tls) in [(false, false), (false, true), (true, false), (true, true)] {
            let mut url = "mysql://app@127.0.0.1:PORT/shop?".to_string();
            url += if tls { "ssl-mode=REQUIRED" } else { "" };
            url += if asked { "&require_auth=password" } else { "" };
            let (gate, server) = start(&url, CARRIED | SSL, move |mut c| {
                let first = c.read().unwrap();
                if asked && !tls {
                    // The gate would next try TLS on a connection of its own.
                    let short = std::time::Duration::from_millis(300);
                    c.s.set_read_timeout(Some(short)).unwrap();
                }
                let mut s = Link::Plain(c.s);
                if tls {
                    assert_eq!(first.len(), 32);
                    let (ctx, _) = gate_session("mysql://127.0.0.1", 0);
                    let Link::Plain(tcp) = s else { unreachable!() };
                    s = relay::tls_for_agent(&ctx, tcp).unwrap();
                }
                let mut c = Chan { s, seq: c.seq };
                if tls {
                    c.read().unwrap();
                }
                c.write(&switch("mysql_clear_password", b"")).unwrap();
                let answer = c.read().unwrap_or_default();
                let _ = c.write(&[0, 0, 0, 2, 0, 0, 0]);
                answer
            });
            let mut c = agent_at(gate);
            let g = Greeting::parse(&c.read().unwrap()).unwrap();
            c.write(&login(STAND_IN, SHA2, &g.challenge)).unwrap();
            let said = c.read().unwrap();
            let sent = server.join().unwrap();
            if asked && tls {
                assert_eq!((said, sent), (vec![1, 3], [KEY.as_bytes(), &[0]].concat()));
                continue;
            }
            assert_eq!(sent, b"");
            let said = String::from_utf8_lossy(&said).into_owned();
            let want = if asked {
                "in TLS only"
            } else {
                "require_auth=password"
            };
            assert!(said.contains(want), "{said}");
        }
    }

    /// The gate connects to the server first, so not for just anyone.
    #[test]
    #[cfg(target_os = "linux")]
    fn another_account_or_a_client_that_left_makes_no_connection() {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("mysql://127.0.0.1:{}", server.local_addr().unwrap().port());
        for left in [false, true] {
            let gate = TcpListener::bind("127.0.0.1:0").unwrap();
            let mut c = TcpStream::connect(gate.local_addr().unwrap()).unwrap();
            let (ctx, local) = gate_session(&url, me() + 1);
            if left {
                drop(c);
                handler(ctx, local)(gate.accept().unwrap().0);
            } else {
                std::thread::spawn(move || serve(ctx, gate, local));
                assert_eq!(c.read(&mut [0]).unwrap(), 0);
            }
            server.set_nonblocking(true).unwrap();
            assert!(server.accept().is_err(), "left: {left}");
        }
    }

    /// The rest of an answer, in whole packets this time.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_packet_out_of_turn_is_not_taken_for_a_login_step() {
        let url = "mysql://app@127.0.0.1:PORT/shop";
        let (gate, server) = start(url, CARRIED, |mut c| {
            c.read().unwrap();
            c.write(&[0, 0, 0, 2, 0, 0, 0]).unwrap();
            c.read().unwrap();
            assert_eq!(c.read().unwrap()[0], 0x11);
            c.seq = 5;
            c.write(&switch(NATIVE, &[b'n'; CHALLENGE])).unwrap();
            everything(c)
        });
        let mut c = agent_at(gate);
        let g = Greeting::parse(&c.read().unwrap()).unwrap();
        c.write(&login(STAND_IN, SHA2, &g.challenge)).unwrap();
        c.read().unwrap();
        c.read().unwrap();
        c.seq = 0;
        c.write(b"\x03select it").unwrap();
        c.seq = 0;
        c.write(b"\x11me\0\0\0\x2d\0mysql_native_password\0")
            .unwrap();
        let b = c.read().unwrap();
        let fresh = &b[1 + NATIVE.len() + 1..][..CHALLENGE];
        c.write(&prove(NATIVE, STAND_IN.as_bytes(), fresh).unwrap())
            .unwrap();
        assert_eq!(c.read().unwrap()[0], 0xff);
        assert_eq!(server.join().unwrap(), b"");
    }

    #[test]
    fn number_0_is_a_command_except_in_the_middle_of_a_file() {
        let (ctx, _) = gate_session("mysql://127.0.0.1", me());
        for (answered, change) in [(false, false), (true, true)] {
            let mut f = Packets::new(&ctx.patterns, b"8.0", b"");
            let mut to = Vec::new();
            f.up(&mut vec![1, 0, 0, 255, b'x'], &mut to).unwrap();
            if answered {
                f.down(&mut vec![1, 0, 0, 0, 0], &mut to).unwrap();
            }
            f.up(&mut vec![1, 0, 0, 0, 0x11], &mut to).unwrap();
            assert_eq!(f.change.is_some(), change);
        }
    }

    /// A text the agent selects can look like a request for the password.
    #[test]
    #[cfg(target_os = "linux")]
    fn an_answer_still_under_way_is_not_taken_for_a_login_step() {
        for early in [false, true] {
            let url = "mysql://app@127.0.0.1:PORT/shop";
            let (gate, server) = start(url, CARRIED, move |mut c| {
                c.read().unwrap();
                c.write(&[0, 0, 0, 2, 0, 0, 0]).unwrap();
                c.read().unwrap();
                let forged = switch(NATIVE, &[b'n'; CHALLENGE]);
                let len = [forged.len() as u8, 0, 0, 1];
                let row = [&len[..], &forged].concat();
                // The row is one packet, and holds what looks like another.
                let head = [row.len() as u8, 0, 0, 1];
                if early {
                    c.s.write_all(&head).unwrap();
                }
                std::thread::sleep(std::time::Duration::from_millis(300));
                if !early {
                    c.s.write_all(&head[..2]).unwrap();
                    std::thread::sleep(std::time::Duration::from_millis(300));
                    let _ = c.s.write_all(&head[2..]);
                }
                let _ = c.s.write_all(&row);
                everything(c)
            });
            let mut c = agent_at(gate);
            let g = Greeting::parse(&c.read().unwrap()).unwrap();
            c.write(&login(STAND_IN, SHA2, &g.challenge)).unwrap();
            c.read().unwrap();
            c.read().unwrap();
            c.seq = 0;
            c.write(b"\x03select it").unwrap();
            std::thread::sleep(std::time::Duration::from_millis(if early {
                100
            } else {
                400
            }));
            c.seq = 0;
            c.write(b"\x11me\0\0\0\x2d\0mysql_native_password\0")
                .unwrap();
            if early {
                c.s.read_exact(&mut [0; 4]).unwrap();
            }
            if let Ok(b) = c.read() {
                let fresh = &b[1 + NATIVE.len() + 1..][..CHALLENGE];
                let _ = c.write(&prove(NATIVE, STAND_IN.as_bytes(), fresh).unwrap());
            }
            assert_eq!(server.join().unwrap(), b"", "early: {early}");
        }
    }

    /// As a server checks it: from the double hash, never seeing the password.
    #[test]
    fn a_proof_is_right_for_the_password_alone() {
        let stored = sha1(&[&sha1(&[b"pw"])]);
        let p = prove(NATIVE, b"pw", THEIRS).unwrap();
        assert_eq!(sha1(&[&xor(&p, &sha1(&[THEIRS, &stored]))]), stored);
        let stored = sha256(&[&sha256(&[b"pw"])]);
        let p = prove(SHA2, b"pw", THEIRS).unwrap();
        assert_eq!(sha256(&[&xor(&p, &sha256(&[&stored, THEIRS]))]), stored);
        assert_eq!(prove("client_ed25519", b"pw", THEIRS), None);
    }

    #[test]
    fn broken_packets_are_refused_without_a_panic() {
        let whole = login(STAND_IN, NATIVE, THEIRS);
        for n in 0..whole.len() {
            let _ = Ask::parse(&whole[..n]);
            let _ = Ask::parse_change(&whole[..n], u32::MAX);
        }
        let whole = greeting(CARRIED);
        for n in 0..whole.len() {
            let _ = Greeting::parse(&whole[..n]);
        }
    }
}
