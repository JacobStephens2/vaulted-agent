//! Redis (and Valkey) on a loopback port, RESP 2 and 3.
//!
//! The agent signs in with the stand-in, by `AUTH` or `HELLO n AUTH`. Until it
//! has, nothing is sent to the server and there is not even a connection.
//! After that every command is looked at, because a client may sign in again
//! at any time: the stand-in in the password's place of those two commands
//! becomes the key, and nowhere else.
//!
//! Ways a Redis hands its own password out, and what is done about each:
//! - Any reply: masked there if it is long enough (`Keyring::scrubber_for`).
//!   The next two hide a short one as well, by where it stands and not by what
//!   it is, so that they do not say whether a guess is right.
//! - `CONFIG GET requirepass` (and `masterauth`, often the same password): the
//!   value shown is always `********`.
//! - `ACL GETUSER` and `ACL LIST` show its unsalted SHA-256, enough to test
//!   guesses against. After one of them, everything that looks like such a hash
//!   is masked on that connection.
//! - Scripts could turn a reply around before it is masked, but Redis refuses
//!   `CONFIG` and `ACL` in scripts.
//! - A Redis before version 6 does not know `HELLO` and repeats its arguments.
//!   They are cut off.
//! - `REPLICAOF` and its relatives make the server send `masterauth` to an
//!   address of the caller's choice (`FAILOVER` alone too: to a replica, which
//!   anyone can claim to be). Refused, though in cluster mode a script
//!   can still call `CLUSTER`: give an agent an account without `@admin` there.
//! - `ACL SETUSER` and `CONFIG SET requirepass` make a new password the agent
//!   would know. Refused, as making keys is everywhere in the gate.
//!
//! `allow_key_making = HOST` lifts the last two.

use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};

use super::plan::Local;
use super::relay::{self, Filter, Link, Masker};
use super::scrub::{self, Patterns};
use super::stored;
use super::{Ctx, Shared};

/// Most a command may take up that the gate has to read whole, and anything
/// sent before signing in. Redis itself allows less before.
const SMALL: usize = 64 * 1024;
/// Redis' own limits: elements of a command, bytes of one.
const MOST_ARGS: u64 = i32::MAX as u64;
const LONGEST: u64 = 1 << 40;

struct Port {
    ctx: Shared,
    local: Local,
    patterns: Patterns,
    may_make_keys: bool,
}

/// Serve one binding on its loopback port until the process ends.
pub fn serve(ctx: Shared, listener: TcpListener, local: Local) {
    relay::accept(listener, ctx.agent_uid, handler(ctx, local));
}

fn handler(ctx: Shared, local: Local) -> impl Fn(TcpStream) + Send + Sync + 'static {
    let may_make_keys = ctx
        .net
        .conf()
        .allow_key_making
        .contains(&local.bind.dest.host);
    let port = Port {
        patterns: ctx.ring.scrubber_for(&local.bind.dest),
        ctx,
        local,
        may_make_keys,
    };
    move |s| {
        let _ = port.session(s);
    }
}

impl Port {
    fn session(&self, agent: TcpStream) -> io::Result<()> {
        // The first byte of a TLS connection, and of no command.
        let mut first = [0u8; 1];
        let mut agent = match agent.peek(&mut first)? {
            1 if first == [0x16] => relay::tls_for_agent(&self.ctx, agent)?,
            _ => Link::Plain(agent),
        };
        let Some(first) = self.wait_for_login(&mut agent)? else {
            return Ok(());
        };
        let mut up = match self.connect() {
            Ok(up) => up,
            Err(e) => {
                let e = e.replace(['\r', '\n'], " ");
                return agent.write_all(format!("-ERR vaulted-agent gate: {e}\r\n").as_bytes());
            }
        };
        let Some(key) = self.key() else {
            return agent.write_all(b"-ERR vaulted-agent gate: no password for this server\r\n");
        };
        let mut f = Resp {
            port: self,
            key,
            command: Command::Start,
            reply: Reply::Start,
            raw_next: false,
            settings: false,
            secret_next: false,
            mask: Masker::new(&self.patterns),
        };
        relay::relay(&mut agent, &mut up, &mut f, first).map(|_| ())
    }

    fn connect(&self) -> Result<Link, String> {
        let (ctx, dest): (&Ctx, _) = (&self.ctx, &self.local.bind.dest);
        let tls = relay::tls_option(&self.local.bind.query);
        // An AUTH is the password itself, so a server elsewhere gets it over
        // TLS or not at all, also when the URL says redis://.
        let s = relay::dial(ctx, dest)?;
        if tls == Some(true) || (tls.is_none() && !relay::is_here(&ctx.net, &dest.host)) {
            relay::secured(ctx, dest, s, false)
        } else {
            relay::plain(ctx, dest, s)
        }
    }

    fn key(&self) -> Option<&[u8]> {
        self.ctx
            .ring
            .unlock(&self.local.bind.dest, self.local.stand_in.as_bytes())
    }

    /// Answer as a Redis with a password does, until a command carries the
    /// stand-in. Returns everything from that command on, or `None` if the
    /// agent went away.
    fn wait_for_login(&self, agent: &mut Link) -> io::Result<Option<Vec<u8>>> {
        let mut buf = Vec::new();
        let mut scratch = [0u8; 4096];
        loop {
            while !buf.is_empty() {
                let (args, len) = match take(&buf) {
                    Ok(Some(c)) => c,
                    Ok(None) => break,
                    Err(e) => {
                        agent.write_all(format!("-ERR Protocol error: {e}\r\n").as_bytes())?;
                        return Ok(None);
                    }
                };
                let answer: &str = match name(&args).as_slice() {
                    b"" => "",
                    b"AUTH" | b"HELLO" => match password_at(&args) {
                        Some(i) if args[i] == self.local.stand_in.as_bytes() => {
                            return Ok(Some(buf))
                        }
                        Some(_) => {
                            "-WRONGPASS invalid username-password pair or user is disabled.\r\n"
                        }
                        None if name(&args) == b"AUTH" => {
                            "-ERR wrong number of arguments for 'auth' command\r\n"
                        }
                        None => {
                            "-NOAUTH HELLO must be called with the client already authenticated, \
                             otherwise the HELLO <proto> AUTH <user> <pass> option can be used to \
                             authenticate the client and select the RESP protocol version at the \
                             same time\r\n"
                        }
                    },
                    b"QUIT" => {
                        agent.write_all(b"+OK\r\n")?;
                        return Ok(None);
                    }
                    b"RESET" => "+RESET\r\n",
                    _ => "-NOAUTH Authentication required.\r\n",
                };
                agent.write_all(answer.as_bytes())?;
                buf.drain(..len);
            }
            match agent.read(&mut scratch)? {
                0 => return Ok(None),
                n => buf.extend_from_slice(&scratch[..n]),
            }
        }
    }
}

fn name(args: &[Vec<u8>]) -> Vec<u8> {
    args.first()
        .map(|n| n.to_ascii_uppercase())
        .unwrap_or_default()
}

/// Where in `AUTH [user] password` or `HELLO n ... AUTH user password` the
/// password stands.
fn password_at(args: &[Vec<u8>]) -> Option<usize> {
    if name(args) == b"AUTH" {
        return (2..=3).contains(&args.len()).then(|| args.len() - 1);
    }
    let mut i = 2;
    while i < args.len() {
        if args[i].eq_ignore_ascii_case(b"AUTH") {
            return (i + 2 < args.len()).then_some(i + 2);
        }
        i += 2; // SETNAME name
    }
    None
}

/// Commands the gate reads whole. All others pass as they come.
const LOOKED_AT: &[&[u8]] = &[
    b"AUTH",
    b"HELLO",
    b"ACL",
    b"CONFIG",
    b"REPLICAOF",
    b"SLAVEOF",
    b"FAILOVER",
    b"CLUSTER",
    b"SYNC",
    b"PSYNC",
];

/// Does Redis take `name` for one of them?
fn is_looked_at(name: &[u8]) -> bool {
    let name = name.split(|&c| c == 0).next().unwrap_or_default();
    LOOKED_AT.iter().any(|c| c.eq_ignore_ascii_case(name))
}

/// Settings whose value `CONFIG GET` shows and nobody should see.
const SECRET_SETTINGS: &[&[u8]] = &[
    b"requirepass",
    b"masterauth",
    b"primaryauth",
    b"tls-key-file-pass",
    b"tls-client-key-file-pass",
];

/// Where the agent's bytes stand.
enum Command {
    Start,
    /// This many arguments to come.
    Args(u64),
    /// Inside an argument: bytes left of it, arguments after it.
    Body(u64, u64),
}

/// Where the server's bytes stand.
enum Reply {
    Start,
    /// Inside a string: bytes left of it.
    Body(u64),
    /// Inside one that is not shown: bytes left with its line end.
    Skip(u64),
    /// A replication stream, or something this does not know. Masked as one
    /// long string.
    Raw,
}

struct Resp<'a> {
    port: &'a Port,
    key: &'a [u8],
    command: Command,
    reply: Reply,
    raw_next: bool,
    /// The agent has asked for settings on this connection, so the string after
    /// the name of a secret one is never shown.
    settings: bool,
    secret_next: bool,
    mask: Masker<'a>,
}

impl Resp<'_> {
    /// The command as the server should get it.
    fn rewrite(&mut self, mut args: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        let is = |i: usize, s: &str| {
            args.get(i)
                .is_some_and(|a| a.eq_ignore_ascii_case(s.as_bytes()))
        };
        // Redis compares names as C does, up to a zero byte: to it, `GET\0x` can
        // be `GET`.
        let login = matches!(name(&args).as_slice(), b"AUTH" | b"HELLO");
        let names = if login { 1 } else { args.len() };
        if args.first().is_some_and(|a| is_looked_at(a))
            && args.iter().take(names).any(|a| a.contains(&0))
        {
            return vec![b"A zero byte here is refused by the vaulted-agent gate".to_vec()];
        }
        let refused = match name(&args).as_slice() {
            b"AUTH" | b"HELLO" => {
                self.sign_in(&mut args);
                None
            }
            b"ACL" => {
                if is(1, "GETUSER") || is(1, "LIST") {
                    self.mask.stored = stored::redis;
                }
                is(1, "SETUSER").then_some("ACL SETUSER")
            }
            b"CONFIG" => {
                self.settings |= is(1, "GET");
                (is(1, "SET") && (2..args.len()).step_by(2).any(|i| is(i, "requirepass")))
                    .then_some("CONFIG SET requirepass")
            }
            b"REPLICAOF" | b"SLAVEOF" => (!(is(1, "NO") && is(2, "ONE"))).then_some("REPLICAOF"),
            b"FAILOVER" => (!is(1, "ABORT")).then_some("FAILOVER"),
            b"CLUSTER" => is(1, "MEET").then_some("CLUSTER MEET"),
            b"SYNC" | b"PSYNC" if self.by_place() => {
                return vec![
                    b"Replication is refused by the vaulted-agent gate: with a password of \
                      fewer than 16 characters, or after CONFIG GET"
                        .to_vec(),
                ];
            }
            b"SYNC" | b"PSYNC" => {
                self.raw_next = true;
                None
            }
            _ => None,
        };
        match refused {
            // An unknown command fails at the server, so its answer comes in
            // its turn and a transaction it is in fails as a whole. Redis
            // repeats 128 characters of the name.
            Some(what) if !self.port.may_make_keys => vec![format!(
                "{what} is refused by the vaulted-agent gate; allow_key_making = {} in gate.conf \
                 allows it",
                self.port.local.bind.dest.host
            )
            .into_bytes()],
            _ => args,
        }
    }

    /// Is something hidden by where it stands in a reply? Then every reply has
    /// to be read as what it is, not as [`Reply::Raw`].
    fn by_place(&self) -> bool {
        self.settings || scrub::secret_part(self.key).len() < scrub::BYTES
    }

    fn sign_in(&self, args: &mut Vec<Vec<u8>>) {
        let Some(at) = password_at(args) else { return };
        if args[at] != self.port.local.stand_in.as_bytes() {
            return;
        }
        args[at] = self.key.to_vec();
        if let Some(user) = &self.port.local.bind.user {
            if at == 1 {
                args.insert(1, user.clone().into_bytes());
            } else {
                args[at - 1] = user.clone().into_bytes();
            }
        }
        // A Redis before version 6 knows no users.
        if args[0].eq_ignore_ascii_case(b"AUTH") && args[1] == b"default" && args.len() == 3 {
            args.remove(1);
        }
    }

    /// One header line of the reply at the front of `b`, or a line that is the
    /// whole reply. Returns its length with the line end.
    fn reply_line(&mut self, b: &mut [u8], to: &mut Vec<u8>) -> usize {
        let Some(end) = line_end(b) else { return 0 };
        match b[0] {
            // Text.
            b'+' | b'-' => {
                to.push(b[0]);
                let mut text = &mut b[1..end];
                if text.starts_with(b"ERR unknown command") {
                    let args = b", with args beginning with";
                    let n = text.windows(args.len()).position(|w| w == args);
                    text = &mut text[..n.unwrap_or(end - 1)];
                }
                self.mask.unit(text, true, to);
                to.extend_from_slice(b"\r\n");
            }
            // A length, and a string (or a piece of one) after it.
            b'$' | b'!' | b'=' | b';' => {
                // Without a length there is no string: `$-1`, `$?`.
                let n = number(&b[1..end]);
                let secret = std::mem::take(&mut self.secret_next);
                if let (true, Some(n @ 1..)) = (secret, n) {
                    to.extend_from_slice(b"$8\r\n********\r\n");
                    self.reply = Reply::Skip(n + 2);
                    return end + 2;
                }
                if let (true, Some(n @ ..=32)) = (self.settings, n) {
                    let Some(name) = b.get(end + 2..end + 4 + n as usize) else {
                        return 0;
                    };
                    self.secret_next = SECRET_SETTINGS
                        .iter()
                        .any(|s| name[..n as usize].eq_ignore_ascii_case(s));
                }
                to.extend_from_slice(&b[..end + 2]);
                if let Some(n) = n {
                    self.reply = Reply::Body(n);
                }
            }
            // Numbers and the lengths of lists.
            b':' | b'*' | b'%' | b'~' | b'>' | b'|' | b'_' | b'#' | b',' | b'(' | b'.' => {
                to.extend_from_slice(&b[..end + 2]);
            }
            _ => {
                self.reply = Reply::Raw;
                return 0;
            }
        }
        end + 2
    }
}

impl Filter for Resp<'_> {
    fn up(&mut self, from: &mut Vec<u8>, to: &mut Vec<u8>) -> io::Result<()> {
        let bad = |e: &str| io::Error::new(io::ErrorKind::InvalidData, e.to_string());
        let mut at = 0;
        while at < from.len() {
            let b = &from[at..];
            match self.command {
                Command::Start => match peek(b).map_err(bad)? {
                    Peek::Wait => break,
                    Peek::Whole => match take(b).map_err(bad)? {
                        None => break,
                        Some((args, len)) => {
                            if !args.is_empty() {
                                put(&self.rewrite(args), to);
                            }
                            at += len;
                        }
                    },
                    Peek::Pass { header, args } => {
                        to.extend_from_slice(&b[..header]);
                        at += header;
                        self.command = Command::Args(args);
                    }
                },
                Command::Args(0) => self.command = Command::Start,
                Command::Args(left) => match length(b, b'$', LONGEST).map_err(bad)? {
                    None => break,
                    Some((n, header)) => {
                        to.extend_from_slice(&b[..header]);
                        at += header;
                        self.command = Command::Body(n + 2, left - 1);
                    }
                },
                Command::Body(left, args) => {
                    let n = b.len().min(usize::try_from(left).unwrap_or(usize::MAX));
                    to.extend_from_slice(&b[..n]);
                    at += n;
                    self.command = match left - n as u64 {
                        0 => Command::Args(args),
                        left => Command::Body(left, args),
                    };
                }
            }
        }
        from.drain(..at);
        Ok(())
    }

    fn down(&mut self, from: &mut Vec<u8>, to: &mut Vec<u8>) -> io::Result<()> {
        let mut at = 0;
        while at < from.len() {
            match self.reply {
                // An answer of more than a megabyte in one line gets here, and
                // so does CONFIG GET after PSYNC.
                Reply::Raw if self.by_place() => {
                    let text = "a reply the gate cannot read, on a connection where it must";
                    return Err(io::Error::other(text));
                }
                Reply::Raw => {
                    self.mask.unit(&mut from[at..], false, to);
                    at = from.len();
                }
                Reply::Start => {
                    if self.raw_next {
                        self.reply = Reply::Raw;
                        continue;
                    }
                    match self.reply_line(&mut from[at..], to) {
                        0 if matches!(self.reply, Reply::Raw) => {}
                        // A line without an end is not a reply. Only a reply
                        // of a kind unknown here could get this long.
                        0 if from.len() - at > 16 * SMALL => self.reply = Reply::Raw,
                        0 => break,
                        n => at += n,
                    }
                }
                Reply::Skip(left) => {
                    let n = (from.len() - at).min(usize::try_from(left).unwrap_or(usize::MAX));
                    at += n;
                    self.reply = match left - n as u64 {
                        0 => Reply::Start,
                        left => Reply::Skip(left),
                    };
                }
                Reply::Body(0) => {
                    if from.len() - at < 2 {
                        break;
                    }
                    to.extend_from_slice(&from[at..at + 2]);
                    at += 2;
                    self.reply = Reply::Start;
                }
                Reply::Body(left) => {
                    let n = (from.len() - at).min(usize::try_from(left).unwrap_or(usize::MAX));
                    let left = left - n as u64;
                    self.mask.unit(&mut from[at..at + n], left == 0, to);
                    at += n;
                    self.reply = Reply::Body(left);
                }
            }
        }
        from.drain(..at);
        Ok(())
    }

    fn holding(&self) -> bool {
        matches!(self.reply, Reply::Raw) && self.mask.is_open()
    }

    fn settle(&mut self, to: &mut Vec<u8>) {
        if self.holding() {
            self.mask.unit(&mut [], true, to);
        }
    }
}

/// Position of the `\r\n` that ends the line at the front of `b`.
fn line_end(b: &[u8]) -> Option<usize> {
    let mut from = 0;
    while let Some(n) = b[from..].iter().position(|&c| c == b'\r') {
        match b.get(from + n + 1) {
            Some(b'\n') => return Some(from + n),
            Some(_) => from += n + 1,
            None => return None,
        }
    }
    None
}

/// Digits only: Redis takes neither a plus sign nor leading zeros here, and
/// what the two sides read differently could hide a command from this one.
fn number(b: &[u8]) -> Option<u64> {
    if b.is_empty() || b.len() > 18 || (b[0] == b'0' && b.len() > 1) {
        return None;
    }
    b.iter().try_fold(0u64, |n, c| {
        c.is_ascii_digit().then(|| n * 10 + u64::from(c - b'0'))
    })
}

/// `$12\r\n` or `*3\r\n`: the number and the length of the line. `None` if it is
/// not all there.
fn length(b: &[u8], kind: u8, most: u64) -> Result<Option<(u64, usize)>, &'static str> {
    if b.first().is_some_and(|&c| c != kind) {
        return Err("expected '$'");
    }
    match line_end(&b[..b.len().min(32)]) {
        None if b.len() >= 32 => Err("invalid length"),
        None => Ok(None),
        Some(end) => match number(&b[1..end]) {
            Some(n) if n <= most => Ok(Some((n, end + 2))),
            _ => Err("invalid length"),
        },
    }
}

enum Peek {
    /// Too little to tell.
    Wait,
    /// Read it with [`take`].
    Whole,
    /// Of no interest: pass on `header` bytes, then `args` arguments.
    Pass { header: usize, args: u64 },
}

/// Is the command at the front of `b` one to look at?
fn peek(b: &[u8]) -> Result<Peek, &'static str> {
    if b[0] != b'*' {
        return Ok(Peek::Whole);
    }
    // A count of nothing, which Redis skips.
    if b.starts_with(b"*0\r\n") || b.starts_with(b"*-1\r\n") {
        return Ok(Peek::Whole);
    }
    if b"*-1\r\n".starts_with(b) {
        return Ok(Peek::Wait);
    }
    let Some((args, header)) = length(b, b'*', MOST_ARGS)? else {
        return Ok(Peek::Wait);
    };
    let Some((n, line)) = length(&b[header..], b'$', LONGEST)? else {
        return Ok(Peek::Wait);
    };
    let start = header + line;
    // Ten bytes: the longest of the names, and a zero byte that ends it for Redis.
    let Some(got) = b.get(start..start + n.min(10) as usize) else {
        return Ok(Peek::Wait);
    };
    if is_looked_at(got) {
        return Ok(Peek::Whole);
    }
    Ok(Peek::Pass { header, args })
}

type Whole = (Vec<Vec<u8>>, usize);

/// A whole command of up to [`SMALL`] bytes from the front of `b`: its
/// arguments and its length. `None` if it is not all there.
fn take(b: &[u8]) -> Result<Option<Whole>, &'static str> {
    let wait = if b.len() > SMALL {
        Err("too big a command for the vaulted-agent gate here")
    } else {
        Ok(None)
    };
    if b[0] != b'*' {
        let Some(n) = b.iter().position(|&c| c == b'\n') else {
            return wait;
        };
        let line = b[..n].strip_suffix(b"\r").unwrap_or(&b[..n]);
        return Ok(Some((
            split(line).ok_or("unbalanced quotes in request")?,
            n + 1,
        )));
    }
    for none in [&b"*0\r\n"[..], b"*-1\r\n"] {
        if b.starts_with(none) {
            return Ok(Some((Vec::new(), none.len())));
        }
    }
    if b"*-1\r\n".starts_with(b) {
        return Ok(None);
    }
    let Some((count, mut at)) = length(b, b'*', MOST_ARGS)? else {
        return wait;
    };
    let mut args = Vec::new();
    for _ in 0..count {
        let Some((n, line)) = length(&b[at..], b'$', LONGEST)? else {
            return wait;
        };
        at += line;
        if n > SMALL as u64 {
            return Err("invalid bulk length");
        }
        let n = n as usize;
        if b.len() < at + n + 2 {
            return wait;
        }
        args.push(b[at..at + n].to_vec());
        at += n + 2;
    }
    Ok(Some((args, at)))
}

/// Split an inline command as Redis' `sdssplitargs` does. `None` for quotes
/// that do not close.
fn split(line: &[u8]) -> Option<Vec<Vec<u8>>> {
    // C's isspace, and a zero byte ends the line there.
    let space = |c: u8| matches!(c, b' ' | b'\t'..=b'\r');
    let line = line.split(|&c| c == 0).next().unwrap_or_default();
    let mut args = Vec::new();
    let mut i = 0;
    loop {
        while line.get(i).is_some_and(|&c| space(c)) {
            i += 1;
        }
        if i >= line.len() {
            return Some(args);
        }
        let mut arg = Vec::new();
        let mut quote = 0u8;
        loop {
            let c = line.get(i).copied();
            match (quote, c) {
                (0, None) => break,
                (_, None) => return None,
                (0, Some(c)) if space(c) => break,
                (0, Some(c @ (b'"' | b'\''))) => quote = c,
                (0, Some(c)) => arg.push(c),
                (b'"', Some(b'\\')) => {
                    let hex = (line.get(i + 1) == Some(&b'x'))
                        .then(|| line.get(i + 2..i + 4))
                        .flatten()
                        .filter(|h| h.iter().all(u8::is_ascii_hexdigit))
                        .and_then(|h| u8::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok());
                    if let Some(byte) = hex {
                        arg.push(byte);
                        i += 3;
                    } else if let Some(&next) = line.get(i + 1) {
                        arg.push(match next {
                            b'n' => b'\n',
                            b'r' => b'\r',
                            b't' => b'\t',
                            b'b' => 8,
                            b'a' => 7,
                            c => c,
                        });
                        i += 1;
                    } else {
                        arg.push(b'\\');
                    }
                }
                (b'\'', Some(b'\\')) if line.get(i + 1) == Some(&b'\'') => {
                    arg.push(b'\'');
                    i += 1;
                }
                (q, Some(c)) if c == q => {
                    if line.get(i + 1).is_some_and(|&c| !space(c)) {
                        return None;
                    }
                    i += 1;
                    break;
                }
                (_, Some(c)) => arg.push(c),
            }
            i += 1;
        }
        args.push(arg);
    }
}

fn put(args: &[Vec<u8>], to: &mut Vec<u8>) {
    to.extend(format!("*{}\r\n", args.len()).into_bytes());
    for a in args {
        to.extend(format!("${}\r\n", a.len()).into_bytes());
        to.extend_from_slice(a);
        to.extend_from_slice(b"\r\n");
    }
}

#[cfg(test)]
mod tests {
    use super::super::relay::tests::{me, session, KEY, STAND_IN};
    use super::*;

    fn cmd(args: &[&str]) -> Vec<u8> {
        let mut b = Vec::new();
        let args: Vec<Vec<u8>> = args.iter().map(|a| a.as_bytes().to_vec()).collect();
        put(&args, &mut b);
        b
    }

    fn port(url: &str) -> Port {
        let (ctx, local) = session(url, me() + 1);
        Port {
            patterns: ctx.ring.scrubber_for(&local.bind.dest),
            ctx,
            local,
            may_make_keys: false,
        }
    }

    fn with(p: &Port, run: impl FnOnce(&mut Resp)) {
        run(&mut Resp {
            port: p,
            key: KEY.as_bytes(),
            command: Command::Start,
            reply: Reply::Start,
            raw_next: false,
            settings: false,
            secret_next: false,
            mask: Masker::new(&p.patterns),
        });
    }

    fn up(url: &str, sent: &[u8]) -> Vec<u8> {
        let p = port(url);
        let mut whole = Vec::new();
        with(&p, |f| f.up(&mut sent.to_vec(), &mut whole).unwrap());
        // However it is cut up, the server gets the same.
        for size in [1, 2, 7, 33] {
            let (mut from, mut to) = (Vec::new(), Vec::new());
            with(&p, |f| {
                for c in sent.chunks(size) {
                    from.extend_from_slice(c);
                    f.up(&mut from, &mut to).unwrap();
                }
            });
            assert_eq!(to, whole, "pieces of {size}");
        }
        whole
    }

    #[test]
    fn the_stand_in_becomes_the_key_in_a_login_and_nowhere_else() {
        let url = "redis://app@127.0.0.1";
        let want = cmd(&["AUTH", "app", KEY]);
        assert_eq!(up(url, &cmd(&["AUTH", STAND_IN])), want);
        assert_eq!(up(url, &cmd(&["AUTH", "me", STAND_IN])), want);
        assert_eq!(up(url, format!("AUTH {STAND_IN}\r\n").as_bytes()), want);
        assert_eq!(
            up(url, format!("\"\\x41UTH\" '{STAND_IN}'\n").as_bytes()),
            want
        );
        assert_eq!(
            up("redis://127.0.0.1", &cmd(&["AUTH", "default", STAND_IN])),
            cmd(&["AUTH", KEY])
        );
        assert_eq!(
            up(
                url,
                &cmd(&["HELLO", "3", "SETNAME", "AUTH", "AUTH", "x", STAND_IN])
            ),
            cmd(&["HELLO", "3", "SETNAME", "AUTH", "AUTH", "app", KEY])
        );
        for other in [
            &["SET", "k", STAND_IN][..],
            &["AUTH", "other"],
            &["HELLO", "3", "SETNAME", STAND_IN],
            &["CONFIG", "GET", "requirepass"],
            &["REPLICAOF", "NO", "ONE"],
            &["FAILOVER", "ABORT"],
            &["SET", "k", "a\0b"],
        ] {
            assert_eq!(up(url, &cmd(other)), cmd(other));
        }
    }

    #[test]
    fn a_zero_byte_in_a_value_is_no_name() {
        assert_eq!(
            up("redis://127.0.0.1", b"SET k \"a\\x00b\"\r\n"),
            cmd(&["SET", "k", "a\0b"])
        );
    }

    #[test]
    fn a_pipeline_keeps_its_order() {
        let sent = [
            cmd(&["AUTH", STAND_IN]),
            cmd(&["SET", "k", &"v".repeat(500)]),
            b"PING\r\n\r\n*0\r\n".to_vec(),
            cmd(&["GET", "k"]),
        ]
        .concat();
        let want = [
            cmd(&["AUTH", KEY]),
            cmd(&["SET", "k", &"v".repeat(500)]),
            cmd(&["PING"]),
            cmd(&["GET", "k"]),
        ]
        .concat();
        assert_eq!(up("redis://127.0.0.1", &sent), want);
    }

    #[test]
    fn calls_that_send_the_password_elsewhere_or_make_one_are_refused() {
        for c in [
            &["replicaof", "127.0.0.1", "7000"][..],
            &["SLAVEOF", "h", "1"],
            &["ACL", "SETUSER", "me", "on"],
            &["CONFIG", "SET", "maxmemory", "0", "RequirePass", "x"],
            &["FAILOVER", "TO", "h", "1"],
            &["FAILOVER"],
            &["FAILOVER", "TIMEOUT", "9"],
            // To Redis, a name ends at a zero byte.
            &["replicaof\0x", "h", "1"],
            &["ACL", "SETUSER\0", "me", "on"],
            &["CONFIG", "SET", "requirepass\0", "x"],
            &["CONFIG", "GET\0", "requirepass"],
            &["AUTH\0", STAND_IN],
            &["CLUSTER", "MEET", "h", "1"],
        ] {
            let got = up("redis://127.0.0.1", &cmd(c));
            let got = String::from_utf8(got).unwrap();
            assert!(
                got.starts_with("*1\r\n") && got.contains("refused by"),
                "{got}"
            );
        }
    }

    #[test]
    fn a_command_the_two_sides_could_read_differently_is_an_error() {
        let p = port("redis://127.0.0.1");
        for b in [
            &b"*01\r\n$4\r\nPING\r\n"[..],
            b"*+1\r\n$4\r\nPING\r\n",
            b"*1\rX$4\r\nPING\r\n                               ",
            b"*1\r\n:4\r\nPING\r\n",
            b"*2\r\n$3\r\nGET\r\n$-1\r\n",
            b"\"a\"b c\r\n",
        ] {
            with(&p, |f| {
                assert!(f.up(&mut b.to_vec(), &mut Vec::new()).is_err(), "{b:?}");
            });
        }
    }

    #[test]
    fn replies_are_masked_and_none_waits_for_the_next() {
        let p = port("redis://127.0.0.1");
        let sent = format!(
            "+OK\r\n-ERR no {KEY}\r\n*2\r\n$11\r\nrequirepass\r\n${}\r\n{KEY}\r\n:12\r\n$-1\r\n\
             %1\r\n+k\r\n_\r\n$0\r\n\r\n$5\r\n{}\r\n",
            KEY.len(),
            &KEY[..5]
        );
        let want = sent.replace(KEY, &"*".repeat(KEY.len()));
        for size in 1..sent.len() {
            let (mut from, mut to) = (Vec::new(), Vec::new());
            with(&p, |f| {
                for c in sent.as_bytes().chunks(size) {
                    from.extend_from_slice(c);
                    f.down(&mut from, &mut to).unwrap();
                }
            });
            assert_eq!(String::from_utf8(to).unwrap(), want, "pieces of {size}");
            assert!(from.is_empty());
        }
    }

    #[test]
    fn a_short_password_and_its_hash_are_hidden_by_where_they_stand() {
        let p = port("redis://127.0.0.1");
        let hash = "0123456789abcdef".repeat(4);
        let asked = [
            cmd(&["CONFIG", "GET", "*"]),
            cmd(&["ACL", "GETUSER", "default"]),
        ]
        .concat();
        let sent = format!(
            "*6\r\n$11\r\nrequirepass\r\n$3\r\nabc\r\n$10\r\nmasterauth\r\n$0\r\n\r\n\
             $4\r\nport\r\n$3\r\nabc\r\n*1\r\n$64\r\n{hash}\r\n"
        );
        let want = sent
            .replacen("$3\r\nabc", "$8\r\n********", 1)
            .replace(&hash, &"*".repeat(64));
        for size in 1..sent.len() {
            let (mut from, mut to) = (Vec::new(), Vec::new());
            with(&p, |f| {
                f.up(&mut asked.clone(), &mut Vec::new()).unwrap();
                for c in sent.as_bytes().chunks(size) {
                    from.extend_from_slice(c);
                    f.down(&mut from, &mut to).unwrap();
                }
            });
            assert_eq!(String::from_utf8(to).unwrap(), want, "pieces of {size}");
        }
    }

    #[test]
    fn a_short_password_has_no_other_way_out() {
        let p = port("redis://127.0.0.1");
        let short = |f: &mut Resp, sent: &[&str], reply: String| {
            f.key = b"abc";
            f.up(&mut cmd(sent), &mut Vec::new()).unwrap();
            let mut to = Vec::new();
            let ok = f.down(&mut reply.into_bytes(), &mut to).is_ok();
            (ok, String::from_utf8(to).unwrap())
        };
        // Redis 5 answers so.
        let echo = "-ERR unknown command `HELLO`, with args beginning with: `3`, `AUTH`, \
                    `default`, `abc`, \r\n";
        with(&p, |f| {
            let (ok, to) = short(f, &["HELLO", "3", "AUTH", "default", STAND_IN], echo.into());
            assert!(ok);
            assert_eq!(to, "-ERR unknown command `HELLO`\r\n");
        });
        // Replies are not read one by one after these, so nothing else may come.
        let secret = "*2\r\n$11\r\nrequirepass\r\n$3\r\nabc\r\n";
        with(&p, |f| {
            let mut to = Vec::new();
            f.key = b"abc";
            f.up(&mut cmd(&["PSYNC"]), &mut to).unwrap();
            assert!(String::from_utf8(to).unwrap().contains("refused by"));
            let (_, to) = short(f, &["CONFIG", "GET", "*"], secret.into());
            assert!(!to.contains("abc"), "{to}");
        });
        with(&p, |f| {
            let (ok, _) = short(f, &["EVAL"], format!("+{}", "x".repeat(17 * SMALL)));
            assert!(!ok);
        });
        // The key is long, but the server's own password may not be.
        with(&p, |f| {
            f.up(&mut cmd(&["PSYNC"]), &mut Vec::new()).unwrap();
            f.up(&mut cmd(&["CONFIG", "GET", "*"]), &mut Vec::new())
                .unwrap();
            let mut to = Vec::new();
            assert!(f.down(&mut secret.into(), &mut to).is_err());
            assert!(to.is_empty());
        });
    }

    /// The whole way, against a server that says what it was sent.
    #[test]
    fn nothing_reaches_the_server_before_the_stand_in() {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("redis://127.0.0.1:{}", server.local_addr().unwrap().port());
        let gate = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = gate.local_addr().unwrap();
        let (ctx, local) = session(&url, me() + 1);
        std::thread::spawn(move || relay::accept(gate, me(), handler(ctx, local)));

        let mut c = TcpStream::connect(at).unwrap();
        let mut b = [0u8; 256];
        let mut ask = |c: &mut TcpStream, q: &[u8]| {
            c.write_all(q).unwrap();
            let n = c.read(&mut b).unwrap();
            String::from_utf8_lossy(&b[..n]).into_owned()
        };
        assert!(ask(&mut c, b"PING\r\n").starts_with("-NOAUTH"));
        assert!(ask(&mut c, &cmd(&["AUTH", "wrong"])).starts_with("-WRONGPASS"));
        server.set_nonblocking(true).unwrap();
        assert!(server.accept().is_err(), "the server saw a connection");

        if cfg!(target_os = "linux") {
            server.set_nonblocking(false).unwrap();
            let fake = std::thread::spawn(move || {
                let (mut s, _) = server.accept().unwrap();
                let mut got = vec![0u8; cmd(&["AUTH", KEY]).len()];
                s.read_exact(&mut got).unwrap();
                s.write_all(format!("-ERR what is {KEY}\r\n").as_bytes())
                    .unwrap();
                got
            });
            let said = ask(&mut c, &cmd(&["AUTH", STAND_IN]));
            assert_eq!(said, format!("-ERR what is {}\r\n", "*".repeat(KEY.len())));
            assert_eq!(fake.join().unwrap(), cmd(&["AUTH", KEY]));
        } else {
            assert!(ask(&mut c, &cmd(&["AUTH", STAND_IN])).contains("TLS"));
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn another_account_gets_no_answer() {
        let gate = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut c = TcpStream::connect(gate.local_addr().unwrap()).unwrap();
        let (ctx, local) = session("redis://127.0.0.1", me() + 1);
        std::thread::spawn(move || serve(ctx, gate, local));
        assert_eq!(c.read(&mut [0]).unwrap(), 0);
    }

    /// Some programs are set to use TLS and nothing else.
    #[test]
    fn an_agent_that_insists_on_tls_gets_it() {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("redis://127.0.0.1:{}", server.local_addr().unwrap().port());
        let gate = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = gate.local_addr().unwrap();
        let (ctx, local) = session(&url, me() + 1);
        let net = ctx.clone();
        std::thread::spawn(move || relay::accept(gate, me(), handler(ctx, local)));
        let s = TcpStream::connect(at).unwrap();
        let (mut c, _) = net.net.tls_judged("localhost", s).unwrap();
        let mut b = [0u8; 9];
        c.write_all(b"PING\r\n").unwrap();
        c.read_exact(&mut b).unwrap();
        assert_eq!(&b, b"-NOAUTH A");
        if cfg!(target_os = "linux") {
            std::thread::spawn(move || {
                let mut s = server.accept().unwrap().0;
                let mut got = vec![0u8; cmd(&["AUTH", KEY]).len()];
                s.read_exact(&mut got).unwrap();
                s.write_all(b"+OK from the server\r\n").unwrap();
            });
            c.write_all(&cmd(&["AUTH", STAND_IN])).unwrap();
            let mut rest = Vec::new();
            let _ = c.read_to_end(&mut rest);
            assert!(rest.ends_with(b"+OK from the server\r\n"));
        }
    }
}
