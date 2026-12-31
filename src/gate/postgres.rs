//! PostgreSQL: one binding on one loopback port.
//!
//! The agent's client logs in to the gate with the stand-in (SCRAM, so even
//! that is not sent in clear). Only then does the gate connect to the server,
//! log in with the key, and pass everything on, masking the key in what the
//! server says.
//!
//! The way from the client is loopback and needs no TLS, but many programs insist
//! on it, so it is there for those that ask, with the session's certificate.
//!
//! What the server learns about the key depends on how sure the gate is of it:
//!
//! | login          | shows the server           | used                          |
//! |----------------|----------------------------|-------------------------------|
//! | SCRAM-SHA-256  | nothing it can log in with | always; the server must prove |
//! |                |                            | that it knows the key too     |
//! | md5            | a hash that can be guessed | on a trusted link             |
//! | clear text     | the key                    | on a trusted link, and only   |
//! |                |                            | with `require_auth=password`  |
//!
//! A trusted link is TLS with a certificate for the right name, or a server on
//! this machine that is known not to run as the agent. Clear text needs the
//! operator's word on top because a database superuser can switch the server to
//! it (`pg_hba.conf`) and have the server pass the password on.
//!
//! `sslmode` in the binding means what it means to `libpq`, with `prefer` as
//! the default: this is no worse than before for the session, and the table
//! above keeps the key safe on a link that is not trusted.
//!
//! Not stopped here: an agent with the rights for it can set another password
//! (`ALTER ROLE ... PASSWORD`). That uses the key and does not reveal it, and
//! SQL can hide it from any filter.
//!
//! The server keeps a stored form of each password (`pg_authid`). A short password
//! can be guessed from it, and an md5 one is as good as the password. So the gate
//! asks the server, before the client gets to, whether this login can read it.
//!
//! - If so, the stored forms of all passwords the gate holds for PostgreSQL are
//!   masked, however short the password. SQL can still get them past the mask, one
//!   character per row or reversed, so the launch warns of such logins ([`warn`]).
//! - If not, that of a short password is left alone. The session can compute what
//!   is stored for a guess (`md5('guess' || 'role')`; the salt of a SCRAM one is
//!   told to anyone who starts a login), and a mask would say when it is right.

use std::borrow::Cow;
use std::collections::HashSet;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use ring::{digest, hmac, pbkdf2};

use super::aws::rds;
use super::net::{self, Proof, ReadHalf, WriteHalf};
use super::plan::Local;
use super::scrub::{self, b64, unb64, Patterns, Scrubber};
use super::Shared;

/// Longest wait for the next step of a login, on either side.
const LOGIN: Duration = Duration::from_secs(60);
/// Largest message in a login. Later ones are streamed and need no limit.
const LOGIN_MAX: usize = 1 << 16;
const V3_0: u32 = 3 << 16;
const SSL_REQUEST: u32 = 80_877_103;
const GSS_REQUEST: u32 = 80_877_104;
const CANCEL_REQUEST: u32 = 80_877_102;
/// What RFC 7677 asks for. Fewer rounds make a weak password easy to guess.
/// Asked only of a server that may be the wrong one: the right one has the stored
/// form anyway, and chose the rounds itself.
const ROUNDS: u32 = 4096;
const MAX_ROUNDS: u32 = 5_000_000;

/// Sent ahead of the gate's own questions, in one transaction with them, so that
/// no setting the client logged in with changes what they mean.
const AS_LOGGED_IN: &str =
    "SET LOCAL statement_timeout = 0; SET LOCAL search_path = pg_catalog; SET LOCAL SESSION AUTHORIZATION DEFAULT; ";
/// Can this login read the stored passwords: at once, or in a roundabout way (as
/// another role, from the server's files, or in a copy of the whole server)?
const CAN_READ: &str = "SELECT has_any_column_privilege('pg_authid', 'SELECT'), \
     has_any_column_privilege('pg_shadow', 'SELECT') OR EXISTS (SELECT FROM pg_roles \
     WHERE rolreplication AND rolname = session_user OR (rolsuper OR rolname IN ('pg_read_all_data', 'pg_read_server_files', \
     'pg_execute_server_program')) AND pg_has_role(session_user, oid, 'MEMBER'))";

/// Serve one binding on its loopback port until the process ends. `all` are the
/// PostgreSQL bindings of this launch.
pub fn serve(ctx: Shared, listener: TcpListener, local: Local, all: Vec<Local>) {
    let door = Arc::new(Door::new(ctx, local, all));
    loop {
        match listener.accept() {
            Ok((agent, _)) if !net::is_from(&agent, door.ctx.agent_uid) => {}
            Ok((agent, _)) => {
                let door = door.clone();
                // If no thread can start, the connection just closes.
                let _ = std::thread::Builder::new().spawn(move || {
                    let _ = door.session(agent);
                });
            }
            // Out of descriptors, most likely. Some will come back.
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
}

/// Log in once, to tell the operator if the agent could get at the password. Only
/// a short one can be guessed, so for others the server is not asked. `None` also
/// when the server cannot be reached.
pub fn warn(ctx: Shared, local: Local) -> Option<String> {
    let key = ctx
        .ring
        .unlock(&local.bind.dest, local.stand_in.as_bytes())?;
    if key.len() >= SHORT || rds::is_for(&local.bind) {
        return None;
    }
    let door = Door::new(ctx.clone(), local, Vec::new());
    let session = door.log_in(&mut io::sink(), Params::new()).ok()?;
    session.reads.then(|| {
        let Local { var, bind, .. } = &door.local;
        format!(
            "{var} logs in to {} as {}, which can read stored passwords (a superuser, or close \
             to one), and has fewer than {SHORT} characters. An agent can get the stored form \
             out in pieces and guess the password from it. Give it a long random password, or \
             bind an ordinary user",
            bind.dest.host,
            bind.user
                .as_deref()
                .unwrap_or("a user of the agent's choice"),
        )
    })
}

/// Passwords of fewer characters can be guessed from their stored form.
pub const SHORT: usize = scrub::BYTES;

struct Door {
    ctx: Shared,
    local: Local,
    all: Vec<Local>,
    /// What to mask in everything the server says.
    patterns: Patterns,
    salt: [u8; 16],
    stand_in: Keys,
    /// For clients that want TLS even here, and what ties a login to it.
    tls: Arc<rustls::ServerConfig>,
    tied: Option<Vec<u8>>,
    /// The last login, kept because deriving it takes thousands of rounds.
    login: Mutex<Option<Arc<Login>>>,
    /// The masks of the last session, and what they were made from.
    masks: Mutex<Option<(Forms, Arc<Patterns>)>>,
    /// Cancel keys of the sessions now open.
    live: Mutex<HashSet<[u8; 8]>>,
}

/// What the key turns into for one role at one server.
struct Login {
    id: Vec<u8>,
    /// Of a SCRAM login.
    salted: Option<[u8; 32]>,
    key: Vec<u8>,
}

/// A session with the server that is ready for the client's first query.
struct Session {
    up: Upstream,
    /// What the server said since the login. The client has yet to hear it.
    hello: Vec<u8>,
    cancel: Option<[u8; 8]>,
    patterns: Arc<Patterns>,
    /// Whether it can read stored passwords.
    reads: bool,
    /// What the server stores for the key, as far as the login told.
    forms: Forms,
}

/// The server's answer to a question of the gate's: rows, or SQLSTATE.
type Answer = Result<Vec<Vec<Vec<u8>>>, String>;

/// Why there is no session. Neither kind ever holds a key.
enum Fail {
    /// The server's own words, masked.
    Server(Vec<u8>),
    /// SQLSTATE and text.
    Gate(&'static str, String),
}

impl From<io::Error> for Fail {
    fn from(e: io::Error) -> Self {
        Fail::Gate("08006", format!("the connection to the server broke: {e}"))
    }
}

/// A client, plain or TLS.
struct Agent {
    r: ReadHalf,
    w: WriteHalf,
    tls: bool,
}

struct Upstream {
    r: ReadHalf,
    w: WriteHalf,
    /// What is wrong with the link, if its other end is not proven to be the
    /// right server.
    doubt: Option<String>,
    channel: Channel,
}

/// Whether a login can be tied to the TLS connection it runs on, which stops
/// anyone in between from passing it along.
enum Channel {
    Plain,
    /// TLS, but the certificate gives nothing to tie to.
    Loose,
    Tied(Vec<u8>),
}

/// Stored passwords, in the pieces that would help to guess one.
type Forms = Vec<Vec<u8>>;
type Params = Vec<(Vec<u8>, Vec<u8>)>;

enum Opening {
    Start(Params),
    Cancel([u8; 8]),
}

impl Door {
    fn new(ctx: Shared, local: Local, all: Vec<Local>) -> Self {
        let salt = random::<16>();
        let mut tls = (*ctx.local_tls).clone();
        // What clients that start with TLS at once (version 17) insist on.
        tls.alpn_protocols = vec![b"postgresql".to_vec()];
        tls.send_tls13_tickets = 0;
        let tls = Arc::new(tls);
        Self {
            patterns: ctx.ring.scrubber_for(&local.bind.dest),
            tied: net::certificate_of(&tls).and_then(|c| net::end_point(&c)),
            tls,
            stand_in: Keys::new(&salted(local.stand_in.as_bytes(), &salt, ROUNDS)),
            salt,
            ctx,
            local,
            all,
            login: Mutex::default(),
            masks: Mutex::default(),
            live: Mutex::default(),
        }
    }

    fn session(&self, agent: TcpStream) -> io::Result<()> {
        agent.set_nodelay(true)?;
        agent.set_read_timeout(Some(LOGIN))?;
        let (mut agent, opening) = self.open(agent)?;
        let params = match opening {
            Opening::Start(p) => p,
            Opening::Cancel(key) => {
                let done = self.cancel(key);
                agent.w.close();
                return done;
            }
        };
        if !self.admit(&mut agent)? {
            let text = format!(
                "password authentication failed for user \"{}\"",
                String::from_utf8_lossy(get(&params, b"user").unwrap_or_default())
            );
            let hint = format!(
                "This port belongs to vaulted-agent. Use the password it put in {}.",
                self.local.var
            );
            return refuse(agent, &error_response("28P01", &text, &hint));
        }
        let session = match self.log_in(&mut agent.w, params) {
            Ok(s) => s,
            Err(Fail::Server(body)) => return refuse(agent, &message(b'E', &body)),
            Err(Fail::Gate(code, text)) => {
                return refuse(
                    agent,
                    &error_response(code, &format!("vaulted-agent gate: {text}"), ""),
                )
            }
        };
        self.relay(agent, session)
    }

    /// Answer the client up to its startup packet, with TLS if it wants that.
    fn open(&self, sock: TcpStream) -> io::Result<(Agent, Opening)> {
        // TLS at once: its first byte could only start an impossibly long packet.
        let mut first = [0];
        sock.peek(&mut first)?;
        let mut tls = first == [0x16];
        let plain = |s| net::split_tcp(s);
        let secure = |s| net::accept_tls(self.tls.clone(), s);
        let (mut r, mut w) = if tls { secure(sock)? } else { plain(sock)? };
        // One request each for TLS and Kerberos, then the real one.
        for _ in 0..3 {
            let (code, rest) = first_packet(&mut r)?;
            match code {
                SSL_REQUEST if !tls => {
                    w.write_all(b"S")?;
                    // Nothing is buffered here: what was sent too early is not TLS.
                    (r, w) = secure(w.socket().try_clone()?)?;
                    tls = true;
                }
                GSS_REQUEST if !tls => w.write_all(b"N")?,
                CANCEL_REQUEST => {
                    let key = rest.as_slice().try_into().map_err(|_| broken())?;
                    return Ok((Agent { r, w, tls }, Opening::Cancel(key)));
                }
                version => {
                    let params = start_packet(&mut w, version, &rest)?;
                    return Ok((Agent { r, w, tls }, Opening::Start(params)));
                }
            }
        }
        Err(broken())
    }

    /// Does the client know the stand-in? Nothing goes to the server before.
    fn admit(&self, agent: &mut Agent) -> io::Result<bool> {
        let tied = self.tied.as_deref().filter(|_| agent.tls);
        let offer: &[u8] = match tied {
            Some(_) => b"SCRAM-SHA-256-PLUS\0SCRAM-SHA-256\0\0",
            None => b"SCRAM-SHA-256\0\0",
        };
        agent.w.write_all(&auth(10, offer))?;
        let Some(first) = sasl_first(&password_message(&mut agent.r)?, tied) else {
            return Ok(false);
        };
        let nonce = format!("{}{}", first.nonce, nonce());
        let ask = format!(
            "r={nonce},s={},i={ROUNDS}",
            String::from_utf8_lossy(&b64(&self.salt))
        );
        agent.w.write_all(&auth(11, ask.as_bytes()))?;
        let last = password_message(&mut agent.r)?;
        let Some((bare, proof)) = split_proof(&last) else {
            return Ok(false);
        };
        let all = format!("{},{ask},{bare}", first.bare);
        if bare != format!("c={},r={nonce}", first.tied) || !self.stand_in.check(&all, &proof) {
            return Ok(false);
        }
        let signed = b64(&self.stand_in.server_signature(&all));
        agent
            .w
            .write_all(&auth(12, &[b"v=", &signed[..]].concat()))?;
        Ok(true)
    }

    /// `require_auth`, as in `libpq`, but without it clear text is out, except
    /// for AWS logins: those come no other way and are good for minutes.
    fn permits(&self, method: &str) -> bool {
        match self.local.bind.option("require_auth") {
            None => method != "password" || rds::is_for(&self.local.bind),
            Some(l) if l.contains('!') => {
                method != "password" && !l.split(',').any(|x| x.strip_prefix('!') == Some(method))
            }
            Some(l) => l.split(',').any(|x| x == method),
        }
    }

    /// Connect to the bound server, with TLS as `sslmode` says.
    fn connect(&self) -> Result<Upstream, Fail> {
        let dest = &self.local.bind.dest;
        let (host, at) = (&dest.host, format!("{}:{}", dest.host, dest.port));
        let mode = self.local.bind.option("sslmode").unwrap_or_else(|| {
            match self.local.bind.option("ssl").as_deref() {
                Some("true" | "1" | "require" | "no-verify") => "require".into(),
                _ => "prefer".into(),
            }
        });
        let (ask, must) = match mode.as_str() {
            "disable" => (false, false),
            "allow" | "prefer" => (true, false),
            "require" | "no-verify" | "verify-ca" | "verify-full" => (true, true),
            m => return Err(Fail::Gate("08001", format!("unknown sslmode '{m}'"))),
        };
        let broken = |what: &str, e: io::Error| {
            Fail::Gate("08001", format!("cannot {what} the server at {at}: {e}"))
        };
        let net = &self.ctx.net;
        let mut tcp = net
            .tcp(host, dest.port)
            .map_err(|e| broken("connect to", e))?;
        tcp.set_read_timeout(Some(LOGIN))?;
        tcp.set_write_timeout(Some(LOGIN))?;

        let mut tls = false;
        if ask {
            tcp.write_all(&[8u32.to_be_bytes(), SSL_REQUEST.to_be_bytes()].concat())?;
            // Exactly one byte: whatever follows it must be TLS.
            let mut answer = [0];
            tcp.read_exact(&mut answer)?;
            tls = match &answer {
                b"S" => true,
                b"N" if must => {
                    let text = format!("{at} does not offer TLS, and sslmode is {mode}");
                    return Err(Fail::Gate("08001", text));
                }
                b"N" => false,
                // An error message here is not from anyone known yet.
                _ => {
                    let text = format!("{at} did not understand the request for TLS");
                    return Err(Fail::Gate("08001", text));
                }
            };
        }
        let ((r, w), doubt, channel) = if tls {
            let (up, proof) = net
                .tls_judged(host, tcp)
                .map_err(|e| broken("set up TLS with", e))?;
            let enough = match &proof {
                Proof::Name => true,
                Proof::Chain => mode != "verify-full",
                Proof::Nothing(_) => !mode.starts_with("verify"),
            };
            let doubt = match proof {
                Proof::Name => None,
                Proof::Chain => Some(format!("the certificate of {host} is for another name")),
                Proof::Nothing(why) => Some(format!(
                    "the certificate of {host} is not trusted ({why}). If the database has a CA \
                     of its own, name the CA's file in gate.conf: ca = /path/to/ca.pem for {host}"
                )),
            };
            if !enough {
                return Err(Fail::Gate("08001", doubt.unwrap_or_default()));
            }
            let end = up.conn.peer_certificates().and_then(|c| c.first());
            let channel = match end.and_then(|c| net::end_point(c)) {
                Some(hash) => Channel::Tied(hash),
                None => Channel::Loose,
            };
            (net::split_tls(up)?, doubt, channel)
        } else {
            let doubt = Some(format!("the connection to {at} is not encrypted"));
            (net::split_tcp(tcp)?, doubt, Channel::Plain)
        };
        Ok(Upstream {
            r,
            w,
            doubt,
            channel,
        })
    }

    /// Connect and log in with the key. Returns when the server is ready.
    fn log_in(&self, agent: &mut dyn Write, params: Params) -> Result<Session, Fail> {
        let own = get(&params, b"user").unwrap_or_default().to_vec();
        let role = match &self.local.bind.user {
            Some(u) => u.clone().into_bytes(),
            None => own,
        };
        let physical = get(&params, b"replication").is_some_and(|v| v != b"database");
        let mut up = self.connect()?;
        up.w.write_all(&startup(&self.for_server(params, &role)))?;
        let mut login = None;
        loop {
            let (code, data) = self.next_step(&mut up, agent)?;
            match (code, &login) {
                (0, _) => {
                    if login.is_none() && self.local.bind.option("require_auth").is_some() {
                        self.need("none", &up, false)?;
                    }
                    return self.settle(up, &role, login, physical);
                }
                (3, None) => {
                    self.need("password", &up, true)?;
                    let key = &*self.key(&role)?;
                    up.w.write_all(&message(b'p', &[key, b"\0"].concat()))?;
                    login = Some(self.login("clear", &role, b"", ROUNDS, key));
                }
                (5, None) if data.len() == 4 => {
                    self.need("md5", &up, true)?;
                    let key = &*self.key(&role)?;
                    let answer = md5_hex(&[&md5_hex(&[key, &role]), &data]);
                    up.w.write_all(&message(b'p', &[b"md5", &answer[..], b"\0"].concat()))?;
                    login = Some(self.login("md5", &role, b"", ROUNDS, key));
                }
                (10, None) => {
                    self.need("scram-sha-256", &up, false)?;
                    login = Some(self.scram(&mut up, agent, &role, &data)?);
                }
                (7..=9, _) => {
                    let text = "the server asks for a Kerberos login, not for a password";
                    return Err(Fail::Gate("28000", text.into()));
                }
                _ => {
                    return Err(protocol(&format!(
                        "it sent an unexpected login request ({code})"
                    )))
                }
            }
        }
    }

    /// Prove to the server that the gate knows the key, and make the server
    /// prove the same. The key itself is not sent.
    fn scram(
        &self,
        up: &mut Upstream,
        agent: &mut dyn Write,
        role: &[u8],
        offered: &[u8],
    ) -> Result<Arc<Login>, Fail> {
        let offers = |m: &[u8]| offered.split(|&c| c == 0).any(|o| o == m);
        let (name, flag, binding): (&[u8], _, _) = match &up.channel {
            Channel::Tied(hash) if offers(b"SCRAM-SHA-256-PLUS") => (
                b"SCRAM-SHA-256-PLUS",
                "p=tls-server-end-point,,",
                hash.clone(),
            ),
            // "I could have": a server that did offer it now knows that
            // someone in between took the offer out.
            Channel::Tied(_) => (b"SCRAM-SHA-256", "y,,", vec![]),
            _ => (b"SCRAM-SHA-256", "n,,", vec![]),
        };
        if !offers(name) {
            return Err(protocol("it offers no login method the gate knows"));
        }
        if binding.is_empty()
            && self.local.bind.option("channel_binding").as_deref() == Some("require")
        {
            let text = "the server cannot do the channel binding that the binding requires";
            return Err(Fail::Gate("28000", text.into()));
        }
        let own = nonce();
        let bare = format!("n=,r={own}");
        let first = format!("{flag}{bare}");
        let len = (first.len() as u32).to_be_bytes();
        let body = [name, b"\0", &len[..], first.as_bytes()].concat();
        up.w.write_all(&message(b'p', &body))?;

        let (11, data) = self.next_step(up, agent)? else {
            return Err(protocol("it broke off the SCRAM login"));
        };
        let (ask, nonce, salt, rounds) = server_first(&data)
            .filter(|(_, n, _, _)| n.len() > own.len() && n.starts_with(&own))
            .ok_or_else(|| protocol("its SCRAM challenge is broken"))?;
        if rounds > MAX_ROUNDS || (rounds < ROUNDS && self.distrust(up).is_some()) {
            let text = format!("the server asks for {rounds} rounds of SCRAM, which is not safe");
            return Err(Fail::Gate("28000", text));
        }
        let login = self.login("scram", role, &salt, rounds, &self.key(role)?);
        let keys = Keys::new(&login.salted.unwrap_or_default());
        let tied = b64(&[flag.as_bytes(), &binding].concat());
        let last = format!("c={},r={nonce}", String::from_utf8_lossy(&tied));
        let all = format!("{bare},{ask},{last}");
        let proof = b64(&keys.proof(&all));
        up.w.write_all(&message(b'p', &[last.as_bytes(), b",p=", &proof].concat()))?;

        let (12, data) = self.next_step(up, agent)? else {
            return Err(protocol("it broke off the SCRAM login"));
        };
        let signed = data.strip_prefix(b"v=").and_then(unb64);
        if signed.as_deref() != Some(&keys.server_signature(&all)[..]) {
            let text = "the server could not prove that it knows the password, so it may not be \
                        the right one";
            return Err(Fail::Gate("28000", text.into()));
        }
        Ok(login)
    }

    /// The next login request from the server: its code and data.
    fn next_step(&self, up: &mut Upstream, agent: &mut dyn Write) -> Result<(u32, Vec<u8>), Fail> {
        loop {
            let (kind, mut body) = read_message(&mut up.r)?;
            match kind {
                b'R' if body.len() >= 4 => {
                    let data = body.split_off(4);
                    let code = body.iter().fold(0, |n, &b| n << 8 | b as u32);
                    return Ok((code, data));
                }
                b'E' => return Err(Fail::Server(self.explain(body))),
                b'N' => {
                    self.patterns.mask_all(&mut body);
                    agent.write_all(&message(b'N', &body))?;
                }
                _ => return Err(protocol("it sent an unexpected message during the login")),
            }
        }
    }

    /// The login is done. Wait until the server is ready, and find out what to
    /// mask in this session before the client can ask for anything.
    fn settle(
        &self,
        mut up: Upstream,
        role: &[u8],
        login: Option<Arc<Login>>,
        physical: bool,
    ) -> Result<Session, Fail> {
        let mut said = Vec::new();
        let mut cancel = None;
        let mut superuser = false;
        loop {
            let (kind, body) = read_message(&mut up.r)?;
            match kind {
                b'E' => return Err(Fail::Server(self.explain(body))),
                b'K' => cancel = body.as_slice().try_into().ok(),
                b'S' if body.starts_with(b"is_superuser\0") => {
                    superuser = body.ends_with(b"\0on\0");
                }
                _ => {}
            }
            said.push((kind, body));
            if kind == b'Z' {
                break;
            }
            if said.len() > 1000 {
                return Err(protocol("it does not get ready"));
            }
        }
        let (reads, stored) = self.stored(&mut up, physical || superuser)?;
        let (long, forms) = self.forms(role, login);
        let mut mask = stored;
        if reads && mask.is_empty() {
            mask = self.others();
        }
        if reads || long {
            mask.extend(forms.iter().cloned());
        }
        let patterns = self.masks(mask);
        let mut hello = auth(0, b"");
        for (kind, mut body) in said {
            if !matches!(kind, b'K' | b'Z') {
                patterns.mask_all(&mut body);
            }
            hello.extend(message(kind, &body));
        }
        Ok(Session {
            up,
            hello,
            cancel,
            patterns,
            reads,
            forms,
        })
    }

    /// Whether this session can read stored passwords, and if it can do so at once,
    /// those of the roles the gate has a password for. `likely` is for servers that do not understand the
    /// question: poolers' consoles, other databases that speak this protocol, and
    /// connections that copy the whole server and take no SQL.
    fn stored(&self, up: &mut Upstream, likely: bool) -> Result<(bool, Forms), Fail> {
        // Not for the client to bring about: it would get other masks.
        let silent = |code: &str| {
            let text = format!("the server did not say what this user may read ({code})");
            Fail::Gate("08006", text)
        };
        let row = match self.ask(up, CAN_READ)? {
            Ok(rows) => rows.into_iter().next().unwrap_or_default(),
            Err(code) if code.starts_with("42") || code == "0A000" || code == "08P01" => {
                return Ok((likely, Vec::new()));
            }
            Err(code) => return Err(silent(&code)),
        };
        let yes = |i: usize| row.get(i).is_some_and(|v| v == b"t");
        if !yes(0) {
            return Ok((yes(1), Vec::new()));
        }
        let mut names = String::from("session_user::text");
        for r in self.all.iter().filter_map(|l| l.bind.user.as_ref()) {
            let hex: String = r.bytes().map(|b| format!("{b:02x}")).collect();
            names += &format!(", convert_from(decode('{hex}', 'hex'), 'UTF8')");
        }
        let sql = format!(
            "SELECT rolpassword FROM pg_authid WHERE rolpassword <> '' \
             AND rolname::text IN ({names})"
        );
        let rows = match self.ask(up, &sql)? {
            Ok(rows) => rows,
            // Some hosting services withhold it even so.
            Err(code) if code == "42501" => Vec::new(),
            Err(code) => return Err(silent(&code)),
        };
        Ok((true, rows.iter().flatten().flat_map(|s| parts(s)).collect()))
    }

    /// Ask the server something on the gate's own behalf.
    fn ask(&self, up: &mut Upstream, sql: &str) -> Result<Answer, Fail> {
        let text = [AS_LOGGED_IN, sql, "\0"].concat();
        up.w.write_all(&message(b'Q', text.as_bytes()))?;
        let mut answer = Ok(Vec::new());
        for _ in 0..1000 {
            let (kind, body) = read_message(&mut up.r)?;
            match (kind, &mut answer) {
                (b'D', Ok(rows)) => rows.push(row(&body).ok_or_else(broken)?),
                (b'E', _) => {
                    let code = body.split(|&c| c == 0).find_map(|f| f.strip_prefix(b"C"));
                    answer = Err(String::from_utf8_lossy(code.unwrap_or_default()).into_owned());
                }
                (b'Z', _) => return Ok(answer),
                _ => {}
            }
        }
        Err(protocol("it does not stop answering"))
    }

    /// What the server may have stored for the key, and whether the key is long
    /// enough that this helps nobody to guess it.
    fn forms(&self, role: &[u8], login: Option<Arc<Login>>) -> (bool, Forms) {
        // Without a login step the server let us in unasked.
        let (key, salted) = match &login {
            Some(l) => (l.key.clone(), l.salted),
            None => (self.key(role).unwrap_or_default().into_owned(), None),
        };
        if rds::is_for(&self.local.bind) {
            return (true, vec![key]);
        }
        let mut forms = vec![md5_hex(&[&key, role])];
        if let Some(salted) = salted {
            let keys = Keys::new(&salted);
            forms.extend([b64(&keys.stored), b64(&keys.server)]);
        }
        (key.len() >= SHORT, forms)
    }

    /// The same for the other logins that the gate has for this server.
    fn others(&self) -> Forms {
        let mut forms = Vec::new();
        for l in &self.all {
            if l.var != self.local.var && l.bind.dest == self.local.bind.dest {
                let door = Door::new(self.ctx.clone(), l.clone(), Vec::new());
                if let Ok(s) = door.log_in(&mut io::sink(), Params::new()) {
                    forms.extend(s.forms);
                }
            }
        }
        forms
    }

    /// The masks for a session: the key and these.
    fn masks(&self, mut forms: Forms) -> Arc<Patterns> {
        if let Some((_, p)) = lock(&self.masks).as_ref().filter(|(f, _)| *f == forms) {
            return p.clone();
        }
        let id = forms.clone();
        // SQL can turn the text into the bytes it stands for.
        let bytes = |f: &Vec<u8>| match f.len() {
            32 => unhex(f),
            44 => unb64(f),
            _ => None,
        };
        forms.extend(forms.iter().filter_map(bytes).collect::<Vec<_>>());
        let forms = Patterns::new(forms.iter().map(Vec::as_slice));
        let new = Arc::new(self.patterns.clone().and(&forms));
        *lock(&self.masks) = Some((id, new.clone()));
        new
    }

    /// The server's refusal. Without a word on it, "password authentication
    /// failed" sends people looking at the stand-in.
    fn explain(&self, mut body: Vec<u8>) -> Vec<u8> {
        self.patterns.mask_all(&mut body);
        let mut fields = body.split(|&c| c == 0);
        let wrong = fields.clone().any(|f| f == b"C28P01");
        if wrong && body.ends_with(b"\0\0") && !fields.any(|f| f.starts_with(b"H")) {
            body.pop();
            let var = &self.local.var;
            let hint = if rds::is_for(&self.local.bind) {
                format!(
                    "HThe server refused the AWS login made with {var}. The user needs the role \
                     rds_iam, and the AWS key the right rds-db:connect.\0\0"
                )
            } else {
                format!(
                    "HThe server refused the password that vaulted-agent holds for {var}. \
                     It may have been changed in the server or the vault.\0\0"
                )
            };
            body.extend(hint.as_bytes());
        }
        body
    }

    /// Refuse a login method that is not allowed, or that would show the key
    /// (or something to guess it from) on a link that is not trusted.
    fn need(&self, method: &str, up: &Upstream, shows: bool) -> Result<(), Fail> {
        if !self.permits(method) {
            let how = match method {
                "password" => "for the password in clear text",
                "none" => "for no password",
                m => m,
            };
            return Err(Fail::Gate(
                "28000",
                format!(
                    "the server asks {how}, which the binding of {} does not allow. If that is \
                     how this server works, add require_auth={method} to the binding's URL",
                    self.local.var
                ),
            ));
        }
        match self.distrust(up) {
            Some(why) if shows => Err(Fail::Gate(
                "28000",
                format!(
                    "the server wants a login that can give the password away ({method}), and \
                     {why}. The password was not sent. A server that stores it as scram-sha-256 \
                     never needs it"
                ),
            )),
            _ => Ok(()),
        }
    }

    /// Why the server must not learn anything it could guess the key from.
    /// Ask this only after it has answered: before that, a server on this
    /// machine may not have picked up the connection yet.
    fn distrust<'a>(&self, up: &'a Upstream) -> Option<&'a str> {
        let owner = || {
            let host = &self.local.bind.dest.host;
            self.ctx.net.local_owner(host, up.w.socket())
        };
        let why = up.doubt.as_deref()?;
        owner()
            .is_none_or(|uid| uid == self.ctx.agent_uid)
            .then_some(why)
    }

    fn key(&self, role: &[u8]) -> Result<Cow<'_, [u8]>, Fail> {
        let refused = |e: String| Fail::Gate("28000", e);
        let Local { var, bind, .. } = &self.local;
        if let Some(region) = bind.option("iam") {
            let role = String::from_utf8_lossy(role);
            let now = std::time::SystemTime::now();
            return rds::password(&self.ctx, &bind.dest, var, &role, &region, now)
                .map(|p| Cow::Owned(p.into_bytes()))
                .map_err(refused);
        }
        self.ctx
            .ring
            .unlock(&bind.dest, self.local.stand_in.as_bytes())
            .map(Cow::Borrowed)
            .ok_or_else(|| refused("no key is bound to this server".into()))
    }

    fn login(&self, how: &str, role: &[u8], salt: &[u8], rounds: u32, key: &[u8]) -> Arc<Login> {
        let id = [how.as_bytes(), role, salt, &rounds.to_be_bytes(), key].join(&0);
        if let Some(l) = lock(&self.login).as_ref().filter(|l| l.id == id) {
            return l.clone();
        }
        let new = Arc::new(Login {
            id,
            salted: (how == "scram").then(|| salted(key, salt, rounds)),
            key: key.to_vec(),
        });
        *lock(&self.login) = Some(new.clone());
        new
    }

    /// The client's settings, for the bound role. A client that was not told a
    /// database uses the name of the user it thinks it is.
    fn for_server(&self, mut params: Params, role: &[u8]) -> Params {
        let own = get(&params, b"user").unwrap_or_default().to_vec();
        let path = super::conf::unpercent(&self.local.bind.path).unwrap_or_default();
        let guessed = match get(&params, b"database") {
            None => true,
            Some(d) => d == own && own != role,
        };
        params.retain(|(k, _)| {
            k != b"user" && !k.starts_with(b"_pq_.") && !(guessed && k == b"database")
        });
        params.insert(0, (b"user".to_vec(), role.to_vec()));
        if guessed && !path.is_empty() {
            params.push((b"database".to_vec(), path.into_bytes()));
        }
        params
    }

    /// Pass everything on until either side ends.
    fn relay(&self, agent: Agent, session: Session) -> io::Result<()> {
        let (mut from, mut to) = (agent.r, agent.w);
        let Upstream { r, mut w, .. } = session.up;
        let _live = Live::new(self, session.cancel);
        to.write_all(&session.hello)?;
        for s in [to.socket(), w.socket()] {
            s.set_read_timeout(None)?;
            s.set_write_timeout(None)?;
        }
        let server = w.socket().try_clone()?;
        let client = to.socket().try_clone()?;
        std::thread::Builder::new().spawn(move || {
            let mut buf = vec![0; 1 << 16];
            loop {
                match from.read(&mut buf) {
                    Ok(n) if n > 0 => {
                        if w.write_all(&buf[..n]).is_err() {
                            let _ = client.shutdown(Shutdown::Both);
                            return;
                        }
                    }
                    // The client is done sending; the server may not be.
                    _ => return w.close(),
                }
            }
        })?;
        if to_agent(r, &mut to, &session.patterns).is_err() {
            let _ = server.shutdown(Shutdown::Both);
        }
        to.close();
        Ok(())
    }

    /// Someone wants to stop a query. Like the server, ask for the session's
    /// cancel key; unlike it, do not even connect for one that is not open here.
    fn cancel(&self, key: [u8; 8]) -> io::Result<()> {
        if !lock(&self.live).contains(&key) {
            return Ok(());
        }
        if let Ok(mut up) = self.connect() {
            up.w.write_all(&packet(&[&CANCEL_REQUEST.to_be_bytes()[..], &key].concat()))?;
            // The server closes when it is done, and clients wait for that.
            let _ = up.r.read(&mut [0]);
        }
        Ok(())
    }
}

/// Keeps a session's cancel key known for as long as the session is open.
struct Live<'a> {
    door: &'a Door,
    key: Option<[u8; 8]>,
}

impl<'a> Live<'a> {
    fn new(door: &'a Door, key: Option<[u8; 8]>) -> Self {
        lock(&door.live).extend(key);
        Self { door, key }
    }
}

impl Drop for Live<'_> {
    fn drop(&mut self) {
        if let Some(key) = &self.key {
            lock(&self.door.live).remove(key);
        }
    }
}

/// Pass on what the server sends, with keys masked inside each message, never
/// across the border of one: the framing must stay whole.
fn to_agent(mut from: ReadHalf, agent: &mut WriteHalf, patterns: &Patterns) -> io::Result<()> {
    /// Longer messages are passed on in pieces, shorter ones are kept whole.
    const WHOLE: usize = 1 << 16;
    let mut buf = vec![0; 2 * WHOLE];
    let mut have = 0;
    let mut long: Option<(usize, Scrubber)> = None;
    loop {
        let n = from.read(&mut buf[have..])?;
        if n == 0 {
            return Ok(());
        }
        have += n;
        let mut at = 0;
        let mut sent = 0;
        while at < have {
            if let Some((left, scrubber)) = &mut long {
                let take = (*left).min(have - at);
                let mut piece = scrubber.push(&buf[at..at + take]);
                *left -= take;
                at += take;
                sent = at;
                if *left == 0 {
                    piece.extend(scrubber.finish());
                    long = None;
                }
                agent.write_all(&piece)?;
                continue;
            }
            let Some(&[kind, a, b, c, d]) = buf[at..have].first_chunk::<5>() else {
                break;
            };
            let len = u32::from_be_bytes([a, b, c, d]) as usize;
            if len < 4 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let body = at + 5;
            let end = body + len - 4;
            if len > WHOLE {
                agent.write_all(&buf[sent..body])?;
                sent = body;
                at = body;
                long = Some((len - 4, Scrubber::whole(patterns)));
            } else if end <= have {
                if kind != b'Z' {
                    patterns.mask_all(&mut buf[body..end]);
                }
                at = end;
            } else {
                break;
            }
        }
        agent.write_all(&buf[sent..at])?;
        buf.copy_within(at..have, 0);
        have -= at;
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn protocol(what: &str) -> Fail {
    Fail::Gate("08P01", format!("cannot log in to the server: {what}"))
}

// Messages.

fn broken() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

/// One packet from before the startup, which has no type: its code and data.
fn first_packet(r: &mut ReadHalf) -> io::Result<(u32, Vec<u8>)> {
    let mut head = [0; 8];
    r.read_exact(&mut head)?;
    let [a, b, c, d, code @ ..] = head;
    let len = u32::from_be_bytes([a, b, c, d]) as usize;
    if !(8..=10_000).contains(&len) {
        return Err(broken());
    }
    let mut rest = vec![0; len - 8];
    r.read_exact(&mut rest)?;
    Ok((u32::from_be_bytes(code), rest))
}

fn start_packet(agent: &mut WriteHalf, version: u32, rest: &[u8]) -> io::Result<Params> {
    if version >> 16 != 3 {
        agent.write_all(&error_response(
            "0A000",
            "vaulted-agent gate: this client speaks an unknown version of the protocol",
            "",
        ))?;
        return Err(broken());
    }
    let mut words = rest.split(|&c| c == 0).map(<[u8]>::to_vec);
    let mut params = Params::new();
    while let (Some(k), Some(v)) = (words.next().filter(|k| !k.is_empty()), words.next()) {
        params.push((k, v));
    }
    // Newer clients can ask for more than 3.0 and must be told.
    let extra: Vec<_> = params
        .iter()
        .filter(|(k, _)| k.starts_with(b"_pq_."))
        .collect();
    if version != V3_0 || !extra.is_empty() {
        let mut body = [V3_0.to_be_bytes(), (extra.len() as u32).to_be_bytes()].concat();
        for (k, _) in extra {
            body.extend(k);
            body.push(0);
        }
        agent.write_all(&message(b'v', &body))?;
    }
    Ok(params)
}

fn get<'a>(params: &'a Params, name: &[u8]) -> Option<&'a [u8]> {
    params
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_slice())
}

fn packet(body: &[u8]) -> Vec<u8> {
    [&(body.len() as u32 + 4).to_be_bytes(), body].concat()
}

fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    [&[kind], &packet(body)[..]].concat()
}

fn auth(code: u32, data: &[u8]) -> Vec<u8> {
    message(b'R', &[&code.to_be_bytes(), data].concat())
}

fn startup(params: &Params) -> Vec<u8> {
    let mut body = V3_0.to_be_bytes().to_vec();
    for (k, v) in params {
        body.extend([k, &b"\0"[..], v, b"\0"].concat());
    }
    body.push(0);
    packet(&body)
}

fn error_response(code: &str, text: &str, hint: &str) -> Vec<u8> {
    let mut body = format!("SFATAL\0VFATAL\0C{code}\0M{text}\0");
    if !hint.is_empty() {
        body += &format!("H{hint}\0");
    }
    body.push('\0');
    message(b'E', body.as_bytes())
}

/// One whole message, during a login.
fn read_message(r: &mut impl Read) -> io::Result<(u8, Vec<u8>)> {
    let mut head = [0; 5];
    r.read_exact(&mut head)?;
    let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
    if !(4..=LOGIN_MAX).contains(&len) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut body = vec![0; len - 4];
    r.read_exact(&mut body)?;
    Ok((head[0], body))
}

/// What there is to hide in a `rolpassword`: `md5...` or
/// `SCRAM-SHA-256$rounds:salt$StoredKey:ServerKey`.
fn parts(stored: &[u8]) -> Forms {
    let keys = match stored.strip_prefix(b"md5") {
        Some(hash) => hash,
        None => stored.rsplit(|&c| c == b'$').next().unwrap_or(stored),
    };
    keys.split(|&c| c == b':').map(<[u8]>::to_vec).collect()
}

/// The fields of a row, NULL as nothing.
fn row(mut body: &[u8]) -> Option<Vec<Vec<u8>>> {
    let (_, rest) = body.split_first_chunk::<2>()?;
    body = rest;
    let mut fields = Vec::new();
    while let Some((len, rest)) = body.split_first_chunk::<4>() {
        let len = usize::try_from(i32::from_be_bytes(*len)).unwrap_or(0);
        fields.push(rest.get(..len)?.to_vec());
        body = &rest[len..];
    }
    Some(fields)
}

fn password_message(agent: &mut ReadHalf) -> io::Result<Vec<u8>> {
    match read_message(agent)? {
        (b'p', body) => Ok(body),
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

/// Say why, and wait a moment for the client to read it: closing on data that
/// is still under way would throw the message away.
fn refuse(mut agent: Agent, why: &[u8]) -> io::Result<()> {
    agent.w.write_all(why)?;
    agent.w.close();
    let wait = Some(Duration::from_secs(1));
    agent.w.socket().set_read_timeout(wait)?;
    let _ = agent.r.read(&mut [0; 1024]);
    Ok(())
}

// SCRAM-SHA-256 (RFC 5802, 7677), both sides, and md5.

/// The rounds of hashing that make guessing slow. Servers first normalise the
/// password (SASLprep); that changes only some non-ASCII ones, which would then
/// fail to log in here.
fn salted(password: &[u8], salt: &[u8], rounds: u32) -> [u8; 32] {
    let mut out = [0; 32];
    let rounds = std::num::NonZeroU32::new(rounds).unwrap_or(std::num::NonZeroU32::MIN);
    pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA256, rounds, salt, password, &mut out);
    out
}

struct Keys {
    client: [u8; 32],
    stored: [u8; 32],
    server: [u8; 32],
}

fn mac(key: &[u8], text: &[u8]) -> [u8; 32] {
    let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), text);
    let mut out = [0; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

fn sha256(b: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    out.copy_from_slice(digest::digest(&digest::SHA256, b).as_ref());
    out
}

fn xor(a: [u8; 32], b: [u8; 32]) -> [u8; 32] {
    std::array::from_fn(|i| a[i] ^ b[i])
}

impl Keys {
    fn new(salted: &[u8; 32]) -> Self {
        let client = mac(salted, b"Client Key");
        Self {
            client,
            stored: sha256(&client),
            server: mac(salted, b"Server Key"),
        }
    }

    fn proof(&self, all: &str) -> [u8; 32] {
        xor(self.client, mac(&self.stored, all.as_bytes()))
    }

    /// Is `proof` from someone who knows the password?
    fn check(&self, all: &str, proof: &[u8]) -> bool {
        <[u8; 32]>::try_from(proof)
            .is_ok_and(|p| sha256(&xor(p, mac(&self.stored, all.as_bytes()))) == self.stored)
    }

    fn server_signature(&self, all: &str) -> [u8; 32] {
        mac(&self.server, all.as_bytes())
    }
}

struct SaslFirst {
    bare: String,
    nonce: String,
    /// What the client must repeat at the end about the connection it is on.
    tied: String,
}

/// The client's first step. `tied` is the hash of the certificate if the client
/// was offered to tie the login to it. One that could and says it was not
/// offered is refused: someone in between has changed the offer.
fn sasl_first(body: &[u8], tied: Option<&[u8]>) -> Option<SaslFirst> {
    let end = body.iter().position(|&c| c == 0)?;
    let text = std::str::from_utf8(body.get(end + 5..)?).ok()?;
    let mut parts = text.splitn(3, ',');
    let (flag, name, bare) = (parts.next()?, parts.next()?, parts.next()?);
    let hash = match (&body[..end], flag, tied) {
        (b"SCRAM-SHA-256", "n", _) | (b"SCRAM-SHA-256", "y", None) => &[],
        (b"SCRAM-SHA-256-PLUS", "p=tls-server-end-point", Some(hash)) => hash,
        _ => return None,
    };
    let nonce = bare.split(',').nth(1)?.strip_prefix("r=")?;
    let all = [format!("{flag},{name},").as_bytes(), hash].concat();
    Some(SaslFirst {
        bare: bare.to_string(),
        nonce: nonce.to_string(),
        tied: String::from_utf8_lossy(&b64(&all)).into_owned(),
    })
}

fn split_proof(last: &[u8]) -> Option<(String, Vec<u8>)> {
    let (bare, proof) = std::str::from_utf8(last).ok()?.rsplit_once(",p=")?;
    Some((bare.to_string(), unb64(proof.as_bytes())?))
}

/// The server's challenge: as sent, and its nonce, salt and rounds.
fn server_first(data: &[u8]) -> Option<(String, String, Vec<u8>, u32)> {
    let text = std::str::from_utf8(data).ok()?;
    let mut parts = text.split(',');
    let nonce = parts.next()?.strip_prefix("r=")?;
    let salt = unb64(parts.next()?.strip_prefix("s=")?.as_bytes())?;
    let rounds = parts.next()?.strip_prefix("i=")?.parse().ok()?;
    (rounds > 0).then(|| (text.to_string(), nonce.to_string(), salt, rounds))
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0; N];
    let hex = super::serve::hex(2 * N);
    for (i, x) in b.iter_mut().enumerate() {
        *x = hex
            .get(2 * i..2 * i + 2)
            .and_then(|h| u8::from_str_radix(h, 16).ok())
            .unwrap_or_default();
    }
    b
}

fn unhex(s: &[u8]) -> Option<Vec<u8>> {
    let two = |c: &[u8]| u8::from_str_radix(std::str::from_utf8(c).ok()?, 16).ok();
    s.chunks(2).map(two).collect()
}

fn nonce() -> String {
    String::from_utf8_lossy(&b64(&random::<18>())).into_owned()
}

/// MD5 of the parts, one after the other, as hex. `ring` leaves it out, rightly;
/// old servers still log in with it.
fn md5_hex(parts: &[&[u8]]) -> Vec<u8> {
    const SHIFT: [[u32; 4]; 4] = [
        [7, 12, 17, 22],
        [5, 9, 14, 20],
        [4, 11, 16, 23],
        [6, 10, 15, 21],
    ];
    let mut text = parts.concat();
    let bits = (text.len() as u64).wrapping_mul(8);
    text.push(0x80);
    while text.len() % 64 != 56 {
        text.push(0);
    }
    text.extend(bits.to_le_bytes());
    let mut sum: [u32; 4] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
    for block in text.chunks(64) {
        let word = |i: usize| {
            u32::from_le_bytes([
                block[4 * i],
                block[4 * i + 1],
                block[4 * i + 2],
                block[4 * i + 3],
            ])
        };
        let [mut a, mut b, mut c, mut d] = sum;
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => (b & c | !b & d, i),
                1 => (d & b | !d & c, (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), 7 * i % 16),
            };
            let k = (((i + 1) as f64).sin().abs() * 4_294_967_296.0) as u32;
            let turned = a
                .wrapping_add(f)
                .wrapping_add(k)
                .wrapping_add(word(g))
                .rotate_left(SHIFT[i / 16][i % 4]);
            (a, d, c, b) = (d, c, b, b.wrapping_add(turned));
        }
        for (s, x) in sum.iter_mut().zip([a, b, c, d]) {
            *s = s.wrapping_add(x);
        }
    }
    sum.iter()
        .flat_map(|w| w.to_le_bytes())
        .flat_map(|b| format!("{b:02x}").into_bytes())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gate::{conf, core, net::Net, plan, Ctx};
    use std::sync::mpsc::{channel, Receiver, Sender};

    const KEY: &str = "R3al-Pg-Key-7f2c9e41";

    #[derive(Clone, Copy, PartialEq)]
    enum How {
        Scram(u32),
        /// Says yes, but cannot prove that it knows the key.
        Impostor,
        Md5,
        Clear,
        Iam,
        /// Lets everyone in unasked.
        Trust,
    }

    /// A fake server: how it has clients log in, and its answers to the gate.
    #[derive(Clone)]
    struct Fake {
        how: How,
        tls: Option<Arc<rustls::ServerConfig>>,
        key: &'static str,
        /// Whether the login can read `stored` at once, or could somehow; or an
        /// SQLSTATE.
        can: &'static str,
        superuser: &'static str,
        stored: Vec<String>,
    }

    /// A PostgreSQL server as far as these tests need one. Reports everything
    /// it is told, and answers a query with its own text.
    fn fake(how: How, tls: Option<Arc<rustls::ServerConfig>>) -> (u16, Receiver<Vec<u8>>) {
        start(Fake {
            how,
            tls,
            key: KEY,
            can: "ff",
            superuser: "off",
            stored: vec![],
        })
    }

    fn start(server: Fake) -> (u16, Receiver<Vec<u8>>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let (tell, told) = channel();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let (tell, server) = (tell.clone(), server.clone());
                std::thread::spawn(move || talk(s.unwrap(), server, &tell));
            }
        });
        (port, told)
    }

    fn talk(mut s: TcpStream, server: Fake, tell: &Sender<Vec<u8>>) -> Option<()> {
        let mut first = [0; 8];
        s.read_exact(&mut first).ok()?;
        assert_eq!(first[4..], SSL_REQUEST.to_be_bytes());
        match server.tls.clone() {
            Some(c) => {
                s.write_all(b"S").ok()?;
                let c = rustls::ServerConnection::new(c).unwrap();
                serve_one(rustls::StreamOwned::new(c, s), server, tell)
            }
            None => {
                s.write_all(b"N").ok()?;
                serve_one(s, server, tell)
            }
        }
    }

    fn serve_one(mut s: impl Read + Write, server: Fake, tell: &Sender<Vec<u8>>) -> Option<()> {
        let Fake { how, key, .. } = server;
        let mut len = [0; 4];
        s.read_exact(&mut len).ok()?;
        let mut start = vec![0; u32::from_be_bytes(len) as usize - 4];
        s.read_exact(&mut start).ok()?;
        tell.send(start.clone()).ok()?;
        if start[..4] == CANCEL_REQUEST.to_be_bytes() {
            return None;
        }
        let hear = |s: &mut dyn Read| {
            let (_, body) = read_message(&mut { s }).ok()?;
            tell.send(body.clone()).ok()?;
            Some(body)
        };
        match how {
            How::Md5 => {
                s.write_all(&auth(5, b"salt")).ok()?;
                let want = md5_hex(&[&md5_hex(&[key.as_bytes(), b"app"]), b"salt"]);
                assert_eq!(hear(&mut s)?, [b"md5", &want[..], b"\0"].concat());
            }
            How::Clear => {
                s.write_all(&auth(3, b"")).ok()?;
                assert_eq!(hear(&mut s)?, format!("{key}\0").as_bytes());
            }
            How::Trust => {}
            How::Iam => {
                s.write_all(&auth(3, b"")).ok()?;
                let token = String::from_utf8(hear(&mut s)?).unwrap();
                assert!(token.starts_with("db.internal:") && token.contains("&DBUser=app&"));
                assert!(token.contains("=AKIAID%2F") && !token.contains(KEY));
            }
            How::Scram(_) | How::Impostor => {
                let rounds = if let How::Scram(n) = how { n } else { ROUNDS };
                let keys = Keys::new(&salted(key.as_bytes(), b"salt", rounds));
                s.write_all(&auth(10, b"SCRAM-SHA-256\0\0")).ok()?;
                let first = sasl_first(&hear(&mut s)?, None).unwrap();
                let ask = format!("r={}more,s=c2FsdA==,i={rounds}", first.nonce);
                s.write_all(&auth(11, ask.as_bytes())).ok()?;
                let (bare, proof) = split_proof(&hear(&mut s)?).unwrap();
                let all = format!("{},{ask},{bare}", first.bare);
                assert!(keys.check(&all, &proof));
                let mut sign = keys.server_signature(&all);
                sign[0] ^= (how == How::Impostor) as u8;
                let last = [b"v=", &b64(&sign)[..]].concat();
                s.write_all(&auth(12, &last)).ok()?;
            }
        }
        s.write_all(&auth(0, b"")).ok()?;
        let status = format!("is_superuser\0{}\0", server.superuser);
        s.write_all(&message(b'S', status.as_bytes())).ok()?;
        s.write_all(&message(b'K', b"pid!key!")).ok()?;
        s.write_all(&message(b'Z', b"I")).ok()?;
        loop {
            let (_, body) = read_message(&mut s).ok()?;
            if body.starts_with(AS_LOGGED_IN.as_bytes()) {
                let field = |f: &str| packet_of(f.as_bytes());
                let mut rows = vec![];
                if body.ends_with(&[CAN_READ.as_bytes(), b"\0"].concat()) {
                    match server.can.split_at(1) {
                        (a @ ("t" | "f"), b) => rows.push([field(a), field(b)].concat()),
                        _ => {
                            let e = format!("SERROR\0C{}\0MNo\0\0", server.can);
                            s.write_all(&message(b'E', e.as_bytes())).ok()?;
                        }
                    }
                } else {
                    // The names of the other roles arrive as hex.
                    let sql = String::from_utf8_lossy(&body);
                    assert!(["'6f74686572'", "(session_user::text)"]
                        .iter()
                        .any(|x| sql.contains(x)));
                    match server.stored.first().and_then(|x| x.strip_prefix("!")) {
                        Some(code) => {
                            let e = format!("SERROR\0C{code}\0MNo\0\0");
                            s.write_all(&message(b'E', e.as_bytes())).ok()?;
                        }
                        None => rows.extend(server.stored.iter().map(|x| field(x))),
                    }
                }
                for r in rows {
                    let row = [&[0, 1 + (r.len() == 10) as u8], &r[..]].concat();
                    s.write_all(&message(b'D', &row)).ok()?;
                }
                s.write_all(&message(b'Z', b"I")).ok()?;
                continue;
            }
            let body = match body.strip_prefix(b"long ") {
                Some(b) => [&vec![b'a'; 99_990][..], b, &[b'z'; 100_000]].concat(),
                None => body,
            };
            s.write_all(&message(b'D', &body)).ok()?;
        }
    }

    fn packet_of(field: &[u8]) -> Vec<u8> {
        [&(field.len() as u32).to_be_bytes(), field].concat()
    }

    /// The gate in front of a server on `port`. Returns its own port and the
    /// stand-in.
    fn gate(url: &str, port: u16, ca: &str, agent_uid: u32) -> (u16, String) {
        open(setting(url, port, ca, agent_uid))
    }

    fn open((ctx, local): (Shared, Local)) -> (u16, String) {
        let stand_in = local.stand_in.clone();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        // Another binding for the same server, with the same password.
        let mut other = local.clone();
        other.var = "OTHER".into();
        other.bind.user = Some("other".into());
        std::thread::spawn(move || serve(ctx, l, local, vec![other]));
        (port, stand_in)
    }

    fn setting(url: &str, port: u16, ca: &str, agent_uid: u32) -> (Shared, Local) {
        setting_for(KEY, url, port, ca, agent_uid)
    }

    fn setting_for(key: &str, url: &str, port: u16, ca: &str, agent_uid: u32) -> (Shared, Local) {
        let conf = format!("resolve = db.internal = 127.0.0.1\n{ca}");
        let conf = conf::GateConf::parse(&conf).unwrap();
        let bind = conf::parse_bind(&url.replace("PORT", &port.to_string())).unwrap();
        let stand_in = super::super::serve::hex(40);
        let mut ring = core::Keyring::new();
        let var = if rds::is_for(&bind) {
            let (to, slot) = (vec![bind.dest.clone()], vec![core::Slot::Login]);
            ring.add("AWS_ACCESS_KEY_ID", b"-".into(), b"AKIAID".into(), to, slot);
            "AWS_SECRET_ACCESS_KEY"
        } else {
            "PGPASSWORD"
        };
        ring.add(
            var,
            stand_in.clone().into_bytes(),
            key.into(),
            vec![bind.dest.clone()],
            vec![core::Slot::Login],
        );
        let ctx = Arc::new(Ctx {
            patterns: ring.scrubber(),
            ring,
            net: Net::new(conf).unwrap(),
            local_tls: crate::gate::http::Ca::new()
                .unwrap()
                .local_config()
                .unwrap(),
            agent_uid,
        });
        let local = plan::Local {
            var: var.into(),
            bind,
            stand_in,
            was_url: None,
        };
        (ctx, local)
    }

    fn me() -> u32 {
        // SAFETY: no arguments, cannot fail.
        unsafe { libc::geteuid() }
    }

    /// Log in as a client. `Err` is the text of the server's refusal.
    fn client(port: u16, password: &str) -> Result<TcpStream, String> {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        s.write_all(&packet(&GSS_REQUEST.to_be_bytes())).unwrap();
        let mut no = [0];
        s.read_exact(&mut no).unwrap();
        assert_eq!(&no, b"N");
        let who = (b"user".to_vec(), b"me".to_vec());
        s.write_all(&startup(&vec![who, (b"database".to_vec(), b"me".to_vec())]))
            .unwrap();
        let next = move |s: &mut TcpStream| match read_message(s).unwrap() {
            (b'E', b) => Err(String::from_utf8(b).unwrap().replace('\0', "|")),
            (_, b) => Ok(b),
        };
        assert!(next(&mut s)?[4..].starts_with(b"SCRAM-SHA-256\0"));
        s.write_all(&message(b'p', b"SCRAM-SHA-256\0\0\0\0\x0cn,,n=,r=mine"))
            .unwrap();
        let (ask, nonce, salt, rounds) = server_first(&next(&mut s)?[4..]).unwrap();
        let keys = Keys::new(&salted(password.as_bytes(), &salt, rounds));
        let bare = format!("c=biws,r={nonce}");
        let all = format!("n=,r=mine,{ask},{bare}");
        let proof = [bare.as_bytes(), b",p=", &b64(&keys.proof(&all))].concat();
        s.write_all(&message(b'p', &proof)).unwrap();
        let signed = unb64(&next(&mut s)?[6..]).unwrap();
        assert_eq!(signed, keys.server_signature(&all));
        assert_eq!(next(&mut s)?, [0; 4]);
        assert!(next(&mut s)?.starts_with(b"is_superuser\0"));
        assert_eq!(next(&mut s)?, b"pid!key!");
        assert_eq!(next(&mut s)?, b"I");
        Ok(s)
    }

    fn ask(s: &mut TcpStream, q: &str) -> Vec<u8> {
        s.write_all(&message(b'Q', q.as_bytes())).unwrap();
        let mut head = [0; 5];
        s.read_exact(&mut head).unwrap();
        let len = u32::from_be_bytes(head[1..].try_into().unwrap());
        let mut body = vec![0; len as usize - 4];
        s.read_exact(&mut body).unwrap();
        body
    }

    #[test]
    fn the_stand_in_opens_a_session_and_the_key_stays_out_of_it() {
        let (port, told) = fake(How::Scram(4096), None);
        let (port, stand_in) = gate("postgres://app@db.internal:PORT/shop", port, "", me());
        let mut s = client(port, &stand_in).unwrap();
        assert_eq!(
            told.recv().unwrap(),
            startup(&vec![
                (b"user".to_vec(), b"app".to_vec()),
                (b"database".to_vec(), b"shop".to_vec())
            ])[4..]
        );
        assert_eq!(ask(&mut s, "select 1"), b"select 1");
        let mask = "*".repeat(KEY.len());
        assert_eq!(
            ask(&mut s, &format!("a {KEY} b")),
            format!("a {mask} b").as_bytes()
        );
        let long = String::from_utf8(ask(&mut s, &format!("long  {KEY} "))).unwrap();
        assert_eq!(long.len(), 199_990 + KEY.len() + 2);
        assert!(
            long.contains(&format!("a {mask} z")),
            "masked across pieces"
        );
        // What the server stores for this role is masked as well.
        let keys = Keys::new(&salted(KEY.as_bytes(), b"salt", 4096));
        let stored = String::from_utf8(b64(&keys.stored)).unwrap();
        assert_eq!(ask(&mut s, &stored), "*".repeat(44).as_bytes());

        // Only this session's cancel key gets through to the server.
        while told.try_recv().is_ok() {}
        for key in [b"pid!oops", b"pid!key!"] {
            let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
            let ask = [&CANCEL_REQUEST.to_be_bytes()[..], key].concat();
            c.write_all(&packet(&ask)).unwrap();
            assert_eq!(c.read(&mut [0]).unwrap(), 0);
        }
        assert!(told.recv().unwrap().ends_with(b"pid!key!"));
        assert!(told.try_recv().is_err());
    }

    /// A server that then says nothing must not hold a thread for good.
    /// Whatever its length, the password must not be there to guess offline. And a
    /// mask must not say which guess is right to someone who cannot read it.
    #[test]
    fn what_the_server_stores_for_a_short_password_is_masked_for_who_can_read_it() {
        let weak = "tiger7";
        let url = "postgres://app@db.internal:PORT/shop";
        let scram = |password: &str, salt: &[u8]| {
            let keys = Keys::new(&salted(password.as_bytes(), salt, 4096));
            [keys.stored, keys.server].map(|k| String::from_utf8(b64(&k)).unwrap())
        };
        let text = |[a, b]: &[String; 2]| format!("SCRAM-SHA-256$4096:c2FsdA==${a}:{b}");
        let own = scram(weak, b"salt");
        let elsewhere = scram(weak, b"another salt");
        let other = scram("lion8", b"salt");
        let md5 = String::from_utf8(md5_hex(&[weak.as_bytes(), b"app"])).unwrap();
        let others = String::from_utf8(md5_hex(&[weak.as_bytes(), b"other"])).unwrap();
        let session = |how, can, superuser, stored: Vec<String>| {
            let (port, told) = start(Fake {
                how,
                tls: None,
                key: weak,
                can,
                superuser,
                stored,
            });
            let (port, stand_in) = open(setting_for(weak, url, port, "", me()));
            (client(port, &stand_in), told)
        };
        let shown =
            |s: &mut TcpStream, text: &str| String::from_utf8(ask(s, text)).unwrap() == text;

        let stored = vec![text(&elsewhere), text(&other), format!("md5{md5}")];
        for how in [How::Scram(4096), How::Trust] {
            let mut s = session(how, "tt", "on", stored.clone()).0.unwrap();
            for keys in [&elsewhere, &other] {
                let whole = String::from_utf8(ask(&mut s, &text(keys))).unwrap();
                let stars = "*".repeat(44);
                assert_eq!(
                    whole,
                    format!("SCRAM-SHA-256$4096:c2FsdA==${stars}:{stars}")
                );
                for k in keys {
                    let raw = unb64(k.as_bytes()).unwrap();
                    let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
                    assert_eq!(ask(&mut s, &hex), [b'*'; 64]);
                    assert_eq!(ask(&mut s, &k[9..25]), [b'*'; 16]);
                    let wrapped = b64(format!("ab{k}").as_bytes());
                    assert!(ask(&mut s, std::str::from_utf8(&wrapped).unwrap())
                        .windows(56)
                        .any(|w| w == [b'*'; 56]));
                }
            }
            assert_eq!(ask(&mut s, &md5), [b'*'; 32]);
        }
        // Not to be read at once, but by going through another role; or a server
        // that does not know the question and says that this is a superuser.
        for (can, superuser) in [("ft", "off"), ("42883", "on")] {
            let mut s = session(How::Scram(4096), can, superuser, vec![]).0.unwrap();
            for k in own.iter().chain([&md5, &others]) {
                assert!(!shown(&mut s, k), "{can}");
            }
        }
        // An ordinary user gets no answer to a guess.
        for can in ["ff", "42883"] {
            let mut s = session(How::Scram(4096), can, "off", vec![]).0.unwrap();
            for k in own.iter().chain([&md5, &others]) {
                assert!(shown(&mut s, k), "{can}");
            }
        }
        // And cannot become one by keeping the server from answering.
        // Nor does a superuser get to see more that way.
        for (can, stored) in [("57014", vec![]), ("tt", vec!["!57014".to_string()])] {
            let e = session(How::Scram(4096), can, "off", stored).0.unwrap_err();
            assert!(e.contains("57014"), "{e}");
        }
    }

    #[test]
    fn the_operator_hears_of_a_login_that_gives_its_password_away() {
        for (key, can, want) in [
            ("tiger7", "tt", true),
            ("tiger7", "ft", true),
            ("tiger7", "ff", false),
            (KEY, "tt", false),
        ] {
            let (port, _told) = start(Fake {
                how: How::Scram(4096),
                tls: None,
                key,
                can,
                superuser: "off",
                stored: vec![],
            });
            let url = "postgres://app@db.internal:PORT/shop";
            let (ctx, local) = setting_for(key, url, port, "", me());
            let said = warn(ctx, local);
            assert_eq!(said.is_some(), want, "{said:?}");
            assert!(said.is_none_or(|s| s.starts_with("PGPASSWORD") && !s.contains(key)));
        }
    }

    #[test]
    fn a_login_has_a_time_limit_with_and_without_tls() {
        let tls = crate::gate::http::Ca::new()
            .unwrap()
            .local_config()
            .unwrap();
        for tls in [None, Some(tls)] {
            let is_tls = tls.is_some();
            let (port, _told) = fake(How::Md5, tls);
            let (ctx, local) = setting("postgres://app@db.internal:PORT/shop", port, "", me());
            let Ok(up) = Door::new(ctx, local, vec![]).connect() else {
                panic!("no connection")
            };
            assert_eq!(matches!(up.channel, Channel::Plain), !is_tls);
            let s = up.w.socket();
            assert_eq!(s.read_timeout().unwrap(), Some(LOGIN));
            assert_eq!(s.write_timeout().unwrap(), Some(LOGIN));
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn another_account_gets_no_answer() {
        let (port, _) = gate("postgres://app@db.internal:PORT/shop", 1, "", me() + 1);
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        assert_eq!(s.read(&mut [0]).unwrap(), 0);
    }

    #[test]
    fn nothing_reaches_the_server_without_the_stand_in() {
        let (port, told) = fake(How::Scram(4096), None);
        let (port, _) = gate("postgres://app@db.internal:PORT/shop", port, "", me());
        for wrong in ["guess", KEY] {
            let e = client(port, wrong).unwrap_err();
            assert!(e.contains("C28P01") && e.contains("PGPASSWORD"), "{e}");
        }
        assert!(told.recv_timeout(Duration::from_millis(100)).is_err());
    }

    #[test]
    fn an_unproven_server_gets_nothing_to_guess_the_key_from() {
        for (how, url, want) in [
            (How::Md5, "", "(md5)"),
            (How::Clear, "", "require_auth=password"),
            (How::Clear, "?require_auth=password", "(password)"),
            (How::Iam, "?iam=eu-west-1", "(password)"),
            (How::Scram(1), "", "1 rounds"),
            (How::Impostor, "", "could not prove"),
            (How::Md5, "?sslmode=require", "does not offer TLS"),
        ] {
            let (port, told) = fake(how, None);
            let url = format!("postgres://app@db.internal:PORT/shop{url}");
            // The server here runs as the agent's own account.
            let (port, stand_in) = gate(&url, port, "", me());
            let e = client(port, &stand_in).unwrap_err();
            assert!(e.contains(want) && !e.contains(KEY), "{e}");
            let told: Vec<_> = told.try_iter().collect();
            let most = match how {
                How::Impostor => 3,
                How::Scram(_) => 2,
                _ => 1,
            };
            assert!(told.len() <= most, "{want}: {told:?}");
        }
    }

    #[test]
    fn older_logins_work_with_a_server_that_proved_its_name() {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
        let ca_key = KeyPair::generate().unwrap();
        let mut ca = CertificateParams::new(vec![]).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = ca.self_signed(&ca_key).unwrap();
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec!["db.internal".into()])
            .unwrap()
            .signed_by(&key, &ca, &ca_key)
            .unwrap();
        let tls = rustls::ServerConfig::builder_with_provider(net::provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
            )
            .unwrap();
        let tls = Arc::new(tls);
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), net::to_pem(ca.der())).unwrap();
        let ca = format!("ca = {}", file.path().display());

        let full = "postgres://app@db.internal:PORT/shop?sslmode=verify-full";
        for (how, extra) in [
            (How::Scram(4096), ""),
            // The right server has the stored form, so its rounds hide nothing.
            (How::Scram(1), ""),
            (How::Md5, ""),
            (How::Clear, "&require_auth=password"),
            (How::Iam, "&iam=eu-west-1"),
        ] {
            let (port, _told) = fake(how, Some(tls.clone()));
            let (port, stand_in) = gate(&format!("{full}{extra}"), port, &ca, me());
            let mut s = client(port, &stand_in).unwrap();
            assert_eq!(ask(&mut s, "select 1"), b"select 1");
        }
        // The same server, when its CA is not known or its name is another.
        let (port, _told) = fake(How::Md5, Some(tls.clone()));
        for (url, ca, want) in [
            (full, "", "gate.conf: ca ="),
            (&*full.replace("verify-full", "require"), "", "(md5)"),
            (
                &*full.replace("db.internal", "localhost"),
                &*ca,
                "another name",
            ),
        ] {
            let (port, stand_in) = gate(url, port, ca, me());
            let e = client(port, &stand_in).unwrap_err();
            assert!(e.contains(want), "{e}");
        }
    }

    #[test]
    fn a_client_that_wants_tls_gets_it_and_can_tie_its_login_to_it() {
        let (port, _told) = fake(How::Scram(4096), None);
        let (port, stand_in) = gate("postgres://app@db.internal:PORT/shop", port, "", me());
        let net = Net::new(conf::GateConf::default()).unwrap();
        for (ask_first, plus, flag) in [
            (true, true, "p=tls-server-end-point,,"),
            (false, true, "p=tls-server-end-point,,"),
            (true, false, "n,,"),
            // Says that it was not offered PLUS. It was.
            (true, false, "y,,"),
        ] {
            let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
            if ask_first {
                s.write_all(&packet(&SSL_REQUEST.to_be_bytes())).unwrap();
                let mut yes = [0];
                s.read_exact(&mut yes).unwrap();
                assert_eq!(&yes, b"S");
            }
            let (mut s, _) = net.tls_judged("127.0.0.1", s).unwrap();
            let hash = net::end_point(&s.conn.peer_certificates().unwrap()[0]).unwrap();
            s.write_all(&startup(&vec![(b"user".to_vec(), b"me".to_vec())]))
                .unwrap();
            let offer = read_message(&mut s).unwrap().1;
            assert!(offer[4..].starts_with(b"SCRAM-SHA-256-PLUS\0"));
            let first = format!("{flag}n=,r=mine");
            let name = if plus {
                "SCRAM-SHA-256-PLUS\0"
            } else {
                "SCRAM-SHA-256\0"
            };
            let len = (first.len() as u32).to_be_bytes();
            let body = [name.as_bytes(), &len[..], first.as_bytes()].concat();
            s.write_all(&message(b'p', &body)).unwrap();
            let (kind, body) = read_message(&mut s).unwrap();
            if flag == "y,," {
                assert_eq!(kind, b'E');
                continue;
            }
            let (ask, nonce, salt, rounds) = server_first(&body[4..]).unwrap();
            let keys = Keys::new(&salted(stand_in.as_bytes(), &salt, rounds));
            let tied = if plus { &hash[..] } else { &[] };
            let tied = b64(&[flag.as_bytes(), tied].concat());
            let bare = format!("c={},r={nonce}", String::from_utf8(tied).unwrap());
            let proof = b64(&keys.proof(&format!("n=,r=mine,{ask},{bare}")));
            s.write_all(&message(b'p', &[bare.as_bytes(), b",p=", &proof].concat()))
                .unwrap();
            for _ in 0..5 {
                assert_ne!(read_message(&mut s).unwrap().0, b'E');
            }
            s.write_all(&message(b'Q', b"select 1")).unwrap();
            assert_eq!(read_message(&mut s).unwrap().1, b"select 1");
        }
        // Without a proper goodbye, clients report that cancelling failed.
        let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let (mut s, _) = net.tls_judged("127.0.0.1", s).unwrap();
        let ask = [&CANCEL_REQUEST.to_be_bytes()[..], b"unknown!"].concat();
        s.write_all(&packet(&ask)).unwrap();
        assert_eq!(s.read(&mut [0]).unwrap(), 0);
    }

    #[test]
    fn a_newer_client_is_told_to_speak_3_0() {
        let (port, _) = gate("postgres://app@db.internal:PORT/shop", 1, "", me());
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let start = [&(V3_0 + 2).to_be_bytes()[..], b"user\0me\0_pq_.x\x001\0\0"].concat();
        s.write_all(&packet(&start)).unwrap();
        let (kind, body) = read_message(&mut s).unwrap();
        assert_eq!(kind, b'v');
        assert_eq!(body, b"\0\x03\0\0\0\0\0\x01_pq_.x\0");
        assert_eq!(read_message(&mut s).unwrap().0, b'R');
    }

    #[test]
    fn scram_and_md5_match_their_standards() {
        // RFC 7677, section 3.
        let salt = unb64(b"W22ZaJ0SNY7soEsUEjb6gQ==").unwrap();
        let keys = Keys::new(&salted(b"pencil", &salt, 4096));
        let nonce = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0";
        let all = format!(
            "n=user,r=rOprNGfwEbeRWgbNEkqO,{nonce},s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096,c=biws,{nonce}"
        );
        assert_eq!(
            b64(&keys.proof(&all)),
            b"dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
        );
        assert_eq!(
            b64(&keys.server_signature(&all)),
            b"6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="
        );
        // RFC 1321, appendix A.5.
        assert_eq!(md5_hex(&[]), b"d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(
            md5_hex(&[b"mess", b"age digest"]),
            b"f96b697d7cb7938d525a2f31aaf161d0"
        );
        assert_eq!(
            md5_hex(&[&b"1234567890".repeat(8)]),
            b"57edf4a22be3c955ac49da2e2107b67a"
        );
    }
}
