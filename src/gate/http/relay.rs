//! One intercepted connection: the agent on one side, a service on the other.
//!
//! One thread, two sockets that never block, and `poll`. Either side may talk at
//! any time: a service can answer while the upload still runs. A side is read
//! only when everything for the other side has left, so at most a few buffers
//! are in memory however large the transfer is.
//!
//! Each connection of the agent has one connection to the service, and they end
//! together, so clients see the same life cycle as without the gate.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::body::{self, Body, Smuggling};
use super::catch::Catch;
use super::gzip::Repack;
use super::head;
use super::range::Cut;
use super::reply::{self, Then};
use super::request::{self, refuse, Expected, Parsed, Refusal, Request};
use super::ws::Frames;
use super::Web;
use crate::gate::aws::BodyMode;
use crate::gate::core::Dest;
use crate::gate::jwt::{self, Live};
use crate::gate::net::{self, TlsUp};
use crate::gate::scrub::{Patterns, Scrubber};

const PIECE: usize = 64 * 1024;

/// A TLS connection whose socket does not block.
pub struct Peer {
    conn: rustls::Connection,
    sock: TcpStream,
    /// Nothing more will come from it.
    ended: bool,
    /// Nothing more can be sent to it.
    deaf: bool,
}

impl Peer {
    pub fn new(conn: rustls::Connection, sock: TcpStream) -> io::Result<Self> {
        sock.set_nonblocking(true)?;
        let mut p = Peer {
            conn,
            sock,
            ended: false,
            deaf: false,
        };
        p.conn.set_buffer_limit(None);
        Ok(p)
    }

    /// Read once and append what was decrypted.
    fn receive(&mut self, buf: &mut [u8], into: &mut Vec<u8>) -> io::Result<()> {
        match self.sock.read(buf) {
            Ok(0) => self.ended = true,
            Ok(n) => self.decrypt(&buf[..n], into)?,
            Err(e) if again(&e) => {}
            Err(_) => self.ended = true,
        }
        Ok(())
    }

    /// Give `wire` to TLS and append the plain text that comes out.
    pub fn decrypt(&mut self, mut wire: &[u8], into: &mut Vec<u8>) -> io::Result<()> {
        loop {
            let state = self.conn.process_new_packets().map_err(io::Error::other)?;
            let n = state.plaintext_bytes_to_read();
            if n > 0 {
                let at = into.len();
                into.resize(at + n, 0);
                self.conn.reader().read_exact(&mut into[at..])?;
            }
            if state.peer_has_closed() {
                self.ended = true;
            }
            if wire.is_empty() || self.ended {
                return Ok(());
            }
            self.conn.read_tls(&mut wire)?;
        }
    }

    fn send(&mut self, data: &[u8]) {
        // Writing to a TLS connection without a limit only copies.
        if !self.deaf && self.conn.writer().write_all(data).is_err() {
            self.deaf = true;
        }
    }

    fn flush(&mut self) {
        while self.unsent() {
            match self.conn.write_tls(&mut self.sock) {
                Ok(0) => self.deaf = true,
                Ok(_) => {}
                Err(e) if again(&e) => return,
                Err(_) => self.deaf = true,
            }
        }
    }

    fn unsent(&self) -> bool {
        !self.deaf && self.conn.wants_write()
    }

    /// Finish TLS as the server, with the bytes that came early.
    pub fn accept(&mut self, early: &[u8], into: &mut Vec<u8>) -> io::Result<()> {
        let mut buf = vec![0; 16 * 1024];
        self.sock.set_nonblocking(false)?;
        self.sock.set_read_timeout(Some(HANDSHAKE))?;
        self.sock.set_write_timeout(Some(HANDSHAKE))?;
        let done = self.decrypt(early, into).and_then(|()| {
            while self.conn.is_handshaking() {
                self.flush();
                if self.deaf || self.ended {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                let n = self.sock.read(&mut buf)?;
                self.ended = n == 0;
                self.decrypt(&buf[..n], into)?;
            }
            Ok(())
        });
        // Also after a failure: the alert says what was wrong.
        self.flush();
        self.sock.set_nonblocking(true)?;
        done
    }

    /// Send all that is left and say goodbye. With `more` the agent may still
    /// be sending; closing on it at once would destroy the answer on its way.
    fn part(mut self, more: bool) {
        self.conn.send_close_notify();
        let _ = self.sock.set_nonblocking(false);
        let _ = self.sock.set_write_timeout(Some(HANDSHAKE));
        self.flush();
        let _ = self.sock.shutdown(Shutdown::Write);
        if more {
            let until = Instant::now() + LINGER;
            let mut buf = vec![0; PIECE];
            let _ = self.sock.set_read_timeout(Some(LINGER));
            while Instant::now() < until && self.sock.read(&mut buf).is_ok_and(|n| n > 0) {}
        }
    }
}

/// The longest answer with an access token in it.
const MOST_TOKEN: usize = 1024 * 1024;
/// A reply no longer than this is sent on when it is complete, so that one with
/// a key in it can be answered with the reason.
const MOST_HELD: u64 = 64 * 1024;
const HANDSHAKE: Duration = Duration::from_secs(30);
const LINGER: Duration = Duration::from_secs(3);

fn again(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted | io::ErrorKind::TimedOut
    )
}

/// What is happening with the agent's request.
enum Ask {
    Head,
    /// Taking in the whole body, because the head cannot be signed without it.
    Collect {
        head: Box<Parsed>,
        body: Body,
        data: Vec<u8>,
        most: usize,
    },
    Body {
        body: Body,
        chunked: bool,
        mode: BodyMode,
    },
    Sent,
}

/// What is happening with the service's reply.
enum Tell<'p> {
    /// None is due.
    Idle,
    Head,
    Body {
        body: Body,
        chunked: bool,
        gzip: Option<Box<Repack>>,
        cut: Option<Cut>,
        /// Read to its end before any of it is sent on.
        whole: Option<Vec<u8>>,
        catch: Option<Catch>,
        scrub: Scrubber<'p>,
    },
    Frames(Frames<'p>),
}

/// How a connection comes to its end.
enum Stop {
    /// Everything was delivered.
    Done,
    /// Say why, if the reply has not begun yet; else cut the line.
    Refuse(Refusal),
    /// One side is gone.
    Cut,
    /// Go on with these keys, or with those there are when something comes.
    Renew(Option<Arc<Live>>),
}

impl From<Refusal> for Stop {
    fn from(r: Refusal) -> Self {
        Stop::Refuse(r)
    }
}

struct Relay<'a> {
    web: &'a Web,
    /// The keys as they were when the current request began.
    live: &'a Live,
    to: &'a Dest,
    client: Peer,
    up: Peer,
    /// Received and not yet used.
    from_client: Vec<u8>,
    from_up: Vec<u8>,
    ask: Ask,
    tell: Tell<'a>,
    asked: Expected,
    /// The reply to the current request has begun to go out.
    begun: bool,
    /// The head of a reply that may still turn out to hold a key, and what came
    /// after it.
    held: Option<Vec<u8>>,
    /// All of the reply will be there soon, so `held` can wait for it.
    short: bool,
    /// A `100 Continue` went out for the current request.
    continued: bool,
    /// Replies delivered on this connection.
    served: usize,
    close: bool,
    /// The body being sent, and whether this connection may serve another request.
    hidden: Smuggling,
    /// There is more to unpack, once the agent has taken what it was sent.
    unpacking: bool,
    /// It has waited for something since it got its parts.
    heard: bool,
    /// `live` was chosen for the next request.
    settled: bool,
}

/// Relay until one side ends. `early` is what the agent sent already.
pub fn run(web: &Web, to: &Dest, client: Peer, early: Vec<u8>, up: TlsUp) -> io::Result<()> {
    let (conn, sock) = up.into_parts();
    let mut up = Peer::new(conn.into(), sock)?;
    let mut from_up = Vec::new();
    up.decrypt(&[], &mut from_up)?;
    let mut buf = vec![0; PIECE];
    let mut parts = (client, up, early, from_up, 0);
    let mut next = None;
    loop {
        let settled = next.is_some();
        let live = next.take().unwrap_or_else(|| web.tokens.live());
        let Some((p, n)) = relay(web, &live, settled, to, parts, &mut buf) else {
            return Ok(());
        };
        (parts, next) = (p, n);
        // Many connections may be idle, and old keys take up memory.
        drop(live);
        if next.is_none() {
            let hear = libc::POLLIN;
            wait_for(&[(&parts.0.sock, hear), (&parts.1.sock, hear)], -1);
        }
    }
}

/// The two sides, what was received from each, and the replies delivered.
type Parts = (Peer, Peer, Vec<u8>, Vec<u8>, usize);

/// Relay until one side ends. The parts come back when there is nothing to do,
/// and, with the keys it needs, when a request comes that needs others than
/// `live`. If `settled`, those for the next request are `live`.
fn relay(
    web: &Web,
    live: &Live,
    settled: bool,
    to: &Dest,
    parts: Parts,
    buf: &mut [u8],
) -> Option<(Parts, Option<Arc<Live>>)> {
    let (client, up, from_client, from_up, served) = parts;
    let mut r = Relay {
        web,
        live,
        to,
        client,
        up,
        from_client,
        from_up,
        ask: Ask::Head,
        tell: Tell::Idle,
        asked: Expected::default(),
        begun: false,
        held: None,
        short: false,
        continued: false,
        served,
        close: false,
        hidden: Smuggling::default(),
        unpacking: false,
        heard: false,
        settled,
    };
    let stop = loop {
        if let Err(stop) = r.step() {
            break stop;
        }
        if let Err(stop) = r.wait(buf) {
            break stop;
        }
        r.heard = true;
    };
    if let Stop::Renew(next) = stop {
        let parts = (r.client, r.up, r.from_client, r.from_up, r.served);
        return Some((parts, next));
    }
    let more = matches!(r.ask, Ask::Body { .. } | Ask::Collect { .. }) || !r.from_client.is_empty();
    match stop {
        Stop::Done => r.client.part(more),
        Stop::Refuse(why) if !r.begun => answer(web, r.client, &why),
        Stop::Cut => {
            // What came before the line broke has been looked at.
            r.release();
            r.client.flush();
        }
        Stop::Refuse(_) | Stop::Renew(_) => {}
    }
    None
}

/// Answer the request that `client` has sent, or is about to send, and close.
pub fn refuse_all(web: &Web, mut client: Peer, mut early: Vec<u8>, why: &Refusal) {
    // Some clients take an answer that comes before the question for an error.
    let mut buf = vec![0; PIECE];
    while matches!(head::end(&early), Ok(None)) && !client.ended {
        if !wait_for(
            &[(&client.sock, libc::POLLIN)],
            HANDSHAKE.as_millis() as i32,
        ) || client.receive(&mut buf, &mut early).is_err()
        {
            return;
        }
    }
    answer(web, client, why);
}

fn answer(web: &Web, mut client: Peer, why: &Refusal) {
    let text = format!("vaulted-agent gate: {}", why.why);
    // Both places where the clients of web services look for a message.
    let json = serde_json::json!({
        "message": text,
        "error": { "message": text, "type": "vaulted_agent_gate", "code": why.status },
    });
    let (kind, body) = why
        .body
        .clone()
        .unwrap_or_else(|| ("application/json", json.to_string()));
    let mut all = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        why.status,
        super::reason(why.status),
        body.len()
    )
    .into_bytes();
    web.tokens.live().patterns.mask_all(&mut all);
    client.send(&all);
    client.part(true);
}

/// Wait until one of the sockets is ready. `ms < 0` waits for ever.
fn wait_for(socks: &[(&TcpStream, i16)], ms: i32) -> bool {
    let mut fds: Vec<libc::pollfd> = socks
        .iter()
        .map(|(s, events)| libc::pollfd {
            // Hang-ups are reported even if not asked for, so a socket nobody
            // wants to hear from is left out.
            fd: if *events == 0 { -1 } else { s.as_raw_fd() },
            events: *events,
            revents: 0,
        })
        .collect();
    // SAFETY: `fds` is a valid array of that length for the whole call.
    unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, ms) > 0 }
}

impl Relay<'_> {
    /// Send what is ready, wait for something to happen, receive it.
    fn wait(&mut self, buf: &mut [u8]) -> Result<(), Stop> {
        if !self.short {
            self.release();
        }
        self.up.flush();
        self.client.flush();
        if self.client.deaf {
            return Err(Stop::Cut);
        }
        let idle = matches!((&self.ask, &self.tell), (Ask::Head, Tell::Idle));
        let nothing = self.from_client.is_empty() && !self.client.unsent() && !self.up.unsent();
        if self.heard && idle && nothing {
            return Err(Stop::Renew(None));
        }
        if self.unpacking && !self.client.unsent() {
            self.unpacking = false;
            return Ok(());
        }
        let hear_client = !self.up.unsent() && self.from_client.len() < 2 * head::MAX;
        let hear_up = !self.client.unsent() && !self.up.ended;
        let events = |hear: bool, p: &Peer| {
            (if hear { libc::POLLIN } else { 0 }) | (if p.unsent() { libc::POLLOUT } else { 0 })
        };
        if hear_client && matches!(self.ask, Ask::Body { .. } | Ask::Collect { .. }) {
            net::acknowledge(&self.client.sock);
        }
        wait_for(
            &[
                (&self.client.sock, events(hear_client, &self.client)),
                (&self.up.sock, events(hear_up, &self.up)),
            ],
            -1,
        );
        if hear_client {
            self.client
                .receive(buf, &mut self.from_client)
                .map_err(|_| Stop::Cut)?;
            if self.client.ended {
                return Err(Stop::Cut);
            }
        }
        if hear_up {
            self.up
                .receive(buf, &mut self.from_up)
                .map_err(|e| self.bad_reply(&e.to_string()))?;
        }
        Ok(())
    }

    fn bad_reply(&self, why: &str) -> Stop {
        Stop::Refuse(refuse(
            502,
            format!("the reply of {} was refused: {why}", self.to.host),
        ))
    }

    /// Do all that can be done with what has been received.
    fn step(&mut self) -> Result<(), Stop> {
        loop {
            let before = (self.from_client.len(), self.from_up.len());
            self.ask()?;
            self.tell()?;
            if matches!((&self.ask, &self.tell), (Ask::Sent, Tell::Idle)) {
                self.ask = Ask::Head;
            }
            if before == (self.from_client.len(), self.from_up.len()) {
                return Ok(());
            }
        }
    }

    fn ask(&mut self) -> Result<(), Stop> {
        let input = &mut self.from_client;
        if input.is_empty() {
            return Ok(());
        }
        if let Tell::Frames(_) = self.tell {
            self.up.send(input);
            input.clear();
            return Ok(());
        }
        let bad = |why| refuse(400, format!("this request is not valid HTTP: {why}"));
        match &mut self.ask {
            Ask::Sent => {}
            Ask::Head => {
                // Old clients send an empty line after a form.
                while input.starts_with(b"\r\n") {
                    input.drain(..2);
                }
                self.begun = false;
                self.continued = false;
                let Some(n) = head::end(input).map_err(bad)? else {
                    return Ok(());
                };
                if !std::mem::take(&mut self.settled) {
                    let tokens = &self.web.tokens;
                    let signed = head::parse(&input[..n]).ok().and_then(|(line, h)| {
                        let (method, target) = head::request_line(line).ok()?;
                        if jwt::call(&self.live.ring, self.to, method, target).is_some() {
                            return None;
                        }
                        head::all(&h, "authorization")
                            .find_map(|v| tokens.sign(self.live, self.to, v))
                    });
                    let next = signed.unwrap_or_else(|| tokens.live());
                    if !std::ptr::eq(&*next, self.live) {
                        return Err(Stop::Renew(Some(next)));
                    }
                }
                let raw: Vec<u8> = input.drain(..n).collect();
                let (ctx, to) = (&self.web.ctx, self.to);
                let head = request::parse(ctx, to, &raw)?;
                let body = head.body();
                match head.needs_body(ctx, to) {
                    Some(most) if !body.done() => {
                        if head.waits {
                            self.client.send(b"HTTP/1.1 100 Continue\r\n\r\n");
                        }
                        self.ask = Ask::Collect {
                            head: Box::new(head),
                            body,
                            data: Vec::new(),
                            most,
                        };
                    }
                    need => {
                        let r = head.finish(ctx, &self.live.ring, to, need.map(|_| &[][..]))?;
                        self.send_head(r);
                    }
                }
            }
            Ask::Collect {
                body, data, most, ..
            } => {
                body.read(input, data).map_err(bad)?;
                if data.len() > *most {
                    let why = format!("for this call the body may be {most} bytes at most");
                    return Err(refuse(413, why).into());
                }
                if body.done() {
                    let Ask::Collect { head, data, .. } =
                        std::mem::replace(&mut self.ask, Ask::Sent)
                    else {
                        return Ok(());
                    };
                    let ring = &self.live.ring;
                    let mut r = head.finish(&self.web.ctx, ring, self.to, Some(&data))?;
                    let chunked = r.chunked;
                    let data = r.other_body.take().map_or(data, String::into_bytes);
                    self.send_head(r);
                    self.ask = Ask::Sent;
                    self.hidden.watch(&data);
                    if chunked {
                        let mut out = Vec::with_capacity(data.len() + 32);
                        body::chunk(&mut out, &data);
                        body::last_chunk(&mut out, &Vec::new());
                        self.up.send(&out);
                    } else {
                        self.up.send(&data);
                    }
                }
            }
            Ask::Body {
                body,
                chunked,
                mode,
            } => {
                let mut data = Vec::new();
                body.read(input, &mut data).map_err(bad)?;
                self.hidden.watch(&data);
                if let BodyMode::Rechunk(signer) = mode {
                    // Too late to say why: the head has gone out.
                    data = signer.push(&data).map_err(|_| Stop::Cut)?;
                    if body.done() {
                        data.extend(signer.finish().map_err(|_| Stop::Cut)?);
                    }
                }
                if *chunked {
                    let mut out = Vec::with_capacity(data.len() + 32);
                    body::chunk(&mut out, &data);
                    if body.done() {
                        body::last_chunk(&mut out, &body.trailers);
                    }
                    data = out;
                }
                self.up.send(&data);
                if body.done() {
                    self.ask = Ask::Sent;
                }
            }
        }
        Ok(())
    }

    fn send_head(&mut self, r: Request) {
        self.up.send(&r.head);
        self.hidden = Smuggling::default();
        self.asked = r.reply;
        self.tell = Tell::Head;
        self.ask = if r.body.done() {
            Ask::Sent
        } else {
            Ask::Body {
                body: r.body,
                chunked: r.chunked,
                mode: r.mode,
            }
        };
    }

    fn tell(&mut self) -> Result<(), Stop> {
        match &mut self.tell {
            Tell::Idle => {
                if self.up.ended || !self.from_up.is_empty() {
                    return Err(Stop::Done);
                }
            }
            Tell::Head => return self.tell_head(),
            Tell::Frames(f) => {
                let mut out = Vec::new();
                let read = f.push(&mut self.from_up, &mut out);
                self.client.send(&out);
                if read.is_err() {
                    return Err(Stop::Cut);
                }
                if self.up.ended {
                    return Err(Stop::Done);
                }
            }
            Tell::Body {
                body,
                chunked,
                gzip,
                cut,
                whole,
                catch,
                scrub,
            } => {
                // A little gzip can become very much, so one piece at a time.
                let later = match gzip {
                    Some(_) if self.client.unsent() => {
                        self.unpacking = true;
                        return Ok(());
                    }
                    Some(_) => self.from_up.split_off(self.from_up.len().min(4096)),
                    None => Vec::new(),
                };
                let mut data = Vec::new();
                let read = body.read(&mut self.from_up, &mut data);
                self.from_up.extend(later);
                if read.is_err() {
                    return Err(Stop::Cut);
                }
                let end = self.up.ended && (gzip.is_none() || self.from_up.is_empty());
                let last = body.done() || (end && body.is_until_close());
                if end && !last {
                    // Cut the line, so that the agent sees it is incomplete.
                    return Err(Stop::Cut);
                }
                if let (Some(all), Some((call, sent))) = (whole, &self.asked.token) {
                    all.append(&mut data);
                    if all.len() > MOST_TOKEN {
                        return Err(Stop::Cut);
                    }
                    if last {
                        data = self.web.tokens.receive(*call, self.to, sent, all);
                        body.trailers.clear();
                    }
                }
                if data.is_empty() && !last {
                    return Ok(());
                }
                if let Some(gzip) = gzip {
                    data = gzip.unpack(&data, last).map_err(|_| Stop::Cut)?;
                }
                scrub.more(body.more(&self.from_up));
                let mut clean = scrub.push(&data);
                if last {
                    clean.extend(scrub.finish());
                }
                // After the scrubber, as the key that is bound is no new one.
                if catch.as_mut().is_some_and(|c| c.sees(&clean)) {
                    let watch = self.asked.catch.take();
                    return Err(watch.map_or(Stop::Cut, |w| Stop::Refuse(w.refusal)));
                }
                if let Some(cut) = cut {
                    clean = cut.apply(clean);
                }
                if let Some(gzip) = gzip {
                    clean = gzip.pack(&clean, last);
                }
                if *chunked {
                    let mut out = Vec::with_capacity(clean.len() + 32);
                    body::chunk(&mut out, &clean);
                    if last {
                        let mut end = Vec::new();
                        body::last_chunk(&mut end, &body.trailers);
                        self.live.patterns.mask_all(&mut end);
                        out.extend(end);
                    }
                    clean = out;
                }
                match &mut self.held {
                    Some(held) => held.append(&mut clean),
                    None => self.client.send(&clean),
                }
                if last {
                    return self.told();
                }
            }
        }
        Ok(())
    }

    fn tell_head(&mut self) -> Result<(), Stop> {
        let n = match head::end(&self.from_up) {
            Err(why) => return Err(self.bad_reply(why)),
            Ok(Some(n)) => n,
            Ok(None) if !self.up.ended => return Ok(()),
            // A connection that was idle may be closed at any time. Clients
            // know that, and try again by themselves.
            Ok(None) if self.served > 0 && self.from_up.is_empty() => return Err(Stop::Cut),
            Ok(None) => {
                return Err(refuse(
                    502,
                    format!("{} closed the connection without an answer", self.to.host),
                )
                .into())
            }
        };
        let raw: Vec<u8> = self.from_up.drain(..n).collect();
        // An agent that waited for a go-ahead and got a final answer instead may
        // or may not send the body now, so what follows cannot be told apart.
        let unsure = self.asked.waits && !self.continued && !matches!(self.ask, Ask::Sent);
        // A service may answer before the body is there, and not read the rest.
        let early = !matches!(self.ask, Ask::Sent);
        let last = self.asked.close || unsure || early || self.hidden.found;
        let mut reply = reply::read(&raw, &self.asked, last).map_err(|why| self.bad_reply(why))?;
        self.live.patterns.mask_all(&mut reply.head);
        if let Some((_, sent)) = &self.asked.token {
            Patterns::new([sent.as_bytes()].into_iter()).mask_all(&mut reply.head);
        }
        match reply.then {
            Then::Skip => return Ok(()),
            Then::Continue => {
                self.continued = true;
                self.client.send(&reply.head);
                return Ok(());
            }
            Then::Websocket => self.tell = Tell::Frames(Frames::new(&self.live.patterns)),
            Then::Body {
                body,
                chunked,
                gzip,
                json,
                cut,
            } => {
                self.tell = Tell::Body {
                    body,
                    chunked,
                    gzip: gzip.then(|| Box::new(Repack::new())),
                    cut,
                    whole: self.asked.token.is_some().then(Vec::new),
                    catch: match self.asked.catch.as_ref() {
                        Some(w) => match w.starts {
                            None => Some(Catch::new(w.names.clone())),
                            Some(starts) => json.then(|| Catch::fresh(starts)),
                        },
                        None => None,
                    },
                    scrub: Scrubber::new(&self.live.patterns),
                };
            }
        }
        self.held = Some(reply.head);
        self.close = reply.close;
        match &self.tell {
            Tell::Body { body, .. } if body.done() => return self.told(),
            Tell::Body {
                body,
                catch: Some(_),
                ..
            } => self.short = body.left().is_some_and(|n| n <= MOST_HELD),
            _ => self.release(),
        }
        Ok(())
    }

    /// Send the head on, if that was not done yet.
    fn release(&mut self) {
        if let Some(held) = self.held.take() {
            self.client.send(&held);
            self.begun = true;
            self.short = false;
        }
    }

    /// The reply is complete.
    fn told(&mut self) -> Result<(), Stop> {
        self.release();
        self.served += 1;
        self.tell = Tell::Idle;
        if self.close || self.hidden.found {
            Err(Stop::Done)
        } else {
            Ok(())
        }
    }
}
