//! The web proxy every client of the agent is pointed at (`HTTPS_PROXY`).
//!
//! A host no key is bound to gets a blind tunnel. For a bound host the gate is
//! the server towards the agent, with a certificate of the session's own
//! authority, and a client towards the service, whose certificate it verifies.
//! In between, stand-ins become keys (`request`) and keys disappear from replies
//! (`reply`, `ws`).

mod body;
mod catch;
mod graphql;
mod gzip;
mod head;
mod range;
mod relay;
mod reply;
mod request;
#[cfg(test)]
mod tests;
mod ws;

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rcgen::{CertificateParams, DnType, KeyPair};
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::{NamedGroup, ServerConfig, ServerConnection};

use super::conf::{is_loopback, normal_host, GateConf};
use super::core::{Dest, Scheme};
use super::jwt::Tokens;
use super::{aws, net, Shared};
use crate::error::{Error, Result};
pub use catch::NAMES;
pub use request::authority;
use request::refuse;
pub use request::OVERRIDES;

/// The session's own certificate authority. Its private key never leaves the
/// gate, and it is gone when the session ends.
pub struct Ca {
    cert: rcgen::Certificate,
    key: KeyPair,
    /// All hosts share one key: making one takes longer than signing for it.
    leaf: KeyPair,
    hosts: Mutex<HashMap<String, Arc<ServerConfig>>>,
}

/// A year, as some clients want no more. A session is far shorter.
const VALID: Duration = Duration::from_secs(365 * 86400);

impl Ca {
    pub fn new() -> Result<Self> {
        let e = |e: rcgen::Error| Error::Message(format!("gate: {e}"));
        let mut p = params(Vec::new(), "vaulted-agent gate (this session)").map_err(e)?;
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        p.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        let key = KeyPair::generate().map_err(e)?;
        let cert = p.self_signed(&key).map_err(e)?;
        Ok(Self {
            cert,
            key,
            leaf: KeyPair::generate().map_err(e)?,
            hosts: Mutex::default(),
        })
    }

    pub fn pem(&self) -> String {
        net::to_pem(self.cert.der())
    }

    /// The TLS settings for being `host`. Each host has its own, so a session
    /// with one cannot be resumed at another.
    fn server(&self, host: &str) -> Result<Arc<ServerConfig>> {
        let mut hosts = self.hosts.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(c) = hosts.get(host) {
            return Ok(c.clone());
        }
        let mut c = self.config(&[host])?;
        c.alpn_protocols = vec![b"http/1.1".to_vec()];
        if hosts.len() >= 1000 {
            hosts.clear();
        }
        Ok(hosts.entry(host.to_string()).or_insert(Arc::new(c)).clone())
    }

    /// For the database listeners on loopback: some clients insist on TLS.
    pub fn local_config(&self) -> Result<Arc<ServerConfig>> {
        self.config(&["localhost", "127.0.0.1", "::1"])
            .map(Arc::new)
    }

    fn config(&self, names: &[&str]) -> Result<ServerConfig> {
        let e = |e: &dyn std::fmt::Display| Error::Message(format!("gate: {e}"));
        let cn = names.first().copied().unwrap_or_default();
        let names = names.iter().map(|n| n.to_string()).collect();
        let mut p = params(names, cn).map_err(|x| e(&x))?;
        p.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        p.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        p.use_authority_key_identifier_extension = true;
        let cert = p
            .signed_by(&self.leaf, &self.cert, &self.key)
            .map_err(|x| e(&x))?;
        // A rustls server insists on the strongest group it knows, and few clients
        // begin with P-384: a round trip more, and slow. Every client knows these.
        let mut provider = (*net::provider()).clone();
        provider
            .kx_groups
            .retain(|g| g.name() != NamedGroup::secp384r1);
        ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .and_then(|b| {
                b.with_no_client_auth().with_single_cert(
                    vec![cert.der().clone()],
                    PrivatePkcs8KeyDer::from(self.leaf.serialize_der()).into(),
                )
            })
            .map_err(|x| e(&x))
    }
}

fn params(names: Vec<String>, cn: &str) -> std::result::Result<CertificateParams, rcgen::Error> {
    let mut p = CertificateParams::new(names)?;
    if cn.len() <= 64 {
        p.distinguished_name.push(DnType::CommonName, cn);
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let day = Duration::from_secs(86400);
    p.not_before = rcgen::date_time_ymd(1970, 1, 1) + now.saturating_sub(day);
    p.not_after = p.not_before + VALID;
    // The default is made from the public key, which all hosts share.
    p.serial_number = Some(uuid::Uuid::from_u128(random()).as_bytes().to_vec().into());
    Ok(p)
}

fn random() -> u128 {
    // The top bit stays clear: a serial number is positive.
    u128::from_str_radix(&super::serve::hex(32), 16).unwrap_or(1) >> 1
}

/// What the connections of a session share.
struct Web {
    ctx: Shared,
    ca: Ca,
    tokens: Tokens,
}

/// Hosts that clients should not ask the proxy for. Nothing on loopback needs
/// it, except a name a key is bound to.
pub fn no_proxy(conf: &GateConf) -> String {
    let bound: Vec<&str> = conf
        .binds
        .values()
        .flatten()
        .filter(|b| b.dest.scheme == Scheme::Https)
        .map(|b| b.dest.host.as_str())
        .collect();
    let mut names = vec!["localhost", "127.0.0.1", "::1"];
    if bound.iter().any(|h| is_loopback(h)) {
        names.retain(|n| !bound.contains(n));
    }
    names.join(",")
}

/// Serve the web proxy until the process ends.
pub fn serve(ctx: Shared, listener: TcpListener, ca: Ca) {
    net::allow_many_files();
    net::keep_little_memory();
    let web = Arc::new(Web {
        tokens: Tokens::new(&ctx.ring),
        ctx,
        ca,
    });
    // Made ahead for the names that are known, so the first call does not wait.
    for b in web.ctx.net.conf().binds.values().flatten() {
        if b.dest.scheme == Scheme::Https && !b.dest.host.starts_with('*') {
            let _ = web.ca.server(&b.dest.host);
        }
    }
    // Threads wait in `accept` themselves: handing a connection to another
    // thread takes milliseconds on a busy machine.
    let waiting = Arc::new(AtomicUsize::new(0));
    let listener = Arc::new(listener);
    loop {
        while waiting.load(Relaxed) < WAITING {
            waiting.fetch_add(1, Relaxed);
            let (web, listener) = (web.clone(), listener.clone());
            let taken = Taken(waiting.clone(), std::thread::current());
            // Without a thread the connection waits in the queue.
            let _ = std::thread::Builder::new()
                .stack_size(512 * 1024)
                .spawn(move || web.wait(&listener, taken));
        }
        std::thread::park_timeout(Duration::from_secs(1));
    }
}

/// How many threads wait for a connection at any time.
const WAITING: usize = 8;

/// Dropped when a thread stops waiting, also if it never began.
struct Taken(Arc<AtomicUsize>, std::thread::Thread);

impl Drop for Taken {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
        self.1.unpark();
    }
}

fn reason(status: u16) -> &'static str {
    match status {
        400 => "Bad Request",
        403 => "Forbidden",
        405 => "Method Not Allowed",
        413 => "Content Too Large",
        421 => "Misdirected Request",
        _ => "Bad Gateway",
    }
}

/// Answer on the outer, unencrypted connection and close it.
fn say(mut s: TcpStream, status: u16, why: &str) -> io::Result<()> {
    let body = format!("vaulted-agent gate: {why}\n");
    write!(
        s,
        "HTTP/1.1 {status} {}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        reason(status),
        body.len()
    )?;
    s.shutdown(Shutdown::Write)?;
    s.set_read_timeout(Some(Duration::from_secs(1)))?;
    let _ = s.read(&mut [0; 4096]);
    Ok(())
}

impl Web {
    fn wait(&self, listener: &TcpListener, taken: Taken) {
        let s = loop {
            match listener.accept() {
                Ok((s, _)) if net::is_from(&s, self.ctx.agent_uid) => break s,
                Ok(_) => {}
                // Out of files, most likely. Some will be closed soon.
                Err(_) => std::thread::sleep(Duration::from_millis(50)),
            }
        };
        drop(taken);
        let _ = self.connection(s);
    }

    fn connection(&self, mut s: TcpStream) -> io::Result<()> {
        s.set_nodelay(true)?;
        s.set_read_timeout(Some(Duration::from_secs(60)))?;
        let mut buf = Vec::new();
        let mut piece = [0; 4096];
        let n = loop {
            match head::end(&buf) {
                Ok(Some(n)) => break n,
                Err(why) => return say(s, 400, why),
                Ok(None) => {}
            }
            match s.read(&mut piece)? {
                0 => return Ok(()),
                n => buf.extend_from_slice(&piece[..n]),
            }
        };
        s.set_read_timeout(None)?;
        let early = buf.split_off(n);
        let parsed = head::parse(&buf)
            .and_then(|(line, h)| head::request_line(line).map(|(m, t)| (m, t, h)));
        let (method, target, headers) = match parsed {
            Ok(p) => p,
            Err(why) => return say(s, 400, why),
        };
        if method != "CONNECT" {
            return self.plain(s, method, target, headers, &early);
        }
        let Some((host, port)) = host_port(target, None) else {
            return say(s, 400, "CONNECT needs HOST:PORT");
        };
        let to = Dest {
            scheme: Scheme::Https,
            host,
            port,
        };
        if self.tokens.live().ring.guards(&to) || aws::handles(&self.ctx, &to) {
            return self.intercept(s, &to, &early);
        }
        match self.ctx.net.tcp(&to.host, to.port) {
            Ok(up) => {
                s.write_all(ESTABLISHED)?;
                tunnel(s, up, &early)
            }
            Err(e) => say(s, 502, &format!("cannot reach {}: {e}", to.host)),
        }
    }

    fn intercept(&self, mut s: TcpStream, to: &Dest, early: &[u8]) -> io::Result<()> {
        // Reach the service while the agent is still shaking hands. No key and
        // nothing from the agent goes out on it before both are done.
        let (ctx, host, port) = (self.ctx.clone(), to.host.clone(), to.port);
        let up = std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(move || {
                let tcp = ctx.net.tcp(&host, port)?;
                ctx.net.tls(&host, tcp)
            })?;
        s.write_all(ESTABLISHED)?;
        let conn = self
            .ca
            .server(&to.host)
            .map_err(io::Error::other)
            .and_then(|c| ServerConnection::new(c).map_err(io::Error::other))?;
        let mut client = relay::Peer::new(conn.into(), s)?;
        let mut request = Vec::new();
        client.accept(early, &mut request)?;
        let failed = match up.join() {
            Ok(Ok(up)) => return relay::run(self, to, client, request, up),
            Ok(Err(e)) => e.to_string(),
            Err(_) => "internal error".into(),
        };
        let hint = if failed.contains("UnknownIssuer") {
            format!(
                ". If a private certificate authority vouches for it, name that one's file in \
                 gate.conf: ca = PATH for {}",
                to.host
            )
        } else {
            String::new()
        };
        let why = format!("cannot reach {} safely: {failed}{hint}", to.host);
        relay::refuse_all(self, client, request, &refuse(502, why));
        Ok(())
    }

    /// `http://` through the proxy. Nothing sets this up, but a client may be
    /// told to. No key ever goes out unencrypted, so this only passes it on.
    fn plain(
        &self,
        s: TcpStream,
        method: &str,
        target: &str,
        mut h: head::Headers,
        early: &[u8],
    ) -> io::Result<()> {
        let Some((host, path)) = target
            .strip_prefix("http://")
            .map(|t| t.split_at(t.find(['/', '?']).unwrap_or(t.len())))
        else {
            return say(s, 400, "this is a proxy: use it through HTTPS_PROXY");
        };
        let Some((name, port)) = host_port(host, Some(80)) else {
            return say(s, 400, "the address has no valid host");
        };
        let mut up = match self.ctx.net.tcp(&name, port) {
            Ok(up) => up,
            Err(e) => return say(s, 502, &format!("cannot reach {name}: {e}")),
        };
        h.retain(|(n, _)| {
            ![
                "connection",
                "proxy-connection",
                "proxy-authorization",
                "host",
            ]
            .iter()
            .any(|x| n.eq_ignore_ascii_case(x))
        });
        h.insert(0, ("Host".into(), host.as_bytes().to_vec()));
        head::set(&mut h, "Connection", "close");
        let slash = if path.starts_with('/') { "" } else { "/" };
        up.write_all(&head::write(
            format!("{method} {slash}{path} HTTP/1.1").as_bytes(),
            &h,
        ))?;
        tunnel(s, up, early)
    }
}

const ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection established\r\n\r\n";

/// `host:port`, with the port optional if there is a `default`.
fn host_port(s: &str, default: Option<u16>) -> Option<(String, u16)> {
    let (host, port) = match s.strip_prefix('[') {
        Some(v6) => {
            let (h, rest) = v6.split_once(']')?;
            h.parse::<std::net::Ipv6Addr>().ok()?;
            (h, rest)
        }
        None => s.split_at(s.find(':').unwrap_or(s.len())),
    };
    let port = match port.strip_prefix(':') {
        Some(p) if p.bytes().all(|b| b.is_ascii_digit()) => p.parse().ok()?,
        None if port.is_empty() => default?,
        _ => return None,
    };
    let host = normal_host(host);
    let ok = !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b));
    ok.then_some((host, port))
}

/// Pass bytes both ways, unseen, until both sides are done.
fn tunnel(a: TcpStream, mut b: TcpStream, early: &[u8]) -> io::Result<()> {
    b.write_all(early)?;
    let (from, to) = (a.try_clone()?, b.try_clone()?);
    let up = std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(move || pour(from, to))?;
    pour(b, a);
    let _ = up.join();
    Ok(())
}

fn pour(mut from: TcpStream, mut to: TcpStream) {
    let mut buf = vec![0; 64 * 1024];
    let broken = loop {
        match from.read(&mut buf) {
            Ok(0) => break false,
            Ok(n) if to.write_all(&buf[..n]).is_ok() => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            _ => break true,
        }
    };
    let _ = to.shutdown(Shutdown::Write);
    if broken {
        let _ = from.shutdown(Shutdown::Both);
        let _ = to.shutdown(Shutdown::Both);
    }
}
