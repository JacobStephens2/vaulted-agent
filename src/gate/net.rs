//! How the gate itself reaches a service: name lookup, the optional upstream
//! proxy, and TLS that is always verified against the name it was asked for.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::net::{Shutdown, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{verify_server_name, WebPkiServerVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::{
    CertificateError, ClientConfig, ClientConnection, Connection, DigitallySignedStruct,
    RootCertStore, ServerConfig, ServerConnection, SignatureScheme, StreamOwned,
};

use super::conf::GateConf;
use super::core::Dest;
use crate::error::{Error, Result};

pub type TlsUp = StreamOwned<ClientConnection, TcpStream>;

pub struct Net {
    conf: GateConf,
    system: RootCertStore,
    /// The certificates in each `ca =` file, in the order of the file names.
    own: Vec<Vec<CertificateDer<'static>>>,
    roots_pem: String,
    /// What to trust, by which of the `ca =` files count for a host.
    trust: Mutex<HashMap<Vec<bool>, Arc<Trust>>>,
    unjudged: Arc<ClientConfig>,
}

struct Trust {
    tls: Arc<ClientConfig>,
    /// For [`Net::tls_judged`]. `None` when there is no trusted root at all.
    judge: Option<Arc<WebPkiServerVerifier>>,
    own: Vec<CertificateDer<'static>>,
}

/// What a server's certificate shows.
#[derive(Debug, PartialEq, Eq)]
pub enum Proof {
    /// Issued by a trusted root, for the name that was asked for.
    Name,
    /// Issued by a trusted root, for another name.
    Chain,
    /// Nothing: anyone could have made it. The text says what is wrong.
    Nothing(String),
}

/// The one crypto library both sides of the gate use. `ring` has no
/// post-quantum key exchange, hence the deprecation; it is kept because the
/// static musl release (ADR 0001) needs no C toolchain of its own with it.
#[allow(deprecated)]
pub fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    use rustls::crypto::ring::{default_provider, kx_group};
    let mut p = default_provider();
    // rustls begins with P-384, which is ten times slower.
    p.kx_groups = vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1];
    Arc::new(p)
}

const CONNECT: Duration = Duration::from_secs(20);

impl Net {
    /// `conf` comes from the trusted `gate.conf`. System roots plus its `ca =`
    /// files; a listed file that cannot be read is an error.
    pub fn new(conf: GateConf) -> Result<Self> {
        let mut roots = RootCertStore::empty();
        let mut pem = String::new();
        let mut own = Vec::new();
        let system = rustls_native_certs::load_native_certs().certs;
        for c in &system {
            pem.push_str(&to_pem(c));
        }
        roots.add_parsable_certificates(system);
        for ca in &conf.ca {
            let file = &ca.path;
            let text = std::fs::read(file).map_err(|e| Error::Io {
                path: file.into(),
                source: e,
            })?;
            let mut found = Vec::new();
            for c in CertificateDer::pem_slice_iter(&text) {
                let c = c.map_err(|e| Error::Message(format!("{file}: {e}")))?;
                if !ca.is_limited() {
                    pem.push_str(&to_pem(&c));
                }
                RootCertStore::empty()
                    .add(c.clone())
                    .map_err(|e| Error::Message(format!("{file}: {e}")))?;
                found.push(c);
            }
            if found.is_empty() {
                return Err(Error::Message(format!("{file}: no certificate in it")));
            }
            own.push(found);
        }
        Ok(Self {
            conf,
            system: roots,
            own,
            roots_pem: pem,
            trust: Mutex::default(),
            unjudged: Arc::new(unjudged()?),
        })
    }

    /// The roots that may vouch for `host`. The few combinations there are get
    /// kept, because making one takes a while.
    fn trust(&self, host: &str) -> io::Result<Arc<Trust>> {
        let which: Vec<bool> = self.conf.ca.iter().map(|c| c.vouches_for(host)).collect();
        let mut known = self.trust.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(t) = known.get(&which) {
            return Ok(t.clone());
        }
        let files = self.own.iter().zip(&which).filter(|(_, yes)| **yes);
        let own: Vec<_> = files.flat_map(|(certs, _)| certs.clone()).collect();
        let mut roots = self.system.clone();
        roots.add_parsable_certificates(own.clone());
        // Session tickets are per host in rustls, so resumption is safe here.
        let tls = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .map_err(io::Error::other)?
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
        let judge = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider())
            .build()
            .ok();
        let tls = Arc::new(tls);
        let t = Arc::new(Trust { tls, judge, own });
        known.insert(which, t.clone());
        Ok(t)
    }

    pub fn conf(&self) -> &GateConf {
        &self.conf
    }

    /// Roots for the CA bundle the agent gets: hosts that are tunnelled
    /// untouched still have to verify. A `ca =` file that is only `for` some
    /// hosts is not among them, as a bundle cannot say that. The agent reaches
    /// those hosts through the gate, if they are bound.
    pub fn roots_pem(&self) -> &str {
        &self.roots_pem
    }

    /// Open a TCP connection to `host:port`, through the upstream proxy if one
    /// is set and the host is neither loopback nor given by `resolve =`.
    pub fn tcp(&self, host: &str, port: u16) -> io::Result<TcpStream> {
        let fixed = self.conf.resolve.get(host).copied();
        if let (Some(proxy), None, false) = (
            &self.conf.upstream_proxy,
            fixed,
            super::conf::is_loopback(host),
        ) {
            return via_proxy(proxy, host, port);
        }
        let addrs: Vec<_> = match fixed {
            Some(ip) => vec![(ip, port).into()],
            None => (host, port).to_socket_addrs()?.collect(),
        };
        connect(host, &addrs)
    }

    /// Could these two be one server? That goes by the address the gate would reach,
    /// not by the name: `localhost`, `127.0.0.1` and an alias in the DNS are one. Nor
    /// by the port, because a second one can lead to the same server (a published
    /// port, a pooler), and nothing here tells that from a second server.
    pub fn same_server(&self, a: &Dest, b: &Dest) -> bool {
        let name = |d: &Dest| d.host.trim_end_matches('.').to_ascii_lowercase();
        if a.scheme != b.scheme || name(a) == name(b) {
            return a.scheme == b.scheme;
        }
        // The operator can declare two addresses one server that no name or
        // address shows together (a tunnel, a pooler, a replica).
        if self.conf.grouped(&a.host, &b.host) {
            return true;
        }
        match (self.addresses(&a.host), self.addresses(&b.host)) {
            (Some(a), Some(b)) => a.iter().any(|ip| b.contains(ip)),
            // No answer is no proof that they differ.
            _ => true,
        }
    }

    /// Where `host` leads, with one address for this whole machine. `None` if that
    /// is not known here, for example because the upstream proxy looks it up.
    fn addresses(&self, host: &str) -> Option<Vec<IpAddr>> {
        let ips: Vec<IpAddr> = match (self.conf.resolve.get(host), host.parse()) {
            (Some(ip), _) => vec![*ip],
            (None, Ok(ip)) => vec![ip],
            _ if self.conf.upstream_proxy.is_some() && !super::conf::is_loopback(host) => {
                return None;
            }
            _ => (host, 0).to_socket_addrs().ok()?.map(|a| a.ip()).collect(),
        };
        let one = |ip: IpAddr| {
            let ip = ip.to_canonical();
            // A socket can have only an address of this machine.
            let here = ip.is_loopback() || ip.is_unspecified();
            if here || UdpSocket::bind((ip, 0)).is_ok() {
                Ipv4Addr::LOCALHOST.into()
            } else {
                ip
            }
        };
        (!ips.is_empty()).then(|| ips.into_iter().map(one).collect())
    }

    /// Finish a TLS handshake on `tcp`, verifying the certificate for `host`.
    /// Nothing is sent before this returns, so a key never meets a server that
    /// has not proved its name.
    pub fn tls(&self, host: &str, tcp: TcpStream) -> io::Result<TlsUp> {
        let name = ServerName::try_from(host.to_string())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad server name"))?;
        handshake(self.trust(host)?.tls.clone(), name, tcp)
    }

    /// Like [`Net::tls`], for database protocols, whose `sslmode` can ask for
    /// less than a full check. The connection comes up in any case, together
    /// with what the certificate proves: the caller must look at it before it
    /// sends anything. `ca =` files matter most here, because databases often
    /// have a CA of their own, so this also takes what `libpq` takes: a
    /// certificate that is listed itself, and one that carries its name only in
    /// the old place (CN).
    pub fn tls_judged(&self, host: &str, tcp: TcpStream) -> io::Result<(TlsUp, Proof)> {
        let name = ServerName::try_from(host.to_string())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad server name"))?;
        let s = handshake(self.unjudged.clone(), name.clone(), tcp)?;
        let proof = match s.conn.peer_certificates() {
            Some([cert, rest @ ..]) => self.trust(host)?.judge(host, &name, cert, rest),
            _ => Proof::Nothing("no certificate".into()),
        };
        Ok((s, proof))
    }

    /// The account at the other end of `tcp`, if that end is on this machine
    /// and the system tells (Linux). `host` is the name `tcp` was opened for.
    ///
    /// A loopback address alone proves nothing: when the real server is down,
    /// any account, the agent's too, can listen on its port. A login step that
    /// shows the key to the server needs an answer from here that is not the
    /// agent's account.
    pub fn local_owner(&self, host: &str, tcp: &TcpStream) -> Option<u32> {
        // Through the proxy, the other end is the proxy.
        if self.conf.upstream_proxy.is_some()
            && !super::conf::is_loopback(host)
            && !self.conf.resolve.contains_key(host)
        {
            return None;
        }
        peer_uid(tcp)
    }
}

impl Trust {
    fn judge(
        &self,
        host: &str,
        name: &ServerName<'_>,
        cert: &CertificateDer<'_>,
        rest: &[CertificateDer<'_>],
    ) -> Proof {
        let by_cn = || {
            if common_name(cert).is_some_and(|cn| cn.eq_ignore_ascii_case(host.as_bytes())) {
                Proof::Name
            } else {
                Proof::Chain
            }
        };
        let Some(judge) = &self.judge else {
            return Proof::Nothing("no trusted roots on this machine".into());
        };
        match judge.verify_server_cert(cert, rest, name, &[], UnixTime::now()) {
            Ok(_) => Proof::Name,
            Err(rustls::Error::InvalidCertificate(
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
            )) => by_cn(),
            Err(e) => {
                // A self-signed certificate is no CA to webpki, even if listed.
                if !self.own.iter().any(|c| c.as_ref() == cert.as_ref()) {
                    let why = match e.to_string() {
                        w if w.contains("UnsupportedCertVersion") => {
                            "it is of X.509 version 1; sign it again with a subjectAltName".into()
                        }
                        w if w.contains("CaUsedAsEndEntity") => "it is self-signed".into(),
                        w => w,
                    };
                    return Proof::Nothing(why);
                }
                match ParsedCertificate::try_from(cert).map(|c| verify_server_name(&c, name)) {
                    Ok(Ok(())) => Proof::Name,
                    _ => by_cn(),
                }
            }
        }
    }
}

/// A client that takes any certificate and leaves it to [`Trust::judge`].
fn unjudged() -> Result<ClientConfig> {
    let mut tls = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::Message(format!("gate: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(KeyOnly(provider())))
        .with_no_client_auth();
    // A resumed session shows no certificate to judge.
    tls.resumption = rustls::client::Resumption::disabled();
    Ok(tls)
}

/// Connect to the first address that answers.
fn connect(host: &str, addrs: &[SocketAddr]) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, format!("no address for {host}"));
    for a in addrs {
        match TcpStream::connect_timeout(a, CONNECT) {
            Ok(s) => {
                let _ = s.set_nodelay(true);
                keepalive(&s);
                return Ok(s);
            }
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// Keeps the time limits the caller has set on `tcp`. The handshake has one
/// even if the caller has none.
fn handshake(
    tls: Arc<ClientConfig>,
    name: ServerName<'static>,
    tcp: TcpStream,
) -> io::Result<TlsUp> {
    let conn = ClientConnection::new(tls, name).map_err(io::Error::other)?;
    let mut s = StreamOwned::new(conn, tcp);
    let (read, write) = (s.sock.read_timeout()?, s.sock.write_timeout()?);
    s.sock.set_read_timeout(read.or(Some(CONNECT)))?;
    s.sock.set_write_timeout(write.or(Some(CONNECT)))?;
    while s.conn.is_handshaking() {
        s.conn.complete_io(&mut s.sock)?;
    }
    s.sock.set_read_timeout(read)?;
    s.sock.set_write_timeout(write)?;
    Ok(s)
}

/// Checks that the server holds the key of its certificate and leaves the
/// certificate itself to [`Trust::judge`].
#[derive(Debug)]
struct KeyOnly(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for KeyOnly {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        let algs = &self.0.signature_verification_algorithms;
        rustls::crypto::verify_tls12_signature(message, cert, dss, algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        // By its bare key, because webpki does not read version 1 certificates,
        // which plain `openssl x509 -req` makes.
        let key = cert_parts(cert).ok_or(CertificateError::BadEncoding)?.key;
        let algs = &self.0.signature_verification_algorithms;
        rustls::crypto::verify_tls13_signature_with_raw_key(message, &key.into(), dss, algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// One DER element at the front of `b`: its tag, its content, and what follows.
fn der(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&[tag, len], b) = b.split_first_chunk()?;
    let (len, b) = if len < 0x80 {
        (len as usize, b)
    } else {
        let (size, b) = b.split_at_checked((len & 0x7f) as usize)?;
        if size.len() > 4 {
            return None;
        }
        (size.iter().fold(0, |n, &x| n << 8 | x as usize), b)
    };
    let (content, rest) = b.split_at_checked(len)?;
    Some((tag, content, rest))
}

struct CertParts<'a> {
    subject: &'a [u8],
    /// The public key, as a whole DER element.
    key: &'a [u8],
    /// Object identifier of the algorithm it is signed with.
    signed_with: &'a [u8],
}

fn cert_parts(cert: &[u8]) -> Option<CertParts<'_>> {
    let (_, body, _) = der(cert)?;
    let (_, tbs, rest) = der(body)?;
    let (_, signed_with, _) = der(der(rest)?.1)?;
    // [version], serial, algorithm, issuer, validity, subject, key
    let mut at = match der(tbs)? {
        (0xa0, _, rest) => rest,
        _ => tbs,
    };
    for _ in 0..4 {
        at = der(at)?.2;
    }
    let (_, subject, at) = der(at)?;
    let after = der(at)?.2;
    Some(CertParts {
        subject,
        key: &at[..at.len() - after.len()],
        signed_with,
    })
}

/// The name in the old place (CN), for a certificate with no list of names.
fn common_name(cert: &[u8]) -> Option<&[u8]> {
    // The identifier of subjectAltName. Anywhere at all counts as a list.
    if cert.windows(5).any(|w| w == b"\x06\x03\x55\x1d\x11") {
        return None;
    }
    let mut names = cert_parts(cert)?.subject;
    while let Some((_, set, rest)) = der(names) {
        let (_, pair, _) = der(set)?;
        let (_, id, value) = der(pair)?;
        if id == b"\x55\x04\x03" {
            return Some(der(value)?.1);
        }
        names = rest;
    }
    None
}

/// The hash of `cert` that ties a login to this TLS connection
/// (`tls-server-end-point`, RFC 5929). `None` for algorithms it leaves open.
pub fn end_point(cert: &[u8]) -> Option<Vec<u8>> {
    use ring::digest::{digest, SHA256, SHA384, SHA512};
    const RSA: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01";
    const ECDSA: &[u8] = b"\x2a\x86\x48\xce\x3d\x04";
    let id = cert_parts(cert)?.signed_with;
    let alg = match (id.strip_prefix(RSA), id.strip_prefix(ECDSA)) {
        (Some([4 | 5 | 11]), _) | (_, Some([1] | [3, 2])) => &SHA256,
        (Some([12]), _) | (_, Some([3, 3])) => &SHA384,
        (Some([13]), _) | (_, Some([3, 4])) => &SHA512,
        _ => return None,
    };
    Some(digest(alg, cert).as_ref().to_vec())
}

type Conn = Arc<Mutex<Connection>>;

/// The receiving half of a connection, plain or TLS, for a thread of its own.
pub struct ReadHalf {
    tls: Option<Conn>,
    sock: TcpStream,
    raw: Vec<u8>,
    at: usize,
    end: usize,
}

/// The sending half. One thread only: records must leave in the order they
/// were made.
pub struct WriteHalf {
    tls: Option<Conn>,
    sock: TcpStream,
    raw: Vec<u8>,
}

/// Split a plain connection for two threads.
pub fn split_tcp(sock: TcpStream) -> io::Result<(ReadHalf, WriteHalf)> {
    halves(None, sock)
}

/// Split a TLS connection for two threads.
pub fn split_tls(up: TlsUp) -> io::Result<(ReadHalf, WriteHalf)> {
    let StreamOwned { conn, sock } = up;
    halves(Some(Arc::new(Mutex::new(conn.into()))), sock)
}

/// Be the TLS server on `sock`, then split it for two threads.
pub fn accept_tls(
    tls: Arc<ServerConfig>,
    mut sock: TcpStream,
) -> io::Result<(ReadHalf, WriteHalf)> {
    let mut conn = ServerConnection::new(tls).map_err(io::Error::other)?;
    while conn.is_handshaking() {
        conn.complete_io(&mut sock)?;
    }
    halves(Some(Arc::new(Mutex::new(conn.into()))), sock)
}

/// The certificate `tls` shows for `localhost`. rustls does not give it out, so
/// this connects to it, in memory.
pub fn certificate_of(tls: &Arc<ServerConfig>) -> Option<Vec<u8>> {
    let config = unjudged().ok()?;
    let mut client = ClientConnection::new(Arc::new(config), "localhost".try_into().ok()?).ok()?;
    let mut server = ServerConnection::new(tls.clone()).ok()?;
    let mut wire = Vec::new();
    client.write_tls(&mut wire).ok()?;
    server.read_tls(&mut wire.as_slice()).ok()?;
    server.process_new_packets().ok()?;
    wire.clear();
    server.write_tls(&mut wire).ok()?;
    let mut wire = wire.as_slice();
    while !wire.is_empty() && client.peer_certificates().is_none() {
        client.read_tls(&mut wire).ok()?;
        client.process_new_packets().ok()?;
    }
    client.peer_certificates()?.first().map(|c| c.to_vec())
}

fn halves(tls: Option<Conn>, sock: TcpStream) -> io::Result<(ReadHalf, WriteHalf)> {
    let read = ReadHalf {
        raw: vec![0; if tls.is_some() { 1 << 16 } else { 0 }],
        tls: tls.clone(),
        sock: sock.try_clone()?,
        at: 0,
        end: 0,
    };
    let raw = Vec::new();
    Ok((read, WriteHalf { tls, sock, raw }))
}

fn lock(c: &Conn) -> MutexGuard<'_, Connection> {
    c.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Read for ReadHalf {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let Some(tls) = &self.tls else {
            return self.sock.read(out);
        };
        if out.is_empty() {
            return Ok(0);
        }
        // The lock is never held while waiting for the network, so the other
        // half can send.
        loop {
            let mut got = 0;
            let mut conn = lock(tls);
            loop {
                match conn.reader().read(&mut out[got..]) {
                    Ok(0) => return Ok(got),
                    Ok(n) => got += n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        if self.at == self.end {
                            break;
                        }
                        self.at += conn.read_tls(&mut &self.raw[self.at..self.end])?;
                        if let Err(e) = conn.process_new_packets() {
                            // It fails again next time. First what came before.
                            return if got > 0 {
                                Ok(got)
                            } else {
                                Err(io::Error::other(e))
                            };
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
            drop(conn);
            if got > 0 {
                return Ok(got);
            }
            self.end = self.sock.read(&mut self.raw)?;
            self.at = 0;
            if self.end == 0 {
                return Ok(0);
            }
        }
    }
}

impl Write for WriteHalf {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let Some(tls) = &self.tls else {
            return self.sock.write(b);
        };
        self.raw.clear();
        let mut conn = lock(tls);
        let n = conn.writer().write(b)?;
        while conn.wants_write() {
            conn.write_tls(&mut self.raw)?;
        }
        drop(conn);
        self.sock.write_all(&self.raw)?;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl WriteHalf {
    /// Say that nothing more will be sent. The other direction stays open.
    pub fn close(&mut self) {
        if let Some(tls) = &self.tls {
            self.raw.clear();
            let mut conn = lock(tls);
            conn.send_close_notify();
            while conn.wants_write() && conn.write_tls(&mut self.raw).is_ok() {}
            drop(conn);
            let _ = self.sock.write_all(&self.raw);
        }
        let _ = self.sock.shutdown(Shutdown::Write);
    }

    /// The socket, for timeouts and for closing both directions at once.
    pub fn socket(&self) -> &TcpStream {
        &self.sock
    }
}

fn via_proxy(proxy: &str, host: &str, port: u16) -> io::Result<TcpStream> {
    let addrs: Vec<_> = proxy.to_socket_addrs()?.collect();
    let mut s = connect(proxy, &addrs)?;
    s.set_read_timeout(Some(CONNECT))?;
    s.set_write_timeout(Some(CONNECT))?;
    let h = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    write!(s, "CONNECT {h}:{port} HTTP/1.1\r\nHost: {h}:{port}\r\n\r\n")?;
    let mut head = Vec::new();
    let mut one = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > 16384 || s.read(&mut one)? == 0 {
            return Err(io::Error::other("upstream proxy closed the connection"));
        }
        head.push(one[0]);
    }
    let line = String::from_utf8_lossy(&head);
    let line = line.lines().next().unwrap_or_default();
    if line.split(' ').nth(1) != Some("200") {
        return Err(io::Error::other(format!("upstream proxy said: {line}")));
    }
    s.set_read_timeout(None)?;
    s.set_write_timeout(None)?;
    Ok(s)
}

/// Notice a dead service also when nothing is sent for long, as in event
/// streams and websockets.
fn keepalive(s: &TcpStream) {
    #[cfg(target_os = "linux")]
    let idle = libc::TCP_KEEPIDLE;
    #[cfg(target_os = "macos")]
    let idle = libc::TCP_KEEPALIVE;
    for (level, name, value) in [
        (libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1),
        (libc::IPPROTO_TCP, idle, 60),
    ] {
        let value: libc::c_int = value;
        // SAFETY: a live socket, and a pointer to an integer of the size given.
        unsafe {
            libc::setsockopt(
                s.as_raw_fd(),
                level,
                name,
                std::ptr::from_ref(&value).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
}

/// Give the large tables of old keys back to the system. Each of many threads
/// would otherwise keep some for itself in glibc, which releases do not use.
pub fn keep_little_memory() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: only sets a limit.
    unsafe {
        libc::mallopt(libc::M_MMAP_THRESHOLD, 128 * 1024);
    }
}

/// Every connection takes two files, and the usual limit is low.
pub fn allow_many_files() {
    let mut l = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: both calls get a valid struct.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut l) == 0 {
            l.rlim_cur = l.rlim_max.min(65536);
            libc::setrlimit(libc::RLIMIT_NOFILE, &l);
        }
    }
}

/// Tell the other side at once what has arrived. Python's `requests` behind a
/// proxy holds the body back until the head is acknowledged, which the system
/// otherwise puts off for 40 ms.
pub fn acknowledge(s: &TcpStream) {
    #[cfg(target_os = "linux")]
    {
        let on: libc::c_int = 1;
        // SAFETY: the descriptor is open while `s` is borrowed, and the value
        // is an int of the length given.
        unsafe {
            libc::setsockopt(
                s.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_QUICKACK,
                std::ptr::from_ref(&on).cast(),
                std::mem::size_of_val(&on) as libc::socklen_t,
            );
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = s;
}

/// Does this loopback connection come from a program of account `uid`? A second
/// fence: what protects a key is that nobody else knows its stand-in. So where
/// the system does not say, the answer is yes.
pub fn is_from(s: &TcpStream, uid: u32) -> bool {
    peer_uid(s).is_none_or(|u| u == uid)
}

#[cfg(not(target_os = "linux"))]
fn peer_uid(_: &TcpStream) -> Option<u32> {
    None
}

/// The account that holds the other end of `s`, both on this machine. `None` as
/// long as no program has accepted the connection, and where the system does
/// not tell (always so on macOS).
#[cfg(target_os = "linux")]
fn peer_uid(s: &TcpStream) -> Option<u32> {
    let plain = |a: SocketAddr| SocketAddr::new(a.ip().to_canonical(), a.port());
    let peer = plain(s.peer_addr().ok()?);
    let own = plain(s.local_addr().ok()?);
    ask_kernel(peer, own).unwrap_or_else(|| look_up(peer, own))
}

/// Ask the kernel for this one socket (`sock_diag(7)`). The outer `None` means
/// that it did not answer, the inner one that nobody owns the socket.
#[cfg(target_os = "linux")]
fn ask_kernel(peer: SocketAddr, own: SocketAddr) -> Option<Option<u32>> {
    use std::os::fd::{FromRawFd, OwnedFd};
    const SOCK_DIAG_BY_FAMILY: u16 = 20;
    const LISTEN: u8 = 10;
    let family = if peer.is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    };
    let address = |a: SocketAddr| {
        let mut b = match a.ip() {
            IpAddr::V4(ip) => ip.octets().to_vec(),
            IpAddr::V6(ip) => ip.octets().to_vec(),
        };
        b.resize(16, 0);
        b
    };
    let mut ask = Vec::with_capacity(72);
    // nlmsghdr: length, type, flags, sequence, sender.
    ask.extend(72u32.to_ne_bytes());
    ask.extend(SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    ask.extend((libc::NLM_F_REQUEST as u16).to_ne_bytes());
    ask.extend([0; 8]);
    // inet_diag_req_v2: family, protocol, extensions, padding, states.
    ask.extend([family as u8, libc::IPPROTO_TCP as u8, 0, 0]);
    ask.extend(u32::MAX.to_ne_bytes());
    // inet_diag_sockid, seen from the peer: ports, addresses, interface, cookie.
    ask.extend(peer.port().to_be_bytes());
    ask.extend(own.port().to_be_bytes());
    ask.extend(address(peer));
    ask.extend(address(own));
    ask.extend([0; 4]);
    ask.extend([0xff; 8]);
    let mut got = [0u8; 512];
    // SAFETY: the descriptor is new and owned here, and both buffers are valid
    // for the lengths given. The kernel answers before `send` returns.
    let n = unsafe {
        let fd = libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_SOCK_DIAG,
        );
        if fd < 0 {
            return None;
        }
        let fd = OwnedFd::from_raw_fd(fd);
        if libc::send(fd.as_raw_fd(), ask.as_ptr().cast(), ask.len(), 0) != ask.len() as isize {
            return None;
        }
        libc::recv(
            fd.as_raw_fd(),
            got.as_mut_ptr().cast(),
            got.len(),
            libc::MSG_DONTWAIT,
        )
    };
    if n < 88 || u16::from_ne_bytes([got[4], got[5]]) != SOCK_DIAG_BY_FAMILY {
        return None;
    }
    // inet_diag_msg, after 16 bytes of nlmsghdr: state at 1, uid at 64, inode
    // at 68. A connection that is gone is answered with the listener on that
    // port, which says nothing. Inode 0: not accepted yet.
    let word = |at: usize| u32::from_ne_bytes([got[at], got[at + 1], got[at + 2], got[at + 3]]);
    Some((got[17] != LISTEN && word(84) != 0).then(|| word(80)))
}

/// The same from the list of all sockets, where the kernel lacks `sock_diag`.
#[cfg(target_os = "linux")]
fn look_up(peer: SocketAddr, own: SocketAddr) -> Option<u32> {
    let is = |a: &str, want: SocketAddr| {
        proc_addr(a).is_some_and(|a| (a.ip().to_canonical(), a.port()) == (want.ip(), want.port()))
    };
    ["/proc/net/tcp", "/proc/net/tcp6"].iter().find_map(|file| {
        std::fs::read_to_string(file).ok()?.lines().find_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let (uid, inode) = (f.get(7)?.parse().ok()?, *f.get(9)?);
            (inode != "0" && is(f[1], peer) && is(f[2], own)).then_some(uid)
        })
    })
}

/// `0100007F:1538`: an address as the kernel prints it, in 32-bit words of the
/// machine's own byte order.
#[cfg(target_os = "linux")]
fn proc_addr(s: &str) -> Option<SocketAddr> {
    let (ip, port) = s.split_once(':')?;
    let mut b = Vec::new();
    for i in (0..ip.len()).step_by(8) {
        let word = u32::from_str_radix(ip.get(i..i + 8)?, 16).ok()?;
        b.extend(word.to_ne_bytes());
    }
    let ip: IpAddr = match <[u8; 4]>::try_from(b.as_slice()) {
        Ok(v4) => v4.into(),
        Err(_) => <[u8; 16]>::try_from(b.as_slice()).ok()?.into(),
    };
    Some((ip, u16::from_str_radix(port, 16).ok()?).into())
}

pub fn to_pem(der: &[u8]) -> String {
    let b = super::scrub::b64(der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for l in b.chunks(64) {
        out.push_str(&String::from_utf8_lossy(l));
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

#[cfg(test)]
mod tests {
    use super::super::conf::split_url;
    use super::*;
    use rcgen::{CertificateParams, DnType, IsCa, KeyPair};

    #[test]
    fn a_server_is_known_by_its_address_and_not_by_its_name() {
        let conf = "resolve = one.example = 10.9.8.7\nresolve = two.example = 10.9.8.7\n\
                    resolve = far.example = 10.9.8.6\nresolve = here.example = 127.0.0.1";
        let same = |conf: &str, a: &str, b: &str| {
            let net = Net::new(GateConf::parse(conf).unwrap()).unwrap();
            let [a, b] = [a, b].map(|u| split_url(&format!("mysql://{u}")).unwrap().0.dest);
            assert_eq!(net.same_server(&a, &b), net.same_server(&b, &a));
            net.same_server(&a, &b)
        };
        for (a, b, want) in [
            ("one.example", "one.example", true),
            ("one.example", "ONE.example.", true),
            ("one.example", "two.example", true),
            ("one.example", "10.9.8.7", true),
            ("one.example", "[::ffff:10.9.8.7]", true),
            ("one.example", "far.example", false),
            ("one.example", "two.example:3307", true),
            ("localhost", "127.0.0.1", true),
            ("localhost", "[::1]", true),
            ("127.0.0.1", "[::1]", true),
            ("here.example", "localhost", true),
            ("127.0.0.1", "127.0.0.2", true),
            ("127.0.0.1", "0.0.0.0", true),
            ("127.0.0.1:3307", "localhost", true),
            ("localhost", "10.9.8.7", false),
        ] {
            assert_eq!(same(conf, a, b), want, "{a} {b}");
        }
        // This machine by its address in the network. Sends nothing.
        let out = UdpSocket::bind("0.0.0.0:0").and_then(|s| {
            s.connect("192.0.2.1:9")?;
            s.local_addr()
        });
        if let Ok(own) = out {
            assert!(same("", &own.ip().to_string(), "localhost"), "{own}");
        }
        // The proxy looks these names up, so nobody here knows.
        let conf = format!("upstream_proxy = http://127.0.0.1:9\n{conf}");
        assert!(same(&conf, "a.example", "b.example"));
        assert!(same(&conf, "a.example", "one.example"));
        assert!(!same(&conf, "one.example", "far.example"));
        assert!(!same(&conf, "10.9.8.5", "one.example"));
        // Another kind of server.
        let net = Net::new(GateConf::default()).unwrap();
        let [a, b] = ["mysql://h:1", "postgres://h:1"].map(|u| split_url(u).unwrap().0.dest);
        assert!(!net.same_server(&a, &b));
    }

    #[test]
    fn an_operator_can_declare_two_addresses_one_server() {
        // Addresses no name or address shows together: a tunnel, a pooler on
        // another machine, a replica. Without the line they are two servers.
        let conf = "resolve = db.internal = 10.0.0.1\nresolve = tunnel.local = 10.0.0.2\n\
                    resolve = other.db = 10.0.0.9\n\
                    same = db.internal, tunnel.local";
        let net = Net::new(GateConf::parse(conf).unwrap()).unwrap();
        let dest = |u: &str| split_url(&format!("mysql://{u}")).unwrap().0.dest;
        let same = |a: &str, b: &str| {
            let (a, b) = (dest(a), dest(b));
            assert_eq!(
                net.same_server(&a, &b),
                net.same_server(&b, &a),
                "{a:?} {b:?}"
            );
            net.same_server(&a, &b)
        };
        // Declared siblings are one server though their addresses differ.
        assert!(same("db.internal", "tunnel.local"));
        assert!(same("DB.INTERNAL.", "tunnel.local:3307"));
        // A host not in the group still goes by its address.
        assert!(!same("db.internal", "other.db"));
        // Without the declaration the same two addresses are two servers.
        let bare = Net::new(
            GateConf::parse(
                "resolve = db.internal = 10.0.0.1\n\
                                             resolve = tunnel.local = 10.0.0.2",
            )
            .unwrap(),
        )
        .unwrap();
        let (a, b) = (dest("db.internal"), dest("tunnel.local"));
        assert!(!bare.same_server(&a, &b));
        // The declaration never crosses schemes.
        let pg = split_url("postgres://db.internal:5432").unwrap().0.dest;
        let my = split_url("mysql://tunnel.local:3306").unwrap().0.dest;
        assert!(!net.same_server(&pg, &my));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_local_connection_has_an_owner_once_it_is_accepted() {
        use std::net::TcpListener;
        let net = Net::new(GateConf::default()).unwrap();
        // SAFETY: no arguments, cannot fail.
        let me = unsafe { libc::geteuid() };
        for at in ["127.0.0.1:0", "[::]:0"] {
            let Ok(l) = TcpListener::bind(at) else {
                continue; // no IPv6 here
            };
            let port = l.local_addr().unwrap().port();
            let c = net.tcp("127.0.0.1", port).unwrap();
            assert_eq!(net.local_owner("127.0.0.1", &c), None, "not accepted yet");
            let (s, _) = l.accept().unwrap();
            let (peer, own) = (c.peer_addr().unwrap(), c.local_addr().unwrap());
            assert_eq!(look_up(peer, own), Some(me), "{at}");
            // Half closed, it can still read. And whoever listens there by now
            // is not the one who holds this connection.
            s.shutdown(Shutdown::Write).unwrap();
            assert_eq!(net.local_owner("127.0.0.1", &c), Some(me), "{at}");
            drop(s);
            assert_eq!(net.local_owner("127.0.0.1", &c), None, "{at}, gone");
        }
        let proxied = GateConf::parse("upstream_proxy = http://127.0.0.1:1").unwrap();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let _s = l.accept().unwrap();
        let net = Net::new(proxied).unwrap();
        assert_eq!(net.local_owner("db.internal", &c), None);
    }

    #[test]
    fn a_handshake_leaves_the_time_limits_as_they_were() {
        use std::net::TcpListener;
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = l.local_addr().unwrap();
        let tls = crate::gate::http::Ca::new()
            .unwrap()
            .local_config()
            .unwrap();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let _ = accept_tls(tls.clone(), s.unwrap());
            }
        });
        let net = Net::new(GateConf::default()).unwrap();
        let some = |n| Some(Duration::from_secs(n));
        for (read, write) in [(None, None), (some(7), None), (some(7), some(9))] {
            let s = TcpStream::connect(at).unwrap();
            s.set_read_timeout(read).unwrap();
            s.set_write_timeout(write).unwrap();
            let s = net.tls_judged("127.0.0.1", s).unwrap().0.sock;
            let after = (s.read_timeout().unwrap(), s.write_timeout().unwrap());
            assert_eq!(after, (read, write));
        }
    }

    #[test]
    fn a_certificate_proves_what_a_listed_root_vouches_for() {
        let key = KeyPair::generate().unwrap();
        let make = |names: &[&str], cn: &str| {
            let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
            let mut p = CertificateParams::new(names).unwrap();
            p.distinguished_name.push(DnType::CommonName, cn);
            p
        };
        let mut ca = make(&[], "CA");
        ca.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = ca.self_signed(&key).unwrap();
        let by_ca = |names: &[&str], cn: &str| {
            let c = make(names, cn).signed_by(&key, &ca, &key).unwrap();
            c.der().clone()
        };
        // As in the PostgreSQL manual: self-signed, its own CA, only a CN.
        let mut own = make(&[], "db.internal");
        own.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let own = own.self_signed(&key).unwrap();

        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), to_pem(ca.der()) + &to_pem(own.der())).unwrap();
        let conf = GateConf::parse(&format!("ca = {}", file.path().display())).unwrap();
        let listed = Net::new(conf).unwrap();
        let none = Net::new(GateConf::default()).unwrap();
        let judge = |net: &Net, host: &str, cert: &CertificateDer<'_>| {
            let name = ServerName::try_from(host.to_string()).unwrap();
            net.trust(host).unwrap().judge(host, &name, cert, &[])
        };
        for (cert, host, want) in [
            (by_ca(&["db.internal"], "x"), "db.internal", Proof::Name),
            (by_ca(&["db.internal"], "x"), "db2.internal", Proof::Chain),
            (by_ca(&[], "DB.internal"), "db.internal", Proof::Name),
            (by_ca(&[], "db.internal"), "db2.internal", Proof::Chain),
            // With a list of names, the old place does not count.
            (
                by_ca(&["other"], "db.internal"),
                "db.internal",
                Proof::Chain,
            ),
            (own.der().clone(), "db.internal", Proof::Name),
            (own.der().clone(), "db2.internal", Proof::Chain),
        ] {
            assert_eq!(judge(&listed, host, &cert), want, "{host}");
            assert!(matches!(judge(&none, host, &cert), Proof::Nothing(_)));
        }
        assert_eq!(end_point(own.der()).unwrap().len(), 32);

        // A CA, and a certificate that is listed itself, count for the hosts
        // they are listed for.
        let mut names = vec!["db.internal", "api.openai.com", "db.rds.amazonaws.com"];
        let all = by_ca(&names, "x");
        names.push("db2.internal");
        for (scope, proved, in_bundle) in [
            ("", &["db.internal", "db2.internal"][..], true),
            (" for db.internal", &["db.internal"], false),
            (
                " for DB.internal, *.rds.amazonaws.com",
                &["db.internal", "db.rds.amazonaws.com"],
                false,
            ),
            (" for *", &names, true),
        ] {
            let line = format!("ca = {}{scope}", file.path().display());
            let net = Net::new(GateConf::parse(&line).unwrap()).unwrap();
            for host in &names {
                let known = !matches!(judge(&net, host, &all), Proof::Nothing(_));
                assert_eq!(known, proved.contains(host), "{host}{scope}");
                let known = !matches!(judge(&net, host, own.der()), Proof::Nothing(_));
                assert_eq!(known, proved.contains(host), "{host}{scope}");
            }
            assert_eq!(net.roots_pem().contains(&to_pem(ca.der())), in_bundle);
        }
    }
}
