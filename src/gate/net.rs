//! How the gate itself reaches a service: name lookup, the optional upstream
//! proxy, and TLS that is always verified against the name it was asked for.

use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use super::conf::GateConf;
use crate::error::{Error, Result};

pub type TlsUp = StreamOwned<ClientConnection, TcpStream>;

pub struct Net {
    conf: GateConf,
    tls: Arc<ClientConfig>,
    roots_pem: String,
}

/// The one crypto library both sides of the gate use. `ring` has no
/// post-quantum key exchange, hence the deprecation; it is kept because the
/// static musl release (ADR 0001) needs no C toolchain of its own with it.
#[allow(deprecated)]
pub fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

const CONNECT: Duration = Duration::from_secs(20);

impl Net {
    /// `conf` comes from the trusted `gate.conf`. System roots plus its `ca =`
    /// files; a listed file that cannot be read is an error.
    pub fn new(conf: GateConf) -> Result<Self> {
        let mut roots = RootCertStore::empty();
        let mut pem = String::new();
        let system = rustls_native_certs::load_native_certs().certs;
        for c in &system {
            pem.push_str(&to_pem(c));
        }
        roots.add_parsable_certificates(system);
        for file in &conf.ca {
            let text = std::fs::read(file).map_err(|e| Error::Io {
                path: file.into(),
                source: e,
            })?;
            let mut found = 0;
            for c in CertificateDer::pem_slice_iter(&text) {
                let c = c.map_err(|e| Error::Message(format!("{file}: {e}")))?;
                pem.push_str(&to_pem(&c));
                roots
                    .add(c)
                    .map_err(|e| Error::Message(format!("{file}: {e}")))?;
                found += 1;
            }
            if found == 0 {
                return Err(Error::Message(format!("{file}: no certificate in it")));
            }
        }
        let mut tls = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| Error::Message(format!("gate: {e}")))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        // Session tickets are per host in rustls, so resumption is safe here.
        tls.alpn_protocols = Vec::new();
        Ok(Self {
            conf,
            tls: Arc::new(tls),
            roots_pem: pem,
        })
    }

    pub fn conf(&self) -> &GateConf {
        &self.conf
    }

    /// The roots the gate trusts, for the CA bundle the agent gets: hosts that
    /// are tunnelled untouched still have to verify.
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
        let mut last = io::Error::new(io::ErrorKind::NotFound, format!("no address for {host}"));
        for a in addrs {
            match TcpStream::connect_timeout(&a, CONNECT) {
                Ok(s) => {
                    let _ = s.set_nodelay(true);
                    return Ok(s);
                }
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// Finish a TLS handshake on `tcp`, verifying the certificate for `host`.
    /// Nothing is sent before this returns, so a key never meets a server that
    /// has not proved its name.
    pub fn tls(&self, host: &str, tcp: TcpStream) -> io::Result<TlsUp> {
        let name = ServerName::try_from(host.to_string())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad server name"))?;
        let conn = ClientConnection::new(self.tls.clone(), name).map_err(io::Error::other)?;
        let mut s = StreamOwned::new(conn, tcp);
        while s.conn.is_handshaking() {
            s.conn.complete_io(&mut s.sock)?;
        }
        Ok(s)
    }
}

fn via_proxy(proxy: &str, host: &str, port: u16) -> io::Result<TcpStream> {
    let mut s = TcpStream::connect(proxy)?;
    let _ = s.set_nodelay(true);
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
    Ok(s)
}

/// The account that owns the other end of a connection within this machine, or
/// `None` if that cannot be told (always so on macOS, where one ordinary
/// account may not look at another's sockets).
#[cfg(target_os = "linux")]
pub fn peer_uid(s: &TcpStream) -> Option<u32> {
    use std::net::SocketAddr;
    let plain = |a: SocketAddr| (a.ip().to_canonical(), a.port());
    let (here, there) = (plain(s.local_addr().ok()?), plain(s.peer_addr().ok()?));
    if !there.0.is_loopback() {
        return None;
    }
    // Listeners come before connections in these files. So one that was closed
    // before we looked had already accepted us, and the connection has an owner.
    let (mut listener, mut exact, mut waiting) = (None, false, false);
    // There can be thousands of rows, and this runs for every connection.
    let port = format!(":{:04X} ", there.1);
    for file in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let text = std::fs::read_to_string(file).unwrap_or_default();
        for row in text.lines().filter(|r| r.contains(&port)) {
            let w: Vec<&str> = row.split_whitespace().collect();
            let (Some(local), Some(remote)) = (
                w.get(1).and_then(|a| proc_addr(a)),
                w.get(2).and_then(|a| proc_addr(a)),
            ) else {
                continue;
            };
            let (Some(state), Some(uid), Some(inode)) = (w.get(3), w.get(7), w.get(9)) else {
                continue;
            };
            let uid = uid.parse().ok();
            // In whatever state: one that is half closed can still read.
            if local == there && remote == here {
                if *inode != "0" {
                    return uid;
                }
                // Not accepted yet: the listener's owner is the one who will.
                waiting = true;
            } else if *state == "0A" && local.1 == there.1 {
                if local.0 == there.0 {
                    (listener, exact) = (uid, true);
                } else if local.0.is_unspecified() && !exact {
                    listener = uid;
                }
            }
        }
    }
    listener.filter(|_| waiting)
}

#[cfg(not(target_os = "linux"))]
pub fn peer_uid(_: &TcpStream) -> Option<u32> {
    None
}

/// `0100007F:1F90`: address in 32-bit words of this machine's byte order.
#[cfg(target_os = "linux")]
fn proc_addr(s: &str) -> Option<(std::net::IpAddr, u16)> {
    let (ip, port) = s.split_once(':')?;
    let mut b = Vec::new();
    for w in ip.as_bytes().chunks(8) {
        let w = std::str::from_utf8(w).ok()?;
        b.extend(u32::from_str_radix(w, 16).ok()?.to_ne_bytes());
    }
    let ip: std::net::IpAddr = match <[u8; 4]>::try_from(b.as_slice()) {
        Ok(v4) => v4.into(),
        Err(_) => <[u8; 16]>::try_from(b.as_slice()).ok()?.into(),
    };
    Some((ip.to_canonical(), u16::from_str_radix(port, 16).ok()?))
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

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn the_owner_of_the_other_end() {
        // SAFETY: no arguments, cannot fail.
        let me = unsafe { libc::geteuid() };
        for at in ["127.0.0.1:0", "0.0.0.0:0", "[::]:0"] {
            let Ok(l) = TcpListener::bind(at) else {
                continue; // no IPv6 here
            };
            let port = l.local_addr().unwrap().port();
            let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
            assert_eq!(peer_uid(&s), Some(me), "{at}, waiting");
            let (other, _) = l.accept().unwrap();
            drop(l);
            other.shutdown(std::net::Shutdown::Write).unwrap();
            assert_eq!(peer_uid(&s), Some(me), "{at}, accepted, half closed");
            drop(other);
            assert_eq!(peer_uid(&s), None, "{at}, gone");
        }
    }
}
