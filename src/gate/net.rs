//! How the gate itself reaches a service: name lookup, the optional upstream
//! proxy, and TLS that is always verified against the name it was asked for.

use std::io::{self, Read, Write};
use std::mem::size_of;
use std::net::{TcpStream, ToSocketAddrs};
use std::os::fd::AsRawFd;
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
                    keep_alive(&s);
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
        s.sock.set_read_timeout(Some(CONNECT))?;
        s.sock.set_write_timeout(Some(CONNECT))?;
        while s.conn.is_handshaking() {
            s.conn.complete_io(&mut s.sock)?;
        }
        s.sock.set_read_timeout(None)?;
        s.sock.set_write_timeout(None)?;
        Ok(s)
    }
}

fn via_proxy(proxy: &str, host: &str, port: u16) -> io::Result<TcpStream> {
    let mut s = TcpStream::connect(proxy)?;
    let _ = s.set_nodelay(true);
    keep_alive(&s);
    s.set_read_timeout(Some(CONNECT))?;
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
    Ok(s)
}

/// Notice a dead service also when nothing is sent for long, as in event
/// streams and websockets.
fn keep_alive(s: &TcpStream) {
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
                size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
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

/// Does this loopback connection come from a program of account `uid`? A second
/// fence: what protects a key is that nobody else knows its stand-in. So where
/// the kernel does not say, the answer is yes.
#[cfg(target_os = "linux")]
pub fn is_from(s: &TcpStream, uid: u32) -> bool {
    peer_uid(s).is_none_or(|u| u == uid)
}

#[cfg(not(target_os = "linux"))]
pub fn is_from(_s: &TcpStream, _uid: u32) -> bool {
    true
}

/// Ask the kernel (`sock_diag(7)`) who owns the other end of `s`. It looks up one
/// socket, where `/proc/net/tcp` lists all of them.
#[cfg(target_os = "linux")]
fn peer_uid(s: &TcpStream) -> Option<u32> {
    use std::net::SocketAddr::V4;
    use std::os::fd::{FromRawFd, OwnedFd};
    let (V4(peer), V4(own)) = (s.peer_addr().ok()?, s.local_addr().ok()?) else {
        return None;
    };
    const SOCK_DIAG_BY_FAMILY: u16 = 20;
    let mut ask = Vec::with_capacity(72);
    // nlmsghdr: length, type, flags, sequence, sender.
    ask.extend(72u32.to_ne_bytes());
    ask.extend(SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    ask.extend((libc::NLM_F_REQUEST as u16).to_ne_bytes());
    ask.extend([0; 8]);
    // inet_diag_req_v2: family, protocol, extensions, padding, states.
    ask.extend([libc::AF_INET as u8, libc::IPPROTO_TCP as u8, 0, 0]);
    ask.extend(u32::MAX.to_ne_bytes());
    // inet_diag_sockid, seen from the peer: ports, addresses, interface, cookie.
    ask.extend(peer.port().to_be_bytes());
    ask.extend(own.port().to_be_bytes());
    ask.extend(peer.ip().octets());
    ask.extend([0; 12]);
    ask.extend(own.ip().octets());
    ask.extend([0; 12 + 4]);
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
    // inet_diag_msg after the 16 bytes of nlmsghdr; its uid is at offset 64.
    let kind = u16::from_ne_bytes([got[4], got[5]]);
    if n < 88 || kind != SOCK_DIAG_BY_FAMILY {
        return None;
    }
    Some(u32::from_ne_bytes(got[80..84].try_into().ok()?))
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
