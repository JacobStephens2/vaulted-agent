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
