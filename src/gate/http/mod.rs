//! http: stub.

use std::net::TcpListener;

use super::Shared;
use crate::error::{Error, Result};

/// The session's own certificate authority. Its private key never leaves the
/// gate, and it is gone when the session ends.
pub struct Ca {
    cert: rcgen::Certificate,
    #[allow(dead_code)]
    key: rcgen::KeyPair,
}

impl Ca {
    pub fn new() -> Result<Self> {
        let e = |e: rcgen::Error| Error::Message(format!("gate: {e}"));
        let mut p = rcgen::CertificateParams::new(Vec::new()).map_err(e)?;
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        p.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        p.distinguished_name.push(
            rcgen::DnType::CommonName,
            "vaulted-agent gate (this session)",
        );
        let key = rcgen::KeyPair::generate().map_err(e)?;
        let cert = p.self_signed(&key).map_err(e)?;
        Ok(Self { cert, key })
    }

    pub fn pem(&self) -> String {
        super::net::to_pem(self.cert.der())
    }
}

/// Serve the web proxy until the process ends.
pub fn serve(_ctx: Shared, _listener: TcpListener, _ca: Ca) {}
