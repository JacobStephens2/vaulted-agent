//! ssh keys: reading private ones out of whatever text a vault returns, and
//! the few signatures the ssh agent makes and checks.

use ring::rand::SystemRandom;
use ring::rsa::{KeyPairComponents, PublicKeyComponents};
use ring::signature::{self as sig, EcdsaKeyPair, Ed25519KeyPair, KeyPair, RsaKeyPair};

use crate::gate::scrub::unb64;

/// Reads the length-prefixed fields all ssh messages are made of.
pub struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, b) = (self.0.get(..n)?, self.0.get(n..)?);
        self.0 = b;
        Some(a)
    }
    pub fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    pub fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }
    pub fn string(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()?;
        self.take(n as usize)
    }
    pub fn done(&self) -> bool {
        self.0.is_empty()
    }
}

pub fn put(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

/// A positive number: no leading zeros, except one that keeps it positive.
fn put_number(out: &mut Vec<u8>, n: &[u8]) {
    let n = trim(n);
    let mut v = Vec::with_capacity(n.len() + 1);
    if n.first().is_some_and(|b| b & 0x80 != 0) {
        v.push(0);
    }
    v.extend_from_slice(n);
    put(out, &v);
}

fn trim(n: &[u8]) -> &[u8] {
    &n[n.iter().take_while(|&&b| b == 0).count()..]
}

/// `n` as exactly `len` bytes.
fn pad(n: &[u8], len: usize) -> Option<Vec<u8>> {
    let n = trim(n);
    let mut v = vec![0; len.checked_sub(n.len())?];
    v.extend_from_slice(n);
    Some(v)
}

pub struct Curve {
    name: &'static str,
    alg: &'static str,
    oid: &'static [u8],
    len: usize,
    sign: &'static sig::EcdsaSigningAlgorithm,
    verify: &'static sig::EcdsaVerificationAlgorithm,
}

static CURVES: [Curve; 2] = [
    Curve {
        name: "nistp256",
        alg: "ecdsa-sha2-nistp256",
        oid: &[0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7],
        len: 32,
        sign: &sig::ECDSA_P256_SHA256_FIXED_SIGNING,
        verify: &sig::ECDSA_P256_SHA256_FIXED,
    },
    Curve {
        name: "nistp384",
        alg: "ecdsa-sha2-nistp384",
        oid: &[0x2b, 0x81, 4, 0, 0x22],
        len: 48,
        sign: &sig::ECDSA_P384_SHA384_FIXED_SIGNING,
        verify: &sig::ECDSA_P384_SHA384_FIXED,
    },
];

/// Can the gate check a signature by a host key of this type?
pub fn can_verify(kind: &[u8]) -> bool {
    kind == b"ssh-ed25519" || kind == b"ssh-rsa" || CURVES.iter().any(|c| c.alg.as_bytes() == kind)
}

/// Is `signature` one by the public key `blob` over `data`? SHA-1 is not
/// accepted.
pub fn verify(blob: &[u8], data: &[u8], signature: &[u8]) -> bool {
    verified(blob, data, signature).is_some()
}

fn verified(blob: &[u8], data: &[u8], signature: &[u8]) -> Option<()> {
    let (mut key, mut s) = (Reader(blob), Reader(signature));
    let (kind, alg, raw) = (key.string()?, s.string()?, s.string()?);
    if !s.done() {
        return None;
    }
    if kind == b"ssh-rsa" {
        let (e, n) = (trim(key.string()?), trim(key.string()?));
        let how = match alg {
            b"rsa-sha2-256" => &sig::RSA_PKCS1_2048_8192_SHA256,
            b"rsa-sha2-512" => &sig::RSA_PKCS1_2048_8192_SHA512,
            _ => return None,
        };
        let raw = pad(raw, n.len())?;
        return PublicKeyComponents { n, e }.verify(how, data, &raw).ok();
    }
    if alg != kind {
        return None;
    }
    if kind == b"ssh-ed25519" {
        let key = sig::UnparsedPublicKey::new(&sig::ED25519, key.string()?);
        return key.verify(data, raw).ok();
    }
    let c = CURVES.iter().find(|c| c.alg.as_bytes() == kind)?;
    let (_curve, point) = (key.string()?, key.string()?);
    let mut rs = Reader(raw);
    let mut fixed = pad(rs.string()?, c.len)?;
    fixed.extend(pad(rs.string()?, c.len)?);
    sig::UnparsedPublicKey::new(c.verify, point)
        .verify(data, &fixed)
        .ok()
}

pub enum Private {
    Ed25519(Ed25519KeyPair),
    Ecdsa(&'static Curve, EcdsaKeyPair),
    Rsa(RsaKeyPair),
}

/// Why a key cannot be used. Fixed texts, so that none can quote the key.
type Read<T> = Result<T, &'static str>;

const DAMAGED: &str = "it is damaged or incomplete";
const PASSPHRASE: &str =
    "it is protected by a passphrase. Store a copy without one (ssh-keygen -p -f FILE)";
const KIND: &str = "it is of a kind the gate cannot use (it takes ed25519, \
     RSA of 2048 to 4096 bits, and ECDSA on nistp256 or nistp384)";

impl Private {
    /// Read an OpenSSH, PKCS#1, SEC1 or PKCS#8 key. Line breaks may have become
    /// spaces, `\n` in letters, or nothing at all on the way through a vault.
    pub fn read(text: &str) -> Read<Self> {
        let text = text.replace("\\r", "").replace("\\n", "\n");
        if text.contains("PuTTY-User-Key-File") {
            return Err("it is in PuTTY's format. Convert it to OpenSSH's in PuTTYgen");
        }
        let (label, rest) = text
            .split("-----BEGIN ")
            .skip(1)
            .filter_map(|s| s.split_once("-----"))
            .find(|(label, _)| label.ends_with("PRIVATE KEY"))
            .ok_or("it is not an ssh private key")?;
        let body = rest.split_once("-----END ").ok_or(DAMAGED)?.0;
        if label.starts_with("ENCRYPTED") || body.contains("Proc-Type:") {
            return Err(PASSPHRASE);
        }
        let body: Vec<u8> = body.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        let raw = unb64(&body).ok_or(DAMAGED)?;
        match label {
            "OPENSSH PRIVATE KEY" => openssh(&raw),
            "RSA PRIVATE KEY" => rsa_der(&raw),
            "EC PRIVATE KEY" => ec_der(&raw, None),
            "PRIVATE KEY" => pkcs8(&raw),
            _ => Err(KIND),
        }
    }

    /// The public half, as ssh writes it.
    pub fn public(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Self::Ed25519(k) => {
                put(&mut out, b"ssh-ed25519");
                put(&mut out, k.public_key().as_ref());
            }
            Self::Ecdsa(c, k) => {
                put(&mut out, c.alg.as_bytes());
                put(&mut out, c.name.as_bytes());
                put(&mut out, k.public_key().as_ref());
            }
            Self::Rsa(k) => {
                let p = PublicKeyComponents::<Vec<u8>>::from(k.public());
                put(&mut out, b"ssh-rsa");
                put_number(&mut out, &p.e);
                put_number(&mut out, &p.n);
            }
        }
        out
    }

    /// The signature algorithm the agent protocol's `flags` ask for. RSA with
    /// SHA-1, which is what no flags mean, is not offered.
    pub fn algorithm(&self, flags: u32) -> Option<&'static str> {
        match self {
            Self::Ed25519(_) => Some("ssh-ed25519"),
            Self::Ecdsa(c, _) => Some(c.alg),
            Self::Rsa(_) if flags & 2 != 0 => Some("rsa-sha2-256"),
            Self::Rsa(_) if flags & 4 != 0 => Some("rsa-sha2-512"),
            Self::Rsa(_) => None,
        }
    }

    pub fn sign(&self, flags: u32, data: &[u8]) -> Option<Vec<u8>> {
        let random = SystemRandom::new();
        let alg = self.algorithm(flags)?;
        let raw = match self {
            Self::Ed25519(k) => k.sign(data).as_ref().to_vec(),
            Self::Ecdsa(c, k) => {
                let s = k.sign(&random, data).ok()?;
                let (r, s) = s.as_ref().split_at_checked(c.len)?;
                let mut out = Vec::new();
                put_number(&mut out, r);
                put_number(&mut out, s);
                out
            }
            Self::Rsa(k) => {
                let how = match alg {
                    "rsa-sha2-256" => &sig::RSA_PKCS1_SHA256,
                    _ => &sig::RSA_PKCS1_SHA512,
                };
                let mut out = vec![0; k.public().modulus_len()];
                k.sign(how, &random, data, &mut out).ok()?;
                out
            }
        };
        let mut out = Vec::new();
        put(&mut out, alg.as_bytes());
        put(&mut out, &raw);
        Some(out)
    }
}

fn openssh(raw: &[u8]) -> Read<Private> {
    let raw = raw.strip_prefix(b"openssh-key-v1\0").ok_or(DAMAGED)?;
    let mut r = Reader(raw);
    let mut next = || r.string().ok_or(DAMAGED);
    let (cipher, _kdf, _options) = (next()?, next()?, next()?);
    if cipher != b"none" {
        return Err(PASSPHRASE);
    }
    if r.u32() != Some(1) {
        return Err(DAMAGED);
    }
    r.string().ok_or(DAMAGED)?;
    let mut r = Reader(r.string().ok_or(DAMAGED)?);
    r.take(8).ok_or(DAMAGED)?;
    let mut next = || r.string().ok_or(DAMAGED);
    let kind = next()?;
    if kind == b"ssh-ed25519" {
        let (_public, both) = (next()?, next()?);
        return ed25519(both.get(..32).ok_or(DAMAGED)?);
    }
    if kind == b"ssh-rsa" {
        let (n, e, d) = (next()?, next()?, next()?);
        let (inverse, p, q) = (next()?, next()?, next()?);
        return rsa(n, e, d, inverse, p, q);
    }
    let c = CURVES
        .iter()
        .find(|c| c.alg.as_bytes() == kind)
        .ok_or(KIND)?;
    let (_curve, point, d) = (next()?, next()?, next()?);
    ecdsa(c, d, point)
}

fn ed25519(seed: &[u8]) -> Read<Private> {
    // "Unchecked" because no public key is given to compare with: ring derives
    // it, which is what is wanted here.
    Ed25519KeyPair::from_seed_unchecked(seed)
        .map(Private::Ed25519)
        .map_err(|_| DAMAGED)
}

fn ecdsa(c: &'static Curve, d: &[u8], point: &[u8]) -> Read<Private> {
    let d = pad(d, c.len).ok_or(DAMAGED)?;
    EcdsaKeyPair::from_private_key_and_public_key(c.sign, &d, point, &SystemRandom::new())
        .map(|k| Private::Ecdsa(c, k))
        .map_err(|_| DAMAGED)
}

fn rsa(n: &[u8], e: &[u8], d: &[u8], inverse: &[u8], p: &[u8], q: &[u8]) -> Read<Private> {
    // OpenSSH leaves out the two exponents that ring wants.
    let exponent = |prime: &[u8]| {
        let mut less_one = trim(prime).to_vec();
        match less_one.last_mut() {
            Some(b) if *b & 1 == 1 => *b -= 1,
            _ => return Err(DAMAGED),
        }
        Ok(remainder(d, &less_one))
    };
    let (dp, dq) = (exponent(p)?, exponent(q)?);
    RsaKeyPair::from_components(&KeyPairComponents {
        public_key: PublicKeyComponents {
            n: trim(n),
            e: trim(e),
        },
        d: trim(d),
        p: trim(p),
        q: trim(q),
        dP: trim(&dp),
        dQ: trim(&dq),
        qInv: trim(inverse),
    })
    .map(Private::Rsa)
    .map_err(|_| KIND)
}

/// `a mod m`, one bit at a time.
fn remainder(a: &[u8], m: &[u8]) -> Vec<u8> {
    let mut m0 = vec![0];
    m0.extend_from_slice(m);
    let mut r = vec![0u8; m0.len()];
    for bit in a.iter().flat_map(|b| (0..8).rev().map(move |i| b >> i & 1)) {
        let mut carry = bit;
        for x in r.iter_mut().rev() {
            let next = *x >> 7;
            *x = *x << 1 | carry;
            carry = next;
        }
        if r >= m0 {
            let mut borrow = false;
            for (x, y) in r.iter_mut().zip(&m0).rev() {
                let (d, b1) = x.overflowing_sub(*y);
                let (d, b2) = d.overflowing_sub(borrow as u8);
                *x = d;
                borrow = b1 | b2;
            }
        }
    }
    r
}

/// Take one DER element with this tag off the front of `b`.
fn der<'a>(b: &mut &'a [u8], tag: u8) -> Option<&'a [u8]> {
    let mut r = Reader(b);
    if r.u8()? != tag {
        return None;
    }
    let len = match r.u8()? {
        n @ 0..=0x7f => n as usize,
        0x81 => r.u8()? as usize,
        0x82 => (r.u8()? as usize) << 8 | r.u8()? as usize,
        _ => return None,
    };
    let v = r.take(len)?;
    *b = r.0;
    Some(v)
}

fn rsa_der(raw: &[u8]) -> Read<Private> {
    RsaKeyPair::from_der(raw)
        .map(Private::Rsa)
        .map_err(|_| KIND)
}

fn ec_der(mut raw: &[u8], curve: Option<&[u8]>) -> Read<Private> {
    let mut seq = der(&mut raw, 0x30).ok_or(DAMAGED)?;
    der(&mut seq, 0x02).ok_or(DAMAGED)?;
    let d = der(&mut seq, 0x04).ok_or(DAMAGED)?;
    let named = der(&mut seq, 0xa0).and_then(|mut p| der(&mut p, 0x06));
    let point = der(&mut seq, 0xa1)
        .and_then(|mut p| der(&mut p, 0x03))
        .and_then(|p| p.strip_prefix(&[0]))
        .ok_or("its public half is missing. Rewrite it with ssh-keygen -p -f FILE")?;
    let oid = curve.or(named).ok_or(DAMAGED)?;
    let c = CURVES.iter().find(|c| c.oid == oid).ok_or(KIND)?;
    ecdsa(c, d, point)
}

fn pkcs8(mut raw: &[u8]) -> Read<Private> {
    let mut seq = der(&mut raw, 0x30).ok_or(DAMAGED)?;
    der(&mut seq, 0x02).ok_or(DAMAGED)?;
    let mut kind = der(&mut seq, 0x30).ok_or(DAMAGED)?;
    let mut key = der(&mut seq, 0x04).ok_or(DAMAGED)?;
    match der(&mut kind, 0x06).ok_or(DAMAGED)? {
        [0x2b, 0x65, 0x70] => ed25519(der(&mut key, 0x04).ok_or(DAMAGED)?),
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1] => rsa_der(key),
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1] => ec_der(key, der(&mut kind, 0x06)),
        _ => Err(KIND),
    }
}
