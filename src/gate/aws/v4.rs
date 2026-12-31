//! AWS signature version 4: reading a signature out of a request, computing
//! one, and putting a new one in.

use std::time::{SystemTime, UNIX_EPOCH};

use ring::{digest, hmac};

use super::{header, params, Headers};

/// Headers a proxy may drop or change on the way; the gate widens ranges. AWS does not require them to
/// be signed, so a new signature never covers them.
const NOT_SIGNED: &[&str] = &[
    "accept-encoding",
    "authorization",
    "connection",
    "expect",
    "if-range",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "range",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// What a signed request says about its signature.
pub struct Claim {
    pub id: String,
    /// `date/region/service/aws4_request`
    pub scope: String,
    pub date: String,
    pub signed: Vec<String>,
    pub signature: String,
    /// In the query (a presigned URL) rather than the `Authorization` header.
    pub presigned: bool,
}

impl Claim {
    pub fn read(query: &str, headers: &Headers) -> Result<Option<Self>, String> {
        let auth = header(headers, "authorization")?.unwrap_or_default();
        if let Some(rest) = auth.strip_prefix("AWS4-HMAC-SHA256") {
            let field = |name: &str| {
                rest.split(',')
                    .find_map(|f| f.trim().strip_prefix(name)?.strip_prefix('='))
                    .map(str::to_string)
                    .ok_or(format!("the AWS signature has no {name}"))
            };
            let date = match header(headers, "x-amz-date")? {
                Some(d) => d,
                None => header(headers, "date")?.unwrap_or_default(),
            };
            return Self::build(
                field("Credential")?,
                date,
                &field("SignedHeaders")?,
                field("Signature")?,
                false,
            )
            .map(Some);
        }
        if param(query, "X-Amz-Algorithm")?.as_deref() != Some("AWS4-HMAC-SHA256") {
            return Ok(None);
        }
        let field = |name: &str| {
            param(query, name)?.ok_or(format!("the presigned AWS address has no {name}"))
        };
        Self::build(
            field("X-Amz-Credential")?,
            field("X-Amz-Date")?,
            &field("X-Amz-SignedHeaders")?,
            field("X-Amz-Signature")?,
            true,
        )
        .map(Some)
    }

    fn build(
        credential: String,
        date: String,
        signed: &str,
        signature: String,
        presigned: bool,
    ) -> Result<Self, String> {
        let bad = || "the AWS signature is not in a form the gate can read".to_string();
        // The key ID may hold slashes; the scope is always the last four parts.
        let cut = credential.rmatch_indices('/').nth(3).ok_or_else(bad)?.0;
        let (id, scope) = (&credential[..cut], &credential[cut + 1..]);
        let day = scope.split('/').next().unwrap_or_default();
        let date_ok = date.len() == 16
            && date.is_ascii()
            && date.as_bytes()[8] == b'T'
            && date.ends_with('Z')
            && date.starts_with(day);
        let hex = signature.len() == 64 && signature.bytes().all(|b| b.is_ascii_hexdigit());
        if !date_ok || day.len() != 8 || !scope.ends_with("/aws4_request") || !hex {
            return Err(bad());
        }
        let signed: Vec<String> = signed.split(';').map(str::to_ascii_lowercase).collect();
        if !signed.iter().any(|h| h == "host") {
            return Err("the AWS signature does not cover the host".into());
        }
        Ok(Self {
            id: id.to_string(),
            scope: scope.to_string(),
            date,
            signed,
            signature,
            presigned,
        })
    }

    pub fn service(&self) -> &str {
        self.scope.split('/').nth(2).unwrap_or_default()
    }

    /// The key AWS derives from a secret for this day, region and service.
    pub fn signing_key(&self, secret: &[u8]) -> hmac::Key {
        let mut k = [b"AWS4", secret].concat();
        for part in self.scope.split('/') {
            k = mac(&key(&k), part.as_bytes());
        }
        key(&k)
    }

    pub fn signature(&self, key: &hmac::Key, canonical_hash: &str) -> String {
        let text = format!(
            "AWS4-HMAC-SHA256\n{}\n{}\n{canonical_hash}",
            self.date, self.scope
        );
        hex(&mac(key, text.as_bytes()))
    }

    /// Leave out headers that may not survive the proxy.
    pub fn drop_unsteady(&mut self) {
        self.signed.retain(|h| !NOT_SIGNED.contains(&h.as_str()));
    }
}

/// The one value of a query parameter, decoded. Two of them would let the gate
/// and the service read different requests.
pub fn param(query: &str, name: &str) -> Result<Option<String>, String> {
    let mut found = params(query).filter(|(k, _)| k == name);
    let first = found.next().map(|(_, v)| v);
    match found.next() {
        Some(_) => Err(format!("{name} is in the address twice")),
        None => Ok(first),
    }
}

/// Replace the value of a parameter where it stands.
pub fn set_param(query: &str, name: &str, value: &str) -> String {
    let one = |p: &str| {
        let raw = p.split('=').next().unwrap_or_default();
        if decode(raw) == name.as_bytes() {
            format!("{raw}={}", encode(value.as_bytes(), false))
        } else {
            p.to_string()
        }
    };
    query.split('&').map(one).collect::<Vec<_>>().join("&")
}

/// How a client wrote the request down before signing it. The rules differ per
/// service (S3 encodes a path once, others twice, some tidy it first) and
/// clients differ too. The gate finds the reading under which the client's own
/// signature is right and keeps to it.
#[derive(Clone, Copy)]
pub struct Reading {
    path: u8,
    query: u8,
    squeeze: bool,
}

pub fn readings() -> impl Iterator<Item = Reading> {
    (0..2).flat_map(|s| {
        (0..3).flat_map(move |query| {
            (0..4).map(move |path| Reading {
                path,
                query,
                squeeze: s == 0,
            })
        })
    })
}

/// The hash of the canonical request.
pub fn canonical_hash(
    how: Reading,
    method: &str,
    target: &str,
    headers: &Headers,
    signed: &[String],
    payload: &str,
) -> Result<String, String> {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let path = match how.path {
        0 => path.to_string(),
        1 => encode(tidy(path).as_bytes(), true),
        2 => encode(path.as_bytes(), true),
        _ => encode(&decode(path), true),
    };
    let mut pairs: Vec<(String, String)> = query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| p.split_once('=').unwrap_or((p, "")))
        .filter(|(k, _)| *k != "X-Amz-Signature")
        .map(|(k, v)| match how.query {
            0 => (k.to_string(), v.to_string()),
            1 => (encode(&decode(k), false), encode(&decode(v), false)),
            _ => {
                let form = |s: &str| encode(&decode(&s.replace('+', "%20")), false);
                (form(k), form(v))
            }
        })
        .collect();
    pairs.sort();
    let pairs: Vec<String> = pairs.iter().map(|(k, v)| format!("{k}={v}")).collect();

    let mut text = format!("{method}\n{path}\n{}\n", pairs.join("&")).into_bytes();
    for name in signed {
        let mut values = headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| tidy_value(v, how.squeeze))
            .peekable();
        if values.peek().is_none() {
            return Err(format!(
                "the AWS signature covers {name}, which is not sent"
            ));
        }
        text.extend(name.bytes());
        text.push(b':');
        text.extend(values.collect::<Vec<_>>().join(&b','));
        text.push(b'\n');
    }
    text.extend(format!("\n{}\n{payload}", signed.join(";")).bytes());
    Ok(sha256(&text))
}

fn tidy_value(v: &[u8], squeeze: bool) -> Vec<u8> {
    let mut out = v.trim_ascii().to_vec();
    if squeeze {
        out.dedup_by(|b, a| *a == b' ' && *b == b' ');
    }
    out
}

/// Remove `//`, `.` and `..` from a path, as every service but S3 does.
fn tidy(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for p in path.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    let end = if path.ends_with('/') && !parts.is_empty() {
        "/"
    } else {
        ""
    };
    format!("/{}{end}", parts.join("/"))
}

pub fn encode(s: &[u8], path: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for &c in s {
        if c.is_ascii_alphanumeric() || b"-_.~".contains(&c) || (path && c == b'/') {
            out.push(c as char);
        } else {
            out.push_str(&format!("%{c:02X}"));
        }
    }
    out
}

/// Undo percent-encoding. A stray `%` stands for itself.
pub fn decode(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let digit = |at: usize| b.get(at).and_then(|c| (*c as char).to_digit(16));
        match (b[i], digit(i + 1), digit(i + 2)) {
            (b'%', Some(h), Some(l)) => {
                out.push((h * 16 + l) as u8);
                i += 3;
            }
            (c, ..) => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

/// `20260102T030405Z` in seconds since 1970.
pub fn seconds(date: &str) -> Option<u64> {
    let n = |from: usize, to: usize| {
        let part = date.get(from..to)?;
        part.bytes().all(|b| b.is_ascii_digit()).then_some(())?;
        part.parse::<u64>().ok()
    };
    let (y, m, d) = (n(0, 4)?, n(4, 6)?, n(6, 8)?);
    // Years begin in March here, so that a leap day is the last of one.
    let (y, m) = if m > 2 {
        (y, m - 3)
    } else {
        (y.checked_sub(1)?, m + 9)
    };
    let days = (365 * y + y / 4 + y / 400 + (153 * m + 2) / 5 + d).checked_sub(y / 100 + 719469)?;
    Some(days * 86400 + n(9, 11)? * 3600 + n(11, 13)? * 60 + n(13, 15)?)
}

pub fn now() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.unwrap_or_default().as_secs()
}

pub fn key(k: &[u8]) -> hmac::Key {
    hmac::Key::new(hmac::HMAC_SHA256, k)
}

pub fn mac(k: &hmac::Key, text: &[u8]) -> Vec<u8> {
    hmac::sign(k, text).as_ref().to_vec()
}

pub fn sha256(b: &[u8]) -> String {
    hex(digest::digest(&digest::SHA256, b).as_ref())
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
