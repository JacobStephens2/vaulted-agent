//! From what the agent asked to what the service is sent.

use super::body::{content_length, is_chunked, Body};
use super::head::{self, Headers};
use super::range::{self, Part};
use crate::gate::aws::{self, BodyMode};
use crate::gate::conf::unpercent;
use crate::gate::core::{Dest, Slot};
use crate::gate::known;
use crate::gate::scrub::{b64, unb64};
use crate::gate::Ctx;

/// Why the gate answers a request itself.
#[derive(Debug, PartialEq)]
pub struct Refusal {
    pub status: u16,
    pub why: String,
}

pub fn refuse(status: u16, why: impl Into<String>) -> Refusal {
    Refusal {
        status,
        why: why.into(),
    }
}

/// A request ready to go, and what its reply has to be read with.
pub struct Request {
    /// The head as the service gets it. Holds keys: it goes nowhere else.
    pub head: Vec<u8>,
    pub body: Body,
    pub chunked: bool,
    pub mode: BodyMode,
    pub reply: Expected,
}

#[derive(Clone, Copy, Default)]
pub struct Expected {
    pub head_only: bool,
    pub websocket: bool,
    /// The agent waits for `100 Continue` before it sends the body.
    pub waits: bool,
    /// The agent wants the connection closed afterwards.
    pub close: bool,
    pub part: Option<Part>,
}

/// Headers that make some servers act on another path or host than the one the
/// gate has checked.
const REROUTING: &[&str] = &[
    "x-original-url",
    "x-rewrite-url",
    "x-forwarded-host",
    "x-host",
    "forwarded",
];

const OVERRIDES: &[&str] = &[
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
];

fn bracketed(host: &str) -> String {
    if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

/// How `to` is written in a `Host` header.
pub fn authority(to: &Dest) -> String {
    let host = bracketed(&to.host);
    if to.port == 443 {
        host
    } else {
        format!("{host}:{}", to.port)
    }
}

/// Check the complete request head `raw` for `to`, put keys in, and write it
/// anew.
pub fn prepare(ctx: &Ctx, to: &Dest, raw: &[u8]) -> Result<Request, Refusal> {
    let bad = |why: &str| refuse(400, format!("this request is not valid HTTP: {why}"));
    let (line, mut h) = head::parse(raw).map_err(bad)?;
    let (method, target) = head::request_line(line).map_err(bad)?;
    let mut target = target.to_string();
    if !(target.starts_with('/') || (target == "*" && method == "OPTIONS")) {
        return Err(bad("the target has to be a path"));
    }
    if matches!(method, "CONNECT" | "TRACE") {
        return Err(refuse(405, format!("{method} is not passed on")));
    }
    check_host(to, &h)?;

    let chunked = is_chunked(&h).map_err(bad)?;
    let length = content_length(&h, false).map_err(bad)?;
    if chunked && length.is_some() {
        return Err(bad("it has both Content-Length and Transfer-Encoding"));
    }

    let mut methods = vec![method.to_string()];
    for n in OVERRIDES {
        methods.extend(head::all(&h, n).map(|v| String::from_utf8_lossy(v).trim().to_string()));
    }
    if !ctx.net.conf().allow_key_making.contains(&to.host)
        && methods
            .iter()
            .any(|m| known::makes_a_key(&to.host, m, &target))
    {
        return Err(refuse(
            403,
            format!(
                "this call makes or reveals a key, which the agent could then keep. \
                 To allow such calls, the operator adds this line to \
                 /etc/vaulted-agent/gate.conf: allow_key_making = {}",
                to.host
            ),
        ));
    }

    let connection = head::words(&h, "connection");
    let websocket = connection.iter().any(|w| w == "upgrade")
        && head::words(&h, "upgrade") == ["websocket"]
        && method == "GET";
    let waits = head::words(&h, "expect") == ["100-continue"] && (chunked || length > Some(0));
    head::strip_hop(&mut h);
    head::remove(&mut h, REROUTING);
    head::remove(
        &mut h,
        &["expect", "accept-encoding", "sec-websocket-extensions"],
    );
    let part = range::widen(method, &mut h);

    h.retain(|(n, _)| !n.eq_ignore_ascii_case("host"));
    h.insert(0, ("Host".into(), authority(to).into_bytes()));
    // A compressed reply could hide a key from the scrubber.
    head::set(&mut h, "Accept-Encoding", "identity");
    let close = connection.iter().any(|w| w == "close");
    if websocket {
        head::set(&mut h, "Connection", "Upgrade");
        head::set(&mut h, "Upgrade", "websocket");
    } else if close {
        head::set(&mut h, "Connection", "close");
    }
    if chunked {
        head::set(&mut h, "Transfer-Encoding", "chunked");
    }
    if waits {
        head::set(&mut h, "Expect", "100-continue");
    }

    fill_headers(ctx, to, &mut h);
    fill_query(ctx, to, &mut target);
    let mode = if aws::handles(ctx, to) {
        aws::sign(ctx, to, method, &mut target, &mut h, None).map_err(|why| refuse(403, why))?
    } else {
        BodyMode::AsIs
    };
    // A key with a line break in it would otherwise end the header early.
    if !h.iter().all(|(_, v)| head::is_value(v)) || target.bytes().any(|c| c <= 0x20) {
        return Err(refuse(
            502,
            "the key for this service has a line break or control character in it, so it \
             cannot be sent. Correct it where it is stored",
        ));
    }
    Ok(Request {
        head: head::write(format!("{method} {target} HTTP/1.1").as_bytes(), &h),
        body: match (chunked, length) {
            (true, _) => Body::chunked(),
            (false, n) => Body::length(n.unwrap_or(0)),
        },
        chunked,
        mode,
        reply: Expected {
            head_only: method == "HEAD",
            websocket,
            waits,
            close,
            part,
        },
    })
}

fn check_host(to: &Dest, h: &Headers) -> Result<(), Refusal> {
    let mut hosts = head::all(h, "host");
    let (Some(host), None) = (hosts.next(), hosts.next()) else {
        return Err(refuse(400, "a request needs exactly one Host header"));
    };
    // With the port or without: the service gets it written in one way.
    let mut got = String::from_utf8_lossy(host).to_ascii_lowercase();
    if let Some(h) = got.strip_suffix(&format!(":{}", to.port)) {
        got = h.to_string();
    }
    if got != bracketed(&to.host) {
        return Err(refuse(
            421,
            format!(
                "the Host header does not name {}, which this connection is for",
                authority(to)
            ),
        ));
    }
    Ok(())
}

fn fill_headers(ctx: &Ctx, to: &Dest, h: &mut Headers) {
    for (name, value) in h.iter_mut() {
        let slot = Slot::Header(name.to_ascii_lowercase());
        let basic = name.eq_ignore_ascii_case("authorization")
            && value.len() > 6
            && value[..6].eq_ignore_ascii_case(b"basic ");
        if basic {
            if let Some(pair) = unb64(value[6..].trim_ascii()) {
                let filled = ctx.ring.fill(to, &slot, &pair);
                if filled != pair {
                    *value = [b"Basic ", b64(&filled).as_slice()].concat();
                }
                continue;
            }
        }
        *value = ctx.ring.fill(to, &slot, value);
    }
}

/// Fill the value of each query parameter that may carry a key. The rest of the
/// query stays as the agent wrote it.
fn fill_query(ctx: &Ctx, to: &Dest, target: &mut String) {
    let Some((path, query)) = target.split_once('?') else {
        return;
    };
    let parts: Vec<String> = query
        .split('&')
        .map(|kv| {
            let filled = kv.split_once('=').and_then(|(k, v)| {
                let slot = Slot::Query(unpercent(k).ok()?);
                let plain = unpercent(v).ok()?.into_bytes();
                let filled = ctx.ring.fill(to, &slot, &plain);
                (filled != plain).then(|| format!("{k}={}", percent(&filled)))
            });
            filled.unwrap_or_else(|| kv.to_string())
        })
        .collect();
    *target = format!("{path}?{}", parts.join("&"));
}

fn percent(s: &[u8]) -> String {
    s.iter()
        .map(|&c| {
            if c.is_ascii_alphanumeric() || b"-_.~".contains(&c) {
                (c as char).to_string()
            } else {
                format!("%{c:02X}")
            }
        })
        .collect()
}
