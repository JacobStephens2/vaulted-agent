//! From what the agent asked to what the service is sent.

use super::body::{content_length, is_chunked, Body};
use super::catch::Watch;
use super::graphql;
use super::head::{self, Headers};
use super::range::{self, Part};
use crate::gate::aws::{self, BodyMode};
use crate::gate::conf::unpercent;
use crate::gate::core::Keyring;
use crate::gate::core::{Dest, Slot};
use crate::gate::scrub::{b64, unb64};
use crate::gate::Ctx;
use crate::gate::{jwt, known};

/// Why the gate answers a request itself.
#[derive(Clone, Debug, PartialEq)]
pub struct Refusal {
    pub status: u16,
    pub why: String,
    /// Content type and body, where the service has a form of its own.
    pub body: Option<(&'static str, String)>,
}

pub fn refuse(status: u16, why: impl Into<String>) -> Refusal {
    Refusal {
        status,
        why: why.into(),
        body: None,
    }
}

/// A request ready to go, and what its reply has to be read with.
pub struct Request {
    /// The head as the service gets it. Holds keys: it goes nowhere else.
    pub head: Vec<u8>,
    pub body: Body,
    pub chunked: bool,
    /// Sent in place of the body that was collected.
    pub other_body: Option<String>,
    pub mode: BodyMode,
    pub reply: Expected,
}

#[derive(Clone, Default)]
pub struct Expected {
    pub head_only: bool,
    pub websocket: bool,
    /// The agent waits for `100 Continue` before it sends the body.
    pub waits: bool,
    /// The agent wants the connection closed afterwards.
    pub close: bool,
    pub part: Option<Part>,
    /// A compressed reply passes unread: only signatures go to this service.
    pub exact: bool,
    /// The reply may turn out to hold a new key.
    pub catch: Option<Watch>,
    /// The reply holds an access token. With it, the signed token that was sent.
    pub token: Option<(jwt::Call, String)>,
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

pub const OVERRIDES: &[&str] = &[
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

/// A request head that is valid, meant for this service and allowed.
pub struct Parsed {
    method: String,
    target: String,
    headers: Headers,
    pub chunked: bool,
    length: u64,
    pub waits: bool,
    call: Option<jwt::Call>,
}

/// Check the complete request head `raw` for `to`.
pub fn parse(ctx: &Ctx, to: &Dest, raw: &[u8]) -> Result<Parsed, Refusal> {
    let bad = |why: &str| refuse(400, format!("this request is not valid HTTP: {why}"));
    let (line, h) = head::parse(raw).map_err(bad)?;
    let (method, target) = head::request_line(line).map_err(bad)?;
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
    let length = length.unwrap_or(0);

    let mut methods = vec![method.to_string()];
    for n in OVERRIDES {
        methods.extend(head::all(&h, n).map(|v| String::from_utf8_lossy(v).trim().to_string()));
    }
    methods.extend(known::methods_in(target));
    // The gate keeps what this one makes.
    let call = jwt::call(&ctx.ring, to, method, target).filter(|_| methods.len() == 1);
    if call.is_none()
        && !may_make_keys(ctx, to)
        && methods
            .iter()
            .any(|m| known::makes_a_key(&to.host, m, target))
    {
        let why = "this call makes or reveals a key, which the agent could then keep";
        return Err(makes_a_key(to, why));
    }
    Ok(Parsed {
        method: method.to_string(),
        target: target.to_string(),
        chunked,
        length,
        waits: head::words(&h, "expect") == ["100-continue"] && (chunked || length > 0),
        headers: h,
        call,
    })
}

fn may_make_keys(ctx: &Ctx, to: &Dest) -> bool {
    ctx.net.conf().allow_key_making.contains(&to.host)
}

fn makes_a_key(to: &Dest, why: &str) -> Refusal {
    let text = format!(
        "{why}. To allow such calls, the operator adds this line to \
         /etc/vaulted-agent/gate.conf: allow_key_making = {}",
        to.host
    );
    refuse(403, text)
}

impl Parsed {
    pub fn body(&self) -> Body {
        if self.chunked {
            Body::chunked()
        } else {
            Body::length(self.length)
        }
    }

    /// The largest body to accept, if the whole of it is needed before the head
    /// can go out.
    pub fn needs_body(&self, ctx: &Ctx, to: &Dest) -> Option<usize> {
        if self.call == Some(jwt::Call::Google) {
            Some(64 * 1024)
        } else if self.is_graphql(ctx, to) {
            Some(graphql::LARGEST)
        } else if aws::handles(ctx, to) {
            aws::needs_body(to, &self.target, &self.headers)
        } else {
            None
        }
    }

    fn is_graphql(&self, ctx: &Ctx, to: &Dest) -> bool {
        known::graphql(&to.host, &self.target) && !may_make_keys(ctx, to)
    }

    /// Put keys in and write the head anew. `body` is there if it was needed.
    pub fn finish(
        mut self,
        ctx: &Ctx,
        ring: &Keyring,
        to: &Dest,
        body: Option<&[u8]>,
    ) -> Result<Request, Refusal> {
        let mut other_body = None;
        let mut token = self.call.map(|c| (c, String::new()));
        if self.call == Some(jwt::Call::Google) {
            match jwt::google_body(ring, to, body.unwrap_or_default()) {
                Ok((_, jwt)) if jwt::asks_for_id(&jwt) => {
                    let why = "the gate can use access tokens of Google, not ID tokens";
                    return Err(refuse(403, why));
                }
                Ok((form, jwt)) => {
                    token = Some((jwt::Call::Google, jwt));
                    self.chunked = false;
                    self.length = form.len() as u64;
                    let length = self.length.to_string();
                    head::set(&mut self.headers, "Content-Length", length);
                    other_body = Some(form);
                }
                Err(_) if may_make_keys(ctx, to) => token = None,
                Err(why) => return Err(makes_a_key(to, &why)),
            }
        }
        if self.is_graphql(ctx, to) {
            graphql::check(
                &to.host,
                &self.target,
                &self.headers,
                body.unwrap_or_default(),
            )
            .map_err(|why| makes_a_key(to, &why))?;
        }
        if self.call == Some(jwt::Call::GitHub) {
            // Its reply is read as a whole, so no table has to know this one.
            for (name, value) in &mut self.headers {
                if !name.eq_ignore_ascii_case("authorization") {
                    continue;
                }
                if let Some((_, jwt)) = jwt::in_header(ring, to, value) {
                    *value = format!("Bearer {jwt}").into_bytes();
                    token = Some((jwt::Call::GitHub, jwt));
                }
            }
        }
        let chunked = self.chunked;
        let read = self.body();
        // The agent has been told to go ahead already.
        let waits = self.waits && body.is_none();
        let (method, mut target, mut h) = (self.method, self.target, self.headers);

        let mut mode = BodyMode::AsIs;
        let mut catch = None;
        let signs = aws::handles(ctx, to);
        if signs {
            // First of all, because the signature covers the headers as they are.
            // Whatever changes below is what `aws` leaves out of its own.
            let refusal = |target: &str, h: &Headers, why: String| Refusal {
                body: Some(aws::refusal(target, h, &why)),
                ..refuse(403, why)
            };
            let signed = aws::sign(ctx, to, &method, &mut target, &mut h, body)
                .map_err(|why| refusal(&target, &h, why))?;
            mode = signed.mode;
            catch = signed.watch.map(|(names, why)| Watch {
                names,
                starts: None,
                refusal: refusal(&target, &h, why),
            });
        } else {
            if token.is_none() && !may_make_keys(ctx, to) {
                catch = known::fresh_keys(&to.host).map(|starts| {
                    let why = "the service has done this call, but its answer holds a new key \
                               and was held back";
                    Watch {
                        names: Vec::new(),
                        starts: Some(starts),
                        refusal: makes_a_key(to, why),
                    }
                });
            }
            head::remove(&mut h, REROUTING);
            h.retain(|(n, _)| !n.eq_ignore_ascii_case("host"));
            h.insert(0, ("Host".into(), authority(to).into_bytes()));
        }

        let connection = head::words(&h, "connection");
        let websocket = connection.iter().any(|w| w == "upgrade")
            && head::words(&h, "upgrade") == ["websocket"]
            && method == "GET";
        head::strip_hop(&mut h);
        head::remove(&mut h, &["expect", "sec-websocket-extensions"]);
        let part = range::widen(&method, &mut h);
        // Objects are stored compressed on S3, and have to arrive as they are.
        let exact = !ring.guards(to) && aws::is_amazons_own(&to.host);
        let gzip = !exact
            && token.is_none()
            && part.is_none()
            && head::words(&h, "accept-encoding")
                .iter()
                .any(|w| matches!(w.split(';').next(), Some("gzip" | "x-gzip")) && !none(w));
        let accept = if gzip { "gzip" } else { "identity" };
        head::set(&mut h, "Accept-Encoding", accept);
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

        fill_headers(ring, to, &mut h);
        let before = target.clone();
        fill_path(ring, to, &mut target);
        fill_query(ring, to, &mut target);
        if target != before && known::logs_addresses(&to.host, &target) {
            return Err(refuse(
                403,
                "the owner of a storage bucket can log the addresses it is asked for, so the key \
                 is not put into this one. Send it in the header x-goog-api-key instead",
            ));
        }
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
            body: read,
            chunked,
            other_body,
            mode,
            reply: Expected {
                head_only: method == "HEAD",
                websocket,
                waits,
                close,
                part,
                exact,
                catch,
                token,
            },
        })
    }
}

/// `gzip;q=0` is a refusal of it.
fn none(word: &str) -> bool {
    word.split_once("q=")
        .is_some_and(|(_, q)| q.trim().parse() == Ok(0.0))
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

fn fill_headers(ring: &Keyring, to: &Dest, h: &mut Headers) {
    for (name, value) in h.iter_mut() {
        let slot = Slot::Header(name.to_ascii_lowercase());
        let basic = name.eq_ignore_ascii_case("authorization")
            && value.len() > 6
            && value[..6].eq_ignore_ascii_case(b"basic ");
        if basic {
            if let Some(pair) = unb64(value[6..].trim_ascii()) {
                let filled = ring.fill(to, &slot, &pair);
                if filled != pair {
                    *value = [b"Basic ", b64(&filled).as_slice()].concat();
                }
                continue;
            }
        }
        *value = ring.fill(to, &slot, value);
    }
}

/// Fill the path where a key is bound to a place in it: the one segment that
/// comes right after exactly the text it was bound with.
fn fill_path(ring: &Keyring, to: &Dest, target: &mut String) {
    let old = target.clone();
    let (path, query) = old.split_at(old.find('?').unwrap_or(old.len()));
    for before in ring.path_places(to) {
        let Some(rest) = path.strip_prefix(before) else {
            continue;
        };
        let (segment, after) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        let slot = Slot::Path(before.to_string());
        // Some programs write `:` as `%3A`.
        let plain = unpercent(segment).unwrap_or_default();
        for s in [segment, plain.as_str()] {
            let filled = ring.fill(to, &slot, s.as_bytes());
            if filled != s.as_bytes() {
                // Where the address has it, a key is written as an address is.
                let filled = String::from_utf8_lossy(&filled);
                *target = format!("{before}{filled}{after}{query}");
                return;
            }
        }
    }
}

/// Fill the value of each query parameter that may carry a key. The rest of the
/// query stays as the agent wrote it.
fn fill_query(ring: &Keyring, to: &Dest, target: &mut String) {
    let Some((path, query)) = target.split_once('?') else {
        return;
    };
    let parts: Vec<String> = query
        .split('&')
        .map(|kv| {
            let filled = kv.split_once('=').and_then(|(k, v)| {
                let slot = Slot::Query(unpercent(k).ok()?);
                let plain = unpercent(v).ok()?.into_bytes();
                let filled = ring.fill(to, &slot, &plain);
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
