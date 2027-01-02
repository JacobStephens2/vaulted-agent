//! HTTP/1.1 message heads, read strictly.
//!
//! The gate and the service must agree on where every message begins and ends,
//! so anything two programs could read differently is refused, and what is
//! forwarded is written anew from the parsed parts, never copied.

pub type Headers = Vec<(String, Vec<u8>)>;

/// Largest head or trailer block accepted.
pub const MAX: usize = 128 * 1024;

type Bad = &'static str;

/// Length of the head at the front of `buf` including its empty line, or
/// `None` when more has to arrive first.
pub fn end(buf: &[u8]) -> Result<Option<usize>, Bad> {
    for (i, &c) in buf.iter().enumerate() {
        if i >= MAX {
            return Err("the headers are too large");
        }
        match c {
            b'\n' if i == 0 || buf[i - 1] != b'\r' => return Err("a line does not end in CR LF"),
            b'\n' if buf[..=i].ends_with(b"\r\n\r\n") => return Ok(Some(i + 1)),
            b'\n' => {}
            _ if i > 0 && buf[i - 1] == b'\r' => return Err("a lone CR in the headers"),
            _ => {}
        }
    }
    Ok(None)
}

/// Split a complete head into its first line and its headers.
pub fn parse(head: &[u8]) -> Result<(&[u8], Headers), Bad> {
    let mut lines = lines(head);
    let first = lines.next().unwrap_or_default();
    Ok((first, fields(lines)?))
}

/// The fields of a trailer block, which has no first line.
pub fn parse_trailers(block: &[u8]) -> Result<Headers, Bad> {
    fields(lines(block))
}

fn lines(block: &[u8]) -> impl Iterator<Item = &[u8]> {
    block
        .split(|&c| c == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
}

fn fields<'a>(lines: impl Iterator<Item = &'a [u8]>) -> Result<Headers, Bad> {
    let mut out = Vec::new();
    for line in lines.filter(|l| !l.is_empty()) {
        let colon = line
            .iter()
            .position(|&c| c == b':')
            .ok_or("a header line has no colon")?;
        // Also refuses folded lines and a space before the colon.
        let name = token(&line[..colon]).ok_or("a header name is not valid")?;
        let value = line[colon + 1..].trim_ascii();
        if !is_value(value) {
            return Err("a header value has a control character in it");
        }
        out.push((name.to_string(), value.to_vec()));
    }
    Ok(out)
}

pub fn is_value(v: &[u8]) -> bool {
    v.iter().all(|&c| c == b'\t' || (c >= 0x20 && c != 0x7f))
}

/// `s` as text if it is an HTTP token: a method or a header name.
pub fn token(s: &[u8]) -> Option<&str> {
    let ok = |c: &u8| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(c);
    (!s.is_empty() && s.iter().all(ok))
        .then(|| std::str::from_utf8(s).ok())
        .flatten()
}

/// Method and target of a request line.
pub fn request_line(line: &[u8]) -> Result<(&str, &str), Bad> {
    let mut parts = line.split(|&c| c == b' ');
    let (Some(m), Some(t), Some(v), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("the request line is not METHOD TARGET HTTP/1.1");
    };
    if v != b"HTTP/1.1" {
        return Err("only HTTP/1.1 is spoken here");
    }
    let method = token(m).ok_or("the method is not valid")?;
    // A '#' never belongs in a target, and servers differ on what follows it.
    if t.is_empty() || t.iter().any(|&c| c <= 0x20 || c == 0x7f || c == b'#') {
        return Err("the request target has a character that must be percent-encoded");
    }
    let target = std::str::from_utf8(t).map_err(|_| "the request target is not UTF-8")?;
    Ok((method, target))
}

/// Whether the reply is HTTP/1.1 (not 1.0), its code, and its reason.
pub fn status_line(line: &[u8]) -> Result<(bool, u16, &[u8]), Bad> {
    const WHAT: Bad = "its status line is not valid";
    let modern = match line.get(..9) {
        Some(b"HTTP/1.1 ") => true,
        Some(b"HTTP/1.0 ") => false,
        _ => return Err(WHAT),
    };
    let (code, reason) = line[9..].split_at_checked(3).ok_or(WHAT)?;
    let reason = match reason {
        [] => reason,
        [b' ', r @ ..] => r,
        _ => return Err(WHAT),
    };
    let n = std::str::from_utf8(code)
        .ok()
        .filter(|c| c.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|c| c.parse().ok())
        .filter(|c| (100..600).contains(c))
        .ok_or(WHAT)?;
    if !is_value(reason) {
        return Err(WHAT);
    }
    Ok((modern, n, reason))
}

pub fn write(first: &[u8], headers: &Headers) -> Vec<u8> {
    let mut out = Vec::with_capacity(1024);
    out.extend_from_slice(first);
    out.extend_from_slice(b"\r\n");
    write_fields(&mut out, headers);
    out.extend_from_slice(b"\r\n");
    out
}

pub fn write_fields(out: &mut Vec<u8>, headers: &Headers) {
    for (n, v) in headers {
        out.extend_from_slice(n.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(v);
        out.extend_from_slice(b"\r\n");
    }
}

pub fn all<'a>(h: &'a Headers, name: &'a str) -> impl Iterator<Item = &'a [u8]> {
    h.iter()
        .filter(move |(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_slice())
}

/// Every comma-separated word of every `name` header, lower case.
pub fn words(h: &Headers, name: &str) -> Vec<String> {
    all(h, name)
        .flat_map(|v| v.split(|&c| c == b','))
        .map(|w| String::from_utf8_lossy(w).trim().to_ascii_lowercase())
        .filter(|w| !w.is_empty())
        .collect()
}

pub fn remove(h: &mut Headers, names: &[&str]) {
    h.retain(|(n, _)| !names.iter().any(|x| n.eq_ignore_ascii_case(x)));
}

pub fn set(h: &mut Headers, name: &str, value: impl Into<Vec<u8>>) {
    remove(h, &[name]);
    h.push((name.to_string(), value.into()));
}

/// Remove what is meant for this hop only, including what `Connection` names.
/// `Transfer-Encoding` goes too: each side is framed anew. `Content-Length` and
/// `Host` stay even if named: without them the message would be another one.
pub fn strip_hop(h: &mut Headers) {
    let mut named = words(h, "connection");
    named.retain(|n| !["content-length", "host"].contains(&n.as_str()));
    h.retain(|(n, _)| {
        let n = n.to_ascii_lowercase();
        !named.contains(&n)
            && ![
                "connection",
                "keep-alive",
                "proxy-connection",
                "proxy-authorization",
                "proxy-authenticate",
                "te",
                "transfer-encoding",
                "upgrade",
            ]
            .contains(&n.as_str())
    });
}
