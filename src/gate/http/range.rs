//! Partial downloads without partial keys.
//!
//! A scrubber sees a key only when enough of it goes by at once. Asked for a
//! stored file one byte at a time, a service would hand over any key in it. So
//! the gate asks for [`MARGIN`] bytes more on both sides, scrubs that, and cuts
//! it back: the agent gets exactly the bytes it would find at that place in the
//! scrubbed whole file, whatever pieces it asks for.

use super::head::{self, Headers};
use crate::gate::scrub;

/// More than any pattern of the scrubber is long: one character of a key takes
/// six at most, as `\u001f`.
const MARGIN: u64 = 8 * scrub::BYTES as u64;

/// Headers that ask for a part. The second is Azure's own.
const NAMES: [&str; 2] = ["range", "x-ms-range"];

/// The part the agent asked for.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Part {
    From(u64, Option<u64>),
    Last(u64),
}

/// Widen the range in a request. Ranges this cannot cut back afterwards
/// (several at once, other units) are removed, and the service then sends the
/// whole file, as HTTP allows.
pub fn widen(method: &str, h: &mut Headers) -> Option<Part> {
    let part = {
        let mut asked = NAMES.iter().flat_map(|n| head::all(h, n));
        match (asked.next(), asked.next()) {
            (Some(v), None) if matches!(method, "GET" | "HEAD") => parse(v),
            _ => None,
        }
    };
    // A checksum of a small part is as good as the part.
    head::remove(
        h,
        &["x-ms-range-get-content-md5", "x-ms-range-get-content-crc64"],
    );
    let Some(part) = part else {
        head::remove(h, &NAMES);
        head::remove(h, &["if-range"]);
        return None;
    };
    let wide = match part {
        Part::From(a, Some(b)) => {
            format!(
                "bytes={}-{}",
                a.saturating_sub(MARGIN),
                b.saturating_add(MARGIN)
            )
        }
        Part::From(a, None) => format!("bytes={}-", a.saturating_sub(MARGIN)),
        Part::Last(n) => format!("bytes=-{}", n.saturating_add(MARGIN)),
    };
    for (n, v) in h.iter_mut() {
        if NAMES.iter().any(|x| n.eq_ignore_ascii_case(x)) {
            *v = wide.clone().into_bytes();
        }
    }
    Some(part)
}

fn number(s: &str) -> Option<u64> {
    (!s.is_empty() && s.len() <= 18 && s.bytes().all(|b| b.is_ascii_digit()))
        .then(|| s.parse().ok())
        .flatten()
}

fn parse(v: &[u8]) -> Option<Part> {
    let v = std::str::from_utf8(v).ok()?;
    let (unit, spec) = v.split_once('=')?;
    let (a, b) = spec.trim().split_once('-')?;
    if !unit.trim().eq_ignore_ascii_case("bytes") {
        return None;
    }
    match (a, b) {
        ("", n) => number(n).filter(|n| *n > 0).map(Part::Last),
        (a, "") => number(a).map(|a| Part::From(a, None)),
        (a, b) => match (number(a)?, number(b)?) {
            (a, b) if a <= b => Some(Part::From(a, Some(b))),
            _ => None,
        },
    }
}

/// How to cut a widened reply back.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Cut {
    pub skip: u64,
    pub take: u64,
}

impl Cut {
    pub fn apply(&mut self, mut data: Vec<u8>) -> Vec<u8> {
        let skip = data
            .len()
            .min(usize::try_from(self.skip).unwrap_or(usize::MAX));
        data.drain(..skip);
        self.skip -= skip as u64;
        data.truncate(usize::try_from(self.take).unwrap_or(usize::MAX));
        self.take -= data.len() as u64;
        data
    }
}

/// Whether a reply is in pieces that [`narrow`] cannot check: several parts in
/// one body, or a part although none was asked for. Counting anything but bytes
/// is fine; PostgREST numbers rows like this.
pub fn cuts_a_key(status: u16, asked: Option<Part>, h: &Headers) -> bool {
    let starts = |name: &str, with: &[u8]| {
        head::all(h, name).any(|v| {
            let v = v.trim_ascii_start();
            v.len() >= with.len() && v[..with.len()].eq_ignore_ascii_case(with)
        })
    };
    starts("content-type", b"multipart/byteranges")
        || (status == 206 && asked.is_none() && starts("content-range", b"bytes"))
}

/// Work out the cut for a `206` and correct its headers. `false` means that
/// nothing the agent asked for exists: the reply has to become a `416`.
pub fn narrow(part: Part, h: &mut Headers) -> Result<(Cut, bool), &'static str> {
    const WHAT: &str = "its partial reply does not say which part it is";
    let value: Vec<u8> = {
        let mut cr = head::all(h, "content-range");
        match (cr.next(), cr.next()) {
            (Some(v), None) => v.to_vec(),
            _ => return Err(WHAT),
        }
    };
    let text = std::str::from_utf8(&value).map_err(|_| WHAT)?;
    let (from, to, total) = text
        .strip_prefix("bytes ")
        .and_then(|t| t.split_once('/'))
        .and_then(|(r, t)| r.split_once('-').map(|(a, b)| (a, b, t)))
        .and_then(|(a, b, t)| Some((number(a)?, number(b)?, t)))
        .filter(|(a, b, _)| a <= b)
        .ok_or(WHAT)?;
    let end = number(total).unwrap_or(to + 1);
    let (a, b, wide) = match part {
        Part::From(a, b) => (a, b.unwrap_or(u64::MAX), a),
        Part::Last(n) => (end.saturating_sub(n), u64::MAX, end.saturating_sub(n)),
    };
    head::remove(h, &["content-md5", "content-length", "content-range"]);
    if a > to {
        head::set(h, "Content-Range", format!("bytes */{total}"));
        head::set(h, "Content-Length", "0");
        return Ok((Cut { skip: 0, take: 0 }, false));
    }
    // Unless the reply reaches the end of the file, its last bytes are margin,
    // also when the service sent less than it was asked for.
    let edge = if number(total) == Some(to + 1) {
        to
    } else {
        to.saturating_sub(MARGIN)
    };
    let b = b.min(edge);
    if from != wide.saturating_sub(MARGIN) || a > b {
        return Err("it sent another part than it was asked for");
    }
    let take = b - a + 1;
    head::set(h, "Content-Range", format!("bytes {a}-{b}/{total}"));
    head::set(h, "Content-Length", take.to_string());
    let skip = a - from;
    Ok((Cut { skip, take }, true))
}
