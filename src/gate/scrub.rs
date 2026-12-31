//! Take keys back out of replies before the agent sees them.
//!
//! A service can repeat a key it was sent. Every run of [`RAW`] or more
//! characters of a key is masked with `*`, also when it is base64 (any
//! alignment, both alphabets), hex or percent-encoded. The mask has the same
//! length, so `Content-Length` and chunk sizes stay true.
//!
//! What this cannot catch: a service that hands the key back transformed in
//! some other way (reversed, encrypted). See ADR 0007.

use std::collections::HashSet;

/// Shortest run of a raw or base64 key that is masked.
pub const RAW: usize = 8;
/// Hex carries half as much per character, so it needs longer runs to stay
/// clear of false alarms in ordinary binary downloads.
pub const HEX: usize = 12;

/// Every window of every key, in every encoding covered.
#[derive(Clone, Default)]
pub struct Patterns {
    raw: HashSet<[u8; RAW]>,
    hex: HashSet<[u8; HEX]>,
    /// Keys shorter than a window, matched whole.
    short: Vec<Vec<u8>>,
    /// First three bytes of any pattern, for a fast no.
    first: Vec<bool>,
    longest: usize,
}

fn tri(b: &[u8]) -> usize {
    ((b[0] as usize) << 10 ^ (b[1] as usize) << 5 ^ b[2] as usize) & 0xffff
}

impl Patterns {
    pub fn new<'a>(keys: impl Iterator<Item = &'a [u8]>) -> Self {
        let mut p = Patterns {
            first: vec![false; 1 << 16],
            ..Patterns::default()
        };
        for key in keys {
            // A key of one or two characters cannot be told from ordinary text.
            if key.len() < 3 {
                continue;
            }
            if key.len() < RAW {
                p.add_short(key.to_vec());
            } else {
                p.add_raw(key);
            }
            let pct = percent(key);
            if pct != key && pct.len() >= RAW {
                p.add_raw(&pct);
                p.add_raw(&pct.to_ascii_lowercase());
            }
            let json = json_escaped(key);
            if json != key && json.len() >= RAW {
                p.add_raw(&json);
            }
            for skip in 0..3usize.min(key.len()) {
                // The characters that depend only on the key, at this alignment.
                let whole = (key.len() - skip) / 3 * 3;
                let enc = b64(&key[skip..skip + whole]);
                if enc.len() >= RAW {
                    p.add_raw(&enc);
                    let url: Vec<u8> = enc
                        .iter()
                        .map(|&c| match c {
                            b'+' => b'-',
                            b'/' => b'_',
                            c => c,
                        })
                        .collect();
                    p.add_raw(&url);
                }
            }
            let hex: Vec<u8> = key
                .iter()
                .flat_map(|b| format!("{b:02x}").into_bytes())
                .collect();
            p.add_hex(&hex);
            p.add_hex(&hex.to_ascii_uppercase());
        }
        p.longest = HEX
            .max(RAW)
            .max(p.short.iter().map(Vec::len).max().unwrap_or(0));
        p
    }

    fn add_raw(&mut self, s: &[u8]) {
        for w in s.windows(RAW) {
            self.first[tri(w)] = true;
            self.raw.insert(w.try_into().unwrap_or([0; RAW]));
        }
    }

    fn add_hex(&mut self, s: &[u8]) {
        for w in s.windows(HEX) {
            self.first[tri(w)] = true;
            self.hex.insert(w.try_into().unwrap_or([0; HEX]));
        }
    }

    fn add_short(&mut self, s: Vec<u8>) {
        self.first[tri(&s)] = true;
        self.short.push(s);
    }

    pub fn is_empty(&self) -> bool {
        self.raw.is_empty() && self.hex.is_empty() && self.short.is_empty()
    }

    /// Length of the longest pattern starting at `at`, or 0.
    fn hit(&self, b: &[u8], at: usize) -> usize {
        let rest = &b[at..];
        if rest.len() < 3 || !self.first[tri(rest)] {
            return 0;
        }
        if let Some(w) = rest.get(..HEX) {
            if w.try_into().is_ok_and(|w: [u8; HEX]| self.hex.contains(&w)) {
                return HEX;
            }
        }
        if let Some(w) = rest.get(..RAW) {
            if w.try_into().is_ok_and(|w: [u8; RAW]| self.raw.contains(&w)) {
                return RAW;
            }
        }
        self.short
            .iter()
            .filter(|s| rest.starts_with(s))
            .map(Vec::len)
            .max()
            .unwrap_or(0)
    }

    /// Mask everything in a buffer that is complete (a header block, a frame).
    pub fn mask_all(&self, b: &mut [u8]) {
        let mut upto = 0;
        for at in 0..b.len() {
            let n = self.hit_unmasked(b, at);
            upto = upto.max(n);
            // Bytes before `at` never start another match, so masking one byte
            // behind the scan is safe.
            if at < upto {
                self.pending_mask(b, at);
            }
        }
    }

    fn hit_unmasked(&self, b: &[u8], at: usize) -> usize {
        match self.hit(b, at) {
            0 => 0,
            n => at + n,
        }
    }

    fn pending_mask(&self, b: &mut [u8], at: usize) {
        b[at] = b'*';
    }
}

/// Masks a stream that arrives in pieces. Bytes that might be the start of a
/// key are held until the next piece (or [`Scrubber::finish`]) settles it; all
/// others leave at once, so event streams are not delayed.
pub struct Scrubber<'p> {
    patterns: &'p Patterns,
    held: Vec<u8>,
    /// How many bytes at the front of `held` are already inside a match.
    carry: usize,
}

impl<'p> Scrubber<'p> {
    pub fn new(patterns: &'p Patterns) -> Self {
        Self {
            patterns,
            held: Vec::new(),
            carry: 0,
        }
    }

    pub fn push(&mut self, piece: &[u8]) -> Vec<u8> {
        self.held.extend_from_slice(piece);
        self.run(false)
    }

    pub fn finish(&mut self) -> Vec<u8> {
        self.run(true)
    }

    fn run(&mut self, last: bool) -> Vec<u8> {
        let p = self.patterns;
        let mut b = std::mem::take(&mut self.held);
        let mut upto = self.carry;
        let mut at = 0;
        while at < b.len() {
            if !last && b.len() - at < p.longest && self.could_start(&b[at..]) {
                break;
            }
            upto = upto.max(p.hit_unmasked(&b, at));
            if at < upto {
                b[at] = b'*';
            }
            at += 1;
        }
        self.held = b.split_off(at);
        self.carry = upto.saturating_sub(at);
        b
    }

    /// Could `tail` (shorter than the longest pattern) grow into a match?
    fn could_start(&self, tail: &[u8]) -> bool {
        let p = self.patterns;
        if tail.len() >= 3 && !p.first[tri(tail)] {
            return false;
        }
        p.raw.iter().any(|w| w.starts_with(tail))
            || p.hex.iter().any(|w| w.starts_with(tail))
            || p.short
                .iter()
                .any(|w| w.starts_with(tail) && w.len() > tail.len())
    }
}

fn percent(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for &c in s {
        if c.is_ascii_alphanumeric() || b"-_.~".contains(&c) {
            out.push(c);
        } else {
            out.extend(format!("%{c:02X}").into_bytes());
        }
    }
    out
}

fn json_escaped(s: &[u8]) -> Vec<u8> {
    let quoted = serde_json::Value::String(String::from_utf8_lossy(s).into_owned()).to_string();
    quoted.as_bytes()[1..quoted.len() - 1].to_vec()
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64, padded.
pub fn b64(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len().div_ceil(3) * 4);
    for c in s.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            out.push(if i <= c.len() {
                B64[(n >> (18 - 6 * i) & 63) as usize]
            } else {
                b'='
            });
        }
    }
    out
}

/// Standard base64, padding optional. `None` on anything else.
pub fn unb64(s: &[u8]) -> Option<Vec<u8>> {
    let s = match s {
        [a @ .., b'=', b'='] | [a @ .., b'='] => a,
        a => a,
    };
    let mut out = Vec::with_capacity(s.len() / 4 * 3 + 2);
    let (mut n, mut bits) = (0u32, 0);
    for &c in s {
        n = n << 6 | B64.iter().position(|&x| x == c)? as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((n >> bits) as u8);
            n &= (1 << bits) - 1;
        }
    }
    (s.len() % 4 != 1).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &[u8] = b"sk-live-9fQ2+zR7/Lm4=Xt8Vb1Nc6Hd3";

    fn pat() -> Patterns {
        Patterns::new([KEY, b"hunter2"].into_iter())
    }

    fn once(b: &[u8]) -> Vec<u8> {
        let mut v = b.to_vec();
        pat().mask_all(&mut v);
        v
    }

    #[test]
    fn whole_and_partial_keys_are_masked_at_the_same_length() {
        let text = [b"echo: ", KEY, b" end"].concat();
        let got = once(&text);
        assert_eq!(got.len(), text.len());
        assert_eq!(
            got,
            [b"echo: ", &vec![b'*'; KEY.len()][..], b" end"].concat()
        );
        assert_eq!(once(&KEY[5..13]), vec![b'*'; 8]);
        assert_eq!(once(b"my hunter2!"), b"my *******!");
        assert_eq!(once(b"nothing here"), b"nothing here");
    }

    #[test]
    fn encoded_keys_are_masked() {
        for pad in ["", "u", "us", "user:"] {
            let enc = b64(&[pad.as_bytes(), KEY].concat());
            let got = once(&enc);
            let shown = got.iter().filter(|&&c| c != b'*').count();
            assert!(shown <= pad.len() * 4 / 3 + 8, "{pad}: {got:?}");
        }
        let hex: String = KEY.iter().map(|b| format!("{b:02x}")).collect();
        assert!(once(hex.as_bytes()).iter().all(|&c| c == b'*'));
        assert!(once(&percent(KEY)).iter().all(|&c| c == b'*'));
    }

    #[test]
    fn any_split_gives_the_same_result() {
        let text = [b"a ", KEY, b"\n\nhunter2 b ", KEY].concat();
        let p = pat();
        let whole = once(&text);
        for size in 1..text.len() {
            let mut s = Scrubber::new(&p);
            let mut got = Vec::new();
            for c in text.chunks(size) {
                got.extend(s.push(c));
            }
            got.extend(s.finish());
            assert_eq!(got, whole, "pieces of {size}");
        }
    }

    #[test]
    fn an_event_that_ends_nowhere_near_a_key_is_not_held() {
        let p = pat();
        let mut s = Scrubber::new(&p);
        assert_eq!(s.push(b"data: {\"x\":1}\n\n"), b"data: {\"x\":1}\n\n");
    }

    #[test]
    fn base64_round_trip() {
        for n in 0..20u8 {
            let v: Vec<u8> = (0..n).map(|i| i.wrapping_mul(37)).collect();
            assert_eq!(unb64(&b64(&v)).unwrap(), v);
        }
        assert_eq!(unb64(b"@@"), None);
    }
}
