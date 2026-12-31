//! Take keys back out of replies before the agent sees them.
//!
//! A service can repeat a key it was sent. Every run of [`BYTES`] or more
//! characters of a key's secret part is masked with `*`, also when it is base64
//! (any alignment, both alphabets), hex, percent-encoded or escaped for JSON.
//! The mask has the same length, so `Content-Length` and chunk sizes stay true.
//!
//! Masking tells the agent something too: it can send guesses to a service that
//! repeats them and see which come back as `*`. So nothing here may answer a
//! question about a small part of a key:
//!
//! - Every pattern carries 16 characters of the key, too many to guess, or the
//!   whole secret part where that is shorter.
//! - The public start of a key (`sk-proj-`, the claims of a JWT) is no part of
//!   any pattern. Next to it, a guess would need fewer characters.
//! - How much of a stream is held back depends on the longest pattern and on
//!   the last delimiter, not on whether the text looks like a key so far.
//!
//! What this cannot catch: a service that hands the key back transformed in
//! some other way (reversed, encrypted). See ADR 0007.

use std::collections::HashSet;

/// Characters of a key that each pattern carries.
pub const BYTES: usize = 16;
/// As many characters of base64 as [`BYTES`] need.
const B64: usize = 22;
/// Shorter keys are matched only as they are: their hex or base64 is so short
/// that ordinary data contains it.
const ENCODED: usize = 5;

type Way = fn(u8) -> Vec<u8>;
/// How one byte of a key can look in a reply, and the shortest key to look for
/// in that form.
const WAYS: &[(usize, Way)] = &[
    (0, |c| vec![c]),
    (0, |c| percent(c, true)),
    (0, |c| percent(c, false)),
    (0, json),
    (ENCODED, |c| format!("{c:02x}").into_bytes()),
    (ENCODED, |c| format!("{c:02X}").into_bytes()),
];

fn percent(c: u8, upper: bool) -> Vec<u8> {
    match c {
        c if c.is_ascii_alphanumeric() || b"-_.~".contains(&c) => vec![c],
        c if upper => format!("%{c:02X}").into_bytes(),
        c => format!("%{c:02x}").into_bytes(),
    }
}

fn json(c: u8) -> Vec<u8> {
    match c {
        b'"' | b'\\' => vec![b'\\', c],
        b'\n' => b"\\n".to_vec(),
        b'\r' => b"\\r".to_vec(),
        b'\t' => b"\\t".to_vec(),
        c if c < b' ' => format!("\\u{c:04x}").into_bytes(),
        c => vec![c],
    }
}

/// The part of a key that is secret: without the start that says who issued it
/// or, in a JWT, what it claims. Empty if the key is never sent (a private key).
pub fn secret_part(key: &[u8]) -> &[u8] {
    let key = key.trim_ascii();
    if key.windows(11).any(|w| w == b"-----BEGIN ") {
        return &[];
    }
    if key.starts_with(b"eyJ") && key.iter().filter(|&&c| c == b'.').count() == 2 {
        return key.rsplit(|&c| c == b'.').next().unwrap_or(key);
    }
    std::iter::once("pypi-AgEIcHlwaS5vcmc")
        .chain(super::plan::PREFIXES.iter().map(|(p, _)| *p))
        .find_map(|p| key.strip_prefix(p.as_bytes()))
        .unwrap_or(key)
}

/// Everything to mask, for a set of keys.
#[derive(Clone)]
pub struct Patterns {
    table: Table,
}

impl Default for Patterns {
    fn default() -> Self {
        Self::new(std::iter::empty())
    }
}

impl Patterns {
    pub fn new<'a>(keys: impl Iterator<Item = &'a [u8]>) -> Self {
        let mut all = HashSet::new();
        for key in keys {
            let key = secret_part(key);
            // One or two characters cannot be told from ordinary text.
            if key.len() < 3 {
                continue;
            }
            for (shortest, way) in WAYS {
                if key.len() >= *shortest {
                    let chars: Vec<Vec<u8>> = key.iter().map(|&c| way(c)).collect();
                    all.extend(chars.windows(BYTES.min(key.len())).map(<[_]>::concat));
                }
            }
            if key.len() < ENCODED {
                continue;
            }
            for before in 0..3 {
                // The characters that depend on the key alone, with `before`
                // other bytes ahead of it in its group of three.
                let enc = b64(&[&[0; 2][..before], key].concat());
                let core = &enc[(before * 4).div_ceil(3)..(before + key.len()) * 4 / 3];
                let url: Vec<u8> = core
                    .iter()
                    .map(|&c| match c {
                        b'+' => b'-',
                        b'/' => b'_',
                        c => c,
                    })
                    .collect();
                for s in [core, &url] {
                    all.extend(s.windows(B64.min(s.len())).map(<[_]>::to_vec));
                }
            }
        }
        let mut table = Table::new();
        for p in all {
            // Line ends always let a stream through, so no pattern has one.
            if !p.contains(&b'\n') && !p.contains(&b'\r') {
                table.add(&p);
            }
        }
        Patterns { table }
    }

    /// These patterns and one more text to mask as it is written, whole or in
    /// pieces. For what a login step makes out of a key.
    pub fn with(mut self, text: &[u8]) -> Self {
        for w in text.windows(B64.min(text.len()).max(1)) {
            self.table.add(w);
        }
        self
    }

    pub fn is_empty(&self) -> bool {
        self.table.next.is_empty()
    }

    /// Mask everything in a buffer that is complete (a header block, a frame).
    pub fn mask_all(&self, b: &mut [u8]) {
        self.table.scan(b, 0, true);
    }
}

/// Masks a stream that arrives in pieces. What follows the last delimiter (a
/// line end, a space, a quote, ...) is held until the next piece or
/// [`Scrubber::finish`], as far as a match could still begin there; all else
/// leaves at once, so event streams are not delayed.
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
        let mut b = std::mem::take(&mut self.held);
        let (done, carry) = self.patterns.table.scan(&mut b, self.carry, last);
        self.held = b.split_off(done);
        self.carry = carry;
        b
    }
}

/// The patterns, by a number made from their first three bytes.
#[derive(Clone)]
struct Table {
    /// For each such number, 1 + the index of its newest pattern, or 0.
    heads: Vec<usize>,
    /// For each pattern, the same for the next older one with that number.
    next: Vec<usize>,
    /// Where each pattern starts in `bytes`, and where the last one ends.
    starts: Vec<usize>,
    bytes: Vec<u8>,
    /// For each byte value, whether it is a delimiter: in no pattern.
    stops: Vec<bool>,
    longest: usize,
}

fn number(b: &[u8]) -> usize {
    (b[0] as usize * 1024 + b[1] as usize * 32 + b[2] as usize) % (1 << 16)
}

impl Table {
    fn new() -> Self {
        Table {
            heads: vec![0; 1 << 16],
            next: Vec::new(),
            starts: vec![0],
            bytes: Vec::new(),
            stops: (0..=255u8)
                .map(|c| c <= b' ' || b"\"'{}[],".contains(&c))
                .collect(),
            longest: 0,
        }
    }

    fn add(&mut self, p: &[u8]) {
        if p.len() < 3 {
            return;
        }
        let head = &mut self.heads[number(p)];
        self.next.push(*head);
        *head = self.next.len();
        self.bytes.extend_from_slice(p);
        self.starts.push(self.bytes.len());
        for &c in p {
            self.stops[c as usize] = false;
        }
        self.longest = self.longest.max(p.len());
    }

    /// Length of the longest pattern that `b` starts with, or 0.
    fn hit(&self, b: &[u8]) -> usize {
        if b.len() < 3 {
            return 0;
        }
        let mut best = 0;
        let mut k = self.heads[number(b)];
        while k != 0 {
            let p = &self.bytes[self.starts[k - 1]..self.starts[k]];
            if p.len() > best && b.starts_with(p) {
                best = p.len();
            }
            k = self.next[k - 1];
        }
        best
    }

    /// Mask `b`, whose first `carry` bytes are inside a match already. Unless
    /// it is the `last` piece, stop where a match could run past its end.
    /// Returns how many bytes are done and the carry for what follows.
    fn scan(&self, b: &mut [u8], mut carry: usize, last: bool) -> (usize, usize) {
        let mut done = b.len();
        if !last {
            while done > 0 && b.len() - done + 1 < self.longest && !self.stops[b[done - 1] as usize]
            {
                done -= 1;
            }
        }
        for at in 0..done {
            carry = carry.max(self.hit(&b[at..]));
            if carry > 0 {
                b[at] = b'*';
                carry -= 1;
            }
        }
        (done, carry)
    }
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64, padded.
pub fn b64(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len().div_ceil(3) * 4);
    for c in s.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            out.push(if i <= c.len() {
                ALPHABET[(n >> (18 - 6 * i) & 63) as usize]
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
        n = n << 6 | ALPHABET.iter().position(|&x| x == c)? as u32;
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
    const PASSWORD: &[u8] = b"hunter2";

    fn pat() -> Patterns {
        Patterns::new([KEY, PASSWORD].into_iter())
    }

    fn once(b: &[u8]) -> Vec<u8> {
        let mut v = b.to_vec();
        pat().mask_all(&mut v);
        v
    }

    fn stars(n: usize) -> Vec<u8> {
        vec![b'*'; n]
    }

    #[test]
    fn whole_and_partial_keys_are_masked_at_the_same_length() {
        let text = [b"echo: ", KEY, b" end"].concat();
        let want = [b"echo: sk-", &stars(KEY.len() - 3)[..], b" end"].concat();
        assert_eq!(once(&text), want);
        assert_eq!(once(&KEY[5..21]), stars(16));
        assert_eq!(once(b"my hunter2!"), b"my *******!");
        assert_eq!(once(b"nothing here"), b"nothing here");
    }

    #[test]
    fn a_guess_at_a_few_characters_is_not_answered() {
        for n in 1..16 {
            for w in KEY.windows(n) {
                assert_eq!(once(w), w);
                assert_eq!(once(&b64(w)), b64(w));
            }
        }
        // Nor is one that leans on the public part, or on part of a password.
        assert_eq!(once(&KEY[..18]), &KEY[..18]);
        assert_eq!(once(b"hunter"), b"hunter");
    }

    #[test]
    fn the_public_part_of_a_key_is_not_secret() {
        for (key, secret) in [
            ("sk-proj-abc", "abc"),
            ("pypi-AgEIcHlwaS5vcmcXYZ", "XYZ"),
            ("eyJhbGci.eyJzdWIi.c2ln", "c2ln"),
            ("eyJhbGci.only-two", "eyJhbGci.only-two"),
            ("-----BEGIN PRIVATE KEY-----\nMIIE\n", ""),
            ("plain\n", "plain"),
        ] {
            assert_eq!(secret_part(key.as_bytes()), secret.as_bytes(), "{key}");
        }
    }

    #[test]
    fn encoded_keys_are_masked_to_the_last_character() {
        for key in [&KEY[3..], b"s3cr3t", b"16-characters-ok"] {
            let mask = |b: &[u8]| {
                let mut v = b.to_vec();
                Patterns::new([key].into_iter()).mask_all(&mut v);
                v
            };
            for before in ["", "u", "us", "user:"] {
                for after in ["", "x", "xy"] {
                    let enc = b64(&[before.as_bytes(), key, after.as_bytes()].concat());
                    let from = (before.len() * 4).div_ceil(3);
                    let to = (before.len() + key.len()) * 4 / 3;
                    assert_eq!(mask(&enc)[from..to], stars(to - from), "{before} {after}");
                }
            }
            for (_, way) in WAYS {
                let enc: Vec<u8> = key.iter().flat_map(|&c| way(c)).collect();
                assert_eq!(mask(&enc), stars(enc.len()));
            }
        }
    }

    #[test]
    fn any_split_gives_the_same_result() {
        let text = [b"a ", KEY, b"\n\nhunter2 b ", KEY, b"hunter2"].concat();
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
    fn what_is_held_back_says_nothing_about_the_key() {
        let p = pat();
        for tail in [&KEY[3..12], b"no-key-at"] {
            let mut s = Scrubber::new(&p);
            assert_eq!(s.push(b"data: {\"x\":1}\n\n"), b"data: {\"x\":1}\n\n");
            assert_eq!(s.push(&[b"say ", tail].concat()), b"say ");
        }
        let long = "x".repeat(500);
        let held = 500 - Scrubber::new(&p).push(long.as_bytes()).len();
        assert_eq!(held, p.table.longest - 1);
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
