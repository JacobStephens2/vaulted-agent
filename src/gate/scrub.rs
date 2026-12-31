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
//! - Nor does the time it takes: text that has the start of a key right is
//!   looked up as fast as any other (see [`Table`]).
//!
//! What this cannot catch: a service that hands the key back transformed in
//! some other way (reversed, encrypted). See ADR 0007.

use super::proved::{self, Table};
use std::collections::hash_map::RandomState;
use std::collections::HashSet;
use std::hash::{BuildHasher, Hasher};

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
///
/// These are the arrays that the fields of [`Table`] point to.
#[derive(Clone)]
pub struct Patterns {
    used: Vec<u8>,
    heads: Vec<usize>,
    next: Vec<usize>,
    starts: Vec<usize>,
    bytes: Vec<u8>,
    stops: Vec<u8>,
    probes: Vec<usize>,
    probes_len: usize,
    shortest: usize,
    longest: usize,
    a: u64,
    b: u64,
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
        Self::table(all)
    }

    fn table(mut all: HashSet<Vec<u8>>) -> Self {
        // Line ends always let a stream through, so no pattern has one.
        // `build` needs 3 bytes.
        all.retain(|p| p.len() >= 3 && !p.contains(&b'\n') && !p.contains(&b'\r'));
        let m = all.len();
        let mut starts = vec![0];
        let mut bytes = Vec::new();
        for p in &all {
            bytes.extend_from_slice(p);
            starts.push(bytes.len());
        }
        // So many that few places in a text have the hash of a pattern by chance.
        let slots = (m * 32).next_power_of_two().max(1 << 15);
        let mut t = Patterns {
            used: vec![0; slots],
            heads: vec![0; slots],
            next: vec![0; m],
            starts,
            bytes,
            stops: (0..=255u8)
                .map(|c| (c <= b' ' || b"\"'{}[],".contains(&c)) as u8)
                .collect(),
            probes: vec![0; m],
            probes_len: 0,
            shortest: 0,
            longest: 0,
            a: random(),
            b: random(),
        };
        // SAFETY: each array has the length that `build` asks for.
        (t.probes_len, t.shortest, t.longest) = unsafe {
            proved::build(
                t.used.as_mut_ptr(),
                t.heads.as_mut_ptr(),
                t.next.as_mut_ptr(),
                t.starts.as_ptr(),
                t.bytes.as_ptr(),
                t.stops.as_mut_ptr(),
                t.probes.as_mut_ptr(),
                m,
                t.a,
                t.b,
                slots - 1,
            )
        };
        t
    }

    /// These patterns and one more text to mask as it is written, whole or in
    /// pieces. For what a login step makes out of a key.
    pub fn with(self, text: &[u8]) -> Self {
        let old = self.starts.windows(2).map(|w| &self.bytes[w[0]..w[1]]);
        let new = text.windows(B64.min(text.len()).max(1));
        Self::table(old.chain(new).map(<[_]>::to_vec).collect())
    }

    /// Mask everything in a buffer that is complete (a header block, a frame).
    pub fn mask_all(&self, b: &mut [u8]) {
        self.scan(b, 0, true);
    }

    fn scan(&self, b: &mut [u8], carry: usize, last: bool) -> (usize, usize) {
        let table = Table {
            used: self.used.as_ptr(),
            heads: self.heads.as_ptr(),
            next: self.next.as_ptr(),
            starts: self.starts.as_ptr(),
            bytes: self.bytes.as_ptr(),
            stops: self.stops.as_ptr(),
            probes: self.probes.as_ptr(),
            probes_len: self.probes_len,
            shortest: self.shortest,
            longest: self.longest,
            a: self.a,
            b: self.b,
            mask: self.heads.len() - 1,
        };
        // SAFETY: the arrays are as `build` left them, and `b` is ours alone.
        unsafe { proved::scan(&table, b.as_mut_ptr(), b.len(), carry, last) }
    }
}

/// Below 2^63, as [`proved::scan`] needs it.
fn random() -> u64 {
    RandomState::new().build_hasher().finish() >> 1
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
        let (done, carry) = self.patterns.scan(&mut b, self.carry, last);
        self.held = b.split_off(done);
        self.carry = carry;
        b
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
        assert_eq!(held, p.longest - 1);
    }

    /// Compare with the rule itself, on small alphabets that make matches,
    /// overlaps and near misses common.
    #[test]
    fn proved_and_ordinary_code_agree() {
        let mut seed = 5u64;
        let mut below = |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % n as u64) as usize
        };
        let (mut masked, mut cut) = (0, 0);
        for _ in 0..3_000 {
            let long = below(3) == 0;
            let patterns: Vec<Vec<u8>> = (0..below(6))
                .map(|_| {
                    let n = 3 + below(if long { 30 } else { 5 });
                    (0..n).map(|_| b"aaaaaaaaab,"[below(11)]).collect()
                })
                .collect();
            let mut text: Vec<u8> = (0..below(60)).map(|_| b"aaaaaab, "[below(9)]).collect();
            for p in &patterns {
                text.splice(below(text.len() + 1).., p.iter().copied());
                text.extend((0..below(9)).map(|_| b"aab "[below(4)]));
            }
            let mut want = text.clone();
            for i in 0..text.len() {
                for p in patterns.iter().filter(|p| text[i..].starts_with(p)) {
                    want[i..i + p.len()].fill(b'*');
                }
            }
            masked += (want != text) as usize;
            let p = Patterns::table(patterns.into_iter().collect());
            let mut whole = text.clone();
            p.mask_all(&mut whole);
            assert_eq!(whole, want);
            let (mut s, mut got, mut rest) = (Scrubber::new(&p), Vec::new(), &text[..]);
            while !rest.is_empty() {
                let (piece, after) = rest.split_at(1 + below(rest.len().min(20)));
                got.extend(s.push(piece));
                cut += (s.carry > 0) as usize;
                rest = after;
            }
            got.extend(s.finish());
            assert_eq!(got, want);
        }
        assert!(masked > 1_000 && cut > 100, "{masked} {cut}");
    }

    /// Run with `cargo test --release -- --ignored --nocapture near_miss`, on a
    /// quiet machine: as timing goes, it can fail by chance.
    #[test]
    #[ignore]
    fn a_near_miss_takes_as_long_as_any_other_text() {
        for (key, right) in [(KEY, [3, 7, 11, 15]), (PASSWORD, [1, 3, 5, 6])] {
            let secret = secret_part(key);
            // Lines of the same shape, with the first `n` characters of the key.
            let text = |n: usize| {
                let line = [&secret[..n], &b"QWERTYUIOPASDFGHJKLZXCVB"[n..], b" "].concat();
                line.repeat((4 << 20) / line.len())
            };
            let texts = [0, right[0], right[1], right[2], right[3]].map(text);
            let mut best = [f64::MAX; 5];
            for _ in 0..200 {
                // New constants each time: with some of them, a line has the hash
                // of a pattern by chance, whatever the key.
                let p = Patterns::new([key].into_iter());
                for (t, best) in texts.iter().zip(&mut best) {
                    let mut b = t.clone();
                    let start = std::time::Instant::now();
                    p.mask_all(&mut b);
                    *best = best.min(start.elapsed().as_secs_f64() * 1e3);
                    assert!(b == *t);
                }
            }
            println!("0 and {right:?} characters right: {best:.2?} ms");
            for t in best {
                assert!((t / best[0] - 1.0).abs() < 0.1);
            }
        }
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
