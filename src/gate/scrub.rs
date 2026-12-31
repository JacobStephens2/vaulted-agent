//! Take keys back out of replies before the agent sees them.
//!
//! A service can repeat a key it was sent. Every run of [`BYTES`] or more
//! characters of a key's secret part is masked with `*`, also when it is base64
//! (any alignment, both alphabets) or hex, and in each case also when some or all
//! characters are escaped: `%2F`, `\/`, `\u002F`, `\x2F`, `&#47;`, `&#x2F;`,
//! `&amp;`, or UTF-16. `fix first` in `proved.rs` says exactly how. The mask has
//! the same length, so `Content-Length` and chunk sizes stay true.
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
//! What this cannot catch: a key escaped in two different ways, one on top of the
//! other (`%252F`), or changed in some other way (reversed, encrypted). See
//! ADR 0007.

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
/// How one byte of a key can look in a reply that escapes nothing more, and the
/// shortest key to look for in that form.
const WAYS: &[(usize, Way)] = &[
    (0, |c| vec![c]),
    (0, json),
    (ENCODED, |c| format!("{c:02x}").into_bytes()),
    (ENCODED, |c| format!("{c:02X}").into_bytes()),
];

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

/// `text` as the matcher reads it: with escapes undone. A key can have what
/// looks like one: `%fd` stays so where a service escapes only a `/` near it.
fn undone(text: &[u8]) -> Vec<u8> {
    let (mut at, mut out) = (0, Vec::new());
    loop {
        // SAFETY: `at` is not beyond the end: `first` never reads more than there is.
        let one = unsafe { proved::first(text.as_ptr(), text.len(), at) };
        if one / 256 == 0 {
            return out;
        }
        at += one / 256;
        out.push((one % 256) as u8);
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
            // Not of hex: 16 digits are only 8 characters.
            for way in [|c| vec![c], json] {
                let read = undone(&key.iter().flat_map(|&c| way(c)).collect::<Vec<_>>());
                all.extend(
                    read.windows(BYTES.min(read.len()).max(1))
                        .map(<[_]>::to_vec),
                );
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
            stops: vec![0; 256],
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
        let (table, mut chars) = (self.view(), [0; 16]);
        // SAFETY: the arrays are as `build` left them, and `b` is ours alone.
        unsafe { proved::scan(&table, b.as_mut_ptr(), b.len(), 0, true, chars.as_mut_ptr()) };
    }

    /// Good for as long as `self` is borrowed.
    fn view(&self) -> Table {
        Table {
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
        }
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
        self.step(piece, false)
    }

    pub fn finish(&mut self) -> Vec<u8> {
        self.step(&[], true)
    }

    fn step(&mut self, piece: &[u8], last: bool) -> Vec<u8> {
        let (table, mut chars) = (self.patterns.view(), [0; 16]);
        let mut out = std::mem::take(&mut self.held);
        // SAFETY: the arrays are as `build` left them. `held` is empty now.
        self.carry = unsafe {
            proved::step(
                &table,
                &mut out,
                self.carry,
                piece.as_ptr(),
                piece.len(),
                last,
                &mut self.held,
                chars.as_mut_ptr(),
            )
        };
        out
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
                for how in 1..16 {
                    let w: String = w.iter().map(|&c| escape(c, how)).collect();
                    assert_eq!(once(w.as_bytes()), w.as_bytes());
                }
                for w in [
                    w.iter().map(|c| format!("{c:02x}")).collect::<String>(),
                    w.iter().map(|c| format!("{c:02X}")).collect(),
                ] {
                    assert_eq!(once(w.as_bytes()), w.as_bytes());
                }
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
        assert_eq!(held, 8 * p.longest - 1);
    }

    #[test]
    fn a_key_is_masked_however_a_reply_escapes_it() {
        let key = b"9fQ2+zR7/Lm4=Xt8&b1<c6Hd3";
        let p = Patterns::new([&key[..]].into_iter());
        for (what, written) in [
            ("JSON", r"9fQ2+zR7\/Lm4=Xt8&b1<c6Hd3"),
            (
                "JSON for HTML",
                r"9fQ2\u002BzR7\u002fLm4\u003DXt8\u0026b1\u003cc6Hd3",
            ),
            ("JSON in JSON", r"9fQ2+zR7\\\/Lm4=Xt8\\u0026b1\\u003Cc6Hd3"),
            ("JavaScript", r"9fQ2\x2BzR7\x2fLm4\x3DXt8\x26b1\x3cc6Hd3"),
            ("HTML", "9fQ2+zR7/Lm4=Xt8&amp;b1&lt;c6Hd3"),
            (
                "HTML, decimal",
                "9fQ2&#43;zR7&#47;Lm4&#061;Xt8&#38;b1&#60;c6Hd3",
            ),
            (
                "HTML, hex",
                "9fQ2&#x2B;zR7&#x2f;Lm4&#X3D;Xt8&#x26;b1&#x003C;c6Hd3",
            ),
            ("a URL", "9fQ2%2BzR7%2FLm4%3DXt8%26b1%3Cc6Hd3"),
            ("a URL, mixed", "9fQ2%2bzR7%2FLm4%3dXt8%26b1%3cc6Hd3"),
        ] {
            let mut b = format!("\"key\":\"{written}\", more").into_bytes();
            p.mask_all(&mut b);
            let want = format!("\"key\":\"{}\", more", "*".repeat(written.len()));
            assert_eq!(String::from_utf8_lossy(&b), want, "{what}");
        }
    }

    #[test]
    fn utf16_is_masked_and_ends_of_fields_stay() {
        let p = pat();
        let text = [b"echo ", KEY, b" end"].concat();
        let masked = once(&text);
        for order in [u16::to_le_bytes, u16::to_be_bytes] {
            let wide = |b: &[u8]| b.iter().flat_map(|&c| order(c as u16)).collect::<Vec<u8>>();
            let mut got = wide(&text);
            p.mask_all(&mut got);
            for (i, (g, w)) in got.iter().zip(wide(&masked)).enumerate() {
                assert!(*g == w || (*g == b'*' && w == 0), "byte {i}");
            }
        }
        // As in a database's messages: the zero before a key ends another field.
        let mut b = b"user\0hunter2\0db\0".to_vec();
        p.mask_all(&mut b);
        assert_eq!(b, b"user\0*******\0db\0");
    }

    #[test]
    fn a_key_that_itself_looks_escaped_is_masked() {
        for (key, written) in [
            (r"ab%fd/12&lt;34\5-6789", r"ab%fd\/12&lt;34\5-6789"),
            (r"ab%fd/12&lt;34\5-6789", r"ab%fd\u002f12&lt;34\5\u002d6789"),
            ("ab%fd/12+34", "ab%25fd%2f12%2B34"),
            (r"pass\", r"pass\\"),
        ] {
            let p = Patterns::new([key.as_bytes()].into_iter());
            for form in [key, written] {
                assert_eq!(once_with(&p, form.as_bytes()), stars(form.len()), "{form}");
            }
        }
    }

    /// Numbers that look random and are the same in every run.
    fn dice(mut seed: u64) -> impl FnMut(usize) -> usize {
        move |n| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % n as u64) as usize
        }
    }

    /// The ways in which services write a character. Number 0 is as it is.
    fn escape(c: u8, how: usize) -> String {
        let named = match c {
            b'&' => "&amp;",
            b'<' => "&lt;",
            b'>' => "&gt;",
            b'"' => "&quot;",
            b'\'' => "&apos;",
            _ => "",
        };
        match how {
            1 => format!("%{c:02X}"),
            2 => format!("%{c:02x}"),
            3 => format!("\\u{c:04X}"),
            4 => format!("\\u{c:04x}"),
            5 => format!("\\\\u{c:04x}"),
            6 => format!("\\x{c:02X}"),
            7 => format!("\\x{c:02x}"),
            8 => format!("&#{c};"),
            9 => format!("&#{c:03};"),
            10 => format!("&#x{c:X};"),
            11 => format!("&#X{c:04x};"),
            12 if !named.is_empty() => named.into(),
            13 if c == b'/' => "\\/".into(),
            14 if c == b'/' => "\\\\\\/".into(),
            15 => format!("\0{}", c as char),
            _ => (c as char).into(),
        }
    }

    /// Escape random keys in random ways. All of the key must go and all else
    /// must stay, in one piece or in many.
    #[test]
    fn random_keys_in_random_forms_are_masked_and_nothing_else_is() {
        let mut below = dice(11);
        let chars = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=_-.~!$^*()&<>%@#:;?\"'{},";
        for round in 0..6_000 {
            let key: Vec<u8> = (0..5 + below(60))
                .map(|_| chars[below(chars.len())])
                .collect();
            let form = match below(5) {
                0 => key.iter().map(|c| format!("{c:02x}")).collect(),
                1 => key.iter().map(|c| format!("{c:02X}")).collect(),
                2 if b64(&key).last() != Some(&b'=') => String::from_utf8(b64(&key)).unwrap(),
                _ => String::from_utf8(key.clone()).unwrap(),
            };
            // One way or several; for all characters, some, or only the unusual.
            let ways: Vec<usize> = (0..1 + below(3)).map(|_| below(16)).collect();
            let often = below(4);
            // A service escapes all of these or none, or nobody could undo it.
            let special = below(2) * 8;
            let mut written = String::new();
            for c in form.bytes() {
                let how = ways[below(ways.len())];
                let on = match often {
                    0 => true,
                    1 => !c.is_ascii_alphanumeric(),
                    n => below(n * 2) == 0,
                };
                // The first zero is left alone, see the test above.
                let how = if b"%&".contains(&c) { special } else { how };
                let on = on || b"%&".contains(&c);
                let how = if on && !(written.is_empty() && how == 15) {
                    how
                } else {
                    0
                };
                written += &escape(c, how);
            }
            let before = ["", "x ", "key=", "{\"a\":\"", "%20", "\\n", "&quot;", "\0"][below(8)];
            let after = ["", " x", "&b=", "\"}", "%20", "\\n", "&quot;", "\0", "\\"][below(9)];
            let text = format!("{before}{written}{after}");
            let want = format!("{before}{}{after}", "*".repeat(written.len()));

            let p = Patterns::new([&key[..]].into_iter());
            let mut whole = text.clone().into_bytes();
            p.mask_all(&mut whole);
            assert_eq!(String::from_utf8_lossy(&whole), want, "{round}: {text:?}");
            let (mut s, mut got, mut rest) = (Scrubber::new(&p), Vec::new(), text.as_bytes());
            while !rest.is_empty() {
                let (piece, later) = rest.split_at(1 + below(rest.len().min(40)));
                got.extend(s.push(piece));
                rest = later;
            }
            got.extend(s.finish());
            assert_eq!(got, whole, "{round}: {text:?}");
        }
    }

    /// Text that is about escapes, but has no key, stays as it is.
    #[test]
    fn text_without_a_key_is_left_alone() {
        let mut below = dice(12);
        let p = pat();
        let bits = [
            "hunter",
            "3",
            "\\",
            "\\u00",
            "%2",
            "&#",
            "&amp;",
            ";",
            "sk-live-9fQ2",
            "\0",
            "%zz",
            "\\x3",
            "&#99999;",
            "&bogus;",
            " ",
            "\n",
            "9fQ2%2BzR7",
            "\\u0130",
            "%C3%A9",
        ];
        for _ in 0..3_000 {
            let text: String = (0..below(40)).map(|_| bits[below(bits.len())]).collect();
            if text.replace(['\\', '\0'], "").contains("hunter2") {
                continue;
            }
            assert_eq!(once_with(&p, text.as_bytes()), text.as_bytes(), "{text:?}");
        }
    }

    fn once_with(p: &Patterns, b: &[u8]) -> Vec<u8> {
        let mut v = b.to_vec();
        p.mask_all(&mut v);
        v
    }

    /// `first` of `proved.rs` once more, written another way.
    fn slow_first(t: &[u8]) -> Option<(usize, u32)> {
        let skip = t
            .iter()
            .take(7)
            .take_while(|c| [0, b'\\'].contains(c))
            .count();
        let rest = &t[skip..];
        let hex = |from: usize, to: usize| {
            let digits = rest
                .get(from..to)
                .filter(|d| d.iter().all(u8::is_ascii_hexdigit))?;
            u32::from_str_radix(std::str::from_utf8(digits).ok()?, 16)
                .ok()
                .filter(|&v| v < 256)
        };
        let slash = (1..=3).contains(&skip) && t[skip - 1] == b'\\';
        let coded = match rest.first()? {
            b'%' if skip == 0 => hex(1, 3).map(|v| (3, v)),
            b'x' if slash => hex(1, 3).map(|v| (3, v)),
            b'u' if slash => hex(1, 5).map(|v| (5, v)),
            b'&' if skip == 0 => rest.iter().position(|&c| c == b';').and_then(|end| {
                let v = match &rest[1..end] {
                    b"amp" => Some(38),
                    b"lt" => Some(60),
                    b"gt" => Some(62),
                    b"quot" => Some(34),
                    b"apos" => Some(39),
                    [b'#', b'x' | b'X', d @ ..] if (1..=4).contains(&d.len()) => hex(3, end),
                    [b'#', d @ ..]
                        if (1..=5).contains(&d.len()) && d.iter().all(u8::is_ascii_digit) =>
                    {
                        std::str::from_utf8(d)
                            .ok()?
                            .parse()
                            .ok()
                            .filter(|&v| v < 256)
                    }
                    _ => None,
                };
                v.map(|v| (end + 1, v))
            }),
            _ => None,
        };
        let (n, c) = coded.unwrap_or((1, rest[0] as u32));
        Some((skip + n, c))
    }

    fn slow_written(p: &[u8], t: &[u8]) -> usize {
        let as_is = if t.starts_with(p) { p.len() } else { 0 };
        let mut at = 0;
        for &c in p {
            match slow_first(&t[at..]) {
                Some((n, d)) if d == c as u32 && t[0] != 0 => at += n,
                _ => return as_is,
            }
        }
        as_is.max(at)
    }

    /// Compare with the rule itself, on small alphabets that make matches,
    /// overlaps and near misses common.
    #[test]
    fn proved_and_ordinary_code_agree() {
        let mut below = dice(5);
        let (mut masked, mut cut, mut escaped) = (0, 0, 0);
        for _ in 0..6_000 {
            let long = below(3) == 0;
            let patterns: Vec<Vec<u8>> = (0..below(6))
                .map(|_| {
                    let n = 3 + below(if long { 30 } else { 5 });
                    (0..n)
                        .map(|_| b"aaaaaaaaaaaaaab,,&%\\"[below(20)])
                        .collect()
                })
                .collect();
            let mut text: Vec<u8> = (0..below(60)).map(|_| b"aaaaaab, "[below(9)]).collect();
            for p in &patterns {
                let often = 1 + below(12);
                let mut written = Vec::new();
                for &c in p {
                    let how = if below(often) == 0 { below(16) } else { 0 };
                    written.extend(escape(c, how).into_bytes());
                }
                text.splice(below(text.len() + 1).., written);
                text.extend((0..below(9)).map(|_| b"aab \\%&\0x6;#"[below(12)]));
            }
            let mut want = text.clone();
            for i in 0..text.len() {
                for p in &patterns {
                    let n = slow_written(p, &text[i..]);
                    escaped += (n > p.len()) as usize;
                    want[i..i + n].fill(b'*');
                }
            }
            masked += (want != text) as usize;
            let p = Patterns::table(patterns.into_iter().collect());
            assert_eq!(
                once_with(&p, &text),
                want,
                "{:?}",
                String::from_utf8_lossy(&text)
            );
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
        let counts = [masked, cut, escaped];
        assert!(counts.iter().all(|&n| n > 20), "{counts:?}");
    }

    /// Run with `cargo test --release -- --ignored --nocapture near_miss`, on a
    /// quiet machine: as timing goes, it can fail by chance.
    #[test]
    #[ignore]
    fn a_near_miss_takes_as_long_as_any_other_text() {
        for (key, right, how) in [
            (KEY, [3, 7, 11, 15], 0),
            (PASSWORD, [1, 3, 5, 6], 0),
            (KEY, [3, 7, 11, 15], 1),
            (PASSWORD, [1, 3, 5, 6], 1),
        ] {
            let secret = secret_part(key);
            // Lines of the same shape, with the first `n` characters of the key.
            let text = |n: usize| {
                let line = [&secret[..n], &b"QWERTYUIOPASDFGHJKLZXCVB"[n..]].concat();
                let line: String = line.iter().map(|&c| escape(c, how)).collect();
                let line = [line.as_bytes(), b" "].concat();
                line.repeat(((4 - 3 * how) << 20) / line.len())
            };
            let texts = [0, right[0], right[1], right[2], right[3]].map(text);
            let mut best = [f64::MAX; 5];
            for _ in 0..100 {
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
            println!("way {how}, 0 and {right:?} characters right: {best:.2?} ms");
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
