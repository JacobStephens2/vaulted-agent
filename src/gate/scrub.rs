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
//! A key that is broken over lines, or its hex into groups, is found as well: see
//! `wrap.rs`. Up to 15 characters of it can leave a stream that stops right after
//! its first line, if other text stands before it on that line.
//!
//! What this cannot catch: a key escaped in two different ways, one on top of the
//! other (`%252F`), or changed in some other way (reversed, encrypted). See
//! ADR 0007.

use super::proved::{self, Table};
use super::wrap::{Runs, Text};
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
/// A key broken over lines is found if all of a run of [`BYTES`] characters is
/// within so many bytes.
const REACH: usize = 4096;
/// How far to look back for the beginning of a line.
const LINE: usize = 64;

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
        // Only looked at for the few that remain, so it can be small.
        let few = slots / 16;
        let mut t = Patterns {
            used: vec![0; slots],
            heads: vec![0; few],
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
                few - 1,
            )
        };
        t
    }

    /// These patterns and the `other` ones.
    pub fn and(self, other: &Self) -> Self {
        let all = [&self, other].into_iter().flat_map(|p| {
            let ends = p.starts.windows(2);
            ends.map(|w| p.bytes[w[0]..w[1]].to_vec())
        });
        Self::table(all.collect())
    }

    /// Mask everything in a buffer that is complete (a header block, a frame).
    pub fn mask_all(&self, b: &mut [u8]) {
        let mut broken = Vec::new();
        let text = Text {
            b,
            stops: &self.stops,
            first: true,
            last: true,
        };
        self.broken(&text, 0, |from, to| broken.push(from..to));
        self.mask_plain(b);
        for places in broken {
            b[places].fill(b'*');
        }
    }

    /// Mask what is in one piece.
    fn mask_plain(&self, b: &mut [u8]) {
        let (table, mut chars) = (self.view(), [0; 16]);
        // SAFETY: the arrays are as `build` left them, and `b` is ours alone.
        unsafe { proved::scan(&table, b.as_mut_ptr(), b.len(), 0, true, chars.as_mut_ptr()) };
    }

    /// Call `f` for each part of a key after `from` that is broken over lines or
    /// into groups. Returns where the text begins that what follows can still
    /// change. Short keys do not count: words of ordinary text would match.
    fn broken(&self, text: &Text, from: usize, mut f: impl FnMut(usize, usize)) -> usize {
        if self.longest < BYTES {
            return text.b.len();
        }
        let mut runs = Runs::default();
        let open = text.runs(from, REACH, BYTES, &mut runs);
        let mut masked = runs.text.clone();
        self.mask_plain(&mut masked);
        let mut at = 0;
        for part in masked.split_inclusive(|&c| c != b'*') {
            let to = at + part.iter().take_while(|&&c| c == b'*').count();
            if to - at >= BYTES && runs.text[at..to] != masked[at..to] {
                runs.places(at, to, &mut f);
            }
            at += part.len();
        }
        open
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
            mask: self.used.len() - 1,
            few: self.heads.len() - 1,
        }
    }
}

/// Below 2^63, as [`proved::scan`] needs it.
fn random() -> u64 {
    RandomState::new().build_hasher().finish() >> 1
}

/// Masks a stream that arrives in pieces. What follows the last delimiter (a
/// blank line, a space, a quote, ...) is held until the next piece or
/// [`Scrubber::finish`], as far as a match could still begin there; all else
/// leaves at once, so event streams are not delayed. A line that is one word
/// waits for the next, see [`Text::waits`].
pub struct Scrubber<'p> {
    patterns: &'p Patterns,
    held: Vec<u8>,
    /// How many bytes at the front of `held` are already inside a match.
    carry: usize,
    /// Text as it came, from a little before the run that is still open.
    raw: Vec<u8>,
    /// Where in `raw` that run begins, and what has not left yet.
    open: usize,
    sent: usize,
    /// Is `raw` all there was?
    first: bool,
    /// Is it certain that more follows this piece, or the end? Then no one is
    /// waiting for this part alone.
    whole: bool,
    /// What comes next, masked but for keys that are broken over lines.
    ready: Vec<u8>,
}

impl<'p> Scrubber<'p> {
    pub fn new(patterns: &'p Patterns) -> Self {
        Self {
            patterns,
            held: Vec::new(),
            carry: 0,
            raw: Vec::new(),
            open: 0,
            sent: 0,
            first: true,
            whole: false,
            ready: Vec::new(),
        }
    }

    /// For a text whose end is sure to come, as its length is known. Of a key that
    /// is broken over lines, nothing leaves then before the rest is known.
    pub fn whole(patterns: &'p Patterns) -> Self {
        Self {
            whole: true,
            ..Self::new(patterns)
        }
    }

    /// Say if it is certain that more follows the next piece, or the end.
    pub fn more(&mut self, certain: bool) {
        self.whole = certain;
    }

    pub fn push(&mut self, piece: &[u8]) -> Vec<u8> {
        self.step(piece, false)
    }

    pub fn finish(&mut self) -> Vec<u8> {
        self.step(&[], true)
    }

    fn step(&mut self, piece: &[u8], last: bool) -> Vec<u8> {
        let plain = self.step_plain(piece, last);
        if self.ready.is_empty() {
            self.ready = plain;
        } else {
            self.ready.extend(plain);
        }
        self.raw.extend(piece);
        let (sent, ready) = (self.sent, &mut self.ready);
        let text = Text {
            b: &self.raw,
            stops: &self.patterns.stops,
            first: self.first,
            last,
        };
        let open = self.patterns.broken(&text, self.open, |from, to| {
            let place = |n: usize| n.saturating_sub(sent).min(ready.len());
            let (from, to) = (place(from), place(to));
            ready[from..to].fill(b'*');
        });
        let open = open.max(self.raw.len().saturating_sub(REACH));
        let waits = if self.whole {
            open
        } else {
            text.waits(open, self.patterns.longest)
        };
        let to = waits.min(sent + ready.len()).max(sent);
        let rest = ready.split_off(to - sent);
        let out = std::mem::replace(ready, rest);
        // What has left may be the beginning of a key that goes on.
        self.open = open.min(to);
        let drop = self.open.saturating_sub(LINE);
        self.raw.drain(..drop);
        self.first &= drop == 0;
        self.open -= drop;
        self.sent = to - drop;
        out
    }

    /// Mask what is in one piece.
    fn step_plain(&mut self, piece: &[u8], last: bool) -> Vec<u8> {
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

    /// Ways to print `s` in pieces of `n` characters.
    fn broken_up(s: &str, n: usize, by: &str) -> String {
        let pieces: Vec<&str> = (0..s.len().div_ceil(n))
            .map(|i| &s[i * n..s.len().min(i * n + n)])
            .collect();
        pieces.join(by)
    }

    /// `s` with everything masked but the separators.
    fn but_for(s: &str, by: &str) -> String {
        let pieces: Vec<String> = s.split(by).map(|p| "*".repeat(p.len())).collect();
        pieces.join(by)
    }

    #[test]
    fn a_key_broken_over_lines_is_masked() {
        let p = pat();
        let key = std::str::from_utf8(&KEY[3..]).unwrap();
        let base64 = String::from_utf8(b64(&KEY[3..])).unwrap();
        let hex: String = KEY[3..].iter().map(|c| format!("{c:02x}")).collect();
        for by in [
            "\n",
            "\r\n",
            "\r",
            "\n    ",
            "\n\t",
            " \n ",
            "\r\n ",
            "\\n",
            "\\r\\n",
            "\\n  ",
            "\\\\n",
            "\\\n",
            "%0A",
            "%0d%0a",
            "\\u000a",
            "&#10;",
            "<br>",
            "<br/>\n  ",
        ] {
            for (text, sizes) in [
                (key, [1, 5, 10, 15]),
                (&base64, [4, 10, 19, 64]),
                (&hex, [2, 10, 32, 60]),
            ] {
                for n in sizes {
                    let written = broken_up(text, n, by);
                    let mut b = format!("{{\"key\": \"{written}\", \"more\": 1}}").into_bytes();
                    p.mask_all(&mut b);
                    let want = format!("{{\"key\": \"{}\", \"more\": 1}}", but_for(&written, by));
                    assert_eq!(String::from_utf8_lossy(&b), want, "{by:?} {n}");
                }
            }
        }
        for (n, by) in [
            (2, " "),
            (2, ":"),
            (2, "-"),
            (4, " "),
            (8, " "),
            (2, "  "),
            (2, ":\n    "),
        ] {
            for hex in [&hex, &hex.to_uppercase()] {
                let written = broken_up(hex, n, by);
                let mut b = format!("key: {written}\n").into_bytes();
                p.mask_all(&mut b);
                let want = format!("key: {}\n", but_for(&written, by));
                assert_eq!(String::from_utf8_lossy(&b), want, "{by:?} {n}");
            }
        }
        // As `od -An -tx1` prints it.
        let lines = broken_up(&broken_up(&hex, 2, " "), 48, "\n ");
        let mut b = format!(" {lines}\n").into_bytes();
        p.mask_all(&mut b);
        assert!(!b.iter().any(u8::is_ascii_alphanumeric), "{lines}");
    }

    /// Each byte of `s` written as the escape `how`, per `escape()`.
    fn all_escaped(s: &str, how: usize) -> String {
        s.bytes().map(|c| escape(c, how)).collect()
    }

    #[test]
    fn a_key_escaped_and_then_broken_over_lines_is_masked() {
        let p = pat();
        let key = std::str::from_utf8(&KEY[3..]).unwrap();
        // 3,4: \uXXXX  6,7: \xXX  15: UTF-16 (a zero then the byte).
        for how in [3usize, 4, 6, 7, 15] {
            let enc = all_escaped(key, how);
            for by in ["\n", "\r\n", "\r", " \n ", "\r\n ", "\\n"] {
                for n in [1usize, 2, 3, 6] {
                    let written = broken_up(&enc, n, by);
                    let mut b = format!("{{\"key\": \"{written}\", \"more\": 1}}").into_bytes();
                    p.mask_all(&mut b);
                    let want = format!("{{\"key\": \"{}\", \"more\": 1}}", but_for(&written, by));
                    if how == 15 {
                        // UTF-16 high bytes are 0x00 and hold no key material. A
                        // full mask is not required of them: the only deviation
                        // allowed is such a zero surviving where a star is
                        // expected. No key character may remain.
                        let want = want.as_bytes();
                        assert_eq!(b.len(), want.len(), "how={how} by={by:?} n={n}");
                        for (i, (&got, &exp)) in b.iter().zip(want).enumerate() {
                            assert!(
                                got == exp || exp == b'*' && got == 0,
                                "how={how} by={by:?} n={n} at {i}: got {got:#04x} want {exp:#04x}"
                            );
                        }
                    } else {
                        assert_eq!(
                            String::from_utf8_lossy(&b),
                            want,
                            "how={how} by={by:?} n={n}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn a_header_that_is_folded_keeps_its_line_ends() {
        let key = std::str::from_utf8(&KEY[3..]).unwrap();
        let text = format!(
            "X-Echo: {}\r\nServer: x\r\n\r\n",
            broken_up(key, 10, "\r\n ")
        );
        let want = "X-Echo: **********\r\n **********\r\n **********\r\nServer: x\r\n\r\n";
        assert_eq!(String::from_utf8_lossy(&once(text.as_bytes())), want);
    }

    #[test]
    fn a_guess_does_not_get_shorter_by_breaking_it() {
        for n in 1..16 {
            for w in KEY[3..].windows(n) {
                let w = std::str::from_utf8(w).unwrap();
                let text = broken_up(w, 5, "\n");
                assert_eq!(once(text.as_bytes()), text.as_bytes());
            }
        }
        // A short key counts only in one piece.
        assert_eq!(once(b"hunt\ner2"), b"hunt\ner2");
        // A blank line, or a line of its own, is a real end.
        let key = std::str::from_utf8(&KEY[3..]).unwrap();
        let text = broken_up(key, 10, "\n\n");
        assert_eq!(once(text.as_bytes()), text.as_bytes());
    }

    /// Lines and events that someone may wait for.
    #[test]
    fn what_is_complete_does_not_wait() {
        let p = pat();
        let mut s = Scrubber::new(&p);
        for text in [
            "{\"status\":\"Pulling\",\"id\":\"a1b2c3\"}\n",
            "{\"response\":\"Hello\",\"done\":false}\r\n",
            "[1, 2, 3]\n",
            "data: hello\n\n",
            "event: ping\r\ndata: {\"n\":1}\r\n\r\n",
            "data: [DONE]\n\n",
            ": keep-alive\n\n",
            "2026-01-02T03:04:05Z INFO server started\n",
            "I0102 03:04:05.678901   1 main.go:12] Listening on 0.0.0.0:8080\n",
            "    at Object.<anonymous> (/app/index.js:10:15)\n",
            "level=info msg=ready\n",
            "Step 3/7 : RUN make 100%\r",
            "a line that ends in a path /var/log/syslog\r\n",
            "Continue? [y/n] ",
            "\n",
        ] {
            let out = s.push(text.as_bytes());
            assert_eq!(String::from_utf8_lossy(&out), text);
        }
        // Lines of one word are what a broken key looks like.
        assert_eq!(s.push(b"abcdefghij\n"), b"");
        assert_eq!(
            s.push(b"now it is clear\n"),
            b"abcdefghij\nnow it is clear\n"
        );
        // Only as many of them wait as a pattern can reach over.
        let mut out = 0;
        for n in 1..100 {
            out += s.push(b"abcdefghij\n").len();
            assert!(n * 11 - out <= 2 * p.longest, "{n} {out}");
        }
    }

    /// In a stream, a piece of a key can leave before the rest is known, but
    /// only what is before its 16th character, and only behind other text.
    #[test]
    fn a_broken_key_is_masked_in_a_stream() {
        let p = pat();
        let key = std::str::from_utf8(&KEY[3..]).unwrap();
        for (before, open) in [("", 0), ("  \"", 0), ("some text\n", 0), ("the key: ", 15)] {
            for (n, by) in [(5, "\n"), (10, "\n"), (15, "\r\n  "), (10, "\\n")] {
                let text = format!("{before}{}\nthe end\n", broken_up(key, n, by));
                let whole = once(text.as_bytes());
                for size in 1..2 * text.len() {
                    // First as a text of known length: nothing at all gets out.
                    let known = size < text.len();
                    let mut s = if known {
                        Scrubber::whole(&p)
                    } else {
                        Scrubber::new(&p)
                    };
                    let open = if known { 0 } else { open };
                    let size = size % text.len() + 1;
                    let mut got = Vec::new();
                    for c in text.as_bytes().chunks(size) {
                        got.extend(s.push(c));
                    }
                    got.extend(s.finish());
                    assert_eq!(got.len(), text.len());
                    let differ = got.iter().zip(&whole).filter(|(a, b)| a != b).count();
                    assert!(differ <= open, "{size}: {}", String::from_utf8_lossy(&got));
                    let end = got.iter().rposition(|&c| c == b'*').unwrap();
                    assert!(
                        text[end + 1..].starts_with("\nthe end"),
                        "{size} {n} {by:?} {before:?}"
                    );
                }
            }
        }
    }

    /// #213: a bounded-model check of the line-break pass, exhaustive over the
    /// structure that decides it. For two key lengths, both raw and hex, every
    /// first-line-piece length, two remainder-split patterns, a
    /// representative-complete set of break encodings, each surrounding-context
    /// class and a focused set of stream pause points, it proves two things
    /// about `wrap.rs` and the proved matcher together:
    ///
    ///   * Known length (`mask_all`, `Scrubber::whole`): every byte of the key
    ///     is masked, whatever the breaks. The line-break pass misses nothing.
    ///   * Live stream (`Scrubber::new`, paused anywhere): the only key bytes
    ///     that can reach the agent are a prefix of the key's first
    ///     on-its-own-line piece, at most `BYTES - 1` of them, and only when
    ///     other text precedes the key on that line. A key that opens its line
    ///     leaks nothing.
    ///
    /// This turns ADR 0007's prose residual into a machine-checked bound. It
    /// complements the randomized `..._broken_at_random_...` test, which also
    /// varies escaping but only samples, and bounds the stream case loosely.
    #[test]
    fn the_line_break_residual_is_bounded() {
        // No public prefix (plan::PREFIXES), so the whole value is a secret. A
        // short key (one 16-byte window) and a long one (many, overlapping).
        let keys: [&[u8]; 2] = [b"Qk2mZ8xRwL4pT6vH", b"Qk2mZ8xRwL4pT6vHcDfGjSbM"];
        // A line break with the white space around it, raw or escaped, in the
        // forms services use. `<br>` without a newline is covered by `<br>\n`.
        let breaks = [
            &b"\n"[..],
            b"\r\n",
            b"\n  ",
            b"\\n",
            b"%0A",
            b"&#10;",
            b"<br>\n",
        ];
        // Opens the key's line (leak must be none) vs. text before it on the
        // line (the only case that can leak). `first` is always true: the key's
        // text is the whole stream.
        let contexts: [(&[u8], bool); 5] = [
            (b"", true),
            (b"  \"", true),
            (b"line one\n", true),
            (b"x ", false),
            (b"the key: ", false),
        ];
        let suffixes: [&[u8]; 2] = [b"\nthe end\n", b""];
        // The largest leak seen, in form characters, for the report at the end.
        let mut worst = 0usize;

        // The form characters of the key that reached the agent. The match unit
        // is a window of whole characters, so the leak is counted and bounded in
        // form characters: BYTES raw, BYTES * 2 hex, B64 base64.
        let leaked = |got: &[u8], pos: &[usize]| -> Vec<usize> {
            (0..pos.len()).filter(|&j| got[pos[j]] != b'*').collect()
        };
        // Each key in its three reply forms, with the match-window width in form
        // characters. Base64 is the fully key-determined core the matcher looks
        // for (`key.len() * 4 / 3`); the partial last char carries too few key
        // bits to be masked and is left off.
        for &key in &keys {
            let p = Patterns::new([key].into_iter());
            let hex: Vec<u8> = key
                .iter()
                .flat_map(|b| format!("{b:02x}").into_bytes())
                .collect();
            let b = b64(key)[..key.len() * 4 / 3].to_vec();
            for (name, form, window) in [
                ("raw", key.to_vec(), BYTES),
                ("hex", hex.clone(), BYTES * 2),
                ("b64", b.clone(), B64),
            ] {
                for by in breaks {
                    for f in 1..form.len() {
                        // Build the key broken after `f` form chars, then (with
                        // `rem3`) every third, recording where each form char lands.
                        let build = |before: &[u8], suffix: &[u8], rem3: bool| {
                            let mut text = before.to_vec();
                            let mut pos = Vec::with_capacity(form.len());
                            for (j, &c) in form.iter().enumerate() {
                                if j > 0 && (j == f || (rem3 && j > f && (j - f) % 3 == 0)) {
                                    text.extend_from_slice(by);
                                }
                                pos.push(text.len());
                                text.push(c);
                            }
                            let first_break = pos[f] - by.len();
                            text.extend_from_slice(suffix);
                            (text, pos, first_break)
                        };
                        for (before, opens) in contexts {
                            for suffix in suffixes {
                                let tag = format!("form={name} |key|={} by={by:?} f={f} before={before:?} suffix={suffix:?}", key.len());

                                // Known length: whatever the remainder split, nothing
                                // of the key escapes (mask_all runs the second pass).
                                for rem3 in [false, true] {
                                    let (text, pos, _) = build(before, suffix, rem3);
                                    let whole = once_with(&p, &text);
                                    for &at in &pos {
                                        assert_eq!(
                                            whole[at], b'*',
                                            "known leak at {at}: {tag} rem3={rem3}"
                                        );
                                    }
                                    assert!(
                                        leaked(&drive(&p, &text, &[], true), &pos).is_empty(),
                                        "Scrubber::whole leaked: {tag} rem3={rem3}"
                                    );
                                }

                                // Live stream. The first-piece leak does not depend on
                                // the remainder split, so check it once. Chunk size 1
                                // emits as eagerly as possible (the worst case); the
                                // two single cuts pause right at the first line's end.
                                let (text, pos, first_break) = build(before, suffix, false);
                                let every_byte: Vec<usize> = (1..text.len()).collect();
                                for cuts in [&every_byte[..], &[first_break], &[pos[f]]] {
                                    let got = drive(&p, &text, cuts, false);
                                    assert_eq!(got.len(), text.len(), "length: {tag}");
                                    assert!(
                                        got.iter().zip(&text).all(|(&g, &t)| g == t || g == b'*'),
                                        "spurious change: {tag}"
                                    );
                                    let out = leaked(&got, &pos);
                                    if let (Some(&lo), Some(&hi)) = (out.first(), out.last()) {
                                        // One contiguous run, inside the first piece,
                                        // shorter than a full match window, and only
                                        // where text precedes the key on its line.
                                        assert_eq!(
                                            out.len(),
                                            hi - lo + 1,
                                            "not contiguous: {tag} cuts={cuts:?}"
                                        );
                                        assert!(
                                            hi < f,
                                            "leak past the first break: {tag} cuts={cuts:?}"
                                        );
                                        assert!(
                                            out.len() < window,
                                            "leaked {} of {window} form chars: {tag} cuts={cuts:?}",
                                            out.len()
                                        );
                                        assert!(
                                            !opens,
                                            "a key opening its line leaked: {tag} cuts={cuts:?}"
                                        );
                                        worst = worst.max(out.len());
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        // The widest leak seen stays below a full match window (32 form chars
        // for a 16-byte key in hex): the agent never receives one whole
        // searchable run of a key, whatever the layout.
        eprintln!("#213: widest line-break leak = {worst} form chars");
        assert!(worst >= BYTES, "the bound was never approached: {worst}");
    }

    /// Drive the stream, pausing at each cut point, and return all that left.
    fn drive(p: &Patterns, text: &[u8], cuts: &[usize], whole: bool) -> Vec<u8> {
        let mut s = if whole {
            Scrubber::whole(p)
        } else {
            Scrubber::new(p)
        };
        let mut marks: Vec<usize> = cuts
            .iter()
            .copied()
            .filter(|&c| c > 0 && c < text.len())
            .collect();
        marks.sort_unstable();
        marks.dedup();
        marks.push(text.len());
        let (mut got, mut prev) = (Vec::new(), 0);
        for c in marks {
            got.extend(s.push(&text[prev..c]));
            prev = c;
        }
        got.extend(s.finish());
        got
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

    /// Break random keys in random places, some of them escaped too. In a stream,
    /// nothing after the 15th character may get out, and all other text stays.
    #[test]
    fn random_keys_broken_at_random_are_masked_and_nothing_else_is() {
        let mut below = dice(21);
        let chars = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=_-.";
        let breaks = [
            "\n",
            "\r\n",
            "\n  ",
            "\r\n\t",
            " \n",
            "\\n",
            "\\n    ",
            "\\\\r\\\\n",
            "%0A",
            "&#10;",
            "<br>\n",
        ];
        let mut open = 0;
        for round in 0..6_000 {
            let key: Vec<u8> = (0..16 + below(45))
                .map(|_| chars[below(chars.len())])
                .collect();
            // What is public of a key is not masked.
            if crate::gate::plan::PREFIXES
                .iter()
                .any(|p| key.starts_with(p.0.as_bytes()))
            {
                continue;
            }
            let form = match below(4) {
                0 => key.iter().map(|c| format!("{c:02x}")).collect(),
                1 if b64(&key).last() != Some(&b'=') => String::from_utf8(b64(&key)).unwrap(),
                _ => String::from_utf8(key.clone()).unwrap(),
            };
            let (by, how, most) = (breaks[below(breaks.len())], below(15), 1 + below(20));
            // `A` of `%0A` or `n` of `\n` can be the character of the key that is due
            // there, and is masked then.
            let due = |c: char| "Arn".contains(c) && form.contains(c);
            let by = if by != "<br>\n" && by.contains(due) {
                "\n"
            } else {
                by
            };
            let escaped = below(2) == 0;
            let (mut text, mut want) = (String::new(), String::new());
            for part in [Some(below(6)), None, Some(below(6))] {
                if let Some(part) = part {
                    let other = ["", "key: ", "{\"a\":\"", "one\n\n", "two words\n", "x=1, "][part];
                    text += other;
                    want += other;
                } else {
                    let mut left = most;
                    for (i, c) in form.bytes().enumerate() {
                        if i > 0 && left == 0 {
                            text += by;
                            want += by;
                            left = 1 + below(most);
                        }
                        left = left.saturating_sub(1);
                        let odd = !c.is_ascii_alphanumeric();
                        let c = escape(c, if escaped && odd { how } else { 0 });
                        text += &c;
                        want += &"*".repeat(c.len());
                    }
                }
            }
            let p = Patterns::new([&key[..]].into_iter());
            let whole = once_with(&p, text.as_bytes());
            assert_eq!(String::from_utf8_lossy(&whole), want, "{round}: {text:?}");

            let known = below(2) == 0;
            let mut s = if known {
                Scrubber::whole(&p)
            } else {
                Scrubber::new(&p)
            };
            let (mut got, mut rest) = (Vec::new(), text.as_bytes());
            while !rest.is_empty() {
                let (piece, later) = rest.split_at(1 + below(rest.len().min(30)));
                got.extend(s.push(piece));
                rest = later;
            }
            got.extend(s.finish());
            assert_eq!(got.len(), whole.len());
            let out: Vec<usize> = (0..got.len()).filter(|&i| got[i] != whole[i]).collect();
            open += !out.is_empty() as usize;
            assert!(
                !known || out.is_empty(),
                "{round}: {:?}",
                String::from_utf8_lossy(&got)
            );
            assert!(out.iter().all(|&i| got[i] == text.as_bytes()[i]));
            let first = want.find('*').unwrap();
            let masked = out
                .last()
                .map_or(0, |&i| want[first..=i].matches('*').count());
            // As many as 15 characters have, or 21 of base64 and 31 of hex.
            let widest = escape(b'+', if escaped { how } else { 0 }).len();
            assert!(
                masked <= 31 * widest,
                "{round}: {masked} {:?}",
                String::from_utf8_lossy(&got)
            );
        }
        assert!(open > 10, "{open}");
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
            // Not escaped, but broken over lines.
            (KEY, [3, 7, 11, 15], 2),
        ] {
            let secret = secret_part(key);
            // Lines of the same shape, with the first `n` characters of the key.
            let text = |n: usize| {
                let line = [&secret[..n], &b"QWERTYUIOPASDFGHJKLZXCVB"[n..]].concat();
                let line = if how == 2 {
                    [&line[..8], b"\n  ", &line[8..]].concat()
                } else {
                    let line: String = line.iter().map(|&c| escape(c, how)).collect();
                    line.into_bytes()
                };
                let line = [&line[..], b" "].concat();
                line.repeat((if how == 0 { 4 } else { 1 } << 20) / line.len())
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
