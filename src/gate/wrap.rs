//! Find where a text was only broken up to print it: keys wrapped over lines,
//! hex in groups. `scrub` looks for keys once more in such text put together.
//!
//! Not there while matching are:
//!
//! - a line break with the white space around it, raw or escaped (`\n`, `%0A`,
//!   `&#10;`, `<br>`). A blank line is a real end: events of a stream end with
//!   one, and they must not wait for the next.
//! - in a run of hex digits alone, also up to two spaces, colons or dashes in one
//!   place, as `od`, `xxd` and `openssl` print them.
//!
//! A run is what lies between two real delimiters. Where it begins and ends
//! depends on the layout of the text and never on what a key looks like.

use super::proved;

/// White space in one place longer than this is a real end.
const GAP: usize = 256;
/// As long as an escape can be, with the backslashes and zeros before it.
const ESCAPE: usize = 16;

/// 1 for a hex digit, 16 for what may be between groups of them, 256 for others.
const KIND: [u16; 256] = {
    let (mut table, mut c) = ([256; 256], 0);
    while c < 256 {
        table[c] = match c as u8 {
            b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F' => 1,
            b' ' | b':' | b'-' | b'\t' | b'\r' | b'\n' => 16,
            _ => 256,
        };
        c += 1;
    }
    table
};
/// What a line break, raw or escaped, can begin with.
const MAY_BREAK: [bool; 256] = {
    let (mut table, mut i) = ([false; 256], 0);
    let all = b"\n\r\\%&<";
    while i < all.len() {
        table[all[i] as usize] = true;
        i += 1;
    }
    table
};
const TAGS: [&[u8]; 4] = [b"<br>", b"<br/>", b"<br />", b"<BR>"];

pub struct Text<'a> {
    pub b: &'a [u8],
    /// Not 0 for each byte that is a delimiter.
    pub stops: &'a [u8],
    /// Nothing came before `b`.
    pub first: bool,
    /// Nothing follows `b`.
    pub last: bool,
}

/// What stands at some place.
enum Is {
    /// Nothing that counts, up to here.
    Nothing(usize),
    /// A real end, up to here.
    End(usize),
    Text,
    /// What follows will tell.
    Unknown,
}

/// Runs without what does not count, one after the other, each ended by a line
/// end, which no key has.
#[derive(Default)]
pub struct Runs {
    pub text: Vec<u8>,
    /// Where each part of `text` begins, there and in the original.
    parts: Vec<(usize, usize)>,
}

impl Runs {
    /// Call `f` with the places that `text[from..to]` has in the original.
    pub fn places(&self, from: usize, to: usize, mut f: impl FnMut(usize, usize)) {
        let first = self
            .parts
            .partition_point(|p| p.0 <= from)
            .saturating_sub(1);
        for (n, &(at, origin)) in self.parts.iter().enumerate().skip(first) {
            if at >= to {
                break;
            }
            let end = self.parts.get(n + 1).map_or(self.text.len(), |p| p.0);
            f(origin + from.max(at) - at, origin + to.min(end) - at);
        }
    }
}

/// Can an escape begin with `c`? A zero is half of a character in UTF-16.
fn escape(c: &u8) -> bool {
    matches!(c, b'\\' | b'%' | b'&' | b'<' | 0)
}

fn line_end(c: &u8) -> bool {
    matches!(c, b'\n' | b'\r')
}

fn blank(c: u8) -> bool {
    matches!(c, b' ' | b'\t')
}

/// `b` without the blanks at its end.
fn unblank(b: &[u8]) -> &[u8] {
    let n = b.iter().rev().take_while(|c| blank(**c)).count();
    &b[..b.len() - n]
}

impl Text<'_> {
    /// Put each run after `from` into `runs` that has something in it to leave
    /// out and is as long as `least`. Returns where the last run begins, if more
    /// text can still change it, or the end. No run is followed back further than
    /// `reach`.
    pub fn runs(&self, from: usize, reach: usize, least: usize, runs: &mut Runs) -> usize {
        let lines = self.each(from, reach, least, false, runs);
        lines.min(self.each(from, reach, least, true, runs))
    }

    fn each(&self, from: usize, reach: usize, least: usize, hex: bool, runs: &mut Runs) -> usize {
        // Runs up to here are finished.
        let mut done = from;
        while let Some(found) = if hex {
            self.next_groups(done)
        } else {
            self.next_line(done)
        } {
            if !hex && self.short(found, done, least) {
                done = found + 1;
                continue;
            }
            let start = self.back(found, done.max(found.saturating_sub(reach)), hex);
            let (text, parts) = (runs.text.len(), runs.parts.len());
            let (end, open) = self.walk(start, hex, runs);
            let long = runs.text.len() - text;
            if runs.parts.len() > parts + 1 && long >= least {
                runs.text.push(b'\n');
            } else {
                runs.text.truncate(text);
                runs.parts.truncate(parts);
            }
            if open && long == 0 {
                let white = |c: &&u8| blank(**c) || line_end(c);
                return end + self.b[end..].iter().take_while(white).count();
            }
            if open {
                return start;
            }
            done = end.max(found + 1);
        }
        if self.last {
            return self.b.len();
        }
        // An escape that is not complete may turn out to be a line break.
        let near = self.b.len().saturating_sub(ESCAPE).max(done);
        let cut = self.b[near..].iter().position(escape);
        let end = cut.map_or(self.b.len(), |n| near + n);
        self.back(end, done.max(end.saturating_sub(reach)), hex)
    }

    /// Is it clear that the run around the line end at `at` is too short? Most
    /// are: a word before, a word after. This has no hard to predict branches.
    fn short(&self, at: usize, done: usize, least: usize) -> bool {
        const N: usize = 16;
        let before = at
            .checked_sub(N)
            .and_then(|n| self.b[n..].first_chunk::<N>());
        let (Some(before), Some(after)) = (before, self.b[at + 1..].first_chunk::<N>()) else {
            return false;
        };
        if self.b[at] != b'\n' || at < done + N {
            return false;
        }
        let ends = |bits: u32, c: &u8| bits << 1 | (self.stops[*c as usize] != 0) as u32;
        let left = before.iter().fold(1, ends).trailing_zeros() as usize;
        let right = after.iter().rev().fold(1, ends).trailing_zeros() as usize;
        if left + right >= least || right + 1 >= N {
            return false;
        }
        // White space may belong to a line break, so look at what follows it.
        let white = |c: u8| blank(c) || line_end(&c) || escape(&c);
        let (end, next) = (after[right], after[right + 1]);
        !white(before[N - 1])
            && !line_end(&end)
            && (!blank(end) || right > 0 && !white(next))
            && !after[..right].iter().any(escape)
    }

    /// Where the text begins that must wait for more, if the last run begins at
    /// `start` and no pattern is longer than `longest`.
    ///
    /// Someone may be waiting for a line that has ended. So it waits only if it
    /// is all one word, with no more than a quote and white space around it: a
    /// key that is broken over lines looks like that. Of a key that begins in
    /// another line, that line's piece can leave before the rest is known. It
    /// still counts then, so no more than 15 characters of a key get out.
    pub fn waits(&self, start: usize, longest: usize) -> usize {
        let word = |c: &u8| c.is_ascii_alphanumeric() || b"+/=_-.".contains(c);
        let mut to = self.b.len();
        let mut from = self.b.len();
        // How much of the run follows `to`, as patterns count.
        let mut after = 0;
        loop {
            let line = &self.b[start..to];
            let at = line
                .iter()
                .rposition(line_end)
                .map_or(start, |n| start + n + 1);
            let line = self.b[at..to].trim_ascii();
            let tag = TAGS.iter().find_map(|t| line.strip_suffix(*t));
            let line = tag.unwrap_or(line);
            let whole = line.iter().all(word) && (at > start || self.opens_line(start));
            if to == self.b.len() {
                // Not at its end yet, so `scrub` holds back what it must.
                after = if whole { line.len() } else { line.len() / 8 };
                // Nobody waits for text that has an escaped line break: more must
                // come before it is complete. And after a word and a space, a line
                // end may come.
                let space = whole && !line.is_empty() && blank(self.b[to - 1]);
                if space || (at..to).any(|i| self.b[i] != b'<' && self.breaks(i)) {
                    from = at;
                }
            } else if !whole || after >= longest {
                return from;
            } else {
                from = if line.is_empty() { from } else { at };
                after += line.len();
            }
            if at == start {
                return from;
            }
            to = at - 1;
        }
    }

    /// Is there nothing before `at` on its line but white space and a quote?
    fn opens_line(&self, at: usize) -> bool {
        let before = unblank(&self.b[..at]);
        let before = before
            .strip_suffix(b"\"")
            .or(before.strip_suffix(b"'"))
            .unwrap_or(before);
        match unblank(before) {
            [] => self.first,
            [.., c] => line_end(c),
        }
    }

    /// The next line break.
    fn next_line(&self, mut at: usize) -> Option<usize> {
        loop {
            // A table, as most of the time is spent here.
            at += self.b[at..].iter().position(|&c| MAY_BREAK[c as usize])?;
            if self.breaks(at) {
                return Some(at);
            }
            at += 1;
        }
    }

    /// Is there a line break at `i`, raw or escaped?
    fn breaks(&self, i: usize) -> bool {
        match self.b[i] {
            b'\n' | b'\r' => true,
            b'\\' | b'%' | b'&' | b'<' => {
                matches!(self.space(i), Some((_, b'\n' | b'\r' | b'<')))
            }
            _ => false,
        }
    }

    /// The next place in the midst of hex groups. Looks only here and there: a
    /// run that is long enough to matter is not missed.
    fn next_groups(&self, from: usize) -> Option<usize> {
        (from..self.b.len()).step_by(16).find(|&at| {
            let Some(b) = self.b[at..].first_chunk::<9>() else {
                return false;
            };
            let kind = |c: u8| KIND[c as usize] as usize;
            // Most text fails here.
            if kind(b[0]) + kind(b[1]) + kind(b[2]) >= 256 {
                return false;
            }
            let sum: usize = b.iter().map(|&c| kind(c)).sum();
            (16..256).contains(&sum) && sum % 16 >= 2
        })
    }

    /// Does a run end at `c`? White space with a line break is another matter.
    fn ends(&self, c: u8, hex: bool) -> bool {
        if hex {
            !c.is_ascii_hexdigit()
        } else {
            self.stops[c as usize] != 0 || line_end(&c)
        }
    }

    /// From `at` back to where its run begins, but not before `least`.
    fn back(&self, at: usize, least: usize, hex: bool) -> usize {
        let skip =
            |c: &&u8| blank(**c) || **c == 0 || hex && (matches!(**c, b':' | b'-') || line_end(c));
        let mut i = at;
        let mut start = at;
        loop {
            i -= self.b[least..i].iter().rev().take_while(skip).count();
            let text = self.b[least..i]
                .iter()
                .rev()
                .take_while(|c| !self.ends(**c, hex))
                .count();
            if text == 0 {
                return start;
            }
            i -= text;
            start = i;
            if !hex {
                return start;
            }
        }
    }

    /// Add the run that begins at `start` to `runs`. Returns where it ends, and
    /// if more text can still change it.
    fn walk(&self, start: usize, hex: bool, runs: &mut Runs) -> (usize, bool) {
        let mut i = start;
        loop {
            let from = i;
            // A key can have what looks like the beginning of an escape.
            while let Some(&c) = self.b.get(i) {
                if self.ends(c, hex) || escape(&c) && !matches!(self.gap(i, hex), Is::Text) {
                    break;
                }
                i += 1;
            }
            if i > from {
                runs.parts.push((runs.text.len(), from));
                runs.text.extend_from_slice(&self.b[from..i]);
            }
            if i == self.b.len() {
                return (i, !self.last);
            }
            match self.gap(i, hex) {
                Is::Nothing(to) => i = to,
                Is::End(to) => return (to, false),
                Is::Unknown => return (i, true),
                Is::Text => return (i + 1, false),
            }
        }
    }

    /// The length of a line break or blank at `p`, raw or escaped, found
    /// without `space` so that `esc_char` does not recurse. Zero if none. It
    /// mirrors the white-space arms of `space`, including the `\n`/`\r`/`\t`
    /// letter escapes that `first` reports by their letter, not their value.
    fn break_len(&self, p: usize) -> usize {
        let rest = match self.b.get(p) {
            None => return 0,
            Some(b' ' | b'\t' | b'\r' | b'\n' | 0) => return 1,
            Some(b'<') => {
                return TAGS
                    .iter()
                    .find(|t| self.b[p..].starts_with(t))
                    .map_or(0, |t| t.len());
            }
            Some(b'\\' | b'%' | b'&') => &self.b[p..],
            Some(_) => return 0,
        };
        // SAFETY: `first` reads no further than `rest`.
        let one = unsafe { proved::first(rest.as_ptr(), rest.len(), 0) };
        let (n, c) = (one / 256, (one % 256) as u8);
        match c {
            b' ' | b'\t' | b'\r' | b'\n' if n > 0 => n,
            b'n' | b'r' | b't' if rest[0] == b'\\' && n > 1 => n,
            _ => 0,
        }
    }

    /// From `p`, past any line breaks or blanks, to the next other byte.
    fn past_breaks(&self, mut p: usize) -> usize {
        loop {
            let n = self.break_len(p);
            if n == 0 {
                return p;
            }
            p += n;
        }
    }

    /// Does the backslash at `i` begin a `\u` or `\x` escape, even when it is
    /// split over lines? Such a backslash is part of a key, like the `%` of a
    /// `%2F`, not a line continuation, so it must stay in the run.
    fn esc_char(&self, i: usize) -> bool {
        let mut p = self.past_breaks(i + 1);
        let digits = match self.b.get(p) {
            Some(b'u') => 4,
            Some(b'x') => 2,
            _ => return false,
        };
        p += 1;
        let mut val = 0u32;
        for _ in 0..digits {
            p = self.past_breaks(p);
            match self.b.get(p).and_then(|c| (*c as char).to_digit(16)) {
                Some(d) => {
                    val = val * 16 + d;
                    p += 1;
                }
                None => return false,
            }
        }
        // A `\u`/`\x` whose value is white space (e.g. `\u000a`) is a line break,
        // not key content, so leave it for `space` to resolve.
        !matches!(val, 0x00 | 0x09 | 0x0A | 0x0D | 0x20)
    }

    /// A NUL at `i` that pairs with a key byte is a UTF-16 half, so it is part
    /// of the key, not white space.
    fn half(&self, i: usize) -> bool {
        self.b
            .get(self.past_breaks(i + 1))
            .is_some_and(|c| c.is_ascii_graphic())
    }

    /// White space that begins with an escape at `i`: how long it is, and which.
    fn space(&self, i: usize) -> Option<(usize, u8)> {
        let rest = &self.b[i..];
        if rest[0] == b'<' {
            let tag = TAGS.iter().find(|t| rest.starts_with(t))?;
            return Some((tag.len(), b'<'));
        }
        // A `\u`/`\x` escape broken over lines, or a NUL that is a UTF-16 half,
        // is part of a key, not white space.
        if rest[0] == b'\\' && self.esc_char(i) || rest[0] == 0 && self.half(i) {
            return None;
        }
        // SAFETY: `first` reads no further than `rest`.
        let one = unsafe { proved::first(rest.as_ptr(), rest.len(), 0) };
        let (n, c) = (one / 256, (one % 256) as u8);
        match c {
            b' ' | b'\t' | b'\r' | b'\n' if n > 0 => Some((n, c)),
            b'n' if rest[0] == b'\\' && n > 1 => Some((n, b'\n')),
            b'r' if rest[0] == b'\\' && n > 1 => Some((n, b'\r')),
            b't' if rest[0] == b'\\' && n > 1 => Some((n, b'\t')),
            _ => None,
        }
    }

    /// Is there a line break at `i`, perhaps after other white space? Or with
    /// `hex`, a separator?
    fn gap(&self, i: usize, hex: bool) -> Is {
        let b = self.b;
        let (mut at, mut lines, mut before, mut between) = (i, 0, b' ', 0);
        while at - i <= GAP {
            let escaped = b.get(at).is_some_and(escape);
            if !self.last && (at == b.len() || escaped && partial(&b[at..])) {
                return Is::Unknown;
            }
            let found = match b.get(at) {
                Some(0) if !self.half(at) => Some((1, b' ')),
                Some(&c) if blank(c) || line_end(&c) => Some((1, c)),
                Some(b':' | b'-') if hex => Some((1, b' ')),
                Some(_) if escaped => self.space(at),
                _ => None,
            };
            let Some((n, c)) = found else {
                return if lines == 1 || (1..=2).contains(&between) {
                    Is::Nothing(at)
                } else {
                    Is::Text
                };
            };
            at += n;
            // CR LF, or `<br>` and a line end, are one line break.
            lines += match c {
                b'\n' => !matches!(before, b'\r' | b'<') as usize,
                b'\r' => (before != b'<') as usize,
                b'<' => 1,
                _ => 0,
            };
            between += hex as usize;
            before = if (before, c) == (b'<', b'\r') {
                b'<'
            } else {
                c
            };
            if lines > 2 || lines == 2 && (c == b'\n' || self.next_is_text(at)) {
                return Is::End(at);
            }
        }
        if lines == 0 {
            Is::Text
        } else {
            Is::End(at)
        }
    }

    fn next_is_text(&self, at: usize) -> bool {
        self.b
            .get(at)
            .map_or(self.last, |c| !line_end(c) && !escape(c))
    }
}

/// May `b`, the end of the text so far, be the first part of an escape?
fn partial(b: &[u8]) -> bool {
    let skip = b
        .iter()
        .take(7)
        .take_while(|c| matches!(c, 0 | b'\\'))
        .count();
    let hex = |d: &[u8], n: usize| d.len() < n && d.iter().all(u8::is_ascii_hexdigit);
    match &b[skip..] {
        [] => true,
        [b'x', d @ ..] if skip > 0 => hex(d, 2),
        [b'u', d @ ..] if skip > 0 => hex(d, 4),
        [b'%', d @ ..] if skip == 0 => hex(d, 2),
        [b'&', d @ ..] if skip == 0 => {
            d.len() < 7 && d.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'#')
        }
        [b'<', ..] if skip == 0 => TAGS.iter().any(|t| t.len() > b.len() && t.starts_with(b)),
        _ => false,
    }
}
