//! Message bodies: taken out of one framing, put into another, piece by piece.

use super::head::{self, Headers};

type Bad = &'static str;

/// Reads one body from a stream of bytes.
pub struct Body {
    state: State,
    pub trailers: Headers,
}

#[derive(Clone, Copy, PartialEq)]
enum State {
    Length(u64),
    UntilClose,
    ChunkSize,
    ChunkData(u64),
    ChunkEnd,
    Trailers,
    Done,
}

impl Body {
    fn new(state: State) -> Self {
        Body {
            state,
            trailers: Vec::new(),
        }
    }
    pub fn length(n: u64) -> Self {
        Self::new(if n == 0 {
            State::Done
        } else {
            State::Length(n)
        })
    }
    pub fn chunked() -> Self {
        Self::new(State::ChunkSize)
    }
    pub fn until_close() -> Self {
        Self::new(State::UntilClose)
    }

    pub fn is_until_close(&self) -> bool {
        self.state == State::UntilClose
    }
    /// How much is still to come, if that is known.
    pub fn left(&self) -> Option<u64> {
        match self.state {
            State::Length(n) => Some(n),
            _ => None,
        }
    }
    pub fn done(&self) -> bool {
        self.state == State::Done
    }

    /// Is it certain that content or the end follows, without anything new
    /// happening at the sender? `rest` is what has not been read yet.
    pub fn more(&self, rest: &[u8]) -> bool {
        match self.state {
            State::Length(_) | State::ChunkData(_) | State::Trailers => true,
            State::ChunkEnd => rest.len() > 2,
            State::ChunkSize => !rest.is_empty(),
            State::UntilClose | State::Done => false,
        }
    }

    /// Move content from the front of `input` to `out`. Stops at the end of
    /// the body and leaves whatever follows it in `input`.
    pub fn read(&mut self, input: &mut Vec<u8>, out: &mut Vec<u8>) -> Result<(), Bad> {
        let mut at = 0;
        let got = self.advance(input, &mut at, out);
        input.drain(..at);
        got
    }

    fn advance(&mut self, input: &[u8], at: &mut usize, out: &mut Vec<u8>) -> Result<(), Bad> {
        loop {
            let rest = &input[*at..];
            match self.state {
                State::Done => return Ok(()),
                State::UntilClose => {
                    out.extend_from_slice(rest);
                    *at = input.len();
                    return Ok(());
                }
                State::Length(n) | State::ChunkData(n) => {
                    let take = rest.len().min(usize::try_from(n).unwrap_or(usize::MAX));
                    out.extend_from_slice(&rest[..take]);
                    *at += take;
                    let left = n - take as u64;
                    let chunked = matches!(self.state, State::ChunkData(_));
                    self.state = match (left, chunked) {
                        (0, true) => State::ChunkEnd,
                        (0, false) => State::Done,
                        (n, true) => State::ChunkData(n),
                        (n, false) => State::Length(n),
                    };
                    if left > 0 {
                        return Ok(());
                    }
                }
                State::ChunkEnd => match rest {
                    [b'\r', b'\n', ..] => {
                        *at += 2;
                        self.state = State::ChunkSize;
                    }
                    [] | [b'\r'] => return Ok(()),
                    _ => return Err("a chunk is longer than it says"),
                },
                State::ChunkSize => {
                    let Some(n) = line(rest)? else { return Ok(()) };
                    let size = chunk_size(&rest[..n - 2])?;
                    *at += n;
                    self.state = match size {
                        0 => State::Trailers,
                        s => State::ChunkData(s),
                    };
                }
                State::Trailers => {
                    let n = if rest.starts_with(b"\r\n") {
                        2
                    } else {
                        match head::end(rest)? {
                            Some(n) => n,
                            None => return Ok(()),
                        }
                    };
                    self.trailers = head::parse_trailers(&rest[..n])?;
                    // Fields that frame or route a message have no business here.
                    head::strip_hop(&mut self.trailers);
                    head::remove(
                        &mut self.trailers,
                        &[
                            "content-length",
                            "host",
                            "authorization",
                            "content-encoding",
                        ],
                    );
                    *at += n;
                    self.state = State::Done;
                }
            }
        }
    }
}

/// Length of the chunk-size line at the front, with its CR LF.
fn line(b: &[u8]) -> Result<Option<usize>, Bad> {
    match b.iter().take(1024).position(|&c| c == b'\n') {
        Some(i) if i > 0 && b[i - 1] == b'\r' => Ok(Some(i + 1)),
        Some(_) => Err("a chunk size does not end in CR LF"),
        None if b.len() > 1024 => Err("a chunk size line is too long"),
        None => Ok(None),
    }
}

fn chunk_size(line: &[u8]) -> Result<u64, Bad> {
    let (size, ext) = match line.iter().position(|&c| c == b';') {
        Some(i) => line.split_at(i),
        None => (line, &[][..]),
    };
    // Some servers pad the size with spaces; nothing reads that differently.
    let size = size.trim_ascii_end();
    if size.is_empty()
        || size.len() > 15
        || !size.iter().all(u8::is_ascii_hexdigit)
        || !head::is_value(ext)
    {
        return Err("a chunk size is not valid");
    }
    std::str::from_utf8(size)
        .ok()
        .and_then(|s| u64::from_str_radix(s, 16).ok())
        .ok_or("a chunk size is not valid")
}

/// Append `data` as one chunk. An empty piece is skipped: it would end the body.
pub fn chunk(out: &mut Vec<u8>, data: &[u8]) {
    if !data.is_empty() {
        out.extend_from_slice(format!("{:x}\r\n", data.len()).as_bytes());
        out.extend_from_slice(data);
        out.extend_from_slice(b"\r\n");
    }
}

pub fn last_chunk(out: &mut Vec<u8>, trailers: &Headers) {
    out.extend_from_slice(b"0\r\n");
    head::write_fields(out, trailers);
    out.extend_from_slice(b"\r\n");
}

/// `Content-Length`, if there is one. Two are refused even when equal in a
/// request; `lenient` accepts equal ones, as replies sometimes have them.
pub fn content_length(h: &Headers, lenient: bool) -> Result<Option<u64>, Bad> {
    let mut found: Option<&[u8]> = None;
    for v in head::all(h, "content-length") {
        if found.is_some_and(|f| !lenient || f != v) {
            return Err("there is more than one Content-Length");
        }
        found = Some(v);
    }
    let Some(v) = found else { return Ok(None) };
    if v.is_empty() || v.len() > 18 || !v.iter().all(u8::is_ascii_digit) {
        return Err("the Content-Length is not a number");
    }
    Ok(std::str::from_utf8(v).ok().and_then(|s| s.parse().ok()))
}

/// Is the message chunked? Any other transfer coding is refused.
pub fn is_chunked(h: &Headers) -> Result<bool, Bad> {
    let mut te = head::all(h, "transfer-encoding");
    match (te.next(), te.next()) {
        (None, _) => Ok(false),
        (Some(v), None) if v.eq_ignore_ascii_case(b"chunked") => Ok(true),
        _ => Err("the Transfer-Encoding is not plain 'chunked'"),
    }
}

/// Watches a request body for the start of another request.
///
/// A service that answers without reading the body may take what it left for
/// the next request. The agent could begin one of its own there, and the next
/// that the gate writes, with a key in it, would become part of that: a call the
/// gate has not checked, or a text that is stored where others read it. After a
/// body in which a request could begin, the connection is not used again.
#[derive(Default)]
pub struct Smuggling {
    pub found: bool,
    line: FirstLine,
    /// The last bytes, in case [`MARK`] is cut in two.
    tail: Vec<u8>,
}

#[derive(Default)]
enum FirstLine {
    #[default]
    Empty,
    Begun,
    Over,
}

const MARK: &[u8] = b"HTTP/";

impl Smuggling {
    pub fn watch(&mut self, data: &[u8]) {
        if self.found {
            return;
        }
        // A request cut off in its first line takes in the first line of the next
        // one, so there `HTTP/` need not be in the body.
        for &c in data {
            match (&self.line, c) {
                (FirstLine::Over, _) => break,
                (FirstLine::Empty, b'\r' | b'\n') => {}
                (FirstLine::Begun, b'\n') => self.line = FirstLine::Over,
                (FirstLine::Begun, _) => self.found |= matches!(c, b' ' | b'\t' | 0x0b | 0x0c),
                // JSON and XML begin with a sign that no method has.
                (FirstLine::Empty, _) => {
                    self.line = match head::token(&[c]) {
                        Some(_) => FirstLine::Begun,
                        None => FirstLine::Over,
                    }
                }
            }
        }
        let has = |b: &[u8]| {
            let mut rests = b.split(|&c| c == MARK[0]).skip(1);
            rests.any(|r| r.starts_with(&MARK[1..]))
        };
        let near = MARK.len() - 1;
        self.tail.extend(&data[..data.len().min(near)]);
        self.found |= has(&self.tail) || has(data);
        if data.len() >= near {
            self.tail.clear();
            self.tail.extend(&data[data.len() - near..]);
        } else {
            self.tail.drain(..self.tail.len().saturating_sub(near));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_hidden_in_a_body_is_noticed() {
        let found = |pieces: &[&str]| {
            let mut s = Smuggling::default();
            pieces.iter().for_each(|p| s.watch(p.as_bytes()));
            s.found
        };
        for body in [
            "POST /keys HTTP/1.1\r\nX: ",
            "\r\nPOST /keys?x=",
            "{\"a\":1}\r\nGET / HTTP/1.1\r\n",
            "a=1\nPOST /keys HTTP/1.1\nX: ",
        ] {
            assert!(found(&[body]), "{body}");
            let bytes: Vec<String> = body.chars().map(String::from).collect();
            let bytes: Vec<&str> = bytes.iter().map(String::as_str).collect();
            assert!(found(&bytes), "{body} in pieces");
        }
        for body in [
            "{\"model\": \"x\", \"text\": \"an HTTP request\"}",
            "a=1&b=two+words\n",
            "0098want 0123",
            "<a b=\"c\">",
            "",
        ] {
            assert_eq!(found(&[body]), body.starts_with("0098"), "{body}");
        }
    }
}
