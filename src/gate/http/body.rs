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
    pub fn done(&self) -> bool {
        self.state == State::Done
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
