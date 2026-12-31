//! `aws-chunked` bodies whose pieces are signed one by one, each signature
//! resting on the one before. Every piece is checked against the stand-in and
//! signed again with the key. A signature has a fixed length, so the body keeps
//! its length and `Content-Length` stays true.

use ring::hmac;

use super::v4::{hex, mac, sha256};

/// A piece is held until its hash is known. Clients send 64 KiB to 8 MiB.
const LARGEST: usize = 32 << 20;
/// Length line of a piece, and everything after the last one.
const LONGEST_LINE: usize = 256;
const LONGEST_TRAILER: usize = 16 << 10;

const SIGNATURE: &str = ";chunk-signature=";
const TRAILER_SIGNATURE: &str = "x-amz-trailer-signature:";

pub struct ChunkSigner {
    pub(super) stand_in: hmac::Key,
    pub(super) real: hmac::Key,
    /// `date\nscope\n`, common to all signatures of the body.
    pub(super) context: String,
    /// The last signature the client made, and the last one made here.
    pub(super) theirs: String,
    pub(super) ours: String,
    pub(super) trailer: bool,
    pub(super) held: Vec<u8>,
    pub(super) state: State,
}

pub(super) enum State {
    Pieces,
    Trailer,
    Done,
}

impl ChunkSigner {
    /// Take the next bytes of the body; get what may go on.
    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<u8>, String> {
        self.held.extend_from_slice(bytes);
        let mut out = Vec::new();
        let mut at = 0;
        while matches!(self.state, State::Pieces) {
            match self.piece(at, &mut out)? {
                0 => break,
                n => at += n,
            }
        }
        self.held.drain(..at);
        match self.state {
            State::Done if !self.held.is_empty() => Err(bad("goes on after its last piece")),
            State::Trailer if self.held.len() > LONGEST_TRAILER => {
                Err(bad("has too long a trailer"))
            }
            _ => Ok(out),
        }
    }

    /// The body has ended.
    pub fn finish(&mut self) -> Result<Vec<u8>, String> {
        match self.state {
            State::Done => Ok(Vec::new()),
            State::Pieces => Err(bad("ended early")),
            State::Trailer => {
                self.state = State::Done;
                let held = std::mem::take(&mut self.held);
                self.sign_trailer(held)
            }
        }
    }

    /// Sign the piece that starts at `at`. Returns its length, or 0 while it is
    /// not complete.
    fn piece(&mut self, at: usize, out: &mut Vec<u8>) -> Result<usize, String> {
        let b = &self.held[at..];
        let Some(eol) = b.windows(2).take(LONGEST_LINE).position(|w| w == b"\r\n") else {
            return match b.len() > LONGEST_LINE {
                true => Err(bad("has a piece without a length")),
                false => Ok(0),
            };
        };
        let line = std::str::from_utf8(&b[..eol]).map_err(|_| bad("is garbled"))?;
        let (size, signature) = line
            .split_once(SIGNATURE)
            .ok_or_else(|| bad("has a piece without a signature"))?;
        let n = usize::from_str_radix(size, 16)
            .ok()
            .filter(|_| !size.starts_with('+'))
            .ok_or_else(|| bad("has a piece without a length"))?;
        if n > LARGEST {
            return Err(bad("has a piece larger than 32 MiB"));
        }
        let start = eol + 2;
        // The trailer follows the last, empty piece without a blank line.
        let last = n == 0;
        let end = start + n;
        let tail: &[u8] = if last && self.trailer { b"" } else { b"\r\n" };
        let Some(data) = b.get(start..end + tail.len()) else {
            return Ok(0);
        };
        let Some(data) = data.strip_suffix(tail) else {
            return Err(bad("has a piece of the wrong length"));
        };
        let what = format!("{}\n{}", sha256(b""), sha256(data));
        let ours = self.next("AWS4-HMAC-SHA256-PAYLOAD", &what, signature)?;
        out.extend(format!("{size}{SIGNATURE}{ours}\r\n").bytes());
        out.extend(data);
        out.extend(tail);
        let len = end + tail.len();
        self.theirs = signature.to_string();
        self.ours = ours;
        if last {
            self.state = match self.trailer {
                true => State::Trailer,
                false => State::Done,
            };
        }
        Ok(len)
    }

    fn sign_trailer(&self, held: Vec<u8>) -> Result<Vec<u8>, String> {
        let text = String::from_utf8(held).map_err(|_| bad("has a garbled trailer"))?;
        let (mut signature, mut fields) = (None, String::new());
        for line in text.split("\r\n").map(str::trim).filter(|l| !l.is_empty()) {
            if let Some(s) = line.strip_prefix(TRAILER_SIGNATURE) {
                signature = Some(s.trim());
            } else {
                let (k, v) = line
                    .split_once(':')
                    .ok_or_else(|| bad("has a bad trailer"))?;
                let k = k.trim().to_ascii_lowercase();
                fields.push_str(&format!("{k}:{}\n", v.trim()));
            }
        }
        let signature = signature.ok_or_else(|| bad("has a trailer without a signature"))?;
        let ours = self.next(
            "AWS4-HMAC-SHA256-TRAILER",
            &sha256(fields.as_bytes()),
            signature,
        )?;
        Ok(text.replacen(signature, &ours, 1).into_bytes())
    }

    /// Check one signature of the chain and make the one that takes its place.
    fn next(&self, kind: &str, what: &str, signature: &str) -> Result<String, String> {
        let sign = |key, before: &str| {
            let text = format!("{kind}\n{}{before}\n{what}", self.context);
            hex(&mac(key, text.as_bytes()))
        };
        if sign(&self.stand_in, &self.theirs) != signature {
            return Err(bad("has a piece whose signature is wrong"));
        }
        Ok(sign(&self.real, &self.ours))
    }
}

fn bad(what: &str) -> String {
    format!("the signed upload {what}")
}
