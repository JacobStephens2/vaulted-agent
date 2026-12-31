//! Websocket frames from a service, scrubbed. Lengths never change, so every
//! frame header stays true. Compression was not negotiated (its header is
//! removed from the request), so a compressed frame is an error.

use std::collections::VecDeque;

use crate::gate::scrub::{Patterns, Scrubber};

pub struct Frames<'p> {
    patterns: &'p Patterns,
    scrub: Scrubber<'p>,
    state: State,
    /// Message bytes given to the scrubber and got back from it so far.
    fed: u64,
    back: u64,
    /// Frame headers and control frames, each due after that many message
    /// bytes: the scrubber may still hold a few that belong before them.
    due: VecDeque<(u64, Vec<u8>)>,
}

enum State {
    Header,
    Data {
        left: u64,
        last: bool,
    },
    Control {
        frame: Vec<u8>,
        header: usize,
        len: usize,
    },
}

impl<'p> Frames<'p> {
    pub fn new(patterns: &'p Patterns) -> Self {
        Frames {
            patterns,
            scrub: Scrubber::whole(patterns),
            state: State::Header,
            fed: 0,
            back: 0,
            due: VecDeque::new(),
        }
    }

    /// Take what is complete from `input` and append it, scrubbed, to `out`.
    pub fn push(&mut self, input: &mut Vec<u8>, out: &mut Vec<u8>) -> Result<(), &'static str> {
        let mut at = 0;
        loop {
            let rest = &input[at..];
            match &mut self.state {
                State::Header => {
                    let Some((n, first, len)) = header(rest)? else {
                        break;
                    };
                    at += n;
                    let last = first & 0x80 != 0;
                    if first & 0x08 != 0 {
                        self.state = State::Control {
                            frame: rest[..n].to_vec(),
                            header: n,
                            // At most 125, checked by `header`.
                            len: len as usize,
                        };
                    } else {
                        self.due.push_back((self.fed, rest[..n].to_vec()));
                        self.state = State::Data { left: len, last };
                    }
                }
                State::Control { frame, header, len } => {
                    let take = rest.len().min(*header + *len - frame.len());
                    frame.extend_from_slice(&rest[..take]);
                    at += take;
                    if frame.len() < *header + *len {
                        break;
                    }
                    let mut frame = std::mem::take(frame);
                    self.patterns.mask_all(&mut frame[*header..]);
                    self.due.push_back((self.fed, frame));
                    self.state = State::Header;
                }
                State::Data { left, last } => {
                    let take = rest.len().min(usize::try_from(*left).unwrap_or(usize::MAX));
                    *left -= take as u64;
                    at += take;
                    self.fed += take as u64;
                    let (over, last) = (*left == 0, *last);
                    let mut clean = self.scrub.push(&rest[..take]);
                    if over && last {
                        clean.extend(self.scrub.finish());
                    }
                    self.release(&clean, out);
                    if !over {
                        break;
                    }
                    self.state = State::Header;
                }
            }
        }
        self.release(&[], out);
        input.drain(..at);
        Ok(())
    }

    fn release(&mut self, mut clean: &[u8], out: &mut Vec<u8>) {
        loop {
            let until = self.due.front().map_or(u64::MAX, |(at, _)| *at);
            let n = clean
                .len()
                .min(usize::try_from(until - self.back).unwrap_or(usize::MAX));
            out.extend_from_slice(&clean[..n]);
            clean = &clean[n..];
            self.back += n as u64;
            if self.back < until {
                return;
            }
            if let Some((_, frame)) = self.due.pop_front() {
                out.extend(frame);
            }
        }
    }
}

/// `(header length, first byte, payload length)` of the frame at the front.
fn header(b: &[u8]) -> Result<Option<(usize, u8, u64)>, &'static str> {
    let &[first, second, ..] = b else {
        return Ok(None);
    };
    if first & 0x70 != 0 {
        return Err("it sent a compressed websocket frame");
    }
    if !matches!(first & 0x0f, 0..=2 | 8..=10) || second & 0x80 != 0 {
        return Err("it sent a websocket frame that is not valid");
    }
    let (n, len) = match second {
        126 => match b.get(2..4) {
            Some(l) => (4, l.iter().fold(0, |a, &c| a << 8 | u64::from(c))),
            None => return Ok(None),
        },
        127 => match b.get(2..10) {
            Some(l) => (10, l.iter().fold(0, |a, &c| a << 8 | u64::from(c))),
            None => return Ok(None),
        },
        n => (2, u64::from(n)),
    };
    if first & 0x08 != 0 && (len > 125 || first & 0x80 == 0) {
        return Err("it sent a websocket frame that is not valid");
    }
    Ok(Some((n, first, len)))
}
