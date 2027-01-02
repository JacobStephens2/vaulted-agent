//! A gzip reply, unpacked for the scrubber and packed again for the agent.
//!
//! The agent said it can read gzip, or the service sent it regardless; either
//! way the agent expects gzip bytes, also where it does not look at headers
//! (`curl ... | gunzip`). They go over loopback only, so they are packed without
//! compressing: that costs nothing and delays nothing.

use std::io::{self, Write};

use flate2::write::MultiGzDecoder;
use flate2::Crc;

pub struct Repack {
    unpack: MultiGzDecoder<Vec<u8>>,
    sum: Crc,
    begun: bool,
}

/// Magic number, deflate, no flags, no time, no hints, unknown system.
const HEAD: [u8; 10] = [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];

impl Repack {
    pub fn new() -> Self {
        Repack {
            unpack: MultiGzDecoder::new(Vec::new()),
            sum: Crc::new(),
            begun: false,
        }
    }

    /// All that can be read now that `data` is there too.
    pub fn unpack(&mut self, data: &[u8], last: bool) -> io::Result<Vec<u8>> {
        self.unpack.write_all(data)?;
        self.unpack.flush()?;
        if last {
            self.unpack.try_finish()?;
        }
        Ok(std::mem::take(self.unpack.get_mut()))
    }

    pub fn pack(&mut self, data: &[u8], last: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len() + 64);
        if !self.begun {
            out.extend(HEAD);
            self.begun = true;
        }
        let mut block = |end: u8, data: &[u8]| {
            // `chunks` below keeps it within 16 bits.
            let n = data.len() as u16;
            out.push(end);
            out.extend(n.to_le_bytes());
            out.extend((!n).to_le_bytes());
            out.extend_from_slice(data);
        };
        for piece in data.chunks(u16::MAX as usize) {
            block(0, piece);
        }
        self.sum.update(data);
        if last {
            block(1, &[]);
            out.extend(self.sum.sum().to_le_bytes());
            out.extend(self.sum.amount().to_le_bytes());
        }
        out
    }
}
