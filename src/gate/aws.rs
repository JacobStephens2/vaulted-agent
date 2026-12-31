//! aws: stub.
#![allow(dead_code)]

use super::core::Dest;
use super::Ctx;

/// What to do with the body of a request after its head was signed.
pub enum BodyMode {
    AsIs,
    /// The body carries its own chain of signatures.
    Rechunk(ChunkSigner),
}

pub struct ChunkSigner;

impl ChunkSigner {
    pub fn push(&mut self, piece: &[u8]) -> Result<Vec<u8>, String> {
        Ok(piece.to_vec())
    }
    pub fn finish(&mut self) -> Result<Vec<u8>, String> {
        Ok(Vec::new())
    }
}

/// Is an AWS key bound to this host?
pub fn handles(_ctx: &Ctx, _to: &Dest) -> bool {
    false
}

/// Sign the head of a request again with the real key, just before it is sent.
/// An error is shown to the agent.
pub fn sign(
    _ctx: &Ctx,
    _to: &Dest,
    _method: &str,
    _target: &mut String,
    _headers: &mut Vec<(String, Vec<u8>)>,
) -> Result<BodyMode, String> {
    Ok(BodyMode::AsIs)
}
