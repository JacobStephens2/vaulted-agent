//! The gate: agents use every key and see none (ADR 0007).
//!
//! With `gate_user` in `defaults.conf`, the launcher no longer resolves a
//! Manifest. It asks `gate serve`, running under a separate account, to do it.
//! The gate keeps the keys in its own memory and answers with stand-ins and
//! loopback addresses, which is all the agent's account ever gets.
//!
//! - `core`: the keyring, which knows where each key may go.
//! - `proved`: the decisions of `core` and `scrub`, with a machine-checked proof.
//! - `scrub`: takes keys back out of replies.
//! - `conf`, `known`: where keys belong (`gate.conf`, and well-known names).
//! - `net`: the gate's own outgoing connections, always verified.
//! - `http`, `aws`, `postgres`, `mysql`, `redis`, `ssh`: one per protocol.
//! - `relay`: what the MySQL and Redis listeners share.
//! - `grants`: may a MySQL login read stored passwords?
//! - `stored`: the forms in which database servers keep passwords.
//! - `url`: secrets inside web addresses.
//! - `plan`: secrets in, keyring and child environment out.
//! - `serve`: the process under the gate account.
//! - `client`: the launcher's side of the conversation.
//! - `setup`, `doctor`: turning it on and off, and checking that it is right.
//! - `account`: what must be true of the two accounts.

pub mod account;
mod aws;
pub mod client;
mod conf;
mod core;
pub mod doctor;
mod grants;
mod http;
mod jwt;
mod known;
mod mysql;
mod net;
mod plan;
mod postgres;
#[rustfmt::skip] // its proof is in comments that rustfmt would move
mod proved;
mod redis;
mod relay;
mod scrub;
pub mod serve;
pub mod setup;
mod ssh;
mod stored;
mod url;
mod wrap;

use std::sync::Arc;

/// Everything a protocol listener needs. One per session, shared by threads.
#[allow(dead_code)] // until every protocol is in
pub(crate) struct Ctx {
    pub ring: core::Keyring,
    pub patterns: scrub::Patterns,
    pub net: net::Net,
    /// For being the server on loopback, with a certificate the agent trusts.
    pub local_tls: Arc<rustls::ServerConfig>,
    /// The account the agent runs as.
    pub agent_uid: u32,
}

pub(crate) type Shared = Arc<Ctx>;
