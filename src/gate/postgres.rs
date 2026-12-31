//! postgres: stub.

use std::net::TcpListener;

use super::plan::Local;
use super::Shared;

/// Serve one binding on its loopback port until the process ends.
pub fn serve(_ctx: Shared, _listener: TcpListener, _local: Local) {}
