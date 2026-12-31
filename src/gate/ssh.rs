//! ssh: stub.

use std::path::Path;

use super::conf::Bind;
use super::Shared;
use crate::error::Result;

/// Open the agent socket at `sock`. Returns the variables the agent needs.
pub fn start(_ctx: Shared, sock: &Path, _keys: &[(String, Bind)]) -> Result<Vec<(String, String)>> {
    Ok(vec![("SSH_AUTH_SOCK".into(), sock.display().to_string())])
}
