//! `setup gate`: stub.

use crate::config::Paths;
use crate::error::{Error, Result};

pub fn cmd(_paths: &Paths, _args: &[String]) -> Result<()> {
    Err(Error::Message("setup gate: not built yet".into()))
}
