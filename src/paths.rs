//! Locations of sigtool's files below ~/.sigtool.

use anyhow::{Context, Result};
use std::path::PathBuf;

/// ~/.sigtool
fn base_dir() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").context("HOME is not set")?;
    Ok(PathBuf::from(home).join(".sigtool"))
}

/// ~/.sigtool/keys - holds the private signing key.
pub fn keys_dir() -> Result<PathBuf> {
    Ok(base_dir()?.join("keys"))
}

/// ~/.sigtool/trust - one `<name>.pub` file (hex public key) per trusted signer.
pub fn trust_dir() -> Result<PathBuf> {
    Ok(base_dir()?.join("trust"))
}
