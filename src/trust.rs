//! The trust store: ~/.sigtool/trust/<name>.pub, each holding one hex public key.

use crate::paths;
use anyhow::{Context, Result, bail};
use ed25519_dalek::VerifyingKey;
use std::fs;
use std::path::PathBuf;

pub fn key_file(name: &str) -> Result<PathBuf> {
    // The name becomes a file name, so keep it from escaping the trust directory.
    if name.is_empty() || name.contains('/') || name.starts_with('.') {
        bail!("invalid name '{name}'");
    }
    Ok(paths::trust_dir()?.join(format!("{name}.pub")))
}

/// Turn a hex string into a public key.
pub fn parse(hex_key: &str) -> Result<VerifyingKey> {
    let bytes: [u8; 32] = hex::decode(hex_key.trim())
        .ok()
        .and_then(|b| b.try_into().ok())
        .context("public key must be 64 hex characters")?;
    VerifyingKey::from_bytes(&bytes).context("not a valid ed25519 public key")
}

pub fn add(name: &str, hex_key: &str) -> Result<()> {
    let key = parse(hex_key)?;
    let path = key_file(name)?;
    if path.exists() {
        bail!("'{name}' is already trusted");
    }
    fs::create_dir_all(paths::trust_dir()?)?;
    fs::write(&path, format!("{}\n", hex::encode(key.to_bytes())))?;
    println!("trusted '{name}'");
    Ok(())
}

pub fn remove(name: &str) -> Result<()> {
    fs::remove_file(key_file(name)?).with_context(|| format!("'{name}' is not trusted"))?;
    println!("removed '{name}'");
    Ok(())
}

pub fn list() -> Result<()> {
    for (name, key) in load_all()? {
        println!("{name}  {}", hex::encode(key.to_bytes()));
    }
    Ok(())
}

/// All trusted keys with their names. An empty or missing store yields no keys.
pub fn load_all() -> Result<Vec<(String, VerifyingKey)>> {
    let Ok(entries) = fs::read_dir(paths::trust_dir()?) else {
        return Ok(Vec::new());
    };
    let mut keys = Vec::new();
    for entry in entries {
        let path = entry?.path();
        let Some(name) = path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_suffix(".pub"))
        else {
            continue; // not a key file
        };
        let key = parse(&fs::read_to_string(&path)?)
            .with_context(|| format!("bad key file {}", path.display()))?;
        keys.push((name.to_string(), key));
    }
    keys.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(keys)
}
