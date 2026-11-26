//! The local signing key, stored as hex in ~/.sigtool/keys/secret.key (mode 0600).

use crate::paths;
use anyhow::{Context, Result, bail};
use ed25519_dalek::SigningKey;
use rand_core::OsRng;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::PathBuf;

fn key_path() -> Result<PathBuf> {
    Ok(paths::keys_dir()?.join("secret.key"))
}

/// Create a new key. Refuses to replace an existing key unless `force` is set.
pub fn generate(force: bool) -> Result<()> {
    let path = key_path()?;
    if path.exists() && !force {
        bail!(
            "{} already exists (use --force to overwrite)",
            path.display()
        );
    }

    // The keys directory is private to the user as well.
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(paths::keys_dir()?)?;

    let key = SigningKey::generate(&mut OsRng);
    // mode() only applies when the file is newly created, so remove an old key
    // first to make sure the new one always ends up with 0600.
    let _ = fs::remove_file(&path);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .with_context(|| format!("cannot create {}", path.display()))?;
    writeln!(file, "{}", hex::encode(key.to_bytes()))?;

    println!("key written to {}", path.display());
    println!(
        "public key: {}",
        hex::encode(key.verifying_key().to_bytes())
    );
    Ok(())
}

/// Read the signing key from disk.
pub fn load() -> Result<SigningKey> {
    let path = key_path()?;
    let text = fs::read_to_string(&path)
        .with_context(|| format!("cannot read {} (run `sigtool genkey`)", path.display()))?;
    let bytes: [u8; 32] = hex::decode(text.trim())
        .ok()
        .and_then(|b| b.try_into().ok())
        .with_context(|| format!("{} is not a valid key", path.display()))?;
    Ok(SigningKey::from_bytes(&bytes))
}

/// Print the public half of the signing key, ready for `sigtool trust add`.
pub fn show_public() -> Result<()> {
    println!("{}", hex::encode(load()?.verifying_key().to_bytes()));
    Ok(())
}
