//! Signing, verifying and extracting archives.
//!
//! Layout of a signed file:
//!   [ original bytes ][ 64 byte signature ][ MAGIC ]
//! The signature covers only the original bytes.

use crate::{keys, trust};
use anyhow::{Context, Result, bail};
use ed25519_dalek::{SIGNATURE_LENGTH, Signature, Signer, SigningKey, VerifyingKey};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

/// Marks the end of a signed file.
const MAGIC: &[u8; 4] = b"STSG";
const TRAILER_LEN: usize = SIGNATURE_LENGTH + MAGIC.len();

/// Sign `path` by appending the signature and magic to the file itself.
pub fn sign(path: &Path) -> Result<()> {
    let data = fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
    let trailer = trailer(&data, &keys::load()?)?;

    let mut file = OpenOptions::new().append(true).open(path)?;
    file.write_all(&trailer)?;
    println!("signed {}", path.display());
    Ok(())
}

/// Check the signature against every trusted key.
/// Returns the trusted name of the signer.
pub fn verify(path: &Path) -> Result<String> {
    let data = fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
    let (_, name) = verified_payload(&data, &trust::load_all()?)?;
    Ok(name)
}

/// Verify the archive, then extract it into the current directory with `tar`.
pub fn extract(path: &Path) -> Result<()> {
    let data = fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
    let (payload, name) = verified_payload(&data, &trust::load_all()?)?;
    println!("valid signature from '{name}'");
    untar(payload, Path::new("."))
}

/// Build the bytes to append to `data`: signature followed by MAGIC.
pub fn trailer(data: &[u8], key: &SigningKey) -> Result<Vec<u8>> {
    if data.ends_with(MAGIC) {
        bail!("file is already signed");
    }
    let mut trailer = key.sign(data).to_bytes().to_vec();
    trailer.extend_from_slice(MAGIC);
    Ok(trailer)
}

/// Extract a (possibly compressed) tar archive held in memory into `dir`.
pub fn untar(archive: &[u8], dir: &Path) -> Result<()> {
    // tar can't detect compression when reading from a pipe, so tell it which
    // decompressor to use.
    let mut cmd = Command::new("tar");
    if let Some(program) = decompressor(archive) {
        cmd.args(["-I", program]);
    }
    let mut child = cmd
        .args(["-x", "-f", "-", "-C"])
        .arg(dir)
        .stdin(Stdio::piped())
        .spawn()
        .context("cannot run tar")?;

    // Write the payload, then drop stdin so tar sees end of input.
    child.stdin.take().unwrap().write_all(archive)?;
    if !child.wait()?.success() {
        bail!("tar failed to extract the archive");
    }
    Ok(())
}

/// Split a signed file into its original bytes and check the signature
/// against the `trusted` keys.
/// Returns the original bytes and the name of the trusted key that signed them.
pub fn verified_payload<'a>(
    data: &'a [u8],
    trusted: &[(String, VerifyingKey)],
) -> Result<(&'a [u8], String)> {
    if data.len() < TRAILER_LEN || !data.ends_with(MAGIC) {
        bail!("file is not signed");
    }
    let (payload, trailer) = data.split_at(data.len() - TRAILER_LEN);
    let signature = Signature::from_slice(&trailer[..SIGNATURE_LENGTH])?;

    for (name, key) in trusted {
        if key.verify_strict(payload, &signature).is_ok() {
            return Ok((payload, name.clone()));
        }
    }
    bail!("signature does not match any trusted key")
}

/// Pick the decompression program from the archive's leading magic bytes.
/// `None` means a plain, uncompressed tar.
pub fn decompressor(data: &[u8]) -> Option<&'static str> {
    const FORMATS: &[(&[u8], &str)] = &[
        (&[0x1f, 0x8b], "gzip"),
        (b"BZh", "bzip2"),
        (&[0xfd, b'7', b'z', b'X', b'Z', 0x00], "xz"),
        (&[0x28, 0xb5, 0x2f, 0xfd], "zstd"),
        (&[0x04, 0x22, 0x4d, 0x18], "lz4"),
        (b"LZIP", "lzip"),
        (&[0x5d, 0x00, 0x00], "lzma"),
    ];
    FORMATS
        .iter()
        .find(|(magic, _)| data.starts_with(magic))
        .map(|(_, program)| *program)
}
