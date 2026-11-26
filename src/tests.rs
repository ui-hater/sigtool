//! Unit tests. They use in-memory keys and temporary directories, so they never
//! touch ~/.sigtool. The extraction tests need `tar`, `gzip`, `bzip2`, `xz` and
//! `zstd` to be installed.

use crate::{archive, trust};
use ed25519_dalek::{SigningKey, VerifyingKey};
use rand_core::OsRng;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// A fresh signing key plus a trust list containing only its public key.
fn key_and_trust(name: &str) -> (SigningKey, Vec<(String, VerifyingKey)>) {
    let key = SigningKey::generate(&mut OsRng);
    let trusted = vec![(name.to_string(), key.verifying_key())];
    (key, trusted)
}

/// `data` with a valid signature by `key` appended, like `sigtool sign` does.
fn signed(data: &[u8], key: &SigningKey) -> Vec<u8> {
    let mut file = data.to_vec();
    file.extend(archive::trailer(data, key).unwrap());
    file
}

/// An empty temporary directory, unique per test.
fn temp_dir(test: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("sigtool-{}-{test}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// A tar archive containing `hello.txt`, compressed with `compressor` if given.
fn make_archive(dir: &PathBuf, compressor: Option<&str>) -> Vec<u8> {
    fs::write(dir.join("hello.txt"), "hello").unwrap();
    let mut cmd = Command::new("tar");
    if let Some(program) = compressor {
        cmd.args(["-I", program]);
    }
    let output = cmd
        .args(["-c", "-f", "-", "-C"])
        .arg(dir)
        .arg("hello.txt")
        .output()
        .unwrap();
    assert!(output.status.success());
    output.stdout
}

// ---------------------------------------------------------------------------
// Signing and verifying
// ---------------------------------------------------------------------------

#[test]
fn signed_data_verifies_and_returns_original() {
    let (key, trusted) = key_and_trust("alice");
    let file = signed(b"some data", &key);

    let (payload, name) = archive::verified_payload(&file, &trusted).unwrap();
    assert_eq!(payload, b"some data");
    assert_eq!(name, "alice");
}

#[test]
fn signer_is_found_among_several_trusted_keys() {
    let (key, _) = key_and_trust("alice");
    let (_, mut trusted) = key_and_trust("bob");
    trusted.push(("alice".to_string(), key.verifying_key()));

    let (_, name) = archive::verified_payload(&signed(b"data", &key), &trusted).unwrap();
    assert_eq!(name, "alice");
}

#[test]
fn untrusted_signer_is_rejected() {
    let (key, _) = key_and_trust("alice");
    let (_, other_trust) = key_and_trust("bob");
    assert!(archive::verified_payload(&signed(b"data", &key), &other_trust).is_err());
}

#[test]
fn empty_trust_store_rejects_everything() {
    let (key, _) = key_and_trust("alice");
    assert!(archive::verified_payload(&signed(b"data", &key), &[]).is_err());
}

#[test]
fn tampered_data_is_rejected() {
    let (key, trusted) = key_and_trust("alice");
    let mut file = signed(b"some data", &key);
    file[0] ^= 1;
    assert!(archive::verified_payload(&file, &trusted).is_err());
}

#[test]
fn unsigned_data_is_rejected() {
    let (_, trusted) = key_and_trust("alice");
    assert!(archive::verified_payload(b"plain file", &trusted).is_err());
    assert!(archive::verified_payload(b"", &trusted).is_err());
}

#[test]
fn signing_twice_is_refused() {
    let (key, _) = key_and_trust("alice");
    let file = signed(b"data", &key);
    assert!(archive::trailer(&file, &key).is_err());
}

// ---------------------------------------------------------------------------
// Compression detection and extraction
// ---------------------------------------------------------------------------

#[test]
fn decompressor_is_detected_from_magic_bytes() {
    assert_eq!(archive::decompressor(&[0x1f, 0x8b, 0x08]), Some("gzip"));
    assert_eq!(archive::decompressor(b"BZh9"), Some("bzip2"));
    assert_eq!(archive::decompressor(b"\xfd7zXZ\x00"), Some("xz"));
    assert_eq!(
        archive::decompressor(&[0x28, 0xb5, 0x2f, 0xfd]),
        Some("zstd")
    );
    assert_eq!(archive::decompressor(b"hello.txt\0"), None);
}

#[test]
fn signed_archives_extract_with_every_compression() {
    for compressor in [None, Some("gzip"), Some("bzip2"), Some("xz"), Some("zstd")] {
        let label = compressor.unwrap_or("plain");
        let src = temp_dir(&format!("src-{label}"));
        let out = temp_dir(&format!("out-{label}"));
        let (key, trusted) = key_and_trust("alice");

        let file = signed(&make_archive(&src, compressor), &key);
        let (payload, _) = archive::verified_payload(&file, &trusted).unwrap();
        archive::untar(payload, &out).unwrap();

        assert_eq!(
            fs::read_to_string(out.join("hello.txt")).unwrap(),
            "hello",
            "{label}"
        );
        fs::remove_dir_all(src).unwrap();
        fs::remove_dir_all(out).unwrap();
    }
}

// ---------------------------------------------------------------------------
// Trust store input checks
// ---------------------------------------------------------------------------

#[test]
fn valid_public_key_parses() {
    let (key, _) = key_and_trust("alice");
    let hex_key = hex::encode(key.verifying_key().to_bytes());
    assert_eq!(trust::parse(&hex_key).unwrap(), key.verifying_key());
}

#[test]
fn malformed_public_keys_are_rejected() {
    assert!(trust::parse("").is_err());
    assert!(trust::parse("abcd").is_err()); // too short
    assert!(trust::parse(&"zz".repeat(32)).is_err()); // not hex
}

#[test]
fn unsafe_trust_names_are_rejected() {
    for name in ["", "../evil", "a/b", ".hidden"] {
        assert!(trust::key_file(name).is_err(), "{name:?} was accepted");
    }
}
