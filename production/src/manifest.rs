//! The development setup's manifest: which proving key the archive's program may use.
//!
//! The manifest names the checksum of `keys/proving-key.bin`. A proving key is used only when the
//! file's SHA-256 is the one the manifest names; the manifest is read from the archive beside the
//! program.

use sha2::{Digest, Sha256};

/// The path the manifest gives the proving key, relative to the archive directory.
pub const PROVING_KEY_PATH: &str = "keys/proving-key.bin";

/// The manifest file, in the archive directory.
pub const MANIFEST_PATH: &str = "manifest.txt";

/// The most bytes read from a manifest.
pub const MAXIMUM_MANIFEST_BYTES: usize = 4096;

/// Lowercase hexadecimal of the SHA-256 of the bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The checksum the manifest names for the proving key.
pub fn proving_key_checksum(manifest: &[u8]) -> Result<String, String> {
    let text = std::str::from_utf8(manifest).map_err(|_| "it is not text".to_string())?;
    if text.lines().next() != Some("format 1") {
        return Err("its first line is not `format 1`".to_string());
    }
    let mut named = text
        .lines()
        .filter_map(|line| line.strip_prefix("proving-key "));
    let (Some(entry), None) = (named.next(), named.next()) else {
        return Err("it does not name exactly one proving key".to_string());
    };
    match entry.split_once(' ') {
        Some((PROVING_KEY_PATH, sum))
            if sum.len() == 64 && sum.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) =>
        {
            Ok(sum.to_string())
        }
        _ => Err(format!(
            "its proving key line is not `{PROVING_KEY_PATH}` and a SHA-256 checksum"
        )),
    }
}

/// Whether the proving key file is the one the manifest names; the reason when it is not.
pub fn check_proving_key(manifest: &[u8], proving_key: &[u8]) -> Result<(), String> {
    let named = proving_key_checksum(manifest)?;
    let actual = sha256_hex(proving_key);
    if actual == named {
        Ok(())
    } else {
        Err(format!(
            "the proving key has checksum {actual}, the manifest names {named}"
        ))
    }
}
