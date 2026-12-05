//! The salt record: the private file that holds the salt between `prepare-hash` and the
//! encryption.
//!
//! Layout: the eight ASCII bytes `VESALT01`, then the salt as one canonical 32-byte big-endian
//! word. The tag is there so that a hash, a key or a record of another kind given by mistake is
//! refused, never taken for a salt.

use crate::encryption::Word;
use verifiable_encryption_circuit::words::field_from_word;

/// The tag at the start of a salt record.
const TAG: &[u8; 8] = b"VESALT01";

/// The bytes of a salt record.
pub const SALT_RECORD_BYTES: usize = 40;

/// Why bytes are not a salt record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecordError {
    Length { length: usize },
    Magic,
    SaltNotBelowModulus,
}

impl std::fmt::Display for RecordError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RecordError::Length { length } => write!(
                formatter,
                "wrong length, {length} bytes where a salt record has {SALT_RECORD_BYTES}"
            ),
            RecordError::Magic => formatter.write_str("not a salt record: its tag is wrong"),
            RecordError::SaltNotBelowModulus => {
                formatter.write_str("the salt is at or above the field modulus")
            }
        }
    }
}

/// The record of a salt.
pub fn encode_salt_record(salt: &Word) -> [u8; SALT_RECORD_BYTES] {
    let mut record = [0u8; SALT_RECORD_BYTES];
    record[..8].copy_from_slice(TAG);
    record[8..].copy_from_slice(salt);
    record
}

/// The salt of a record, or the reason the bytes are not one.
pub fn parse_salt_record(bytes: &[u8]) -> Result<Word, RecordError> {
    if bytes.len() != SALT_RECORD_BYTES {
        return Err(RecordError::Length {
            length: bytes.len(),
        });
    }
    if &bytes[..8] != TAG {
        return Err(RecordError::Magic);
    }
    let salt: Word = bytes[8..].try_into().expect("a salt is 32 bytes");
    field_from_word(&salt).ok_or(RecordError::SaltNotBelowModulus)?;
    Ok(salt)
}
