//! How a message becomes five field words and how bytes become words, points and a body
//! (`ByteFormat.lean`). Integers at the wire boundary are naturals, so that an out-of-range value
//! survives until the check that names it.

use super::field::{modulus, Field, U256};
use super::jubjub::Point;

/// The most bytes one message holds.
pub const MAXIMUM_LENGTH: usize = 93;

/// The bytes of one data slot.
const SLOT_BYTES: usize = 31;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EncodeError {
    SaltAtOrAboveModulus,
    LengthAbove93 { length: usize },
}

/// Why five words are not the packing of a salt and a message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecodeError {
    WrongFieldCount {
        count: usize,
    },
    SaltAtOrAboveModulus,
    LengthAbove93 {
        length: U256,
    },
    /// Data slot 1, 2 or 3 holds a value of 256^31 or more.
    SlotAbove248Bits {
        slot: usize,
    },
    /// The padding after the message is not zero.
    NonzeroPadding,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FieldError {
    WrongWidth { width: usize },
    AtOrAboveModulus,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BodyError {
    WrongLength {
        length: usize,
    },
    /// The word at this index is at or above the modulus.
    AtOrAboveModulus {
        index: usize,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FrameError {
    WrongFieldCount { count: usize },
    AtOrAboveModulus { index: usize },
    Decode(DecodeError),
}

/// The integer read from up to 31 big-endian bytes.
fn slot_value(bytes: &[u8]) -> U256 {
    let mut word = [0u8; 32];
    word[32 - bytes.len()..].copy_from_slice(bytes);
    U256::from_be_bytes(&word)
}

/// `ByteFormat.pack`: the salt, the length and the three slots of the message padded with zeros.
fn pack(salt: &U256, bytes: &[u8]) -> [U256; 5] {
    let mut padded = [0u8; MAXIMUM_LENGTH];
    padded[..bytes.len()].copy_from_slice(bytes);
    [
        *salt,
        U256::from_u64(bytes.len() as u64),
        slot_value(&padded[..SLOT_BYTES]),
        slot_value(&padded[SLOT_BYTES..2 * SLOT_BYTES]),
        slot_value(&padded[2 * SLOT_BYTES..]),
    ]
}

/// `ByteFormat.encode`: `[salt, length, d1, d2, d3]`.
pub fn encode(salt: &U256, bytes: &[u8]) -> Result<[U256; 5], EncodeError> {
    if *salt >= modulus() {
        return Err(EncodeError::SaltAtOrAboveModulus);
    }
    if bytes.len() > MAXIMUM_LENGTH {
        return Err(EncodeError::LengthAbove93 {
            length: bytes.len(),
        });
    }
    Ok(pack(salt, bytes))
}

/// `ByteFormat.decode`: the salt and the message, or the reason the five words are refused. The
/// bounds are read in the order of the model: salt, length, then each slot; then the padding.
pub fn decode(fields: &[U256]) -> Result<(U256, Vec<u8>), DecodeError> {
    let [salt, length, first, second, third] = fields else {
        return Err(DecodeError::WrongFieldCount {
            count: fields.len(),
        });
    };
    if *salt >= modulus() {
        return Err(DecodeError::SaltAtOrAboveModulus);
    }
    if *length > U256::from_u64(MAXIMUM_LENGTH as u64) {
        return Err(DecodeError::LengthAbove93 { length: *length });
    }
    let slots = [first, second, third];
    for (i, slot) in slots.iter().enumerate() {
        if **slot >= U256::power_of_256(SLOT_BYTES) {
            return Err(DecodeError::SlotAbove248Bits { slot: i + 1 });
        }
    }
    let padded: Vec<u8> = slots
        .iter()
        .flat_map(|slot| slot.to_be_bytes()[32 - SLOT_BYTES..].to_vec())
        .collect();
    let length = length.0[0] as usize;
    if padded[length..].iter().any(|b| *b != 0) {
        return Err(DecodeError::NonzeroPadding);
    }
    Ok((*salt, padded[..length].to_vec()))
}

pub fn encode_field(value: &U256) -> Result<[u8; 32], FieldError> {
    if *value < modulus() {
        Ok(value.to_be_bytes())
    } else {
        Err(FieldError::AtOrAboveModulus)
    }
}

/// 32 big-endian bytes below the modulus.
pub fn decode_field(bytes: &[u8]) -> Result<Field, FieldError> {
    let array: [u8; 32] = bytes
        .try_into()
        .map_err(|_| FieldError::WrongWidth { width: bytes.len() })?;
    Field::from_canonical(&U256::from_be_bytes(&array)).ok_or(FieldError::AtOrAboveModulus)
}

pub fn encode_words(fields: &[Field]) -> Vec<u8> {
    fields
        .iter()
        .flat_map(|f| f.to_u256().to_be_bytes())
        .collect()
}

/// Five canonical words, 160 bytes.
pub fn decode_body(bytes: &[u8]) -> Result<[Field; 5], BodyError> {
    if bytes.len() != 160 {
        return Err(BodyError::WrongLength {
            length: bytes.len(),
        });
    }
    let mut words = [Field::zero(); 5];
    for (index, word) in words.iter_mut().enumerate() {
        *word = decode_field(&bytes[32 * index..32 * (index + 1)])
            .map_err(|_| BodyError::AtOrAboveModulus { index })?;
    }
    Ok(words)
}

/// `[1, y(shared), y(ephemeral), i]`.
pub fn pad_frame(shared_y: &Field, ephemeral_y: &Field, index: u64) -> Vec<U256> {
    vec![
        U256::ONE,
        shared_y.to_u256(),
        ephemeral_y.to_u256(),
        U256::from_u64(index),
    ]
}

fn five_canonical(fields: &[U256]) -> Result<(), FrameError> {
    if fields.len() != 5 {
        return Err(FrameError::WrongFieldCount {
            count: fields.len(),
        });
    }
    match fields.iter().position(|f| *f >= modulus()) {
        Some(index) => Err(FrameError::AtOrAboveModulus { index }),
        None => Ok(()),
    }
}

/// `[2, b1, b2, b3, b4, b5]`.
pub fn body_frame(fields: &[U256]) -> Result<Vec<U256>, FrameError> {
    five_canonical(fields)?;
    Ok([vec![U256::from_u64(2)], fields.to_vec()].concat())
}

/// `[3, length, salt, d1, d2, d3]`, whatever the padding holds.
pub fn witness_frame(fields: &[U256]) -> Result<Vec<U256>, FrameError> {
    five_canonical(fields)?;
    let [salt, length, a, b, c] = fields else {
        unreachable!("five words")
    };
    Ok(vec![U256::from_u64(3), *length, *salt, *a, *b, *c])
}

/// `witness_frame` of a valid encoding only.
pub fn hash_frame(fields: &[U256]) -> Result<Vec<U256>, FrameError> {
    decode(fields).map_err(FrameError::Decode)?;
    witness_frame(fields)
}

pub fn public_inputs(key: &Point, ephemeral: &Point, digest: &Field, hash: &Field) -> Vec<Field> {
    vec![key.x, key.y, ephemeral.x, ephemeral.y, *digest, *hash]
}

/// Ephemeral x, ephemeral y, digest, hash: 128 bytes.
pub fn name_preimage(ephemeral: &Point, digest: &Field, hash: &Field) -> Vec<u8> {
    encode_words(&[ephemeral.x, ephemeral.y, *digest, *hash])
}

impl std::fmt::Display for EncodeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EncodeError::SaltAtOrAboveModulus => write!(formatter, "salt at or above the modulus"),
            EncodeError::LengthAbove93 { .. } => {
                write!(
                    formatter,
                    "length above 93, the message has more than 93 bytes"
                )
            }
        }
    }
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DecodeError::WrongFieldCount { count } => {
                write!(formatter, "wrong field count, {count} where there are 5")
            }
            DecodeError::SaltAtOrAboveModulus => write!(formatter, "salt at or above the modulus"),
            DecodeError::LengthAbove93 { length } => {
                write!(
                    formatter,
                    "length above 93, the length field is {}",
                    length.to_hex()
                )
            }
            DecodeError::SlotAbove248Bits { slot } => {
                write!(formatter, "slot above 248 bits, in slot {slot}")
            }
            DecodeError::NonzeroPadding => {
                write!(formatter, "nonzero padding after the message")
            }
        }
    }
}

impl std::fmt::Display for BodyError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BodyError::WrongLength { length } => {
                write!(
                    formatter,
                    "wrong length, {} where a body has 160",
                    bytes_given(*length, 160)
                )
            }
            BodyError::AtOrAboveModulus { index } => {
                write!(formatter, "field {} at or above the modulus", index + 1)
            }
        }
    }
}

/// How many bytes an input of the wrong length had. An input longer than expected may have been
/// read only one byte past the expected length, so its count is stated as a bound.
pub fn bytes_given(length: usize, expected: usize) -> String {
    if length > expected {
        format!("more than {expected} bytes")
    } else {
        format!("{length} bytes")
    }
}
