//! The arithmetic of the released path: the draws, the key pair and the plaintext hash, over
//! canonical 32-byte big-endian words.
//!
//! The names follow `ByteFormat.lean`: `validScalar` for the range of a secret key, `pack` and
//! `encode` for the five fields, `witnessFrame` for the frame the hash absorbs.

use crate::source::{RandomnessError, Source};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ed_on_bls12_381::{EdwardsAffine, Fq, Fr};
use ark_ff::{BigInteger, PrimeField};
use verifiable_encryption_circuit::assign::valid_scalar;
use verifiable_encryption_circuit::poseidon::{sponge, witness_frame};
use verifiable_encryption_circuit::words::{field_from_word, field_to_word, integer_from_word};

/// A canonical 32-byte big-endian word.
pub type Word = [u8; 32];

/// The most bytes of a message.
pub const MAXIMUM_LENGTH: usize = 93;

/// The bytes of one slot of the packed message.
const SLOT_BYTES: usize = 31;

/// A value is redrawn at most this many times before the draw is refused.
const DRAWS: usize = 64;

/// Why a secret key does not make a public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyError {
    /// Not `1 ≤ secret < s`.
    InvalidSecret,
}

/// Why a salt and a message do not make a plaintext hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HashError {
    /// The message is longer than the format holds.
    TooLong { length: usize },
    /// The salt word is at or above the modulus.
    SaltNotBelowModulus,
}

fn bound_word(bytes: Vec<u8>) -> Word {
    bytes.try_into().expect("a bound is 32 bytes")
}

/// A fresh value below `bound` from draws cut to the bit length of the bound. A draw that is not
/// below the bound, or is zero when `nonzero`, is discarded, never reduced.
fn draw_below(bound: &Word, nonzero: bool, source: Source) -> Result<Word, RandomnessError> {
    let bits = bound
        .iter()
        .position(|byte| *byte != 0)
        .map_or(0, |at| 256 - at * 8 - bound[at].leading_zeros() as usize);
    for _ in 0..DRAWS {
        let mut draw = [0u8; 32];
        source(&mut draw)?;
        for bit in bits..256 {
            draw[31 - bit / 8] &= !(1u8 << (bit % 8));
        }
        if draw < *bound && !(nonzero && draw == [0u8; 32]) {
            return Ok(draw);
        }
    }
    Err(RandomnessError(format!(
        "no value below the bound in {DRAWS} draws"
    )))
}

/// A fresh secret key, `1 ≤ sk < s`.
pub fn draw_secret_key(source: Source) -> Result<Word, RandomnessError> {
    draw_below(&bound_word(Fr::MODULUS.to_bytes_be()), true, source)
}

/// A fresh salt, below the modulus.
pub fn draw_salt(source: Source) -> Result<Word, RandomnessError> {
    draw_below(&bound_word(Fq::MODULUS.to_bytes_be()), false, source)
}

/// The 64 bytes of `sk·G`, x then y.
pub fn public_key(secret: &Word) -> Result<[u8; 64], KeyError> {
    if !valid_scalar(&integer_from_word(secret)) {
        return Err(KeyError::InvalidSecret);
    }
    let point = (EdwardsAffine::generator() * Fr::from_be_bytes_mod_order(secret)).into_affine();
    let mut key = [0u8; 64];
    key[..32].copy_from_slice(&field_to_word(&point.x));
    key[32..].copy_from_slice(&field_to_word(&point.y));
    Ok(key)
}

/// The five fields of `pack`: the salt, the length and the message in three slots of 31 bytes,
/// padded with zeros.
fn pack(salt: Fq, message: &[u8]) -> [Fq; 5] {
    let mut padded = [0u8; MAXIMUM_LENGTH];
    padded[..message.len()].copy_from_slice(message);
    let slot = |index: usize| {
        Fq::from_be_bytes_mod_order(&padded[index * SLOT_BYTES..(index + 1) * SLOT_BYTES])
    };
    [
        salt,
        Fq::from(message.len() as u64),
        slot(0),
        slot(1),
        slot(2),
    ]
}

/// `Poseidon(hashFrame(encode(salt, bytes)))` as one canonical word.
pub fn plaintext_hash(salt: &Word, message: &[u8]) -> Result<Word, HashError> {
    if message.len() > MAXIMUM_LENGTH {
        return Err(HashError::TooLong {
            length: message.len(),
        });
    }
    let salt = field_from_word(salt).ok_or(HashError::SaltNotBelowModulus)?;
    Ok(field_to_word(&sponge(&witness_frame(&pack(salt, message)))))
}
