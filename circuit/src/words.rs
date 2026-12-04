//! Canonical 32-byte big-endian field words, as `ByteFormat.lean` encodes them.

use ark_ed_on_bls12_381::Fq;
use ark_ff::{BigInt, BigInteger, PrimeField};

/// The word as a field element, or `None` when it is at or above the modulus.
pub fn field_from_word(word: &[u8; 32]) -> Option<Fq> {
    let value = Fq::from_be_bytes_mod_order(word);
    (field_to_word(&value) == *word).then_some(value)
}

/// The canonical word of a field element.
pub fn field_to_word(value: &Fq) -> [u8; 32] {
    let bytes = value.into_bigint().to_bytes_be();
    let mut word = [0u8; 32];
    word[32 - bytes.len()..].copy_from_slice(&bytes);
    word
}

/// A 256-bit integer from its big-endian word, with no reduction.
pub fn integer_from_word(word: &[u8; 32]) -> BigInt<4> {
    let mut limbs = [0u64; 4];
    for (i, chunk) in word.rchunks(8).enumerate() {
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(chunk);
        limbs[i] = u64::from_be_bytes(bytes);
    }
    BigInt::new(limbs)
}
