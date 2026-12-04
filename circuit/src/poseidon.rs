//! The width-three Poseidon permutation of `Poseidon.lean` and the three frames that feed it,
//! built from the pinned arkworks sponge with its own constants.
//!
//! The sponge has rate three and capacity zero. Two words are added to lanes zero and one, the
//! permutation runs, and lane zero is read: exactly the pair-wise absorption of the Lean
//! `absorb`. The permutation adds the round constants, raises lane zero (every lane in a full
//! round) to the fifth power, then multiplies by the matrix, as `Poseidon.permute` does.

use crate::poseidon_constants::{MATRIX, ROUND_CONSTANTS};
use ark_crypto_primitives::sponge::constraints::CryptographicSpongeVar;
use ark_crypto_primitives::sponge::poseidon::constraints::PoseidonSpongeVar;
use ark_crypto_primitives::sponge::poseidon::{PoseidonConfig, PoseidonSponge};
use ark_crypto_primitives::sponge::{CryptographicSponge, FieldBasedCryptographicSponge};
use ark_ed_on_bls12_381::Fq;
use ark_ff::PrimeField;
use ark_r1cs_std::fields::fp::FpVar;
use ark_relations::r1cs::{ConstraintSystemRef, SynthesisError};

/// Domain tags of the three frames.
pub const PAD_TAG: u64 = 1;
pub const BODY_TAG: u64 = 2;
pub const WITNESS_TAG: u64 = 3;

fn word(hex: &str) -> Fq {
    let bytes: Vec<u8> = (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("a constant is hexadecimal"))
        .collect();
    Fq::from_be_bytes_mod_order(&bytes)
}

/// Four full rounds, 57 partial rounds, four full rounds, exponent five, width three.
pub fn config() -> PoseidonConfig<Fq> {
    PoseidonConfig::new(
        8,
        57,
        5,
        MATRIX.iter().map(|row| row.map(word).to_vec()).collect(),
        ROUND_CONSTANTS
            .iter()
            .map(|row| row.map(word).to_vec())
            .collect(),
        3,
        0,
    )
}

/// The round constants and the matrix words in the order the test vectors digest them, as bytes.
pub fn constants_bytes() -> Vec<u8> {
    let mut bytes = Vec::new();
    for hex in ROUND_CONSTANTS
        .iter()
        .flatten()
        .chain(MATRIX.iter().flatten())
    {
        for i in 0..32 {
            bytes.push(u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hexadecimal"));
        }
    }
    bytes
}

/// Absorb the pairs of a frame, in order, and return lane zero after the last permutation.
pub fn sponge(frame: &[Fq]) -> Fq {
    assert!(frame.len().is_multiple_of(2), "a frame fills whole pairs");
    let mut sponge = PoseidonSponge::<Fq>::new(&config());
    let mut out = Fq::from(0u64);
    for pair in frame.chunks_exact(2) {
        sponge.absorb(&pair[0]);
        sponge.absorb(&pair[1]);
        out = sponge.squeeze_native_field_elements(1)[0];
    }
    out
}

/// The same absorption, as constraints.
pub fn sponge_var(
    cs: ConstraintSystemRef<Fq>,
    frame: &[FpVar<Fq>],
) -> Result<FpVar<Fq>, SynthesisError> {
    assert!(frame.len().is_multiple_of(2), "a frame fills whole pairs");
    let mut sponge = PoseidonSpongeVar::<Fq>::new(cs, &config());
    let mut out = FpVar::Constant(Fq::from(0u64));
    for pair in frame.chunks_exact(2) {
        sponge.absorb(&pair[0])?;
        sponge.absorb(&pair[1])?;
        out = sponge.squeeze_field_elements(1)?.remove(0);
    }
    Ok(out)
}

/// `ByteFormat.padFrame`: the pad of position `i` is absorbed from this frame.
pub fn pad_frame(shared_y: Fq, ephemeral_y: Fq, i: usize) -> [Fq; 4] {
    [Fq::from(PAD_TAG), shared_y, ephemeral_y, Fq::from(i as u64)]
}

/// `ByteFormat.bodyFrame` for the five masked fields.
pub fn body_frame(body: &[Fq; 5]) -> [Fq; 6] {
    [
        Fq::from(BODY_TAG),
        body[0],
        body[1],
        body[2],
        body[3],
        body[4],
    ]
}

/// `ByteFormat.witnessFrame` for `[salt, length, a, b, c]`: the length comes before the salt.
pub fn witness_frame(plaintext: &[Fq; 5]) -> [Fq; 6] {
    let [salt, length, a, b, c] = *plaintext;
    [Fq::from(WITNESS_TAG), length, salt, a, b, c]
}

pub fn pad_frame_var(shared_y: &FpVar<Fq>, ephemeral_y: &FpVar<Fq>, i: usize) -> [FpVar<Fq>; 4] {
    [
        FpVar::Constant(Fq::from(PAD_TAG)),
        shared_y.clone(),
        ephemeral_y.clone(),
        FpVar::Constant(Fq::from(i as u64)),
    ]
}

pub fn body_frame_var(body: &[FpVar<Fq>; 5]) -> [FpVar<Fq>; 6] {
    [
        FpVar::Constant(Fq::from(BODY_TAG)),
        body[0].clone(),
        body[1].clone(),
        body[2].clone(),
        body[3].clone(),
        body[4].clone(),
    ]
}

pub fn witness_frame_var(plaintext: &[FpVar<Fq>; 5]) -> [FpVar<Fq>; 6] {
    [
        FpVar::Constant(Fq::from(WITNESS_TAG)),
        plaintext[1].clone(),
        plaintext[0].clone(),
        plaintext[2].clone(),
        plaintext[3].clone(),
        plaintext[4].clone(),
    ]
}
