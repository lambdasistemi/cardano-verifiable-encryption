//! The fixed-key circuit over the BLS12-381 scalar field: the relation `Circuit` of
//! `lean/VerifiableEncryption/Circuit.lean` as a rank-one constraint system, built on pinned
//! arkworks, with the witness assignment that fills it.
//!
//! This crate has no dependency on the independent reference arithmetic. The comparison with the
//! committed test vectors reads the vectors file, never reference code.

pub mod assign;
pub mod circuit;
pub mod poseidon;
mod poseidon_constants;
pub mod proof;
pub mod words;

pub use ark_ed_on_bls12_381::Fq;
