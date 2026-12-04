//! The reference arithmetic of the verifiable encryption model: the field, Poseidon, Jubjub,
//! Blake2b-256 and the byte format, each as `lean/VerifiableEncryption` defines it.
//!
//! Nothing here uses the toy example, an arithmetic crate or a zero-knowledge library. Every
//! refusal is a typed error that names the failed bound.

pub mod blake2b;
pub mod byte_format;
pub mod encryption;
pub mod field;
pub mod jubjub;
pub mod poseidon;
mod poseidon_constants;
