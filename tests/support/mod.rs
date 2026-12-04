//! The harness shared by the integration tests and by the checkout-only generator and check
//! (`examples/vectors.rs`). Each consumer uses a part of it.
#![allow(dead_code)]

pub mod corpus;
pub mod honest;
pub mod independent;
pub mod inputs;
pub use verifiable_encryption::json;
pub mod legs;
pub mod numbers;
pub mod refutations;
pub mod sha256;

use std::path::PathBuf;
use verifiable_encryption::reference::field::U256;

/// The checkout the crate was built from.
pub fn checkout() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

pub fn independent_directory() -> PathBuf {
    checkout().join("vectors").join("independent")
}

pub fn subgroup_order() -> U256 {
    verifiable_encryption::reference::field::subgroup_order()
}
