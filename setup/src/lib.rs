//! The development setup of the fixed-key circuit.
//!
//! Phase 1 draws the three secrets `tau`, `alpha` and `beta` from a public test seed and publishes
//! their powers in the two groups of BLS12-381. Phase 2 reads those powers, a label and the
//! released constraint system, draws `delta` from the label, and writes the Groth16 proving and
//! verification keys without ever knowing `tau`. Both phases are deterministic: the same inputs give
//! the same bytes.
//!
//! The seed is public. Anyone can rerun the setup and forge attestations under the keys: they are
//! development keys, for test networks only.

pub mod keys;
pub mod phase1;
pub mod phase2;
pub mod settings;

use sha2::{Digest, Sha256};

/// The SHA-256 digest of `bytes`, in lowercase hexadecimal.
pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A deterministic random number generator for one labelled draw: ChaCha20 seeded with the SHA-256
/// digest of the parts, each followed by a zero byte.
pub fn labelled_rng(parts: &[&[u8]]) -> rand_chacha::ChaCha20Rng {
    use rand_chacha::rand_core::SeedableRng;
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
        hasher.update([0u8]);
    }
    rand_chacha::ChaCha20Rng::from_seed(hasher.finalize().into())
}
