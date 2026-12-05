//! Signing with a key file, which only a test network allows.

use crate::documents::read_signing_key;
use crate::network::{payment_key_hash, Network};
use pallas_crypto::hash::Hasher;
use pallas_crypto::key::ed25519::SecretKey;

/// Refuses signing on mainnet. Called before anything is read or written, so that the refusal is
/// the first and only thing the command does with a signing key it must not use.
pub fn allowed(network: Network) -> Result<(), String> {
    if network.is_test() {
        Ok(())
    } else {
        Err("signing with a key file is accepted only on a test network, and the network is mainnet: sign the transaction with a wallet or an air-gapped signer"
            .to_string())
    }
}

/// The key of a signing key file, when it owns the address: its hash is the payment part.
pub fn key_for(text: &str, address: &[u8]) -> Result<SecretKey, String> {
    let key = read_signing_key(text)?;
    let hash = *Hasher::<224>::hash(key.public_key().as_ref());
    if payment_key_hash(address) != Some(hash) {
        return Err(
            "signing key: its hash is not the payment key of the funding address".to_string(),
        );
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_test_network_signs() {
        assert!(allowed(Network::Local).is_ok());
        assert!(allowed(Network::Preprod).is_ok());
        assert!(allowed(Network::Mainnet).unwrap_err().contains("mainnet"));
    }
}
