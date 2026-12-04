//! The key files, the manifest that names them and the notice.

use crate::sha256_hex;
use ark_bls12_381::Bls12_381;
use ark_groth16::{ProvingKey, VerifyingKey};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};

pub const PROVING_KEY_PATH: &str = "keys/proving-key.bin";
pub const VERIFICATION_KEY_PATH: &str = "keys/verification-key.bin";

pub fn proving_key_bytes(key: &ProvingKey<Bls12_381>) -> Vec<u8> {
    let mut bytes = Vec::new();
    key.serialize_compressed(&mut bytes).expect("a proving key");
    bytes
}

pub fn verification_key_bytes(key: &VerifyingKey<Bls12_381>) -> Vec<u8> {
    let mut bytes = Vec::new();
    key.serialize_compressed(&mut bytes)
        .expect("a verification key");
    bytes
}

pub fn read_proving_key(bytes: &[u8]) -> Result<ProvingKey<Bls12_381>, String> {
    ProvingKey::deserialize_compressed(bytes).map_err(|e| format!("proving key: {e}"))
}

pub fn read_verification_key(bytes: &[u8]) -> Result<VerifyingKey<Bls12_381>, String> {
    VerifyingKey::deserialize_compressed(bytes).map_err(|e| format!("verification key: {e}"))
}

/// What the committed manifest says: the checksum of phase 1, the identity of the constraint
/// system, and the path and checksum of each key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub notice: String,
    pub phase1_checksum: String,
    pub constraint_system: String,
    pub proving_key: (String, String),
    pub verification_key: (String, String),
}

impl Manifest {
    pub fn build(
        notice: &str,
        phase1_checksum: &str,
        constraint_system: &str,
        proving_key: &[u8],
        verification_key: &[u8],
    ) -> Manifest {
        Manifest {
            notice: notice.to_string(),
            phase1_checksum: phase1_checksum.to_string(),
            constraint_system: constraint_system.to_string(),
            proving_key: (PROVING_KEY_PATH.to_string(), sha256_hex(proving_key)),
            verification_key: (
                VERIFICATION_KEY_PATH.to_string(),
                sha256_hex(verification_key),
            ),
        }
    }

    pub fn to_text(&self) -> String {
        format!(
            "format 1\nnotice {}\nphase1-checksum {}\nconstraint-system {}\nproving-key {} {}\nverification-key {} {}\n",
            self.notice,
            self.phase1_checksum,
            self.constraint_system,
            self.proving_key.0,
            self.proving_key.1,
            self.verification_key.0,
            self.verification_key.1
        )
    }

    pub fn parse(text: &str) -> Result<Manifest, String> {
        let get = |name: &str| -> Result<&str, String> {
            text.lines()
                .find_map(|l| l.strip_prefix(name).and_then(|r| r.strip_prefix(' ')))
                .ok_or_else(|| format!("manifest: no {name}"))
        };
        let pair = |name: &str| -> Result<(String, String), String> {
            let (path, sum) = get(name)?
                .split_once(' ')
                .ok_or_else(|| format!("manifest: {name} needs a path and a checksum"))?;
            Ok((path.to_string(), sum.to_string()))
        };
        let manifest = Manifest {
            notice: get("notice")?.to_string(),
            phase1_checksum: get("phase1-checksum")?.to_string(),
            constraint_system: get("constraint-system")?.to_string(),
            proving_key: pair("proving-key")?,
            verification_key: pair("verification-key")?,
        };
        if manifest.to_text() != text {
            return Err("manifest: not in the canonical form".to_string());
        }
        Ok(manifest)
    }
}
