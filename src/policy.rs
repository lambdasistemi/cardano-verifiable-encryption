//! What the `policy-id` command does with bytes: install a recipient's key into the compiled
//! policy of the archive and name the result.
//!
//! The key is checked first, as `ByteFormat.decodePoint` checks it, before any file of the archive
//! is read. The application of the parameters is `recipient_policy`, the one function the
//! evaluation of the policy uses too, so the script this module hashes is the script that is
//! evaluated. The policy id is the Blake2b-224 hash of that script, with the language byte 3.

use crate::proving::{read_file, ProofRefusal, MAXIMUM_KEY_BYTES};
use crate::reference::jubjub::{decode_point, PointError};
use std::fmt;
use std::path::Path;
use verifiable_encryption_circuit::proof::verification_key_from_bytes;
use verifiable_encryption_onchain_evaluation::script::{from_blueprint, hex, recipient_policy};
use verifiable_encryption_onchain_evaluation::transaction::Script;

/// Where the compiled policy sits, relative to the directory of the program: the blueprint the
/// Aiken compiler wrote.
pub const COMPILED_POLICY: &str = "policy/recipient-policy.json";

/// The validator of the blueprint that is the recipient's policy.
const VALIDATOR: &str = "recipient_policy.recipient_policy.mint";

/// The most bytes read from the blueprint.
const MAXIMUM_BLUEPRINT_BYTES: usize = 1 << 20;

/// Why a key was not installed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The key file is not the bytes of a point of the prime-order subgroup.
    Key(PointError),
    /// A file of the archive is missing or unreadable.
    Archive(ProofRefusal),
    /// The compiled policy or the verification key is not what the archive should hold.
    Policy(String),
}

impl fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::Key(error) => write!(formatter, "recipient key: {error}"),
            Refusal::Archive(error) => write!(formatter, "{error}"),
            Refusal::Policy(message) => write!(formatter, "{message}"),
        }
    }
}

/// The policy of one key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Installed {
    /// The compiled code of the applied script, in hexadecimal: what a transaction carries.
    pub script: String,
    /// The policy id, 28 bytes in hexadecimal.
    pub policy_id: String,
}

/// Check a recipient key file's bytes: 64 bytes of a canonical point of the prime-order subgroup
/// that is not the identity. Nothing else is read before this succeeds.
pub fn check_key(key: &[u8]) -> Result<(), Refusal> {
    decode_point(key).map(|_| ()).map_err(Refusal::Key)
}

/// Apply the key and the verification key of the archive to the compiled policy of the archive.
/// A key that is not a point of the subgroup is refused before the archive is read.
pub fn install_key(directory: &Path, key: &[u8]) -> Result<Installed, Refusal> {
    check_key(key)?;
    let blueprint =
        read_file(directory, COMPILED_POLICY, MAXIMUM_BLUEPRINT_BYTES).map_err(Refusal::Archive)?;
    let verification_key = read_file(
        directory,
        crate::proving::VERIFICATION_KEY,
        MAXIMUM_KEY_BYTES,
    )
    .map_err(Refusal::Archive)?;
    let verification_key = verification_key_from_bytes(&verification_key)
        .map_err(|message| Refusal::Policy(format!("verification key: {message}")))?;
    let (compiled, _) = from_blueprint(&String::from_utf8_lossy(&blueprint), VALIDATOR)
        .map_err(|message| Refusal::Policy(format!("{COMPILED_POLICY}: {message}")))?;
    let script = recipient_policy(&compiled, &key[..32], &key[32..], &verification_key)
        .map_err(|message| Refusal::Policy(format!("the policy was not applied: {message}")))?;
    Ok(Installed {
        script: hex(&script.0),
        policy_id: hex(&script.hash()),
    })
}

/// The validator of the blueprint that refuses every spend: the script that locks the output the
/// policy is published in.
const REFUSING_VALIDATOR: &str = "always_refusing.always_refusing.spend";

/// The script that refuses every spend, from the compiled policy of the archive.
pub fn always_refusing(directory: &Path) -> Result<Script, Refusal> {
    let blueprint =
        read_file(directory, COMPILED_POLICY, MAXIMUM_BLUEPRINT_BYTES).map_err(Refusal::Archive)?;
    from_blueprint(&String::from_utf8_lossy(&blueprint), REFUSING_VALIDATOR)
        .map(|(script, _)| script)
        .map_err(|message| Refusal::Policy(format!("{COMPILED_POLICY}: {message}")))
}
