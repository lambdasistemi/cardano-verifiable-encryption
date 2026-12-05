//! What `keygen` and `prepare-hash` do with files: the checks before any randomness is drawn,
//! the draw, the arithmetic and the all-or-none write.

use crate::encryption::{
    decode_point, decrypt as open, draw_salt, draw_scalar, draw_secret_key, encrypt,
    plaintext_hash, public_key, HashError, Word, CIPHERTEXT_BYTES, MAXIMUM_LENGTH, POINT_BYTES,
};
use crate::manifest::{check_proving_key, MANIFEST_PATH, MAXIMUM_MANIFEST_BYTES, PROVING_KEY_PATH};
use crate::output::{check_destinations, same_file, write_all_or_none, Destination};
use crate::record::{encode_salt_record, parse_salt_record, SALT_RECORD_BYTES};
use crate::source::{RandomnessError, Source};
use std::io::Read;
use std::path::Path;
use verifiable_encryption_circuit::proof::{
    proof_to_bytes, prove_with_seed, proving_key_from_bytes,
};
use verifiable_encryption_circuit::words::field_from_word;

/// The most bytes read from the proving key.
const MAXIMUM_KEY_BYTES: usize = 8 << 20;

/// Why a command refused or could not run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal(pub String);

impl std::fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

fn randomness(error: RandomnessError) -> Refusal {
    Refusal(format!("could not obtain randomness: {error}"))
}

fn written(error: crate::output::WriteError) -> Refusal {
    Refusal(error.to_string())
}

/// Write a fresh secret key and its public key, both or neither.
pub fn keygen(
    secret_key_file: &Path,
    public_key_file: &Path,
    source: Source,
) -> Result<(), Refusal> {
    if same_file(secret_key_file, public_key_file) {
        return Err(Refusal(format!(
            "{} and {} are the same file; the secret key and the public key need two files",
            secret_key_file.display(),
            public_key_file.display()
        )));
    }
    let secret = draw_secret_key(source).map_err(randomness)?;
    let public = public_key(&secret).expect("a drawn secret key is a valid scalar");
    write_all_or_none(&[
        Destination {
            path: secret_key_file,
            bytes: &secret,
            private: true,
        },
        Destination {
            path: public_key_file,
            bytes: &public,
            private: false,
        },
    ])
    .map_err(written)
}

/// The file, up to one byte more than `limit`: a longer file is refused for its length by the
/// caller, and an endless one is not read to its end.
fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>, Refusal> {
    let fail = |error: std::io::Error| Refusal(format!("cannot read {}: {error}", path.display()));
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(fail)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(fail)?;
    Ok(bytes)
}

/// Write the plaintext hash of a message under a fresh salt, and the private salt record, both or
/// neither.
pub fn prepare_hash(
    message_file: &Path,
    salt_record_file: &Path,
    plaintext_hash_file: &Path,
    source: Source,
) -> Result<(), Refusal> {
    let message = read_bounded(message_file, MAXIMUM_LENGTH)?;
    if message.len() > MAXIMUM_LENGTH {
        return Err(Refusal(format!(
            "message file: {} bytes or more where a message has at most {MAXIMUM_LENGTH}",
            message.len()
        )));
    }
    for output in [salt_record_file, plaintext_hash_file] {
        if same_file(output, message_file) {
            return Err(Refusal(format!(
                "{} is the message file; an output would overwrite it",
                output.display()
            )));
        }
    }
    let salt = draw_salt(source).map_err(randomness)?;
    let hash = plaintext_hash(&salt, &message).map_err(|error| match error {
        HashError::TooLong { length } => Refusal(format!(
            "message file: {length} bytes where a message has at most {MAXIMUM_LENGTH}"
        )),
        HashError::SaltNotBelowModulus => Refusal("the drawn salt is not below the modulus".into()),
    })?;
    write_all_or_none(&[
        Destination {
            path: salt_record_file,
            bytes: &encode_salt_record(&salt),
            private: true,
        },
        Destination {
            path: plaintext_hash_file,
            bytes: &hash,
            private: false,
        },
    ])
    .map_err(written)
}

/// The seven files of `encrypt-prove`, in the order of the command line.
pub struct EncryptProveFiles<'a> {
    pub recipient_key: &'a Path,
    pub message: &'a Path,
    pub salt_record: &'a Path,
    pub plaintext_hash: &'a Path,
    pub ciphertext: &'a Path,
    pub proof: &'a Path,
    pub public_inputs: &'a Path,
}

/// A plaintext hash file: one canonical word, `decodeField`.
fn read_plaintext_hash(path: &Path) -> Result<Word, Refusal> {
    let bytes = read_bounded(path, 32)?;
    let word: Word = bytes.as_slice().try_into().map_err(|_| {
        Refusal(format!(
            "plaintext hash file: wrong length, {} bytes where a hash has 32",
            bytes.len()
        ))
    })?;
    field_from_word(&word).ok_or_else(|| {
        Refusal("plaintext hash file: the word is at or above the field modulus".to_string())
    })?;
    Ok(word)
}

/// Encrypt a message to a key and prove the encryption, the three outputs all or none.
///
/// Every input is checked, and the hash of the original bytes under the record's salt is compared
/// with the hash file, before the proving key is read and before anything is drawn. The proving
/// key is used only when its checksum is the one the manifest in `archive` names. The ephemeral
/// scalar and then the proof randomness come from `source`, nothing else.
pub fn encrypt_prove(
    files: &EncryptProveFiles,
    archive: &Path,
    source: Source,
) -> Result<(), Refusal> {
    check_destinations(&[files.ciphertext, files.proof, files.public_inputs]).map_err(written)?;
    let key = read_bounded(files.recipient_key, POINT_BYTES)?;
    decode_point(&key)
        .map(drop)
        .map_err(|error| Refusal(format!("recipient key: {error}")))?;
    let message = read_bounded(files.message, MAXIMUM_LENGTH)?;
    if message.len() > MAXIMUM_LENGTH {
        return Err(Refusal(format!(
            "message file: {} bytes or more where a message has at most {MAXIMUM_LENGTH}",
            message.len()
        )));
    }
    let record = read_bounded(files.salt_record, SALT_RECORD_BYTES)?;
    let salt = parse_salt_record(&record)
        .map_err(|error| Refusal(format!("salt record file: {error}")))?;
    let published = read_plaintext_hash(files.plaintext_hash)?;
    let recomputed = plaintext_hash(&salt, &message)
        .map_err(|error| Refusal(format!("message file: {error:?}")))?;
    if recomputed != published {
        return Err(Refusal(
            "plaintext hash file: the hash does not match the message file and the salt record file"
                .to_string(),
        ));
    }

    let manifest = read_archive_file(&archive.join(MANIFEST_PATH), MAXIMUM_MANIFEST_BYTES)?;
    let proving_key = read_archive_file(&archive.join(PROVING_KEY_PATH), MAXIMUM_KEY_BYTES)?;
    check_proving_key(&manifest, &proving_key)
        .map_err(|reason| Refusal(format!("manifest {MANIFEST_PATH}: {reason}")))?;

    let scalar = draw_scalar(&mut *source).map_err(randomness)?;
    let mut seed = [0u8; 32];
    source(&mut seed).map_err(randomness)?;
    let encryption = encrypt(&key, &scalar, &salt, &message)
        .map_err(|error| Refusal(format!("encryption refused: {error:?}")))?;
    let proving_key = proving_key_from_bytes(&proving_key).map_err(Refusal)?;
    let proof = prove_with_seed(&proving_key, &encryption.public, &encryption.witness, seed)
        .map_err(|error| Refusal(format!("the proof was not made: {error:?}")))?;
    write_all_or_none(&[
        Destination {
            path: files.ciphertext,
            bytes: &encryption.ciphertext(),
            private: false,
        },
        Destination {
            path: files.proof,
            bytes: &proof_to_bytes(&proof),
            private: false,
        },
        Destination {
            path: files.public_inputs,
            bytes: &encryption.public_inputs,
            private: false,
        },
    ])
    .map_err(written)
}

/// Recover a message from a ciphertext, a secret key and the plaintext hash. The message file is
/// written only after every check has passed, and never over a file that exists.
pub fn decrypt(
    secret_key_file: &Path,
    ciphertext_file: &Path,
    plaintext_hash_file: &Path,
    message_file: &Path,
) -> Result<(), Refusal> {
    check_destinations(&[message_file]).map_err(written)?;
    let secret = read_bounded(secret_key_file, 32)?;
    let ciphertext = read_bounded(ciphertext_file, CIPHERTEXT_BYTES)?;
    let hash = read_plaintext_hash(plaintext_hash_file)?;
    let message = open(&secret, &ciphertext, &hash).map_err(|error| Refusal(error.to_string()))?;
    write_all_or_none(&[Destination {
        path: message_file,
        bytes: &message,
        private: false,
    }])
    .map_err(written)
}

/// A file of the archive, refused when it is longer than `limit`.
fn read_archive_file(path: &Path, limit: usize) -> Result<Vec<u8>, Refusal> {
    let bytes = read_bounded(path, limit)?;
    if bytes.len() > limit {
        return Err(Refusal(format!(
            "{}: more than {limit} bytes",
            path.display()
        )));
    }
    Ok(bytes)
}
