//! What `keygen` and `prepare-hash` do with files: the checks before any randomness is drawn,
//! the draw, the arithmetic and the all-or-none write.

use crate::encryption::{
    draw_salt, draw_secret_key, plaintext_hash, public_key, HashError, MAXIMUM_LENGTH,
};
use crate::output::{same_file, write_all_or_none, Destination};
use crate::record::encode_salt_record;
use crate::source::{RandomnessError, Source};
use std::io::Read;
use std::path::Path;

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

/// The message file, up to one byte more than the format can hold: a longer file is refused for
/// its length, and an endless one is not read to its end.
fn read_message(path: &Path) -> Result<Vec<u8>, Refusal> {
    let fail = |error: std::io::Error| Refusal(format!("cannot read {}: {error}", path.display()));
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(fail)?
        .take(MAXIMUM_LENGTH as u64 + 1)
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
    let message = read_message(message_file)?;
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
