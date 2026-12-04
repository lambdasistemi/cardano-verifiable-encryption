//! What the `reference encrypt`, `reference decrypt` and `format` commands do with bytes. The
//! commands call the reference arithmetic and byte format and nothing else; the program reads and
//! writes the files.
//!
//! File layouts, as `docs/project/byte-format.md` states them: a recipient key is the 64 bytes of
//! a point, a secret key is a scalar as 32 big-endian bytes, a ciphertext is the 64 bytes of the
//! ephemeral point followed by the 160 bytes of the body, and a message is its own bytes.

use crate::reference::byte_format::{
    bytes_given, decode_body, encode_words, BodyError, MAXIMUM_LENGTH,
};
use crate::reference::encryption::{decrypt, encrypt, Ciphertext, DecryptError, EncryptError};
use crate::reference::field::{modulus, subgroup_order, U256};
use crate::reference::jubjub::{decode_point, encode_point, PointError};
use std::fmt;
use std::io::Read;

/// The byte-format specification, as the site renders it and the archive ships it.
pub const FORMAT: &str = include_str!("../docs/project/byte-format.md");

/// The bytes of a secret key file: the scalar, big-endian.
pub const SECRET_KEY_BYTES: usize = 32;

/// The bytes of a ciphertext file: the ephemeral point, then the body.
pub const CIPHERTEXT_BYTES: usize = 224;

/// The bytes of a recipient key file, and of the ephemeral point at the start of a ciphertext file.
pub const POINT_BYTES: usize = 64;

/// The most bytes of a message file.
pub const MESSAGE_BYTES: usize = MAXIMUM_LENGTH;

/// A value is redrawn at most this many times before the draw is refused.
const DRAWS: usize = 64;

/// The operating system's random source.
const RANDOM_DEVICE: &str = "/dev/urandom";

/// The operating system could not give a fresh value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RandomnessError(pub String);

impl fmt::Display for RandomnessError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Fills 32 bytes with fresh random bytes.
pub type Source<'a> = &'a mut dyn FnMut(&mut [u8; 32]) -> Result<(), RandomnessError>;

/// Why a command refused its input or could not run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    SecretKeyLength { length: usize },
    RecipientKey(PointError),
    Ephemeral(PointError),
    Body(BodyError),
    Encrypt(EncryptError),
    Decrypt(DecryptError),
    Randomness(RandomnessError),
}

impl fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::SecretKeyLength { length } => write!(
                formatter,
                "secret key file: wrong length, {} where a secret key has {SECRET_KEY_BYTES}",
                bytes_given(*length, SECRET_KEY_BYTES)
            ),
            Refusal::RecipientKey(error) => write!(formatter, "recipient key: {error}"),
            Refusal::Ephemeral(error) => {
                write!(formatter, "ephemeral point of the ciphertext: {error}")
            }
            Refusal::Body(error) => write!(formatter, "ciphertext body: {error}"),
            Refusal::Encrypt(error) => error.fmt(formatter),
            Refusal::Decrypt(error) => error.fmt(formatter),
            Refusal::Randomness(error) => {
                write!(formatter, "could not obtain randomness: {error}")
            }
        }
    }
}

/// Fresh bytes from the operating system.
pub fn operating_system(bytes: &mut [u8; 32]) -> Result<(), RandomnessError> {
    let mut device = std::fs::File::open(RANDOM_DEVICE)
        .map_err(|error| RandomnessError(format!("cannot open {RANDOM_DEVICE}: {error}")))?;
    device
        .read_exact(bytes)
        .map_err(|error| RandomnessError(format!("cannot read {RANDOM_DEVICE}: {error}")))
}

/// A fresh value below `bound`, from draws cut to the bit length of the bound. A draw that is not
/// below the bound, or is zero when `nonzero`, is discarded.
fn draw_below(bound: &U256, nonzero: bool, source: Source) -> Result<U256, RandomnessError> {
    for _ in 0..DRAWS {
        let mut bytes = [0u8; 32];
        source(&mut bytes)?;
        for bit in bound.bit_length()..256 {
            bytes[31 - bit / 8] &= !(1u8 << (bit % 8));
        }
        let value = U256::from_be_bytes(&bytes);
        if value < *bound && !(nonzero && value == U256::ZERO) {
            return Ok(value);
        }
    }
    Err(RandomnessError(format!(
        "no value below the bound in {DRAWS} draws"
    )))
}

/// A fresh salt, below the modulus.
pub fn draw_salt(source: Source) -> Result<U256, RandomnessError> {
    draw_below(&modulus(), false, source)
}

/// A fresh ephemeral scalar, `0 < e < subgroup order`.
pub fn draw_scalar(source: Source) -> Result<U256, RandomnessError> {
    draw_below(&subgroup_order(), true, source)
}

/// The ciphertext file for a message and a recipient key file.
pub fn encrypt_file(
    recipient_key: &[u8],
    message: &[u8],
    source: Source,
) -> Result<Vec<u8>, Refusal> {
    let key = decode_point(recipient_key).map_err(Refusal::RecipientKey)?;
    let salt = draw_salt(&mut *source).map_err(Refusal::Randomness)?;
    let scalar = draw_scalar(source).map_err(Refusal::Randomness)?;
    let encryption = encrypt(&key, &scalar, &salt, message).map_err(Refusal::Encrypt)?;
    Ok([
        encode_point(&encryption.ephemeral).to_vec(),
        encode_words(&encryption.body),
    ]
    .concat())
}

/// The message in a ciphertext file, for the secret key file.
pub fn decrypt_file(secret_key: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, Refusal> {
    let secret: [u8; SECRET_KEY_BYTES] =
        secret_key
            .try_into()
            .map_err(|_| Refusal::SecretKeyLength {
                length: secret_key.len(),
            })?;
    let (point, body) = ciphertext.split_at(ciphertext.len().min(POINT_BYTES));
    let ephemeral = decode_point(point).map_err(Refusal::Ephemeral)?;
    let body = decode_body(body).map_err(Refusal::Body)?;
    let opened = decrypt(
        &U256::from_be_bytes(&secret),
        &Ciphertext { ephemeral, body },
    )
    .map_err(Refusal::Decrypt)?;
    Ok(opened.bytes)
}
