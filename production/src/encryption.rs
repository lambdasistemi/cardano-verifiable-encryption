//! The arithmetic of the released path: the draws, the key pair and the plaintext hash, over
//! canonical 32-byte big-endian words.
//!
//! The names follow `ByteFormat.lean`: `validScalar` for the range of a secret key, `pack` and
//! `encode` for the five fields, `witnessFrame` for the frame the hash absorbs.

use crate::source::{RandomnessError, Source};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ed_on_bls12_381::{EdwardsAffine, Fq, Fr};
use ark_ff::{BigInteger, PrimeField};
use verifiable_encryption_circuit::assign::{assign_honest, valid_scalar, AssignError};
use verifiable_encryption_circuit::circuit::{PublicInputs, Witness};
use verifiable_encryption_circuit::poseidon::{body_frame, pad_frame, sponge, witness_frame};
use verifiable_encryption_circuit::words::{field_from_word, field_to_word, integer_from_word};

/// A canonical 32-byte big-endian word.
pub type Word = [u8; 32];

/// The most bytes of a message.
pub const MAXIMUM_LENGTH: usize = 93;

/// The bytes of one slot of the packed message.
const SLOT_BYTES: usize = 31;

/// A value is redrawn at most this many times before the draw is refused.
const DRAWS: usize = 64;

/// Why a secret key does not make a public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyError {
    /// Not `1 ≤ secret < s`.
    InvalidSecret,
}

/// Why a salt and a message do not make a plaintext hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HashError {
    /// The message is longer than the format holds.
    TooLong { length: usize },
    /// The salt word is at or above the modulus.
    SaltNotBelowModulus,
}

fn bound_word(bytes: Vec<u8>) -> Word {
    bytes.try_into().expect("a bound is 32 bytes")
}

/// A fresh value below `bound` from draws cut to the bit length of the bound. A draw that is not
/// below the bound, or is zero when `nonzero`, is discarded, never reduced.
fn draw_below(bound: &Word, nonzero: bool, source: Source) -> Result<Word, RandomnessError> {
    let bits = bound
        .iter()
        .position(|byte| *byte != 0)
        .map_or(0, |at| 256 - at * 8 - bound[at].leading_zeros() as usize);
    for _ in 0..DRAWS {
        let mut draw = [0u8; 32];
        source(&mut draw)?;
        for bit in bits..256 {
            draw[31 - bit / 8] &= !(1u8 << (bit % 8));
        }
        if draw < *bound && !(nonzero && draw == [0u8; 32]) {
            return Ok(draw);
        }
    }
    Err(RandomnessError(format!(
        "no value below the bound in {DRAWS} draws"
    )))
}

/// A fresh secret key, `1 ≤ sk < s`.
pub fn draw_secret_key(source: Source) -> Result<Word, RandomnessError> {
    draw_below(&bound_word(Fr::MODULUS.to_bytes_be()), true, source)
}

/// A fresh salt, below the modulus.
pub fn draw_salt(source: Source) -> Result<Word, RandomnessError> {
    draw_below(&bound_word(Fq::MODULUS.to_bytes_be()), false, source)
}

/// The 64 bytes of `sk·G`, x then y.
pub fn public_key(secret: &Word) -> Result<[u8; 64], KeyError> {
    if !valid_scalar(&integer_from_word(secret)) {
        return Err(KeyError::InvalidSecret);
    }
    let point = (EdwardsAffine::generator() * Fr::from_be_bytes_mod_order(secret)).into_affine();
    let mut key = [0u8; 64];
    key[..32].copy_from_slice(&field_to_word(&point.x));
    key[32..].copy_from_slice(&field_to_word(&point.y));
    Ok(key)
}

/// The five fields of `pack`: the salt, the length and the message in three slots of 31 bytes,
/// padded with zeros.
fn pack(salt: Fq, message: &[u8]) -> [Fq; 5] {
    let mut padded = [0u8; MAXIMUM_LENGTH];
    padded[..message.len()].copy_from_slice(message);
    let slot = |index: usize| {
        Fq::from_be_bytes_mod_order(&padded[index * SLOT_BYTES..(index + 1) * SLOT_BYTES])
    };
    [
        salt,
        Fq::from(message.len() as u64),
        slot(0),
        slot(1),
        slot(2),
    ]
}

/// `Poseidon(hashFrame(encode(salt, bytes)))` as one canonical word.
pub fn plaintext_hash(salt: &Word, message: &[u8]) -> Result<Word, HashError> {
    if message.len() > MAXIMUM_LENGTH {
        return Err(HashError::TooLong {
            length: message.len(),
        });
    }
    let salt = field_from_word(salt).ok_or(HashError::SaltNotBelowModulus)?;
    Ok(field_to_word(&sponge(&witness_frame(&pack(salt, message)))))
}

/// The bytes of a point: x then y, two canonical words.
pub const POINT_BYTES: usize = 64;

/// The bytes of a ciphertext file: the ephemeral point, then the five body words.
pub const CIPHERTEXT_BYTES: usize = 224;

/// Why 64 bytes are not a point `decodePoint` accepts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PointError {
    Length { length: usize },
    NonCanonical { coordinate: &'static str },
    NotOnCurve,
    Identity,
    NotInSubgroup,
}

/// Why a message and a key do not make a ciphertext.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EncryptError {
    Key(PointError),
    Hash(HashError),
    InvalidScalar,
}

/// Everything the encryption of one message makes, for the sender and for the comparison with the
/// shared vectors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Encryption {
    pub fields: [Word; 5],
    pub plaintext_hash: Word,
    pub ephemeral: [u8; POINT_BYTES],
    pub shared: [u8; POINT_BYTES],
    pub pads: [Word; 5],
    pub body: [Word; 5],
    pub body_digest: Word,
    pub public_inputs: Vec<u8>,
    pub scalar: Word,
    /// What the proof is made from: the public inputs and the private witness.
    pub public: PublicInputs,
    pub witness: Witness,
}

/// Why a ciphertext, a secret key and a hash do not make a message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecryptError {
    SecretLength { length: usize },
    SecretNotScalar,
    CiphertextLength { length: usize },
    Ephemeral(PointError),
    BodyNotBelowModulus { index: usize },
    HashMismatch,
    Plaintext(PlaintextError),
}

/// Why five unmasked fields are not a message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlaintextError {
    LengthOverMaximum,
    SlotTooWide { slot: usize },
    NonZeroPadding,
}

/// `decodePoint`: 64 bytes, two canonical words, on the curve, not the identity, in the subgroup.
pub fn decode_point(bytes: &[u8]) -> Result<EdwardsAffine, PointError> {
    if bytes.len() != POINT_BYTES {
        return Err(PointError::Length {
            length: bytes.len(),
        });
    }
    let coordinate = |part: &[u8], name: &'static str| {
        let word: Word = part.try_into().expect("a coordinate is 32 bytes");
        field_from_word(&word).ok_or(PointError::NonCanonical { coordinate: name })
    };
    let point = EdwardsAffine::new_unchecked(
        coordinate(&bytes[..32], "x")?,
        coordinate(&bytes[32..], "y")?,
    );
    if !point.is_on_curve() {
        return Err(PointError::NotOnCurve);
    }
    if point.is_zero() {
        return Err(PointError::Identity);
    }
    if !point.is_in_correct_subgroup_assuming_on_curve() {
        return Err(PointError::NotInSubgroup);
    }
    Ok(point)
}

fn point_bytes(point: &EdwardsAffine) -> [u8; POINT_BYTES] {
    let mut bytes = [0u8; POINT_BYTES];
    bytes[..32].copy_from_slice(&field_to_word(&point.x));
    bytes[32..].copy_from_slice(&field_to_word(&point.y));
    bytes
}

/// A fresh ephemeral scalar, `1 ≤ e < s`: the range of a secret key.
pub fn draw_scalar(source: Source) -> Result<Word, RandomnessError> {
    draw_secret_key(source)
}

/// The encryption of `message` to `key` with the given scalar and salt: `Lean.encrypt` over the
/// five packed fields.
pub fn encrypt(
    key: &[u8],
    scalar: &Word,
    salt: &Word,
    message: &[u8],
) -> Result<Encryption, EncryptError> {
    let point = decode_point(key).map_err(EncryptError::Key)?;
    if message.len() > MAXIMUM_LENGTH {
        return Err(EncryptError::Hash(HashError::TooLong {
            length: message.len(),
        }));
    }
    let salt = field_from_word(salt).ok_or(EncryptError::Hash(HashError::SaltNotBelowModulus))?;
    let fields = pack(salt, message).map(|field| field_to_word(&field));
    let key: [u8; POINT_BYTES] = key.try_into().expect("a decoded key is 64 bytes");
    let assignment = assign_honest(&key, scalar, &fields).map_err(|error| match error {
        AssignError::InvalidScalar => EncryptError::InvalidScalar,
        other => unreachable!("the key and the fields were checked before: {other:?}"),
    })?;
    let shared = (point * Fr::from_be_bytes_mod_order(scalar)).into_affine();
    let ephemeral = assignment.public.ephemeral;
    Ok(Encryption {
        fields,
        plaintext_hash: field_to_word(&assignment.public.plaintext_hash),
        ephemeral: point_bytes(&EdwardsAffine::new_unchecked(ephemeral.0, ephemeral.1)),
        shared: point_bytes(&shared),
        pads: assignment.pads.map(|pad| field_to_word(&pad)),
        body: assignment.body.map(|word| field_to_word(&word)),
        body_digest: field_to_word(&assignment.public.body_digest),
        public_inputs: assignment.public.to_bytes(),
        scalar: *scalar,
        public: assignment.public,
        witness: assignment.witness,
    })
}

impl Encryption {
    /// The ciphertext file: the ephemeral point, then the body.
    pub fn ciphertext(&self) -> [u8; CIPHERTEXT_BYTES] {
        let mut file = [0u8; CIPHERTEXT_BYTES];
        file[..POINT_BYTES].copy_from_slice(&self.ephemeral);
        for (slot, word) in file[POINT_BYTES..].chunks_exact_mut(32).zip(&self.body) {
            slot.copy_from_slice(word);
        }
        file
    }
}

/// `decode` of the five unmasked fields: the length, the three slots and the padding. The salt is
/// a field element already.
fn decode_message(fields: &[Fq; 5]) -> Result<Vec<u8>, PlaintextError> {
    let [_, length, a, b, c] = fields.map(|field| field.into_bigint());
    if length > ark_ff::BigInt::<4>::from(MAXIMUM_LENGTH as u64) {
        return Err(PlaintextError::LengthOverMaximum);
    }
    let length = length.as_ref()[0] as usize;
    let mut padded = Vec::with_capacity(MAXIMUM_LENGTH);
    for (slot, value) in [a, b, c].into_iter().enumerate() {
        if value.num_bits() > 8 * SLOT_BYTES as u32 {
            return Err(PlaintextError::SlotTooWide { slot });
        }
        padded.extend_from_slice(&value.to_bytes_be()[32 - SLOT_BYTES..]);
    }
    if padded[length..].iter().any(|byte| *byte != 0) {
        return Err(PlaintextError::NonZeroPadding);
    }
    padded.truncate(length);
    Ok(padded)
}

/// The message of a ciphertext for a secret key and the caller's plaintext hash: the secret is a
/// scalar, the ephemeral point is checked before it is multiplied, every body word is canonical,
/// the hash of the unmasked fields is the caller's, and only then are the length and the padding
/// read.
pub fn decrypt(
    secret: &[u8],
    ciphertext: &[u8],
    plaintext_hash: &Word,
) -> Result<Vec<u8>, DecryptError> {
    let secret: Word = secret.try_into().map_err(|_| DecryptError::SecretLength {
        length: secret.len(),
    })?;
    if !valid_scalar(&integer_from_word(&secret)) {
        return Err(DecryptError::SecretNotScalar);
    }
    if ciphertext.len() != CIPHERTEXT_BYTES {
        return Err(DecryptError::CiphertextLength {
            length: ciphertext.len(),
        });
    }
    let ephemeral = decode_point(&ciphertext[..POINT_BYTES]).map_err(DecryptError::Ephemeral)?;
    let mut body = [Fq::from(0u64); 5];
    for (index, (slot, word)) in body
        .iter_mut()
        .zip(ciphertext[POINT_BYTES..].chunks_exact(32))
        .enumerate()
    {
        let word: Word = word.try_into().expect("a body word is 32 bytes");
        *slot = field_from_word(&word).ok_or(DecryptError::BodyNotBelowModulus { index })?;
    }
    let shared = (ephemeral * Fr::from_be_bytes_mod_order(&secret)).into_affine();
    let mut fields = body;
    for (index, field) in fields.iter_mut().enumerate() {
        *field -= sponge(&pad_frame(shared.y, ephemeral.y, index));
    }
    if field_to_word(&sponge(&witness_frame(&fields))) != *plaintext_hash {
        return Err(DecryptError::HashMismatch);
    }
    decode_message(&fields).map_err(DecryptError::Plaintext)
}

impl std::fmt::Display for PointError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PointError::Length { length } => write!(
                formatter,
                "wrong length, {length} bytes where a point has {POINT_BYTES}"
            ),
            PointError::NonCanonical { coordinate } => write!(
                formatter,
                "the {coordinate} coordinate is at or above the field modulus"
            ),
            PointError::NotOnCurve => formatter.write_str("not a point of the curve"),
            PointError::Identity => formatter.write_str("the identity is not a key"),
            PointError::NotInSubgroup => formatter.write_str("not in the prime-order subgroup"),
        }
    }
}

impl std::fmt::Display for DecryptError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DecryptError::SecretLength { length } => write!(
                formatter,
                "secret key file: wrong length, {length} bytes where a secret key has 32"
            ),
            DecryptError::SecretNotScalar => formatter
                .write_str("secret key file: not a scalar, it must satisfy 1 <= secret < the subgroup order"),
            DecryptError::CiphertextLength { length } => write!(
                formatter,
                "ciphertext file: wrong length, {length} bytes where a ciphertext has {CIPHERTEXT_BYTES}"
            ),
            DecryptError::Ephemeral(error) => {
                write!(formatter, "ciphertext file: ephemeral point: {error}")
            }
            DecryptError::BodyNotBelowModulus { index } => write!(
                formatter,
                "ciphertext file: body word {} is at or above the field modulus",
                index + 1
            ),
            DecryptError::HashMismatch => formatter.write_str(
                "the plaintext hash of the opened fields is not the given plaintext hash: wrong secret key, wrong plaintext hash or a damaged ciphertext",
            ),
            DecryptError::Plaintext(error) => write!(
                formatter,
                "the ciphertext does not open to a valid message: {error}"
            ),
        }
    }
}

impl std::fmt::Display for PlaintextError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PlaintextError::LengthOverMaximum => {
                write!(formatter, "the length is more than {MAXIMUM_LENGTH}")
            }
            PlaintextError::SlotTooWide { slot } => {
                write!(
                    formatter,
                    "message slot {} is wider than 31 bytes",
                    slot + 1
                )
            }
            PlaintextError::NonZeroPadding => {
                formatter.write_str("the bytes after the length are not zero")
            }
        }
    }
}

/// The digest of the five body words of a ciphertext, `Poseidon(bodyFrame(body))` as one canonical
/// word: the value the proof binds the body to. `None` when a word is not below the field modulus.
pub fn body_digest(body: &[Word; 5]) -> Option<Word> {
    let mut fields = [Fq::from(0u64); 5];
    for (field, word) in fields.iter_mut().zip(body) {
        *field = field_from_word(word)?;
    }
    Some(field_to_word(&sponge(&body_frame(&fields))))
}
