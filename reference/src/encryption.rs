//! Encryption to a key, decryption, the digest, the plaintext hash, the token name and the four
//! equations of the circuit, evaluated (`Circuit.lean`).

use super::blake2b::blake2b_256;
use super::byte_format::{
    body_frame, decode, encode, name_preimage, pad_frame, witness_frame, DecodeError, EncodeError,
};
use super::field::{Field, U256};
use super::jubjub::{check_point, generator, multiply, valid_scalar, Point, PointError};
use super::poseidon::sponge;

/// The ephemeral point and the masked body: what the verifier and the key holder receive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ciphertext {
    pub ephemeral: Point,
    pub body: [Field; 5],
}

/// What the circuit makes public.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement {
    pub key: Point,
    pub ephemeral: Point,
    pub body_digest: Field,
    pub plaintext_hash: Field,
}

/// What the prover keeps private.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Witness {
    pub scalar: U256,
    pub plaintext: [Field; 5],
}

/// The four conjuncts of the circuit's relation, each evaluated on its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Equations {
    /// The ephemeral point is the generator multiplied by the scalar.
    pub ephemeral_binding: bool,
    /// The body is the plaintext masked with the pads of the scalar and the key.
    pub masking: bool,
    /// The body has the public digest.
    pub digest_binding: bool,
    /// The plaintext has the public hash.
    pub hash_binding: bool,
}

/// An honest encryption with every intermediate value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Encryption {
    pub recipient_key: Point,
    pub ephemeral_scalar: U256,
    pub salt: U256,
    pub source: Vec<u8>,
    /// `[salt, length, d1, d2, d3]`.
    pub packed: [Field; 5],
    pub ephemeral: Point,
    pub shared: Point,
    pub pads: [Field; 5],
    pub body: [Field; 5],
    pub body_digest: Field,
    pub plaintext_hash: Field,
    pub name_preimage: Vec<u8>,
    pub name: [u8; 32],
    pub statement: Statement,
    pub equations: Equations,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EncryptError {
    ScalarNotValid,
    /// The recipient key is not an accepted point.
    RecipientKey(PointError),
    Encode(EncodeError),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecryptError {
    ScalarNotValid,
    /// The ephemeral point is not an accepted point.
    Ephemeral(PointError),
    Decode(DecodeError),
}

/// The recovered salt and bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decrypted {
    pub salt: U256,
    pub bytes: Vec<u8>,
}

pub fn encrypt(
    recipient_key: &Point,
    ephemeral_scalar: &U256,
    salt: &U256,
    bytes: &[u8],
) -> Result<Encryption, EncryptError> {
    if !valid_scalar(ephemeral_scalar) {
        return Err(EncryptError::ScalarNotValid);
    }
    check_point(recipient_key).map_err(EncryptError::RecipientKey)?;
    let fields = encode(salt, bytes).map_err(EncryptError::Encode)?;
    let packed = fields.map(|n| Field::from_canonical(&n).expect("encode checks the bounds"));
    let ephemeral = multiply(ephemeral_scalar, &generator());
    let shared = multiply(ephemeral_scalar, recipient_key);
    let pads = pads(&shared, &ephemeral);
    let body = mask(&packed, &shared, &ephemeral);
    let body_digest = body_digest(&body);
    let plaintext_hash = plaintext_hash(&packed);
    let statement = Statement {
        key: *recipient_key,
        ephemeral,
        body_digest,
        plaintext_hash,
    };
    let witness = Witness {
        scalar: *ephemeral_scalar,
        plaintext: packed,
    };
    Ok(Encryption {
        recipient_key: *recipient_key,
        ephemeral_scalar: *ephemeral_scalar,
        salt: *salt,
        source: bytes.to_vec(),
        packed,
        ephemeral,
        shared,
        pads,
        body,
        body_digest,
        plaintext_hash,
        name_preimage: name_preimage(&ephemeral, &body_digest, &plaintext_hash),
        name: name(&ephemeral, &body_digest, &plaintext_hash),
        equations: circuit_equations(&statement, &witness, &body),
        statement,
    })
}

/// The five words the key holder gets by removing the pads, before any check.
pub fn unmask(secret: &U256, ciphertext: &Ciphertext) -> [Field; 5] {
    let shared = multiply(secret, &ciphertext.ephemeral);
    let pads = pads(&shared, &ciphertext.ephemeral);
    std::array::from_fn(|i| ciphertext.body[i].sub(&pads[i]))
}

/// Unmask and apply the checked decoding.
pub fn decrypt(secret: &U256, ciphertext: &Ciphertext) -> Result<Decrypted, DecryptError> {
    if !valid_scalar(secret) {
        return Err(DecryptError::ScalarNotValid);
    }
    check_point(&ciphertext.ephemeral).map_err(DecryptError::Ephemeral)?;
    let fields: Vec<U256> = unmask(secret, ciphertext)
        .iter()
        .map(Field::to_u256)
        .collect();
    let (salt, bytes) = decode(&fields).map_err(DecryptError::Decode)?;
    Ok(Decrypted { salt, bytes })
}

/// The pad for position `index`: the sponge of `[1, y(shared), y(ephemeral), index]`.
pub fn pad(shared: &Point, ephemeral: &Point, index: u64) -> Field {
    sponge(&pad_frame(&shared.y, &ephemeral.y, index)).expect("a pad frame is two canonical pairs")
}

fn pads(shared: &Point, ephemeral: &Point) -> [Field; 5] {
    std::array::from_fn(|i| pad(shared, ephemeral, i as u64))
}

pub fn mask(plaintext: &[Field; 5], shared: &Point, ephemeral: &Point) -> [Field; 5] {
    let pads = pads(shared, ephemeral);
    std::array::from_fn(|i| plaintext[i].add(&pads[i]))
}

pub fn body_digest(body: &[Field; 5]) -> Field {
    let words: Vec<U256> = body.iter().map(Field::to_u256).collect();
    let frame = body_frame(&words).expect("five canonical words");
    sponge(&frame).expect("a body frame is three canonical pairs")
}

pub fn plaintext_hash(plaintext: &[Field; 5]) -> Field {
    let words: Vec<U256> = plaintext.iter().map(Field::to_u256).collect();
    let frame = witness_frame(&words).expect("five canonical words");
    sponge(&frame).expect("a witness frame is three canonical pairs")
}

/// Blake2b-256 of the name preimage.
pub fn name(ephemeral: &Point, digest: &Field, hash: &Field) -> [u8; 32] {
    blake2b_256(&name_preimage(ephemeral, digest, hash))
}

/// Evaluate the four equations of `Circuit` for a statement, a witness and the body in hand.
pub fn circuit_equations(statement: &Statement, witness: &Witness, body: &[Field; 5]) -> Equations {
    let shared = multiply(&witness.scalar, &statement.key);
    Equations {
        ephemeral_binding: statement.ephemeral == multiply(&witness.scalar, &generator()),
        masking: *body == mask(&witness.plaintext, &shared, &statement.ephemeral),
        digest_binding: body_digest(body) == statement.body_digest,
        hash_binding: plaintext_hash(&witness.plaintext) == statement.plaintext_hash,
    }
}

const SCALAR_RULE: &str = "not a valid scalar, 0 < n < the subgroup order is required";

impl std::fmt::Display for EncryptError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EncryptError::ScalarNotValid => write!(formatter, "ephemeral scalar {SCALAR_RULE}"),
            EncryptError::RecipientKey(error) => write!(formatter, "recipient key: {error}"),
            EncryptError::Encode(error) => write!(formatter, "message: {error}"),
        }
    }
}

impl std::fmt::Display for DecryptError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DecryptError::ScalarNotValid => write!(formatter, "secret key {SCALAR_RULE}"),
            DecryptError::Ephemeral(error) => {
                write!(formatter, "ephemeral point of the ciphertext: {error}")
            }
            DecryptError::Decode(error) => write!(formatter, "unmasked fields: {error}"),
        }
    }
}
