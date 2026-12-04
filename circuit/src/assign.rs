//! The witness assignment: from the bytes of a key, a scalar and five plaintext fields to the
//! private witness, the body and the four public inputs.

use crate::circuit::{PublicInputs, Witness, FIELDS};
use crate::poseidon::{body_frame, pad_frame, sponge, witness_frame};
use crate::words::{field_from_word, integer_from_word};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ed_on_bls12_381::{EdwardsAffine, Fq, Fr};
use ark_ff::{BigInt, BigInteger, PrimeField};

/// Why the bytes do not make an assignment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AssignError {
    /// A word of the key or a plaintext field is at or above the field modulus.
    NonCanonicalWord,
    /// The key is not a point of the prime-order subgroup, or is the identity.
    InvalidKey,
    /// The scalar is zero or at or above the subgroup order.
    InvalidScalar,
}

/// Everything the honest sender and the circuit tests compare with the committed vectors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assignment {
    pub public: PublicInputs,
    pub witness: Witness,
    pub body: [Fq; FIELDS],
    pub pads: [Fq; FIELDS],
}

/// Whether `1 ≤ scalar < s`.
pub fn valid_scalar(scalar: &BigInt<4>) -> bool {
    !scalar.is_zero() && *scalar < Fr::MODULUS
}

/// Assign the honest encryption of `plaintext` to the key `key` (x then y, 32 big-endian bytes
/// each) with the ephemeral scalar `scalar`.
pub fn assign_honest(
    key: &[u8; 64],
    scalar: &[u8; 32],
    plaintext: &[[u8; 32]; FIELDS],
) -> Result<Assignment, AssignError> {
    let scalar = integer_from_word(scalar);
    if !valid_scalar(&scalar) {
        return Err(AssignError::InvalidScalar);
    }
    assign_unchecked(key, scalar, plaintext)
}

/// The same assignment for any 256-bit scalar, valid or not, so that a
/// test can present the circuit with a scalar the sender's tool would never pick. The published
/// point is the scalar times the generator, reduced by the subgroup order as the circuit does.
pub fn assign_unchecked(
    key: &[u8; 64],
    scalar: BigInt<4>,
    plaintext: &[[u8; 32]; FIELDS],
) -> Result<Assignment, AssignError> {
    let word = |bytes: &[u8]| -> Result<Fq, AssignError> {
        let word: [u8; 32] = bytes.try_into().expect("a word has 32 bytes");
        field_from_word(&word).ok_or(AssignError::NonCanonicalWord)
    };
    let key_point = EdwardsAffine::new_unchecked(word(&key[..32])?, word(&key[32..])?);
    if !key_point.is_on_curve()
        || key_point.is_zero()
        || !key_point.is_in_correct_subgroup_assuming_on_curve()
    {
        return Err(AssignError::InvalidKey);
    }
    let mut fields = [Fq::from(0u64); FIELDS];
    for (field, bytes) in fields.iter_mut().zip(plaintext) {
        *field = field_from_word(bytes).ok_or(AssignError::NonCanonicalWord)?;
    }

    let reduced = Fr::from_be_bytes_mod_order(&scalar.to_bytes_be());
    let ephemeral = (EdwardsAffine::generator() * reduced).into_affine();
    let shared = (key_point * reduced).into_affine();
    let mut pads = [Fq::from(0u64); FIELDS];
    let mut body = [Fq::from(0u64); FIELDS];
    for i in 0..FIELDS {
        pads[i] = sponge(&pad_frame(shared.y, ephemeral.y, i));
        body[i] = fields[i] + pads[i];
    }
    Ok(Assignment {
        public: PublicInputs {
            key: (key_point.x, key_point.y),
            ephemeral: (ephemeral.x, ephemeral.y),
            body_digest: sponge(&body_frame(&body)),
            plaintext_hash: sponge(&witness_frame(&fields)),
        },
        witness: Witness {
            scalar,
            plaintext: fields,
        },
        body,
        pads,
    })
}
