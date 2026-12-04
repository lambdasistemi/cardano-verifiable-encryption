//! The constraint system of `Circuit` (`lean/VerifiableEncryption/Circuit.lean`).
//!
//! One function, [`synthesize`], builds every constraint. The released system uses it with the
//! body derived inside the proof; the diagnostic system uses the same function with the body
//! allocated explicitly and evaluates each of the four named groups on its own.
//!
//! The groups, in the order of the Lean conjuncts:
//!
//! 1. the ephemeral binding: the public point is `e·G`;
//! 2. the masking: the body is the plaintext plus the pads of `e·pk` and the ephemeral point;
//! 3. the digest binding: the Poseidon digest of the body is the public digest;
//! 4. the hash binding: the Poseidon hash of the plaintext is the public hash.
//!
//! Three more ranges of constraints hold the requirements beyond the relation, each on its own: the
//! bits of `e` are bits, `1 ≤ e < s`, and the ephemeral point is not the identity.

use crate::poseidon::{body_frame_var, pad_frame_var, sponge_var, witness_frame_var};
use crate::words::{field_from_word, field_to_word};
use ark_ec::{AdditiveGroup, AffineRepr};
use ark_ed_on_bls12_381::constraints::{EdwardsVar, FqVar};
use ark_ed_on_bls12_381::{EdwardsAffine, EdwardsProjective, Fq, Fr};
use ark_ff::{BigInt, BigInteger, PrimeField, Zero};
use ark_r1cs_std::prelude::*;
use ark_relations::r1cs::{
    ConstraintSynthesizer, ConstraintSystem, ConstraintSystemRef, OptimizationGoal, SynthesisError,
};
use std::ops::Range;

/// The scalar field of Jubjub has 252 bits: the multiplications read this many bits of the scalar.
pub const SCALAR_BITS: usize = 252;

/// The witness scalar is a 256-bit integer and every one of its bits is allocated, so a scalar
/// with a bit above the 252nd is refused by the range constraint and never read as a smaller one.
pub const WITNESS_BITS: usize = 256;

/// The plaintext and the body have five fields.
pub const FIELDS: usize = 5;

/// The public inputs of `ByteFormat.publicInputs`: the policy key, the ephemeral point, the body
/// digest and the plaintext hash, each point as affine `(x, y)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicInputs {
    pub key: (Fq, Fq),
    pub ephemeral: (Fq, Fq),
    pub body_digest: Fq,
    pub plaintext_hash: Fq,
}

/// Why six words are not public inputs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicInputsError {
    /// The bytes are not 192, six words of 32.
    Length { length: usize },
    /// The word at this index (from zero) is at or above the field modulus.
    NonCanonical { index: usize },
}

/// Six 32-byte big-endian words.
pub const PUBLIC_INPUTS_BYTES: usize = 192;

impl PublicInputs {
    /// The six field words, in the order of `ByteFormat.publicInputs`.
    pub fn to_field_elements(&self) -> Vec<Fq> {
        vec![
            self.key.0,
            self.key.1,
            self.ephemeral.0,
            self.ephemeral.1,
            self.body_digest,
            self.plaintext_hash,
        ]
    }

    /// The 192 bytes of the six words, each canonical and 32 bytes big-endian: the file the
    /// verifier is given.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.to_field_elements()
            .iter()
            .flat_map(field_to_word)
            .collect()
    }

    /// The public inputs of a file, refusing a wrong length and any word at or above the modulus.
    pub fn from_bytes(bytes: &[u8]) -> Result<PublicInputs, PublicInputsError> {
        if bytes.len() != PUBLIC_INPUTS_BYTES {
            return Err(PublicInputsError::Length {
                length: bytes.len(),
            });
        }
        let mut words = [Fq::from(0u64); 6];
        for (index, chunk) in bytes.chunks_exact(32).enumerate() {
            let word: [u8; 32] = chunk.try_into().expect("32 bytes");
            words[index] =
                field_from_word(&word).ok_or(PublicInputsError::NonCanonical { index })?;
        }
        Ok(PublicInputs {
            key: (words[0], words[1]),
            ephemeral: (words[2], words[3]),
            body_digest: words[4],
            plaintext_hash: words[5],
        })
    }
}

/// What the prover keeps private: the ephemeral scalar as an integer and the five plaintext
/// fields `[salt, length, a, b, c]`. The scalar is not reduced: the circuit itself requires
/// `1 ≤ e < s`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Witness {
    pub scalar: BigInt<4>,
    pub plaintext: [Fq; FIELDS],
}

/// The range of constraint indexes of each group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Groups {
    /// The bits of the ephemeral scalar are bits.
    pub scalar_bits: Range<usize>,
    /// `1 ≤ e < s`.
    pub scalar_range: Range<usize>,
    /// The published point is not the identity.
    pub not_identity: Range<usize>,
    pub ephemeral_binding: Range<usize>,
    pub masking: Range<usize>,
    pub digest_binding: Range<usize>,
    pub hash_binding: Range<usize>,
}

/// Where the body comes from.
#[derive(Clone, Copy, Debug)]
pub enum BodyMode<'a> {
    /// The body is the plaintext plus the pads, an expression and not a variable.
    Derived,
    /// The body is a witness of its own, tied to the plaintext plus the pads by constraints of the
    /// masking group. `None` while the system is built without values.
    Explicit(Option<&'a [Fq; FIELDS]>),
}

fn missing<T>(value: Option<T>) -> Result<T, SynthesisError> {
    value.ok_or(SynthesisError::AssignmentMissing)
}

/// The integer `s - 1`, the largest accepted scalar.
fn largest_scalar() -> BigInt<4> {
    let mut value = Fr::MODULUS;
    value.sub_with_borrow(&BigInt::from(1u64));
    value
}

/// Build the constraints of the circuit into `cs`.
pub fn synthesize(
    cs: ConstraintSystemRef<Fq>,
    public: Option<&PublicInputs>,
    witness: Option<&Witness>,
    body_mode: BodyMode<'_>,
) -> Result<Groups, SynthesisError> {
    let input = |value: Option<Fq>| FqVar::new_input(cs.clone(), || missing(value));
    let key_x = input(public.map(|p| p.key.0))?;
    let key_y = input(public.map(|p| p.key.1))?;
    let ephemeral_x = input(public.map(|p| p.ephemeral.0))?;
    let ephemeral_y = input(public.map(|p| p.ephemeral.1))?;
    let digest = input(public.map(|p| p.body_digest))?;
    let hash = input(public.map(|p| p.plaintext_hash))?;

    // The requirements beyond the relation.
    let bits_start = cs.num_constraints();
    let bits = (0..WITNESS_BITS)
        .map(|i| Boolean::new_witness(cs.clone(), || missing(witness.map(|w| w.scalar.get_bit(i)))))
        .collect::<Result<Vec<_>, _>>()?;
    let plaintext = {
        let mut fields = Vec::with_capacity(FIELDS);
        for i in 0..FIELDS {
            fields.push(FqVar::new_witness(cs.clone(), || {
                missing(witness.map(|w| w.plaintext[i]))
            })?);
        }
        <[FqVar; FIELDS]>::try_from(fields).expect("five fields")
    };
    let scalar_bits = bits_start..cs.num_constraints();
    let range_start = cs.num_constraints();
    Boolean::enforce_smaller_or_equal_than_le(&bits, largest_scalar())?;
    Boolean::kary_or(&bits)?.enforce_equal(&Boolean::TRUE)?;
    let scalar_range = range_start..cs.num_constraints();
    let identity_start = cs.num_constraints();
    let is_identity = ephemeral_x.is_zero()? & (&ephemeral_y - Fq::from(1u64)).is_zero()?;
    is_identity.enforce_equal(&Boolean::FALSE)?;
    let not_identity = identity_start..cs.num_constraints();

    // First group: the public point is e·G, by additions of the constant multiples 2^i·G.
    let ephemeral_start = cs.num_constraints();
    let mut multiple: EdwardsProjective = EdwardsAffine::generator().into_group();
    let mut multiples = Vec::with_capacity(SCALAR_BITS);
    for _ in 0..SCALAR_BITS {
        multiples.push(multiple);
        multiple.double_in_place();
    }
    let mut from_scalar = EdwardsVar::zero();
    from_scalar.precomputed_base_scalar_mul_le(bits.iter().zip(multiples.iter()))?;
    let published = EdwardsVar::new(ephemeral_x.clone(), ephemeral_y.clone());
    from_scalar.enforce_equal(&published)?;
    let ephemeral_binding = ephemeral_start..cs.num_constraints();

    // Second group: the body is the plaintext plus the pads of e·pk and E, for i from zero.
    let masking_start = cs.num_constraints();
    let key = EdwardsVar::new(key_x, key_y);
    let shared = key.scalar_mul_le(bits[..SCALAR_BITS].iter())?;
    let mut derived = Vec::with_capacity(FIELDS);
    for (i, field) in plaintext.iter().enumerate() {
        let pad = sponge_var(cs.clone(), &pad_frame_var(&shared.y, &ephemeral_y, i))?;
        derived.push(field + pad);
    }
    let body: [FqVar; FIELDS] = match body_mode {
        BodyMode::Derived => <[FqVar; FIELDS]>::try_from(derived).expect("five fields"),
        BodyMode::Explicit(values) => {
            let mut allocated = Vec::with_capacity(FIELDS);
            for (i, expected) in derived.iter().enumerate() {
                let variable =
                    FqVar::new_witness(cs.clone(), || missing(values.map(|body| body[i])))?;
                variable.enforce_equal(expected)?;
                allocated.push(variable);
            }
            <[FqVar; FIELDS]>::try_from(allocated).expect("five fields")
        }
    };
    let masking = masking_start..cs.num_constraints();

    // Third group: the digest of the body.
    let digest_start = cs.num_constraints();
    sponge_var(cs.clone(), &body_frame_var(&body))?.enforce_equal(&digest)?;
    let digest_binding = digest_start..cs.num_constraints();

    // Fourth group: the hash of the plaintext.
    let hash_start = cs.num_constraints();
    sponge_var(cs.clone(), &witness_frame_var(&plaintext))?.enforce_equal(&hash)?;
    let hash_binding = hash_start..cs.num_constraints();

    Ok(Groups {
        scalar_bits,
        scalar_range,
        not_identity,
        ephemeral_binding,
        masking,
        digest_binding,
        hash_binding,
    })
}

/// The released circuit: the system the setup, the prover and the verifier share. Without values
/// it is the blank system the setup consumes.
#[derive(Clone, Debug, Default)]
pub struct Released {
    pub public: Option<PublicInputs>,
    pub witness: Option<Witness>,
}

impl ConstraintSynthesizer<Fq> for Released {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fq>) -> Result<(), SynthesisError> {
        synthesize(
            cs,
            self.public.as_ref(),
            self.witness.as_ref(),
            BodyMode::Derived,
        )
        .map(|_| ())
    }
}

/// Whether the released system holds for these assignments, with how many constraints it has.
/// The system is built and every constraint, with its eliminated expressions, is evaluated.
pub fn released_satisfied(
    public: &PublicInputs,
    witness: &Witness,
) -> Result<(bool, usize), SynthesisError> {
    let cs = ConstraintSystem::<Fq>::new_ref();
    synthesize(cs.clone(), Some(public), Some(witness), BodyMode::Derived)?;
    let count = cs.num_constraints();
    cs.finalize();
    Ok((cs.is_satisfied()?, count))
}

/// The constraint count of the released system, built without values.
pub fn released_constraint_count() -> Result<usize, SynthesisError> {
    let cs = ConstraintSystem::<Fq>::new_ref();
    cs.set_mode(ark_relations::r1cs::SynthesisMode::Setup);
    synthesize(cs.clone(), None, None, BodyMode::Derived)?;
    cs.finalize();
    Ok(cs.num_constraints())
}

/// Which groups hold in the diagnostic system.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub scalar_bits: bool,
    pub scalar_range: bool,
    pub not_identity: bool,
    pub ephemeral_binding: bool,
    pub masking: bool,
    pub digest_binding: bool,
    pub hash_binding: bool,
    /// How many constraints were built and evaluated.
    pub constraints: usize,
}

impl Report {
    /// Whether every requirement beyond the relation holds.
    pub fn requirements(&self) -> bool {
        self.scalar_bits && self.scalar_range && self.not_identity
    }
}

/// Build the diagnostic system, with the body allocated explicitly and every expression kept as
/// the gadgets wrote it, and evaluate each group's constraints on its own.
pub fn diagnose(
    public: &PublicInputs,
    witness: &Witness,
    body: &[Fq; FIELDS],
) -> Result<Report, SynthesisError> {
    let cs = ConstraintSystem::<Fq>::new_ref();
    cs.set_optimization_goal(OptimizationGoal::None);
    let groups = synthesize(
        cs.clone(),
        Some(public),
        Some(witness),
        BodyMode::Explicit(Some(body)),
    )?;
    cs.finalize();
    let matrices = cs.to_matrices().ok_or(SynthesisError::AssignmentMissing)?;
    let assignment: Vec<Fq> = {
        let system = cs.borrow().ok_or(SynthesisError::AssignmentMissing)?;
        system
            .instance_assignment
            .iter()
            .chain(system.witness_assignment.iter())
            .copied()
            .collect()
    };
    let row = |matrix: &[Vec<(Fq, usize)>], index: usize| -> Fq {
        matrix[index]
            .iter()
            .fold(Fq::zero(), |sum, (coefficient, column)| {
                sum + *coefficient * assignment[*column]
            })
    };
    let holds = |range: &Range<usize>| -> bool {
        range
            .clone()
            .all(|i| row(&matrices.a, i) * row(&matrices.b, i) == row(&matrices.c, i))
    };
    Ok(Report {
        scalar_bits: holds(&groups.scalar_bits),
        scalar_range: holds(&groups.scalar_range),
        not_identity: holds(&groups.not_identity),
        ephemeral_binding: holds(&groups.ephemeral_binding),
        masking: holds(&groups.masking),
        digest_binding: holds(&groups.digest_binding),
        hash_binding: holds(&groups.hash_binding),
        constraints: matrices.num_constraints,
    })
}

/// The public inputs as the released constraint system receives them: the instance assignment
/// after synthesis, without the constant one the system keeps first. The verifier is given these
/// values in this order.
pub fn released_instance(
    public: &PublicInputs,
    witness: &Witness,
) -> Result<Vec<Fq>, SynthesisError> {
    let cs = ConstraintSystem::<Fq>::new_ref();
    synthesize(cs.clone(), Some(public), Some(witness), BodyMode::Derived)?;
    let system = cs.borrow().ok_or(SynthesisError::AssignmentMissing)?;
    Ok(system.instance_assignment[1..].to_vec())
}
