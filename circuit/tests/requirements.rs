//! The requirements beyond the Lean relation, exercised in the compiled circuit:
//! `1 ≤ e < s`, the ephemeral point is not the identity, exactly five canonical fields.

mod support;

use ark_ec::{AffineRepr, CurveGroup};
use ark_ed_on_bls12_381::{EdwardsAffine, Fq, Fr};
use ark_ff::{BigInt, BigInteger, PrimeField};
use support::{bytes, point, word};
use verifiable_encryption_circuit::assign::{assign_unchecked, valid_scalar};
use verifiable_encryption_circuit::circuit::{
    diagnose, released_constraint_count, released_satisfied, PublicInputs, Report, Witness, FIELDS,
};
use verifiable_encryption_circuit::words::integer_from_word;

fn honest_inputs() -> ([u8; 64], [[u8; 32]; FIELDS]) {
    let corpus = support::corpus();
    let honest = corpus.get("honest_example").unwrap();
    let key = bytes(
        honest
            .get("recipient_public_key")
            .unwrap()
            .get("bytes")
            .unwrap()
            .as_str()
            .unwrap(),
    )
    .try_into()
    .unwrap();
    let plaintext = honest
        .get("packed_fields")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|f| word(f.as_str().unwrap()))
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    (key, plaintext)
}

fn subgroup_order() -> BigInt<4> {
    let corpus = support::corpus();
    let hex = corpus
        .get("pinned")
        .unwrap()
        .get("parameters")
        .unwrap()
        .get("subgroup_order")
        .unwrap()
        .as_str()
        .unwrap();
    integer_from_word(&word(&format!("{hex:0>64}")))
}

fn plus(mut value: BigInt<4>, small: u64) -> BigInt<4> {
    value.add_with_carry(&BigInt::from(small));
    value
}

fn minus(mut value: BigInt<4>, small: u64) -> BigInt<4> {
    value.sub_with_borrow(&BigInt::from(small));
    value
}

/// Whether the released system holds and which groups hold, for this scalar.
fn outcome(scalar: BigInt<4>) -> (bool, Report, usize) {
    let (key, plaintext) = honest_inputs();
    let assignment = assign_unchecked(&key, scalar, &plaintext).expect("canonical words");
    let (released, count) =
        released_satisfied(&assignment.public, &assignment.witness).expect("built");
    let report =
        diagnose(&assignment.public, &assignment.witness, &assignment.body).expect("built");
    (released, report, count)
}

#[test]
fn the_scalar_bounds_agree_with_the_lean_predicate() {
    let s = subgroup_order();
    // `ByteFormat.validScalar` accepts 1 and s - 1 and refuses 0 and s.
    assert!(valid_scalar(&BigInt::from(1u64)));
    assert!(valid_scalar(&minus(s, 1)));
    assert!(!valid_scalar(&BigInt::from(0u64)));
    assert!(!valid_scalar(&s));
    assert!(!valid_scalar(&plus(s, 1)));
}

#[test]
fn the_circuit_accepts_one_and_the_largest_scalar() {
    let s = subgroup_order();
    for scalar in [BigInt::from(1u64), minus(s, 1)] {
        let (released, report, count) = outcome(scalar);
        assert!(released, "{scalar:?} satisfies the released system");
        assert!(report.requirements());
        assert!(count > 1000);
    }
}

#[test]
fn the_circuit_refuses_zero_the_order_and_above() {
    let s = subgroup_order();
    for scalar in [BigInt::from(0u64), s, plus(s, 1), plus(s, 12345)] {
        let (released, report, count) = outcome(scalar);
        assert!(count > 1000, "the system was built");
        assert!(report.scalar_bits, "{scalar:?} is made of bits");
        assert!(!report.scalar_range, "{scalar:?} fails 1 <= e < s");
        assert!(
            !released,
            "{scalar:?} leaves the released system unsatisfied"
        );
    }
}

#[test]
fn a_scalar_with_a_bit_above_the_252nd_is_refused_at_the_synthesis_itself() {
    let s = subgroup_order();
    let (key, plaintext) = honest_inputs();
    let honest = assign_unchecked(&key, BigInt::from(5u64), &plaintext).unwrap();
    // Directly in the witness the released system reads, not through the assignment function.
    for scalar in [
        BigInt::new([5, 0, 0, 1 << 60]),
        BigInt::new([5, 0, 0, 1 << 63]),
        BigInt::new([u64::MAX; 4]),
        plus(s, 1 << 60),
    ] {
        let witness = Witness {
            scalar,
            ..honest.witness.clone()
        };
        let (released, count) = released_satisfied(&honest.public, &witness).unwrap();
        assert!(count > 1000, "the system was built");
        assert!(!released, "{scalar:?} does not read as the valid scalar 5");
        let report = diagnose(&honest.public, &witness, &honest.body).unwrap();
        assert!(report.scalar_bits);
        assert!(!report.scalar_range, "{scalar:?} fails 1 <= e < s");
    }
    // The valid scalar 5 with the same public values holds.
    assert!(
        released_satisfied(&honest.public, &honest.witness)
            .unwrap()
            .0
    );
}

#[test]
fn the_circuit_accepts_the_generator_for_one_and_refuses_the_identity() {
    let generator = EdwardsAffine::generator();
    let (key, plaintext) = honest_inputs();
    let honest = assign_unchecked(&key, BigInt::from(1u64), &plaintext).unwrap();
    assert_eq!(honest.public.ephemeral, (generator.x, generator.y));
    let (released, _) = released_satisfied(&honest.public, &honest.witness).unwrap();
    assert!(released);

    // The identity (0, 1) as the published point, with the honest scalar and body: the
    // requirement fails alongside the binding to e·G.
    let identity = PublicInputs {
        ephemeral: (Fq::from(0u64), Fq::from(1u64)),
        ..honest.public.clone()
    };
    let report = diagnose(&identity, &honest.witness, &honest.body).unwrap();
    assert!(!report.not_identity, "the identity is refused");
    assert!(report.scalar_range, "the scalar itself is in range");
    assert!(!released_satisfied(&identity, &honest.witness).unwrap().0);
}

#[test]
fn the_identity_is_the_point_of_scalar_zero() {
    // With e = 0 the published point e·G is the identity, which no accepted scalar gives.
    let (key, plaintext) = honest_inputs();
    let zero = assign_unchecked(&key, BigInt::from(0u64), &plaintext).unwrap();
    assert_eq!(zero.public.ephemeral, (Fq::from(0u64), Fq::from(1u64)));
    // s·G by integer multiplication is the identity too: the order of the generator is s.
    let order_times_g = EdwardsAffine::generator()
        .mul_bigint(Fr::MODULUS)
        .into_affine();
    assert!(order_times_g.is_zero());
}

#[test]
fn the_circuit_has_one_fixed_shape_of_five_fields_and_six_public_inputs() {
    let count = released_constraint_count().expect("the blank system is built");
    let (key, plaintext) = honest_inputs();
    let honest = assign_unchecked(&key, BigInt::from(7u64), &plaintext).unwrap();
    let (_, with_values) = released_satisfied(&honest.public, &honest.witness).unwrap();
    assert_eq!(
        count, with_values,
        "the blank system and the filled one are one system"
    );
    assert_eq!(honest.public.to_field_elements().len(), 6);
    assert_eq!(honest.witness.plaintext.len(), FIELDS);
    assert_eq!(FIELDS, 5);
}

#[test]
fn the_corpus_key_is_the_published_key_in_every_case() {
    // The requirement checks are about the scalar and the point, never about the key: the circuit
    // takes the installed key as given.
    let corpus = support::corpus();
    let honest = corpus.get("honest_example").unwrap();
    let key = point(honest.get("recipient_public_key").unwrap());
    let (bytes_key, plaintext) = honest_inputs();
    let a = assign_unchecked(&bytes_key, BigInt::from(5u64), &plaintext).unwrap();
    assert_eq!(a.public.key, key);
}
