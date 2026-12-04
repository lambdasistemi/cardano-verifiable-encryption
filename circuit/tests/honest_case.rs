//! `encrypt_satisfies_circuit`: the circuit's honest assignment equals the committed honest
//! example value for value, and the released constraint system holds for it.

mod support;

use ark_ff::BigInteger;
use support::{bytes, field, point, word};
use verifiable_encryption_circuit::assign::{assign_honest, AssignError, Assignment};
use verifiable_encryption_circuit::circuit::{
    diagnose, released_instance, released_satisfied, FIELDS,
};
use verifiable_encryption_circuit::words::field_to_word;

fn honest_assignment() -> Assignment {
    let corpus = support::corpus();
    let honest = corpus.get("honest_example").unwrap();
    let key: [u8; 64] = bytes(
        honest
            .get("recipient_public_key")
            .unwrap()
            .get("bytes")
            .unwrap()
            .as_str()
            .unwrap(),
    )
    .try_into()
    .expect("two words");
    let scalar = word(honest.get("ephemeral_scalar").unwrap().as_str().unwrap());
    let plaintext: Vec<[u8; 32]> = honest
        .get("packed_fields")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|f| word(f.as_str().unwrap()))
        .collect();
    assign_honest(&key, &scalar, &plaintext.try_into().unwrap()).expect("the honest example")
}

#[test]
fn the_honest_assignment_equals_the_corpus_value_for_value() {
    let corpus = support::corpus();
    let honest = corpus.get("honest_example").unwrap();
    let assignment = honest_assignment();

    assert_eq!(
        assignment.public.key,
        point(honest.get("recipient_public_key").unwrap())
    );
    assert_eq!(
        assignment.public.ephemeral,
        point(honest.get("ephemeral_point").unwrap())
    );
    assert_eq!(
        assignment.public.body_digest,
        field(honest.get("body_digest").unwrap().as_str().unwrap())
    );
    assert_eq!(
        assignment.public.plaintext_hash,
        field(honest.get("plaintext_hash").unwrap().as_str().unwrap())
    );
    let list = |name: &str| -> Vec<_> {
        honest
            .get(name)
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .map(|item| field(item.as_str().unwrap()))
            .collect()
    };
    assert_eq!(assignment.body.to_vec(), list("body"));
    assert_eq!(assignment.pads.to_vec(), list("pads"));
    assert_eq!(assignment.witness.plaintext.to_vec(), list("packed_fields"));
    assert_eq!(
        assignment.witness.scalar.to_bytes_be(),
        bytes(honest.get("ephemeral_scalar").unwrap().as_str().unwrap())
    );
    assert_eq!(
        field_to_word(&assignment.public.body_digest).to_vec(),
        bytes(honest.get("body_digest").unwrap().as_str().unwrap())
    );
}

#[test]
fn the_public_inputs_are_in_the_order_of_the_lean_byte_format() {
    let assignment = honest_assignment();
    let public = &assignment.public;
    assert_eq!(
        public.to_field_elements(),
        vec![
            public.key.0,
            public.key.1,
            public.ephemeral.0,
            public.ephemeral.1,
            public.body_digest,
            public.plaintext_hash
        ]
    );
    let corpus = support::corpus();
    let honest = corpus.get("honest_example").unwrap();
    let expected = [
        point(honest.get("recipient_public_key").unwrap()).0,
        point(honest.get("recipient_public_key").unwrap()).1,
        point(honest.get("ephemeral_point").unwrap()).0,
        point(honest.get("ephemeral_point").unwrap()).1,
        field(honest.get("body_digest").unwrap().as_str().unwrap()),
        field(honest.get("plaintext_hash").unwrap().as_str().unwrap()),
    ];
    assert_eq!(public.to_field_elements(), expected.to_vec());
}

#[test]
fn the_released_system_receives_the_public_inputs_in_the_lean_order() {
    let corpus = support::corpus();
    let honest = corpus.get("honest_example").unwrap();
    let key = point(honest.get("recipient_public_key").unwrap());
    let ephemeral = point(honest.get("ephemeral_point").unwrap());
    let digest = field(honest.get("body_digest").unwrap().as_str().unwrap());
    let hash = field(honest.get("plaintext_hash").unwrap().as_str().unwrap());
    let assignment = honest_assignment();
    // `ByteFormat.publicInputs key ephemeral digest hash`, read from the corpus, against the values
    // the released constraint system holds as its instance after synthesis.
    let lean_order = vec![key.0, key.1, ephemeral.0, ephemeral.1, digest, hash];
    assert_eq!(
        released_instance(&assignment.public, &assignment.witness).expect("built"),
        lean_order
    );
    // Six distinct values: a swap of any two allocations changes the vector.
    for i in 0..6 {
        for j in (i + 1)..6 {
            assert_ne!(lean_order[i], lean_order[j]);
        }
    }
}

#[test]
fn the_released_system_is_satisfied_by_the_honest_assignment() {
    let assignment = honest_assignment();
    let (satisfied, constraints) =
        released_satisfied(&assignment.public, &assignment.witness).expect("the system is built");
    assert!(
        satisfied,
        "the honest assignment satisfies the released system"
    );
    assert!(constraints > 1000, "{constraints} constraints were built");
    println!("released constraints: {constraints}");
}

#[test]
fn every_named_group_holds_for_the_honest_assignment() {
    let assignment = honest_assignment();
    let report = diagnose(&assignment.public, &assignment.witness, &assignment.body)
        .expect("the diagnostic system is built");
    assert!(report.requirements());
    assert!(report.ephemeral_binding);
    assert!(report.masking);
    assert!(report.digest_binding);
    assert!(report.hash_binding);
    assert!(report.constraints > 1000);
}

#[test]
fn a_noncanonical_word_is_refused_before_any_arithmetic() {
    let corpus = support::corpus();
    let honest = corpus.get("honest_example").unwrap();
    let modulus = word(
        corpus
            .get("pinned")
            .unwrap()
            .get("parameters")
            .unwrap()
            .get("modulus")
            .unwrap()
            .as_str()
            .unwrap(),
    );
    let key: [u8; 64] = bytes(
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
    let scalar = word(honest.get("ephemeral_scalar").unwrap().as_str().unwrap());
    let mut plaintext: [[u8; 32]; FIELDS] = honest
        .get("packed_fields")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|f| word(f.as_str().unwrap()))
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    plaintext[3] = modulus;
    assert_eq!(
        assign_honest(&key, &scalar, &plaintext),
        Err(AssignError::NonCanonicalWord)
    );
}
