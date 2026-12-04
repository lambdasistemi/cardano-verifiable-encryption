//! The files the commands read and write: the public inputs as six canonical words in the order of
//! `ByteFormat.publicInputs`, and the proof file's length.

mod support;

use support::{bytes, field, point, word};
use verifiable_encryption_circuit::circuit::{
    PublicInputs, PublicInputsError, PUBLIC_INPUTS_BYTES,
};
use verifiable_encryption_circuit::proof::{proof_from_bytes, PROOF_BYTES};

fn honest_public_inputs() -> (PublicInputs, Vec<u8>) {
    let corpus = support::corpus();
    let honest = corpus.get("honest_example").unwrap();
    let key = point(honest.get("recipient_public_key").unwrap());
    let ephemeral = point(honest.get("ephemeral_point").unwrap());
    let digest = honest.get("body_digest").unwrap().as_str().unwrap();
    let hash = honest.get("plaintext_hash").unwrap().as_str().unwrap();
    // The six words, as the corpus writes them, joined: key x, key y, E x, E y, digest, hash.
    let words = [
        honest
            .get("recipient_public_key")
            .unwrap()
            .get("x")
            .unwrap()
            .as_str()
            .unwrap(),
        honest
            .get("recipient_public_key")
            .unwrap()
            .get("y")
            .unwrap()
            .as_str()
            .unwrap(),
        honest
            .get("ephemeral_point")
            .unwrap()
            .get("x")
            .unwrap()
            .as_str()
            .unwrap(),
        honest
            .get("ephemeral_point")
            .unwrap()
            .get("y")
            .unwrap()
            .as_str()
            .unwrap(),
        digest,
        hash,
    ];
    let file: Vec<u8> = words.iter().flat_map(|w| bytes(w)).collect();
    (
        PublicInputs {
            key,
            ephemeral,
            body_digest: field(digest),
            plaintext_hash: field(hash),
        },
        file,
    )
}

#[test]
fn the_public_inputs_file_is_the_six_corpus_words_in_order() {
    let (public, file) = honest_public_inputs();
    assert_eq!(file.len(), PUBLIC_INPUTS_BYTES);
    assert_eq!(public.to_bytes(), file);
    assert_eq!(PublicInputs::from_bytes(&file), Ok(public));
}

#[test]
fn a_public_inputs_file_of_another_length_or_with_a_noncanonical_word_is_refused() {
    let (_, file) = honest_public_inputs();
    for length in [0, 1, 191, 193, 384] {
        let mut bytes = file.clone();
        bytes.resize(length, 0);
        assert_eq!(
            PublicInputs::from_bytes(&bytes),
            Err(PublicInputsError::Length { length })
        );
    }
    let corpus = support::corpus();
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
    for index in 0..6 {
        let mut bytes = file.clone();
        bytes[32 * index..32 * index + 32].copy_from_slice(&modulus);
        assert_eq!(
            PublicInputs::from_bytes(&bytes),
            Err(PublicInputsError::NonCanonical { index })
        );
        // The largest canonical word is accepted in the same place.
        let mut below = modulus;
        below[31] = 0;
        bytes[32 * index..32 * index + 32].copy_from_slice(&below);
        assert!(PublicInputs::from_bytes(&bytes).is_ok(), "word {index}");
    }
}

#[test]
fn a_proof_file_of_another_length_is_refused_naming_both_lengths() {
    assert_eq!(PROOF_BYTES, 192);
    for length in [0, 191, 193] {
        let message = proof_from_bytes(&vec![0u8; length]).unwrap_err();
        assert_eq!(
            message,
            format!("wrong length, {length} bytes where a proof has 192")
        );
    }
}
