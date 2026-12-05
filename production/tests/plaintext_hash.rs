//! The plaintext hash: the shared vectors' answers, read from the corpus at run time, for the
//! honest example, for two messages that differ only by a final zero, and for every encode
//! refusal of the corpus.

mod support;

use support::{bytes, modulus, plus, text, word};
use verifiable_encryption_production::encryption::{plaintext_hash, HashError};

#[test]
fn the_honest_example_salt_and_source_give_the_honest_example_hash() {
    let corpus = support::corpus();
    let honest = corpus.get("honest_example").unwrap();
    let salt = word(text(honest, "salt"));
    let source = bytes(text(honest, "source"));
    assert_eq!(source.len(), 16);
    assert_eq!(
        plaintext_hash(&salt, &source).unwrap(),
        word(text(honest, "plaintext_hash"))
    );
}

#[test]
fn two_messages_that_differ_by_a_final_zero_give_the_corpus_hashes_and_differ() {
    let corpus = support::corpus();
    let case = corpus
        .get("byte_format_cases")
        .unwrap()
        .get("two_messages_differing_by_a_final_zero")
        .unwrap();
    let salt = word(text(corpus.get("honest_example").unwrap(), "salt"));
    let mut hashes = Vec::new();
    for side in ["first", "second"] {
        let message = case.get(side).unwrap();
        let source = bytes(text(message, "source"));
        let hash = plaintext_hash(&salt, &source).unwrap();
        assert_eq!(hash, word(text(message, "plaintext_hash")), "{side}");
        hashes.push(hash);
    }
    assert_eq!(hashes.len(), 2);
    assert_ne!(hashes[0], hashes[1]);
}

#[test]
fn every_accepted_corpus_length_is_hashed_and_a_changed_salt_changes_the_hash() {
    let corpus = support::corpus();
    let accepted = corpus
        .get("byte_format_cases")
        .unwrap()
        .get("accepted")
        .unwrap()
        .as_array()
        .unwrap();
    assert!(accepted.len() > 1);
    let mut hashes = Vec::new();
    for case in accepted {
        let salt = word(text(case, "salt"));
        let source = bytes(text(case, "source"));
        let hash = plaintext_hash(&salt, &source)
            .unwrap_or_else(|e| panic!("{}: {e:?}", text(case, "name")));
        assert!(hash < modulus(), "{}: canonical word", text(case, "name"));
        let mut other = salt;
        other[31] ^= 1;
        assert_ne!(plaintext_hash(&other, &source).unwrap(), hash);
        hashes.push(hash);
    }
    hashes.sort();
    hashes.dedup();
    assert_eq!(
        hashes.len(),
        accepted.len(),
        "every length gives its own hash"
    );
}

#[test]
fn every_encode_refusal_of_the_corpus_is_a_refusal() {
    let corpus = support::corpus();
    let refused = corpus
        .get("byte_format_cases")
        .unwrap()
        .get("refused")
        .unwrap()
        .as_array()
        .unwrap();
    let mut encode_cases = 0;
    for case in refused {
        if text(case, "stage") != "encode" {
            continue;
        }
        encode_cases += 1;
        let input = case.get("input").unwrap();
        let salt = word(text(input, "salt"));
        let source = bytes(text(input, "source"));
        assert!(
            plaintext_hash(&salt, &source).is_err(),
            "{} was not refused",
            text(case, "name")
        );
    }
    assert!(
        encode_cases >= 2,
        "the corpus holds the 94-byte and the modulus cases"
    );
}

#[test]
fn ninety_three_bytes_are_hashed_and_ninety_four_are_refused_for_their_length() {
    let salt = [1u8; 32];
    let salt = {
        let mut s = salt;
        s[0] = 0; // below the modulus
        s
    };
    assert!(plaintext_hash(&salt, &[7u8; 93]).is_ok());
    assert_eq!(
        plaintext_hash(&salt, &[7u8; 94]),
        Err(HashError::TooLong { length: 94 })
    );
    assert_eq!(
        plaintext_hash(&salt, &vec![7u8; 5000]),
        Err(HashError::TooLong { length: 5000 })
    );
}

#[test]
fn a_salt_at_or_above_the_modulus_is_refused_and_one_below_it_is_not() {
    let modulus = modulus();
    assert_eq!(
        plaintext_hash(&modulus, b"a"),
        Err(HashError::SaltNotBelowModulus)
    );
    assert_eq!(
        plaintext_hash(&plus(modulus, 1), b"a"),
        Err(HashError::SaltNotBelowModulus)
    );
    assert_eq!(
        plaintext_hash(&[0xff; 32], b"a"),
        Err(HashError::SaltNotBelowModulus)
    );
    assert!(plaintext_hash(&support::minus(modulus, 1), b"a").is_ok());
}
