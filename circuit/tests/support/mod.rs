//! What every circuit test reads: the committed test vectors, parsed. The expected values come from
//! `vectors/corpus.json`; nothing here calls the independent reference.

#![allow(dead_code)]

#[path = "../../../tests/support/json.rs"]
pub mod json;
#[path = "../../../tests/support/sha256.rs"]
pub mod sha256;

use ark_ed_on_bls12_381::Fq;
use json::Json;
use verifiable_encryption_circuit::circuit::{PublicInputs, Witness, FIELDS};
use verifiable_encryption_circuit::words::{field_from_word, integer_from_word};

pub fn corpus() -> Json {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../vectors/corpus.json");
    let text = std::fs::read_to_string(path).expect("the corpus is committed");
    json::parse(&text).expect("the corpus is JSON")
}

pub fn bytes(hex: &str) -> Vec<u8> {
    assert!(hex.len().is_multiple_of(2), "whole bytes");
    (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hexadecimal"))
        .collect()
}

pub fn word(hex: &str) -> [u8; 32] {
    bytes(hex).try_into().expect("a 32-byte word")
}

pub fn field(hex: &str) -> Fq {
    field_from_word(&word(hex)).expect("a canonical word")
}

pub fn point(value: &Json) -> (Fq, Fq) {
    (
        field(value.get("x").unwrap().as_str().unwrap()),
        field(value.get("y").unwrap().as_str().unwrap()),
    )
}

pub fn fields(value: &Json) -> [Fq; FIELDS] {
    let list: Vec<Fq> = value
        .as_array()
        .unwrap()
        .iter()
        .map(|item| field(item.as_str().unwrap()))
        .collect();
    list.try_into().expect("five fields")
}

pub fn witness(value: &Json) -> Witness {
    Witness {
        scalar: integer_from_word(&word(value.get("scalar").unwrap().as_str().unwrap())),
        plaintext: fields(value.get("plaintext_fields").unwrap()),
    }
}

pub fn public_inputs(value: &Json) -> PublicInputs {
    PublicInputs {
        key: point(value.get("key").unwrap()),
        ephemeral: point(value.get("ephemeral_point").unwrap()),
        body_digest: field(value.get("body_digest").unwrap().as_str().unwrap()),
        plaintext_hash: field(value.get("plaintext_hash").unwrap().as_str().unwrap()),
    }
}

/// One row of the corpus's `refutations`.
pub struct Refutation {
    pub theorem: String,
    pub dropped_equation: String,
    /// The group the row says fails, among the four.
    pub failing_group: String,
    pub holds: [(String, bool); 4],
    pub public: PublicInputs,
    pub witness: Witness,
    pub body: [Fq; FIELDS],
}

pub fn refutations() -> Vec<Refutation> {
    let corpus = corpus();
    corpus
        .get("refutations")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            let equations = row.get("equations").unwrap();
            let names = [
                "ephemeral_binding",
                "masking",
                "digest_binding",
                "hash_binding",
            ];
            let holds = names.map(|name| {
                let holds = match equations.get(name).unwrap() {
                    Json::Bool(b) => *b,
                    other => panic!("an equation is a boolean, found {other:?}"),
                };
                (name.to_string(), holds)
            });
            let failing: Vec<&str> = holds
                .iter()
                .filter(|(_, holds)| !holds)
                .map(|(name, _)| name.as_str())
                .collect();
            assert_eq!(failing.len(), 1, "a row fails exactly one group");
            Refutation {
                theorem: row
                    .get("lean_theorem")
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .to_string(),
                dropped_equation: row
                    .get("dropped_equation")
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .to_string(),
                failing_group: failing[0].to_string(),
                holds,
                public: public_inputs(row.get("claimed_public_inputs").unwrap()),
                witness: witness(row.get("private_witness").unwrap()),
                body: fields(row.get("body_the_prover_used").unwrap()),
            }
        })
        .collect()
}

pub fn field_of(word: &[u8; 32]) -> Fq {
    field_from_word(word).expect("a canonical word")
}
