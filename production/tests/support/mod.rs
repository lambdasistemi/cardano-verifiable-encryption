//! What every test of this crate reads: the committed test vectors, parsed, and the bounds taken
//! from arkworks. Nothing here calls the independent reference.

#![allow(dead_code)]

#[path = "../../../src/json.rs"]
pub mod json;

use ark_ed_on_bls12_381::{Fq, Fr};
use ark_ff::{BigInteger, PrimeField};
use json::Json;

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

pub fn text<'a>(value: &'a Json, key: &str) -> &'a str {
    value.get(key).unwrap().as_str().unwrap()
}

/// The field modulus, as a big-endian word.
pub fn modulus() -> [u8; 32] {
    Fq::MODULUS.to_bytes_be().try_into().unwrap()
}

/// The subgroup order `s`, as a big-endian word.
pub fn subgroup_order() -> [u8; 32] {
    Fr::MODULUS.to_bytes_be().try_into().unwrap()
}

/// `word + 1` as big-endian bytes (the words used here never overflow 256 bits).
pub fn plus(word: [u8; 32], delta: u8) -> [u8; 32] {
    let mut out = word;
    let mut carry = delta as u16;
    for byte in out.iter_mut().rev() {
        let sum = *byte as u16 + carry;
        *byte = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0, "no overflow");
    out
}

/// `word - delta` as big-endian bytes.
pub fn minus(word: [u8; 32], delta: u8) -> [u8; 32] {
    let mut out = word;
    let mut borrow = delta as i16;
    for byte in out.iter_mut().rev() {
        let difference = *byte as i16 - borrow;
        *byte = difference.rem_euclid(256) as u8;
        borrow = if difference < 0 { 1 } else { 0 };
    }
    assert_eq!(borrow, 0, "no underflow");
    out
}

/// A word holding a small number.
pub fn small(n: u64) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[24..].copy_from_slice(&n.to_be_bytes());
    word
}

/// The public key of the secret `small(n)`.
pub fn key_of(n: u64) -> (/* secret */ [u8; 32], /* key */ [u8; 64]) {
    let secret = small(n);
    let key = verifiable_encryption_production::encryption::public_key(&secret).unwrap();
    (secret, key)
}

/// A source that gives the listed values one after the other, fails when they are spent, and
/// counts the draws it was asked for.
pub struct Listed {
    values: Vec<[u8; 32]>,
    pub asked: usize,
}

impl Listed {
    pub fn new(values: Vec<[u8; 32]>) -> Listed {
        Listed { values, asked: 0 }
    }

    pub fn draw(
        &mut self,
        bytes: &mut [u8; 32],
    ) -> Result<(), verifiable_encryption_production::source::RandomnessError> {
        self.asked += 1;
        match self.values.get(self.asked - 1) {
            Some(value) => {
                *bytes = *value;
                Ok(())
            }
            None => Err(verifiable_encryption_production::source::RandomnessError(
                "the listed values are spent".to_string(),
            )),
        }
    }
}

/// The ciphertext file and the plaintext hash of five chosen plaintext fields, made with the
/// circuit's assignment, so that a test can present `decrypt` with fields no sender would pack.
pub fn ciphertext_of_fields(
    key: &[u8; 64],
    scalar: &[u8; 32],
    fields: &[[u8; 32]; 5],
) -> (Vec<u8>, [u8; 32]) {
    use verifiable_encryption_circuit::assign::assign_honest;
    use verifiable_encryption_circuit::words::field_to_word;
    let assignment = assign_honest(key, scalar, fields).unwrap();
    let mut file = Vec::new();
    file.extend_from_slice(&field_to_word(&assignment.public.ephemeral.0));
    file.extend_from_slice(&field_to_word(&assignment.public.ephemeral.1));
    for word in &assignment.body {
        file.extend_from_slice(&field_to_word(word));
    }
    (file, field_to_word(&assignment.public.plaintext_hash))
}

/// The directory of the development keys (`keys/proving-key.bin`, `keys/verification-key.bin`):
/// the `development-keys` package, named by the environment. A test that needs a real proof fails
/// without it; it never passes by skipping.
pub fn development_keys() -> std::path::PathBuf {
    let name = "VERIFIABLE_ENCRYPTION_DEVELOPMENT_KEYS";
    match std::env::var_os(name) {
        Some(path) => std::path::PathBuf::from(path),
        None => panic!("{name} must name the development-keys package"),
    }
}

/// The committed manifest of the development setup.
pub fn manifest_text() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../setup/manifest.txt"
    ))
    .unwrap()
}

/// `s - n` for a nonzero `n < s`, as a word: the negation of a secret scalar.
pub fn subgroup_order_minus(n: &[u8; 32]) -> [u8; 32] {
    let order = subgroup_order();
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let d = order[i] as i16 - n[i] as i16 - borrow;
        out[i] = d.rem_euclid(256) as u8;
        borrow = if d < 0 { 1 } else { 0 };
    }
    out
}
