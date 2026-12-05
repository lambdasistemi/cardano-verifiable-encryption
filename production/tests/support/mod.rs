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
