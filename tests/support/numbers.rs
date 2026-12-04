//! Small helpers for writing the integers of the Lean cases.

use verifiable_encryption::reference::field::{modulus, Field, U256};

pub fn hex(text: &str) -> U256 {
    U256::from_hex(text).unwrap_or_else(|| panic!("not hexadecimal: {text}"))
}

pub fn n(value: u64) -> U256 {
    U256::from_u64(value)
}

/// The modulus plus `k`; both are below 2^256.
pub fn modulus_plus(k: u64) -> U256 {
    modulus()
        .checked_add(&n(k))
        .expect("modulus plus a small number fits")
}

/// `value + modulus`, the encoding of a valid value that is one modulus too large.
pub fn plus_modulus(value: &U256) -> U256 {
    value
        .checked_add(&modulus())
        .expect("a small value plus the modulus fits in 256 bits")
}

/// The largest field value, the modulus minus one.
pub fn modulus_minus_one() -> U256 {
    Field::from_u64(0).sub(&Field::from_u64(1)).to_u256()
}

/// `byte * 256^position` written as hexadecimal digits: `position` zero bytes after `byte`.
pub fn byte_at(byte: u8, position: usize) -> U256 {
    hex(&format!("{byte:02x}{}", "00".repeat(position)))
}

/// `256^31 - 1`.
pub fn all_ones_slot() -> U256 {
    hex(&"ff".repeat(31))
}

/// `256^31`.
pub fn slot_limit() -> U256 {
    U256::power_of_256(31)
}
