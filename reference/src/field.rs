//! Integers below 2^256 and the BLS12-381 scalar field (`ByteFormat.modulus`).
//!
//! A field value is kept in Montgomery form with R = 2^256, always reduced, so that equal values
//! have equal limbs.

use std::cmp::Ordering;
use std::sync::OnceLock;

/// An unsigned integer below 2^256, as four little-endian 64-bit limbs.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub struct U256(pub [u64; 4]);

/// A field value, always reduced.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Field([u64; 4]);

const SUBGROUP_ORDER_HEX: &str = "0e7db4ea6533afa906673b0101343b00a6682093ccc81082d0970e5ed6f72cb7";

/// The modulus as limbs: the low 64 bits are `0xffffffff00000001`.
const Q: [u64; 4] = [
    0xffff_ffff_0000_0001,
    0x53bd_a402_fffe_5bfe,
    0x3339_d808_09a1_d805,
    0x73ed_a753_299d_7d48,
];

/// `-Q^(-1) mod 2^64`, for the Montgomery reduction.
const INV: u64 = 0xffff_fffe_ffff_ffff;

fn adc(a: u64, b: u64, carry: u64) -> (u64, u64) {
    let sum = a as u128 + b as u128 + carry as u128;
    (sum as u64, (sum >> 64) as u64)
}

fn sbb(a: u64, b: u64, borrow: u64) -> (u64, u64) {
    let (d1, b1) = a.overflowing_sub(b);
    let (d2, b2) = d1.overflowing_sub(borrow);
    (d2, (b1 || b2) as u64)
}

/// `a + b * c + carry` as (low, high).
fn mac(a: u64, b: u64, c: u64, carry: u64) -> (u64, u64) {
    let sum = a as u128 + (b as u128) * (c as u128) + carry as u128;
    (sum as u64, (sum >> 64) as u64)
}

fn limbs_cmp(a: &[u64; 4], b: &[u64; 4]) -> Ordering {
    for i in (0..4).rev() {
        match a[i].cmp(&b[i]) {
            Ordering::Equal => {}
            other => return other,
        }
    }
    Ordering::Equal
}

fn limbs_sub(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
    let mut out = [0u64; 4];
    let mut borrow = 0;
    for i in 0..4 {
        let (d, br) = sbb(a[i], b[i], borrow);
        out[i] = d;
        borrow = br;
    }
    (out, borrow)
}

fn limbs_add(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
    let mut out = [0u64; 4];
    let mut carry = 0;
    for i in 0..4 {
        let (s, c) = adc(a[i], b[i], carry);
        out[i] = s;
        carry = c;
    }
    (out, carry)
}

impl U256 {
    pub const ZERO: U256 = U256([0; 4]);
    pub const ONE: U256 = U256([1, 0, 0, 0]);

    pub fn from_u64(n: u64) -> U256 {
        U256([n, 0, 0, 0])
    }

    pub fn from_be_bytes(bytes: &[u8; 32]) -> U256 {
        let mut limbs = [0u64; 4];
        for (i, limb) in limbs.iter_mut().enumerate() {
            let start = 32 - 8 * (i + 1);
            let mut word = [0u8; 8];
            word.copy_from_slice(&bytes[start..start + 8]);
            *limb = u64::from_be_bytes(word);
        }
        U256(limbs)
    }

    pub fn to_be_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..4 {
            let start = 32 - 8 * (i + 1);
            out[start..start + 8].copy_from_slice(&self.0[i].to_be_bytes());
        }
        out
    }

    /// Parse hexadecimal digits, with or without a `0x` prefix.
    pub fn from_hex(text: &str) -> Option<U256> {
        let digits = text.strip_prefix("0x").unwrap_or(text);
        if digits.is_empty() || digits.len() > 64 || !digits.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return None;
        }
        let padded = format!("{digits:0>64}");
        let mut bytes = [0u8; 32];
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&padded[2 * i..2 * i + 2], 16).ok()?;
        }
        Some(U256::from_be_bytes(&bytes))
    }

    /// Parse decimal digits.
    pub fn from_decimal(text: &str) -> Option<U256> {
        if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let mut value = U256::ZERO;
        for digit in text.bytes() {
            value = value
                .checked_mul_small(10)?
                .checked_add(&U256::from_u64((digit - b'0') as u64))?;
        }
        Some(value)
    }

    /// 64 lowercase hexadecimal digits.
    pub fn to_hex(&self) -> String {
        self.to_be_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// The bit at position `index`, counting from the least significant.
    pub fn bit(&self, index: usize) -> bool {
        index < 256 && (self.0[index / 64] >> (index % 64)) & 1 == 1
    }

    /// The number of bits up to the highest one that is set.
    pub fn bit_length(&self) -> usize {
        for i in (0..4).rev() {
            if self.0[i] != 0 {
                return 64 * i + 64 - self.0[i].leading_zeros() as usize;
            }
        }
        0
    }

    /// `self + other`, or `None` above 2^256 - 1.
    pub fn checked_add(&self, other: &U256) -> Option<U256> {
        let (sum, carry) = limbs_add(&self.0, &other.0);
        (carry == 0).then_some(U256(sum))
    }

    fn checked_mul_small(&self, factor: u64) -> Option<U256> {
        let mut out = [0u64; 4];
        let mut carry = 0;
        for (limb, own) in out.iter_mut().zip(self.0) {
            let (lo, hi) = mac(0, own, factor, carry);
            *limb = lo;
            carry = hi;
        }
        (carry == 0).then_some(U256(out))
    }

    /// `256^bytes`, for `bytes` below 32.
    pub fn power_of_256(bytes: usize) -> U256 {
        assert!(bytes < 32, "256^{bytes} does not fit in 256 bits");
        let mut limbs = [0u64; 4];
        limbs[(8 * bytes) / 64] = 1 << ((8 * bytes) % 64);
        U256(limbs)
    }
}

impl PartialOrd for U256 {
    fn partial_cmp(&self, other: &U256) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for U256 {
    fn cmp(&self, other: &U256) -> Ordering {
        limbs_cmp(&self.0, &other.0)
    }
}

/// `ByteFormat.modulus`.
pub fn modulus() -> U256 {
    U256(Q)
}

/// `ByteFormat.subgroupOrder`.
pub fn subgroup_order() -> U256 {
    U256::from_hex(SUBGROUP_ORDER_HEX).expect("the subgroup order is hexadecimal")
}

/// `R^2 mod Q` for R = 2^256, by 512 doublings of one.
fn r_squared() -> &'static [u64; 4] {
    static VALUE: OnceLock<[u64; 4]> = OnceLock::new();
    VALUE.get_or_init(|| {
        let mut x = [1, 0, 0, 0];
        for _ in 0..512 {
            x = add_reduced(&x, &x);
        }
        x
    })
}

fn add_reduced(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let (sum, carry) = limbs_add(a, b);
    if carry == 1 || limbs_cmp(&sum, &Q) != Ordering::Less {
        limbs_sub(&sum, &Q).0
    } else {
        sum
    }
}

/// The Montgomery product `a * b / R mod Q`, for `a` and `b` below `Q`.
fn montgomery_multiply(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let mut t = [0u64; 6];
    for &ai in a {
        let mut carry = 0;
        for j in 0..4 {
            let (lo, hi) = mac(t[j], ai, b[j], carry);
            t[j] = lo;
            carry = hi;
        }
        let (s, c) = adc(t[4], carry, 0);
        t[4] = s;
        t[5] = c;
        let m = t[0].wrapping_mul(INV);
        let (_, mut carry) = mac(t[0], m, Q[0], 0);
        for j in 1..4 {
            let (lo, hi) = mac(t[j], m, Q[j], carry);
            t[j - 1] = lo;
            carry = hi;
        }
        let (s, c) = adc(t[4], carry, 0);
        t[3] = s;
        t[4] = t[5] + c;
    }
    let result = [t[0], t[1], t[2], t[3]];
    if t[4] != 0 || limbs_cmp(&result, &Q) != Ordering::Less {
        limbs_sub(&result, &Q).0
    } else {
        result
    }
}

impl Field {
    pub fn zero() -> Field {
        Field([0; 4])
    }

    pub fn one() -> Field {
        Field::from_u64(1)
    }

    pub fn from_u64(n: u64) -> Field {
        Field::from_canonical(&U256::from_u64(n)).expect("a 64-bit number is below the modulus")
    }

    /// The value of `n` when `n` is below the modulus; a value at or above it is refused, never reduced.
    pub fn from_canonical(n: &U256) -> Option<Field> {
        (limbs_cmp(&n.0, &Q) == Ordering::Less)
            .then(|| Field(montgomery_multiply(&n.0, r_squared())))
    }

    pub fn to_u256(&self) -> U256 {
        U256(montgomery_multiply(&self.0, &[1, 0, 0, 0]))
    }

    pub fn add(&self, other: &Field) -> Field {
        Field(add_reduced(&self.0, &other.0))
    }

    pub fn sub(&self, other: &Field) -> Field {
        let (difference, borrow) = limbs_sub(&self.0, &other.0);
        if borrow == 1 {
            Field(limbs_add(&difference, &Q).0)
        } else {
            Field(difference)
        }
    }

    pub fn mul(&self, other: &Field) -> Field {
        Field(montgomery_multiply(&self.0, &other.0))
    }

    pub fn neg(&self) -> Field {
        Field::zero().sub(self)
    }

    pub fn pow(&self, exponent: &U256) -> Field {
        let mut result = Field::one();
        for i in (0..exponent.bit_length()).rev() {
            result = result.mul(&result);
            if exponent.bit(i) {
                result = result.mul(self);
            }
        }
        result
    }

    /// The inverse, or `None` for zero.
    pub fn inverse(&self) -> Option<Field> {
        if *self == Field::zero() {
            return None;
        }
        let minus_two = limbs_sub(&Q, &[2, 0, 0, 0]).0;
        Some(self.pow(&U256(minus_two)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(hex: &str) -> Field {
        Field::from_canonical(&U256::from_hex(hex).unwrap()).unwrap()
    }

    #[test]
    fn the_constants_are_the_modulus_and_its_montgomery_inverse() {
        let hex = "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001";
        assert_eq!(modulus(), U256::from_hex(hex).unwrap());
        assert_eq!(Q[0].wrapping_mul(INV), u64::MAX);
    }

    #[test]
    fn a_value_at_or_above_the_modulus_is_not_a_field_value() {
        assert!(Field::from_canonical(&modulus()).is_none());
        assert!(Field::from_canonical(&modulus().checked_add(&U256::ONE).unwrap()).is_none());
        let largest = limbs_sub(&Q, &[1, 0, 0, 0]).0;
        assert_eq!(
            Field::from_canonical(&U256(largest)).unwrap().to_u256(),
            U256(largest)
        );
    }

    #[test]
    fn products_equal_values_computed_with_big_integers() {
        // The product was computed with Python integers.
        let a = field("0f2a8a3d8b6f0f1d4f2e1c5b9d7a3e6c8b4a2f1e0d9c8b7a6958473625140312");
        let b = field("1e3c5a79b8d6f4e2c0a8f6d4b29078563412efcdab8967452301fedcba987654");
        let product = a.mul(&b).to_u256().to_hex();
        assert_eq!(
            product,
            "01f3d53c5af4a6fdc74311c8b5035799849cf67c28bad69143d70a0abb2cf172"
        );
    }

    #[test]
    fn an_inverse_multiplies_to_one_and_zero_has_none() {
        let a = field("0f2a8a3d8b6f0f1d4f2e1c5b9d7a3e6c8b4a2f1e0d9c8b7a6958473625140312");
        assert_eq!(a.mul(&a.inverse().unwrap()), Field::one());
        assert!(Field::zero().inverse().is_none());
    }

    #[test]
    fn addition_and_subtraction_wrap_at_the_modulus() {
        let minus_one = Field::zero().sub(&Field::one());
        assert_eq!(minus_one.to_u256().checked_add(&U256::ONE), Some(modulus()));
        assert_eq!(minus_one.add(&Field::one()), Field::zero());
        assert_eq!(Field::one().neg(), minus_one);
    }

    #[test]
    fn decimal_and_hexadecimal_agree() {
        let decimal = U256::from_decimal(
            "52435875175126190479447740508185965837690552500527637822603658699938581184513",
        );
        assert_eq!(decimal, Some(modulus()));
        assert_eq!(
            U256::from_decimal(
                "115792089237316195423570985008687907853269984665640564039457584007913129639936"
            ),
            None
        );
    }
}
