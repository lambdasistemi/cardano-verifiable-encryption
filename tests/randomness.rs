//! Fresh randomness: the draws are below their bounds, a failing source is a refusal and never a
//! fixed value, and the operating system gives different bytes each time.

mod support;

use support::honest::recipient;
use support::numbers::hex;
use support::subgroup_order;
use verifiable_encryption::command::{
    draw_salt, draw_scalar, encrypt_file, operating_system, RandomnessError, Refusal,
};
use verifiable_encryption::reference::field::{modulus, U256};
use verifiable_encryption::reference::jubjub::encode_point;

fn bytes_of(value: &U256) -> [u8; 32] {
    value.to_be_bytes()
}

/// A source that gives the listed values one after the other and counts its calls.
fn listed(values: Vec<[u8; 32]>) -> impl FnMut(&mut [u8; 32]) -> Result<(), RandomnessError> {
    let mut calls = 0;
    move |bytes: &mut [u8; 32]| {
        *bytes = values[calls];
        calls += 1;
        Ok(())
    }
}

#[test]
fn the_operating_system_gives_different_bytes_each_time() {
    let mut first = [0u8; 32];
    let mut second = [0u8; 32];
    operating_system(&mut first).unwrap();
    operating_system(&mut second).unwrap();
    assert_ne!(first, second);
    assert_ne!(first, [0u8; 32]);
}

#[test]
fn a_salt_draw_is_cut_to_the_modulus_width_and_redrawn_while_not_below_the_modulus() {
    let mut too_large = [0xff; 32];
    too_large[0] = 0xff;
    let mut wide = [0u8; 32];
    wide[0] = 0xf0;
    wide[31] = 7;
    let at_modulus = bytes_of(&modulus());
    let mut source = listed(vec![too_large, at_modulus, wide]);
    // The third draw loses its top bit and is 0x70 00 .. 07, below the modulus: three calls.
    let salt = draw_salt(&mut source).unwrap();
    assert_eq!(salt, hex(&format!("70{}07", "00".repeat(30))));
    assert!(salt < modulus());
}

#[test]
fn a_scalar_draw_is_cut_to_the_order_width_and_redrawn_while_zero_or_not_below_the_order() {
    let zero = [0u8; 32];
    let at_order = bytes_of(&subgroup_order());
    let mut wide = [0u8; 32];
    wide[0] = 0xf0;
    wide[31] = 7;
    let mut source = listed(vec![zero, at_order, wide]);
    // The third draw loses its top four bits and is 7.
    let scalar = draw_scalar(&mut source).unwrap();
    assert_eq!(scalar, U256::from_u64(7));
}

#[test]
fn a_source_that_only_gives_values_above_the_bound_is_refused_not_answered_with_a_value() {
    let mut always_large = |bytes: &mut [u8; 32]| {
        *bytes = [0xff; 32];
        Ok(())
    };
    let refusal = draw_salt(&mut always_large).unwrap_err();
    assert!(
        refusal.to_string().contains("no value below the bound"),
        "{refusal}"
    );
    let refusal = draw_scalar(&mut always_large).unwrap_err();
    assert!(
        refusal.to_string().contains("no value below the bound"),
        "{refusal}"
    );
}

#[test]
fn a_failing_source_refuses_the_encryption_and_names_the_randomness() {
    let mut failing = |_: &mut [u8; 32]| Err(RandomnessError("the source is gone".to_string()));
    let key = encode_point(&recipient().public);
    let refusal = encrypt_file(&key, b"abc\0", &mut failing).unwrap_err();
    assert!(matches!(refusal, Refusal::Randomness(_)), "{refusal:?}");
    let message = refusal.to_string();
    assert!(message.contains("could not obtain randomness"), "{message}");
    assert!(message.contains("the source is gone"), "{message}");
}

/// A source whose first `working` calls give a valid value and whose later calls fail, counting
/// every call it receives.
fn failing_from(
    working: usize,
    calls: &mut usize,
) -> impl FnMut(&mut [u8; 32]) -> Result<(), RandomnessError> + '_ {
    move |bytes: &mut [u8; 32]| {
        *calls += 1;
        if *calls > working {
            return Err(RandomnessError("the source stopped".to_string()));
        }
        *bytes = [0u8; 32];
        bytes[31] = 7;
        Ok(())
    }
}

/// Every draw an encryption makes is one that can fail, and each failure is a refusal: the
/// number of draws is read from a source that never fails, and the source then fails at each of
/// them in turn.
#[test]
fn a_failure_of_any_draw_refuses_the_encryption_and_gives_no_ciphertext() {
    let key = encode_point(&recipient().public);
    let mut draws = 0;
    let whole = encrypt_file(&key, b"abc\0", &mut failing_from(usize::MAX, &mut draws));
    assert!(whole.is_ok(), "{whole:?}");
    assert!(
        draws >= 2,
        "an encryption draws a salt and a scalar, not {draws} values"
    );
    for working in 0..draws {
        let mut calls = 0;
        let result = encrypt_file(&key, b"abc\0", &mut failing_from(working, &mut calls));
        assert!(
            matches!(result, Err(Refusal::Randomness(_))),
            "the draw after {working} good ones did not refuse: {result:?}"
        );
    }
}
