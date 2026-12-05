//! The sampling rules: a draw below the bound is kept, a draw at or above it (or zero, for a
//! secret key) is discarded and never reduced, and a source that fails or never gives a usable
//! value is a refusal, never a fixed value. The source is injected; no real source is trusted.

mod support;

use support::{minus, modulus, plus, subgroup_order};
use verifiable_encryption_production::encryption::{draw_salt, draw_secret_key};
use verifiable_encryption_production::source::{operating_system, RandomnessError};

/// A source that gives the listed values one after the other and counts its calls.
fn listed<'a>(
    values: Vec<[u8; 32]>,
    calls: &'a mut usize,
) -> impl FnMut(&mut [u8; 32]) -> Result<(), RandomnessError> + 'a {
    move |bytes: &mut [u8; 32]| {
        *bytes = values[*calls];
        *calls += 1;
        Ok(())
    }
}

fn small(n: u8) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[31] = n;
    word
}

#[test]
fn a_secret_draw_discards_zero_the_order_and_everything_above_it_and_keeps_the_first_valid_one() {
    let order = subgroup_order();
    let draws = vec![
        [0u8; 32],
        order,
        plus(order, 1),
        plus(order, 200),
        small(7),
        small(9),
    ];
    let mut calls = 0;
    let secret = draw_secret_key(&mut listed(draws, &mut calls)).unwrap();
    assert_eq!(secret, small(7));
    assert_eq!(calls, 5, "five draws were consumed, the sixth was not");
}

#[test]
fn a_secret_draw_keeps_one_and_the_order_minus_one() {
    let mut calls = 0;
    assert_eq!(
        draw_secret_key(&mut listed(vec![small(1)], &mut calls)).unwrap(),
        small(1)
    );
    assert_eq!(calls, 1);
    let mut calls = 0;
    let top = minus(subgroup_order(), 1);
    assert_eq!(
        draw_secret_key(&mut listed(vec![top], &mut calls)).unwrap(),
        top
    );
    assert_eq!(calls, 1);
}

#[test]
fn a_salt_draw_discards_the_modulus_and_everything_above_it_and_keeps_zero_and_the_top() {
    let modulus = modulus();
    let top = minus(modulus, 1);
    let mut calls = 0;
    let salt = draw_salt(&mut listed(
        vec![modulus, plus(modulus, 1), [0xff; 32], top],
        &mut calls,
    ))
    .unwrap();
    assert_eq!(salt, top);
    assert!(salt < modulus);
    assert_eq!(calls, 4);
    let mut calls = 0;
    let zero = draw_salt(&mut listed(vec![[0u8; 32]], &mut calls)).unwrap();
    assert_eq!(zero, [0u8; 32], "zero is a salt below the modulus");
    assert_eq!(calls, 1);
}

#[test]
fn a_draw_with_bits_beyond_the_bound_is_still_below_the_bound_when_it_is_kept() {
    // Whatever the rule does with the high bits of a wide draw, the value it returns is in range.
    let wide = [0xffu8; 32];
    let mut calls = 0;
    let draws = vec![wide, wide, wide, small(3)];
    let salt = draw_salt(&mut listed(draws, &mut calls)).unwrap();
    assert!(salt < modulus(), "{salt:?}");
    let mut calls = 0;
    let draws = vec![wide, wide, wide, small(3)];
    let secret = draw_secret_key(&mut listed(draws, &mut calls)).unwrap();
    assert!(
        secret < subgroup_order() && secret != [0u8; 32],
        "{secret:?}"
    );
}

#[test]
fn a_source_that_only_gives_values_at_or_above_the_bound_is_refused_not_answered_with_a_value() {
    let mut always_order = |bytes: &mut [u8; 32]| {
        *bytes = subgroup_order();
        Ok(())
    };
    let refusal = draw_secret_key(&mut always_order).unwrap_err();
    assert!(
        refusal.to_string().contains("no value below the bound"),
        "{refusal}"
    );
    let mut always_modulus = |bytes: &mut [u8; 32]| {
        *bytes = modulus();
        Ok(())
    };
    let refusal = draw_salt(&mut always_modulus).unwrap_err();
    assert!(
        refusal.to_string().contains("no value below the bound"),
        "{refusal}"
    );
    let mut always_zero = |bytes: &mut [u8; 32]| {
        *bytes = [0u8; 32];
        Ok(())
    };
    assert!(
        draw_secret_key(&mut always_zero).is_err(),
        "zero is never a secret key"
    );
}

#[test]
fn a_failing_source_is_a_refusal_that_names_the_failure() {
    let mut failing = |_: &mut [u8; 32]| Err(RandomnessError("the source is gone".to_string()));
    let refusal = draw_secret_key(&mut failing).unwrap_err();
    assert!(
        refusal.to_string().contains("the source is gone"),
        "{refusal}"
    );
    let refusal = draw_salt(&mut failing).unwrap_err();
    assert!(
        refusal.to_string().contains("the source is gone"),
        "{refusal}"
    );
}

#[test]
fn the_operating_system_gives_different_nonzero_bytes_each_time() {
    let mut first = [0u8; 32];
    let mut second = [0u8; 32];
    operating_system(&mut first).unwrap();
    operating_system(&mut second).unwrap();
    assert_ne!(first, second);
    assert_ne!(first, [0u8; 32]);
}
