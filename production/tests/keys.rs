//! The key pair: the public key of the shared vectors' recipient secret, read from the corpus at
//! run time, and the refusal of a secret outside `1 ≤ sk < s`.

mod support;

use support::{bytes, minus, plus, subgroup_order, text, word};
use verifiable_encryption_production::encryption::{public_key, KeyError};

#[test]
fn the_honest_example_secret_gives_the_honest_example_public_key() {
    let corpus = support::corpus();
    let honest = corpus.get("honest_example").unwrap();
    let secret = word(text(honest, "recipient_secret"));
    let expected = bytes(text(honest.get("recipient_public_key").unwrap(), "bytes"));
    assert_eq!(expected.len(), 64);
    assert_eq!(public_key(&secret).unwrap().to_vec(), expected);
}

#[test]
fn a_secret_that_is_not_a_scalar_has_no_public_key() {
    let order = subgroup_order();
    for secret in [[0u8; 32], order, plus(order, 1), [0xff; 32]] {
        assert_eq!(
            public_key(&secret),
            Err(KeyError::InvalidSecret),
            "{secret:?}"
        );
    }
}

#[test]
fn the_smallest_and_the_largest_scalar_have_a_public_key_and_the_keys_differ() {
    let mut one = [0u8; 32];
    one[31] = 1;
    let low = public_key(&one).unwrap();
    let high = public_key(&minus(subgroup_order(), 1)).unwrap();
    assert_ne!(low, high);
    // sk and s - sk are negatives: same y, opposite x. A mismatch in the order shows here.
    assert_eq!(low[32..], high[32..], "1·G and (s-1)·G share y");
    assert_ne!(low[..32], high[..32]);
}
