//! A public function that takes a point refuses the points the byte format refuses: a recipient
//! key or an ephemeral point that is the identity, off the curve or outside the subgroup would
//! make every pad predictable or undefined.

mod support;

use support::honest::{ephemeral_scalar, honest, recipient, salt};
use support::numbers::{hex, n};
use verifiable_encryption::reference::encryption::{
    decrypt, encrypt, Ciphertext, DecryptError, EncryptError,
};
use verifiable_encryption::reference::field::Field;
use verifiable_encryption::reference::jubjub::{Point, PointError};

fn point(x: &str, y: &str) -> Point {
    Point {
        x: Field::from_canonical(&hex(x)).unwrap(),
        y: Field::from_canonical(&hex(y)).unwrap(),
    }
}

/// The points an honest party never uses, with the reason the byte format gives for each.
fn refused_points() -> Vec<(&'static str, Point, PointError)> {
    let zero = "0";
    let minus_one = "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000000";
    vec![
        ("the identity", point(zero, "1"), PointError::Identity),
        (
            "a point off the curve",
            point(zero, zero),
            PointError::NotOnCurve,
        ),
        (
            "a point of order two",
            point(zero, minus_one),
            PointError::NotInSubgroup,
        ),
        (
            "a point of the full curve group",
            point(
                "62edcbb8bf3787c88b0f03ddd60a8187caf55d1b29bf81afe4b3d35df1a7adfe",
                "b",
            ),
            PointError::NotInSubgroup,
        ),
    ]
}

#[test]
fn encryption_refuses_a_recipient_key_the_byte_format_refuses() {
    for (name, key, reason) in refused_points() {
        let outcome = encrypt(&key, &ephemeral_scalar(), &salt(), b"data");
        assert_eq!(
            outcome.map(|_| ()),
            Err(EncryptError::RecipientKey(reason)),
            "{name}"
        );
    }
}

#[test]
fn decryption_refuses_an_ephemeral_point_the_byte_format_refuses() {
    let honest = honest();
    for (name, ephemeral, reason) in refused_points() {
        let ciphertext = Ciphertext {
            ephemeral,
            body: honest.body,
        };
        let outcome = decrypt(&recipient().secret, &ciphertext);
        assert_eq!(
            outcome.map(|_| ()),
            Err(DecryptError::Ephemeral(reason)),
            "{name}"
        );
    }
}

#[test]
fn the_recipient_key_of_the_honest_example_is_accepted() {
    assert!(encrypt(&recipient().public, &ephemeral_scalar(), &n(0), b"data").is_ok());
}
