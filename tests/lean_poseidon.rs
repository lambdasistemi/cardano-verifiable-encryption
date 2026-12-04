//! The cases of `Poseidon.lean`, with the same inputs and the same words.

mod support;

use support::numbers::*;
use verifiable_encryption::reference::byte_format::{body_frame, hash_frame, pad_frame};
use verifiable_encryption::reference::field::{modulus, Field};
use verifiable_encryption::reference::poseidon::{permute, sponge, SpongeError};

// #guard (sponge [1, 2, 3]).isNone
#[test]
fn an_odd_frame_is_refused() {
    assert_eq!(
        sponge(&[n(1), n(2), n(3)]),
        Err(SpongeError::OddLength { length: 3 })
    );
}

// #guard (sponge [modulus, 0]).isNone  and  (sponge [0, modulus]).isNone
#[test]
fn a_word_at_the_modulus_is_refused_before_addition() {
    assert_eq!(
        sponge(&[modulus(), n(0)]),
        Err(SpongeError::WordAtOrAboveModulus { index: 0 })
    );
    assert_eq!(
        sponge(&[n(0), modulus()]),
        Err(SpongeError::WordAtOrAboveModulus { index: 1 })
    );
}

// #guard permute (0, 1, 2) == (0x28ce..., 0x51f3..., 0x3b2b...)
#[test]
fn the_permutation_of_zero_one_two_is_the_published_one() {
    let input = [Field::from_u64(0), Field::from_u64(1), Field::from_u64(2)];
    let words = permute(input).map(|f| f.to_u256());
    assert_eq!(
        words,
        [
            hex("28ce19420fc246a05553ad1e8c98f5c9d67166be2c18e9e4cb4b4e317dd2a78a"),
            hex("51f3e312c95343a896cfd8945ea82ba956c1118ce9b9859b6ea56637b4b1ddc4"),
            hex("3b2b69139b235626a0bfb56c9527ae66a7bf486ad8c11c14d1da0c69bbe0f79a"),
        ]
    );
}

// #guard sponge (padFrame 6 7 4) == some 0x256cd44d...
#[test]
fn the_pad_frame_hashes_to_the_lean_value() {
    let frame = pad_frame(&Field::from_u64(6), &Field::from_u64(7), 4);
    assert_eq!(
        sponge(&frame).map(|f| f.to_u256()),
        Ok(hex(
            "256cd44d65ced9b9a5ea9e1a792f8dea7cb8f008fc2d99793994b1833a2c43bd"
        ))
    );
}

// #guard (bodyFrame [1, 2, 3, 4, 5]).bind sponge == some 0x03d14e45...
#[test]
fn the_body_frame_hashes_to_the_lean_value() {
    let frame = body_frame(&[n(1), n(2), n(3), n(4), n(5)]).unwrap();
    assert_eq!(
        sponge(&frame).map(|f| f.to_u256()),
        Ok(hex(
            "03d14e458c653a560d2cb75bcb355619129d6092d664e603873952446d309336"
        ))
    );
}

// #guard ((encode 7 [0x41, 0]).bind hashFrame).bind sponge == some 0x0029bd9d...
#[test]
fn the_plaintext_hash_frame_hashes_to_the_lean_value() {
    let frame = hash_frame(&[n(7), n(2), byte_at(0x41, 30), n(0), n(0)]).unwrap();
    assert_eq!(
        sponge(&frame).map(|f| f.to_u256()),
        Ok(hex(
            "0029bd9db1681eb36010de5c9c4c27b1c7a0ac97dc7a31d139eda42a66508861"
        ))
    );
}
