//! The circuit's Poseidon constants equal the constants the committed vectors pin, and the
//! circuit's frames and sponge reproduce the values `Poseidon.lean` checks itself.

mod support;

use ark_ed_on_bls12_381::Fq;
use support::sha256::sha256_hex;
use verifiable_encryption_circuit::poseidon::{
    body_frame, constants_bytes, pad_frame, sponge, witness_frame,
};

#[test]
fn the_circuits_constants_equal_the_pinned_constants() {
    let corpus = support::corpus();
    let pinned = corpus
        .get("pinned")
        .unwrap()
        .get("parameters")
        .unwrap()
        .get("poseidon")
        .unwrap();
    assert_eq!(
        pinned.get("round_constants").unwrap().as_int().unwrap(),
        195
    );
    let expected = pinned.get("constants_sha256").unwrap().as_str().unwrap();
    let bytes = constants_bytes();
    assert_eq!(bytes.len(), (195 + 9) * 32);
    assert_eq!(sha256_hex(&bytes), expected);
}

fn small(n: u64) -> Fq {
    Fq::from(n)
}

fn lean(hex: &str) -> Fq {
    support::field(&format!("{hex:0>64}"))
}

/// `#guard sponge (padFrame 6 7 4) == some 0x256c…` in `Poseidon.lean`.
#[test]
fn the_pad_frame_hashes_as_lean_does() {
    let frame = pad_frame(small(6), small(7), 4);
    assert_eq!(
        sponge(&frame),
        lean("256cd44d65ced9b9a5ea9e1a792f8dea7cb8f008fc2d99793994b1833a2c43bd")
    );
}

/// `#guard (bodyFrame [1, 2, 3, 4, 5]).bind sponge == some 0x03d1…` in `Poseidon.lean`.
#[test]
fn the_body_frame_hashes_as_lean_does() {
    let body = [small(1), small(2), small(3), small(4), small(5)];
    assert_eq!(
        sponge(&body_frame(&body)),
        lean("03d14e458c653a560d2cb75bcb355619129d6092d664e603873952446d309336")
    );
}

/// `#guard ((encode 7 [0x41, 0]).bind hashFrame).bind sponge == some 0x0029…`: salt 7, length 2,
/// then the three 31-byte slots of `[0x41, 0]` padded with zeros.
#[test]
fn the_witness_frame_hashes_as_lean_does() {
    let first_slot = {
        let mut slot = [0u8; 32];
        slot[1] = 0x41;
        support::field_of(&slot)
    };
    let plaintext = [small(7), small(2), first_slot, small(0), small(0)];
    assert_eq!(
        sponge(&witness_frame(&plaintext)),
        lean("0029bd9db1681eb36010de5c9c4c27b1c7a0ac97dc7a31d139eda42a66508861")
    );
}

/// The frames differ in their first word, so no two of the three share an input.
#[test]
fn the_three_frames_carry_their_own_domain_tag() {
    let five = [small(1), small(2), small(3), small(4), small(5)];
    assert_eq!(pad_frame(small(1), small(2), 0)[0], small(1));
    assert_eq!(body_frame(&five)[0], small(2));
    assert_eq!(witness_frame(&five)[0], small(3));
}
