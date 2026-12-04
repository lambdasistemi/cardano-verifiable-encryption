//! The cases of `ByteFormat.lean`, each with the same inputs and the same accepted value or the
//! same refusal, and the reason named. One test per group of guards; the Lean guard each one
//! reproduces is quoted in its comment.

mod support;

use support::numbers::*;
use verifiable_encryption::reference::byte_format::{
    body_frame, decode, decode_body, decode_field, encode, hash_frame, name_preimage, pad_frame,
    public_inputs, witness_frame, BodyError, DecodeError, EncodeError, FieldError, FrameError,
};
use verifiable_encryption::reference::field::{modulus, subgroup_order, Field, U256};
use verifiable_encryption::reference::jubjub::{
    decode_point, generator, in_subgroup, on_curve, valid_scalar, Point, PointError,
};

fn counting_bytes(count: usize) -> Vec<u8> {
    (0..count).map(|i| ((i + 1) % 256) as u8).collect()
}

fn word(value: &U256) -> Vec<u8> {
    value.to_be_bytes().to_vec()
}

fn point_bytes(x: &U256, y: &U256) -> Vec<u8> {
    [word(x), word(y)].concat()
}

fn field(value: u64) -> Field {
    Field::from_u64(value)
}

fn point(x: u64, y: u64) -> Point {
    Point {
        x: field(x),
        y: field(y),
    }
}

// #guard [0, 1, 30, 31, 32, 62, 63, 92, 93].all fun n => ... (encode 7 bytes).bind decode == some (7, bytes)
#[test]
fn every_length_at_a_slot_boundary_round_trips() {
    for length in [0, 1, 30, 31, 32, 62, 63, 92, 93] {
        let bytes = counting_bytes(length);
        let fields = encode(&n(7), &bytes).unwrap();
        assert_eq!(decode(&fields), Ok((n(7), bytes)), "length {length}");
    }
}

// #guard (encode 7 (List.replicate 94 0)).isNone
#[test]
fn ninety_four_bytes_are_refused_by_the_encoder() {
    assert_eq!(
        encode(&n(7), &[0; 94]),
        Err(EncodeError::LengthAbove93 { length: 94 })
    );
}

// #guard (encode modulus []).isNone
#[test]
fn a_salt_at_the_modulus_is_refused_by_the_encoder() {
    assert_eq!(
        encode(&modulus(), &[]),
        Err(EncodeError::SaltAtOrAboveModulus)
    );
}

// #guard encode 7 [0x41, 0] == some [7, 2, 0x41 * 256^30, 0, 0]
#[test]
fn a_trailing_zero_byte_is_kept_in_the_packed_fields() {
    let expected = [n(7), n(2), byte_at(0x41, 30), n(0), n(0)];
    assert_eq!(encode(&n(7), &[0x41, 0]), Ok(expected));
}

// theorem trailing_zero_round_trip
#[test]
fn a_trailing_zero_byte_is_recovered() {
    let fields = encode(&n(7), &[0x41, 0]).unwrap();
    assert_eq!(decode(&fields), Ok((n(7), vec![0x41, 0])));
}

// #guard encode 7 (List.replicate 31 0xff ++ [0x42]) == some [7, 32, 256^31 - 1, 0x42 * 256^30, 0]
#[test]
fn a_full_slot_and_one_more_byte_pack_into_two_slots() {
    let mut bytes = vec![0xff; 31];
    bytes.push(0x42);
    let expected = [n(7), n(32), all_ones_slot(), byte_at(0x42, 30), n(0)];
    assert_eq!(encode(&n(7), &bytes), Ok(expected));
}

// #guard (decode [0, 94, 0, 0, 0]).isNone
#[test]
fn a_length_of_94_is_refused_by_the_decoder() {
    let fields = [n(0), n(94), n(0), n(0), n(0)];
    assert_eq!(
        decode(&fields),
        Err(DecodeError::LengthAbove93 { length: n(94) })
    );
}

// #guard (decode [modulus, 0, 0, 0, 0]).isNone
#[test]
fn a_salt_at_the_modulus_is_refused_by_the_decoder() {
    let fields = [modulus(), n(0), n(0), n(0), n(0)];
    assert_eq!(decode(&fields), Err(DecodeError::SaltAtOrAboveModulus));
}

// #guard (decode [0, 93, 256^31, 0, 0]).isNone  and the two slots after it
#[test]
fn a_slot_of_256_to_the_31_is_refused_in_each_position() {
    for slot in 1..=3 {
        let mut fields = [n(0), n(93), n(0), n(0), n(0)];
        fields[1 + slot] = slot_limit();
        assert_eq!(
            decode(&fields),
            Err(DecodeError::SlotAbove248Bits { slot }),
            "slot {slot}"
        );
    }
}

// #guard (decode [0, 1, 1, 0, 0]).isNone, [0, 31, 0, 1, 0], [0, 92, 0, 0, 1]
#[test]
fn a_nonzero_byte_after_the_message_is_refused() {
    for fields in [
        [n(0), n(1), n(1), n(0), n(0)],
        [n(0), n(31), n(0), n(1), n(0)],
        [n(0), n(92), n(0), n(0), n(1)],
    ] {
        assert_eq!(
            decode(&fields),
            Err(DecodeError::NonzeroPadding),
            "{fields:?}"
        );
    }
}

#[test]
fn a_body_of_the_wrong_number_of_words_is_refused_by_the_decoder() {
    assert_eq!(
        decode(&[n(0), n(0), n(0)]),
        Err(DecodeError::WrongFieldCount { count: 3 })
    );
}

// #guard (decodeField (bigEndian 32 (modulus - 1))).map Fin.val == some (modulus - 1)
#[test]
fn the_largest_field_value_is_accepted() {
    let largest = modulus_minus_one();
    assert_eq!(
        decode_field(&word(&largest)).map(|f| f.to_u256()),
        Ok(largest)
    );
}

// #guard (decodeField (bigEndian 32 modulus)).isNone  and  modulus + 1
#[test]
fn a_field_word_at_or_above_the_modulus_is_refused() {
    assert_eq!(
        decode_field(&word(&modulus())),
        Err(FieldError::AtOrAboveModulus)
    );
    assert_eq!(
        decode_field(&word(&modulus_plus(1))),
        Err(FieldError::AtOrAboveModulus)
    );
}

// #guard (decodeField (bigEndian 31 0)).isNone, (bigEndian 33 0)
#[test]
fn a_field_word_of_the_wrong_width_is_refused() {
    assert_eq!(
        decode_field(&[0; 31]),
        Err(FieldError::WrongWidth { width: 31 })
    );
    assert_eq!(
        decode_field(&[0; 33]),
        Err(FieldError::WrongWidth { width: 33 })
    );
}

// #guard decodeBody (List.replicate 160 0) == some [0, 0, 0, 0, 0]
#[test]
fn a_body_of_five_zero_words_is_accepted() {
    assert_eq!(decode_body(&[0; 160]), Ok([field(0); 5]));
}

// #guard (decodeBody (List.replicate 128 0)).isNone, 192
#[test]
fn a_body_that_is_not_160_bytes_is_refused() {
    assert_eq!(
        decode_body(&[0; 128]),
        Err(BodyError::WrongLength { length: 128 })
    );
    assert_eq!(
        decode_body(&[0; 192]),
        Err(BodyError::WrongLength { length: 192 })
    );
}

// #guard (decodeBody (List.replicate 128 0 ++ bigEndian 32 modulus)).isNone
#[test]
fn a_body_with_a_word_at_the_modulus_is_refused() {
    let bytes = [vec![0; 128], word(&modulus())].concat();
    assert_eq!(
        decode_body(&bytes),
        Err(BodyError::AtOrAboveModulus { index: 4 })
    );
}

// #guard bodyFrame [1, 2, 3, 4, 5] == some [2, 1, 2, 3, 4, 5]
#[test]
fn the_body_frame_starts_with_its_tag() {
    let fields = [n(1), n(2), n(3), n(4), n(5)];
    assert_eq!(
        body_frame(&fields),
        Ok(vec![n(2), n(1), n(2), n(3), n(4), n(5)])
    );
}

// #guard (bodyFrame [1, 2, 3, 4]).isNone, [1, 2, 3, 4, 5, 0], [1, 2, 3, 4, modulus]
#[test]
fn a_body_frame_of_four_or_six_words_or_a_word_at_the_modulus_is_refused() {
    assert_eq!(
        body_frame(&[n(1), n(2), n(3), n(4)]),
        Err(FrameError::WrongFieldCount { count: 4 })
    );
    assert_eq!(
        body_frame(&[n(1), n(2), n(3), n(4), n(5), n(0)]),
        Err(FrameError::WrongFieldCount { count: 6 })
    );
    assert_eq!(
        body_frame(&[n(1), n(2), n(3), n(4), modulus()]),
        Err(FrameError::AtOrAboveModulus { index: 4 })
    );
}

// #guard hashFrame [7, 2, 0x41 * 256^30, 0, 0] == some [3, 2, 7, 0x41 * 256^30, 0, 0]
#[test]
fn the_plaintext_hash_frame_orders_length_before_salt() {
    let fields = [n(7), n(2), byte_at(0x41, 30), n(0), n(0)];
    let expected = vec![n(3), n(2), n(7), byte_at(0x41, 30), n(0), n(0)];
    assert_eq!(hash_frame(&fields), Ok(expected));
}

// #guard witnessFrame [7, 1, 1, 0, 0] == some [3, 1, 7, 1, 0, 0]
#[test]
fn the_circuit_hashes_words_whatever_their_padding() {
    let fields = [n(7), n(1), n(1), n(0), n(0)];
    assert_eq!(
        witness_frame(&fields),
        Ok(vec![n(3), n(1), n(7), n(1), n(0), n(0)])
    );
}

// #guard (witnessFrame [modulus, 0, 0, 0, 0]).isNone, [0, 0, 0, 0, modulus + 1]
#[test]
fn the_circuit_frame_refuses_a_word_at_or_above_the_modulus() {
    assert_eq!(
        witness_frame(&[modulus(), n(0), n(0), n(0), n(0)]),
        Err(FrameError::AtOrAboveModulus { index: 0 })
    );
    assert_eq!(
        witness_frame(&[n(0), n(0), n(0), n(0), modulus_plus(1)]),
        Err(FrameError::AtOrAboveModulus { index: 4 })
    );
}

// #guard (hashFrame [7, 1, 1, 0, 0]).isNone, [7, 94, 0, 0, 0], [7, 0, 0]
#[test]
fn the_byte_boundary_hashes_only_a_valid_encoding() {
    assert_eq!(
        hash_frame(&[n(7), n(1), n(1), n(0), n(0)]),
        Err(FrameError::Decode(DecodeError::NonzeroPadding))
    );
    assert_eq!(
        hash_frame(&[n(7), n(94), n(0), n(0), n(0)]),
        Err(FrameError::Decode(DecodeError::LengthAbove93 {
            length: n(94)
        }))
    );
    assert_eq!(
        hash_frame(&[n(7), n(0), n(0)]),
        Err(FrameError::Decode(DecodeError::WrongFieldCount {
            count: 3
        }))
    );
}

// #guard padFrame 6 7 4 == [1, 6, 7, 4]
#[test]
fn the_pad_frame_holds_its_tag_two_coordinates_and_the_position() {
    assert_eq!(
        pad_frame(&field(6), &field(7), 4),
        vec![n(1), n(6), n(7), n(4)]
    );
}

// #guard publicInputs (1, 2) (3, 4) 5 6 == [1, 2, 3, 4, 5, 6]
#[test]
fn the_public_inputs_follow_key_ephemeral_digest_hash() {
    let inputs = public_inputs(&point(1, 2), &point(3, 4), &field(5), &field(6));
    assert_eq!(inputs, (1..=6).map(field).collect::<Vec<_>>());
}

// #guard namePreimage (1, 2) 3 4 == [1, 2, 3, 4].flatMap (fun b => List.replicate 31 0 ++ [b])
#[test]
fn the_name_preimage_is_four_big_endian_words() {
    let expected: Vec<u8> = [1u8, 2, 3, 4]
        .iter()
        .flat_map(|b| [vec![0u8; 31], vec![*b]].concat())
        .collect();
    assert_eq!(name_preimage(&point(1, 2), &field(3), &field(4)), expected);
    assert_eq!(expected.len(), 128);
}

// #guard decodePoint (pointBytes generator.1.val generator.2.val) == some generator
#[test]
fn the_generator_is_accepted() {
    let g = generator();
    assert_eq!(
        decode_point(&point_bytes(&g.x.to_u256(), &g.y.to_u256())),
        Ok(g)
    );
}

// #guard (decodePoint (pointBytes (modulus + generator.1.val) generator.2.val)).isNone, and y
#[test]
fn a_coordinate_one_modulus_too_large_is_refused() {
    let g = generator();
    let (x, y) = (g.x.to_u256(), g.y.to_u256());
    assert_eq!(
        decode_point(&point_bytes(&plus_modulus(&x), &y)),
        Err(PointError::XAtOrAboveModulus)
    );
    assert_eq!(
        decode_point(&point_bytes(&x, &plus_modulus(&y))),
        Err(PointError::YAtOrAboveModulus)
    );
}

// #guard (decodePoint (pointBytes 0 1)).isNone
#[test]
fn the_identity_is_refused() {
    assert_eq!(
        decode_point(&point_bytes(&n(0), &n(1))),
        Err(PointError::Identity)
    );
}

// #guard (decodePoint (pointBytes 0 0)).isNone
#[test]
fn a_point_off_the_curve_is_refused() {
    assert_eq!(
        decode_point(&point_bytes(&n(0), &n(0))),
        Err(PointError::NotOnCurve)
    );
}

// #guard (decodePoint (pointBytes 0 (modulus - 1))).isNone
#[test]
fn a_point_of_order_two_is_outside_the_subgroup() {
    let minus_one = modulus_minus_one();
    assert_eq!(
        decode_point(&point_bytes(&n(0), &minus_one)),
        Err(PointError::NotInSubgroup)
    );
}

// private def shortYPoint, pointWithYWidth 31 / 32 / 33. At 193 times the generator, y fits in 31
// bytes: all three widths read the same integer, and only the width of 32 is accepted.
#[test]
fn a_y_coordinate_that_fits_in_31_bytes_still_needs_32_bytes() {
    let x = hex("593f71c2940417de227761dabe1fecb25dc78d10600e686a0c3d28532df31bdb");
    let y = hex("00c60917dd3b98808a42915431299129c0bd5994aa32e44d7b9b35461a7cb039");
    let with_width = |width: usize| {
        let y_bytes = y.to_be_bytes();
        let padded: Vec<u8> = if width <= 32 {
            y_bytes[32 - width..].to_vec()
        } else {
            [vec![0u8; width - 32], y_bytes.to_vec()].concat()
        };
        [word(&x), padded].concat()
    };
    let accepted = decode_point(&with_width(32)).expect("width 32 is accepted");
    assert_eq!(accepted.x.to_u256(), x);
    assert_eq!(accepted.y.to_u256(), y);
    assert_eq!(
        decode_point(&with_width(31)),
        Err(PointError::WrongLength { length: 63 })
    );
    assert_eq!(
        decode_point(&with_width(33)),
        Err(PointError::WrongLength { length: 65 })
    );
}

// #guard !onCurve (0, 0)
// #guard onCurve generator && inSubgroup generator
// #guard onCurve (0, 0 - 1) && !inSubgroup (0, 0 - 1)
#[test]
fn the_curve_and_subgroup_checks_agree_with_the_lean_cases() {
    assert!(!on_curve(&point(0, 0)));
    assert!(on_curve(&generator()) && in_subgroup(&generator()));
    let minus_one = Field::from_u64(0).sub(&Field::from_u64(1));
    let order_two = Point {
        x: field(0),
        y: minus_one,
    };
    assert!(on_curve(&order_two) && !in_subgroup(&order_two));
}

// #guard !validScalar 0 && validScalar 1 && validScalar (subgroupOrder - 1) && !validScalar subgroupOrder
#[test]
fn a_scalar_is_valid_between_zero_and_the_subgroup_order() {
    let order = subgroup_order();
    let below = hex("0e7db4ea6533afa906673b0101343b00a6682093ccc81082d0970e5ed6f72cb6");
    assert_eq!(order.checked_add(&U256::ZERO), Some(order));
    assert!(!valid_scalar(&n(0)));
    assert!(valid_scalar(&n(1)));
    assert!(valid_scalar(&below));
    assert!(!valid_scalar(&order));
}
