//! The encryption and the checked decryption of the released path, without proofs: what comes back,
//! what is refused and in which order, over several keys, scalars and messages.

mod support;

use ark_ec::{AffineRepr, CurveGroup};
use ark_ed_on_bls12_381::{EdwardsAffine, Fq, Fr};
use ark_ff::PrimeField;
use support::{ciphertext_of_fields, key_of, minus, modulus, plus, small, subgroup_order};
use verifiable_encryption_circuit::poseidon::{body_frame, pad_frame, sponge};
use verifiable_encryption_circuit::words::{field_from_word, field_to_word};
use verifiable_encryption_production::encryption::{
    decrypt, draw_scalar, encrypt, plaintext_hash, DecryptError, EncryptError, HashError,
    PlaintextError, PointError,
};

fn messages() -> Vec<Vec<u8>> {
    let mut all: Vec<Vec<u8>> = vec![
        vec![],
        vec![0],
        vec![0, 0, 0],
        b"A".to_vec(),
        b"A\0".to_vec(),
        (0..31).collect(),
        (0..32).collect(),
        (1..=62).collect(),
        (1..=63).collect(),
        (1..=92).collect(),
    ];
    all.push((1..=93).collect());
    all.push([vec![7u8; 90], vec![0, 0, 0]].concat());
    all.push(vec![0xff; 93]);
    all
}

#[test]
fn every_message_comes_back_as_it_went_final_zero_bytes_included() {
    for (secret_number, scalar_number, salt_number) in
        [(3, 5, 11), (77, 9, 12), (123_456, 424_242, 13)]
    {
        let (secret, key) = key_of(secret_number);
        for message in messages() {
            let encryption = encrypt(&key, &small(scalar_number), &small(salt_number), &message)
                .unwrap_or_else(|error| panic!("{} bytes: {error:?}", message.len()));
            let recovered = decrypt(
                &secret,
                &encryption.ciphertext(),
                &encryption.plaintext_hash,
            )
            .unwrap_or_else(|error| panic!("{} bytes: {error:?}", message.len()));
            assert_eq!(recovered, message, "{} bytes", message.len());
        }
    }
}

#[test]
fn a_message_and_the_same_message_with_a_final_zero_differ_in_hash_and_ciphertext_and_each_keeps_its_length(
) {
    let (secret, key) = key_of(41);
    let first = encrypt(&key, &small(8), &small(2), b"A").unwrap();
    let second = encrypt(&key, &small(8), &small(2), b"A\0").unwrap();
    assert_ne!(first.plaintext_hash, second.plaintext_hash);
    assert_ne!(first.ciphertext(), second.ciphertext());
    assert_eq!(
        decrypt(&secret, &first.ciphertext(), &first.plaintext_hash).unwrap(),
        b"A"
    );
    assert_eq!(
        decrypt(&secret, &second.ciphertext(), &second.plaintext_hash).unwrap(),
        b"A\0"
    );
    // Each ciphertext opens to its own message only: the other message's hash is refused.
    assert_eq!(
        decrypt(&secret, &first.ciphertext(), &second.plaintext_hash),
        Err(DecryptError::HashMismatch)
    );
}

#[test]
fn the_ciphertext_publishes_the_ephemeral_point_the_masked_fields_and_the_binding_of_the_public_inputs(
) {
    for (secret_number, scalar_number) in [(3u64, 5u64), (900, 31)] {
        let (secret, key) = key_of(secret_number);
        let message: Vec<u8> = (1..=40).collect();
        let salt = small(99);
        let encryption = encrypt(&key, &small(scalar_number), &salt, &message).unwrap();

        // E = e·G and the shared point is e·key = sk·E (the equation both parties rely on).
        let e = Fr::from_be_bytes_mod_order(&small(scalar_number));
        let sk = Fr::from_be_bytes_mod_order(&secret);
        let ephemeral = (EdwardsAffine::generator() * e).into_affine();
        let shared = (ephemeral * sk).into_affine();
        let bytes =
            |point: &EdwardsAffine| [field_to_word(&point.x), field_to_word(&point.y)].concat();
        assert_eq!(encryption.ephemeral.to_vec(), bytes(&ephemeral));
        assert_eq!(encryption.shared.to_vec(), bytes(&shared));

        // Each pad is the Poseidon of the pad frame; each body word is the field plus its pad.
        for i in 0..5 {
            let pad = sponge(&pad_frame(shared.y, ephemeral.y, i));
            assert_eq!(encryption.pads[i], field_to_word(&pad), "pad {i}");
            let field = field_from_word(&encryption.fields[i]).unwrap();
            assert_eq!(
                encryption.body[i],
                field_to_word(&(field + pad)),
                "body {i}"
            );
        }
        assert_eq!(encryption.fields[0], salt);
        assert_eq!(encryption.fields[1], small(message.len() as u64));
        assert_eq!(
            encryption.plaintext_hash,
            plaintext_hash(&salt, &message).unwrap()
        );

        // The ciphertext is E then the body; the public inputs are key, E, digest, hash.
        let body_words = encryption.body.map(|word| field_from_word(&word).unwrap());
        let digest = field_to_word(&sponge(&body_frame(&body_words)));
        assert_eq!(encryption.body_digest, digest);
        let ciphertext = encryption.ciphertext();
        assert_eq!(ciphertext[..64], encryption.ephemeral);
        assert_eq!(ciphertext[64..], encryption.body.concat());
        assert_eq!(
            encryption.public_inputs,
            [
                key.to_vec(),
                encryption.ephemeral.to_vec(),
                digest.to_vec(),
                encryption.plaintext_hash.to_vec()
            ]
            .concat()
        );
        assert_eq!(encryption.scalar, small(scalar_number));
    }
}

/// A point on the curve that is outside the prime-order subgroup, as 64 bytes.
fn point_outside_the_subgroup() -> [u8; 64] {
    for x in 2u64.. {
        let candidate = EdwardsAffine::get_point_from_y_unchecked(Fq::from(x), false);
        if let Some(point) = candidate {
            if point.is_on_curve() && !point.is_in_correct_subgroup_assuming_on_curve() {
                return [field_to_word(&point.x), field_to_word(&point.y)]
                    .concat()
                    .try_into()
                    .unwrap();
            }
        }
    }
    unreachable!()
}

/// Sixty-four bytes that are each of the ways a point is refused, with the refusal.
fn refused_points() -> Vec<(Vec<u8>, PointError)> {
    let (_, key) = key_of(5);
    let identity = [small(0), small(1)].concat();
    let order_two = [small(0), minus(modulus(), 1)].concat();
    let mut off_curve = key;
    off_curve[63] ^= 1;
    let mut non_canonical_x = key.to_vec();
    non_canonical_x[..32].copy_from_slice(&modulus());
    let mut non_canonical_y = key.to_vec();
    non_canonical_y[32..].copy_from_slice(&plus(modulus(), 5));
    vec![
        (vec![], PointError::Length { length: 0 }),
        (key[..63].to_vec(), PointError::Length { length: 63 }),
        (
            [key.to_vec(), vec![0]].concat(),
            PointError::Length { length: 65 },
        ),
        (
            non_canonical_x,
            PointError::NonCanonical { coordinate: "x" },
        ),
        (
            non_canonical_y,
            PointError::NonCanonical { coordinate: "y" },
        ),
        (off_curve.to_vec(), PointError::NotOnCurve),
        (identity, PointError::Identity),
        (order_two, PointError::NotInSubgroup),
        (
            point_outside_the_subgroup().to_vec(),
            PointError::NotInSubgroup,
        ),
    ]
}

#[test]
fn encrypt_refuses_every_key_that_is_not_a_point_of_the_subgroup_and_says_which_way() {
    for (bytes, expected) in refused_points() {
        assert_eq!(
            encrypt(&bytes, &small(5), &small(1), b"hello").unwrap_err(),
            EncryptError::Key(expected.clone()),
            "{expected:?}"
        );
    }
}

#[test]
fn encrypt_refuses_a_message_over_93_bytes_a_salt_at_the_modulus_and_a_scalar_outside_one_to_s_minus_one(
) {
    let (_, key) = key_of(5);
    assert_eq!(
        encrypt(&key, &small(5), &small(1), &[0u8; 94]).unwrap_err(),
        EncryptError::Hash(HashError::TooLong { length: 94 })
    );
    assert_eq!(
        encrypt(&key, &small(5), &modulus(), b"x").unwrap_err(),
        EncryptError::Hash(HashError::SaltNotBelowModulus)
    );
    for scalar in [
        [0u8; 32],
        subgroup_order(),
        plus(subgroup_order(), 1),
        [0xff; 32],
    ] {
        assert_eq!(
            encrypt(&key, &scalar, &small(1), b"x").unwrap_err(),
            EncryptError::InvalidScalar,
            "{scalar:?}"
        );
    }
    assert!(encrypt(&key, &minus(subgroup_order(), 1), &small(1), b"x").is_ok());
    assert!(encrypt(&key, &small(1), &minus(modulus(), 1), &[0u8; 93]).is_ok());
}

fn sealed() -> (Vec<u8>, Vec<u8>, [u8; 32], [u8; 32]) {
    let (secret, key) = key_of(17);
    let encryption = encrypt(&key, &small(23), &small(4), b"a message to open").unwrap();
    (
        secret.to_vec(),
        encryption.ciphertext().to_vec(),
        encryption.plaintext_hash,
        secret,
    )
}

#[test]
fn decrypt_refuses_a_secret_key_that_is_not_32_bytes_or_not_a_scalar() {
    let (_, ciphertext, hash, _) = sealed();
    for secret in [vec![], vec![1u8; 31], vec![1u8; 33]] {
        assert_eq!(
            decrypt(&secret, &ciphertext, &hash),
            Err(DecryptError::SecretLength {
                length: secret.len()
            })
        );
    }
    for secret in [
        [0u8; 32],
        subgroup_order(),
        plus(subgroup_order(), 1),
        [0xff; 32],
    ] {
        assert_eq!(
            decrypt(&secret, &ciphertext, &hash),
            Err(DecryptError::SecretNotScalar),
            "{secret:?}"
        );
    }
}

#[test]
fn decrypt_refuses_a_ciphertext_of_the_wrong_length() {
    let (secret, ciphertext, hash, _) = sealed();
    for length in [0, 63, 64, 223, 225, 288] {
        let mut file = ciphertext.clone();
        file.resize(length, 0);
        assert_eq!(
            decrypt(&secret, &file, &hash),
            Err(DecryptError::CiphertextLength { length }),
            "{length}"
        );
    }
}

#[test]
fn decrypt_checks_the_ephemeral_point_before_anything_else_of_the_ciphertext_and_before_the_hash() {
    let (secret, ciphertext, hash, _) = sealed();
    let wrong_hash = plus(hash, 1);
    for (point, expected) in refused_points().into_iter().filter(|(p, _)| p.len() == 64) {
        let mut file = ciphertext.clone();
        file[..64].copy_from_slice(&point);
        // A body word at the modulus and a wrong hash are also present: the point is refused first.
        file[64..96].copy_from_slice(&modulus());
        assert_eq!(
            decrypt(&secret, &file, &wrong_hash),
            Err(DecryptError::Ephemeral(expected.clone())),
            "{expected:?}"
        );
    }
}

#[test]
fn decrypt_refuses_each_body_word_at_or_above_the_modulus_before_the_hash() {
    let (secret, ciphertext, hash, _) = sealed();
    let wrong_hash = plus(hash, 1);
    for index in 0..5 {
        for word in [modulus(), plus(modulus(), 1), [0xff; 32]] {
            let mut file = ciphertext.clone();
            file[64 + 32 * index..96 + 32 * index].copy_from_slice(&word);
            assert_eq!(
                decrypt(&secret, &file, &wrong_hash),
                Err(DecryptError::BodyNotBelowModulus { index }),
                "word {index}"
            );
        }
    }
    // The largest canonical word is not refused for its size: it fails the hash instead.
    let mut file = ciphertext;
    file[64..96].copy_from_slice(&minus(modulus(), 1));
    assert_eq!(
        decrypt(&secret, &file, &hash),
        Err(DecryptError::HashMismatch)
    );
}

#[test]
fn decrypt_with_another_secret_key_or_another_hash_or_one_changed_body_word_is_a_hash_mismatch() {
    let (secret, ciphertext, hash, _) = sealed();
    assert_eq!(
        decrypt(&secret, &ciphertext, &hash).unwrap(),
        b"a message to open"
    );
    let other_secret = small(18);
    assert_eq!(
        decrypt(&other_secret, &ciphertext, &hash),
        Err(DecryptError::HashMismatch)
    );
    assert_eq!(
        decrypt(&secret, &ciphertext, &plus(hash, 1)),
        Err(DecryptError::HashMismatch)
    );
    for index in 0..5 {
        let mut file = ciphertext.clone();
        file[64 + 32 * index + 31] ^= 1;
        assert_eq!(
            decrypt(&secret, &file, &hash),
            Err(DecryptError::HashMismatch),
            "word {index}"
        );
    }
}

#[test]
fn decrypt_checks_length_slots_and_padding_of_fields_whose_hash_is_right_and_the_hash_first() {
    let (secret, key) = key_of(29);
    let slot = |byte: u8, at: usize| {
        let mut word = [0u8; 32];
        word[at] = byte;
        word
    };
    let modulus_word = modulus();
    // [salt, length, slot a, slot b, slot c]
    let cases: Vec<([[u8; 32]; 5], PlaintextError)> = vec![
        (
            [small(1), small(94), small(0), small(0), small(0)],
            PlaintextError::LengthOverMaximum,
        ),
        (
            [
                small(1),
                minus(modulus_word, 1),
                small(0),
                small(0),
                small(0),
            ],
            PlaintextError::LengthOverMaximum,
        ),
        (
            [small(1), small(3), slot(1, 0), small(0), small(0)],
            PlaintextError::SlotTooWide { slot: 0 },
        ),
        (
            [small(1), small(40), small(0), slot(1, 0), small(0)],
            PlaintextError::SlotTooWide { slot: 1 },
        ),
        (
            [small(1), small(40), small(0), small(0), slot(2, 0)],
            PlaintextError::SlotTooWide { slot: 2 },
        ),
        (
            // length 2, a byte after it in the first slot
            [small(1), small(2), slot(9, 5), small(0), small(0)],
            PlaintextError::NonZeroPadding,
        ),
        (
            // length 40: the second slot holds 9 bytes; a byte after the 9th is padding
            [small(1), small(40), small(0), slot(1, 20), small(0)],
            PlaintextError::NonZeroPadding,
        ),
        (
            // length 0 with anything at all
            [small(1), small(0), small(0), small(0), small(1)],
            PlaintextError::NonZeroPadding,
        ),
    ];
    for (fields, expected) in cases {
        let (file, hash) = ciphertext_of_fields(&key, &small(7), &fields);
        assert_eq!(
            decrypt(&secret, &file, &hash),
            Err(DecryptError::Plaintext(expected.clone())),
            "{expected:?}"
        );
        // The hash is compared before the fields are read as a message.
        assert_eq!(
            decrypt(&secret, &file, &plus(hash, 1)),
            Err(DecryptError::HashMismatch),
            "{expected:?}"
        );
    }
}

#[test]
fn the_ephemeral_scalar_is_drawn_below_the_subgroup_order_and_never_zero_and_never_reduced() {
    let order = subgroup_order();
    let mut source = support::Listed::new(vec![
        [0u8; 32],
        order,
        plus(order, 1),
        [0xff; 32],
        small(11),
        small(12),
    ]);
    let scalar = draw_scalar(&mut |bytes| source.draw(bytes)).unwrap();
    // The draw of all ones is cut to the bit length of the order and may be kept or discarded,
    // but whatever is returned is in range and was one of the listed draws after masking.
    assert_ne!(scalar, [0u8; 32]);
    assert!(scalar < order, "{scalar:?}");
    assert!(source.asked >= 5 && source.asked <= 6, "{}", source.asked);
}

#[test]
fn the_ephemeral_scalar_comes_from_the_source_and_a_failing_source_is_a_refusal() {
    let mut source = support::Listed::new(vec![]);
    let error = draw_scalar(&mut |bytes| source.draw(bytes)).unwrap_err();
    assert!(error.0.contains("spent"), "{error}");
    let mut seen = std::collections::HashSet::new();
    for n in 1..20u64 {
        let mut source = support::Listed::new(vec![small(n)]);
        let scalar = draw_scalar(&mut |bytes| source.draw(bytes)).unwrap();
        assert_eq!(scalar, small(n));
        seen.insert(scalar);
    }
    assert_eq!(seen.len(), 19);
    // The top draw below the order passes unchanged.
    let top = minus(subgroup_order(), 1);
    let mut source = support::Listed::new(vec![top]);
    assert_eq!(draw_scalar(&mut |bytes| source.draw(bytes)).unwrap(), top);
}

#[test]
fn the_negated_secret_opens_an_honest_ciphertext_because_the_pads_use_only_the_y_coordinate() {
    for secret_number in [3u64, 17, 123_456] {
        let (secret, key) = key_of(secret_number);
        let message = b"opened by the secret and by its negation".to_vec();
        let encryption = encrypt(&key, &small(23), &small(4), &message).unwrap();
        // s - sk: the secret of the negated public key.
        let negated = support::subgroup_order_minus(&secret);
        assert_ne!(negated, secret);
        assert_eq!(
            decrypt(
                &negated,
                &encryption.ciphertext(),
                &encryption.plaintext_hash
            )
            .unwrap(),
            message,
            "the negated secret of {secret_number}"
        );
        // Control: a secret unrelated to the key still fails.
        assert_eq!(
            decrypt(
                &small(secret_number + 1),
                &encryption.ciphertext(),
                &encryption.plaintext_hash
            ),
            Err(DecryptError::HashMismatch)
        );
    }
}
