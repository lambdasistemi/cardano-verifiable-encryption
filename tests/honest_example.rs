//! The honest example: encryption satisfies the circuit (`encrypt_satisfies_circuit`), the key
//! holder reads back what was encrypted (`decrypt_encrypt`), and the recovered bytes are compared
//! with the bytes given to the encoder, never with a decoded copy of the output.

mod support;

use support::honest::{encrypt_to_recipient, honest, recipient, salt};
use support::inputs::SOURCE;
use verifiable_encryption::reference::blake2b::blake2b_256;
use verifiable_encryption::reference::byte_format::name_preimage;
use verifiable_encryption::reference::encryption::{decrypt, Ciphertext};

#[test]
fn the_example_source_ends_in_a_zero_byte() {
    assert_eq!(SOURCE.last(), Some(&0));
}

// theorem encrypt_satisfies_circuit
#[test]
fn an_honest_encryption_satisfies_all_four_equations_of_the_circuit() {
    let equations = honest().equations;
    assert!(equations.ephemeral_binding);
    assert!(equations.masking);
    assert!(equations.digest_binding);
    assert!(equations.hash_binding);
}

// theorem decrypt_encrypt, at the byte boundary
#[test]
fn the_key_holder_recovers_the_source_bytes_including_the_final_zero() {
    let encrypted = honest();
    let ciphertext = Ciphertext {
        ephemeral: encrypted.ephemeral,
        body: encrypted.body,
    };
    let recovered = decrypt(&recipient().secret, &ciphertext).unwrap();
    assert_eq!(recovered.bytes, SOURCE);
    assert_eq!(recovered.salt, salt());
}

#[test]
fn every_length_from_zero_to_93_is_recovered_unchanged() {
    for length in 0..=93usize {
        let mut source: Vec<u8> = (0..length).map(|i| (i % 250 + 1) as u8).collect();
        if let Some(last) = source.last_mut() {
            *last = 0;
        }
        let encrypted = encrypt_to_recipient(&source);
        let ciphertext = Ciphertext {
            ephemeral: encrypted.ephemeral,
            body: encrypted.body,
        };
        let recovered = decrypt(&recipient().secret, &ciphertext).unwrap();
        assert_eq!(recovered.bytes, source, "length {length}");
    }
}

#[test]
fn two_messages_that_differ_by_a_final_zero_differ_in_fields_and_hash() {
    let short = encrypt_to_recipient(b"ab");
    let long = encrypt_to_recipient(b"ab\0");
    assert_ne!(short.packed, long.packed);
    assert_ne!(short.plaintext_hash, long.plaintext_hash);
    assert_ne!(short.body, long.body);
    assert_ne!(short.name, long.name);
}

#[test]
fn the_name_is_blake2b_256_of_the_128_byte_preimage() {
    let encrypted = honest();
    let preimage = name_preimage(
        &encrypted.ephemeral,
        &encrypted.body_digest,
        &encrypted.plaintext_hash,
    );
    assert_eq!(preimage.len(), 128);
    assert_eq!(encrypted.name_preimage, preimage);
    assert_eq!(encrypted.name, blake2b_256(&preimage));
}

#[test]
fn a_body_that_is_not_the_one_encrypted_is_not_recovered() {
    let encrypted = honest();
    let mut body = encrypted.body;
    body[2] = body[2].add(&verifiable_encryption::reference::field::Field::one());
    let ciphertext = Ciphertext {
        ephemeral: encrypted.ephemeral,
        body,
    };
    let recovered = decrypt(&recipient().secret, &ciphertext);
    assert_ne!(recovered.map(|d| d.bytes), Ok(SOURCE.to_vec()));
}
