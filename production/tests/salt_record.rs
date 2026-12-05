//! The salt record: a fixed layout, a record per salt, and a refusal of every malformed record.

mod support;

use support::{minus, modulus, plus};
use verifiable_encryption_production::record::{
    encode_salt_record, parse_salt_record, RecordError, SALT_RECORD_BYTES,
};

fn some_salt() -> [u8; 32] {
    let mut salt = [0u8; 32];
    for (i, byte) in salt.iter_mut().enumerate().skip(1) {
        *byte = i as u8 * 7;
    }
    salt
}

#[test]
fn a_record_gives_back_its_salt_and_two_salts_give_two_records() {
    let first = some_salt();
    let mut second = first;
    second[31] ^= 1;
    let (a, b) = (encode_salt_record(&first), encode_salt_record(&second));
    assert_eq!(a.len(), SALT_RECORD_BYTES);
    assert_ne!(a, b);
    assert_eq!(parse_salt_record(&a), Ok(first));
    assert_eq!(parse_salt_record(&b), Ok(second));
    let top = minus(modulus(), 1);
    assert_eq!(parse_salt_record(&encode_salt_record(&top)), Ok(top));
    assert_eq!(
        parse_salt_record(&encode_salt_record(&[0u8; 32])),
        Ok([0u8; 32])
    );
}

#[test]
fn the_salt_bytes_are_in_the_record_so_that_it_is_not_a_hash_or_a_key_by_accident() {
    let salt = some_salt();
    let record = encode_salt_record(&salt);
    assert!(record.windows(32).any(|window| window == salt));
    assert_ne!(
        record[..8],
        [0u8; 8],
        "a record starts with its tag, not with the salt"
    );
}

#[test]
fn a_malformed_record_is_refused_for_its_own_reason() {
    let record = encode_salt_record(&some_salt()).to_vec();
    for length in [0, 1, 8, 32, 39] {
        assert_eq!(
            parse_salt_record(&record[..length]),
            Err(RecordError::Length { length }),
            "a record cut to {length} bytes"
        );
    }
    let mut long = record.clone();
    long.push(0);
    assert_eq!(
        parse_salt_record(&long),
        Err(RecordError::Length { length: 41 })
    );
    let mut other_tag = record.clone();
    other_tag[0] ^= 0x20;
    assert_eq!(parse_salt_record(&other_tag), Err(RecordError::Magic));
    // A bare salt word padded to the length of a record is not a record.
    let mut bare = vec![0u8; 8];
    bare.extend_from_slice(&some_salt());
    assert_eq!(parse_salt_record(&bare), Err(RecordError::Magic));
    for bad in [modulus(), plus(modulus(), 1), [0xff; 32]] {
        let mut above = record[..8].to_vec();
        above.extend_from_slice(&bad);
        assert_eq!(
            parse_salt_record(&above),
            Err(RecordError::SaltNotBelowModulus)
        );
    }
}
