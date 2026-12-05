//! A block as the node sends it is read into its hash, place and mints.

mod support;

use support::{conway_block, conway_block_with_invalid, Tx};
use verifiable_encryption_history::index::{decode_block, IndexError};

const POLICY_A: [u8; 28] = [0xa1; 28];
const POLICY_B: [u8; 28] = [0xb2; 28];

#[test]
fn a_block_is_read_into_its_hash_number_slot_and_previous_block() {
    let built = conway_block(41, 9_000, [0x11; 32], &[]);
    let record = decode_block(&built.bytes).unwrap();
    assert_eq!(record.hash, built.hash);
    assert_eq!(record.number, 41);
    assert_eq!(record.slot, 9_000);
    assert_eq!(record.previous, [0x11; 32]);
    assert!(record.mints.is_empty());
}

#[test]
fn every_mint_and_burn_of_every_transaction_is_recorded_with_its_transaction_id() {
    let built = conway_block(
        7,
        70,
        [0x22; 32],
        &[
            Tx {
                mints: vec![
                    (POLICY_A, b"first".to_vec(), 1),
                    (POLICY_A, b"second".to_vec(), 5),
                ],
            },
            Tx { mints: vec![] },
            Tx {
                mints: vec![(POLICY_B, b"first".to_vec(), -1)],
            },
        ],
    );
    let record = decode_block(&built.bytes).unwrap();
    let mut recorded: Vec<_> = record
        .mints
        .iter()
        .map(|mint| (mint.tx_id, mint.policy, mint.name.clone(), mint.quantity))
        .collect();
    recorded.sort();
    let mut expected = vec![
        (built.tx_ids[0], POLICY_A, b"first".to_vec(), 1),
        (built.tx_ids[0], POLICY_A, b"second".to_vec(), 5),
        (built.tx_ids[2], POLICY_B, b"first".to_vec(), -1),
    ];
    expected.sort();
    assert_eq!(recorded, expected);
}

#[test]
fn bytes_that_are_not_a_block_are_refused() {
    // The same reader accepts a block, so that the refusal is shown to be about the bytes.
    assert!(decode_block(&conway_block(1, 2, [0; 32], &[]).bytes).is_ok());
    assert!(matches!(
        decode_block(&[0x80]),
        Err(IndexError::Undecodable(_))
    ));
    assert!(matches!(decode_block(&[]), Err(IndexError::Undecodable(_))));
}

fn two_minting_transactions() -> Vec<Tx> {
    vec![
        Tx {
            mints: vec![(POLICY_A, b"first".to_vec(), 1)],
        },
        Tx {
            mints: vec![(POLICY_B, b"second".to_vec(), 2)],
        },
    ]
}

#[test]
fn a_transaction_the_ledger_did_not_apply_contributes_no_mint() {
    let transactions = two_minting_transactions();
    // The same two transactions, once both applied and once with the first named as invalid.
    let applied = conway_block(9, 90, [0x33; 32], &transactions);
    let one_invalid = conway_block_with_invalid(9, 90, [0x33; 32], &transactions, &[0]);

    let both: Vec<_> = decode_block(&applied.bytes)
        .unwrap()
        .mints
        .iter()
        .map(|m| m.tx_id)
        .collect();
    assert_eq!(both.len(), 2);
    assert!(both.contains(&applied.tx_ids[0]) && both.contains(&applied.tx_ids[1]));

    let only: Vec<_> = decode_block(&one_invalid.bytes)
        .unwrap()
        .mints
        .iter()
        .map(|m| m.tx_id)
        .collect();
    assert_eq!(
        only,
        vec![one_invalid.tx_ids[1]],
        "the invalid transaction's mint is absent"
    );
}

#[test]
fn the_transactions_the_ledger_applied_are_recorded_in_block_order_and_the_others_are_not() {
    let built = conway_block_with_invalid(
        8,
        80,
        [0x33; 32],
        &[
            Tx { mints: vec![] },
            Tx {
                mints: vec![(POLICY_A, b"one".to_vec(), 1)],
            },
            Tx { mints: vec![] },
        ],
        &[1],
    );
    let record = decode_block(&built.bytes).unwrap();
    assert_eq!(
        record.transactions,
        vec![built.tx_ids[0], built.tx_ids[2]],
        "the second transaction did not take effect"
    );
}
