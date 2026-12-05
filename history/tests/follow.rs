//! What the follower does with the two events a node sends: a block, and a roll-backward.

mod support;

use support::{conway_block, Tx};
use verifiable_encryption_history::follow::{apply_roll_backward, apply_roll_forward, Shared};
use verifiable_encryption_history::index::{IndexError, Point};

const POLICY: [u8; 28] = [0xa1; 28];

fn mint_tx() -> Tx {
    Tx {
        mints: vec![(POLICY, b"token".to_vec(), 1)],
    }
}

#[test]
fn a_roll_backward_removes_the_blocks_after_its_point_and_their_mints_from_what_is_answered() {
    let mut shared = Shared::default();
    let first = conway_block(1, 10, [0; 32], &[]);
    let second = conway_block(2, 12, first.hash, &[mint_tx()]);
    let third = conway_block(3, 14, second.hash, &[]);
    for block in [&first, &second, &third] {
        apply_roll_forward(&mut shared, &block.bytes).unwrap();
    }
    assert_eq!(shared.state.len(), 3);
    assert_eq!(shared.state.mints(&POLICY, b"token").len(), 1);

    apply_roll_backward(
        &mut shared,
        &Point::Block {
            slot: 10,
            hash: first.hash,
        },
    )
    .unwrap();

    assert_eq!(shared.state.len(), 1);
    assert_eq!(shared.state.tip().unwrap().hash, first.hash);
    assert!(shared.state.mints(&POLICY, b"token").is_empty());
    assert_eq!(shared.state.blocks_after(&second.hash), None);
    assert_eq!(shared.state.blocks_after(&third.hash), None);
    assert_eq!(shared.rollbacks, 1);
}

#[test]
fn a_roll_backward_that_drops_nothing_is_not_counted() {
    let mut shared = Shared::default();
    let first = conway_block(1, 10, [0; 32], &[]);
    apply_roll_forward(&mut shared, &first.bytes).unwrap();
    apply_roll_backward(
        &mut shared,
        &Point::Block {
            slot: 10,
            hash: first.hash,
        },
    )
    .unwrap();
    assert_eq!(shared.rollbacks, 0);
    assert_eq!(shared.state.len(), 1);
}

#[test]
fn a_roll_backward_to_the_start_of_the_chain_empties_it() {
    let mut shared = Shared::default();
    let first = conway_block(1, 10, [0; 32], &[mint_tx()]);
    apply_roll_forward(&mut shared, &first.bytes).unwrap();
    apply_roll_backward(&mut shared, &Point::Origin).unwrap();
    assert!(shared.state.is_empty());
    assert_eq!(shared.rollbacks, 1);
}

#[test]
fn a_roll_backward_to_an_unknown_point_is_refused() {
    let mut shared = Shared::default();
    let first = conway_block(1, 10, [0; 32], &[]);
    apply_roll_forward(&mut shared, &first.bytes).unwrap();
    assert_eq!(
        apply_roll_backward(
            &mut shared,
            &Point::Block {
                slot: 11,
                hash: [0xee; 32]
            }
        ),
        Err(IndexError::UnknownRollbackPoint)
    );
    assert_eq!(shared.state.len(), 1);
}
