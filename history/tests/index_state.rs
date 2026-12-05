//! The followed chain: what a roll-forward adds and what a roll-backward removes.

mod support;

use support::record;
use verifiable_encryption_history::index::{IndexError, IndexState, Point};

const POLICY: [u8; 28] = [0xaa; 28];
const OTHER_POLICY: [u8; 28] = [0xbb; 28];

fn point_of(block: &verifiable_encryption_history::index::BlockRecord) -> Point {
    Point::Block {
        slot: block.slot,
        hash: block.hash,
    }
}

/// Five blocks. A token mint is in blocks 2 and 4, another token under the same policy in block 3,
/// the same name under another policy in block 1.
fn five_blocks() -> (
    IndexState,
    Vec<verifiable_encryption_history::index::BlockRecord>,
) {
    let mut blocks = Vec::new();
    let mut previous = [0u8; 32];
    for (number, mints) in [
        (0u64, vec![]),
        (1, vec![(OTHER_POLICY, &b"token"[..], 1)]),
        (2, vec![(POLICY, &b"token"[..], 1)]),
        (3, vec![(POLICY, &b"another"[..], 1)]),
        (4, vec![(POLICY, &b"token"[..], -1)]),
    ] {
        let block = record(number, previous, &mints);
        previous = block.hash;
        blocks.push(block);
    }
    let mut state = IndexState::new();
    for block in &blocks {
        state.roll_forward(block.clone()).unwrap();
    }
    (state, blocks)
}

#[test]
fn blocks_after_counts_the_blocks_that_follow_on_the_followed_chain() {
    let (state, blocks) = five_blocks();
    assert_eq!(state.len(), 5);
    for (position, block) in blocks.iter().enumerate() {
        assert_eq!(state.blocks_after(&block.hash), Some(4 - position as u64));
    }
    assert_eq!(state.blocks_after(&[0xee; 32]), None);
}

#[test]
fn mints_are_found_by_policy_and_name_with_their_blocks() {
    let (state, blocks) = five_blocks();
    let found = state.mints(&POLICY, b"token");
    let numbers: Vec<u64> = found.iter().map(|(block, _)| block.number).collect();
    assert_eq!(numbers, vec![2, 4]);
    assert_eq!(found[0].1.quantity, 1);
    assert_eq!(found[1].1.quantity, -1);
    assert_eq!(state.mints(&POLICY, b"another").len(), 1);
    assert_eq!(
        state.mints(&OTHER_POLICY, b"token")[0].0.hash,
        blocks[1].hash
    );
    assert!(state.mints(&POLICY, b"absent").is_empty());
}

#[test]
fn a_roll_backward_drops_the_blocks_after_the_point_and_their_mints() {
    let (mut state, blocks) = five_blocks();
    let dropped = state.roll_backward(&point_of(&blocks[2])).unwrap();
    assert_eq!(dropped, 2);
    assert_eq!(state.len(), 3);
    assert_eq!(state.tip().unwrap().hash, blocks[2].hash);
    assert_eq!(state.blocks_after(&blocks[3].hash), None);
    assert_eq!(state.blocks_after(&blocks[4].hash), None);
    assert_eq!(state.blocks_after(&blocks[2].hash), Some(0));
    let numbers: Vec<u64> = state
        .mints(&POLICY, b"token")
        .iter()
        .map(|(block, _)| block.number)
        .collect();
    assert_eq!(numbers, vec![2], "the mint in block 4 left with its block");
    assert!(
        state.mints(&POLICY, b"another").is_empty(),
        "the mint in block 3 left with its block"
    );
}

#[test]
fn a_roll_backward_to_the_tip_drops_nothing() {
    let (mut state, blocks) = five_blocks();
    assert_eq!(state.roll_backward(&point_of(&blocks[4])).unwrap(), 0);
    assert_eq!(state.len(), 5);
}

#[test]
fn a_roll_backward_to_the_start_of_the_chain_drops_every_block() {
    let (mut state, blocks) = five_blocks();
    assert_eq!(state.roll_backward(&Point::Origin).unwrap(), 5);
    assert!(state.is_empty());
    assert!(state.mints(&POLICY, b"token").is_empty());
    assert_eq!(state.blocks_after(&blocks[0].hash), None);
}

#[test]
fn a_roll_backward_to_a_point_off_the_chain_is_refused_and_changes_nothing() {
    let (mut state, blocks) = five_blocks();
    let off_chain = Point::Block {
        slot: 12,
        hash: [0xee; 32],
    };
    assert_eq!(
        state.roll_backward(&off_chain),
        Err(IndexError::UnknownRollbackPoint)
    );
    // The slot of a block on the chain with a hash it does not have is also off the chain.
    let wrong_hash = Point::Block {
        slot: blocks[2].slot,
        hash: [0xee; 32],
    };
    assert_eq!(
        state.roll_backward(&wrong_hash),
        Err(IndexError::UnknownRollbackPoint)
    );
    assert_eq!(state.len(), 5);
}

#[test]
fn after_a_roll_backward_the_chain_continues_from_the_point_on_another_branch() {
    let (mut state, blocks) = five_blocks();
    state.roll_backward(&point_of(&blocks[2])).unwrap();
    let branch = record(3, blocks[2].hash, &[(POLICY, &b"token"[..], 1)]);
    let mut branch = branch;
    branch.hash[31] = 0x99;
    state.roll_forward(branch.clone()).unwrap();
    assert_eq!(state.len(), 4);
    assert_eq!(
        state.blocks_after(&blocks[3].hash),
        None,
        "the dropped block stays dropped"
    );
    assert_eq!(state.blocks_after(&branch.hash), Some(0));
}

#[test]
fn a_block_that_does_not_extend_the_tip_is_refused_and_changes_nothing() {
    let (mut state, blocks) = five_blocks();
    let stray = record(5, blocks[1].hash, &[]);
    assert_eq!(state.roll_forward(stray), Err(IndexError::DoesNotExtend));
    assert_eq!(state.len(), 5);
}
