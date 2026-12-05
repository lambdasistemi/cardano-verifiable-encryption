//! What the index answers from the followed chain it holds.

mod support;

use support::{conway_block, Tx};
use verifiable_encryption_history::follow::{apply_roll_backward, apply_roll_forward, Shared};
use verifiable_encryption_history::index::Point;
use verifiable_encryption_history::protocol::{Request, Response};
use verifiable_encryption_history::serve::answer;

const POLICY: [u8; 28] = [0xa1; 28];

fn three_blocks() -> (Shared, Vec<support::Built>) {
    let mut shared = Shared::default();
    let first = conway_block(1, 10, [0; 32], &[]);
    let second = conway_block(
        2,
        12,
        first.hash,
        &[Tx {
            mints: vec![(POLICY, b"token".to_vec(), 1)],
        }],
    );
    let third = conway_block(3, 14, second.hash, &[]);
    for block in [&first, &second, &third] {
        apply_roll_forward(&mut shared, &block.bytes).unwrap();
    }
    (shared, vec![first, second, third])
}

fn block_request(hash: [u8; 32]) -> Request {
    Request::Block {
        hash: hex::encode(hash),
    }
}

fn mint_request() -> Request {
    Request::Mint {
        policy: hex::encode(POLICY),
        name: hex::encode(b"token"),
    }
}

#[test]
fn the_status_names_the_tip_the_count_and_the_rollbacks() {
    let (mut shared, blocks) = three_blocks();
    shared.node_connected = true;
    let Response::Status(status) = answer(&shared, &Request::Status) else {
        panic!("not a status");
    };
    assert_eq!(status.blocks, 3);
    assert_eq!(
        status.tip.as_ref().unwrap().hash,
        hex::encode(blocks[2].hash)
    );
    assert_eq!(status.tip.as_ref().unwrap().slot, 14);
    assert!(status.node_connected);
    assert_eq!(status.rollbacks, 0);
}

#[test]
fn a_block_is_answered_with_the_blocks_after_it_and_an_unknown_block_with_nothing() {
    let (shared, blocks) = three_blocks();
    for (position, block) in blocks.iter().enumerate() {
        let Response::Block { found: Some(found) } = answer(&shared, &block_request(block.hash))
        else {
            panic!("block {position} not found");
        };
        assert_eq!(found.blocks_after, 2 - position as u64);
        assert_eq!(found.block.hash, hex::encode(block.hash));
    }
    assert_eq!(
        answer(&shared, &block_request([0xee; 32])),
        Response::Block { found: None }
    );
}

#[test]
fn a_mint_is_answered_with_its_transaction_block_and_depth_until_a_roll_backward_removes_it() {
    let (mut shared, blocks) = three_blocks();
    let Response::Mints { found } = answer(&shared, &mint_request()) else {
        panic!("not mints");
    };
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].tx_id, hex::encode(blocks[1].tx_ids[0]));
    assert_eq!(found[0].quantity, 1);
    assert_eq!(found[0].block.block.hash, hex::encode(blocks[1].hash));
    assert_eq!(found[0].block.blocks_after, 1);

    apply_roll_backward(
        &mut shared,
        &Point::Block {
            slot: 10,
            hash: blocks[0].hash,
        },
    )
    .unwrap();

    assert_eq!(
        answer(&shared, &mint_request()),
        Response::Mints { found: vec![] }
    );
    assert_eq!(
        answer(&shared, &block_request(blocks[1].hash)),
        Response::Block { found: None }
    );
}

#[test]
fn a_request_that_is_not_a_question_is_refused_and_not_answered_as_nothing_found() {
    let (shared, _) = three_blocks();
    for request in [
        Request::Block { hash: "zz".into() },
        Request::Block {
            hash: "abcd".into(),
        },
        Request::Mint {
            policy: "abcd".into(),
            name: "00".into(),
        },
        Request::Mint {
            policy: hex::encode(POLICY),
            name: "xyz".into(),
        },
    ] {
        assert!(
            matches!(answer(&shared, &request), Response::Refused { .. }),
            "{request:?}"
        );
    }
}
