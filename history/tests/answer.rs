//! What the index answers from the followed chain it holds.

mod support;

use support::{conway_block, Tx};
use verifiable_encryption_history::follow::{
    apply_roll_backward, apply_roll_forward, NodeTip, Shared,
};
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

/// The index is connected to its node and holds the node's newest block.
fn connected(shared: &mut Shared, tip: NodeTip) {
    shared.node_connected = true;
    shared.node_tip = tip;
}

fn search_request(name: &[u8], transaction: Option<[u8; 32]>) -> Request {
    Request::Search {
        policy: hex::encode(POLICY),
        name: hex::encode(name),
        transaction: transaction.map(hex::encode),
    }
}

#[test]
fn the_status_names_the_network_magic_of_the_node_followed() {
    let (mut shared, _) = three_blocks();
    shared.network_magic = 42;
    let Response::Status(status) = answer(&shared, &Request::Status) else {
        panic!("not a status");
    };
    assert_eq!(status.network_magic, 42);
}

#[test]
fn a_search_answers_the_tip_and_everything_the_transaction_mints_under_the_policy() {
    let mut shared = Shared::default();
    let first = conway_block(1, 10, [0; 32], &[]);
    let second = conway_block(
        2,
        12,
        first.hash,
        &[Tx {
            mints: vec![
                (POLICY, b"token".to_vec(), 1),
                (POLICY, b"another".to_vec(), 5),
                ([0xb2; 28], b"token".to_vec(), 7),
            ],
        }],
    );
    let third = conway_block(3, 14, second.hash, &[]);
    for block in [&first, &second, &third] {
        apply_roll_forward(&mut shared, &block.bytes).unwrap();
    }
    connected(&mut shared, third.tip());
    let Response::Search { tip, found, .. } = answer(&shared, &search_request(b"token", None))
    else {
        panic!("not a search answer");
    };
    let tip = tip.expect("a tip");
    assert_eq!((tip.hash, tip.number), (hex::encode(third.hash), 3));
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].tx_id, hex::encode(second.tx_ids[0]));
    assert_eq!(found[0].block.block.hash, hex::encode(second.hash));
    assert_eq!(found[0].block.block.number, 2);
    assert_eq!(found[0].block.blocks_after, 1);
    // Everything under the policy, and nothing under another policy.
    let mut minted: Vec<(String, i64)> = found[0]
        .minted
        .iter()
        .map(|each| (each.name.clone(), each.quantity))
        .collect();
    minted.sort();
    let mut expected = vec![(hex::encode(b"another"), 5), (hex::encode(b"token"), 1)];
    expected.sort();
    assert_eq!(minted, expected);
}

#[test]
fn a_search_finds_a_burn_of_the_name_as_a_negative_quantity_beside_the_mint() {
    let mut shared = Shared::default();
    let first = conway_block(
        1,
        10,
        [0; 32],
        &[Tx {
            mints: vec![(POLICY, b"token".to_vec(), 1)],
        }],
    );
    let second = conway_block(
        2,
        12,
        first.hash,
        &[Tx {
            mints: vec![(POLICY, b"token".to_vec(), -1)],
        }],
    );
    for block in [&first, &second] {
        apply_roll_forward(&mut shared, &block.bytes).unwrap();
    }
    connected(&mut shared, second.tip());
    let Response::Search { found, .. } = answer(&shared, &search_request(b"token", None)) else {
        panic!("not a search answer");
    };
    let quantities: Vec<i64> = found
        .iter()
        .map(|hit| {
            assert_eq!(hit.minted.len(), 1);
            hit.minted[0].quantity
        })
        .collect();
    assert_eq!(quantities, vec![1, -1], "oldest block first");
}

#[test]
fn a_search_narrowed_to_a_transaction_names_only_that_transaction() {
    let mut shared = Shared::default();
    let first = conway_block(
        1,
        10,
        [0; 32],
        &[Tx {
            mints: vec![(POLICY, b"token".to_vec(), 1)],
        }],
    );
    let second = conway_block(
        2,
        12,
        first.hash,
        &[Tx {
            mints: vec![(POLICY, b"token".to_vec(), -1)],
        }],
    );
    for block in [&first, &second] {
        apply_roll_forward(&mut shared, &block.bytes).unwrap();
    }
    connected(&mut shared, second.tip());
    let narrowed = search_request(b"token", Some(second.tx_ids[0]));
    let Response::Search { found, .. } = answer(&shared, &narrowed) else {
        panic!("not a search answer");
    };
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].tx_id, hex::encode(second.tx_ids[0]));
    let absent = search_request(b"token", Some([0xee; 32]));
    let Response::Search { found, tip, .. } = answer(&shared, &absent) else {
        panic!("not a search answer");
    };
    assert!(found.is_empty());
    assert!(tip.is_some(), "an empty search still names the tip");
}

#[test]
fn a_search_on_a_chain_a_roll_backward_emptied_finds_nothing_and_has_no_tip() {
    let (mut shared, _) = three_blocks();
    apply_roll_backward(&mut shared, &Point::Origin).unwrap();
    connected(&mut shared, NodeTip::Origin);
    assert_eq!(
        answer(&shared, &search_request(b"token", None)),
        Response::Search {
            tip: None,
            found: vec![],
            incomplete: None
        }
    );
}

#[test]
fn a_search_that_is_not_a_question_is_refused() {
    let (shared, _) = three_blocks();
    for request in [
        Request::Search {
            policy: "abcd".into(),
            name: "00".into(),
            transaction: None,
        },
        Request::Search {
            policy: hex::encode(POLICY),
            name: "xyz".into(),
            transaction: None,
        },
        Request::Search {
            policy: hex::encode(POLICY),
            name: "00".into(),
            transaction: Some("abcd".into()),
        },
    ] {
        assert!(
            matches!(answer(&shared, &request), Response::Refused { .. }),
            "{request:?}"
        );
    }
}

/// A transaction that is not any other: transactions with the same body have the same identifier.
fn distinct(number: u8) -> Tx {
    Tx {
        mints: vec![([0xc0 + number; 28], b"distinct".to_vec(), i64::from(number))],
    }
}

fn transaction_request(tx_id: [u8; 32]) -> Request {
    Request::Transaction {
        tx_id: hex::encode(tx_id),
    }
}

#[test]
fn a_transaction_is_answered_with_its_block_and_the_blocks_after_it_until_a_roll_backward_removes_it(
) {
    let mut shared = Shared::default();
    let first = conway_block(1, 10, [0; 32], &[]);
    let second = conway_block(2, 12, first.hash, &[distinct(1), distinct(2)]);
    let third = conway_block(3, 14, second.hash, &[distinct(3)]);
    let fourth = conway_block(4, 16, third.hash, &[]);
    for block in [&first, &second, &third, &fourth] {
        apply_roll_forward(&mut shared, &block.bytes).unwrap();
    }
    // Every transaction, with no mint in it, is found in its own block, with the blocks after it.
    for (tx_id, block, after) in [
        (second.tx_ids[0], &second, 2),
        (second.tx_ids[1], &second, 2),
        (third.tx_ids[0], &third, 1),
    ] {
        let Response::Transaction { found: Some(found) } =
            answer(&shared, &transaction_request(tx_id))
        else {
            panic!("transaction {} not found", hex::encode(tx_id));
        };
        assert_eq!(found.block.hash, hex::encode(block.hash));
        assert_eq!(found.blocks_after, after);
    }
    assert_eq!(
        answer(&shared, &transaction_request([0xee; 32])),
        Response::Transaction { found: None }
    );
    apply_roll_backward(
        &mut shared,
        &Point::Block {
            slot: 10,
            hash: first.hash,
        },
    )
    .unwrap();
    assert_eq!(
        answer(&shared, &transaction_request(second.tx_ids[0])),
        Response::Transaction { found: None },
        "a transaction of a block that left the chain is not found"
    );
}

#[test]
fn a_transaction_the_ledger_did_not_apply_is_not_found() {
    let mut shared = Shared::default();
    let block =
        support::conway_block_with_invalid(1, 10, [0; 32], &[distinct(1), distinct(2)], &[1]);
    apply_roll_forward(&mut shared, &block.bytes).unwrap();
    assert!(matches!(
        answer(&shared, &transaction_request(block.tx_ids[0])),
        Response::Transaction { found: Some(_) }
    ));
    assert_eq!(
        answer(&shared, &transaction_request(block.tx_ids[1])),
        Response::Transaction { found: None }
    );
}

#[test]
fn a_transaction_asked_for_by_something_that_is_not_an_identifier_is_refused() {
    let (shared, _) = three_blocks();
    for tx_id in ["zz", "abcd", ""] {
        assert!(
            matches!(
                answer(
                    &shared,
                    &Request::Transaction {
                        tx_id: tx_id.to_string()
                    }
                ),
                Response::Refused { .. }
            ),
            "{tx_id:?}"
        );
    }
}

#[test]
fn a_search_is_complete_only_when_the_index_is_connected_and_holds_the_newest_block_of_its_node() {
    let search = |shared: &Shared| match answer(shared, &search_request(b"token", None)) {
        Response::Search { incomplete, .. } => incomplete,
        other => panic!("not a search answer: {other:?}"),
    };
    let (mut shared, blocks) = three_blocks();
    // Not connected: it was never, or it no longer is.
    let reason = search(&shared).expect("incomplete when not connected");
    assert!(reason.contains("not connected"), "{reason}");
    shared.node_connected = true;
    // Connected, and the node has not said what it holds.
    let reason = search(&shared).expect("incomplete when the node has not said its tip");
    assert!(reason.contains("not said"), "{reason}");
    // Connected, and the node holds blocks the index has not seen: it is still catching up.
    shared.node_tip = NodeTip::Block {
        number: 5,
        slot: 99,
        hash: [0xcc; 32],
    };
    let reason = search(&shared).expect("incomplete while catching up");
    assert!(
        reason.contains("not caught up")
            && reason.contains("block 3")
            && reason.contains("block 5"),
        "{reason}"
    );
    // The node holds no block and the index holds three: they do not agree.
    shared.node_tip = NodeTip::Origin;
    assert!(search(&shared)
        .expect("incomplete when they disagree")
        .contains("not caught up"));
    // Connected and holding the newest block of the node.
    shared.node_tip = blocks[2].tip();
    assert_eq!(search(&shared), None);
    // The node rolls back and the index has not followed yet.
    shared.node_tip = blocks[1].tip();
    assert!(search(&shared)
        .expect("incomplete after the node rolled back")
        .contains("not caught up"));
}

#[test]
fn a_node_tip_at_the_same_height_on_another_fork_does_not_count_as_caught_up() {
    // After a reconnection the index still holds its third block and the node holds another block as its
    // third: the same height, not the same point. The index has not applied the roll-backward yet.
    let (mut shared, blocks) = three_blocks();
    shared.node_connected = true;
    let held = blocks[2].tip();
    let NodeTip::Block { number, slot, hash } = held else {
        panic!("a block")
    };
    let forks = [
        (
            "another hash, the same slot",
            NodeTip::Block {
                number,
                slot,
                hash: [0xdd; 32],
            },
        ),
        (
            "another slot, the same hash",
            NodeTip::Block {
                number,
                slot: slot + 1,
                hash,
            },
        ),
    ];
    for (what, node) in forks {
        shared.node_tip = node;
        match answer(&shared, &search_request(b"token", None)) {
            Response::Search {
                incomplete: Some(reason),
                ..
            } => assert!(reason.contains("not caught up"), "{what}: {reason}"),
            other => panic!("{what}: {other:?}"),
        }
    }
    // The control: the very point the index holds.
    shared.node_tip = held;
    assert!(matches!(
        answer(&shared, &search_request(b"token", None)),
        Response::Search {
            incomplete: None,
            ..
        }
    ));
}
