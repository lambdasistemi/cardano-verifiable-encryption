//! The local index as a history source of the verifier: a real index answering over its socket.

mod support;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use support::{conway_block, Built, Tx};
use verifiable_encryption_history::follow::{
    apply_roll_backward, apply_roll_forward, follow, NodeTip, Shared,
};
use verifiable_encryption_history::index::Point;
use verifiable_encryption_history::lookup::{
    lookup_mint, HistorySource, LocalIndex, Lookup, SourceError,
};
use verifiable_encryption_history::protocol::{query, Request};
use verifiable_encryption_history::serve::serve;

const POLICY: [u8; 28] = [0xa1; 28];
const NAME: [u8; 32] = [0x11; 32];
const LIMIT: Duration = Duration::from_secs(5);

struct Running {
    shared: Arc<Mutex<Shared>>,
    socket: PathBuf,
    _runtime: tokio::runtime::Runtime,
}

fn running(test: &str, magic: u64) -> Running {
    let directory = std::env::temp_dir().join(format!("ve-local-{}-{test}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    let socket = directory.join("s");
    assert!(
        socket.as_os_str().len() < 100,
        "the socket path is too long"
    );
    let shared = Arc::new(Mutex::new(Shared {
        network_magic: magic,
        node_connected: true,
        ..Shared::default()
    }));
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let (served, path) = (Arc::clone(&shared), socket.clone());
    runtime.spawn(async move {
        let _ = serve(&path, served).await;
    });
    let deadline = Instant::now() + LIMIT;
    while query(&socket, &Request::Status, LIMIT).is_err() {
        assert!(Instant::now() < deadline, "the query service did not start");
        std::thread::sleep(Duration::from_millis(10));
    }
    Running {
        shared,
        socket,
        _runtime: runtime,
    }
}

impl Running {
    /// The followed chain takes the block, and the node says it holds that block as its newest.
    fn follow(&self, block: &Built) {
        let mut shared = self.shared.lock().unwrap();
        apply_roll_forward(&mut shared, &block.bytes).unwrap();
        shared.node_tip = block.tip();
    }

    fn source(&self, magic: u64) -> LocalIndex {
        LocalIndex {
            socket: self.socket.clone(),
            network_magic: magic,
            timeout: LIMIT,
        }
    }
}

/// A chain of four blocks: the token minted in the second, burned in the fourth.
fn chain(running: &Running) -> Vec<Built> {
    let first = conway_block(1, 10, [0; 32], &[]);
    let second = conway_block(
        2,
        12,
        first.hash,
        &[Tx {
            mints: vec![(POLICY, NAME.to_vec(), 1)],
        }],
    );
    let third = conway_block(3, 14, second.hash, &[]);
    let fourth = conway_block(
        4,
        16,
        third.hash,
        &[Tx {
            mints: vec![(POLICY, NAME.to_vec(), -1)],
        }],
    );
    for block in [&first, &second, &third, &fourth] {
        running.follow(block);
    }
    vec![first, second, third, fourth]
}

#[test]
fn the_local_index_gives_the_mint_its_block_the_blocks_after_it_and_the_tip() {
    let running = running("found", 42);
    let blocks = chain(&running);
    let source = running.source(42);
    let observed = source.observe(&POLICY, &NAME, None).unwrap();
    let tip = observed.tip.expect("a tip");
    assert_eq!(
        (tip.hash.as_str(), tip.height),
        (hex::encode(blocks[3].hash).as_str(), 4)
    );
    assert_eq!(observed.transactions.len(), 2, "the mint and the burn");
    let mint = &observed.transactions[0];
    assert_eq!(mint.tx_id, blocks[1].tx_ids[0]);
    assert_eq!(mint.block.hash, hex::encode(blocks[1].hash));
    assert_eq!(mint.block.height, 2);
    assert_eq!(mint.blocks_after, 2);
    assert_eq!(mint.minted, vec![(NAME.to_vec(), 1)]);
    let burn = &observed.transactions[1];
    assert_eq!(burn.minted, vec![(NAME.to_vec(), -1)]);

    match lookup_mint(&source, &POLICY, &NAME, None) {
        Lookup::Pending(found) => {
            assert_eq!(found.tx_id, blocks[1].tx_ids[0]);
            assert_eq!(found.blocks_after, 2);
        }
        other => panic!("two blocks after the mint: {other:?}"),
    }
}

#[test]
fn one_more_block_makes_it_attested_and_a_roll_backward_that_removes_the_block_makes_it_not_found()
{
    let running = running("depth", 42);
    let blocks = chain(&running);
    let fifth = conway_block(5, 18, blocks[3].hash, &[]);
    running.follow(&fifth);
    let source = running.source(42);
    assert!(matches!(
        lookup_mint(&source, &POLICY, &NAME, None),
        Lookup::Attested(found) if found.blocks_after == 3
    ));
    {
        let mut shared = running.shared.lock().unwrap();
        apply_roll_backward(
            &mut shared,
            &Point::Block {
                slot: 10,
                hash: blocks[0].hash,
            },
        )
        .unwrap();
        shared.node_tip = blocks[0].tip();
    }
    assert_eq!(lookup_mint(&source, &POLICY, &NAME, None), Lookup::NotFound);
}

#[test]
fn an_index_that_follows_a_node_of_another_magic_is_refused_before_it_is_searched() {
    let running = running("magic", 42);
    chain(&running);
    let source = running.source(1);
    match source.observe(&POLICY, &NAME, None) {
        Err(SourceError::WrongNetwork(reason)) => {
            assert!(reason.contains("42") && reason.contains('1'), "{reason}")
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        lookup_mint(&source, &POLICY, &NAME, None),
        Lookup::Refused(_)
    ));
}

#[test]
fn an_index_that_is_not_there_is_unavailable() {
    let source = LocalIndex {
        socket: std::env::temp_dir().join(format!("ve-local-{}-absent", std::process::id())),
        network_magic: 42,
        timeout: Duration::from_millis(300),
    };
    assert!(matches!(
        source.observe(&POLICY, &NAME, None),
        Err(SourceError::Unavailable(_))
    ));
    assert!(matches!(
        lookup_mint(&source, &POLICY, &NAME, None),
        Lookup::Unavailable(_)
    ));
}

#[test]
fn an_index_that_was_started_with_a_node_that_is_not_there_never_answers_not_found() {
    // The real follower, pointed at a socket nobody listens on, and the real listener: the index holds
    // no block and has never been connected.
    let running = running("no-node", 42);
    running.shared.lock().unwrap().node_connected = false;
    let socket = running.socket.with_file_name("node.sock");
    running
        ._runtime
        .spawn(follow(socket, 42, Arc::clone(&running.shared)));
    std::thread::sleep(Duration::from_millis(300));
    let source = running.source(42);
    match source.observe(&POLICY, &NAME, None) {
        Err(SourceError::Unavailable(reason)) => {
            assert!(reason.contains("not connected"), "{reason}")
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        lookup_mint(&source, &POLICY, &NAME, None),
        Lookup::Unavailable(reason) if reason.contains("not connected")
    ));
}

#[test]
fn an_index_that_is_behind_its_node_never_answers_not_found() {
    let running = running("behind", 42);
    let blocks = chain(&running);
    // The node says it holds blocks the index has not been given yet.
    running.shared.lock().unwrap().node_tip = NodeTip::Block {
        number: blocks.len() as u64 + 6,
        slot: 500,
        hash: [0xee; 32],
    };
    let source = running.source(42);
    match lookup_mint(&source, &POLICY, &NAME, None) {
        Lookup::Unavailable(reason) => {
            assert!(reason.contains("not caught up"), "{reason}")
        }
        other => panic!("{other:?}"),
    }
    // The control: told that the node holds the newest block the index has, the same index answers.
    running.shared.lock().unwrap().node_tip = blocks[3].tip();
    assert!(matches!(
        lookup_mint(&source, &POLICY, &NAME, None),
        Lookup::Pending(_) | Lookup::Attested(_)
    ));
}
