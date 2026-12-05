//! An update the followed chain cannot take must not stop the index from answering, and the
//! follower must be able to carry on afterwards. The follower's own entry point applies the events
//! and the query service answers over its socket, as in the running index.

mod support;

use std::path::PathBuf;
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use support::{conway_block, Built};
use verifiable_encryption_history::follow::{apply_event, Event, Shared};
use verifiable_encryption_history::index::Point;
use verifiable_encryption_history::protocol::{query, Request, Response, Status};
use verifiable_encryption_history::serve::serve;

const LIMIT: Duration = Duration::from_secs(3);

/// The query service of the index on a socket of its own, over a shared state, and the means to
/// ask it.
struct Running {
    shared: Arc<Mutex<Shared>>,
    socket: PathBuf,
    _runtime: tokio::runtime::Runtime,
}

fn running(test: &str) -> Running {
    let directory = std::env::temp_dir().join(format!("ve-{}-{test}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    let socket = directory.join("s");
    assert!(
        socket.as_os_str().len() < 100,
        "the socket path is too long"
    );
    let shared = Arc::new(Mutex::new(Shared::default()));
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let (served, path) = (Arc::clone(&shared), socket.clone());
    runtime.spawn(async move {
        let _ = serve(&path, served).await;
    });
    let deadline = Instant::now() + Duration::from_secs(5);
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
    /// The follower applies one event, on a thread, and must return.
    fn apply(&self, event: impl FnOnce() -> OwnedEvent + Send + 'static) -> Result<(), String> {
        let shared = Arc::clone(&self.shared);
        let (sender, receiver) = channel();
        std::thread::spawn(move || {
            let event = event();
            let _ = sender.send(apply_event(&shared, event.borrowed()));
        });
        receiver
            .recv_timeout(LIMIT)
            .expect("the follower did not return: a lock is held across the refused update")
    }

    /// The query service must answer.
    fn status(&self) -> Status {
        match query(&self.socket, &Request::Status, LIMIT) {
            Ok(Response::Status(status)) => status,
            other => panic!("the query service did not answer after the update: {other:?}"),
        }
    }
}

enum OwnedEvent {
    Block(Vec<u8>),
    RollBackward(Point),
}

impl OwnedEvent {
    fn borrowed(&self) -> Event<'_> {
        match self {
            OwnedEvent::Block(bytes) => Event::Block(bytes),
            OwnedEvent::RollBackward(point) => Event::RollBackward(point.clone()),
        }
    }
}

fn block(built: &Built) -> OwnedEvent {
    OwnedEvent::Block(built.bytes.clone())
}

#[test]
fn a_block_that_cannot_be_read_is_refused_and_the_index_keeps_answering_and_follows_again() {
    let running = running("unreadable");
    let first = conway_block(1, 10, [0; 32], &[]);
    let second = conway_block(2, 12, first.hash, &[]);
    running
        .apply({
            let e = block(&first);
            move || e
        })
        .unwrap();
    running
        .apply({
            let e = block(&second);
            move || e
        })
        .unwrap();
    assert_eq!(running.status().blocks, 2);

    let refused = running.apply(|| OwnedEvent::Block(vec![0x80]));
    assert!(refused.is_err(), "{refused:?}");
    let status = running.status();
    assert_eq!(
        status.blocks, 0,
        "the followed chain starts over from genesis"
    );

    running
        .apply({
            let e = block(&first);
            move || e
        })
        .unwrap();
    assert_eq!(running.status().blocks, 1);
}

#[test]
fn a_block_that_does_not_extend_the_chain_is_refused_and_the_index_keeps_answering() {
    let running = running("stray");
    let first = conway_block(1, 10, [0; 32], &[]);
    let stray = conway_block(2, 12, [0xee; 32], &[]);
    running
        .apply({
            let e = block(&first);
            move || e
        })
        .unwrap();

    let refused = running.apply({
        let e = block(&stray);
        move || e
    });
    assert!(refused.is_err(), "{refused:?}");
    assert_eq!(running.status().blocks, 0);
    running
        .apply({
            let e = block(&first);
            move || e
        })
        .unwrap();
    assert_eq!(running.status().blocks, 1);
}

#[test]
fn a_roll_backward_to_an_unknown_point_is_refused_and_the_index_keeps_answering() {
    let running = running("unknown");
    let first = conway_block(1, 10, [0; 32], &[]);
    running
        .apply({
            let e = block(&first);
            move || e
        })
        .unwrap();

    let refused = running.apply(|| {
        OwnedEvent::RollBackward(Point::Block {
            slot: 11,
            hash: [0xee; 32],
        })
    });
    assert!(refused.is_err(), "{refused:?}");
    assert_eq!(running.status().blocks, 0);
}
