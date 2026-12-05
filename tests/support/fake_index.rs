// Each test binary that includes this module uses part of it.
#![allow(dead_code)]

//! An index on a Unix socket that answers as the test says, and keeps what it was asked. It stands
//! in for the real index in the tests of the command; the live test asks a real one.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use verifiable_encryption_history::protocol::{
    BlockFound, BlockSummary, Minted, Request, Response, SearchHit, Status,
};

/// How the index answers one request line: the line it writes back, or none to close without one.
pub type Answer = Box<dyn Fn(&Request) -> Option<String> + Send + Sync>;

pub struct FakeIndex {
    pub socket: PathBuf,
    seen: Arc<Mutex<Vec<Request>>>,
    stop: Arc<AtomicBool>,
    directory: PathBuf,
}

impl FakeIndex {
    pub fn answering(name: &str, answer: Answer) -> FakeIndex {
        // Tests run side by side in one process: a directory of its own for each index, whatever its name.
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let directory = std::env::temp_dir().join(format!(
            "ve-fake-{}-{}-{name}",
            std::process::id(),
            COUNT.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let socket = directory.join("s");
        assert!(
            socket.as_os_str().len() < 100,
            "the socket path is too long"
        );
        let listener = UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (record, halt) = (Arc::clone(&seen), Arc::clone(&stop));
        thread::spawn(move || {
            while !halt.load(Ordering::SeqCst) {
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                };
                stream.set_nonblocking(false).unwrap();
                let mut line = String::new();
                if BufReader::new(stream.try_clone().unwrap())
                    .read_line(&mut line)
                    .unwrap_or(0)
                    == 0
                {
                    continue;
                }
                let Ok(request) = serde_json::from_str::<Request>(line.trim_end()) else {
                    continue;
                };
                record.lock().unwrap().push(request.clone());
                if let Some(reply) = answer(&request) {
                    let _ = stream.write_all(format!("{reply}\n").as_bytes());
                }
            }
        });
        FakeIndex {
            socket,
            seen,
            stop,
            directory,
        }
    }

    /// What it was asked, in order.
    pub fn seen(&self) -> Vec<Request> {
        self.seen.lock().unwrap().clone()
    }
}

impl Drop for FakeIndex {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

pub fn block(hash: &str, number: u64, slot: u64) -> BlockSummary {
    BlockSummary {
        hash: hash.to_string(),
        slot,
        number,
    }
}

pub fn status(magic: u64) -> String {
    serde_json::to_string(&Response::Status(Status {
        blocks: 10,
        tip: Some(block(&"ee".repeat(32), 10, 100)),
        node_connected: true,
        network_magic: magic,
        rollbacks: 0,
    }))
    .unwrap()
}

/// What a search finds: the tip and the transactions, each with the block that holds it and the
/// blocks after it.
pub fn search(tip: Option<BlockSummary>, hits: Vec<SearchHit>) -> String {
    serde_json::to_string(&Response::Search {
        tip,
        found: hits,
        incomplete: None,
    })
    .unwrap()
}

pub fn hit(
    tx_id: &str,
    inclusion: BlockSummary,
    blocks_after: u64,
    minted: &[(&str, i64)],
) -> SearchHit {
    SearchHit {
        tx_id: tx_id.to_string(),
        block: BlockFound {
            block: inclusion,
            blocks_after,
        },
        minted: minted
            .iter()
            .map(|(name, quantity)| Minted {
                name: name.to_string(),
                quantity: *quantity,
            })
            .collect(),
    }
}

/// An index of the magic that answers every search with `reply`.
pub fn index_of(name: &str, magic: u64, reply: String) -> FakeIndex {
    FakeIndex::answering(
        name,
        Box::new(move |request| match request {
            Request::Status => Some(status(magic)),
            Request::Search { .. } => Some(reply.clone()),
            _ => None,
        }),
    )
}

/// What a search answers when the index cannot say it is complete: it found nothing, so far.
pub fn incomplete_search(reason: &str) -> String {
    serde_json::to_string(&Response::Search {
        tip: None,
        found: vec![],
        incomplete: Some(reason.to_string()),
    })
    .unwrap()
}
