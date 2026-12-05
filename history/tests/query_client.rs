//! An index that cannot be reached is reported as unavailable, never as an answer that found
//! nothing.

use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use verifiable_encryption_history::protocol::{query, BlockFound, BlockSummary, Request, Response};

const SHORT: Duration = Duration::from_millis(300);

/// A fresh directory with a short path, for the socket of one test.
fn socket_directory(test: &str) -> PathBuf {
    let directory = std::env::temp_dir().join(format!("ve-{}-{test}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    assert!(
        directory.join("s").as_os_str().len() < 100,
        "the socket path is too long"
    );
    directory
}

/// Serves one connection: reads the request line, then lets `reply` write what it wants. The
/// thread ends without a connection after a bound on waiting, so a client that never connects
/// fails its test instead of hanging it; it returns whether a client connected.
fn serve_once(
    listener: UnixListener,
    reply: impl FnOnce(&mut std::os::unix::net::UnixStream, String) + Send + 'static,
) -> thread::JoinHandle<bool> {
    listener.set_nonblocking(true).unwrap();
    thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error)
                    if error.kind() == ErrorKind::WouldBlock && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => return false,
            }
        };
        stream.set_nonblocking(false).unwrap();
        let mut line = String::new();
        BufReader::new(stream.try_clone().unwrap())
            .read_line(&mut line)
            .unwrap();
        reply(&mut stream, line);
        true
    })
}

#[test]
fn a_socket_nobody_listens_on_is_unavailable() {
    let directory = socket_directory("absent");
    let result = query(&directory.join("s"), &Request::Status, SHORT);
    assert!(result.is_err(), "{result:?}");
}

#[test]
fn a_listener_that_closed_without_answering_is_unavailable() {
    let directory = socket_directory("closed");
    let path = directory.join("s");
    let server = serve_once(UnixListener::bind(&path).unwrap(), |_, _| {});
    let result = query(&path, &Request::Status, SHORT);
    assert!(server.join().unwrap(), "the client never connected");
    assert!(result.is_err(), "{result:?}");
}

#[test]
fn a_listener_that_does_not_answer_in_time_is_unavailable() {
    let directory = socket_directory("silent");
    let path = directory.join("s");
    let server = serve_once(UnixListener::bind(&path).unwrap(), |_, _| {
        thread::sleep(Duration::from_millis(800));
    });
    let result = query(&path, &Request::Status, Duration::from_millis(200));
    assert!(server.join().unwrap(), "the client never connected");
    assert!(result.is_err(), "{result:?}");
}

#[test]
fn an_answer_that_is_not_an_answer_is_unavailable() {
    let directory = socket_directory("garbage");
    let path = directory.join("s");
    let server = serve_once(UnixListener::bind(&path).unwrap(), |stream, _| {
        stream.write_all(b"not json\n").unwrap();
    });
    let result = query(&path, &Request::Status, SHORT);
    assert!(server.join().unwrap(), "the client never connected");
    assert!(result.is_err(), "{result:?}");
}

#[test]
fn an_answer_that_found_nothing_is_an_answer_and_the_request_travels_as_one_line() {
    let directory = socket_directory("nothing");
    let path = directory.join("s");
    let server = serve_once(UnixListener::bind(&path).unwrap(), |stream, line| {
        assert_eq!(line, "{\"query\":\"block\",\"hash\":\"abcd\"}\n");
        stream
            .write_all(b"{\"answer\":\"block\",\"found\":null}\n")
            .unwrap();
    });
    let result = query(
        &path,
        &Request::Block {
            hash: "abcd".into(),
        },
        SHORT,
    );
    assert!(server.join().unwrap(), "the client never connected");
    assert_eq!(result, Ok(Response::Block { found: None }));
}

#[test]
fn an_answer_that_found_the_block_carries_it() {
    let directory = socket_directory("found");
    let path = directory.join("s");
    let found = BlockFound {
        block: BlockSummary {
            hash: "ab".into(),
            slot: 12,
            number: 3,
        },
        blocks_after: 2,
    };
    let sent = serde_json::to_string(&Response::Block {
        found: Some(found.clone()),
    })
    .unwrap();
    let server = serve_once(UnixListener::bind(&path).unwrap(), move |stream, _| {
        stream.write_all(sent.as_bytes()).unwrap();
        stream.write_all(b"\n").unwrap();
    });
    let result = query(&path, &Request::Block { hash: "ab".into() }, SHORT);
    assert!(server.join().unwrap(), "the client never connected");
    assert_eq!(result, Ok(Response::Block { found: Some(found) }));
}

const POLICY: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

#[test]
fn a_mint_query_to_an_index_nobody_listens_on_is_unavailable() {
    let directory = socket_directory("mint-absent");
    let request = Request::Mint {
        policy: POLICY.into(),
        name: "746f6b656e".into(),
    };
    let result = query(&directory.join("s"), &request, SHORT);
    assert!(result.is_err(), "{result:?}");
}

#[test]
fn a_mint_query_answered_with_no_mint_is_an_answer_and_travels_as_one_line() {
    let directory = socket_directory("mint-empty");
    let path = directory.join("s");
    let server = serve_once(UnixListener::bind(&path).unwrap(), |stream, line| {
        assert_eq!(
            line,
            format!("{{\"query\":\"mint\",\"policy\":\"{POLICY}\",\"name\":\"746f6b656e\"}}\n")
        );
        stream
            .write_all(b"{\"answer\":\"mints\",\"found\":[]}\n")
            .unwrap();
    });
    let request = Request::Mint {
        policy: POLICY.into(),
        name: "746f6b656e".into(),
    };
    let result = query(&path, &request, SHORT);
    assert!(server.join().unwrap(), "the client never connected");
    assert_eq!(result, Ok(Response::Mints { found: vec![] }));
}
