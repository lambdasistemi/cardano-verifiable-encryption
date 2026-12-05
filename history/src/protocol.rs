//! The questions an index answers and the client that asks them.
//!
//! One request and one response travel as one line of JSON each over a Unix socket. A client that
//! cannot get an answer reports [`Unavailable`], which is never mistaken for an answer that found
//! nothing.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// A question to the index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "query", rename_all = "snake_case")]
pub enum Request {
    /// What the index has followed so far.
    Status,
    /// Where one block stands on the followed chain: its hash in hexadecimal.
    Block { hash: String },
    /// Every mint of one token under one policy on the followed chain: both in hexadecimal.
    Mint { policy: String, name: String },
    /// Where one transaction stands on the followed chain: its identifier in hexadecimal.
    Transaction { tx_id: String },
    /// The search a verifier makes: every transaction of the followed chain that mints or burns the
    /// token, with everything it mints or burns under the policy, the blocks after each and the tip,
    /// all from one state of the followed chain. A transaction identifier in hexadecimal narrows it.
    Search {
        policy: String,
        name: String,
        transaction: Option<String>,
    },
}

/// One block of the followed chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockSummary {
    pub hash: String,
    pub slot: u64,
    pub number: u64,
}

/// What the index has followed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// How many blocks the followed chain holds.
    pub blocks: u64,
    /// The newest block of the followed chain, or none at the start of the chain.
    pub tip: Option<BlockSummary>,
    /// Whether the index holds a connection to the node now.
    pub node_connected: bool,
    /// The network magic of the node the index follows.
    pub network_magic: u64,
    /// How many roll-backward events dropped at least one block.
    pub rollbacks: u64,
}

/// A block of the followed chain and how many blocks follow it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockFound {
    pub block: BlockSummary,
    pub blocks_after: u64,
}

/// One mint found, with the block that holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MintFound {
    pub tx_id: String,
    pub quantity: i64,
    pub block: BlockFound,
}

/// One quantity of a token that a transaction mints (positive) or burns (negative) under a policy:
/// the name in hexadecimal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Minted {
    pub name: String,
    pub quantity: i64,
}

/// A transaction a search found: its block, and everything it mints or burns under the policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchHit {
    pub tx_id: String,
    pub block: BlockFound,
    pub minted: Vec<Minted>,
}

/// An answer of the index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "answer", rename_all = "snake_case")]
pub enum Response {
    Status(Status),
    /// The block when the followed chain holds it, nothing when it does not.
    Block {
        found: Option<BlockFound>,
    },
    Mints {
        found: Vec<MintFound>,
    },
    /// The block that holds the transaction, when the followed chain holds it.
    Transaction {
        found: Option<BlockFound>,
    },
    /// The tip of the followed chain and the transactions a search found.
    Search {
        tip: Option<BlockSummary>,
        found: Vec<SearchHit>,
        /// Why the search cannot be taken as complete, when it cannot: the index is not connected to its
        /// node, or holds fewer blocks than the node says it has. What is found is then only what the
        /// index has seen so far, and what it did not find means nothing.
        incomplete: Option<String>,
    },
    /// The request is not a question the index can answer.
    Refused {
        reason: String,
    },
}

/// The index gave no answer: it is not running, it cannot be reached, or what it said is not an
/// answer.
#[derive(Debug, Error, PartialEq, Eq)]
#[error("the history index is unavailable: {0}")]
pub struct Unavailable(pub String);

/// Asks the index listening at `socket` one question. Each wait for the index takes at most
/// `timeout`.
pub fn query(socket: &Path, request: &Request, timeout: Duration) -> Result<Response, Unavailable> {
    let unavailable =
        |what: &str, error: &dyn std::fmt::Display| Unavailable(format!("{what}: {error}"));
    let mut stream =
        UnixStream::connect(socket).map_err(|error| unavailable("cannot connect", &error))?;
    stream
        .set_read_timeout(Some(timeout))
        .and_then(|()| stream.set_write_timeout(Some(timeout)))
        .map_err(|error| unavailable("cannot set a timeout", &error))?;
    let mut line = serde_json::to_string(request)
        .map_err(|error| unavailable("cannot encode the request", &error))?;
    line.push('\n');
    stream
        .write_all(line.as_bytes())
        .map_err(|error| unavailable("cannot send the request", &error))?;
    let mut answer = String::new();
    let read = BufReader::new(stream)
        .read_line(&mut answer)
        .map_err(|error| unavailable("no answer", &error))?;
    if read == 0 {
        return Err(Unavailable(
            "the index closed the connection without answering".into(),
        ));
    }
    serde_json::from_str(answer.trim_end()).map_err(|error| unavailable("not an answer", &error))
}
