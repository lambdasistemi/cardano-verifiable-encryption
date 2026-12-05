//! Answering queries from the followed chain, and listening for them.

use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;

use crate::follow::{NodeTip, Shared};
use crate::index::{BlockRecord, IndexState};
use crate::protocol::{
    BlockFound, BlockSummary, MintFound, Minted, Request, Response, SearchHit, Status,
};

fn summary(block: &BlockRecord) -> BlockSummary {
    BlockSummary {
        hash: hex::encode(block.hash),
        slot: block.slot,
        number: block.number,
    }
}

fn found(state: &IndexState, block: &BlockRecord) -> BlockFound {
    BlockFound {
        block: summary(block),
        blocks_after: state.blocks_after(&block.hash).unwrap_or(0),
    }
}

fn fixed<const N: usize>(text: &str, what: &str) -> Result<[u8; N], Response> {
    let refused = |reason: String| Response::Refused { reason };
    let bytes = hex::decode(text)
        .map_err(|error| refused(format!("{what} is not hexadecimal: {error}")))?;
    bytes
        .try_into()
        .map_err(|_| refused(format!("{what} is not {N} bytes")))
}

/// Why what the index finds cannot be taken as all there is, when it cannot: it is not connected to
/// its node, or it holds fewer blocks than the node says it has.
fn incomplete(shared: &Shared) -> Option<String> {
    if !shared.node_connected {
        return Some("the history index is not connected to its node".to_string());
    }
    let own = shared.state.tip();
    let say = |block: Option<(u64, u64, [u8; 32])>| match block {
        Some((number, slot, hash)) => {
            format!("block {number} (slot {slot}, hash {})", hex::encode(hash))
        }
        None => "no block".to_string(),
    };
    match (shared.node_tip, own) {
        (NodeTip::Unknown, _) => Some(
            "the history index is connected and its node has not said yet what it holds"
                .to_string(),
        ),
        (NodeTip::Origin, None) => None,
        // The same point, its slot and its hash: the same height on another fork is not the same block.
        (NodeTip::Block { slot, hash, .. }, Some(own)) if own.slot == slot && own.hash == hash => {
            None
        }
        (node, own) => {
            let node = match node {
                NodeTip::Block { number, slot, hash } => say(Some((number, slot, hash))),
                _ => say(None),
            };
            let own = own.map(|block| (block.number, block.slot, block.hash));
            Some(format!(
                "the history index has not caught up with its node: it holds {} and the node holds {node}",
                say(own)
            ))
        }
    }
}

/// The answer to one request, from the followed chain as it is now.
pub fn answer(shared: &Shared, request: &Request) -> Response {
    let state = &shared.state;
    match request {
        Request::Status => Response::Status(Status {
            blocks: state.len() as u64,
            tip: state.tip().map(summary),
            node_connected: shared.node_connected,
            network_magic: shared.network_magic,
            rollbacks: shared.rollbacks,
        }),
        Request::Block { hash } => match fixed::<32>(hash, "the block hash") {
            Ok(hash) => Response::Block {
                found: state.block(&hash).map(|block| found(state, block)),
            },
            Err(refusal) => refusal,
        },
        Request::Transaction { tx_id } => match fixed::<32>(tx_id, "the transaction") {
            Ok(tx_id) => Response::Transaction {
                found: state
                    .block_of_transaction(&tx_id)
                    .map(|block| found(state, block)),
            },
            Err(refusal) => refusal,
        },
        Request::Search {
            policy,
            name,
            transaction,
        } => {
            let policy = match fixed::<28>(policy, "the policy") {
                Ok(policy) => policy,
                Err(refusal) => return refusal,
            };
            let name = match hex::decode(name) {
                Ok(name) => name,
                Err(error) => {
                    return Response::Refused {
                        reason: format!("the token name is not hexadecimal: {error}"),
                    }
                }
            };
            let narrowed = match transaction
                .as_deref()
                .map(|id| fixed::<32>(id, "the transaction"))
            {
                None => None,
                Some(Ok(id)) => Some(id),
                Some(Err(refusal)) => return refusal,
            };
            Response::Search {
                incomplete: incomplete(shared),
                tip: state.tip().map(summary),
                found: state
                    .transactions_minting(&policy, &name)
                    .into_iter()
                    .filter(|(_, tx_id, _)| narrowed.is_none_or(|wanted| wanted == *tx_id))
                    .map(|(block, tx_id, minted)| SearchHit {
                        tx_id: hex::encode(tx_id),
                        block: found(state, block),
                        minted: minted
                            .into_iter()
                            .map(|mint| Minted {
                                name: hex::encode(&mint.name),
                                quantity: mint.quantity,
                            })
                            .collect(),
                    })
                    .collect(),
            }
        }
        Request::Mint { policy, name } => {
            let policy = match fixed::<28>(policy, "the policy") {
                Ok(policy) => policy,
                Err(refusal) => return refusal,
            };
            let name = match hex::decode(name) {
                Ok(name) => name,
                Err(error) => {
                    return Response::Refused {
                        reason: format!("the token name is not hexadecimal: {error}"),
                    }
                }
            };
            Response::Mints {
                found: state
                    .mints(&policy, &name)
                    .into_iter()
                    .map(|(block, mint)| MintFound {
                        tx_id: hex::encode(mint.tx_id),
                        quantity: mint.quantity,
                        block: found(state, block),
                    })
                    .collect(),
            }
        }
    }
}

/// The lock of the shared state; a thread that panicked holding it left the state as it was.
pub fn lock(shared: &Mutex<Shared>) -> MutexGuard<'_, Shared> {
    shared
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Answers one line of JSON per connection, as [`crate::protocol::query`] asks, until the process
/// ends.
pub async fn serve(listen: &Path, shared: Arc<Mutex<Shared>>) -> std::io::Result<()> {
    let _ = std::fs::remove_file(listen);
    let listener = UnixListener::bind(listen)?;
    loop {
        let (stream, _) = listener.accept().await?;
        let shared = Arc::clone(&shared);
        tokio::spawn(async move {
            let (read, mut write) = stream.into_split();
            let mut line = String::new();
            if BufReader::new(read).read_line(&mut line).await.unwrap_or(0) == 0 {
                return;
            }
            let response = match serde_json::from_str::<Request>(line.trim_end()) {
                Ok(request) => answer(&lock(&shared), &request),
                Err(error) => Response::Refused {
                    reason: format!("not a request: {error}"),
                },
            };
            if let Ok(mut text) = serde_json::to_string(&response) {
                text.push('\n');
                let _ = write.write_all(text.as_bytes()).await;
            }
        });
    }
}
