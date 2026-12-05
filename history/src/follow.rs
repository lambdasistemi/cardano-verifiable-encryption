//! Following a node: the shared state, and the loop that keeps it equal to the node's chain.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pallas_network::facades::NodeClient;
use pallas_network::miniprotocols::chainsync::{NextResponse, Tip};
use pallas_network::miniprotocols::Point as NetworkPoint;

use crate::index::{decode_block, IndexError, IndexState, Point};
use crate::serve::lock;

/// How long the follower waits before it connects to the node again.
const RECONNECT_PAUSE: Duration = Duration::from_millis(200);

/// The tip of the node as it last said it: the block number of its newest block.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum NodeTip {
    /// The node has not said yet.
    #[default]
    Unknown,
    /// The node holds no block.
    Origin,
    /// The newest block of the node: its number, and the point it is, its slot and its hash.
    Block {
        number: u64,
        slot: u64,
        hash: [u8; 32],
    },
}

/// What the follower and the query listener share.
#[derive(Debug, Default)]
pub struct Shared {
    pub state: IndexState,
    pub node_connected: bool,
    /// The network magic of the node followed.
    pub network_magic: u64,
    /// The newest block the node said it holds, at its last answer.
    pub node_tip: NodeTip,
    /// How many roll-backward events dropped at least one block.
    pub rollbacks: u64,
}

/// A block arrives from the node.
pub fn apply_roll_forward(shared: &mut Shared, cbor: &[u8]) -> Result<(), IndexError> {
    let block = decode_block(cbor)?;
    shared.state.roll_forward(block)
}

/// The node says its chain now ends at `point`.
pub fn apply_roll_backward(shared: &mut Shared, point: &Point) -> Result<(), IndexError> {
    let dropped = shared.state.roll_backward(point)?;
    if dropped > 0 {
        shared.rollbacks += 1;
    }
    Ok(())
}

/// What the node tells the follower.
pub enum Event<'a> {
    /// The next block, as the node sends it.
    Block(&'a [u8]),
    /// The node's chain now ends at this point.
    RollBackward(Point),
}

/// Applies one event to the shared state. An event the followed chain cannot take means the
/// followed chain and the node's disagree: the followed chain is emptied, so that the next connection
/// follows from genesis, and the refusal is returned. No lock is held when this returns, so the
/// queries keep being answered whatever the event was.
pub fn apply_event(shared: &Mutex<Shared>, event: Event<'_>) -> Result<(), String> {
    let outcome = {
        let mut guard = lock(shared);
        match event {
            Event::Block(cbor) => apply_roll_forward(&mut guard, cbor),
            Event::RollBackward(point) => apply_roll_backward(&mut guard, &point),
        }
    };
    outcome.map_err(|error| {
        lock(shared).state = IndexState::new();
        format!("an update was refused ({error}); starting over from genesis")
    })
}

/// What the node says it holds, from the tip it sends with each answer.
fn node_tip(tip: &Tip) -> NodeTip {
    match &tip.0 {
        NetworkPoint::Origin => NodeTip::Origin,
        NetworkPoint::Specific(slot, hash) => match <[u8; 32]>::try_from(hash.as_slice()) {
            Ok(hash) => NodeTip::Block {
                number: tip.1,
                slot: *slot,
                hash,
            },
            Err(_) => NodeTip::Unknown,
        },
    }
}

fn offered(point: &Point) -> NetworkPoint {
    match point {
        Point::Origin => NetworkPoint::Origin,
        Point::Block { slot, hash } => NetworkPoint::Specific(*slot, hash.to_vec()),
    }
}

fn received(point: &NetworkPoint) -> Result<Point, IndexError> {
    match point {
        NetworkPoint::Origin => Ok(Point::Origin),
        NetworkPoint::Specific(slot, hash) => Ok(Point::Block {
            slot: *slot,
            hash: hash.as_slice().try_into().map_err(|_| {
                IndexError::Undecodable("a point whose hash is not 32 bytes".into())
            })?,
        }),
    }
}

/// One connection to the node, from the offer of the points of the followed chain until it ends.
/// What ends it is returned. The followed chain stays as it is: the next connection offers its
/// points again, and the node's first answer is the roll-backward to where the chains meet.
async fn session(
    node_socket: &Path,
    network_magic: u64,
    shared: &Mutex<Shared>,
) -> Result<(), String> {
    let mut client = NodeClient::connect(node_socket, network_magic)
        .await
        .map_err(|error| format!("cannot connect: {error}"))?;
    let outcome = async {
        let points: Vec<NetworkPoint> = lock(shared).state.points().iter().map(offered).collect();
        let (intersection, intersect_tip) = client
            .chainsync()
            .find_intersect(points)
            .await
            .map_err(|error| format!("cannot find an intersection: {error}"))?;
        if intersection.is_none() {
            return Err("the node's chain meets none of the offered points".to_string());
        }
        {
            let mut guard = lock(shared);
            guard.node_connected = true;
            guard.node_tip = node_tip(&intersect_tip);
        }
        loop {
            let next = client
                .chainsync()
                .request_or_await_next()
                .await
                .map_err(|error| format!("chain sync failed: {error}"))?;
            match next {
                NextResponse::RollForward(content, tip) => {
                    lock(shared).node_tip = node_tip(&tip);
                    apply_event(shared, Event::Block(&content.0))?;
                }
                NextResponse::RollBackward(point, tip) => {
                    lock(shared).node_tip = node_tip(&tip);
                    let point = received(&point).map_err(|error| error.to_string())?;
                    apply_event(shared, Event::RollBackward(point))?;
                }
                NextResponse::Await => {}
            }
        }
    }
    .await;
    {
        let mut guard = lock(shared);
        guard.node_connected = false;
        guard.node_tip = NodeTip::Unknown;
    }
    client.abort().await;
    outcome
}

/// Follows the node at `node_socket` from the start of its chain until the process ends, and
/// connects again whenever the node goes away.
pub async fn follow(node_socket: PathBuf, network_magic: u64, shared: Arc<Mutex<Shared>>) {
    let mut last_reason = String::new();
    loop {
        if let Err(reason) = session(&node_socket, network_magic, &shared).await {
            if reason != last_reason {
                eprintln!("history-index: {reason}; connecting again");
                last_reason = reason;
            }
        }
        tokio::time::sleep(RECONNECT_PAUSE).await;
    }
}
