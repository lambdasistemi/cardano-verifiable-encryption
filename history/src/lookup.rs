//! The verifier's question: has this token been minted under this policy, and how deep?
//!
//! A history source answers with what it observed: the tip and the transactions that mint or burn
//! the token. The decision is made here, once, whichever source answered, so that the local index and
//! a public service give one answer to one chain.

use crate::confirmation::{confirmation, Confirmation};
use crate::protocol::{query, BlockSummary, Request, Response, SearchHit};
use std::path::PathBuf;
use std::time::Duration;

/// A block as a source names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    /// The hash in hexadecimal.
    pub hash: String,
    /// The block number: how many blocks the chain holds up to and including this one.
    pub height: u64,
    pub slot: u64,
}

/// A transaction that mints or burns the token, with everything it mints or burns under the policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transaction {
    pub tx_id: [u8; 32],
    pub block: Place,
    /// How many blocks follow the inclusion block on the chain that ends at the tip.
    pub blocks_after: u64,
    /// Every name the transaction mints (positive) or burns (negative) under the policy.
    pub minted: Vec<(Vec<u8>, i64)>,
}

/// What a source observed in one answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    /// The tip of the chain the answer is about; none at the start of a chain.
    pub tip: Option<Place>,
    pub transactions: Vec<Transaction>,
}

/// Why a source gave no observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceError {
    /// It cannot be reached, answered incompletely or answered what is not an answer.
    Unavailable(String),
    /// It is a source of another network than the one stated.
    WrongNetwork(String),
}

/// Where the history of mints comes from.
pub trait HistorySource {
    /// What the result says the answer came from.
    fn describe(&self) -> String;

    /// The transactions that mint or burn `name` under `policy`, narrowed to `transaction` when given,
    /// and the tip they are counted against. A source answers for the network it was made for or says
    /// so before it answers anything else.
    fn observe(
        &self,
        policy: &[u8; 28],
        name: &[u8],
        transaction: Option<&[u8; 32]>,
    ) -> Result<Observation, SourceError>;
}

/// A mint that counts, and where it stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub tx_id: [u8; 32],
    pub block: Place,
    pub blocks_after: u64,
    pub tip: Place,
}

/// The answer to the verifier's question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    /// A mint of the token stands with at least three blocks after its inclusion block.
    Attested(Found),
    /// A mint of the token stands with fewer.
    Pending(Found),
    /// A search that completed matched no mint of the token.
    NotFound,
    /// The source gave no complete answer.
    Unavailable(String),
    /// The source is of another network.
    Refused(String),
}

impl Lookup {
    /// The confirmation of a found mint.
    pub fn confirmation(&self) -> Option<Confirmation> {
        match self {
            Lookup::Attested(_) => Some(Confirmation::Confirmed),
            Lookup::Pending(_) => Some(Confirmation::Pending),
            _ => None,
        }
    }
}

/// Asks the source and decides.
///
/// A transaction counts only when everything it mints under the policy is exactly the name, once:
/// the one entry the released policy lets an attestation make. A burn, a different quantity or another
/// token beside it is not an attestation. Of several that count, the one with the most blocks after
/// it is reported. A source that found a mint and named no tip is not believed.
pub fn lookup_mint(
    source: &dyn HistorySource,
    policy: &[u8; 28],
    name: &[u8],
    transaction: Option<&[u8; 32]>,
) -> Lookup {
    let observation = match source.observe(policy, name, transaction) {
        Ok(observation) => observation,
        Err(SourceError::Unavailable(reason)) => return Lookup::Unavailable(reason),
        Err(SourceError::WrongNetwork(reason)) => return Lookup::Refused(reason),
    };
    let one_token = [(name.to_vec(), 1)];
    let deepest = observation
        .transactions
        .iter()
        .filter(|each| transaction.is_none_or(|wanted| *wanted == each.tx_id))
        .filter(|each| each.minted == one_token)
        .max_by_key(|each| each.blocks_after);
    let Some(mint) = deepest else {
        return Lookup::NotFound;
    };
    let Some(tip) = observation.tip.clone() else {
        return Lookup::Unavailable("the source found the mint and named no tip".to_string());
    };
    let found = Found {
        tx_id: mint.tx_id,
        block: mint.block.clone(),
        blocks_after: mint.blocks_after,
        tip,
    };
    match confirmation(mint.blocks_after) {
        Confirmation::Confirmed => Lookup::Attested(found),
        Confirmation::Pending => Lookup::Pending(found),
    }
}

/// The local history index, asked over its socket.
pub struct LocalIndex {
    pub socket: PathBuf,
    /// The magic of the network the verifier was asked about: an index that follows a node of another
    /// magic is refused.
    pub network_magic: u64,
    pub timeout: Duration,
}

impl HistorySource for LocalIndex {
    fn describe(&self) -> String {
        format!("history index at {}", self.socket.display())
    }

    fn observe(
        &self,
        policy: &[u8; 28],
        name: &[u8],
        transaction: Option<&[u8; 32]>,
    ) -> Result<Observation, SourceError> {
        let ask = |request: &Request| {
            query(&self.socket, request, self.timeout)
                .map_err(|unavailable| SourceError::Unavailable(unavailable.0))
        };
        match ask(&Request::Status)? {
            Response::Status(status) if status.network_magic == self.network_magic => {}
            Response::Status(status) => {
                return Err(SourceError::WrongNetwork(format!(
                    "the history index follows a node of network magic {}, not {}",
                    status.network_magic, self.network_magic
                )));
            }
            other => {
                return Err(SourceError::Unavailable(format!(
                    "the index did not answer a status: {other:?}"
                )));
            }
        }
        let request = Request::Search {
            policy: hex::encode(policy),
            name: hex::encode(name),
            transaction: transaction.map(hex::encode),
        };
        match ask(&request)? {
            Response::Search {
                incomplete: Some(reason),
                ..
            } => Err(SourceError::Unavailable(reason)),
            Response::Search { tip, found, .. } => Ok(Observation {
                tip: tip.as_ref().map(place),
                transactions: found.iter().map(transaction_of).collect::<Result<_, _>>()?,
            }),
            Response::Refused { reason } => Err(SourceError::Unavailable(format!(
                "the index refused the search: {reason}"
            ))),
            other => Err(SourceError::Unavailable(format!(
                "the index did not answer a search: {other:?}"
            ))),
        }
    }
}

fn place(block: &BlockSummary) -> Place {
    Place {
        hash: block.hash.clone(),
        height: block.number,
        slot: block.slot,
    }
}

fn transaction_of(hit: &SearchHit) -> Result<Transaction, SourceError> {
    let unreadable = |what: &str| {
        SourceError::Unavailable(format!("the index named {what} that is not hexadecimal"))
    };
    let tx_id: [u8; 32] = hex::decode(&hit.tx_id)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| unreadable("a transaction"))?;
    let minted = hit
        .minted
        .iter()
        .map(|each| {
            hex::decode(&each.name)
                .map(|name| (name, each.quantity))
                .map_err(|_| unreadable("a token"))
        })
        .collect::<Result<_, _>>()?;
    Ok(Transaction {
        tx_id,
        block: place(&hit.block.block),
        blocks_after: hit.block.blocks_after,
        minted,
    })
}
