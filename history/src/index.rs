//! The blocks of the followed chain and the mints in them.

use thiserror::Error;

/// One mint of one transaction: a signed quantity of one named token under one policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mint {
    pub tx_id: [u8; 32],
    pub policy: [u8; 28],
    pub name: Vec<u8>,
    pub quantity: i64,
}

/// A block of the followed chain with the mints in its transactions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockRecord {
    pub hash: [u8; 32],
    pub previous: [u8; 32],
    pub number: u64,
    pub slot: u64,
    pub mints: Vec<Mint>,
    /// The identifiers of the transactions the ledger applied in this block, in block order.
    pub transactions: Vec<[u8; 32]>,
}

/// A point of the chain a roll-backward names: the start of the chain or a block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Point {
    Origin,
    Block { slot: u64, hash: [u8; 32] },
}

/// Why the index refuses an update.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum IndexError {
    #[error("the block does not extend the tip of the followed chain")]
    DoesNotExtend,
    #[error("the rollback point is not on the followed chain")]
    UnknownRollbackPoint,
    #[error("the block cannot be read: {0}")]
    Undecodable(String),
}

/// How many points a node is offered to find where its chain meets the followed one, besides the
/// start of the chain.
const OFFERED_POINTS: usize = 16;

/// The followed chain, oldest block first.
#[derive(Debug, Default, Clone)]
pub struct IndexState {
    blocks: Vec<BlockRecord>,
}

impl IndexState {
    pub fn new() -> Self {
        Self::default()
    }

    /// How many blocks the followed chain holds.
    pub fn len(&self) -> usize {
        self.blocks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    pub fn tip(&self) -> Option<&BlockRecord> {
        self.blocks.last()
    }

    /// Appends the next block of the chain. The first block of an empty chain is accepted whatever
    /// it follows: the chain may start at the start of the network or after a roll-backward to it.
    pub fn roll_forward(&mut self, block: BlockRecord) -> Result<(), IndexError> {
        if let Some(tip) = self.blocks.last() {
            if block.previous != tip.hash || block.slot <= tip.slot {
                return Err(IndexError::DoesNotExtend);
            }
        }
        self.blocks.push(block);
        Ok(())
    }

    /// Drops every block after `point` and the mints in them; returns how many blocks it dropped.
    /// A point that is not on the followed chain changes nothing.
    pub fn roll_backward(&mut self, point: &Point) -> Result<usize, IndexError> {
        let keep = match point {
            Point::Origin => 0,
            Point::Block { slot, hash } => {
                let position = self
                    .blocks
                    .iter()
                    .position(|block| &block.hash == hash && block.slot == *slot)
                    .ok_or(IndexError::UnknownRollbackPoint)?;
                position + 1
            }
        };
        let dropped = self.blocks.len() - keep;
        self.blocks.truncate(keep);
        Ok(dropped)
    }

    /// How many blocks follow the block with this hash on the followed chain, or `None` when the
    /// chain does not hold it.
    pub fn blocks_after(&self, hash: &[u8; 32]) -> Option<u64> {
        let position = self.blocks.iter().position(|block| &block.hash == hash)?;
        Some((self.blocks.len() - 1 - position) as u64)
    }

    pub fn block(&self, hash: &[u8; 32]) -> Option<&BlockRecord> {
        self.blocks.iter().find(|block| &block.hash == hash)
    }

    /// Every mint of this name under this policy on the followed chain, with its block.
    pub fn mints(&self, policy: &[u8; 28], name: &[u8]) -> Vec<(&BlockRecord, &Mint)> {
        self.blocks
            .iter()
            .flat_map(|block| block.mints.iter().map(move |mint| (block, mint)))
            .filter(|(_, mint)| &mint.policy == policy && mint.name == name)
            .collect()
    }

    /// Every transaction of the followed chain that mints or burns this name under this policy, oldest
    /// first, each with its block and everything it mints or burns under the policy.
    pub fn transactions_minting(
        &self,
        policy: &[u8; 28],
        name: &[u8],
    ) -> Vec<(&BlockRecord, [u8; 32], Vec<&Mint>)> {
        let mut found = Vec::new();
        for block in &self.blocks {
            let mut seen: Vec<[u8; 32]> = Vec::new();
            for mint in &block.mints {
                if seen.contains(&mint.tx_id) {
                    continue;
                }
                seen.push(mint.tx_id);
                let under_policy: Vec<&Mint> = block
                    .mints
                    .iter()
                    .filter(|each| each.tx_id == mint.tx_id && &each.policy == policy)
                    .collect();
                if under_policy.iter().any(|each| each.name == name) {
                    found.push((block, mint.tx_id, under_policy));
                }
            }
        }
        found
    }

    /// The block of the followed chain that holds this transaction, which the ledger applied.
    pub fn block_of_transaction(&self, tx_id: &[u8; 32]) -> Option<&BlockRecord> {
        self.blocks
            .iter()
            .find(|block| block.transactions.contains(tx_id))
    }

    /// Points of the followed chain from the tip back, the newest first, ending at the start of
    /// the chain: what a node is asked to find an intersection with.
    pub fn points(&self) -> Vec<Point> {
        let mut points: Vec<Point> = self
            .blocks
            .iter()
            .rev()
            .take(OFFERED_POINTS)
            .map(|block| Point::Block {
                slot: block.slot,
                hash: block.hash,
            })
            .collect();
        points.push(Point::Origin);
        points
    }
}

/// Reads one block as a node sends it and records its hash, place and mints.
pub fn decode_block(cbor: &[u8]) -> Result<BlockRecord, IndexError> {
    let block = pallas_traverse::MultiEraBlock::decode(cbor)
        .map_err(|error| IndexError::Undecodable(error.to_string()))?;
    let mut mints = Vec::new();
    let mut transactions = Vec::new();
    for tx in block.txs() {
        // A transaction the ledger did not apply changed nothing, whatever it declared.
        if !tx.is_valid() {
            continue;
        }
        let tx_id = *tx.hash();
        transactions.push(tx_id);
        for policy_assets in tx.mints() {
            let policy = **policy_assets.policy();
            for asset in policy_assets.assets() {
                if let Some(quantity) = asset.mint_coin() {
                    mints.push(Mint {
                        tx_id,
                        policy,
                        name: asset.name().to_vec(),
                        quantity,
                    });
                }
            }
        }
    }
    Ok(BlockRecord {
        hash: *block.hash(),
        previous: block
            .header()
            .previous_hash()
            .map(|hash| *hash)
            .unwrap_or([0; 32]),
        number: block.number(),
        slot: block.slot(),
        mints,
        transactions,
    })
}
