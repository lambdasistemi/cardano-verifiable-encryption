// Each test binary that includes this module uses part of it.
#![allow(dead_code)]

//! Blocks built the way a node encodes them, and their hashes computed by another implementation.

use cryptoxide::hashing::blake2b_256;
use history::follow::NodeTip;
use history::index::{BlockRecord, Mint};
use pallas_codec::minicbor::Encoder;

use verifiable_encryption_history as history;

/// What a synthetic block holds besides its header.
pub struct Tx {
    pub mints: Vec<([u8; 28], Vec<u8>, i64)>,
}

/// A Conway block as the node sends it on the local chain-sync protocol: the era number and the
/// block, whose transactions hold only the three fields the ledger requires and the mint.
pub struct Built {
    pub bytes: Vec<u8>,
    pub hash: [u8; 32],
    pub tx_ids: Vec<[u8; 32]>,
    pub number: u64,
    pub slot: u64,
}

impl Built {
    /// The tip a node that holds this block as its newest says.
    pub fn tip(&self) -> NodeTip {
        NodeTip::Block {
            number: self.number,
            slot: self.slot,
            hash: self.hash,
        }
    }
}

pub fn conway_block(number: u64, slot: u64, previous: [u8; 32], txs: &[Tx]) -> Built {
    conway_block_with_invalid(number, slot, previous, txs, &[])
}

/// The same block with the transactions at the positions `invalid` named in its list of invalid
/// transactions: the ledger did not apply them.
pub fn conway_block_with_invalid(
    number: u64,
    slot: u64,
    previous: [u8; 32],
    txs: &[Tx],
    invalid: &[u64],
) -> Built {
    let mut header_body = Vec::new();
    {
        let mut e = Encoder::new(&mut header_body);
        e.array(10).unwrap();
        e.u64(number).unwrap();
        e.u64(slot).unwrap();
        e.bytes(&previous).unwrap();
        e.bytes(&[1; 32]).unwrap();
        e.bytes(&[2; 32]).unwrap();
        e.array(2)
            .unwrap()
            .bytes(&[3; 64])
            .unwrap()
            .bytes(&[4; 80])
            .unwrap();
        e.u32(0).unwrap();
        e.bytes(&[5; 32]).unwrap();
        e.array(4).unwrap();
        e.bytes(&[6; 32])
            .unwrap()
            .u64(0)
            .unwrap()
            .u64(0)
            .unwrap()
            .bytes(&[7; 64])
            .unwrap();
        e.array(2).unwrap().u8(10).unwrap().u8(0).unwrap();
    }
    let mut header = Vec::new();
    {
        let mut e = Encoder::new(&mut header);
        e.array(2).unwrap();
        e.writer_mut().extend_from_slice(&header_body);
        e.bytes(&[8; 448]).unwrap();
    }
    let hash = blake2b_256(&header);

    let mut bodies = Vec::new();
    let mut tx_ids = Vec::new();
    for tx in txs {
        let mut body = Vec::new();
        {
            let mut e = Encoder::new(&mut body);
            e.map(if tx.mints.is_empty() { 3 } else { 4 }).unwrap();
            e.u8(0).unwrap().array(0).unwrap();
            e.u8(1).unwrap().array(0).unwrap();
            e.u8(2).unwrap().u64(0).unwrap();
            if !tx.mints.is_empty() {
                let mut policies: Vec<[u8; 28]> = tx.mints.iter().map(|m| m.0).collect();
                policies.sort();
                policies.dedup();
                e.u8(9).unwrap().map(policies.len() as u64).unwrap();
                for policy in policies {
                    e.bytes(&policy).unwrap();
                    let assets: Vec<_> = tx.mints.iter().filter(|m| m.0 == policy).collect();
                    e.map(assets.len() as u64).unwrap();
                    for (_, name, quantity) in assets {
                        e.bytes(name).unwrap().i64(*quantity).unwrap();
                    }
                }
            }
        }
        tx_ids.push(blake2b_256(&body));
        bodies.push(body);
    }

    let mut block = Vec::new();
    {
        let mut e = Encoder::new(&mut block);
        e.array(2).unwrap().u8(7).unwrap();
        e.array(5).unwrap();
        e.writer_mut().extend_from_slice(&header);
        e.array(bodies.len() as u64).unwrap();
        for body in &bodies {
            e.writer_mut().extend_from_slice(body);
        }
        e.array(bodies.len() as u64).unwrap();
        for _ in &bodies {
            e.map(0).unwrap();
        }
        e.map(0).unwrap();
        e.array(invalid.len() as u64).unwrap();
        for position in invalid {
            e.u64(*position).unwrap();
        }
    }
    Built {
        bytes: block,
        hash,
        tx_ids,
        number,
        slot,
    }
}

/// A record of a block that holds the given mints, for the tests of the index state alone.
pub fn record(number: u64, previous: [u8; 32], mints: &[([u8; 28], &[u8], i64)]) -> BlockRecord {
    let mut hash = [0u8; 32];
    hash[..8].copy_from_slice(&number.to_be_bytes());
    hash[8] = previous[0];
    BlockRecord {
        hash,
        previous,
        number,
        slot: 10 + number,
        mints: mints
            .iter()
            .map(|(policy, name, quantity)| Mint {
                tx_id: [number as u8; 32],
                policy: *policy,
                name: name.to_vec(),
                quantity: *quantity,
            })
            .collect(),
        transactions: Vec::new(),
    }
}
