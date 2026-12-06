//! What a signed transaction says about itself, read from its bytes: its identity, whether it is
//! marked valid, its fee, what it mints, the outputs it reads and the execution units it declares.
//! The identity is the hash of the body exactly as the transaction wrote it, which no signature
//! changes.

use pallas_codec::minicbor;
use pallas_crypto::hash::Hasher;
use pallas_primitives::conway::{MintedTx, Redeemers};

/// One entry of the mint field: the policy, the asset name and the signed quantity.
pub type MintEntry = ([u8; 28], Vec<u8>, i64);

/// A transaction as its own bytes describe it.
pub struct Inspected {
    pub id: [u8; 32],
    /// The flag a transaction carries that says whether its scripts are expected to succeed. A
    /// transaction marked invalid pays its collateral and does nothing else.
    pub valid: bool,
    pub fee: u64,
    /// Every entry of the mint field, in the order the transaction wrote them.
    pub mint: Vec<MintEntry>,
    /// The outputs the transaction reads without spending them, as transaction identifier and index.
    pub reference_inputs: Vec<([u8; 32], u64)>,
    /// The memory and the steps each of its redeemers declares.
    pub units: Vec<(u64, u64)>,
}

/// Reads the bytes of a signed transaction; anything that is not one is refused.
pub fn inspect(bytes: &[u8]) -> Result<Inspected, String> {
    let transaction: MintedTx = minicbor::decode(bytes)
        .map_err(|error| format!("the bytes are not a transaction: {error}"))?;
    let body = &transaction.transaction_body;
    let id: [u8; 32] = *Hasher::<256>::hash(body.raw_cbor());
    let mut mint = Vec::new();
    for (policy, assets) in body.mint.iter().flat_map(|mint| mint.iter()) {
        for (name, quantity) in assets.iter() {
            mint.push((**policy, name.to_vec(), i64::from(*quantity)));
        }
    }
    let reference_inputs = body
        .reference_inputs
        .iter()
        .flat_map(|inputs| inputs.iter())
        .map(|input| (*input.transaction_id, input.index))
        .collect();
    let units = match transaction.transaction_witness_set.redeemer.as_deref() {
        None => Vec::new(),
        Some(Redeemers::List(redeemers)) => redeemers
            .iter()
            .map(|redeemer| (redeemer.ex_units.mem, redeemer.ex_units.steps))
            .collect(),
        Some(Redeemers::Map(redeemers)) => redeemers
            .iter()
            .map(|(_, value)| (value.ex_units.mem, value.ex_units.steps))
            .collect(),
    };
    Ok(Inspected {
        id,
        valid: transaction.success,
        fee: body.fee,
        mint,
        reference_inputs,
        units,
    })
}
