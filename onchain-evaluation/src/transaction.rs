//! Complete Conway transactions that mint or burn under some policies, with the outputs their
//! inputs resolve to.
//!
//! A transaction is built whole: a funding input, an input for the collateral, an input that
//! holds whatever the transaction burns, the outputs that carry what it mints and the change, a
//! fee, the mint, the scripts, the redeemers and the hash of the script data. Every case is built
//! in this one way, so that what changes from case to case is the thing the case is about.

use pallas_crypto::hash::Hasher;
use std::collections::BTreeMap;

use crate::cbor::Writer;
use crate::data;
use verifiable_encryption_onchain_vectors::data::Data;

/// The hash of a script, which is also the policy id of a minting policy.
pub type PolicyId = [u8; 28];

/// A Plutus V3 script as the ledger holds it: a CBOR byte string around the flat program, which
/// is also what the compiled code of a blueprint is.
#[derive(Clone)]
pub struct Script(pub Vec<u8>);

impl Script {
    /// The script hash: Blake2b-224 of the language byte 3 and the script.
    pub fn hash(&self) -> PolicyId {
        *Hasher::<224>::hash_tagged(&self.0, 3)
    }
}

/// One entry of the mint field.
#[derive(Clone, Debug)]
pub struct Entry {
    pub policy: PolicyId,
    pub name: Vec<u8>,
    pub quantity: i64,
}

/// What a transaction does.
pub struct Spec<'a> {
    /// Every script the transaction carries.
    pub scripts: &'a [Script],
    /// The mint field.
    pub mint: &'a [Entry],
    /// The redeemer of each minting policy.
    pub redeemers: &'a [(PolicyId, Data)],
    /// The cost model of Plutus V3, which the hash of the script data commits to.
    pub cost_model: &'a [i64],
    /// The execution units written into every redeemer: memory, then steps.
    pub units: (u64, u64),
}

/// A transaction and the outputs its inputs resolve to.
pub struct Built {
    pub transaction: Vec<u8>,
    /// Each input as the CBOR of the reference, and the output it resolves to.
    pub resolved: Vec<(Vec<u8>, Vec<u8>)>,
}

const FUNDING: [u8; 32] = [0xf0; 32];
const BURNED: [u8; 32] = [0xf1; 32];
const COLLATERAL: [u8; 32] = [0xf2; 32];
const FEE: u64 = 500_000;
const FUNDING_LOVELACE: u64 = 100_000_000;
const COLLATERAL_LOVELACE: u64 = 10_000_000;
const BURNED_LOVELACE: u64 = 3_000_000;
const OUTPUT_LOVELACE: u64 = 2_000_000;

/// An enterprise address on a test network paying to a key hash.
fn address(fill: u8) -> Vec<u8> {
    let mut bytes = vec![0x60];
    bytes.extend_from_slice(&[fill; 28]);
    bytes
}

type Assets = BTreeMap<PolicyId, BTreeMap<Vec<u8>, u64>>;

fn value(writer: &mut Writer, lovelace: u64, assets: &Assets) {
    if assets.is_empty() {
        writer.unsigned(lovelace);
        return;
    }
    writer.array(2).unsigned(lovelace).map(assets.len());
    for (policy, names) in assets {
        writer.bytes(policy).map(names.len());
        for (name, quantity) in names {
            writer.bytes(name).unsigned(*quantity);
        }
    }
}

fn output(fill: u8, lovelace: u64, assets: &Assets) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.map(2).unsigned(0).bytes(&address(fill)).unsigned(1);
    value(&mut writer, lovelace, assets);
    writer.into_bytes()
}

fn reference(hash: &[u8; 32]) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.array(2).bytes(hash).unsigned(0);
    writer.into_bytes()
}

fn inputs(writer: &mut Writer, hashes: &[[u8; 32]]) {
    writer.tag(258).array(hashes.len());
    for hash in hashes {
        writer.array(2).bytes(hash).unsigned(0);
    }
}

/// The CBOR of the redeemers: a map from the minting purpose and the position of the policy in the
/// mint field to the data and the units. The ledger orders a mint field by policy id, and the
/// position of a policy is its place in that order.
fn redeemers(policies: &[PolicyId], spec: &Spec) -> Vec<u8> {
    let mut keyed: Vec<(usize, &Data)> = spec
        .redeemers
        .iter()
        .map(|(policy, data)| {
            let position = policies
                .iter()
                .position(|candidate| candidate == policy)
                .expect("a redeemer for a policy that the transaction does not mint");
            (position, data)
        })
        .collect();
    keyed.sort_by_key(|(position, _)| *position);
    let mut writer = Writer::new();
    writer.map(keyed.len());
    for (position, data) in keyed {
        const MINT: u64 = 1;
        writer.array(2).unsigned(MINT).unsigned(position as u64);
        writer.array(2).raw(&data::encode(data));
        writer
            .array(2)
            .unsigned(spec.units.0)
            .unsigned(spec.units.1);
    }
    writer.into_bytes()
}

/// The hash the body commits to: the redeemers, then the cost model of each language the
/// transaction uses, as the ledger hashes them (Plutus V3 is language 2, and its cost model is a
/// list of definite length).
pub(crate) fn script_data_hash(redeemers: &[u8], cost_model: &[i64]) -> [u8; 32] {
    let mut views = Writer::new();
    views.map(1).unsigned(2).array(cost_model.len());
    for parameter in cost_model {
        views.integer(*parameter);
    }
    let mut preimage = redeemers.to_vec();
    preimage.extend_from_slice(&views.into_bytes());
    *Hasher::<256>::hash(&preimage)
}

/// The transaction of a spec, with the outputs its inputs resolve to.
pub fn build(spec: &Spec) -> Built {
    // What is minted goes to a recipient; what is burned comes from an input.
    let mut minted: Assets = BTreeMap::new();
    let mut burned: Assets = BTreeMap::new();
    let mut mint: BTreeMap<PolicyId, BTreeMap<Vec<u8>, i64>> = BTreeMap::new();
    for entry in spec.mint {
        *mint
            .entry(entry.policy)
            .or_default()
            .entry(entry.name.clone())
            .or_default() += entry.quantity;
        let side = if entry.quantity > 0 {
            &mut minted
        } else {
            &mut burned
        };
        *side
            .entry(entry.policy)
            .or_default()
            .entry(entry.name.clone())
            .or_default() += entry.quantity.unsigned_abs();
    }
    let policies: Vec<PolicyId> = mint.keys().copied().collect();

    let burned_lovelace = if burned.is_empty() {
        0
    } else {
        BURNED_LOVELACE
    };
    let mut resolved = vec![
        (
            reference(&FUNDING),
            output(0x11, FUNDING_LOVELACE, &BTreeMap::new()),
        ),
        (
            reference(&COLLATERAL),
            output(0x11, COLLATERAL_LOVELACE, &BTreeMap::new()),
        ),
    ];
    let mut spent = vec![FUNDING];
    if !burned.is_empty() {
        resolved.push((reference(&BURNED), output(0x11, burned_lovelace, &burned)));
        spent.push(BURNED);
    }
    spent.sort();

    let to_recipient = if minted.is_empty() {
        0
    } else {
        OUTPUT_LOVELACE
    };
    let change = FUNDING_LOVELACE + burned_lovelace - to_recipient - FEE;
    let mut outputs = Vec::new();
    if !minted.is_empty() {
        outputs.push(output(0x22, to_recipient, &minted));
    }
    outputs.push(output(0x11, change, &BTreeMap::new()));

    let redeemers = redeemers(&policies, spec);

    let mut transaction = Writer::new();
    transaction.array(4);
    // The body.
    transaction.map(6).unsigned(0);
    inputs(&mut transaction, &spent);
    transaction.unsigned(1).array(outputs.len());
    for item in &outputs {
        transaction.raw(item);
    }
    transaction.unsigned(2).unsigned(FEE);
    transaction.unsigned(9).map(mint.len());
    for (policy, names) in &mint {
        transaction.bytes(policy).map(names.len());
        for (name, quantity) in names {
            transaction.bytes(name).integer(*quantity);
        }
    }
    transaction
        .unsigned(11)
        .bytes(&script_data_hash(&redeemers, spec.cost_model));
    transaction.unsigned(13);
    inputs(&mut transaction, &[COLLATERAL]);
    // The witnesses: the redeemers and the scripts.
    transaction.map(2).unsigned(5).raw(&redeemers);
    transaction.unsigned(7).tag(258).array(spec.scripts.len());
    for script in spec.scripts {
        transaction.bytes(&script.0);
    }
    transaction.simple(Writer::TRUE).simple(Writer::NULL);
    Built {
        transaction: transaction.into_bytes(),
        resolved,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_policy_is_the_hash_of_its_script_under_the_language_byte() {
        let script = Script(vec![1, 2, 3]);
        assert_eq!(script.hash(), *Hasher::<224>::hash_tagged(&[1, 2, 3], 3));
        assert_ne!(script.hash(), *Hasher::<224>::hash(&[1, 2, 3]));
    }
}
