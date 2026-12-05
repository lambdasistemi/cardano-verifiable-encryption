//! Complete signed Conway transactions for the cost report: the publication of a script in an
//! output, a mint that names that output as a reference input, and an attempt to spend it.
//!
//! Every input is synthetic and every witness is made with one fixed test key, which the report
//! publishes. A transaction is built whole (inputs, outputs, fee, mint, collateral, reference
//! inputs, the hash of the script data, the network, the witnesses) and its fee is the least one
//! for its own size: the size depends on the fee, so the build repeats until the two agree.

use crate::cbor::Writer;
use crate::data;
use crate::fees::{minimum_deposit, transaction_fee, Fees};
use crate::transaction::{script_data_hash, PolicyId, Script};
use pallas_crypto::hash::Hasher;
use pallas_crypto::key::ed25519::SecretKey;
use verifiable_encryption_onchain_vectors::data::Data;

/// The label the test key is derived from. The key is public, and protects nothing.
pub const TEST_KEY_LABEL: &str =
    "verifiable-encryption cost report test key: public, fixed, protects nothing";

/// The size of a transaction as the ledger counts it for its fee and for the size limit: the
/// transaction without its validity flag. The ledger encodes a transaction for that count as a list
/// of three (the body, the witnesses and the auxiliary data, which is null here), while the signed
/// transaction a node is sent is a list of four with the flag `true` after the witnesses, one byte
/// longer (`toCBORForSizeComputation`, `sizeAlonzoTxF`).
pub fn ledger_size(signed: &[u8]) -> usize {
    signed.len() - 1
}

/// The most times a build repeats to make a fee and a size agree.
const ROUNDS: usize = 16;

/// The fixed test key.
pub fn test_key() -> SecretKey {
    SecretKey::from(*Hasher::<256>::hash(TEST_KEY_LABEL.as_bytes()))
}

/// The public key of the test key.
pub fn test_public_key() -> [u8; 32] {
    test_key().public_key().into()
}

/// The address, on a test network, of the payment key of the test key.
pub fn test_address() -> Vec<u8> {
    let mut address = vec![0x60];
    address.extend_from_slice(Hasher::<224>::hash(&test_public_key()).as_ref());
    address
}

/// The address, on a test network, of a script.
pub fn script_address(script: &Script) -> Vec<u8> {
    let mut address = vec![0x70];
    address.extend_from_slice(&script.hash());
    address
}

/// An output of the ledger that an input resolves to.
#[derive(Clone)]
pub struct Utxo {
    pub transaction: [u8; 32],
    pub index: u64,
    pub output: Vec<u8>,
}

impl Utxo {
    /// The reference to the output, as the CBOR of an input.
    pub fn reference(&self) -> Vec<u8> {
        let mut writer = Writer::new();
        writer
            .array(2)
            .bytes(&self.transaction)
            .unsigned(self.index);
        writer.into_bytes()
    }
}

/// A transaction signed by the test key, and its identity.
pub struct Signed {
    pub bytes: Vec<u8>,
    pub id: [u8; 32],
    pub fee: u64,
    /// The memory and the steps its redeemers are written with: none when no script runs.
    pub units: (u64, u64),
}

/// The assets an output carries: one policy, one name, one quantity, or none.
pub type Token<'a> = Option<(PolicyId, &'a [u8], u64)>;

/// The CBOR of a value.
pub fn value(lovelace: u64, token: &Token) -> Vec<u8> {
    let mut writer = Writer::new();
    match token {
        None => {
            writer.unsigned(lovelace);
        }
        Some((policy, name, quantity)) => {
            writer
                .array(2)
                .unsigned(lovelace)
                .map(1)
                .bytes(policy)
                .map(1)
                .bytes(name)
                .unsigned(*quantity);
        }
    }
    writer.into_bytes()
}

/// An output at an address, with a value and, if given, a Plutus V3 reference script.
pub fn output(
    address: &[u8],
    lovelace: u64,
    token: &Token,
    reference_script: Option<&Script>,
) -> Vec<u8> {
    let mut writer = Writer::new();
    writer
        .map(if reference_script.is_some() { 3 } else { 2 })
        .unsigned(0)
        .bytes(address)
        .unsigned(1)
        .raw(&value(lovelace, token));
    if let Some(script) = reference_script {
        // script_ref = #6.24(bytes .cbor [3, plutus_v3_script])
        let mut inner = Writer::new();
        inner.array(2).unsigned(3).bytes(&script.0);
        writer.unsigned(3).tag(24).bytes(&inner.into_bytes());
    }
    writer.into_bytes()
}

/// The least ada the output holds: the price of its bytes, found by repeating until the width of
/// the number of lovelace and the price agree.
pub fn least_lovelace(
    fees: &Fees,
    make: impl Fn(u64) -> Vec<u8>,
) -> Result<(u64, Vec<u8>), String> {
    let mut lovelace = 0;
    for _ in 0..ROUNDS {
        let output = make(lovelace);
        let needed = minimum_deposit(fees, &output);
        if needed == lovelace {
            return Ok((lovelace, output));
        }
        lovelace = needed;
    }
    Err("the least ada of an output did not settle".to_string())
}

fn inputs(writer: &mut Writer, references: &[Vec<u8>]) {
    writer.tag(258).array(references.len());
    for reference in references {
        writer.raw(reference);
    }
}

/// What one transaction is made of, apart from its fee and its witnesses.
pub struct Body<'a> {
    /// The inputs that are spent, sorted as the ledger sorts them.
    pub spent: &'a [Utxo],
    pub outputs: &'a [Vec<u8>],
    pub mint: Option<(PolicyId, &'a [u8], i64)>,
    pub script_data_hash: Option<[u8; 32]>,
    pub collateral: Option<&'a Utxo>,
    pub reference_inputs: &'a [Utxo],
}

fn body(parts: &Body, fee: u64) -> Vec<u8> {
    let mut keys = 4; // inputs, outputs, fee, network
    keys += parts.mint.is_some() as usize;
    keys += parts.script_data_hash.is_some() as usize;
    keys += parts.collateral.is_some() as usize;
    keys += !parts.reference_inputs.is_empty() as usize;
    let mut writer = Writer::new();
    writer.map(keys).unsigned(0);
    let spent: Vec<Vec<u8>> = parts.spent.iter().map(Utxo::reference).collect();
    inputs(&mut writer, &spent);
    writer.unsigned(1).array(parts.outputs.len());
    for output in parts.outputs {
        writer.raw(output);
    }
    writer.unsigned(2).unsigned(fee);
    if let Some((policy, name, quantity)) = parts.mint {
        writer
            .unsigned(9)
            .map(1)
            .bytes(&policy)
            .map(1)
            .bytes(name)
            .integer(quantity);
    }
    if let Some(hash) = &parts.script_data_hash {
        writer.unsigned(11).bytes(hash);
    }
    if let Some(collateral) = parts.collateral {
        writer.unsigned(13);
        inputs(&mut writer, &[collateral.reference()]);
    }
    writer.unsigned(15).unsigned(0);
    if !parts.reference_inputs.is_empty() {
        let references: Vec<Vec<u8>> = parts.reference_inputs.iter().map(Utxo::reference).collect();
        writer.unsigned(18);
        inputs(&mut writer, &references);
    }
    writer.into_bytes()
}

/// The witnesses and the whole transaction: the body signed by the test key, the redeemers and the
/// scripts the transaction carries.
fn sign(body: &[u8], redeemers: Option<&[u8]>, scripts: &[Script]) -> Signed {
    let id: [u8; 32] = *Hasher::<256>::hash(body);
    let key = test_key();
    let signature = key.sign(id);
    let mut witnesses = 1 + redeemers.is_some() as usize;
    if !scripts.is_empty() {
        witnesses += 1;
    }
    let mut writer = Writer::new();
    writer.array(4).raw(body);
    writer.map(witnesses).unsigned(0).tag(258).array(1);
    writer
        .array(2)
        .bytes(key.public_key().as_ref())
        .bytes(signature.as_ref());
    if let Some(redeemers) = redeemers {
        writer.unsigned(5).raw(redeemers);
    }
    if !scripts.is_empty() {
        writer.unsigned(7).tag(258).array(scripts.len());
        for script in scripts {
            writer.bytes(&script.0);
        }
    }
    writer.simple(Writer::TRUE).simple(Writer::NULL);
    Signed {
        bytes: writer.into_bytes(),
        id,
        fee: 0,
        units: (0, 0),
    }
}

/// The redeemers of a transaction: one, for the purpose and the position, with the units.
fn redeemers(purpose: u64, position: usize, redeemer: &Data, units: (u64, u64)) -> Vec<u8> {
    let mut writer = Writer::new();
    writer
        .map(1)
        .array(2)
        .unsigned(purpose)
        .unsigned(position as u64);
    writer.array(2).raw(&data::encode(redeemer));
    writer.array(2).unsigned(units.0).unsigned(units.1);
    writer.into_bytes()
}

/// A transaction under construction: how to make it from a fee, so that the fee can be found.
pub struct Plan<'a> {
    pub fees: &'a Fees,
    /// A function from the fee to the outputs, the change among them.
    pub outputs: &'a dyn Fn(u64) -> Vec<Vec<u8>>,
    pub spent: &'a [Utxo],
    pub mint: Option<(PolicyId, &'a [u8], i64)>,
    pub collateral: Option<&'a Utxo>,
    pub reference_inputs: &'a [Utxo],
    /// The redeemer: its purpose (0 spend, 1 mint), its position, its data and the units written.
    pub redeemer: Option<(u64, usize, &'a Data, (u64, u64))>,
    pub cost_model: &'a [i64],
    pub scripts: &'a [Script],
    /// The bytes of reference scripts the transaction uses.
    pub reference_script_bytes: usize,
}

impl Plan<'_> {
    fn make(&self, fee: u64) -> Signed {
        let outputs = (self.outputs)(fee);
        let redeemers = self
            .redeemer
            .map(|(purpose, position, data, units)| redeemers(purpose, position, data, units));
        let hash = redeemers
            .as_ref()
            .map(|redeemers| script_data_hash(redeemers, self.cost_model));
        let parts = Body {
            spent: self.spent,
            outputs: &outputs,
            mint: self.mint,
            script_data_hash: hash,
            collateral: self.collateral,
            reference_inputs: self.reference_inputs,
        };
        let mut signed = sign(&body(&parts, fee), redeemers.as_deref(), self.scripts);
        signed.fee = fee;
        signed.units = self.redeemer.map_or((0, 0), |(_, _, _, units)| units);
        signed
    }

    /// The transaction whose fee is the least for its size, the units it writes and the reference
    /// scripts it uses.
    pub fn build(&self) -> Result<Signed, String> {
        let units = self.redeemer.map_or((0, 0), |(_, _, _, units)| units);
        let mut fee = 0;
        for _ in 0..ROUNDS {
            let signed = self.make(fee);
            let least = transaction_fee(
                self.fees,
                ledger_size(&signed.bytes),
                units.0,
                units.1,
                self.reference_script_bytes,
            );
            if least == fee {
                return Ok(signed);
            }
            fee = least;
        }
        Err("the fee of a transaction did not settle".to_string())
    }
}
