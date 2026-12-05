//! What every transaction built here shares: how an output is written, how its deposit and the fee
//! are found, and how a built transaction is signed.

use crate::documents::{Output as Held, Reference, Utxos};
use crate::network::{address_network_id, Network};
use pallas_addresses::Address;
use pallas_crypto::hash::Hash;
use pallas_crypto::key::ed25519::SecretKey;
use pallas_primitives::Fragment;
use pallas_txbuilder::{BuiltTransaction, Input, Output};
use pallas_wallet::PrivateKey;
use verifiable_encryption_onchain_evaluation::fees::Fees;
use verifiable_encryption_onchain_evaluation::signed::{least_lovelace, ledger_size, test_key};

/// The most rounds a fee, a deposit or a set of units is brought to settle in.
pub(crate) const ROUNDS: usize = 16;

/// A built transaction, unsigned.
pub struct Transaction {
    /// The transaction as written to a file when it is not signed: no witness at all.
    pub bytes: Vec<u8>,
    /// The identity of the transaction: the hash of its body, which no signature changes.
    pub id: [u8; 32],
    pub fee: u64,
    /// The memory and the steps its redeemer is written with, when it has one.
    pub units: Option<(u64, u64)>,
    pub(crate) built: BuiltTransaction,
}

impl Transaction {
    pub(crate) fn new(built: BuiltTransaction, fee: u64, units: Option<(u64, u64)>) -> Transaction {
        Transaction {
            bytes: built.tx_bytes.0.clone(),
            id: built.tx_hash.0,
            fee,
            units,
            built,
        }
    }

    /// The same transaction with the signature of the key, whose witness is what its fee paid for.
    pub fn signed(&self, key: SecretKey) -> Result<Vec<u8>, String> {
        self.built
            .clone()
            .sign(PrivateKey::from(key))
            .map(|signed| signed.tx_bytes.0)
            .map_err(|error| format!("signing: {error}"))
    }
}

pub(crate) fn address(bytes: &[u8]) -> Result<Address, String> {
    Address::from_bytes(bytes).map_err(|error| format!("an address: {error}"))
}

pub(crate) fn input(reference: &Reference) -> Input {
    Input::new(Hash::<32>::from(reference.transaction), reference.index)
}

/// The CBOR of an output as it is written into a transaction.
pub(crate) fn encoded(output: &Output) -> Vec<u8> {
    output
        .build_babbage_raw()
        .expect("an output that was assembled from valid parts")
        .encode_fragment()
        .expect("an output encodes")
}

/// The least lovelace an output holds, found by repeating until the width of the number and the
/// price of the bytes agree. `make` builds the output for an amount.
pub(crate) fn least_deposit(fees: &Fees, make: impl Fn(u64) -> Output) -> Result<u64, String> {
    least_lovelace(fees, |lovelace| encoded(&make(lovelace))).map(|(lovelace, _)| lovelace)
}

/// The size the ledger counts for the fee: of the transaction with the signature the sender will add.
pub(crate) fn signed_size(built: &BuiltTransaction) -> Result<usize, String> {
    let dummy = built
        .clone()
        .sign(PrivateKey::from(test_key()))
        .map_err(|error| format!("sizing: {error}"))?;
    Ok(ledger_size(&dummy.tx_bytes.0))
}

/// The funding or collateral an input names: on the stated network and lovelace alone, or refused.
pub fn spendable<'a>(
    what: &str,
    utxos: &'a Utxos,
    reference: &Reference,
    network: Network,
) -> Result<&'a Held, String> {
    let output = utxos
        .get(reference)
        .ok_or_else(|| format!("{what} {reference} is not in the utxos document"))?;
    if address_network_id(&output.address) != Some(network.id()) {
        return Err(format!(
            "{what} {reference} is on {}, the network is {}",
            Network::kind_of_id(address_network_id(&output.address).unwrap_or(0)),
            network.name()
        ));
    }
    if output.has_assets {
        return Err(format!(
            "{what} {reference} holds more than lovelace; name an output of lovelace alone"
        ));
    }
    Ok(output)
}
