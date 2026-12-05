//! The documents the commands read and write: what `cardano-cli query utxo --output-json` and
//! `cardano-cli query protocol-parameters` write, the text envelope of a transaction and of a signing
//! key. Each reader refuses what it does not understand, naming the field.

use crate::network::Network;
use pallas_addresses::Address;
use pallas_crypto::key::ed25519::SecretKey;
use serde_json::Value;
use std::fmt;
use verifiable_encryption_onchain_evaluation::fees::{Fees, Ratio};
use verifiable_encryption_onchain_evaluation::parameters::Parameters;
use verifiable_encryption_onchain_evaluation::script::{hex, unhex};

/// A reference to an output: the transaction that made it and its index there.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Reference {
    pub transaction: [u8; 32],
    pub index: u64,
}

impl Reference {
    /// `<64 hexadecimal digits>#<index>`.
    pub fn parse(text: &str) -> Result<Reference, String> {
        let wrong = || format!("{text} is not a transaction id, #, and an index");
        let (id, index) = text.split_once('#').ok_or_else(wrong)?;
        let transaction: [u8; 32] = unhex(id)
            .map_err(|_| wrong())?
            .try_into()
            .map_err(|_| wrong())?;
        Ok(Reference {
            transaction,
            index: index.parse().map_err(|_| wrong())?,
        })
    }
}

impl fmt::Display for Reference {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}#{}", hex(&self.transaction), self.index)
    }
}

/// A script an output holds as its reference script.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldScript {
    /// The language as `cardano-cli` names it, `PlutusScriptV3` for the language of this project.
    pub language: String,
    /// The bytes the ledger holds: what the script hash is taken over.
    pub bytes: Vec<u8>,
}

/// An unspent output as the node reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Output {
    pub address: Vec<u8>,
    pub lovelace: u64,
    /// Whether the output holds anything besides lovelace.
    pub has_assets: bool,
    pub script: Option<HeldScript>,
}

/// The outputs of a document, by reference.
pub struct Utxos(Vec<(Reference, Output)>);

impl Utxos {
    /// The outputs a source found, by reference.
    pub fn new(outputs: Vec<(Reference, Output)>) -> Utxos {
        Utxos(outputs)
    }

    pub fn get(&self, reference: &Reference) -> Option<&Output> {
        self.0
            .iter()
            .find(|(each, _)| each == reference)
            .map(|(_, output)| output)
    }
}

/// The outputs of `cardano-cli query utxo --output-json`.
pub fn read_utxos(text: &str) -> Result<Utxos, String> {
    let document: Value =
        serde_json::from_str(text).map_err(|error| format!("utxos: not JSON: {error}"))?;
    let entries = document
        .as_object()
        .ok_or("utxos: not an object of outputs by reference")?;
    let mut outputs = Vec::new();
    for (name, entry) in entries {
        let reference = Reference::parse(name).map_err(|error| format!("utxos: {error}"))?;
        let address = entry["address"]
            .as_str()
            .ok_or_else(|| format!("utxos: {name} has no address"))?;
        let address = Address::from_bech32(address)
            .map_err(|error| format!("utxos: {name} has an address that is not Bech32: {error}"))?
            .to_vec();
        let value = entry["value"]
            .as_object()
            .ok_or_else(|| format!("utxos: {name} has no value"))?;
        let lovelace = value
            .get("lovelace")
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("utxos: {name} has no lovelace"))?;
        let script = match entry["referenceScript"].get("script") {
            None => None,
            Some(script) => {
                let language = script["type"]
                    .as_str()
                    .ok_or_else(|| format!("utxos: the script of {name} has no type"))?
                    .to_string();
                // `cborHex` is the bytes the ledger holds, which is what the script hash is taken over.
                let bytes = unhex(
                    script["cborHex"]
                        .as_str()
                        .ok_or_else(|| format!("utxos: the script of {name} has no cborHex"))?,
                )?;
                Some(HeldScript { language, bytes })
            }
        };
        outputs.push((
            reference,
            Output {
                address,
                lovelace,
                has_assets: value.len() > 1,
                script,
            },
        ));
    }
    Ok(Utxos(outputs))
}

fn number(document: &Value, path: &[&str]) -> Result<u64, String> {
    path.iter()
        .try_fold(document, |value, key| value.get(*key))
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("protocol parameters: no number at {}", path.join(".")))
}

fn price(document: &Value, path: &[&str]) -> Result<Ratio, String> {
    match path.iter().try_fold(document, |value, key| value.get(*key)) {
        Some(Value::Number(number)) => Ratio::from_decimal(&number.to_string()),
        _ => Err(format!(
            "protocol parameters: no price at {}",
            path.join(".")
        )),
    }
}

/// The parameters of `cardano-cli query protocol-parameters`.
///
/// The document names no slot configuration. The transactions built here have no validity interval,
/// so the script context has no slot to convert to a time, and the values below are never read.
pub fn read_parameters(text: &str, network: Network) -> Result<Parameters, String> {
    let document: Value = serde_json::from_str(text)
        .map_err(|error| format!("protocol parameters: not JSON: {error}"))?;
    let cost_model = document["costModels"]["PlutusV3"]
        .as_array()
        .ok_or("protocol parameters: no cost model for Plutus V3")?
        .iter()
        .map(|parameter| {
            parameter
                .as_i64()
                .ok_or("protocol parameters: a cost parameter is not an integer")
        })
        .collect::<Result<Vec<i64>, _>>()?;
    if cost_model.is_empty() {
        return Err("protocol parameters: the cost model of Plutus V3 is empty".to_string());
    }
    Ok(Parameters {
        network: network.name().to_string(),
        epoch: 0,
        cost_model,
        maximum_memory: number(&document, &["maxTxExecutionUnits", "memory"])?,
        maximum_steps: number(&document, &["maxTxExecutionUnits", "steps"])?,
        zero_time: 0,
        zero_slot: 0,
        slot_length: 1000,
        fees: Fees {
            per_byte: number(&document, &["txFeePerByte"])?,
            constant: number(&document, &["txFeeFixed"])?,
            per_output_byte: number(&document, &["utxoCostPerByte"])?,
            price_memory: price(&document, &["executionUnitPrices", "priceMemory"])?,
            price_steps: price(&document, &["executionUnitPrices", "priceSteps"])?,
            per_reference_script_byte: price(&document, &["minFeeRefScriptCostPerByte"])?,
        },
        maximum_transaction_size: number(&document, &["maxTxSize"])? as usize,
        maximum_block_memory: number(&document, &["maxBlockExecutionUnits", "memory"])?,
        maximum_block_steps: number(&document, &["maxBlockExecutionUnits", "steps"])?,
        maximum_value_size: number(&document, &["maxValueSize"])? as usize,
        collateral_percent: number(&document, &["collateralPercentage"])?,
        maximum_collateral_inputs: number(&document, &["maxCollateralInputs"])? as usize,
        maximum_reference_script_bytes: 204_800,
    })
}

/// The text envelope `cardano-cli` writes a transaction in.
pub fn transaction_envelope(signed: bool, bytes: &[u8]) -> String {
    let kind = if signed {
        "Witnessed Tx ConwayEra"
    } else {
        "Unwitnessed Tx ConwayEra"
    };
    format!(
        "{}\n",
        serde_json::json!({"type": kind, "description": "", "cborHex": hex(bytes)})
    )
}

/// The key in a payment signing key file, as `cardano-cli key` writes it: a text envelope whose
/// content is a CBOR byte string of the 32 bytes of the key.
pub fn read_signing_key(text: &str) -> Result<SecretKey, String> {
    let document: Value =
        serde_json::from_str(text).map_err(|error| format!("signing key: not JSON: {error}"))?;
    let kind = document["type"].as_str().unwrap_or_default();
    if kind != "PaymentSigningKeyShelley_ed25519" {
        return Err(format!(
            "signing key: the type {kind:?} is not PaymentSigningKeyShelley_ed25519"
        ));
    }
    let cbor = unhex(document["cborHex"].as_str().unwrap_or_default())
        .map_err(|error| format!("signing key: {error}"))?;
    let bytes: [u8; 32] = match cbor.as_slice() {
        [0x58, 0x20, rest @ ..] => rest
            .try_into()
            .map_err(|_| "signing key: not 32 bytes".to_string())?,
        _ => return Err("signing key: not a byte string of 32 bytes".to_string()),
    };
    Ok(SecretKey::from(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reference_is_a_transaction_id_and_an_index() {
        let text = format!("{}#7", "ab".repeat(32));
        let reference = Reference::parse(&text).unwrap();
        assert_eq!(reference.index, 7);
        assert_eq!(reference.to_string(), text);
        for wrong in [
            "",
            "ab#1",
            &"zz".repeat(32),
            &format!("{}#x", "ab".repeat(32)),
        ] {
            assert!(Reference::parse(wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn a_signing_key_file_of_another_type_is_refused() {
        let file = r#"{"type":"StakeSigningKeyShelley_ed25519","description":"","cborHex":"5820"}"#;
        assert!(read_signing_key(file).unwrap_err().contains("type"));
    }
}
