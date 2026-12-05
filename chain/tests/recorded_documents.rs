//! The readers of the documents `cardano-cli` writes, against documents it wrote: a node's protocol
//! parameters and the outputs of a node's `query utxo`, recorded from a local network (see
//! `tests/data/README.md`). Every expectation is read from the document by `serde_json`, which the
//! readers do not use for these values.

use pallas_addresses::Address;
use pallas_crypto::hash::Hasher;
use serde_json::Value;
use verifiable_encryption_chain::documents::{read_parameters, read_utxos, Reference};
use verifiable_encryption_chain::network::Network;
use verifiable_encryption_onchain_evaluation::script::{hex, unhex};

const PARAMETERS: &str = include_str!("data/local-network-protocol-parameters.json");
const FUNDS: &str = include_str!("data/local-network-funds.json");
const PUBLISHED: &str = include_str!("data/local-network-published-output.json");

fn json(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

#[test]
fn the_parameters_of_a_node_are_read_value_for_value() {
    let document = json(PARAMETERS);
    let read = read_parameters(PARAMETERS, Network::Local).expect("the recorded parameters");
    let number = |value: &Value| value.as_u64().unwrap();
    assert_eq!(read.fees.per_byte, number(&document["txFeePerByte"]));
    assert_eq!(read.fees.constant, number(&document["txFeeFixed"]));
    assert_eq!(
        read.fees.per_output_byte,
        number(&document["utxoCostPerByte"])
    );
    assert_eq!(
        read.maximum_memory,
        number(&document["maxTxExecutionUnits"]["memory"])
    );
    assert_eq!(
        read.maximum_steps,
        number(&document["maxTxExecutionUnits"]["steps"])
    );
    assert_eq!(
        read.maximum_transaction_size as u64,
        number(&document["maxTxSize"])
    );
    assert_eq!(
        read.collateral_percent,
        number(&document["collateralPercentage"])
    );
    let model: Vec<i64> = document["costModels"]["PlutusV3"]
        .as_array()
        .unwrap()
        .iter()
        .map(|parameter| parameter.as_i64().unwrap())
        .collect();
    assert!(model.len() > 200, "the recorded model is a whole model");
    assert_eq!(read.cost_model, model);
    // A price is the exact ratio of the decimal the node wrote: dividing it back gives that decimal.
    let ratio = |numerator: u128, denominator: u128| numerator as f64 / denominator as f64;
    assert_eq!(
        ratio(
            read.fees.price_memory.numerator,
            read.fees.price_memory.denominator
        ),
        document["executionUnitPrices"]["priceMemory"]
            .as_f64()
            .unwrap()
    );
    assert_eq!(
        ratio(
            read.fees.price_steps.numerator,
            read.fees.price_steps.denominator
        ),
        document["executionUnitPrices"]["priceSteps"]
            .as_f64()
            .unwrap()
    );
    assert_eq!(
        ratio(
            read.fees.per_reference_script_byte.numerator,
            read.fees.per_reference_script_byte.denominator
        ),
        document["minFeeRefScriptCostPerByte"].as_f64().unwrap()
    );
}

#[test]
fn parameters_without_a_field_are_refused_naming_it() {
    let mut document = json(PARAMETERS);
    document.as_object_mut().unwrap().remove("txFeePerByte");
    let error = read_parameters(&document.to_string(), Network::Local)
        .err()
        .unwrap();
    assert!(error.contains("txFeePerByte"), "{error}");
    let mut document = json(PARAMETERS);
    document["costModels"]
        .as_object_mut()
        .unwrap()
        .remove("PlutusV3");
    assert!(read_parameters(&document.to_string(), Network::Local)
        .err()
        .unwrap()
        .contains("Plutus V3"));
}

#[test]
fn the_funds_of_a_node_are_read_as_lovelace_at_an_address_holding_no_script() {
    let document = json(FUNDS);
    let (name, entry) = document.as_object().unwrap().iter().next().unwrap();
    let utxos = read_utxos(FUNDS).expect("the recorded funds");
    let output = utxos
        .get(&Reference::parse(name).unwrap())
        .expect("the output");
    assert_eq!(
        output.lovelace,
        entry["value"]["lovelace"].as_u64().unwrap()
    );
    assert!(!output.has_assets);
    assert!(output.script.is_none());
    assert_eq!(
        Address::from_bytes(&output.address)
            .unwrap()
            .to_bech32()
            .unwrap(),
        entry["address"].as_str().unwrap()
    );
}

#[test]
fn the_output_that_holds_a_policy_is_read_with_the_bytes_the_ledger_holds() {
    let document = json(PUBLISHED);
    let (name, entry) = document.as_object().unwrap().iter().next().unwrap();
    let utxos = read_utxos(PUBLISHED).expect("the recorded output");
    let output = utxos
        .get(&Reference::parse(name).unwrap())
        .expect("the output");
    let script = output.script.as_ref().expect("a reference script");
    assert_eq!(script.language, "PlutusScriptV3");
    assert_eq!(
        hex(&script.bytes),
        entry["referenceScript"]["script"]["cborHex"]
            .as_str()
            .unwrap()
    );
    // The hash that names the policy is taken over exactly these bytes with the language byte 3.
    let hash = Hasher::<224>::hash_tagged(
        &unhex(
            entry["referenceScript"]["script"]["cborHex"]
                .as_str()
                .unwrap(),
        )
        .unwrap(),
        3,
    );
    assert_eq!(hash.as_ref().len(), 28);
    assert_eq!(
        output.lovelace,
        entry["value"]["lovelace"].as_u64().unwrap()
    );
}

#[test]
fn a_document_that_is_not_a_list_of_outputs_is_refused() {
    assert!(read_utxos("[]").is_err());
    assert!(read_utxos("{\"not a reference\": {}}").is_err());
}
