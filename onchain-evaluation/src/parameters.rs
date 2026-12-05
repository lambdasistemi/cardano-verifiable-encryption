//! The committed protocol parameters of a preprod epoch.

use crate::fees::{Fees, Ratio};
use serde_json::Value;

/// What evaluation reads from the file.
pub struct Parameters {
    pub network: String,
    pub epoch: u64,
    /// The cost model of Plutus V3, in the order the ledger lists its parameters.
    pub cost_model: Vec<i64>,
    /// The most memory and the most steps that one transaction may spend.
    pub maximum_memory: u64,
    pub maximum_steps: u64,
    /// The time of a slot, as the script context needs it: the time and number of the first slot
    /// of the Shelley era, and the length of a slot in milliseconds.
    pub zero_time: u64,
    pub zero_slot: u64,
    pub slot_length: u32,
    /// What a fee and a deposit are made of.
    pub fees: Fees,
    /// The most bytes of one transaction.
    pub maximum_transaction_size: usize,
    /// The most memory and the most steps that one block may spend.
    pub maximum_block_memory: u64,
    pub maximum_block_steps: u64,
    /// The most bytes of the value of one output.
    pub maximum_value_size: usize,
    /// The collateral a transaction with scripts must provide, in percent of its fee, and the most
    /// inputs that may provide it.
    pub collateral_percent: u64,
    pub maximum_collateral_inputs: usize,
    /// The most bytes of reference scripts one transaction may use. The ledger fixes it; the file
    /// of protocol parameters does not list it.
    pub maximum_reference_script_bytes: usize,
}

/// The most bytes of reference scripts that one transaction may use: the Conway ledger fixes it at
/// 200 KiB, and the file of protocol parameters does not list it.
const MAXIMUM_REFERENCE_SCRIPT_BYTES: usize = 204_800;

fn find<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.').try_fold(value, |value, key| value.get(key))
}

/// A whole number, written as a number or as text (the file writes some amounts as text).
fn number(value: &Value, path: &str) -> Result<u64, String> {
    find(value, path)
        .and_then(|found| match found {
            Value::String(text) => text.parse().ok(),
            other => other.as_u64(),
        })
        .ok_or_else(|| format!("the parameters have no number at {path}"))
}

/// A price: a decimal number as the exact ratio it is written as.
fn ratio(value: &Value, path: &str) -> Result<Ratio, String> {
    match find(value, path) {
        Some(Value::Number(number)) => Ratio::from_decimal(&number.to_string()),
        Some(Value::String(text)) => Ratio::from_decimal(text),
        _ => Err(format!("the parameters have no price at {path}")),
    }
}

/// The parameters of a file.
pub fn read(text: &str) -> Result<Parameters, String> {
    let file: Value = serde_json::from_str(text).map_err(|error| error.to_string())?;
    let cost_model = file["parameters"]["cost_models"]["PlutusV3"]
        .as_array()
        .ok_or("the parameters have no cost model for Plutus V3")?
        .iter()
        .map(|parameter| {
            parameter
                .as_i64()
                .ok_or("a cost parameter is not an integer")
        })
        .collect::<Result<Vec<i64>, _>>()?;
    if cost_model.is_empty() {
        return Err("the cost model of Plutus V3 is empty".to_string());
    }
    let epoch = number(&file, "epoch")?;
    if number(&file, "parameters.epoch_no")? != epoch {
        return Err("the epoch of the file is not the epoch of its parameters".to_string());
    }
    Ok(Parameters {
        network: file["network"]
            .as_str()
            .ok_or("the parameters name no network")?
            .to_string(),
        epoch,
        cost_model,
        maximum_memory: number(&file, "parameters.max_tx_ex_mem")?,
        maximum_steps: number(&file, "parameters.max_tx_ex_steps")?,
        zero_time: number(&file, "slot_configuration.zero_time_milliseconds")?,
        zero_slot: number(&file, "slot_configuration.zero_slot")?,
        slot_length: number(&file, "slot_configuration.slot_length_milliseconds")? as u32,
        fees: Fees {
            per_byte: number(&file, "parameters.min_fee_a")?,
            constant: number(&file, "parameters.min_fee_b")?,
            per_output_byte: number(&file, "parameters.coins_per_utxo_size")?,
            price_memory: ratio(&file, "parameters.price_mem")?,
            price_steps: ratio(&file, "parameters.price_step")?,
            per_reference_script_byte: ratio(&file, "parameters.min_fee_ref_script_cost_per_byte")?,
        },
        maximum_transaction_size: number(&file, "parameters.max_tx_size")? as usize,
        maximum_block_memory: number(&file, "parameters.max_block_ex_mem")?,
        maximum_block_steps: number(&file, "parameters.max_block_ex_steps")?,
        maximum_value_size: number(&file, "parameters.max_val_size")? as usize,
        collateral_percent: number(&file, "parameters.collateral_percent")?,
        maximum_collateral_inputs: number(&file, "parameters.max_collateral_inputs")? as usize,
        maximum_reference_script_bytes: MAXIMUM_REFERENCE_SCRIPT_BYTES,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = r#"{"network":"preprod","epoch":7,
        "slot_configuration":{"zero_time_milliseconds":10,"zero_slot":2,"slot_length_milliseconds":1000},
        "parameters":{"epoch_no":7,"max_tx_ex_mem":5,"max_tx_ex_steps":6,
        "min_fee_a":44,"min_fee_b":155381,"coins_per_utxo_size":"4310","price_mem":0.0577,
        "price_step":7.21e-5,"min_fee_ref_script_cost_per_byte":15,"max_tx_size":16384,
        "max_block_ex_mem":50,"max_block_ex_steps":60,"max_val_size":5000,
        "collateral_percent":150,"max_collateral_inputs":3,
        "cost_models":{"PlutusV3":[1,2,3]}}}"#;

    #[test]
    fn a_file_is_read() {
        let parameters = read(FILE).expect("a file");
        assert_eq!(parameters.epoch, 7);
        assert_eq!(parameters.cost_model, vec![1, 2, 3]);
        assert_eq!(parameters.maximum_steps, 6);
    }

    #[test]
    fn a_file_without_a_cost_model_is_refused() {
        let without = FILE.replace("\"PlutusV3\":[1,2,3]", "\"PlutusV2\":[1]");
        assert!(read(&without).is_err());
        let empty = FILE.replace("[1,2,3]", "[]");
        assert!(read(&empty).is_err());
    }

    #[test]
    fn the_fees_and_the_limits_are_read_with_exact_prices() {
        let parameters = read(FILE).expect("a file");
        assert_eq!(parameters.fees.per_byte, 44);
        assert_eq!(parameters.fees.constant, 155_381);
        assert_eq!(parameters.fees.per_output_byte, 4_310);
        assert_eq!(parameters.fees.price_memory.numerator, 577);
        assert_eq!(parameters.fees.price_memory.denominator, 10_000);
        assert_eq!(parameters.fees.price_steps.numerator, 721);
        assert_eq!(parameters.fees.price_steps.denominator, 10_000_000);
        assert_eq!(parameters.maximum_transaction_size, 16_384);
        assert_eq!(parameters.maximum_block_memory, 50);
        assert_eq!(parameters.maximum_reference_script_bytes, 204_800);
    }

    #[test]
    fn a_file_without_a_fee_parameter_is_refused() {
        let without = FILE.replace("\"min_fee_a\":44,", "");
        assert!(read(&without).is_err());
    }

    #[test]
    fn a_file_whose_epochs_differ_is_refused() {
        assert!(read(&FILE.replace("\"epoch_no\":7", "\"epoch_no\":8")).is_err());
    }
}
