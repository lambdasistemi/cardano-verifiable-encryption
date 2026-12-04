//! The committed protocol parameters of a preprod epoch.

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
}

fn number(value: &Value, path: &str) -> Result<u64, String> {
    let found = path.split('.').try_fold(value, |value, key| value.get(key));
    found
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("the parameters have no number at {path}"))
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
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = r#"{"network":"preprod","epoch":7,
        "slot_configuration":{"zero_time_milliseconds":10,"zero_slot":2,"slot_length_milliseconds":1000},
        "parameters":{"epoch_no":7,"max_tx_ex_mem":5,"max_tx_ex_steps":6,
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
    fn a_file_whose_epochs_differ_is_refused() {
        assert!(read(&FILE.replace("\"epoch_no\":7", "\"epoch_no\":8")).is_err());
    }
}
