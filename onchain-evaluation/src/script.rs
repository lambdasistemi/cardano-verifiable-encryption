//! The scripts that a transaction carries: the compiled policy of a blueprint with its parameters
//! applied, and two small scripts for the cases that need a policy beside it.

use crate::data;
use crate::transaction::Script;
use uplc::ast::{DeBruijn, Program};
use verifiable_encryption_onchain_vectors::data::Data;

/// The compiled code and the hash of the validator named `title`, from the text of a blueprint.
pub fn from_blueprint(blueprint: &str, title: &str) -> Result<(Script, String), String> {
    let file: serde_json::Value = serde_json::from_str(blueprint).map_err(|e| e.to_string())?;
    let validator = file["validators"]
        .as_array()
        .and_then(|all| all.iter().find(|each| each["title"] == title))
        .ok_or_else(|| format!("the blueprint has no validator {title}"))?;
    let code = validator["compiledCode"]
        .as_str()
        .ok_or("the validator has no compiled code")?;
    let hash = validator["hash"]
        .as_str()
        .ok_or("the validator has no hash")?;
    Ok((Script(unhex(code)?), hash.to_string()))
}

fn unhex(text: &str) -> Result<Vec<u8>, String> {
    if !text.len().is_multiple_of(2) {
        return Err("a hex string of an odd length".to_string());
    }
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

/// The lowercase hex of bytes.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The script with these parameters applied, in this order.
pub fn applied(script: &Script, parameters: Vec<Data>) -> Result<Script, String> {
    uplc::tx::apply_params_to_script(&data::encode(&Data::List(parameters)), &script.0)
        .map(Script)
        .map_err(|error| error.to_string())
}

fn program(source: &str) -> Result<Script, String> {
    let program: Program<DeBruijn> = uplc::parser::program(source)
        .map_err(|error| error.to_string())?
        .to_debruijn()
        .map_err(|error| error.to_string())?;
    program
        .to_cbor()
        .map(Script)
        .map_err(|error| error.to_string())
}

/// A script that accepts everything: the unrelated policy of the cases that mint beside the
/// recipient's.
pub fn accepts_everything() -> Result<Script, String> {
    program("(program 1.1.0 (lam context (con unit ())))")
}

/// A script that ends in error whatever it is given: the control of the evaluation.
pub fn fails_always() -> Result<Script, String> {
    program("(program 1.1.0 (lam context (error)))")
}
