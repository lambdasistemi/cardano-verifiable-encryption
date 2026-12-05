//! The scripts that a transaction carries: the compiled policy of a blueprint with its parameters
//! applied, and two small scripts for the cases that need a policy beside it.

use crate::data;
use crate::transaction::Script;
use ark_bls12_381::Bls12_381;
use ark_groth16::VerifyingKey;
use uplc::ast::{DeBruijn, Program};
use verifiable_encryption_onchain_vectors::data::Data;
use verifiable_encryption_onchain_vectors::key_data;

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

pub fn unhex(text: &str) -> Result<Vec<u8>, String> {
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

/// The recipient's policy: the compiled policy with its three parameters applied, in the order of
/// the validator's own parameters (the two words of the recipient's key, then the verification
/// key). It is the one place that order is written: the evaluation of the policy and the
/// installation of a key build the script that is hashed into a policy id with this function.
pub fn recipient_policy(
    compiled: &Script,
    key_x: &[u8],
    key_y: &[u8],
    verification_key: &VerifyingKey<Bls12_381>,
) -> Result<Script, String> {
    applied(
        compiled,
        vec![
            Data::Bytes(key_x.to_vec()),
            Data::Bytes(key_y.to_vec()),
            key_data(verification_key),
        ],
    )
}
