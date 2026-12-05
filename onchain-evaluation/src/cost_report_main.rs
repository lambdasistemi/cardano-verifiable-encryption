//! `cost-report <blueprint> <verification-key> <proof> <public-inputs> <applied-policy>
//! <protocol-parameters> <revision> <output-directory>`
//!
//! Measures the cost of publishing the recipient's policy once as a reference script and of
//! minting under it, and writes the report and the transactions into the directory.
//!
//! The policy that is published is the packaged applied policy: it is built again here from the
//! compiled policy, the key of the honest example and the verification key, and the program stops
//! unless the two are byte for byte the same script.

use std::fs;
use verifiable_encryption_circuit::proof::{proof_from_bytes, verification_key_from_bytes};
use verifiable_encryption_onchain_evaluation::cases::{cases, Honest};
use verifiable_encryption_onchain_evaluation::checksum::sha256_hex;
use verifiable_encryption_onchain_evaluation::parameters;
use verifiable_encryption_onchain_evaluation::report::{
    report, require_packaged, Inputs, Mint, Provenance,
};
use verifiable_encryption_onchain_evaluation::script::{from_blueprint, hex, recipient_policy};

const POLICY: &str = "recipient_policy.recipient_policy.mint";
const REFUSING: &str = "always_refusing.always_refusing.spend";
const HONEST_MINT: &str = "one_mint_is_reachable";
const REPRODUCE: &str = "nix build .#cost-report in a checkout of the source revision above; the report is result/cost-report.txt";

fn run(arguments: &[String]) -> Result<(), String> {
    let [blueprint, key_path, proof_path, inputs_path, applied_path, parameters_path, revision, directory] =
        arguments
    else {
        return Err("usage: cost-report <blueprint> <verification-key> <proof> <public-inputs> <applied-policy> <protocol-parameters> <revision> <output-directory>".to_string());
    };
    let text =
        |path: &String| fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"));
    let bytes = |path: &String| fs::read(path).map_err(|e| format!("cannot read {path}: {e}"));

    let blueprint = text(blueprint)?;
    let (compiled, _) = from_blueprint(&blueprint, POLICY)?;
    let (refusing, _) = from_blueprint(&blueprint, REFUSING)?;
    let key_bytes = bytes(key_path)?;
    let verification_key = verification_key_from_bytes(&key_bytes)?;
    let proof = proof_from_bytes(&bytes(proof_path)?)?;
    let public_inputs = bytes(inputs_path)?;
    if public_inputs.len() != 192 {
        return Err(format!(
            "{inputs_path} is {} bytes where six words have 192",
            public_inputs.len()
        ));
    }
    let honest = Honest {
        words: std::array::from_fn(|index| {
            public_inputs[32 * index..32 * index + 32]
                .try_into()
                .expect("32 bytes")
        }),
        proof,
    };
    let policy = recipient_policy(
        &compiled,
        &honest.words[0],
        &honest.words[1],
        &verification_key,
    )?;
    require_packaged(&policy, &text(applied_path)?)?;

    let case = cases(&honest)
        .into_iter()
        .find(|case| case.name == HONEST_MINT)
        .ok_or("there is no honest mint")?;
    let [(name, 1)] = case.entries.as_slice() else {
        return Err("the honest mint is not one token of quantity one".to_string());
    };
    let parameters_text = text(parameters_path)?;
    let parameters = parameters::read(&parameters_text)?;
    let measured = report(&Inputs {
        parameters: &parameters,
        policy: &policy,
        refusing: &refusing,
        mint: Mint {
            redeemer: case.redeemer.clone(),
            name: name.clone(),
        },
        provenance: Provenance {
            parameters_sha256: &sha256_hex(parameters_text.as_bytes()),
            verification_key_sha256: &sha256_hex(&key_bytes),
            revision,
            reproduce: REPRODUCE,
        },
    })?;

    let write = |name: &str, content: String| {
        let path = format!("{directory}/{name}");
        fs::write(&path, content).map_err(|e| format!("cannot write {path}: {e}"))
    };
    write("cost-report.txt", measured.text.clone())?;
    write(
        "publication-transaction.txt",
        format!("{}\n", hex(&measured.publication)),
    )?;
    write("mint-transaction.txt", format!("{}\n", hex(&measured.mint)))?;
    write(
        "always-refusing-script.txt",
        format!("{}\n", hex(&refusing.0)),
    )?;
    print!("{}", measured.text);
    Ok(())
}

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let Err(message) = run(&arguments) {
        eprintln!("{message}");
        std::process::exit(1);
    }
}
