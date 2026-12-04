//! `onchain-vectors <verification-key> <proof> <public-inputs> <directory>`
//!
//! Writes, into the directory, the verification key as the parameter of the verifier (`key.arg`),
//! one script context per case (`<case>.arg`) and the list of cases (`cases.txt`: the name and the
//! expected outcome of each). Every case is first checked with arkworks, and the program stops if
//! arkworks and the expectation differ.

use ark_groth16::{Proof, VerifyingKey};
use std::fs;
use std::path::Path;
use verifiable_encryption_circuit::proof::{proof_from_bytes, verification_key_from_bytes};
use verifiable_encryption_onchain_vectors::{arkworks_verdict, cases, context_data, key_data};

fn run(arguments: &[String]) -> Result<(), String> {
    let [key_path, proof_path, inputs_path, directory] = arguments else {
        return Err(
            "usage: onchain-vectors <verification-key> <proof> <public-inputs> <directory>"
                .to_string(),
        );
    };
    let read =
        |path: &String| fs::read(path).map_err(|error| format!("cannot read {path}: {error}"));
    let key: VerifyingKey<_> = verification_key_from_bytes(&read(key_path)?)?;
    let proof: Proof<_> = proof_from_bytes(&read(proof_path)?)?;
    let inputs = read(inputs_path)?;
    if inputs.len() != 192 {
        return Err(format!(
            "{inputs_path} is {} bytes where six words have 192",
            inputs.len()
        ));
    }
    let honest: [[u8; 32]; 6] = std::array::from_fn(|index| {
        inputs[32 * index..32 * index + 32]
            .try_into()
            .expect("32 bytes")
    });
    let directory = Path::new(directory);
    fs::create_dir_all(directory).map_err(|error| error.to_string())?;
    let write = |name: &str, text: String| {
        fs::write(directory.join(name), text).map_err(|error| error.to_string())
    };
    write("key.arg", key_data(&key).argument() + "\n")?;
    let mut list = String::new();
    for case in cases(&honest) {
        let verdict = arkworks_verdict(&key, &proof, &case.words)?;
        if verdict != case.expectation {
            return Err(format!(
                "arkworks gives {} for the case {}, which expects {}",
                verdict.word(),
                case.name,
                case.expectation.word()
            ));
        }
        println!("arkworks agrees: {} is {}", case.name, verdict.word());
        write(
            &format!("{}.arg", case.name),
            context_data(&case.words, &proof).argument() + "\n",
        )?;
        list += &format!("{} {}\n", case.name, case.expectation.word());
    }
    write("cases.txt", list)
}

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let Err(message) = run(&arguments) {
        eprintln!("{message}");
        std::process::exit(1);
    }
}
