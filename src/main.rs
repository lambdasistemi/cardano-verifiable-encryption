//! The `verifiable-encryption` command line: a teaching example with whole numbers, and the
//! reference commands that encrypt a file to a key and open it again.

use std::ffi::OsString;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::process::ExitCode;
use verifiable_encryption::chain_commands;
use verifiable_encryption::check_run;
use verifiable_encryption::command::{
    self, CIPHERTEXT_BYTES, MESSAGE_BYTES, POINT_BYTES, SECRET_KEY_BYTES,
};
use verifiable_encryption::files::{read, write};
use verifiable_encryption::policy;
use verifiable_encryption::proving;
use verifiable_encryption::recheck_run;
use verifiable_encryption::verify_command;
use verifiable_encryption_production::commands as production;
use verifiable_encryption_production::source::operating_system;

const USAGE: &str = "usage: verifiable-encryption example [burn]
       verifiable-encryption format
       verifiable-encryption reference encrypt RECIPIENT-KEY-FILE MESSAGE-FILE CIPHERTEXT-FILE
       verifiable-encryption reference decrypt SECRET-KEY-FILE CIPHERTEXT-FILE MESSAGE-FILE
       verifiable-encryption prove-example [--randomness-file FILE] PROOF-FILE PUBLIC-INPUTS-FILE
       verifiable-encryption verify-proof PROOF-FILE PUBLIC-INPUTS-FILE
       verifiable-encryption keygen SECRET-KEY-FILE PUBLIC-KEY-FILE
       verifiable-encryption prepare-hash MESSAGE-FILE SALT-RECORD-FILE PLAINTEXT-HASH-FILE
       verifiable-encryption encrypt-prove RECIPIENT-KEY-FILE MESSAGE-FILE SALT-RECORD-FILE PLAINTEXT-HASH-FILE CIPHERTEXT-FILE PROOF-FILE PUBLIC-INPUTS-FILE
       verifiable-encryption decrypt SECRET-KEY-FILE CIPHERTEXT-FILE PLAINTEXT-HASH-FILE MESSAGE-FILE
       verifiable-encryption policy-id RECIPIENT-KEY-FILE APPLIED-SCRIPT-FILE";

fn encrypt(key: &Path, message: &Path, ciphertext: &Path) -> Result<(), String> {
    let file = command::encrypt_file(
        &read(key, POINT_BYTES)?,
        &read(message, MESSAGE_BYTES)?,
        &mut command::operating_system,
    )
    .map_err(|refusal| refusal.to_string())?;
    write(ciphertext, &file)
}

fn decrypt(secret: &Path, ciphertext: &Path, message: &Path) -> Result<(), String> {
    let bytes = command::decrypt_file(
        &read(secret, SECRET_KEY_BYTES)?,
        &read(ciphertext, CIPHERTEXT_BYTES)?,
    )
    .map_err(|refusal| refusal.to_string())?;
    write(message, &bytes)
}

fn format() -> Result<(), String> {
    std::io::stdout()
        .write_all(command::FORMAT.as_bytes())
        .map_err(|error| format!("cannot write the specification: {error}"))
}

fn example() -> Result<(), String> {
    for line in verifiable_encryption::example::lines().map_err(|error| error.to_string())? {
        println!("{line}");
    }
    Ok(())
}

fn example_burn() -> Result<(), String> {
    for line in verifiable_encryption::burn_example::lines().map_err(|error| error.to_string())? {
        println!("{line}");
    }
    Ok(())
}

/// The directory of the program: the archive holds the keys and the vectors beside it. The system
/// names it when it can; in a root with no /proc the name the program was started by gives it.
fn archive_directory() -> Result<std::path::PathBuf, String> {
    let program = std::env::current_exe()
        .ok()
        .or_else(|| std::env::args_os().next().map(std::path::PathBuf::from))
        .ok_or_else(|| "cannot find the program's own directory".to_string())?;
    match program.parent() {
        Some(directory) if !directory.as_os_str().is_empty() => Ok(directory.to_path_buf()),
        _ => Err(format!(
            "cannot find the program's own directory: run it by a path, as ./{}",
            program.display()
        )),
    }
}

/// Every command that loads the development keys begins with the notice.
fn announce() {
    println!("{}", proving::DEVELOPMENT_KEYS_NOTICE);
}

/// The proof randomness: the 32 bytes of a file when one is named (to make the same proof again),
/// else fresh bytes from the operating system.
fn prove_example(
    randomness: Option<&Path>,
    proof: &Path,
    public_inputs: &Path,
) -> Result<(), String> {
    announce();
    if proving::same_destination(proof, public_inputs) {
        return Err(format!(
            "{} and {} are the same file; the proof and its public inputs need two files",
            proof.display(),
            public_inputs.display()
        ));
    }
    let mut seed = [0u8; 32];
    match randomness {
        Some(file) => {
            let bytes = read(file, 32)?;
            seed = bytes.try_into().map_err(|bytes: Vec<u8>| {
                format!(
                    "randomness file: wrong length, {} bytes where the proof randomness has 32",
                    bytes.len()
                )
            })?;
        }
        None => command::operating_system(&mut seed).map_err(|error| error.to_string())?,
    }
    let (proof_bytes, public_bytes) = proving::prove_example(&archive_directory()?, seed)
        .map_err(|refusal| refusal.to_string())?;
    proving::write_both((proof, &proof_bytes), (public_inputs, &public_bytes))?;
    println!(
        "proof of the honest example written to {}, its public inputs to {}",
        proof.display(),
        public_inputs.display()
    );
    Ok(())
}

fn verify_proof(proof: &Path, public_inputs: &Path) -> Result<(), String> {
    announce();
    let proof_bytes = read(proof, proof_limit())?;
    let public_bytes = read(public_inputs, 192)?;
    proving::verify_proof(&archive_directory()?, &proof_bytes, &public_bytes)
        .map_err(|refusal| refusal.to_string())?;
    println!("proof accepted: it verifies for these public inputs");
    Ok(())
}

/// Install the recipient's key into the compiled policy of the archive: print the policy id and
/// write the applied script (its compiled code, in hexadecimal) to a file. The file is written only
/// once the key has passed every check and the policy is applied.
fn policy_id(key: &Path, script: &Path) -> Result<(), String> {
    announce();
    let installed = policy::install_key(&archive_directory()?, &read(key, POINT_BYTES)?)
        .map_err(|refusal| refusal.to_string())?;
    write(script, format!("{}\n", installed.script).as_bytes())?;
    println!("applied policy written to {}", script.display());
    println!("policy id: {}", installed.policy_id);
    Ok(())
}

/// Generate a key pair: the secret key for its owner only, the public key to hand out.
fn keygen(secret: &Path, public: &Path) -> Result<(), String> {
    production::keygen(secret, public, &mut operating_system)
        .map_err(|refusal| refusal.to_string())?;
    println!(
        "secret key written to {}, public key to {}",
        secret.display(),
        public.display()
    );
    Ok(())
}

/// Hash a message under a fresh salt: the hash to publish, the salt record to keep private.
fn prepare_hash(message: &Path, record: &Path, hash: &Path) -> Result<(), String> {
    production::prepare_hash(message, record, hash, &mut operating_system)
        .map_err(|refusal| refusal.to_string())?;
    println!(
        "plaintext hash written to {}, salt record to {}",
        hash.display(),
        record.display()
    );
    Ok(())
}

/// Encrypt a file to a key and prove the encryption: the ciphertext, the proof and its public inputs,
/// all three or none. The salt record and the plaintext hash are those `prepare-hash` wrote.
fn encrypt_prove(files: &production::EncryptProveFiles) -> Result<(), String> {
    announce();
    production::encrypt_prove(files, &archive_directory()?, &mut operating_system)
        .map_err(|refusal| refusal.to_string())?;
    println!(
        "ciphertext written to {}, proof to {}, public inputs to {}",
        files.ciphertext.display(),
        files.proof.display(),
        files.public_inputs.display()
    );
    Ok(())
}

/// Recover the bytes of a file from its ciphertext, for the secret key and the published plaintext
/// hash.
fn open(secret: &Path, ciphertext: &Path, hash: &Path, message: &Path) -> Result<(), String> {
    production::decrypt(secret, ciphertext, hash, message)
        .map_err(|refusal| refusal.to_string())?;
    println!("message written to {}", message.display());
    Ok(())
}

/// No option of the commands that draw secrets: an argument that starts with two dashes is
/// refused, so that a salt or a secret can never be handed in (a file of that name is written as
/// `./--name`).
fn no_options(arguments: &[OsString]) -> bool {
    !arguments
        .iter()
        .any(|argument| argument.as_bytes().starts_with(b"--"))
}

fn proof_limit() -> usize {
    verifiable_encryption_circuit::proof::PROOF_BYTES
}

fn main() -> ExitCode {
    // File names are bytes on Linux and need not be text; only the command words are compared.
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let words: Vec<Option<&str>> = args.iter().map(|argument| argument.to_str()).collect();
    let path = |index: usize| Path::new(&args[index]);
    if let [Some("verify"), ..] = words.as_slice() {
        return match archive_directory() {
            Ok(archive) => verify_command::run(&args[1..], &archive),
            Err(message) => {
                eprintln!("refused: {message}");
                ExitCode::FAILURE
            }
        };
    }
    if let [Some("check-run"), ..] = words.as_slice() {
        return match archive_directory() {
            Ok(archive) => check_run::run(&args[1..], &archive),
            Err(message) => {
                eprintln!("check-run: {message}");
                ExitCode::FAILURE
            }
        };
    }
    if let [Some("transaction-bytes"), ..] = words.as_slice() {
        return recheck_run::transaction_bytes(&args[1..]);
    }
    if let [Some("recheck-run"), ..] = words.as_slice() {
        return match archive_directory() {
            Ok(archive) => recheck_run::run(&args[1..], &archive),
            Err(message) => {
                eprintln!("recheck-run: {message}");
                ExitCode::FAILURE
            }
        };
    }
    let result = match words.as_slice() {
        [Some("example")] => example(),
        [Some("example"), Some("burn")] => example_burn(),
        [Some("format")] => format(),
        [Some("reference"), Some("encrypt"), _, _, _] => encrypt(path(2), path(3), path(4)),
        [Some("reference"), Some("decrypt"), _, _, _] => decrypt(path(2), path(3), path(4)),
        [Some("prove-example"), _, _] => prove_example(None, path(1), path(2)),
        [Some("prove-example"), Some("--randomness-file"), _, _, _] => {
            prove_example(Some(path(2)), path(3), path(4))
        }
        [Some("verify-proof"), _, _] => verify_proof(path(1), path(2)),
        [Some("policy-id"), _, _] => policy_id(path(1), path(2)),
        [Some("keygen"), _, _] if no_options(&args[1..]) => keygen(path(1), path(2)),
        [Some("prepare-hash"), _, _, _] if no_options(&args[1..]) => {
            prepare_hash(path(1), path(2), path(3))
        }
        [Some("encrypt-prove"), _, _, _, _, _, _, _] if no_options(&args[1..]) => {
            encrypt_prove(&production::EncryptProveFiles {
                recipient_key: path(1),
                message: path(2),
                salt_record: path(3),
                plaintext_hash: path(4),
                ciphertext: path(5),
                proof: path(6),
                public_inputs: path(7),
            })
        }
        [Some("decrypt"), _, _, _, _] if no_options(&args[1..]) => {
            open(path(1), path(2), path(3), path(4))
        }
        [Some("publish-policy"), ..] => archive_directory()
            .and_then(|archive| chain_commands::publish_policy(&args[1..], &archive)),
        [Some("mint"), ..] => {
            archive_directory().and_then(|archive| chain_commands::mint(&args[1..], &archive))
        }
        _ => {
            eprintln!(
                "{USAGE}\n       {}\n       {}\n       {}\n       {}\n       {}\n       {}\n{}\n{}",
                chain_commands::PUBLISH_USAGE,
                chain_commands::MINT_USAGE,
                verify_command::VERIFY_USAGE,
                check_run::CHECK_RUN_USAGE,
                recheck_run::RECHECK_USAGE,
                recheck_run::TRANSACTION_BYTES_USAGE,
                verify_command::VERIFY_STATUSES,
                chain_commands::SOURCE_NOTE
            );
            return ExitCode::FAILURE;
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("verifiable-encryption: {message}");
            ExitCode::FAILURE
        }
    }
}
