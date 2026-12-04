//! `development-setup`: the two phases, the manifest and the check.
//!
//! ```text
//! development-setup phase1 SETTINGS OUTPUT-DIRECTORY
//! development-setup phase2 SETTINGS MANIFEST PHASE1-FILE OUTPUT-DIRECTORY
//! development-setup manifest SETTINGS PHASE1-FILE KEYS-DIRECTORY
//! development-setup check MANIFEST PHASE1-FILE KEYS-DIRECTORY
//! development-setup constraints
//! ```

use std::path::Path;
use verifiable_encryption_circuit::proof::DEVELOPMENT_KEYS_NOTICE;
use verifiable_encryption_setup::keys::{
    proving_key_bytes, read_proving_key, verification_key_bytes, Manifest, PROVING_KEY_PATH,
    VERIFICATION_KEY_PATH,
};
use verifiable_encryption_setup::phase1::{generate, Phase1};
use verifiable_encryption_setup::phase2::{check_keys, compute_keys, delta, released_system};
use verifiable_encryption_setup::settings::Settings;
use verifiable_encryption_setup::sha256_hex;

fn read(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("{path}: {e}"))
}

fn write(directory: &str, name: &str, bytes: &[u8]) -> Result<(), String> {
    let path = Path::new(directory).join(name);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    std::fs::write(&path, bytes).map_err(|e| format!("{}: {e}", path.display()))
}

fn settings(path: &str) -> Result<Settings, String> {
    let settings = Settings::parse(&String::from_utf8(read(path)?).map_err(|e| e.to_string())?)?;
    require_notice(settings.get("notice")?, path)?;
    Ok(settings)
}

/// Every command that reads the settings, the manifest or the keys prints one fixed sentence; a
/// file that carries another is refused rather than echoed.
fn require_notice(found: &str, path: &str) -> Result<(), String> {
    if found == DEVELOPMENT_KEYS_NOTICE {
        Ok(())
    } else {
        Err(format!(
            "refused: the notice of {path} is \"{found}\", not \"{DEVELOPMENT_KEYS_NOTICE}\""
        ))
    }
}

fn manifest(path: &str) -> Result<Manifest, String> {
    let manifest = Manifest::parse(&String::from_utf8(read(path)?).map_err(|e| e.to_string())?)?;
    require_notice(&manifest.notice, path)?;
    Ok(manifest)
}

fn run(arguments: &[String]) -> Result<(), String> {
    let argument = |i: usize| -> Result<&str, String> {
        arguments
            .get(i)
            .map(String::as_str)
            .ok_or("missing argument".to_string())
    };
    match argument(0)? {
        "phase1" => {
            let settings = settings(argument(1)?)?;
            let phase1 = generate(&settings)?;
            let checks = phase1.check()?;
            let bytes = phase1.to_bytes();
            let mut transcript = format!(
                "phase 1 transcript\nnotice: {}\nseed: {}\nsupported degree: 2^{}\nrandomness: {}\n",
                DEVELOPMENT_KEYS_NOTICE,
                settings.get("phase1-seed")?,
                phase1.degree_log2,
                settings.get("randomness")?
            );
            for line in &checks {
                transcript.push_str(&format!("check: {line}\n"));
            }
            transcript.push_str(&format!("phase1-checksum {}\n", sha256_hex(&bytes)));
            write(argument(2)?, "phase1.bin", &bytes)?;
            write(argument(2)?, "transcript-phase1.txt", transcript.as_bytes())?;
            println!("{transcript}");
            Ok(())
        }
        "phase2" => {
            let settings = settings(argument(1)?)?;
            let manifest = manifest(argument(2)?)?;
            let phase1_bytes = read(argument(3)?)?;
            let checksum = sha256_hex(&phase1_bytes);
            if checksum != manifest.phase1_checksum {
                return Err(format!(
                    "refused: the phase 1 file has checksum {checksum}, the manifest says {}",
                    manifest.phase1_checksum
                ));
            }
            let phase1 = Phase1::from_bytes(&phase1_bytes)?;
            phase1.check()?;
            let system = released_system()?;
            if system.identity != manifest.constraint_system {
                return Err(format!(
                    "refused: the released constraint system is {}, the manifest says {}",
                    system.identity, manifest.constraint_system
                ));
            }
            let label = settings.get("phase2-label")?;
            let keys = compute_keys(&phase1, &system, delta(label, &checksum, &system.identity))?;
            let checks = check_keys(&phase1, &system, &keys)?;
            let proving = proving_key_bytes(&keys);
            let verification = verification_key_bytes(&keys.vk);
            let mut transcript = format!(
                "phase 2 transcript\nnotice: {}\nlabel: {label}\nconsumed phase 1 file, checksum {checksum} (equals the manifest)\nconstraint system {} with {} constraints and {} public inputs\n",
                DEVELOPMENT_KEYS_NOTICE,
                system.identity,
                system.matrices.num_constraints,
                system.matrices.num_instance_variables - 1
            );
            for line in &checks {
                transcript.push_str(&format!("check: {line}\n"));
            }
            transcript.push_str(&format!(
                "proving-key {PROVING_KEY_PATH} {}\nverification-key {VERIFICATION_KEY_PATH} {}\n",
                sha256_hex(&proving),
                sha256_hex(&verification)
            ));
            write(argument(4)?, PROVING_KEY_PATH, &proving)?;
            write(argument(4)?, VERIFICATION_KEY_PATH, &verification)?;
            write(argument(4)?, "transcript-phase2.txt", transcript.as_bytes())?;
            println!("{transcript}");
            Ok(())
        }
        "manifest" => {
            settings(argument(1)?)?;
            let phase1_bytes = read(argument(2)?)?;
            let directory = argument(3)?;
            let system = released_system()?;
            let manifest = Manifest::build(
                DEVELOPMENT_KEYS_NOTICE,
                &sha256_hex(&phase1_bytes),
                &system.identity,
                &read(&format!("{directory}/{PROVING_KEY_PATH}"))?,
                &read(&format!("{directory}/{VERIFICATION_KEY_PATH}"))?,
            );
            print!("{}", manifest.to_text());
            Ok(())
        }
        "check" => {
            let manifest = manifest(argument(1)?)?;
            let directory = argument(3)?;
            let system = released_system()?;
            let phase1_bytes = read(argument(2)?)?;
            println!("notice: {DEVELOPMENT_KEYS_NOTICE}");
            let proving = read(&format!("{directory}/{}", manifest.proving_key.0))?;
            let verification = read(&format!("{directory}/{}", manifest.verification_key.0))?;
            let mut failures = Vec::new();
            let mut compare = |what: &str, found: String, expected: &str| {
                if found != expected {
                    failures.push(format!(
                        "{what}: found {found}, the manifest says {expected}"
                    ));
                }
            };
            compare(
                "phase 1 file",
                sha256_hex(&phase1_bytes),
                &manifest.phase1_checksum,
            );
            compare(
                "constraint system",
                system.identity.clone(),
                &manifest.constraint_system,
            );
            compare("proving key", sha256_hex(&proving), &manifest.proving_key.1);
            compare(
                "verification key",
                sha256_hex(&verification),
                &manifest.verification_key.1,
            );
            if !failures.is_empty() {
                return Err(failures.join("\n"));
            }
            let keys = read_proving_key(&proving)?;
            let phase1 = Phase1::from_bytes(&phase1_bytes)?;
            for line in check_keys(&phase1, &system, &keys)? {
                println!("check: {line}");
            }
            println!(
                "constraints: {} ({} public inputs, {} private variables)",
                system.matrices.num_constraints,
                system.matrices.num_instance_variables - 1,
                system.matrices.num_witness_variables
            );
            println!("the checksums of the phase 1 file, the constraint system and both keys equal the manifest");
            Ok(())
        }
        "constraints" => {
            let system = released_system()?;
            println!(
                "constraints {} public-inputs {} private-variables {} identity {}",
                system.matrices.num_constraints,
                system.matrices.num_instance_variables - 1,
                system.matrices.num_witness_variables,
                system.identity
            );
            Ok(())
        }
        other => Err(format!("no command {other}")),
    }
}

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let Err(message) = run(&arguments) {
        eprintln!("development-setup: {message}");
        std::process::exit(1);
    }
}
