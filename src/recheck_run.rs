//! `recheck-run`: asks a public service, with no wallet and no key, whether the mint of a recorded run
//! is still there and confirmed.
//!
//! It reads the transaction bytes the service holds for the recorded identifier, by the rule of every
//! answer of the Koios source (a complete answer, one row), and asks the verifier's own lookup, over
//! that same source, for the recorded ciphertext narrowed to the recorded transaction and for the
//! ciphertext with the first byte of its body changed. It says `confirmed` and ends with 0, or says
//! `unconfirmed: REASON` and ends with 1. The reasons are: missing transaction, incomplete query,
//! insufficient depth, bytes differ, lookup unavailable, and changed-body mint found.

use crate::check_run::{bytes, changed_body, read_record, text};
use crate::command::{CIPHERTEXT_BYTES, POINT_BYTES};
use crate::policy;
use crate::verify_command::{checked_hash, ciphertext_digest};
use std::ffi::OsString;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;
use verifiable_encryption_chain::mint::attestation_name;
use verifiable_encryption_chain::network::Network;
use verifiable_encryption_history::lookup::{lookup_mint, Lookup};
use verifiable_encryption_koios::{Koios, Transport};
use verifiable_encryption_onchain_evaluation::script::{hex, unhex};

pub const RECHECK_USAGE: &str =
    "verifiable-encryption recheck-run [--koios-url URL] RECORD-DIRECTORY";
pub const TRANSACTION_BYTES_USAGE: &str =
    "verifiable-encryption transaction-bytes [--koios-url URL] TRANSACTION-ID";

/// The public preprod service, which answers without a key.
const PUBLIC_SERVICE: &str = "https://preprod.koios.rest/api/v1";

/// How long the service is given to answer one request.
const SERVICE_TIMEOUT: Duration = Duration::from_secs(30);

/// A reason for an unconfirmed result, with what the service or the record said.
struct Unconfirmed {
    reason: &'static str,
    detail: String,
}

fn unconfirmed(reason: &'static str, detail: impl Into<String>) -> Unconfirmed {
    Unconfirmed {
        reason,
        detail: detail.into(),
    }
}

/// An answer the service gave that was not whole is an incomplete query; any other failure to be
/// answered is a lookup that is unavailable.
fn failure(detail: String) -> Unconfirmed {
    const INCOMPLETE: [&str; 6] = [
        "partial",
        "page limit",
        "not whole JSON",
        "before its declared length",
        "larger than",
        "disagree",
    ];
    let reason = if INCOMPLETE.iter().any(|marker| detail.contains(marker)) {
        "incomplete query"
    } else {
        "lookup unavailable"
    };
    unconfirmed(reason, detail)
}

fn lookup_failure(lookup: Lookup) -> Unconfirmed {
    match lookup {
        Lookup::Unavailable(detail) | Lookup::Refused(detail) => failure(detail),
        other => unconfirmed("lookup unavailable", format!("{other:?}")),
    }
}

fn recheck(directory: &Path, url: &str, archive: &Path) -> Result<(), Unconfirmed> {
    let bad = |detail: String| unconfirmed("lookup unavailable", format!("the record: {detail}"));
    let record = read_record(directory).map_err(bad)?;
    let key = bytes(&record, &["key_holder_public_key"], Some(POINT_BYTES)).map_err(bad)?;
    let ciphertext = bytes(&record, &["ciphertext"], Some(CIPHERTEXT_BYTES)).map_err(bad)?;
    let hash =
        checked_hash(&bytes(&record, &["plaintext_hash"], Some(32)).map_err(bad)?).map_err(bad)?;
    let identifier: [u8; 32] = bytes(&record, &["transaction", "id"], Some(32))
        .map_err(bad)?
        .try_into()
        .expect("32 bytes");
    let recorded_bytes =
        bytes(&record, &["ledger_evidence", "transaction_bytes"], None).map_err(bad)?;
    let installed =
        policy::install_key(archive, &key).map_err(|refusal| bad(refusal.to_string()))?;
    if installed.policy_id != text(&record, &["policy_id"]).map_err(bad)? {
        return Err(bad(
            "the policy id is not the key holder's in this archive".to_string()
        ));
    }
    let policy: [u8; 28] = unhex(&installed.policy_id)
        .map_err(bad)?
        .try_into()
        .map_err(|_| bad("the policy id is not 28 bytes".to_string()))?;
    let (ephemeral, digest) = ciphertext_digest(&ciphertext).map_err(bad)?;
    let name = attestation_name(&ephemeral, &digest, &hash);
    let (changed_ephemeral, changed_digest) =
        ciphertext_digest(&changed_body(&ciphertext)).map_err(bad)?;
    let changed_name = attestation_name(&changed_ephemeral, &changed_digest, &hash);

    let source = Koios::new(
        Transport {
            base: url.to_string(),
            timeout: SERVICE_TIMEOUT,
        },
        Network::Preprod,
        url.to_string(),
    );
    match source.transaction_bytes(&identifier) {
        Err(detail) => return Err(failure(detail)),
        Ok(None) => {
            return Err(unconfirmed(
                "missing transaction",
                "the service has no such transaction",
            ))
        }
        Ok(Some(held)) if held != recorded_bytes => {
            return Err(unconfirmed(
                "bytes differ",
                format!("the service holds {}", hex(&held)),
            ))
        }
        Ok(Some(_)) => println!("transaction bytes: the service holds the recorded bytes"),
    }
    match lookup_mint(&source, &policy, &name, Some(&identifier)) {
        Lookup::Attested(found) => println!(
            "positive lookup: attested, {} blocks after the inclusion block at height {}",
            found.blocks_after, found.block.height
        ),
        Lookup::Pending(found) => {
            return Err(unconfirmed(
                "insufficient depth",
                format!("{} blocks follow the inclusion block", found.blocks_after),
            ))
        }
        Lookup::NotFound => {
            return Err(unconfirmed(
                "missing transaction",
                "no mint of the token under the policy",
            ))
        }
        other => return Err(lookup_failure(other)),
    }
    match lookup_mint(&source, &policy, &changed_name, None) {
        Lookup::NotFound => println!("changed-body lookup: not found"),
        Lookup::Attested(_) | Lookup::Pending(_) => {
            return Err(unconfirmed(
                "changed-body mint found",
                "the changed ciphertext has a mint",
            ))
        }
        other => return Err(lookup_failure(other)),
    }
    Ok(())
}

/// Runs `recheck-run`: `confirmed` and 0, or `unconfirmed: REASON` and 1.
pub fn run(arguments: &[OsString], archive: &Path) -> ExitCode {
    let (url, directory) = match arguments {
        [directory] => (PUBLIC_SERVICE.to_string(), directory),
        [flag, url, directory] if flag == "--koios-url" => match url.to_str() {
            Some(url) => (url.to_string(), directory),
            None => {
                eprintln!("--koios-url: not text");
                return ExitCode::from(2);
            }
        },
        _ => {
            eprintln!("usage: {RECHECK_USAGE}");
            return ExitCode::from(2);
        }
    };
    match recheck(Path::new(directory), &url, archive) {
        Ok(()) => {
            println!("confirmed");
            ExitCode::SUCCESS
        }
        Err(Unconfirmed { reason, detail }) => {
            println!("detail: {detail}");
            println!("unconfirmed: {reason}");
            ExitCode::FAILURE
        }
    }
}

/// Runs `transaction-bytes`: the bytes of a transaction as the service serves them, in hexadecimal,
/// by the rule of every answer of the Koios source. For the tool that records a run, which must take
/// the bytes of the mint from the same source the checks read them through.
pub fn transaction_bytes(arguments: &[OsString]) -> ExitCode {
    let (url, identifier) = match arguments {
        [identifier] => (PUBLIC_SERVICE.to_string(), identifier),
        [flag, url, identifier] if flag == "--koios-url" => match url.to_str() {
            Some(url) => (url.to_string(), identifier),
            None => {
                eprintln!("--koios-url: not text");
                return ExitCode::from(2);
            }
        },
        _ => {
            eprintln!("usage: {TRANSACTION_BYTES_USAGE}");
            return ExitCode::from(2);
        }
    };
    let Some(identifier) = identifier
        .to_str()
        .and_then(|text| unhex(text).ok())
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
    else {
        eprintln!("the transaction identifier is not 64 hexadecimal digits");
        return ExitCode::from(2);
    };
    let source = Koios::new(
        Transport {
            base: url.clone(),
            timeout: SERVICE_TIMEOUT,
        },
        Network::Preprod,
        url,
    );
    match source.transaction_bytes(&identifier) {
        Ok(Some(bytes)) => {
            println!("{}", hex(&bytes));
            ExitCode::SUCCESS
        }
        Ok(None) => {
            eprintln!("the service has no such transaction");
            ExitCode::FAILURE
        }
        Err(reason) => {
            eprintln!("{reason}");
            ExitCode::FAILURE
        }
    }
}
