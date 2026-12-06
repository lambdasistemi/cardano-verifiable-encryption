//! `verify`: has the recipient's policy minted the token that a ciphertext and a plaintext hash name?
//!
//! The command derives the policy id from the recipient's key and the token name from the ciphertext
//! and the hash, asks a history source of the stated network, and prints one result with its own first
//! word and its own exit status:
//!
//! | result | first word | status |
//! |---|---|---|
//! | the mint stands with at least three blocks after its block | `attested` | 0 |
//! | the inputs were refused | `refused` | 1 |
//! | the mint stands with fewer blocks after it | `pending` | 2 |
//! | a complete search matched no mint | `not` (`not found`) | 3 |
//! | the source gave no complete answer | `unavailable` | 4 |

use crate::chain_commands::Arguments;
use crate::command::{CIPHERTEXT_BYTES, POINT_BYTES};
use crate::files::read;
use crate::policy;
use crate::proving::DEVELOPMENT_KEYS_NOTICE;
use std::ffi::OsString;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;
use verifiable_encryption_chain::mint::attestation_name;
use verifiable_encryption_chain::network::Network;
use verifiable_encryption_circuit::words::field_from_word;
use verifiable_encryption_history::lookup::{
    lookup_mint, Found, HistorySource, LocalIndex, Lookup,
};
use verifiable_encryption_history::CONFIRMATION_BLOCKS;
use verifiable_encryption_koios::{Koios, Transport};
use verifiable_encryption_onchain_evaluation::script::{hex, unhex};
use verifiable_encryption_production::encryption::{body_digest, decode_point};

pub const VERIFY_USAGE: &str = "verifiable-encryption verify --network NETWORK --recipient-key RECIPIENT-KEY-FILE --ciphertext CIPHERTEXT-FILE --plaintext-hash PLAINTEXT-HASH-FILE (--history-socket SOCKET | --koios-url URL) [--policy-id POLICY-ID] [--transaction TRANSACTION-ID]";

/// Said with the usage: how the command ends.
pub const VERIFY_STATUSES: &str =
    "verify ends with 0 attested, 1 refused, 2 pending, 3 not found, 4 unavailable";

const ATTESTED: u8 = 0;
const REFUSED: u8 = 1;
const PENDING: u8 = 2;
const NOT_FOUND: u8 = 3;
const UNAVAILABLE: u8 = 4;

/// How long the local index and a service are each given to answer one request.
const INDEX_TIMEOUT: Duration = Duration::from_secs(10);
const SERVICE_TIMEOUT: Duration = Duration::from_secs(30);

/// The most bytes read from a plaintext hash file.
const HASH_BYTES: usize = 32;

/// What a ciphertext and a hash name: the token under the policy of the key.
struct Question {
    key: Vec<u8>,
    policy_id: [u8; 28],
    name: Vec<u8>,
    transaction: Option<[u8; 32]>,
}

/// The ephemeral point and the digest of the body of a ciphertext file, after the checks that the
/// verifier makes of it: its length, a point of the subgroup, and five words below the modulus.
pub(crate) fn ciphertext_digest(ciphertext: &[u8]) -> Result<([u8; 64], [u8; 32]), String> {
    if ciphertext.len() != CIPHERTEXT_BYTES {
        return Err(format!(
            "ciphertext: {} bytes where a ciphertext has {CIPHERTEXT_BYTES}",
            ciphertext.len()
        ));
    }
    let (ephemeral, body) = ciphertext.split_at(POINT_BYTES);
    decode_point(ephemeral)
        .map(drop)
        .map_err(|error| format!("ciphertext: ephemeral point: {error:?}"))?;
    let mut words = [[0u8; 32]; 5];
    for (index, (word, bytes)) in words.iter_mut().zip(body.chunks_exact(32)).enumerate() {
        word.copy_from_slice(bytes);
        if field_from_word(word).is_none() {
            return Err(format!(
                "ciphertext: body word {index} is not below the field modulus"
            ));
        }
    }
    let digest = body_digest(&words).ok_or("ciphertext: the body is not made of field elements")?;
    Ok((ephemeral.try_into().expect("64 bytes of a point"), digest))
}

/// A plaintext hash after the verifier's checks: 32 bytes, below the field modulus.
pub(crate) fn checked_hash(hash: &[u8]) -> Result<[u8; HASH_BYTES], String> {
    let hash: [u8; HASH_BYTES] = hash.try_into().map_err(|_| {
        format!(
            "plaintext hash: {} bytes where a hash has {HASH_BYTES}",
            hash.len()
        )
    })?;
    if field_from_word(&hash).is_none() {
        return Err("plaintext hash: the word is at or above the field modulus".to_string());
    }
    Ok(hash)
}

fn question(arguments: &Arguments, archive: &Path) -> Result<Question, String> {
    let key = read(
        &arguments.path("--recipient-key", VERIFY_USAGE)?,
        POINT_BYTES,
    )?;
    let installed = policy::install_key(archive, &key).map_err(|refusal| refusal.to_string())?;
    if let Some(given) = arguments.get("--policy-id") {
        let given = given.to_str().ok_or("--policy-id: not text")?;
        if !given.eq_ignore_ascii_case(&installed.policy_id) {
            return Err(format!(
                "policy id {given} is not the policy id {} of the recipient key",
                installed.policy_id
            ));
        }
    }
    let ciphertext = read(
        &arguments.path("--ciphertext", VERIFY_USAGE)?,
        CIPHERTEXT_BYTES,
    )?;
    let (ephemeral, digest) = ciphertext_digest(&ciphertext)?;
    let hash = read(
        &arguments.path("--plaintext-hash", VERIFY_USAGE)?,
        HASH_BYTES,
    )?;
    let hash = checked_hash(&hash)?;
    let transaction = match arguments.get("--transaction") {
        None => None,
        Some(text) => {
            let text = text.to_str().ok_or("transaction: not text")?;
            Some(
                unhex(text)
                    .ok()
                    .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                    .ok_or_else(|| format!("transaction: {text} is not 64 hexadecimal digits"))?,
            )
        }
    };
    Ok(Question {
        key,
        policy_id: unhex(&installed.policy_id)?
            .try_into()
            .map_err(|_| "the policy id is not 28 bytes".to_string())?,
        name: attestation_name(&ephemeral, &digest, &hash),
        transaction,
    })
}

/// The history source of the stated network: the index that follows a node of its magic, or a Koios
/// service whose genesis names it. Exactly one is named.
fn source(arguments: &Arguments, network: Network) -> Result<Box<dyn HistorySource>, String> {
    match (
        arguments.get("--history-socket"),
        arguments.get("--koios-url"),
    ) {
        (Some(_), Some(_)) => {
            Err("name one history source, --history-socket or --koios-url, not both".to_string())
        }
        (None, None) => {
            Err("the history source is named by --history-socket or --koios-url".to_string())
        }
        (Some(socket), None) => Ok(Box::new(LocalIndex {
            socket: socket.into(),
            network_magic: network.magic(),
            timeout: INDEX_TIMEOUT,
        })),
        (None, Some(url)) => {
            let url = url.to_str().ok_or("--koios-url: not text")?.to_string();
            Ok(Box::new(Koios::new(
                Transport {
                    base: url.clone(),
                    timeout: SERVICE_TIMEOUT,
                },
                network,
                url,
            )))
        }
    }
}

fn describe_block(hash: &str, height: u64, slot: u64) -> String {
    format!("{hash} (height {height}, slot {slot})")
}

/// What an attested or a pending result says of the mint it found.
fn print_found(word: &str, question: &Question, found: &Found, details: &Details) {
    println!("{word} for key {}", hex(&question.key));
    println!("transaction: {}", hex(&found.tx_id));
    println!(
        "inclusion block: {}",
        describe_block(&found.block.hash, found.block.height, found.block.slot)
    );
    println!("blocks after the inclusion block: {}", found.blocks_after);
    println!(
        "tip: {}",
        describe_block(&found.tip.hash, found.tip.height, found.tip.slot)
    );
    details.print(question);
    println!("warning: {DEVELOPMENT_KEYS_NOTICE}, even for a confirmed mint");
}

/// What every result says of how it was asked.
struct Details {
    source: String,
    network: &'static str,
}

impl Details {
    fn print(&self, question: &Question) {
        println!("source: {}", self.source);
        println!("network: {}", self.network);
        println!(
            "confirmation rule: at least {CONFIRMATION_BLOCKS} blocks after the inclusion block"
        );
        println!("policy id: {}", hex(&question.policy_id));
        println!("token name: {}", hex(&question.name));
    }
}

fn refuse(message: &str) -> ExitCode {
    eprintln!("refused: {message}");
    ExitCode::from(REFUSED)
}

/// Runs `verify` and ends with the status of its result.
pub fn run(arguments: &[OsString], archive: &Path) -> ExitCode {
    let prepared = (|| {
        let arguments = Arguments::options(
            arguments,
            &[
                "--network",
                "--recipient-key",
                "--ciphertext",
                "--plaintext-hash",
                "--history-socket",
                "--koios-url",
                "--policy-id",
                "--transaction",
            ],
            VERIFY_USAGE,
        )?;
        let network = Network::parse(&arguments.text("--network", VERIFY_USAGE)?)?;
        let source = source(&arguments, network)?;
        let question = question(&arguments, archive)?;
        Ok::<_, String>((network, source, question))
    })();
    let (network, source, question) = match prepared {
        Ok(prepared) => prepared,
        Err(message) => return refuse(&message),
    };
    let details = Details {
        source: source.describe(),
        network: network.name(),
    };
    match lookup_mint(
        &*source,
        &question.policy_id,
        &question.name,
        question.transaction.as_ref(),
    ) {
        Lookup::Attested(found) => {
            print_found("attested", &question, &found, &details);
            ExitCode::from(ATTESTED)
        }
        Lookup::Pending(found) => {
            print_found("pending", &question, &found, &details);
            ExitCode::from(PENDING)
        }
        Lookup::NotFound => {
            println!("not found: a complete search matched no mint of the token under the policy");
            details.print(&question);
            ExitCode::from(NOT_FOUND)
        }
        Lookup::Unavailable(reason) => {
            println!("unavailable: {reason}");
            details.print(&question);
            ExitCode::from(UNAVAILABLE)
        }
        Lookup::Refused(reason) => refuse(&format!(
            "{reason} (the network stated is {})",
            network.name()
        )),
    }
}
