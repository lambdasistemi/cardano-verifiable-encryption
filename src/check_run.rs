//! `check-run`: replays the record of a run of the walkthrough with no network.
//!
//! The record names a ciphertext, a plaintext hash, a key holder's public key, the bytes of the mint
//! transaction and the answers of the public service that the verifier read. The command recomputes
//! what can be recomputed (the digest of the body, the name of the token, the policy id, the
//! identity of the transaction and what it mints) and asks the verifier's own lookup, the code that
//! `verify` runs, over a transport that serves the recorded answers and nothing else: a request
//! without a recorded answer is a lookup that is unavailable. The record holds two sessions, each
//! beginning with the question of the service for its genesis: the lookup of the ciphertext, and the
//! lookup of the ciphertext with the first byte of its body changed, which must find no mint. Each
//! session is replayed through a source of its own, answered in the order it was recorded; an answer
//! that the replay did not ask for, a request with no answer left and two different answers to one
//! request are each a refusal. One line a check; the
//! last line is `pass`, and any failure ends the command with a status of 1 before it.

use crate::command::{CIPHERTEXT_BYTES, POINT_BYTES};
use crate::files::read_text;
use crate::policy;
use crate::verify_command::{checked_hash, ciphertext_digest};
use serde_json::Value;
use std::cell::RefCell;
use std::ffi::OsString;
use std::path::Path;
use std::process::ExitCode;
use verifiable_encryption_chain::inspect::inspect;
use verifiable_encryption_chain::mint::attestation_name;
use verifiable_encryption_chain::network::Network;
use verifiable_encryption_history::lookup::{lookup_mint, Lookup};
use verifiable_encryption_koios::{Http, HttpError, Koios};
use verifiable_encryption_onchain_evaluation::script::{hex, unhex};

pub const CHECK_RUN_USAGE: &str = "verifiable-encryption check-run RECORD-DIRECTORY";

/// The most bytes read from a record: the transaction and a few hundred recorded answers.
const MAXIMUM_RECORD_BYTES: usize = 8 << 20;

/// The record formats this command reads.
const RECORD_FORMAT: u64 = 1;

/// One recorded answer: the method, the path, the body, the response text.
type Answer = (String, String, Option<String>, String);

/// The answers of one session, served back to the verifier's lookup. A request is answered by the
/// first recorded answer of exactly that method, path and body that was not served yet, and by
/// nothing else.
struct Recorded {
    answers: Vec<Answer>,
    served: RefCell<Vec<bool>>,
}

impl Recorded {
    fn new(answers: Vec<Answer>) -> Result<Recorded, String> {
        for (index, (method, path, body, response)) in answers.iter().enumerate() {
            if answers[..index]
                .iter()
                .any(|(m, p, b, r)| m == method && p == path && b == body && r != response)
            {
                return Err(format!(
                    "two different answers are recorded to one request, {method} {path}"
                ));
            }
        }
        let served = RefCell::new(vec![false; answers.len()]);
        Ok(Recorded { answers, served })
    }

    fn answer(&self, method: &str, path: &str, body: Option<&str>) -> Result<String, HttpError> {
        let mut served = self.served.borrow_mut();
        let found = self
            .answers
            .iter()
            .enumerate()
            .find(|(index, (m, p, b, _))| {
                !served[*index] && m == method && p == path && b.as_deref() == body
            });
        match found {
            Some((index, (_, _, _, response))) => {
                served[index] = true;
                Ok(response.clone())
            }
            None => Err(HttpError(format!(
                "no recorded answer left for {method} {path}"
            ))),
        }
    }

    /// The recorded answers the replay never asked for.
    fn unserved(&self) -> Vec<String> {
        let served = self.served.borrow();
        self.answers
            .iter()
            .zip(served.iter())
            .filter(|(_, served)| !**served)
            .map(|((method, path, _, _), _)| format!("{method} {path}"))
            .collect()
    }
}

impl Http for Recorded {
    fn get(&self, path: &str) -> Result<String, HttpError> {
        self.answer("GET", path, None)
    }

    fn post(&self, path: &str, body: &str) -> Result<String, HttpError> {
        self.answer("POST", path, Some(body))
    }
}

pub(crate) fn field<'a>(record: &'a Value, path: &[&str]) -> Result<&'a Value, String> {
    let mut at = record;
    for name in path {
        at = at
            .get(name)
            .ok_or_else(|| format!("the record has no {}", path.join(".")))?;
    }
    Ok(at)
}

pub(crate) fn text<'a>(record: &'a Value, path: &[&str]) -> Result<&'a str, String> {
    field(record, path)?
        .as_str()
        .ok_or_else(|| format!("{} is not text", path.join(".")))
}

pub(crate) fn number(record: &Value, path: &[&str]) -> Result<u64, String> {
    field(record, path)?
        .as_u64()
        .ok_or_else(|| format!("{} is not a number", path.join(".")))
}

pub(crate) fn bytes(
    record: &Value,
    path: &[&str],
    length: Option<usize>,
) -> Result<Vec<u8>, String> {
    let decoded =
        unhex(text(record, path)?).map_err(|_| format!("{} is not hexadecimal", path.join(".")))?;
    match length {
        Some(wanted) if decoded.len() != wanted => Err(format!(
            "{} is {} bytes where {wanted} are expected",
            path.join("."),
            decoded.len()
        )),
        _ => Ok(decoded),
    }
}

/// The recorded answers, in sessions: a session begins with each question for the genesis.
fn recorded_sessions(record: &Value) -> Result<Vec<Vec<Answer>>, String> {
    let entries = field(record, &["ledger_evidence", "answers"])?
        .as_array()
        .ok_or("ledger_evidence.answers is not a list")?;
    let mut sessions: Vec<Vec<Answer>> = Vec::new();
    for entry in entries {
        let one = |name: &str| {
            field(entry, &["request", name]).map(|value| value.as_str().map(str::to_string))
        };
        let answer: Answer = (
            one("method")?.ok_or("an answer has no method")?,
            one("path")?.ok_or("an answer has no path")?,
            match field(entry, &["request", "body"])? {
                Value::Null => None,
                Value::String(body) => Some(body.clone()),
                _ => return Err("a recorded request body is neither null nor text".to_string()),
            },
            text(entry, &["response"])?.to_string(),
        );
        if answer.0 == "GET" && answer.1 == "/genesis" {
            sessions.push(Vec::new());
        }
        sessions
            .last_mut()
            .ok_or("the first recorded answer is not the genesis of a lookup")?
            .push(answer);
    }
    Ok(sessions)
}

/// The lookup of one session, through a source of its own, and the refusal of an answer left unused.
fn replay_session(
    label: &str,
    answers: Vec<Answer>,
    network: Network,
    policy: &[u8; 28],
    name: &[u8],
) -> Result<Lookup, String> {
    let source = Koios::new(
        Recorded::new(answers).map_err(|error| format!("{label}: {error}"))?,
        network,
        "the recorded answers".to_string(),
    );
    let lookup = lookup_mint(&source, policy, name, None);
    let unserved = source.into_http().unserved();
    if unserved.is_empty() {
        Ok(lookup)
    } else {
        Err(format!(
            "{label}: the record holds answers the replay did not ask for: {}",
            unserved.join(", ")
        ))
    }
}

/// One line for a check that held.
fn said(label: &str, what: String) {
    println!("{label}: {what}");
}

/// The record of a directory, when it is a record of a format this program reads.
pub(crate) fn read_record(directory: &Path) -> Result<Value, String> {
    let record: Value = serde_json::from_str(&read_text(
        &directory.join("record.json"),
        MAXIMUM_RECORD_BYTES,
    )?)
    .map_err(|error| format!("record.json: {error}"))?;
    if number(&record, &["format"])? != RECORD_FORMAT {
        return Err(format!("record.json: the format is not {RECORD_FORMAT}"));
    }
    Ok(record)
}

/// The ciphertext with the first byte of its body changed to 00, or to 01 when it is 00 already:
/// every word stays below the modulus whatever the others are.
pub(crate) fn changed_body(ciphertext: &[u8]) -> Vec<u8> {
    let mut changed = ciphertext.to_vec();
    changed[POINT_BYTES] = u8::from(changed[POINT_BYTES] == 0);
    changed
}

fn replay(directory: &Path, archive: &Path) -> Result<(), String> {
    let record = read_record(directory)?;
    let network = Network::parse(text(&record, &["network"])?)?;
    if network != Network::Preprod {
        return Err("the record is not of preprod".to_string());
    }
    let key = bytes(&record, &["key_holder_public_key"], Some(POINT_BYTES))?;
    let ciphertext = bytes(&record, &["ciphertext"], Some(CIPHERTEXT_BYTES))?;
    let hash = checked_hash(&bytes(&record, &["plaintext_hash"], Some(32))?)?;

    let (ephemeral, digest) = ciphertext_digest(&ciphertext)?;
    said("body digest", hex(&digest));
    let name = attestation_name(&ephemeral, &digest, &hash);
    let recorded_name = text(&record, &["token", "name"])?;
    if hex(&name) != recorded_name {
        return Err(format!(
            "token name: the record says {recorded_name}, the ciphertext and the plaintext hash give {}",
            hex(&name)
        ));
    }
    said("token name", hex(&name));

    let installed = policy::install_key(archive, &key).map_err(|refusal| refusal.to_string())?;
    let recorded_policy = text(&record, &["policy_id"])?;
    if installed.policy_id != recorded_policy {
        return Err(format!(
            "policy id: the record says {recorded_policy}, the key holder's key gives {} in this archive",
            installed.policy_id
        ));
    }
    said("policy id", installed.policy_id.clone());
    let policy: [u8; 28] = unhex(&installed.policy_id)?
        .try_into()
        .map_err(|_| "policy id: not 28 bytes".to_string())?;

    let public_inputs = bytes(&record, &["public_inputs"], Some(192))?;
    if public_inputs != [key.as_slice(), &ephemeral, &digest, &hash].concat() {
        return Err("public inputs: they are not the key, the ephemeral point, the body digest and the plaintext hash of the record".to_string());
    }
    said(
        "public inputs",
        "the key, the ephemeral point, the digest and the hash".to_string(),
    );
    let applied = unhex(&installed.script)?;
    if number(&record, &["script_size"])? != applied.len() as u64 {
        return Err(format!(
            "script size: the record says {}, the applied policy has {} bytes",
            number(&record, &["script_size"])?,
            applied.len()
        ));
    }
    said("script size", format!("{} bytes", applied.len()));

    let transaction = bytes(&record, &["ledger_evidence", "transaction_bytes"], None)?;
    let inspected = inspect(&transaction).map_err(|error| format!("transaction bytes: {error}"))?;
    let recorded_id = text(&record, &["transaction", "id"])?;
    if hex(&inspected.id) != recorded_id {
        return Err(format!(
            "transaction bytes: they hash to {} and the record says {recorded_id}",
            hex(&inspected.id)
        ));
    }
    if !inspected.valid {
        return Err("transaction bytes: the transaction is marked invalid".to_string());
    }
    if number(&record, &["transaction", "size"])? != transaction.len() as u64
        || number(&record, &["transaction", "fee"])? != inspected.fee
    {
        return Err(
            "transaction bytes: their size or fee is not the one the record says".to_string(),
        );
    }
    said(
        "transaction bytes",
        format!(
            "{} bytes, identity {}, marked valid, fee {} lovelace",
            transaction.len(),
            hex(&inspected.id),
            inspected.fee
        ),
    );
    let quantity = i64::try_from(number(&record, &["token", "quantity"])?)
        .map_err(|_| "mint entries: the recorded quantity is too large".to_string())?;
    if quantity != 1 || inspected.mint != [(policy, name.clone(), quantity)] {
        return Err("mint entries: the transaction does not mint exactly one token of the recorded name under the policy, and the record says quantity one".to_string());
    }
    said(
        "mint entries",
        "one token of that name under that policy, and nothing else".to_string(),
    );
    let (reference_id, reference_index) = text(&record, &["reference_output"])?
        .split_once('#')
        .ok_or("reference output: not TRANSACTION-ID#INDEX")?;
    let reference_index: u64 = reference_index
        .parse()
        .map_err(|_| "reference output: the index is not a number".to_string())?;
    let reference_id: [u8; 32] = unhex(reference_id)?
        .try_into()
        .map_err(|_| "reference output: not 32 bytes".to_string())?;
    if !inspected
        .reference_inputs
        .contains(&(reference_id, reference_index))
    {
        return Err(
            "reference output: the transaction does not read the output the record names"
                .to_string(),
        );
    }
    let units = (
        number(&record, &["transaction", "execution_units", "memory"])?,
        number(&record, &["transaction", "execution_units", "steps"])?,
    );
    if inspected.units != [units] {
        return Err(
            "execution units: the transaction does not declare the units the record says"
                .to_string(),
        );
    }
    said(
        "recorded figures",
        "the reference output and the execution units are the transaction's".to_string(),
    );

    let sessions = recorded_sessions(&record)?;
    let [positive, negative] = <[Vec<Answer>; 2]>::try_from(sessions)
        .map_err(|sessions| format!("the record holds {} lookups, not two", sessions.len()))?;
    match replay_session("positive lookup", positive, network, &policy, &name)? {
        Lookup::Attested(found) => {
            let block = field(&record, &["inclusion_block"])?;
            if hex(&found.tx_id) != recorded_id
                || Some(found.block.hash.as_str()) != block["hash"].as_str()
                || Some(found.block.height) != block["height"].as_u64()
                || Some(found.block.slot) != block["slot"].as_u64()
                || found.blocks_after != number(&record, &["confirmation_blocks"])?
            {
                return Err("positive lookup: the answers name another transaction, block or depth than the record".to_string());
            }
            said(
                "confirmation",
                format!(
                    "{} blocks follow the inclusion block, linked to it, and the rule asks for at least {}",
                    found.blocks_after,
                    verifiable_encryption_history::CONFIRMATION_BLOCKS
                ),
            );
            said(
                "positive lookup",
                format!(
                    "attested, transaction {}, block height {}",
                    hex(&found.tx_id),
                    found.block.height
                ),
            );
        }
        other => return Err(format!("positive lookup: {other:?}")),
    }

    // The same lookup for the ciphertext with the first byte of its body changed.
    let (changed_ephemeral, changed_digest) = ciphertext_digest(&changed_body(&ciphertext))?;
    let changed_name = attestation_name(&changed_ephemeral, &changed_digest, &hash);
    match replay_session(
        "changed-body lookup",
        negative,
        network,
        &policy,
        &changed_name,
    )? {
        Lookup::NotFound => said("changed-body lookup", "not found".to_string()),
        other => return Err(format!("changed-body lookup: {other:?}")),
    }
    Ok(())
}

/// Runs `check-run` and ends with 0 after printing `pass`, or with 1 and the reason.
pub fn run(arguments: &[OsString], archive: &Path) -> ExitCode {
    let [directory] = arguments else {
        eprintln!("usage: {CHECK_RUN_USAGE}");
        return ExitCode::FAILURE;
    };
    match replay(Path::new(directory), archive) {
        Ok(()) => {
            println!("pass");
            ExitCode::SUCCESS
        }
        Err(reason) => {
            eprintln!("check-run: {reason}");
            ExitCode::FAILURE
        }
    }
}
