//! `publish-policy` and `mint`: what each does with the sender's files, and what it says.
//!
//! Both write a transaction as a text envelope that `cardano-cli` reads, unsigned unless a key file is
//! named, and a key file is accepted only for a test network. The outputs the transaction spends, the
//! output that holds the policy and the protocol parameters are asked of a node of the stated network:
//! the command calls the pinned `cardano-cli` over the node's socket with the magic of that network, and
//! a node of another magic refuses. A file the caller made carries no network and is not read.
//!
//! Nothing is written, and a mint says nothing of what it will mint, before every check has passed:
//! the key, the policy, the reference output, the funding, the proof and the policy's own run of it.

use crate::command::POINT_BYTES;
use crate::files::{read, read_text, write};
use crate::policy;
use crate::proving::DEVELOPMENT_KEYS_NOTICE;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use verifiable_encryption_chain::build::spendable;
use verifiable_encryption_chain::documents::{transaction_envelope, Reference};
use verifiable_encryption_chain::mint::{
    build_mint, check_reference_output, statement, Mint, PUBLIC_INPUT_BYTES,
};
use verifiable_encryption_chain::network::Network;
use verifiable_encryption_chain::publication::{build_publication, Publication};
use verifiable_encryption_chain::signing;
use verifiable_encryption_chain::source::{CardanoCli, Source};
use verifiable_encryption_koios::{Koios, Transport};
use verifiable_encryption_onchain_evaluation::script::{hex, unhex};
use verifiable_encryption_onchain_evaluation::transaction::Script;

/// The usage line of each command.
pub const PUBLISH_USAGE: &str = "verifiable-encryption publish-policy --network NETWORK --recipient-key RECIPIENT-KEY-FILE (--node-socket SOCKET [--cardano-cli PROGRAM] | --koios-url URL) --funding TRANSACTION-ID#INDEX [--signing-key SIGNING-KEY-FILE] TRANSACTION-FILE";
pub const MINT_USAGE: &str = "verifiable-encryption mint --network NETWORK --recipient-key RECIPIENT-KEY-FILE --public-inputs PUBLIC-INPUTS-FILE --proof PROOF-FILE --reference-output TRANSACTION-ID#INDEX (--node-socket SOCKET [--cardano-cli PROGRAM] | --koios-url URL) --funding TRANSACTION-ID#INDEX [--collateral TRANSACTION-ID#INDEX] [--policy-id POLICY-ID] [--signing-key SIGNING-KEY-FILE] TRANSACTION-FILE";

/// Said with the usage: where the commands read the chain.
pub const SOURCE_NOTE: &str = "publish-policy and mint need a source of the stated network: a node, asked through the pinned cardano-cli over --node-socket with the magic of that network (local 42, preprod 1, mainnet 764824073), or a public Koios service named by --koios-url, whose genesis names the stated network before any other answer is used; a source of another network refuses, and a file made by the caller is not read. verify asks the history of the stated network: the index that follows a node, over --history-socket, or a Koios service, over --koios-url";

/// The most bytes read from a signing key file.
const MAXIMUM_SIGNING_KEY_BYTES: usize = 4 << 10;

/// The options of a command and the file it writes: `--name value` pairs, then the file.
pub(crate) struct Arguments {
    pub(crate) options: Vec<(String, OsString)>,
    pub(crate) file: PathBuf,
}

impl Arguments {
    /// The options and the file a command writes: `--name value` pairs, then the file.
    pub(crate) fn parse(
        arguments: &[OsString],
        allowed: &[&str],
        usage: &str,
    ) -> Result<Arguments, String> {
        let Some((file, pairs)) = arguments.split_last() else {
            return Err(format!("no arguments\nusage: {usage}"));
        };
        let mut parsed = Arguments::options(pairs, allowed, usage)?;
        parsed.file = PathBuf::from(file);
        Ok(parsed)
    }

    /// The options of a command that writes no file: `--name value` pairs and nothing else.
    pub(crate) fn options(
        pairs: &[OsString],
        allowed: &[&str],
        usage: &str,
    ) -> Result<Arguments, String> {
        let wrong = |what: String| format!("{what}\nusage: {usage}");
        if !pairs.len().is_multiple_of(2) {
            return Err(wrong("an option without a value".to_string()));
        }
        let mut options: Vec<(String, OsString)> = Vec::new();
        for pair in pairs.chunks(2) {
            let name = pair[0]
                .to_str()
                .filter(|name| allowed.contains(name))
                .ok_or_else(|| wrong(format!("{:?} is not an option of this command", pair[0])))?;
            if options.iter().any(|(each, _)| each == name) {
                return Err(wrong(format!("{name} is given twice")));
            }
            options.push((name.to_string(), pair[1].clone()));
        }
        Ok(Arguments {
            options,
            file: PathBuf::new(),
        })
    }

    pub(crate) fn get(&self, name: &str) -> Option<&OsString> {
        self.options
            .iter()
            .find(|(each, _)| each == name)
            .map(|(_, value)| value)
    }

    pub(crate) fn required(&self, name: &str, usage: &str) -> Result<&OsString, String> {
        self.get(name)
            .ok_or_else(|| format!("{name} is required\nusage: {usage}"))
    }

    pub(crate) fn text(&self, name: &str, usage: &str) -> Result<String, String> {
        self.required(name, usage)?
            .to_str()
            .map(str::to_string)
            .ok_or_else(|| format!("{name}: not text"))
    }

    pub(crate) fn path(&self, name: &str, usage: &str) -> Result<PathBuf, String> {
        Ok(PathBuf::from(self.required(name, usage)?))
    }

    fn reference(&self, name: &str, usage: &str) -> Result<Reference, String> {
        Reference::parse(&self.text(name, usage)?).map_err(|error| format!("{name}: {error}"))
    }
}

/// The network of the command; a signing key is refused for mainnet before anything else is read.
fn network_and_signing(arguments: &Arguments, usage: &str) -> Result<Network, String> {
    let network = Network::parse(&arguments.text("--network", usage)?)?;
    if arguments.get("--signing-key").is_some() {
        signing::allowed(network)?;
    }
    Ok(network)
}

/// The recipient key file, and the policy applied to it by the one function that applies it.
fn applied(
    arguments: &Arguments,
    archive: &Path,
    usage: &str,
) -> Result<(Vec<u8>, policy::Installed, Script, Script), String> {
    let key = read(&arguments.path("--recipient-key", usage)?, POINT_BYTES)?;
    let installed = policy::install_key(archive, &key).map_err(|refusal| refusal.to_string())?;
    let script = Script(unhex(&installed.script)?);
    let refusing = policy::always_refusing(archive).map_err(|refusal| refusal.to_string())?;
    Ok((key, installed, script, refusing))
}

/// How long a service is given to answer one request.
const SERVICE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Where the archive carries the pinned `cardano-cli`, relative to the archive directory.
pub const ARCHIVE_CARDANO_CLI: &str = "tools/cardano-cli";

/// The program that asks the node: the one named by `--cardano-cli`, else the pinned one the archive
/// carries. The search path is never used, so a tool of another version cannot answer in its place.
fn node_program(arguments: &Arguments, archive: &Path) -> Result<PathBuf, String> {
    if let Some(named) = arguments.get("--cardano-cli") {
        return Ok(PathBuf::from(named));
    }
    let carried = archive.join(ARCHIVE_CARDANO_CLI);
    if carried.is_file() {
        Ok(carried)
    } else {
        Err(format!(
            "the archive carries the pinned cardano-cli as {ARCHIVE_CARDANO_CLI}, and {} is not there; unpack the whole archive, or name a program with --cardano-cli",
            carried.display()
        ))
    }
}

/// The source of the stated network: a node, asked through the pinned `cardano-cli` with the magic of
/// that network, or a Koios service whose genesis names that network. Exactly one is named.
fn source(
    arguments: &Arguments,
    archive: &Path,
    network: Network,
    usage: &str,
) -> Result<Box<dyn Source>, String> {
    match (arguments.get("--node-socket"), arguments.get("--koios-url")) {
        (Some(_), Some(_)) => {
            Err("name one source of the chain, --node-socket or --koios-url, not both".to_string())
        }
        (None, None) => {
            Err("the source of the chain is named by --node-socket or --koios-url".to_string())
        }
        (Some(_), None) => Ok(Box::new(CardanoCli {
            program: node_program(arguments, archive)?,
            socket: arguments.path("--node-socket", usage)?,
            network,
        })),
        (None, Some(_)) => {
            if arguments.get("--cardano-cli").is_some() {
                return Err("--cardano-cli goes with --node-socket".to_string());
            }
            let url = arguments.text("--koios-url", usage)?;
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

/// The bytes the transaction is written as: signed with the key file when one is named.
fn finished(
    arguments: &Arguments,
    transaction: &verifiable_encryption_chain::build::Transaction,
    funding_address: &[u8],
) -> Result<(bool, Vec<u8>), String> {
    match arguments.get("--signing-key") {
        None => Ok((false, transaction.bytes.clone())),
        Some(file) => {
            let text = read_text(Path::new(file), MAXIMUM_SIGNING_KEY_BYTES)?;
            let key = signing::key_for(&text, funding_address)?;
            Ok((true, transaction.signed(key)?))
        }
    }
}

fn write_transaction(
    file: &Path,
    signed: bool,
    bytes: &[u8],
    id: &[u8; 32],
    fee: u64,
) -> Result<(), String> {
    write(file, transaction_envelope(signed, bytes).as_bytes())?;
    println!(
        "transaction written to {} ({})",
        file.display(),
        if signed { "signed" } else { "unsigned" }
    );
    println!("transaction id: {}", hex(id));
    println!("fee: {fee} lovelace");
    Ok(())
}

/// Publish the policy of a key as the reference script of an output nobody can spend.
pub fn publish_policy(arguments: &[OsString], archive: &Path) -> Result<(), String> {
    println!("{DEVELOPMENT_KEYS_NOTICE}");
    let usage = PUBLISH_USAGE;
    let arguments = Arguments::parse(
        arguments,
        &[
            "--network",
            "--recipient-key",
            "--node-socket",
            "--koios-url",
            "--cardano-cli",
            "--funding",
            "--signing-key",
        ],
        usage,
    )?;
    let network = network_and_signing(&arguments, usage)?;
    let (_, installed, policy, refusing) = applied(&arguments, archive, usage)?;
    let funding_reference = arguments.reference("--funding", usage)?;
    let source = source(&arguments, archive, network, usage)?;
    let utxos = source.outputs(&[funding_reference])?;
    let parameters = source.parameters()?;
    let funding = spendable("funding output", &utxos, &funding_reference, network)?;
    let published = build_publication(&Publication {
        policy: &policy,
        refusing: &refusing,
        funding: (&funding_reference, funding),
        parameters: &parameters,
        network,
    })?;
    println!("policy id: {}", installed.policy_id);
    println!("network: {}", network.name());
    println!("deposit: {} lovelace", published.deposit);
    let (signed, bytes) = finished(&arguments, &published.transaction, &funding.address)?;
    write_transaction(
        &arguments.file,
        signed,
        &bytes,
        &published.transaction.id,
        published.transaction.fee,
    )
}

/// Mint one token of the key's policy for a statement and its proof, naming the output that holds
/// the policy as a reference input.
pub fn mint(arguments: &[OsString], archive: &Path) -> Result<(), String> {
    println!("{DEVELOPMENT_KEYS_NOTICE}");
    let usage = MINT_USAGE;
    let arguments = Arguments::parse(
        arguments,
        &[
            "--network",
            "--recipient-key",
            "--public-inputs",
            "--proof",
            "--reference-output",
            "--node-socket",
            "--koios-url",
            "--cardano-cli",
            "--funding",
            "--collateral",
            "--policy-id",
            "--signing-key",
        ],
        usage,
    )?;
    let network = network_and_signing(&arguments, usage)?;
    let (key, installed, policy, _) = applied(&arguments, archive, usage)?;
    if let Some(given) = arguments.get("--policy-id") {
        let given = given.to_str().ok_or("--policy-id: not text")?;
        if !given.eq_ignore_ascii_case(&installed.policy_id) {
            return Err(format!(
                "policy id {given} is not the policy id {} of the recipient key",
                installed.policy_id
            ));
        }
    }
    let reference = arguments.reference("--reference-output", usage)?;
    let funding_reference = arguments.reference("--funding", usage)?;
    let collateral_named = match arguments.get("--collateral") {
        None => None,
        Some(_) => Some(arguments.reference("--collateral", usage)?),
    };
    let source = source(&arguments, archive, network, usage)?;
    let mut wanted = vec![reference, funding_reference];
    wanted.extend(collateral_named);
    let utxos = source.outputs(&wanted)?;
    check_reference_output(&reference, utxos.get(&reference), &policy.hash(), network)?;
    let inputs = read(
        &arguments.path("--public-inputs", usage)?,
        PUBLIC_INPUT_BYTES,
    )?;
    let proof = read(&arguments.path("--proof", usage)?, 1 << 10)?;
    let attested = statement(&key, &inputs, &proof)?;
    let parameters = source.parameters()?;
    let funding = spendable("funding output", &utxos, &funding_reference, network)?;
    let (collateral_reference, collateral) = match collateral_named {
        None => (funding_reference, funding),
        Some(reference) => (
            reference,
            spendable("collateral output", &utxos, &reference, network)?,
        ),
    };
    let reference_output = utxos
        .get(&reference)
        .ok_or("the reference output is gone")?;
    let minted = build_mint(&Mint {
        policy: &policy,
        reference: (&reference, reference_output),
        funding: (&funding_reference, funding),
        collateral: (&collateral_reference, collateral),
        statement: &attested,
        parameters: &parameters,
        network,
    })?;
    // Everything has passed. What will be minted is said before the signing key is loaded and before
    // anything is signed or written.
    println!("key: {}", hex(&key));
    println!("policy id: {}", installed.policy_id);
    println!("reference output: {reference}");
    println!("network: {}", network.name());
    println!("token name: {}", hex(&attested.name));
    println!("quantity: 1");
    let (signed, bytes) = finished(&arguments, &minted.transaction, &funding.address)?;
    write_transaction(
        &arguments.file,
        signed,
        &bytes,
        &minted.transaction.id,
        minted.transaction.fee,
    )?;
    println!(
        "execution units: memory {}, steps {}",
        minted.units.0, minted.units.1
    );
    Ok(())
}
