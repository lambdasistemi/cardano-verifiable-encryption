//! The mint tools on the local network: publish the policy once, mint under it, and ask the node.
//!
//! Every step is run through the commands of the release archive (`keygen`, `prepare-hash`,
//! `encrypt-prove`, `policy-id`, `publish-policy`, `mint`) and the pinned `cardano-cli` (the
//! protocol parameters, the funding, the submission and the outputs afterwards). Nothing here builds
//! a transaction for the test, except the one control that changes the units of a mint the command
//! wrote and signs it again, to show that the node looks at them.
//!
//! What is expected is derived from the node and from other commands, never typed here: the
//! address of the funds and its key come from the pinned genesis, the policy id from `policy-id`, the
//! token name from the public inputs of the proof, the units from a second evaluation of the exact
//! bytes of the mint.

use std::path::{Path, PathBuf};
use std::process::Command;

use pallas_addresses::Address;
use pallas_crypto::hash::Hasher;
use pallas_crypto::key::ed25519::SecretKey;
use pallas_primitives::conway::{Redeemers, Tx};
use pallas_primitives::{Fragment, MaybeIndefArray};
use serde_json::{json, Value};
use verifiable_encryption_local_network::network::LocalNetwork;
use verifiable_encryption_onchain_evaluation::cbor::Writer;
use verifiable_encryption_onchain_evaluation::evaluate::{evaluate_within, Outcome};
use verifiable_encryption_onchain_evaluation::parameters;
use verifiable_encryption_onchain_evaluation::script::from_blueprint;
use verifiable_encryption_onchain_evaluation::signed::{output, script_address};
use verifiable_encryption_onchain_evaluation::transaction::{script_data_hash, Built, Script};

/// The seed of the key of the funds the pinned genesis holds: a public test key that protects
/// nothing, the same the other test networks of this team start from.
const FUNDS_SEED: &[u8; 32] = b"e2e-genesis-utxo-key-seed-000001";

const MAGIC: &str = "42";

/// What the commands and the node are reached through.
#[derive(Clone)]
pub struct Tools {
    /// The `verifiable-encryption` program of the unpacked archive.
    pub program: PathBuf,
    /// The pinned `cardano-cli`.
    pub cli: PathBuf,
    /// The node's socket.
    pub socket: PathBuf,
    /// A directory of this flow alone.
    pub work: PathBuf,
    /// The pinned genesis, to read the funds' address from.
    pub genesis: PathBuf,
}

/// What the flow knows after each step.
#[derive(Default)]
pub struct Flow {
    funds_address: String,
    funding: String,
    policy_id: String,
    publication_id: String,
    published_reference: String,
    change_reference: String,
    mint_before: Option<Value>,
    mint_signed: Vec<u8>,
    token_name: String,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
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

impl Tools {
    fn path(&self, name: &str) -> PathBuf {
        self.work.join(name)
    }

    /// Runs a program in the working directory; what it said, or why it failed.
    fn run(&self, program: &Path, arguments: &[&str]) -> Result<String, String> {
        let output = Command::new(program)
            .current_dir(&self.work)
            .args(arguments)
            .output()
            .map_err(|error| format!("{} did not start: {error}", program.display()))?;
        let said = String::from_utf8_lossy(&output.stdout).into_owned();
        if output.status.success() {
            Ok(said)
        } else {
            Err(format!(
                "{} {} ended with {}: {}{}",
                program.file_name().unwrap_or_default().to_string_lossy(),
                arguments.join(" "),
                output.status,
                String::from_utf8_lossy(&output.stderr),
                said
            ))
        }
    }

    fn command(&self, arguments: &[&str]) -> Result<String, String> {
        self.run(&self.program, arguments)
    }

    fn cli(&self, arguments: &[&str]) -> Result<String, String> {
        let socket = self.socket.to_string_lossy().into_owned();
        let mut all: Vec<&str> = arguments.to_vec();
        all.extend(["--testnet-magic", MAGIC, "--socket-path", &socket]);
        self.run(&self.cli, &all)
    }

    fn read_json(&self, name: &str) -> Result<Value, String> {
        let text = std::fs::read_to_string(self.path(name)).map_err(|e| format!("{name}: {e}"))?;
        serde_json::from_str(&text).map_err(|e| format!("{name}: {e}"))
    }

    /// The outputs `cardano-cli query utxo` finds, for an address or for references.
    fn utxos(&self, file: &str, selection: &[&str]) -> Result<Value, String> {
        let mut arguments = vec!["query", "utxo"];
        arguments.extend_from_slice(selection);
        arguments.extend(["--output-json", "--out-file", file]);
        self.cli(&arguments)?;
        self.read_json(file)
    }

    /// The words that tell a command which node to ask and through which program.
    fn source_arguments(&self) -> Vec<String> {
        vec![
            "--node-socket".to_string(),
            self.socket.to_string_lossy().into_owned(),
            "--cardano-cli".to_string(),
            self.cli.to_string_lossy().into_owned(),
        ]
    }

    /// Signs the transaction again with the key of the funds, whatever was changed in it, and writes
    /// it as a witnessed transaction.
    fn write_signed(&self, tx: &mut Tx, name: &str) -> Result<(), String> {
        let signature = funds_key().sign(id_of(tx)?);
        tx.transaction_witness_set.vkeywitness = Some(
            pallas_primitives::NonEmptySet::from_vec(vec![
                pallas_primitives::conway::VKeyWitness {
                    vkey: funds_key().public_key().as_ref().to_vec().into(),
                    signature: signature.as_ref().to_vec().into(),
                },
            ])
            .ok_or("no witness")?,
        );
        let bytes = tx.encode_fragment().map_err(|e| e.to_string())?;
        std::fs::write(
            self.path(name),
            json!({"type": "Witnessed Tx ConwayEra", "description": "", "cborHex": hex(&bytes)})
                .to_string(),
        )
        .map_err(|e| e.to_string())
    }

    /// The transaction a text envelope holds: its type and its bytes.
    fn envelope(&self, name: &str) -> Result<(String, Vec<u8>), String> {
        let document = self.read_json(name)?;
        Ok((
            document["type"].as_str().ok_or("no type")?.to_string(),
            unhex(document["cborHex"].as_str().ok_or("no cborHex")?)?,
        ))
    }
}

fn funds_key() -> SecretKey {
    SecretKey::from(*FUNDS_SEED)
}

fn bech32(address: &[u8]) -> Result<String, String> {
    Address::from_bytes(address)
        .and_then(|address| address.to_bech32())
        .map_err(|error| error.to_string())
}

/// The ledger's CBOR of the reference to an output.
fn reference_cbor(reference: &str) -> Result<Vec<u8>, String> {
    let (id, index) = reference.split_once('#').ok_or("a reference without #")?;
    let mut writer = Writer::new();
    writer
        .array(2)
        .bytes(&unhex(id)?)
        .unsigned(index.parse::<u64>().map_err(|e| e.to_string())?);
    Ok(writer.into_bytes())
}

/// The lovelace of an entry of `query utxo`, and the assets under a policy.
fn lovelace(entry: &Value) -> Result<u64, String> {
    entry["value"]["lovelace"]
        .as_u64()
        .ok_or_else(|| format!("no lovelace in {entry}"))
}

/// The script an entry of `query utxo` holds as its reference script: the bytes the ledger holds.
fn held_script(entry: &Value) -> Result<Option<Script>, String> {
    match entry["referenceScript"]["script"]["cborHex"].as_str() {
        Some(text) => Ok(Some(Script(unhex(text)?))),
        None => Ok(None),
    }
}

/// The parameters as the evaluation reads them, from what `cardano-cli query protocol-parameters`
/// wrote. Made here and not by the command's own reader, so that the two agree or the units differ.
fn evaluation_parameters(node: &Value) -> Result<parameters::Parameters, String> {
    let units = |name: &str, field: &str| node[name][field].clone();
    let document = json!({
        "network": "local",
        "epoch": 0,
        "slot_configuration": {
            "zero_time_milliseconds": 0, "zero_slot": 0, "slot_length_milliseconds": 2000
        },
        "parameters": {
            "epoch_no": 0,
            "max_tx_ex_mem": units("maxTxExecutionUnits", "memory"),
            "max_tx_ex_steps": units("maxTxExecutionUnits", "steps"),
            "max_block_ex_mem": units("maxBlockExecutionUnits", "memory"),
            "max_block_ex_steps": units("maxBlockExecutionUnits", "steps"),
            "min_fee_a": node["txFeePerByte"],
            "min_fee_b": node["txFeeFixed"],
            "coins_per_utxo_size": node["utxoCostPerByte"],
            "price_mem": node["executionUnitPrices"]["priceMemory"],
            "price_step": node["executionUnitPrices"]["priceSteps"],
            "min_fee_ref_script_cost_per_byte": node["minFeeRefScriptCostPerByte"],
            "max_tx_size": node["maxTxSize"],
            "max_val_size": node["maxValueSize"],
            "collateral_percent": node["collateralPercentage"],
            "max_collateral_inputs": node["maxCollateralInputs"],
            "cost_models": {"PlutusV3": node["costModels"]["PlutusV3"]}
        }
    });
    parameters::read(&document.to_string())
}

fn decode(bytes: &[u8]) -> Result<Tx, String> {
    Tx::decode_fragment(bytes).map_err(|e| format!("not a Conway transaction: {e}"))
}

fn id_of(tx: &Tx) -> Result<[u8; 32], String> {
    let mut body = Vec::new();
    pallas_codec::minicbor::encode(&tx.transaction_body, &mut body).map_err(|e| e.to_string())?;
    Ok(*Hasher::<256>::hash(&body))
}

/// The units a transaction writes in its one redeemer: memory, then steps.
fn written_units(tx: &Tx) -> Result<(u64, u64), String> {
    match tx.transaction_witness_set.redeemer.as_ref() {
        Some(Redeemers::List(list)) if list.len() == 1 => {
            let redeemer = list.iter().next().expect("one redeemer");
            Ok((redeemer.ex_units.mem, redeemer.ex_units.steps))
        }
        other => Err(format!("expected one redeemer in a list, found {other:?}")),
    }
}

impl Flow {
    /// The statement, the funds and the protocol parameters, all made or read through the commands
    /// and the pinned `cardano-cli`.
    pub fn prepare(&mut self, tools: &Tools) -> Result<String, String> {
        std::fs::create_dir_all(&tools.work).map_err(|e| e.to_string())?;
        std::fs::write(tools.path("message"), b"the file the sender attests to")
            .map_err(|e| e.to_string())?;
        tools.command(&["keygen", "secret.key", "public.key"])?;
        tools.command(&["prepare-hash", "message", "record", "hash"])?;
        tools.command(&[
            "encrypt-prove",
            "public.key",
            "message",
            "record",
            "hash",
            "ciphertext",
            "proof",
            "public-inputs",
        ])?;
        let said = tools.command(&["policy-id", "public.key", "applied"])?;
        self.policy_id = said
            .lines()
            .find_map(|line| line.strip_prefix("policy id: "))
            .ok_or("policy-id said no policy id")?
            .to_string();
        let inputs = std::fs::read(tools.path("public-inputs")).map_err(|e| e.to_string())?;
        self.token_name =
            hex(Hasher::<256>::hash(inputs.get(64..192).ok_or("short inputs")?).as_ref());

        // The funds of the pinned genesis, and the key that spends them.
        let genesis: Value = serde_json::from_str(
            &std::fs::read_to_string(tools.genesis.join("shelley-genesis.json"))
                .map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        let funds = genesis["initialFunds"]
            .as_object()
            .and_then(|funds| funds.keys().next().cloned())
            .ok_or("the genesis holds no funds")?;
        let key_hash = hex(Hasher::<224>::hash(funds_key().public_key().as_ref()).as_ref());
        if funds != format!("60{key_hash}") {
            return Err(format!(
                "the key of the funds does not own the genesis funds {funds}: its address is 60{key_hash}"
            ));
        }
        self.funds_address = bech32(&unhex(&funds)?)?;
        let mut cbor = vec![0x58, 0x20];
        cbor.extend_from_slice(FUNDS_SEED);
        std::fs::write(
            tools.path("funds.skey"),
            json!({"type": "PaymentSigningKeyShelley_ed25519", "description": "", "cborHex": hex(&cbor)})
                .to_string(),
        )
        .map_err(|e| e.to_string())?;

        tools.cli(&[
            "query",
            "protocol-parameters",
            "--out-file",
            "parameters.json",
        ])?;
        let parameters = tools.read_json("parameters.json")?;
        let models = parameters["costModels"]["PlutusV3"]
            .as_array()
            .map_or(0, Vec::len);
        if models == 0 {
            return Err(
                "the node's protocol parameters hold no cost model of Plutus V3".to_string(),
            );
        }
        let utxos = tools.utxos("funds.json", &["--address", &self.funds_address])?;
        let entries = utxos.as_object().ok_or("the funds are not an object")?;
        let (reference, entry) = entries
            .iter()
            .next()
            .ok_or("the funds address holds nothing")?;
        if entries.len() != 1 || lovelace(entry)? == 0 {
            return Err(format!("expected one funded output, found {}", utxos));
        }
        self.funding = reference.clone();
        Ok(format!(
            "{models} Plutus V3 cost parameters; funds {} lovelace at {reference} ({})",
            lovelace(entry)?,
            self.funds_address
        ))
    }

    /// `publish-policy`, unsigned and then signed with the key of the funds, and the submission of
    /// the signed one.
    pub fn publish(&mut self, tools: &Tools) -> Result<String, String> {
        let common = [
            "publish-policy",
            "--network",
            "local",
            "--recipient-key",
            "public.key",
            "--funding",
            &self.funding,
        ];
        let source = tools.source_arguments();
        let mut unsigned: Vec<&str> = common.to_vec();
        unsigned.extend(source.iter().map(String::as_str));
        unsigned.push("publication-unsigned.tx");
        tools.command(&unsigned)?;
        let (kind, bytes) = tools.envelope("publication-unsigned.tx")?;
        if kind != "Unwitnessed Tx ConwayEra"
            || decode(&bytes)?
                .transaction_witness_set
                .vkeywitness
                .is_some()
        {
            return Err(format!("the default publication is not unsigned: {kind}"));
        }
        let mut signed: Vec<&str> = common.to_vec();
        signed.extend(source.iter().map(String::as_str));
        signed.extend(["--signing-key", "funds.skey", "publication.tx"]);
        tools.command(&signed)?;
        let (kind, bytes) = tools.envelope("publication.tx")?;
        if kind != "Witnessed Tx ConwayEra" {
            return Err(format!("the signed publication is a {kind}"));
        }
        self.publication_id = hex(&id_of(&decode(&bytes)?)?);
        tools.cli(&[
            "conway",
            "transaction",
            "submit",
            "--tx-file",
            "publication.tx",
        ])?;
        Ok(format!(
            "the node accepted publication {} ({} bytes)",
            self.publication_id,
            bytes.len()
        ))
    }

    /// The output the publication made holds the applied policy as its reference script, at the
    /// address of the script that refuses every spend.
    pub fn published(&mut self, tools: &Tools) -> Result<String, String> {
        self.published_reference = format!("{}#0", self.publication_id);
        self.change_reference = format!("{}#1", self.publication_id);
        let held = tools.utxos("published.json", &["--tx-in", &self.published_reference])?;
        let entry = held.get(&self.published_reference).ok_or_else(|| {
            format!(
                "the node has no output {}: {held}",
                self.published_reference
            )
        })?;
        let script = held_script(entry)?.ok_or("the output holds no reference script")?;
        let hash = hex(&script.hash());
        if hash != self.policy_id {
            return Err(format!(
                "the script in the output hashes to {hash}, the policy id of the key is {}",
                self.policy_id
            ));
        }
        let blueprint = std::fs::read_to_string(
            tools
                .program
                .parent()
                .ok_or("no archive")?
                .join("policy/recipient-policy.json"),
        )
        .map_err(|e| e.to_string())?;
        let (refusing, _) = from_blueprint(&blueprint, "always_refusing.always_refusing.spend")?;
        let lock = bech32(&script_address(&refusing))?;
        if entry["address"].as_str() != Some(&lock) {
            return Err(format!(
                "the output is at {}, the script that refuses every spend is at {lock}",
                entry["address"]
            ));
        }
        Ok(format!(
            "{} holds the policy {hash} and is locked at {lock}",
            self.published_reference
        ))
    }

    /// `mint`, unsigned and signed; the units it wrote against a second evaluation of its bytes.
    pub fn mint(&mut self, tools: &Tools) -> Result<String, String> {
        let outputs = tools.utxos(
            "mint-inputs.json",
            &[
                "--tx-in",
                &self.published_reference,
                "--tx-in",
                &self.change_reference,
            ],
        )?;
        self.mint_before =
            Some(tools.utxos("funds-before.json", &["--address", &self.funds_address])?);
        let common = [
            "mint",
            "--network",
            "local",
            "--recipient-key",
            "public.key",
            "--public-inputs",
            "public-inputs",
            "--proof",
            "proof",
            "--reference-output",
            self.published_reference.as_str(),
            "--funding",
            self.change_reference.as_str(),
        ];
        let source = tools.source_arguments();
        let mut unsigned: Vec<&str> = common.to_vec();
        unsigned.extend(source.iter().map(String::as_str));
        unsigned.push("mint-unsigned.tx");
        let said = tools.command(&unsigned)?;
        let (kind, _) = tools.envelope("mint-unsigned.tx")?;
        if kind != "Unwitnessed Tx ConwayEra" {
            return Err(format!("the default mint is a {kind}"));
        }
        for expected in [&self.policy_id, &self.token_name, &self.published_reference] {
            if !said.contains(expected.as_str()) {
                return Err(format!("the summary does not name {expected}: {said}"));
            }
        }
        let mut signed: Vec<&str> = common.to_vec();
        signed.extend(source.iter().map(String::as_str));
        signed.extend(["--signing-key", "funds.skey", "mint.tx"]);
        tools.command(&signed)?;
        let (_, bytes) = tools.envelope("mint.tx")?;
        self.mint_signed = bytes;
        let tx = decode(&self.mint_signed)?;
        let written = written_units(&tx)?;

        // A second evaluation of the exact bytes, under parameters read here from the node.
        let parameters = evaluation_parameters(&tools.read_json("parameters.json")?)?;
        let script = held_script(
            outputs
                .get(&self.published_reference)
                .ok_or("the reference output is not in the document")?,
        )?
        .ok_or("no script in the reference output")?;
        let lock = unhex_address(outputs[&self.published_reference]["address"].as_str())?;
        let change = outputs
            .get(&self.change_reference)
            .ok_or("the change output is not in the document")?;
        let resolved = vec![
            (
                reference_cbor(&self.change_reference)?,
                output(
                    &unhex_address(change["address"].as_str())?,
                    lovelace(change)?,
                    &None,
                    None,
                ),
            ),
            (
                reference_cbor(&self.published_reference)?,
                output(
                    &lock,
                    lovelace(&outputs[&self.published_reference])?,
                    &None,
                    Some(&script),
                ),
            ),
        ];
        let outcome = evaluate_within(
            &Built {
                transaction: self.mint_signed.clone(),
                resolved,
            },
            &parameters,
            &parameters.cost_model,
            0,
            (1 << 60, 1 << 60),
            true,
        )?;
        let computed = match outcome {
            Outcome::Accepted { steps, memory } => (memory, steps),
            Outcome::Refused { message, .. } => {
                return Err(format!("uplc says the policy refuses the mint: {message}"));
            }
        };
        if computed != written {
            return Err(format!(
                "the mint writes (memory, steps) {written:?}, uplc spends {computed:?}"
            ));
        }
        // The comparison tells units apart: one more step is not the same units.
        if (computed.0, computed.1 + 1) == written {
            return Err("the comparison of units cannot tell one step apart".to_string());
        }
        Ok(format!(
            "memory {} steps {} written and spent, fee {}",
            written.0, written.1, tx.transaction_body.fee
        ))
    }

    /// A mint on this network that is the accepted one in everything but its reference input, which
    /// names a real output of another chain: a third local network, of the same magic, holds the
    /// publication of another key's policy. This network holds one chain, and the node must refuse
    /// the input it does not know and no other input.
    pub fn refuses_another_chains_reference_output(
        &mut self,
        tools: &Tools,
        other: &mut LocalNetwork,
    ) -> Result<String, String> {
        let on_other = Tools {
            socket: other.socket(),
            ..tools.clone()
        };
        on_other.command(&["keygen", "secret-other.key", "public-other.key"])?;
        let source = on_other.source_arguments();
        let mut publish = vec![
            "publish-policy",
            "--network",
            "local",
            "--recipient-key",
            "public-other.key",
            "--funding",
            self.funding.as_str(),
            "--signing-key",
            "funds.skey",
        ];
        publish.extend(source.iter().map(String::as_str));
        publish.push("publication-other.tx");
        on_other.command(&publish)?;
        let (_, bytes) = on_other.envelope("publication-other.tx")?;
        let published = id_of(&decode(&bytes)?)?;
        on_other.cli(&[
            "conway",
            "transaction",
            "submit",
            "--tx-file",
            "publication-other.tx",
        ])?;
        other.produce_block().map_err(|e| e.to_string())?;
        let reference = format!("{}#0", hex(&published));
        let there = on_other.utxos("published-other.json", &["--tx-in", &reference])?;
        if there.as_object().is_none_or(|entries| entries.len() != 1) {
            return Err(format!(
                "the other network does not hold {reference}: {there}"
            ));
        }
        let here = tools.utxos("published-other-here.json", &["--tx-in", &reference])?;
        if here.as_object().is_none_or(|entries| !entries.is_empty()) {
            return Err(format!(
                "this network holds {reference} as well, it is not another chain's"
            ));
        }
        let mut tx = decode(&self.mint_signed)?;
        tx.transaction_body.reference_inputs = Some(
            pallas_primitives::NonEmptySet::from_vec(vec![
                pallas_primitives::conway::TransactionInput {
                    transaction_id: published.into(),
                    index: 0,
                },
            ])
            .ok_or("no reference input")?,
        );
        tools.write_signed(&mut tx, "mint-other-chain.tx")?;
        match tools.cli(&[
            "conway",
            "transaction",
            "submit",
            "--tx-file",
            "mint-other-chain.tx",
        ]) {
            Ok(said) => Err(format!(
                "the node accepted a mint naming {reference}: {said}"
            )),
            Err(error) => refused_naming(&error, &hex(&published), &self.publication_id),
        }
    }

    /// The commands asked for another network than the node's: the connection names a magic the node
    /// does not answer to, and nothing is written.
    pub fn refuses_the_wrong_network(&mut self, tools: &Tools) -> Result<String, String> {
        let source = tools.source_arguments();
        let mut mint = vec![
            "mint",
            "--network",
            "preprod",
            "--recipient-key",
            "public.key",
            "--public-inputs",
            "public-inputs",
            "--proof",
            "proof",
            "--reference-output",
            self.published_reference.as_str(),
            "--funding",
            self.change_reference.as_str(),
        ];
        mint.extend(source.iter().map(String::as_str));
        mint.push("mint-wrong-network.tx");
        match tools.command(&mint) {
            Ok(said) => Err(format!(
                "a mint was written for preprod from a local node: {said}"
            )),
            Err(error) => {
                if tools.path("mint-wrong-network.tx").exists() {
                    return Err("a file was written".to_string());
                }
                if error.contains("token name:") {
                    return Err(format!("a summary was said before the refusal: {error}"));
                }
                handshake_mismatch(&error)
            }
        }
    }

    /// The same mint with fewer units written, signed again with the key of the funds: the node
    /// must refuse it. This is what shows that the node looks at the units of the mint.
    pub fn refuses_other_units(&mut self, tools: &Tools) -> Result<String, String> {
        let mut tx = decode(&self.mint_signed)?;
        let written = written_units(&tx)?;
        let mut list = match tx.transaction_witness_set.redeemer.take() {
            Some(Redeemers::List(list)) => list.to_vec(),
            other => return Err(format!("redeemers {other:?}")),
        };
        list[0].ex_units.steps /= 2;
        tx.transaction_witness_set.redeemer = Some(Redeemers::List(MaybeIndefArray::Def(list)));
        // The body commits to the redeemers and the cost model in the hash of the script data: the hash
        // is made again, so that what the node refuses is the units and not a hash that no longer fits.
        let model: Vec<i64> = tools.read_json("parameters.json")?["costModels"]["PlutusV3"]
            .as_array()
            .ok_or("no cost model")?
            .iter()
            .map(|parameter| {
                parameter
                    .as_i64()
                    .ok_or("a cost parameter that is not an integer")
            })
            .collect::<Result<_, _>>()?;
        let redeemers = tx
            .transaction_witness_set
            .redeemer
            .as_ref()
            .ok_or("no redeemers")?
            .encode_fragment()
            .map_err(|e| e.to_string())?;
        tx.transaction_body.script_data_hash = Some(script_data_hash(&redeemers, &model).into());
        tools.write_signed(&mut tx, "mint-other-units.tx")?;
        match tools.cli(&[
            "conway",
            "transaction",
            "submit",
            "--tx-file",
            "mint-other-units.tx",
        ]) {
            Ok(said) => Err(format!(
                "the node accepted a mint written with {} steps, not {}: {said}",
                written.1 / 2,
                written.1
            )),
            Err(error) => refused_for(
                &error,
                "due to overspending the budget",
                "the node ran the script with half the steps and its evaluator stopped, in full",
            ),
        }
    }

    /// The mint as written is submitted and the node accepts it.
    pub fn accepts_the_mint(&mut self, tools: &Tools) -> Result<String, String> {
        tools.cli(&["conway", "transaction", "submit", "--tx-file", "mint.tx"])?;
        Ok(format!(
            "the node accepted mint {}",
            hex(&id_of(&decode(&self.mint_signed)?)?)
        ))
    }

    /// What the funds address holds under the policy after the block: exactly one token, quantity
    /// one, with the name the public inputs make, and nothing of it before.
    pub fn entries(&mut self, tools: &Tools) -> Result<String, String> {
        let before = self
            .mint_before
            .clone()
            .ok_or("no document before the mint")?;
        if !under_policy(&before, &self.policy_id)?.is_empty() {
            return Err("the policy had entries before the mint".to_string());
        }
        let after = tools.utxos("funds-after.json", &["--address", &self.funds_address])?;
        let found = under_policy(&after, &self.policy_id)?;
        if found != vec![(self.token_name.clone(), 1)] {
            return Err(format!(
                "expected exactly [({}, 1)] under {}, found {found:?}",
                self.token_name, self.policy_id
            ));
        }
        Ok(format!(
            "{} holds exactly one token, quantity one, named {}",
            self.funds_address, self.token_name
        ))
    }

    /// The same mint again: its inputs are spent, and the node must refuse it.
    pub fn refuses_the_mint_again(&mut self, tools: &Tools) -> Result<String, String> {
        match tools.cli(&["conway", "transaction", "submit", "--tx-file", "mint.tx"]) {
            Ok(said) => Err(format!("the node accepted the same mint twice: {said}")),
            Err(error) => refused_for(
                &error,
                "All inputs are spent",
                "the node found the inputs of the mint spent",
            ),
        }
    }
}

/// A refusal that says what it must say: the part of the node's reply from the marker on, on one
/// line, whole. A refusal for another reason is a failure of the control.
fn refused_for(error: &str, marker: &str, meaning: &str) -> Result<String, String> {
    let line = error.split_whitespace().collect::<Vec<_>>().join(" ");
    match line.find(marker) {
        Some(at) => Ok(format!("{meaning}: {}", &line[at..])),
        None => Err(format!(
            "refused, but not for the reason the control is about ({marker}): {}",
            line.chars().take(400).collect::<String>()
        )),
    }
}

fn unhex_address(bech32_text: Option<&str>) -> Result<Vec<u8>, String> {
    let text = bech32_text.ok_or("an output with no address")?;
    Address::from_bech32(text)
        .map(|address| address.to_vec())
        .map_err(|e| e.to_string())
}

/// The (name, quantity) pairs under a policy across every output of a document.
fn under_policy(document: &Value, policy: &str) -> Result<Vec<(String, u64)>, String> {
    let mut found = Vec::new();
    for entry in document.as_object().ok_or("not an object")?.values() {
        if let Some(names) = entry["value"][policy].as_object() {
            for (name, quantity) in names {
                found.push((
                    name.clone(),
                    quantity.as_u64().ok_or("a quantity that is not a number")?,
                ));
            }
        }
    }
    Ok(found)
}

/// A refusal of the node that names the input it does not know: the part of its reply that follows
/// the bad inputs, which holds the identity of the missing input and not the identity of the input
/// that this network does hold. A refusal for another input, or for anything else, is a failure of
/// the control.
fn refused_naming(error: &str, missing: &str, held: &str) -> Result<String, String> {
    let line = error.split_whitespace().collect::<Vec<_>>().join(" ");
    let Some(at) = line.find("BadInputsUTxO") else {
        return Err(format!(
            "refused, but not for a missing input (BadInputsUTxO): {}",
            line.chars().take(400).collect::<String>()
        ));
    };
    let from = &line[at..];
    let named: String = from[..from.find(":|").unwrap_or(from.len().min(300))].to_string();
    if !named.contains(&format!("SafeHash \"{missing}\""))
        || named.contains(&format!("SafeHash \"{held}\""))
    {
        return Err(format!(
            "the node names another input than {missing}, or one that this network holds ({held}): {named}"
        ));
    }
    Ok(format!(
        "the node does not know the reference input {missing}: {named}"
    ))
}

/// The reply to asking a node of another network: the handshake of the connection refuses it and
/// names the two magics that differ, the node's (42) and the one asked for (preprod's, 1). A reply
/// that is any other failure of the tool (a flag it does not know, a socket that is not there, a
/// program that does not run) is not the refusal the control is about.
fn handshake_mismatch(error: &str) -> Result<String, String> {
    let line = error.split_whitespace().collect::<Vec<_>>().join(" ");
    let reason = [
        "HandshakeError",
        "version data mismatch",
        "unNetworkMagic = 42",
        "unNetworkMagic = 1}",
    ];
    match line.find("HandshakeError") {
        Some(at) if reason.iter().all(|part| line.contains(part)) => {
            Ok(format!("refused, nothing written: {}", &line[at..]))
        }
        _ => Err(format!(
            "refused, but not by the handshake's network magic mismatch: {line}"
        )),
    }
}

/// The classification of each refusal control against replies recorded from the real tool and the
/// real node, and against real replies of other reasons: a control passes on its own reason only.
#[cfg(test)]
mod tests {
    use super::*;

    // Replies of the node, as `cardano-cli conway transaction submit` printed them.
    const BUDGET: &str = "Error: Error while submitting tx: ShelleyTxValidationError ShelleyBasedEraConway (ConwayApplyTxError (ConwayUtxowFailure (UtxoFailure (UtxosFailure (ValidationTagMismatch (IsValid True) (FailedUnexpectedly (PlutusFailure \"\\nThe PlutusV3 script failed:\\nThe script hash is:ScriptHash \\\"c27e\\\"\\nThe plutus evaluation error is: CekError An error has occurred:\\nThe machine terminated part way through evaluation due to overspending the budget.\\nThe budget when the machine terminated was:\\n({cpu: -43417414\\n| mem: 18559})\"";
    const STALE_HASH: &str = "Error: Error while submitting tx: ShelleyTxValidationError ShelleyBasedEraConway (ConwayApplyTxError (ConwayUtxowFailure (PPViewHashesDontMatch Mismatch (RelEQ) {supplied: SJust (SafeHash \"56199c\"), expected: SJust (SafeHash \"ba5e71\")}) :| []))";
    const POLICY_REJECTS: &str = "Error: Error while submitting tx: ShelleyTxValidationError ShelleyBasedEraConway (ConwayApplyTxError (ConwayUtxowFailure (UtxoFailure (UtxosFailure (ValidationTagMismatch (IsValid True) (FailedUnexpectedly (PlutusFailure \"\\nThe PlutusV3 script failed:\\nThe plutus evaluation error is: CekError An error has occurred:\\nThe machine terminated because of an error, either from a built-in function or from an explicit use of 'error'.\"";
    const REPLAY: &str = "Error: Error while submitting tx: ShelleyTxValidationError ShelleyBasedEraConway (ConwayApplyTxError (ConwayMempoolFailure \"All inputs are spent. Transaction has probably already been included\" :| []))";
    const MISSING_INPUT: &str = "Error: Error while submitting tx: ShelleyTxValidationError ShelleyBasedEraConway (ConwayApplyTxError (ConwayUtxowFailure (UtxoFailure (UtxoFailure (BadInputsUTxO (NonEmptySet (fromList [TxIn (TxId {unTxId = SafeHash \"5565ca\"}) (TxIx {unTxIx = 0})])))) :| [ConwayUtxowFailure (ExtraRedeemers (ConwayMinting (AsIx {unAsIx = 0}) :| []))]))";
    // Replies of the tool that are not the node's.
    const NO_FILE: &str = "Error: Failed to decode the ledger's CDDL serialisation format. File error: absent.tx: absent.tx: openFileBlock: does not exist (No such file or directory)";
    const BAD_FLAG: &str = "Invalid option `--bogus-flag'\n\nUsage: cardano-cli query utxo [--cardano-mode [--epoch-slots SLOTS]]";
    const NO_SOCKET: &str = "cardano-cli: Network.Socket.connect: <socket: 11>: does not exist (No such file or directory)";
    const NO_PROGRAM: &str =
        "cannot run /nowhere/cardano-cli: No such file or directory (os error 2)";
    const HANDSHAKE: &str = "the node at node.sock did not answer utxo for the network preprod: cardano-cli: HandshakeError (Refused NodeToClientV_23 \"version data mismatch: NodeToClientVersionData {networkMagic = NetworkMagic {unNetworkMagic = 42}, query = False} /= NodeToClientVersionData {networkMagic = NetworkMagic {unNetworkMagic = 1}, query = False}\")";

    const OTHERS: [&str; 4] = [NO_FILE, BAD_FLAG, NO_SOCKET, NO_PROGRAM];

    #[test]
    fn the_budget_control_passes_on_an_overspent_budget_and_on_nothing_else() {
        let reason = "due to overspending the budget";
        assert!(refused_for(BUDGET, reason, "m")
            .unwrap()
            .contains("-43417414"));
        for other in [STALE_HASH, POLICY_REJECTS, REPLAY, MISSING_INPUT, HANDSHAKE]
            .iter()
            .chain(&OTHERS)
        {
            assert!(refused_for(other, reason, "m").is_err(), "{other}");
        }
    }

    #[test]
    fn the_replay_control_passes_on_spent_inputs_and_on_nothing_else() {
        let reason = "All inputs are spent";
        assert!(refused_for(REPLAY, reason, "m").is_ok());
        for other in [BUDGET, STALE_HASH, POLICY_REJECTS, MISSING_INPUT, HANDSHAKE]
            .iter()
            .chain(&OTHERS)
        {
            assert!(refused_for(other, reason, "m").is_err(), "{other}");
        }
    }

    #[test]
    fn the_other_chain_control_passes_on_the_missing_input_it_names_and_on_nothing_else() {
        assert!(refused_naming(MISSING_INPUT, "5565ca", "aaaaaa").is_ok());
        // The node names another input, or the input this network holds.
        assert!(refused_naming(MISSING_INPUT, "bbbbbb", "aaaaaa").is_err());
        assert!(refused_naming(MISSING_INPUT, "5565ca", "5565ca").is_err());
        for other in [BUDGET, STALE_HASH, POLICY_REJECTS, REPLAY, HANDSHAKE]
            .iter()
            .chain(&OTHERS)
        {
            assert!(
                refused_naming(other, "5565ca", "aaaaaa").is_err(),
                "{other}"
            );
        }
    }

    #[test]
    fn the_wrong_network_control_passes_on_the_handshake_mismatch_and_on_nothing_else() {
        assert!(handshake_mismatch(HANDSHAKE).is_ok());
        // A handshake that names other magics is not this refusal either.
        assert!(handshake_mismatch(
            &HANDSHAKE.replace("unNetworkMagic = 1}", "unNetworkMagic = 2}")
        )
        .is_err());
        for other in [BUDGET, STALE_HASH, POLICY_REJECTS, REPLAY, MISSING_INPUT]
            .iter()
            .chain(&OTHERS)
        {
            assert!(handshake_mismatch(other).is_err(), "{other}");
        }
    }
}
