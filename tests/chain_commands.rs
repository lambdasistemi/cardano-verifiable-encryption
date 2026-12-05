//! `publish-policy` and `mint`, run as the built program from a staged archive directory: the
//! program, the manifest, the development keys and the compiled policy side by side, as the archive
//! lays them out. The keys are the `development-keys` package, named by
//! `VERIFIABLE_ENCRYPTION_DEVELOPMENT_KEYS`; the compiled policy is the `compiled-policy` package,
//! named by `VERIFIABLE_ENCRYPTION_COMPILED_POLICY`. A test that needs them fails without them.
//!
//! The transactions the commands write are decoded here by a decoder that shares no code with the
//! one that built them (the Pallas primitives), and every expectation is derived from the files
//! that went in or from another command of the program: the fee from the committed parameters in
//! their own format, the units from a second evaluation of the exact bytes written, the policy id
//! from `policy-id`, the token name from the public inputs. The inputs the commands read are made
//! here in the documents `cardano-cli` writes (`query utxo`, `query protocol-parameters`).

use fake_koios::{FakeKoios, Reply};
use pallas_addresses::Address;
use pallas_codec::utils::Bytes;
use pallas_crypto::hash::Hasher;
use pallas_crypto::key::ed25519::{PublicKey, SecretKey, Signature};
use pallas_primitives::conway::{NetworkId, PlutusData, Redeemers, Tx, VKeyWitness, Value};
use pallas_primitives::Fragment;
use serde_json::{json, Value as Json};
use staging::{
    describe, hex, package, staged, statement, stderr, stdout, succeeded, unhex, Scratch,
};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};
use verifiable_encryption_onchain_evaluation::evaluate::{evaluate_within, Outcome};
use verifiable_encryption_onchain_evaluation::fees::{minimum_deposit, transaction_fee};
use verifiable_encryption_onchain_evaluation::parameters::{self, Parameters};
use verifiable_encryption_onchain_evaluation::script::{accepts_everything, from_blueprint};
use verifiable_encryption_onchain_evaluation::signed::{
    least_lovelace, ledger_size, output as cbor_output, script_address, Utxo,
};
use verifiable_encryption_onchain_evaluation::transaction::{Built, Script};

#[path = "support/fake_koios.rs"]
mod fake_koios;
#[path = "support/staging.rs"]
mod staging;

/// The sentence the issue fixes, typed here and nowhere else in the tests.
const NOTICE: &str =
    "development keys, test networks only, whoever ran the setup could forge attestations";

/// The committed parameters, in the format of the Koios service. The commands read the format
/// `cardano-cli query protocol-parameters` writes; `node_parameters` converts these into it.
const KOIOS_PARAMETERS: &str = include_str!("../protocol-parameters/preprod-epoch-329.json");

const FUNDING: ([u8; 32], u64) = ([0xa1; 32], 0);
const SPARE: ([u8; 32], u64) = ([0xa2; 32], 0);
const REFERENCE: ([u8; 32], u64) = ([0xb1; 32], 0);
const FUNDING_LOVELACE: u64 = 1_000_000_000;
const SPARE_LOVELACE: u64 = 20_000_000;
const REFERENCE_LOVELACE: u64 = 30_000_000;

/// What a command said when it refused: its own words, not the usage the program prints for a command it does not know.
fn refusal(output: &Output) -> String {
    assert!(!output.status.success(), "accepted: {}", describe(output));
    let message = stderr(output);
    assert!(
        message.starts_with("verifiable-encryption: ") && !message.contains("usage:"),
        "not a refusal by the command: {}",
        describe(output)
    );
    assert_eq!(
        stdout(output).lines().next(),
        Some(NOTICE),
        "the command did not begin with the notice: {}",
        describe(output)
    );
    message
}

/// The sender's signing key: a test key that protects nothing.
/// The 32 bytes of the signing key: a hash of a label, so that the key is public and protects nothing.
fn secret_bytes() -> [u8; 32] {
    *Hasher::<256>::hash(b"chain commands test: a public key that protects nothing")
}

fn sender_key() -> SecretKey {
    SecretKey::from(secret_bytes())
}

fn sender_hash() -> [u8; 28] {
    *Hasher::<224>::hash(sender_key().public_key().as_ref())
}

/// An enterprise address: network id 0 for a test network, 1 for mainnet.
fn enterprise(network_id: u8, header_high: u8, hash: &[u8; 28]) -> Vec<u8> {
    let mut address = vec![header_high << 4 | network_id];
    address.extend_from_slice(hash);
    address
}

fn bech32(address: &[u8]) -> String {
    Address::from_bytes(address).unwrap().to_bech32().unwrap()
}

/// The text envelope `cardano-cli` writes a signing key in.
fn signing_key_file() -> Vec<u8> {
    let mut cbor = vec![0x58, 0x20];
    cbor.extend_from_slice(&secret_bytes());
    json!({"type": "PaymentSigningKeyShelley_ed25519", "description": "Payment Signing Key", "cborHex": hex(&cbor)})
        .to_string()
        .into_bytes()
}

/// The protocol parameters as `cardano-cli query protocol-parameters` writes them, made from the
/// committed parameters.
fn node_parameters() -> String {
    let koios: Json = serde_json::from_str(KOIOS_PARAMETERS).unwrap();
    let p = &koios["parameters"];
    let number = |key: &str| -> Json {
        match &p[key] {
            Json::String(text) => json!(text.parse::<u64>().unwrap()),
            other => other.clone(),
        }
    };
    json!({
        "txFeePerByte": number("min_fee_a"),
        "txFeeFixed": number("min_fee_b"),
        "utxoCostPerByte": number("coins_per_utxo_size"),
        "executionUnitPrices": {"priceMemory": p["price_mem"], "priceSteps": p["price_step"]},
        "maxTxExecutionUnits": {"memory": p["max_tx_ex_mem"], "steps": p["max_tx_ex_steps"]},
        "maxBlockExecutionUnits": {"memory": p["max_block_ex_mem"], "steps": p["max_block_ex_steps"]},
        "maxTxSize": p["max_tx_size"],
        "maxValueSize": p["max_val_size"],
        "collateralPercentage": p["collateral_percent"],
        "maxCollateralInputs": p["max_collateral_inputs"],
        "minFeeRefScriptCostPerByte": p["min_fee_ref_script_cost_per_byte"],
        "costModels": {"PlutusV3": p["cost_models"]["PlutusV3"]},
        "protocolVersion": {"major": 10, "minor": 0}
    })
    .to_string()
}

fn koios_parameters() -> Parameters {
    parameters::read(KOIOS_PARAMETERS).expect("the committed parameters")
}

/// The `cardano-cli query utxo --output-json` entry of an output.
fn utxo_entry(address: &[u8], lovelace: u64, script: Option<&Script>) -> Json {
    let reference_script = script.map(|script| {
        // `cardano-cli` writes the bytes the ledger holds, as the real document of the live test shows.
        json!({
            "script": {"cborHex": hex(&script.0), "description": "", "type": "PlutusScriptV3"},
            "scriptLanguage": "PlutusScriptLanguage PlutusScriptV3"
        })
    });
    json!({
        "address": bech32(address),
        "datum": null,
        "datumhash": null,
        "inlineDatum": null,
        "inlineDatumRaw": null,
        "referenceScript": reference_script,
        "value": {"lovelace": lovelace}
    })
}

fn reference_text(reference: &([u8; 32], u64)) -> String {
    format!("{}#{}", hex(&reference.0), reference.1)
}

/// The blueprint's compiled scripts: the policy before its key is applied and the script that
/// locks the output the policy is published in.
fn compiled() -> (Script, Script) {
    let blueprint = std::fs::read_to_string(
        package("VERIFIABLE_ENCRYPTION_COMPILED_POLICY").join("recipient-policy.json"),
    )
    .unwrap();
    (
        from_blueprint(&blueprint, "recipient_policy.recipient_policy.mint")
            .unwrap()
            .0,
        from_blueprint(&blueprint, "always_refusing.always_refusing.spend")
            .unwrap()
            .0,
    )
}

/// What an output at the address that locks the policy holds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Published {
    /// The applied policy of the statement's key.
    Policy,
    /// Another script.
    Another,
    /// No script.
    Nothing,
    /// Nothing is there: the output is not in the document.
    Absent,
    /// The applied policy, in an output on the other kind of network than the sender's.
    PolicyOnAnotherNetwork,
}

/// A case of one command: a staged archive, the statement, the parameters and the UTxOs.
struct Case {
    scratch: Scratch,
    network: &'static str,
    /// The network id of the addresses of the inputs.
    address_network: u8,
    published: Published,
    /// The magic of the network the stand-in node belongs to.
    magic: u64,
}

impl Case {
    fn new() -> Case {
        let scratch = staged();
        let statement = statement();
        scratch.write("recipient.key", &statement.key);
        scratch.write("public-inputs", &statement.public_inputs);
        scratch.write("proof", &statement.proof);
        scratch.write("signing.skey", &signing_key_file());
        Case {
            scratch,
            network: "local",
            address_network: 0,
            published: Published::Policy,
            magic: 42,
        }
    }

    fn on(mut self, network: &'static str, address_network: u8) -> Case {
        self.network = network;
        self.address_network = address_network;
        self.magic = match network {
            "local" => 42,
            "preprod" => 1,
            _ => 764_824_073,
        };
        self
    }

    /// The stand-in node belongs to a network of another magic than the one the command states.
    fn answering_for_magic(mut self, magic: u64) -> Case {
        self.magic = magic;
        self
    }

    fn publishing(mut self, published: Published) -> Case {
        self.published = published;
        self
    }

    fn sender_address(&self) -> Vec<u8> {
        enterprise(self.address_network, 6, &sender_hash())
    }

    /// The applied policy and its id, as `policy-id` makes them.
    fn applied(&self) -> (Script, String) {
        let output = succeeded(self.scratch.run(&["policy-id", "recipient.key", "applied"]));
        let id = stdout(&output)
            .lines()
            .find_map(|line| line.strip_prefix("policy id: ").map(str::to_string))
            .expect("a policy id");
        let script = unhex(
            std::fs::read_to_string(self.scratch.path("applied"))
                .unwrap()
                .trim(),
        );
        (Script(script), id)
    }

    fn refusing_address(&self) -> Vec<u8> {
        self.lock_on(self.address_network)
    }

    fn lock_on(&self, network_id: u8) -> Vec<u8> {
        let mut address = script_address(&compiled().1);
        address[0] = (address[0] & 0xf0) | network_id;
        address
    }

    /// The document `query utxo` writes for the funding, the spare output and the output that holds
    /// the policy.
    fn utxo_document(&self) -> serde_json::Map<String, Json> {
        let mut document = serde_json::Map::new();
        document.insert(
            reference_text(&FUNDING),
            utxo_entry(&self.sender_address(), FUNDING_LOVELACE, None),
        );
        document.insert(
            reference_text(&SPARE),
            utxo_entry(&self.sender_address(), SPARE_LOVELACE, None),
        );
        let held = match self.published {
            Published::Policy | Published::PolicyOnAnotherNetwork => Some(Some(self.applied().0)),
            Published::Another => Some(Some(accepts_everything().unwrap())),
            Published::Nothing => Some(None),
            Published::Absent => None,
        };
        if let Some(script) = held {
            document.insert(
                reference_text(&REFERENCE),
                utxo_entry(
                    &self.lock_on(if self.published == Published::PolicyOnAnotherNetwork {
                        1 - self.address_network
                    } else {
                        self.address_network
                    }),
                    REFERENCE_LOVELACE,
                    script.as_ref(),
                ),
            );
        }
        document
    }

    fn write_utxos(&self) {
        let document = self.utxo_document();
        let directory = self.scratch.path("stand-in");
        std::fs::create_dir_all(&directory).unwrap();
        self.scratch.write(
            "stand-in/utxos.json",
            Json::Object(document).to_string().as_bytes(),
        );
        self.scratch
            .write("stand-in/parameters.json", node_parameters().as_bytes());
        self.scratch
            .write("stand-in/magic", self.magic.to_string().as_bytes());
        let program = self.stand_in_path();
        if !Path::new(&program).exists() {
            self.scratch
                .write("stand-in/cardano-cli", STAND_IN.as_bytes());
            std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
            warm(&program);
        }
    }

    /// The stand-in for `cardano-cli`: the program the commands are told to ask.
    fn stand_in_path(&self) -> String {
        self.scratch
            .path("stand-in/cardano-cli")
            .display()
            .to_string()
    }

    fn publish(&self, extra: &[&str]) -> Output {
        self.write_utxos();
        let stand_in = self.stand_in_path();
        let funding = reference_text(&FUNDING);
        let mut arguments = vec![
            "publish-policy",
            "--network",
            self.network,
            "--recipient-key",
            "recipient.key",
            "--node-socket",
            "node.sock",
            "--cardano-cli",
            &stand_in,
            "--funding",
            &funding,
        ];
        arguments.extend_from_slice(extra);
        arguments.push("publication.tx");
        self.scratch.run(&arguments)
    }

    fn mint(&self, extra: &[&str]) -> Output {
        self.write_utxos();
        let stand_in = self.stand_in_path();
        let funding = reference_text(&FUNDING);
        let reference = reference_text(&REFERENCE);
        let mut arguments = vec![
            "mint",
            "--network",
            self.network,
            "--recipient-key",
            "recipient.key",
            "--public-inputs",
            "public-inputs",
            "--proof",
            "proof",
            "--reference-output",
            &reference,
            "--node-socket",
            "node.sock",
            "--cardano-cli",
            &stand_in,
            "--funding",
            &funding,
        ];
        arguments.extend_from_slice(extra);
        arguments.push("mint.tx");
        self.scratch.run(&arguments)
    }

    /// What Koios answers to `utxo_info` for the outputs of this case: each as the service writes it,
    /// and none for a reference it does not hold.
    fn koios_outputs(document: &serde_json::Map<String, Json>, asked: &Json) -> Json {
        let mut found = Vec::new();
        for reference in asked["_utxo_refs"]
            .as_array()
            .expect("references asked for")
        {
            let reference = reference.as_str().unwrap();
            let Some(entry) = document.get(reference) else {
                continue;
            };
            let (transaction, index) = reference.split_once('#').unwrap();
            let script = entry["referenceScript"]["script"]["cborHex"]
                .as_str()
                .map(|bytes| {
                    json!({
                        "hash": hex(&Script(unhex(bytes)).hash()),
                        "size": unhex(bytes).len(),
                        "type": "plutusV3",
                        "bytes": bytes,
                        "value": null
                    })
                });
            found.push(json!({
                "tx_hash": transaction,
                "tx_index": index.parse::<u64>().unwrap(),
                "address": entry["address"],
                "value": entry["value"]["lovelace"].as_u64().unwrap().to_string(),
                "asset_list": [],
                "reference_script": script,
                "is_spent": false
            }));
        }
        Json::Array(found)
    }

    /// A Koios service that holds what the stand-in node holds, and says that its genesis has this
    /// network magic.
    fn koios(&self, genesis_magic: &str) -> FakeKoios {
        let document = self.utxo_document();
        let genesis = json!([{"networkmagic": genesis_magic, "networkid": "Testnet"}]).to_string();
        FakeKoios::answering(move |seen| {
            let line = seen.request_line.as_str();
            if line.starts_with("GET /api/v1/genesis") {
                Reply::Body(genesis.clone())
            } else if line.starts_with("GET /api/v1/cli_protocol_params") {
                Reply::Body(node_parameters())
            } else if line.starts_with("POST /api/v1/utxo_info") {
                let asked: Json = serde_json::from_str(&seen.body).unwrap();
                Reply::Body(Case::koios_outputs(&document, &asked).to_string())
            } else {
                Reply::Status(404, format!("no such request: {line}"))
            }
        })
    }

    fn publish_through(&self, koios: &FakeKoios, extra: &[&str], file: &str) -> Output {
        let funding = reference_text(&FUNDING);
        let mut arguments = vec![
            "publish-policy",
            "--network",
            self.network,
            "--recipient-key",
            "recipient.key",
            "--koios-url",
            &koios.base,
            "--funding",
            &funding,
        ];
        arguments.extend_from_slice(extra);
        arguments.push(file);
        self.scratch.run(&arguments)
    }

    fn mint_through(&self, koios: &FakeKoios, extra: &[&str], file: &str) -> Output {
        let funding = reference_text(&FUNDING);
        let reference = reference_text(&REFERENCE);
        let mut arguments = vec![
            "mint",
            "--network",
            self.network,
            "--recipient-key",
            "recipient.key",
            "--public-inputs",
            "public-inputs",
            "--proof",
            "proof",
            "--reference-output",
            &reference,
            "--koios-url",
            &koios.base,
            "--funding",
            &funding,
        ];
        arguments.extend_from_slice(extra);
        arguments.push(file);
        self.scratch.run(&arguments)
    }

    fn transaction(&self, name: &str) -> (String, Vec<u8>) {
        let envelope: Json =
            serde_json::from_slice(&std::fs::read(self.scratch.path(name)).unwrap()).unwrap();
        (
            envelope["type"].as_str().unwrap().to_string(),
            unhex(envelope["cborHex"].as_str().unwrap()),
        )
    }
}

fn decode(bytes: &[u8]) -> Tx {
    Tx::decode_fragment(bytes).expect("a Conway transaction")
}

fn witness_count(tx: &Tx) -> usize {
    tx.transaction_witness_set
        .vkeywitness
        .as_ref()
        .map_or(0, |witnesses| witnesses.iter().count())
}

/// The transaction with one signature of the right size added: what the sender's signature makes of
/// its size.
fn with_one_witness(bytes: &[u8]) -> Vec<u8> {
    let mut tx = decode(bytes);
    tx.transaction_witness_set.vkeywitness = Some(
        pallas_primitives::NonEmptySet::from_vec(vec![VKeyWitness {
            vkey: Bytes::from(vec![0u8; 32]),
            signature: Bytes::from(vec![0u8; 64]),
        }])
        .unwrap(),
    );
    tx.encode_fragment().unwrap()
}

fn id_of(tx: &Tx) -> [u8; 32] {
    let mut body = Vec::new();
    pallas_codec::minicbor::encode(&tx.transaction_body, &mut body).expect("a body encodes");
    *Hasher::<256>::hash(&body)
}

/// Every output of a transaction as (address bytes, lovelace, assets as (policy, name, quantity),
/// whether it carries a script).
struct Out {
    address: Vec<u8>,
    lovelace: u64,
    assets: Vec<([u8; 28], Vec<u8>, u64)>,
    script: Option<Vec<u8>>,
}

fn outputs(tx: &Tx) -> Vec<Out> {
    tx.transaction_body
        .outputs
        .iter()
        .map(|output| match output {
            pallas_primitives::conway::TransactionOutput::PostAlonzo(output) => {
                let (lovelace, assets) = match &output.value {
                    Value::Coin(lovelace) => (*lovelace, vec![]),
                    Value::Multiasset(lovelace, assets) => (
                        *lovelace,
                        assets
                            .iter()
                            .flat_map(|(policy, names)| {
                                names.iter().map(move |(name, quantity)| {
                                    (**policy, name.to_vec(), u64::from(*quantity))
                                })
                            })
                            .collect(),
                    ),
                };
                let script = output.script_ref.as_ref().map(|wrapped| match &wrapped.0 {
                    pallas_primitives::conway::ScriptRef::PlutusV3Script(script) => {
                        script.0.to_vec()
                    }
                    other => panic!("a script of another language: {other:?}"),
                });
                Out {
                    address: output.address.to_vec(),
                    lovelace,
                    assets,
                    script,
                }
            }
            other => panic!("an output of the old shape: {other:?}"),
        })
        .collect()
}

/// The (transaction id, index) of each input of a set.
fn references<'a>(
    inputs: impl Iterator<Item = &'a pallas_primitives::conway::TransactionInput>,
) -> Vec<([u8; 32], u64)> {
    inputs
        .map(|input| (*input.transaction_id, input.index))
        .collect()
}

/// The Plutus data of the redeemers, with the units each is written with.
fn redeemers(tx: &Tx) -> Vec<(u32, PlutusData, (u64, u64))> {
    match tx.transaction_witness_set.redeemer.as_ref() {
        None => vec![],
        Some(Redeemers::List(list)) => list
            .iter()
            .map(|redeemer| {
                (
                    redeemer.index,
                    redeemer.data.clone(),
                    (redeemer.ex_units.mem, redeemer.ex_units.steps),
                )
            })
            .collect(),
        Some(Redeemers::Map(map)) => map
            .iter()
            .map(|(key, value)| {
                (
                    key.index,
                    value.data.clone(),
                    (value.ex_units.mem, value.ex_units.steps),
                )
            })
            .collect(),
    }
}

fn verifies(tx: &Tx, witness: &VKeyWitness) -> bool {
    let key: [u8; 32] = witness.vkey.to_vec().try_into().unwrap();
    let signature: [u8; 64] = witness.signature.to_vec().try_into().unwrap();
    PublicKey::from(key).verify(id_of(tx), &Signature::from(signature))
}

/// The refusing script's hash and the applied policy's hash, as an address' payload.
fn policy_id_bytes(id: &str) -> [u8; 28] {
    unhex(id).try_into().unwrap()
}

// ---------------------------------------------------------------------------------------------
// The commands are listed with their arguments.

#[test]
fn the_usage_lists_both_commands_with_their_arguments() {
    let scratch = staged();
    let output = scratch.run(&[]);
    assert!(!output.status.success());
    let message = stderr(&output);
    assert!(
        message.contains("need a source of the stated network"),
        "the usage says where the chain is read: {message}"
    );
    for line in [
        "verifiable-encryption publish-policy --network NETWORK --recipient-key RECIPIENT-KEY-FILE (--node-socket SOCKET [--cardano-cli PROGRAM] | --koios-url URL) --funding TRANSACTION-ID#INDEX [--signing-key SIGNING-KEY-FILE] TRANSACTION-FILE",
        "verifiable-encryption mint --network NETWORK --recipient-key RECIPIENT-KEY-FILE --public-inputs PUBLIC-INPUTS-FILE --proof PROOF-FILE --reference-output TRANSACTION-ID#INDEX (--node-socket SOCKET [--cardano-cli PROGRAM] | --koios-url URL) --funding TRANSACTION-ID#INDEX [--collateral TRANSACTION-ID#INDEX] [--policy-id POLICY-ID] [--signing-key SIGNING-KEY-FILE] TRANSACTION-FILE",
    ] {
        assert!(message.contains(line), "the usage lacks {line}: {message}");
    }
}

// ---------------------------------------------------------------------------------------------
// publish-policy

#[test]
fn a_publication_is_unsigned_and_holds_the_applied_policy_in_an_output_locked_by_the_refusing_script(
) {
    let case = Case::new().publishing(Published::Absent);
    let output = succeeded(case.publish(&[]));
    assert_eq!(
        stdout(&output).lines().next(),
        Some(NOTICE),
        "{}",
        describe(&output)
    );
    let (kind, bytes) = case.transaction("publication.tx");
    assert_eq!(kind, "Unwitnessed Tx ConwayEra");
    let tx = decode(&bytes);
    assert_eq!(
        witness_count(&tx),
        0,
        "an unsigned transaction carries no signature"
    );
    assert_eq!(references(tx.transaction_body.inputs.iter()), vec![FUNDING]);

    let (policy, id) = case.applied();
    let outputs = outputs(&tx);
    let held = outputs
        .iter()
        .find(|out| out.script.is_some())
        .expect("an output holds a script");
    assert_eq!(
        held.script.as_deref(),
        Some(policy.0.as_slice()),
        "the applied policy, byte for byte"
    );
    assert_eq!(
        policy.hash(),
        policy_id_bytes(&id),
        "the script's hash is the policy id policy-id prints"
    );
    assert_eq!(
        held.address,
        case.refusing_address(),
        "locked by the always-refusing script"
    );
    assert!(held.assets.is_empty());
    assert!(
        tx.transaction_body.mint.is_none(),
        "a publication mints nothing"
    );
}

#[test]
fn a_publication_deposits_the_least_ada_and_pays_the_least_fee_and_returns_the_rest() {
    let case = Case::new().publishing(Published::Absent);
    succeeded(case.publish(&[]));
    let (_, bytes) = case.transaction("publication.tx");
    let tx = decode(&bytes);
    let fees = koios_parameters().fees;
    let (policy, _) = case.applied();
    let outputs = outputs(&tx);
    let held = outputs.iter().find(|out| out.script.is_some()).unwrap();
    let reference_output =
        |lovelace| cbor_output(&case.refusing_address(), lovelace, &None, Some(&policy));
    let (least, _) = least_lovelace(&fees, reference_output).unwrap();
    assert_eq!(
        held.lovelace, least,
        "the deposit is the least the ledger allows"
    );
    assert!(
        minimum_deposit(&fees, &reference_output(held.lovelace - 1)) > held.lovelace - 1,
        "one lovelace less is below the minimum"
    );
    // The fee is the least for the transaction with the signature the sender will add.
    let signed_size = ledger_size(&with_one_witness(&bytes));
    let fee = tx.transaction_body.fee;
    assert_eq!(fee, transaction_fee(&fees, signed_size, 0, 0, 0));
    // The funding is spent whole: the deposit, the fee and the change.
    let change = outputs
        .iter()
        .find(|out| out.script.is_none())
        .expect("a change output");
    assert_eq!(
        change.address,
        case.sender_address(),
        "the change goes back to the funding address"
    );
    assert_eq!(held.lovelace + change.lovelace + fee, FUNDING_LOVELACE);
}

#[test]
fn a_publication_is_signed_with_a_key_file_on_a_test_network_and_is_the_same_transaction() {
    let case = Case::new().publishing(Published::Absent);
    succeeded(case.publish(&[]));
    let (_, unsigned) = case.transaction("publication.tx");
    std::fs::remove_file(case.scratch.path("publication.tx")).unwrap();
    succeeded(case.publish(&["--signing-key", "signing.skey"]));
    let (kind, signed) = case.transaction("publication.tx");
    assert_eq!(kind, "Witnessed Tx ConwayEra");
    let (unsigned, signed) = (decode(&unsigned), decode(&signed));
    assert_eq!(
        id_of(&unsigned),
        id_of(&signed),
        "signing adds a witness and changes nothing else"
    );
    let witnesses: Vec<&VKeyWitness> = signed
        .transaction_witness_set
        .vkeywitness
        .as_ref()
        .unwrap()
        .iter()
        .collect();
    assert_eq!(witnesses.len(), 1);
    assert_eq!(
        witnesses[0].vkey.to_vec(),
        sender_key().public_key().as_ref().to_vec()
    );
    assert!(
        verifies(&signed, witnesses[0]),
        "the signature is over the transaction id"
    );
}

#[test]
fn signing_is_refused_on_mainnet_and_nothing_is_written() {
    let case = Case::new().on("mainnet", 1).publishing(Published::Absent);
    let output = case.publish(&["--signing-key", "signing.skey"]);
    assert!(
        refusal(&output).contains("mainnet"),
        "the refusal names the network: {}",
        describe(&output)
    );
    assert!(
        !case.scratch.path("publication.tx").exists(),
        "nothing is written"
    );
    // The control: the same command with the same key on a test network signs.
    let control = Case::new().publishing(Published::Absent);
    succeeded(control.publish(&["--signing-key", "signing.skey"]));
    assert!(control.scratch.path("publication.tx").exists());
}

#[test]
fn an_unsigned_publication_is_written_for_mainnet() {
    let case = Case::new().on("mainnet", 1).publishing(Published::Absent);
    succeeded(case.publish(&[]));
    let (kind, bytes) = case.transaction("publication.tx");
    assert_eq!(kind, "Unwitnessed Tx ConwayEra");
    let tx = decode(&bytes);
    assert_eq!(tx.transaction_body.network_id, Some(NetworkId::Mainnet));
    let held = outputs(&tx)
        .into_iter()
        .find(|out| out.script.is_some())
        .unwrap();
    assert_eq!(
        held.address,
        case.refusing_address(),
        "the lock is on the network of the transaction"
    );
}

#[test]
fn a_key_that_is_not_a_point_of_the_subgroup_is_refused_and_nothing_is_written() {
    let case = Case::new().publishing(Published::Absent);
    case.scratch.write("recipient.key", &[0u8; 64]);
    let output = case.publish(&[]);
    assert!(
        refusal(&output).contains("recipient key"),
        "{}",
        describe(&output)
    );
    assert!(!case.scratch.path("publication.tx").exists());
}

#[test]
fn a_funding_output_that_is_not_in_the_document_is_refused_and_nothing_is_written() {
    let case = Case::new().publishing(Published::Absent);
    case.write_utxos();
    let stand_in = case.stand_in_path();
    let missing = reference_text(&([0xee; 32], 0));
    let output = case.scratch.run(&[
        "publish-policy",
        "--network",
        "local",
        "--recipient-key",
        "recipient.key",
        "--node-socket",
        "node.sock",
        "--cardano-cli",
        &stand_in,
        "--funding",
        &missing,
        "publication.tx",
    ]);
    assert!(refusal(&output).contains(&missing), "{}", describe(&output));
    assert!(!case.scratch.path("publication.tx").exists());
}

// ---------------------------------------------------------------------------------------------
// mint

/// The name the statement's mint has, from the public inputs: Blake2b-256 of the ephemeral point,
/// the digest of the body and the hash of the plaintext, each as the 32-byte word of the file.
fn token_name(public_inputs: &[u8]) -> Vec<u8> {
    Hasher::<256>::hash(&public_inputs[64..192]).to_vec()
}

/// The resolved inputs of a mint, made from what the case put in the document: each reference and
/// the output it resolves to, in the CBOR of the ledger.
fn resolved(case: &Case) -> Vec<(Vec<u8>, Vec<u8>)> {
    let utxo = |reference: &([u8; 32], u64), output: Vec<u8>| {
        let utxo = Utxo {
            transaction: reference.0,
            index: reference.1,
            output,
        };
        (utxo.reference(), utxo.output)
    };
    let (policy, _) = case.applied();
    vec![
        utxo(
            &FUNDING,
            cbor_output(&case.sender_address(), FUNDING_LOVELACE, &None, None),
        ),
        utxo(
            &SPARE,
            cbor_output(&case.sender_address(), SPARE_LOVELACE, &None, None),
        ),
        utxo(
            &REFERENCE,
            cbor_output(
                &case.refusing_address(),
                REFERENCE_LOVELACE,
                &None,
                Some(&policy),
            ),
        ),
    ]
}

/// What a second evaluation of these exact bytes spends, and whether the policy accepts.
fn evaluation(case: &Case, bytes: &[u8]) -> Outcome {
    let parameters = koios_parameters();
    evaluate_within(
        &Built {
            transaction: bytes.to_vec(),
            resolved: resolved(case),
        },
        &parameters,
        &parameters.cost_model,
        0,
        (1 << 60, 1 << 60),
        true,
    )
    .expect("the transaction evaluates")
}

#[test]
fn a_mint_prints_what_it_will_mint_before_it_writes_the_transaction() {
    let case = Case::new();
    let output = succeeded(case.mint(&[]));
    let (_, id) = case.applied();
    let statement = statement();
    let text = stdout(&output);
    let summary_end = text
        .find("transaction written")
        .expect("the result is said after the writing");
    let summary = &text[..summary_end];
    for (what, value) in [
        ("key", hex(&statement.key)),
        ("policy id", id),
        ("reference output", reference_text(&REFERENCE)),
        ("network", "local".to_string()),
        ("token name", hex(&token_name(&statement.public_inputs))),
        ("quantity", "1".to_string()),
    ] {
        assert!(
            summary
                .lines()
                .any(|line| line == format!("{what}: {value}")),
            "the summary lacks '{what}: {value}' before the writing: {text}"
        );
    }
}

#[test]
fn a_mint_whose_transaction_cannot_be_written_has_said_its_summary_and_written_nothing() {
    let case = Case::new();
    case.write_utxos();
    let stand_in = case.stand_in_path();
    let funding = reference_text(&FUNDING);
    let reference = reference_text(&REFERENCE);
    let output = case.scratch.run(&[
        "mint",
        "--network",
        "local",
        "--recipient-key",
        "recipient.key",
        "--public-inputs",
        "public-inputs",
        "--proof",
        "proof",
        "--reference-output",
        &reference,
        "--node-socket",
        "node.sock",
        "--cardano-cli",
        &stand_in,
        "--funding",
        &funding,
        "no-such-directory/mint.tx",
    ]);
    assert!(
        refusal(&output).contains("cannot write"),
        "{}",
        describe(&output)
    );
    assert!(
        stdout(&output).contains("token name: "),
        "the summary comes before the writing: {}",
        describe(&output)
    );
    assert!(!case.scratch.path("no-such-directory").exists());
}

#[test]
fn a_mint_is_one_token_of_quantity_one_under_the_policy_naming_the_reference_output_and_carrying_no_script(
) {
    let case = Case::new();
    succeeded(case.mint(&[]));
    let (kind, bytes) = case.transaction("mint.tx");
    assert_eq!(kind, "Unwitnessed Tx ConwayEra");
    let tx = decode(&bytes);
    assert_eq!(witness_count(&tx), 0);
    let (policy, id) = case.applied();
    let statement = statement();
    // The mint field: exactly one policy, exactly one name, quantity one.
    let mint: Vec<(Vec<u8>, Vec<u8>, i64)> = tx
        .transaction_body
        .mint
        .as_ref()
        .expect("a mint field")
        .iter()
        .flat_map(|(policy, names)| {
            names
                .iter()
                .map(move |(name, quantity)| (policy.to_vec(), name.to_vec(), i64::from(*quantity)))
        })
        .collect();
    assert_eq!(
        mint,
        vec![(unhex(&id), token_name(&statement.public_inputs), 1)],
        "the entries under the policy are exactly [(name, 1)]"
    );
    assert_eq!(policy.hash().to_vec(), unhex(&id));
    // The output is named as a reference input, the policy is not carried.
    assert_eq!(
        references(
            tx.transaction_body
                .reference_inputs
                .as_ref()
                .unwrap()
                .iter()
        ),
        vec![REFERENCE]
    );
    assert!(
        tx.transaction_witness_set.plutus_v3_script.is_none(),
        "no script is carried"
    );
    assert_eq!(references(tx.transaction_body.inputs.iter()), vec![FUNDING]);
    let collateral = references(tx.transaction_body.collateral.as_ref().unwrap().iter());
    assert_eq!(
        collateral,
        vec![FUNDING],
        "without a named collateral the funding is it"
    );
    // The token is paid to the sender.
    let outs = outputs(&tx);
    let token = outs
        .iter()
        .find(|out| !out.assets.is_empty())
        .expect("a token output");
    assert_eq!(token.address, case.sender_address());
    assert_eq!(
        token.assets,
        vec![(
            policy_id_bytes(&id),
            token_name(&statement.public_inputs),
            1
        )]
    );
    // The redeemer: the statement's four words and the proof, as the files hold them.
    let words: Vec<PlutusData> = statement.public_inputs[64..192]
        .chunks(32)
        .map(|word| PlutusData::BoundedBytes(word.to_vec().into()))
        .collect();
    let proof = &statement.proof;
    let proof_data = PlutusData::Constr(pallas_primitives::conway::Constr {
        tag: 121,
        any_constructor: None,
        fields: pallas_primitives::MaybeIndefArray::Def(
            [&proof[..48], &proof[48..144], &proof[144..]]
                .iter()
                .map(|part| PlutusData::BoundedBytes(part.to_vec().into()))
                .collect(),
        ),
    });
    let expected = PlutusData::Constr(pallas_primitives::conway::Constr {
        tag: 121,
        any_constructor: None,
        fields: pallas_primitives::MaybeIndefArray::Def(
            words.into_iter().chain([proof_data]).collect(),
        ),
    });
    let found = redeemers(&tx);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].0, 0, "the mint of the first policy");
    assert_eq!(found[0].1, expected);
}

#[test]
fn a_mint_pays_the_least_fee_for_the_signed_transaction_and_returns_the_rest() {
    let case = Case::new();
    succeeded(case.mint(&[]));
    let (_, bytes) = case.transaction("mint.tx");
    let tx = decode(&bytes);
    let fees = koios_parameters().fees;
    let (policy, id) = case.applied();
    let units = redeemers(&tx)[0].2;
    let fee = tx.transaction_body.fee;
    assert_eq!(
        fee,
        transaction_fee(
            &fees,
            ledger_size(&with_one_witness(&bytes)),
            units.0,
            units.1,
            policy.0.len()
        ),
        "the fee covers the size with the signature, the units and the reference script"
    );
    let name = token_name(&statement().public_inputs);
    let token = Some((policy_id_bytes(&id), name.as_slice(), 1u64));
    let (least, _) = least_lovelace(&fees, |lovelace| {
        cbor_output(&case.sender_address(), lovelace, &token, None)
    })
    .unwrap();
    let outs = outputs(&tx);
    let carrying = outs.iter().find(|out| !out.assets.is_empty()).unwrap();
    assert_eq!(
        carrying.lovelace, least,
        "the token output holds the least ada"
    );
    let change = outs
        .iter()
        .find(|out| out.assets.is_empty())
        .expect("change");
    assert_eq!(change.address, case.sender_address());
    assert_eq!(carrying.lovelace + change.lovelace + fee, FUNDING_LOVELACE);
}

#[test]
fn the_units_written_in_the_mint_are_those_a_second_evaluation_of_its_exact_bytes_spends() {
    let case = Case::new();
    succeeded(case.mint(&[]));
    let (_, bytes) = case.transaction("mint.tx");
    let written = redeemers(&decode(&bytes))[0].2;
    match evaluation(&case, &bytes) {
        Outcome::Accepted { steps, memory } => {
            assert_eq!(
                written,
                (memory, steps),
                "written (memory, steps) against evaluated"
            );
            assert!(steps > 0 && memory > 0);
        }
        Outcome::Refused { message, .. } => panic!("the policy refused the mint: {message}"),
    }
    // The control: the same bytes with one unit of memory more written are told apart.
    let mut tx = decode(&bytes);
    let altered = match tx.transaction_witness_set.redeemer.take().unwrap() {
        Redeemers::List(list) => {
            let mut list: Vec<_> = list.to_vec();
            list[0].ex_units.mem += 1;
            Redeemers::List(pallas_primitives::MaybeIndefArray::Def(list))
        }
        Redeemers::Map(_) => panic!("a map of redeemers"),
    };
    tx.transaction_witness_set.redeemer = Some(altered);
    let altered_written = redeemers(&tx)[0].2;
    assert_ne!(altered_written, written);
    let evaluated = match evaluation(&case, &tx.encode_fragment().unwrap()) {
        Outcome::Accepted { steps, memory } => (memory, steps),
        other => panic!("{other:?}"),
    };
    assert_ne!(
        altered_written, evaluated,
        "a written unit off by one is not the evaluated one"
    );
    assert_eq!(written, evaluated);
}

#[test]
fn a_mint_is_signed_on_a_test_network_and_refused_on_mainnet() {
    let case = Case::new();
    succeeded(case.mint(&["--signing-key", "signing.skey"]));
    let (kind, bytes) = case.transaction("mint.tx");
    assert_eq!(kind, "Witnessed Tx ConwayEra");
    let tx = decode(&bytes);
    let witnesses: Vec<&VKeyWitness> = tx
        .transaction_witness_set
        .vkeywitness
        .as_ref()
        .unwrap()
        .iter()
        .collect();
    assert_eq!(witnesses.len(), 1);
    assert!(verifies(&tx, witnesses[0]));

    let mainnet = Case::new().on("mainnet", 1);
    let output = mainnet.mint(&["--signing-key", "signing.skey"]);
    assert!(
        refusal(&output).contains("mainnet"),
        "{}",
        describe(&output)
    );
    assert!(!mainnet.scratch.path("mint.tx").exists());
    assert!(
        !stdout(&output).contains("token name: "),
        "refused before the summary: {}",
        describe(&output)
    );
    // Unsigned, the same mint is written for mainnet.
    succeeded(mainnet.mint(&[]));
    assert!(mainnet.scratch.path("mint.tx").exists());
}

#[test]
fn a_named_collateral_output_is_the_collateral() {
    let case = Case::new();
    let spare = reference_text(&SPARE);
    succeeded(case.mint(&["--collateral", &spare]));
    let (_, bytes) = case.transaction("mint.tx");
    let tx = decode(&bytes);
    assert_eq!(
        references(tx.transaction_body.collateral.as_ref().unwrap().iter()),
        vec![SPARE]
    );
    assert_eq!(references(tx.transaction_body.inputs.iter()), vec![FUNDING]);
}

/// A refused mint: it fails, says why, writes nothing and prints no summary.
fn assert_refused(case: &Case, extra: &[&str], reason: &str) {
    let output = case.mint(extra);
    assert!(
        refusal(&output).contains(reason),
        "wanted a refusal saying '{reason}': {}",
        describe(&output)
    );
    assert!(!case.scratch.path("mint.tx").exists(), "a file was written");
    assert!(
        !stdout(&output).contains("token name: "),
        "a summary was printed before the refusal: {}",
        describe(&output)
    );
}

#[test]
fn a_reference_output_that_is_absent_is_refused_before_anything_is_written() {
    assert_refused(
        &Case::new().publishing(Published::Absent),
        &[],
        "reference output",
    );
}

#[test]
fn a_reference_output_on_another_network_is_refused_before_anything_is_written() {
    // The sender's addresses are on a test network, the output that holds the policy is on mainnet.
    assert_refused(
        &Case::new().publishing(Published::PolicyOnAnotherNetwork),
        &[],
        "network",
    );
}

#[test]
fn a_reference_output_that_holds_another_script_is_refused_before_anything_is_written() {
    assert_refused(
        &Case::new().publishing(Published::Another),
        &[],
        "policy id",
    );
}

#[test]
fn a_reference_output_that_holds_no_script_is_refused_before_anything_is_written() {
    assert_refused(&Case::new().publishing(Published::Nothing), &[], "script");
}

#[test]
fn a_policy_id_that_differs_from_the_derived_one_is_refused_and_the_derived_one_is_accepted() {
    let case = Case::new();
    let (_, id) = case.applied();
    let mut other = unhex(&id);
    other[0] ^= 1;
    assert_refused(&case, &["--policy-id", &hex(&other)], "policy id");
    succeeded(case.mint(&["--policy-id", &id]));
    assert!(case.scratch.path("mint.tx").exists());
}

#[test]
fn public_inputs_of_another_key_are_refused_before_anything_is_written() {
    let case = Case::new();
    let mut inputs = statement().public_inputs.clone();
    inputs[0] ^= 1;
    case.scratch.write("public-inputs", &inputs);
    assert_refused(&case, &[], "key");
}

#[test]
fn a_proof_for_another_statement_is_refused_by_the_policy_before_anything_is_written() {
    let case = Case::new();
    let mut inputs = statement().public_inputs.clone();
    // The plaintext hash differs: the key is the policy's, the proof is for another statement.
    inputs[191] ^= 1;
    case.scratch.write("public-inputs", &inputs);
    assert_refused(&case, &[], "policy");
}

#[test]
fn a_mint_has_said_what_it_will_mint_before_the_signing_key_is_loaded() {
    let case = Case::new();
    // A signing key file that is not the funding address's: it is refused when it is loaded, which is
    // after the summary, and nothing is written.
    let other = json!({"type": "PaymentSigningKeyShelley_ed25519", "description": "",
        "cborHex": format!("5820{}", hex(&[7u8; 32]))});
    case.scratch
        .write("other.skey", other.to_string().as_bytes());
    let output = case.mint(&["--signing-key", "other.skey"]);
    assert!(
        refusal(&output).contains("signing key"),
        "{}",
        describe(&output)
    );
    let said = stdout(&output);
    for what in [
        "key: ",
        "policy id: ",
        "reference output: ",
        "network: ",
        "token name: ",
        "quantity: 1",
    ] {
        assert!(
            said.contains(what),
            "the summary lacks {what} before the key was loaded: {said}"
        );
    }
    assert!(!case.scratch.path("mint.tx").exists());
}

#[test]
fn a_publication_has_said_what_it_will_publish_before_the_signing_key_is_loaded() {
    let case = Case::new().publishing(Published::Absent);
    let other = json!({"type": "PaymentSigningKeyShelley_ed25519", "description": "",
        "cborHex": format!("5820{}", hex(&[7u8; 32]))});
    case.scratch
        .write("other.skey", other.to_string().as_bytes());
    let output = case.publish(&["--signing-key", "other.skey"]);
    assert!(
        refusal(&output).contains("signing key"),
        "{}",
        describe(&output)
    );
    assert!(
        stdout(&output).contains("policy id: "),
        "{}",
        describe(&output)
    );
    assert!(!case.scratch.path("publication.tx").exists());
}

/// The program the commands ask in place of `cardano-cli`, for the part of the surface they use:
/// `query utxo` and `query protocol-parameters` with the magic of a network and a socket. Like the
/// node it stands for, it refuses a connection that names another network than its own. It answers
/// `query utxo` with the whole of its document, where `cardano-cli` keeps the references asked for;
/// the live test runs the real one on the same words. Every call is kept in `calls.log`.
const STAND_IN: &str = r#"#!/bin/sh
here=$(dirname "$0")
echo "$@" >> "$here/calls.log"
subcommand="$1 $2"
magic=""
socket=""
while [ $# -gt 0 ]; do
  case "$1" in
    --testnet-magic) magic=$2; shift ;;
    --mainnet) magic=764824073 ;;
    --socket-path) socket=$2; shift ;;
  esac
  shift
done
[ -n "$socket" ] || { echo "no --socket-path" >&2; exit 2; }
[ "$magic" = "$(cat "$here/magic")" ] || { echo "the node refused the connection: the network magic $magic is not its network's" >&2; exit 1; }
case "$subcommand" in
  "query utxo") cat "$here/utxos.json" ;;
  "query protocol-parameters") cat "$here/parameters.json" ;;
  *) echo "not a command of this stand-in: $subcommand" >&2; exit 2 ;;
esac
"#;

/// Runs the stand-in until the system lets a program just written start: the descriptor that wrote it
/// can still be held, for a moment, by a child another test forked in that moment.
fn warm(program: &str) {
    for _ in 0..100 {
        match Command::new(program).arg("probe").output() {
            Err(error) if error.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            _ => return,
        }
    }
    panic!("the stand-in is still busy after five seconds");
}

// ---------------------------------------------------------------------------------------------
// The chain is asked of a node of the stated network.

fn calls(case: &Case) -> String {
    std::fs::read_to_string(case.scratch.path("stand-in/calls.log"))
        .unwrap_or_default()
        .lines()
        .filter(|line| *line != "probe")
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn a_reference_output_from_a_node_of_another_network_is_refused_and_nothing_is_written() {
    // The node answers for preprod (magic 1), the command is told the network is local: the entry for
    // the reference output is local's in every other way, and the node refuses the connection.
    let case = Case::new().answering_for_magic(1);
    let output = case.mint(&[]);
    let message = refusal(&output);
    assert!(
        message.contains("network") && message.contains("refused"),
        "{}",
        describe(&output)
    );
    assert!(!case.scratch.path("mint.tx").exists(), "a file was written");
    assert!(
        !stdout(&output).contains("token name: "),
        "a summary was printed before the refusal: {}",
        describe(&output)
    );
    // The control: the same documents, from a node that answers for the network stated.
    let control = Case::new().on("preprod", 0);
    succeed_and_find(&control);
}

fn succeed_and_find(case: &Case) {
    succeeded(case.mint(&[]));
    assert!(case.scratch.path("mint.tx").exists());
}

#[test]
fn a_publication_asked_of_a_node_of_another_network_is_refused_and_nothing_is_written() {
    let case = Case::new()
        .publishing(Published::Absent)
        .answering_for_magic(1);
    let output = case.publish(&[]);
    assert!(
        refusal(&output).contains("network"),
        "{}",
        describe(&output)
    );
    assert!(!case.scratch.path("publication.tx").exists());
}

#[test]
fn each_network_is_named_to_the_node_by_its_own_magic() {
    for (name, address_network, words) in [
        ("local", 0, "--testnet-magic 42"),
        ("preprod", 0, "--testnet-magic 1"),
        ("mainnet", 1, "--mainnet"),
    ] {
        let case = Case::new().on(name, address_network);
        succeeded(case.mint(&[]));
        let said = calls(&case);
        assert!(
            said.lines()
                .all(|line| line.contains(words) && line.contains("--socket-path")),
            "{name}: every call names the network as {words}: {said}"
        );
        assert!(
            said.lines().any(|line| line.starts_with("query utxo")),
            "{said}"
        );
        assert!(
            said.lines()
                .any(|line| line.starts_with("query protocol-parameters")),
            "{said}"
        );
        assert!(
            !said.contains("--out-file"),
            "the commands read the answer from the node's output, not from a file the caller made: {said}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Koios as the source on preprod: the same transactions, the same refusals.

#[test]
fn a_publication_read_from_koios_is_the_transaction_a_node_gives() {
    let case = Case::new().on("preprod", 0).publishing(Published::Absent);
    succeeded(case.publish(&[]));
    let koios = case.koios("1");
    succeeded(case.publish_through(&koios, &[], "publication-koios.tx"));
    let (kind, from_the_node) = case.transaction("publication.tx");
    let (_, from_koios) = case.transaction("publication-koios.tx");
    assert_eq!(kind, "Unwitnessed Tx ConwayEra");
    assert_eq!(from_koios, from_the_node);
    let asked = koios.asked();
    assert_eq!(
        asked[0], "GET /genesis",
        "the network is read before anything else"
    );
    let mut rest = asked[1..].to_vec();
    rest.sort();
    assert_eq!(rest, ["GET /cli_protocol_params", "POST /utxo_info"]);
}

#[test]
fn a_mint_read_from_koios_is_the_transaction_a_node_gives_with_the_same_summary() {
    let case = Case::new().on("preprod", 0);
    let from_the_node = succeeded(case.mint(&[]));
    let koios = case.koios("1");
    let through = succeeded(case.mint_through(&koios, &[], "mint-koios.tx"));
    assert_eq!(
        case.transaction("mint-koios.tx").1,
        case.transaction("mint.tx").1
    );
    let summary = |output: &Output| {
        stdout(output)
            .lines()
            .filter(|line| !line.starts_with("transaction written"))
            .map(str::to_string)
            .collect::<Vec<_>>()
    };
    assert_eq!(summary(&through), summary(&from_the_node));
    assert_eq!(koios.asked()[0], "GET /genesis");
}

#[test]
fn a_service_of_another_network_is_refused_by_both_commands_and_nothing_is_written() {
    for (what, magic) in [("mainnet", "764824073"), ("the local network", "42")] {
        let case = Case::new().on("preprod", 0);
        let koios = case.koios(magic);
        let published = case.publish_through(&koios, &[], "publication-koios.tx");
        let message = refusal(&published);
        assert!(
            message.contains(magic) && message.contains("magic 1"),
            "{what}: {message}"
        );
        assert!(
            !case.scratch.path("publication-koios.tx").exists(),
            "{what}"
        );
        let minted = case.mint_through(&koios, &[], "mint-koios.tx");
        assert!(refusal(&minted).contains(magic), "{what}");
        assert!(!case.scratch.path("mint-koios.tx").exists(), "{what}");
        assert!(
            koios.asked().iter().all(|asked| asked == "GET /genesis"),
            "{what}: nothing but the genesis was asked: {:?}",
            koios.asked()
        );
    }
}

#[test]
fn a_reference_output_that_koios_does_not_hold_is_refused_before_anything_is_written() {
    let case = Case::new().on("preprod", 0).publishing(Published::Absent);
    let koios = case.koios("1");
    let output = case.mint_through(&koios, &[], "mint-koios.tx");
    let message = refusal(&output);
    assert!(
        message.contains("reference output") && message.contains("is not in"),
        "{message}"
    );
    assert!(!case.scratch.path("mint-koios.tx").exists());
    assert!(
        !stdout(&output).contains("token name: "),
        "{}",
        describe(&output)
    );
}

#[test]
fn a_service_that_fails_is_refused_naming_the_request_and_nothing_is_written() {
    let case = Case::new().on("preprod", 0).publishing(Published::Absent);
    let failing = FakeKoios::answering(|seen| {
        if seen.request_line.starts_with("GET /api/v1/genesis") {
            Reply::Body(json!([{"networkmagic": "1"}]).to_string())
        } else {
            Reply::Status(500, "boom".to_string())
        }
    });
    let output = case.publish_through(&failing, &[], "publication-koios.tx");
    let message = refusal(&output);
    assert!(
        message.contains("utxo_info") && message.contains("500"),
        "{message}"
    );
    assert!(!case.scratch.path("publication-koios.tx").exists());
}

#[test]
fn exactly_one_source_is_named_and_a_node_program_goes_with_a_node_only() {
    let case = Case::new().on("preprod", 0).publishing(Published::Absent);
    let koios = case.koios("1");
    let funding = reference_text(&FUNDING);
    let run = |extra: &[&str]| {
        let mut arguments = vec![
            "publish-policy",
            "--network",
            "preprod",
            "--recipient-key",
            "recipient.key",
            "--funding",
            &funding,
        ];
        arguments.extend_from_slice(extra);
        arguments.push("publication-sources.tx");
        case.scratch.run(&arguments)
    };
    let neither = refusal(&run(&[]));
    assert!(
        neither.contains("--node-socket or --koios-url"),
        "{neither}"
    );
    let both = refusal(&run(&[
        "--node-socket",
        "node.sock",
        "--koios-url",
        &koios.base,
    ]));
    assert!(both.contains("not both"), "{both}");
    let program = refusal(&run(&[
        "--koios-url",
        &koios.base,
        "--cardano-cli",
        "cardano-cli",
    ]));
    assert!(
        program.contains("--cardano-cli goes with --node-socket"),
        "{program}"
    );
    assert!(koios.seen().is_empty(), "no source was asked");
    assert!(!case.scratch.path("publication-sources.tx").exists());
}

// ---------------------------------------------------------------------------------------------
// The pinned `cardano-cli` is in the archive, and the commands find it there without a flag.

/// The place of the tool in the archive, relative to the archive directory.
const ARCHIVE_TOOL: &str = "tools/cardano-cli";

impl Case {
    /// Puts the stand-in where the archive carries `cardano-cli`: a program that hands every word
    /// to the stand-in's own file, so the stand-in keeps its calls.
    fn with_the_tool_in_the_archive(self) -> Case {
        self.write_utxos();
        let tool = self.scratch.path(&format!("archive/{ARCHIVE_TOOL}"));
        std::fs::create_dir_all(tool.parent().unwrap()).unwrap();
        let script = format!("#!/bin/sh\nexec {} \"$@\"\n", self.stand_in_path());
        std::fs::write(&tool, script).unwrap();
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        warm(&tool.display().to_string());
        self
    }

    /// A directory whose only program is named `cardano-cli`, writes a mark when it runs and fails:
    /// whatever looks the tool up on the search path finds this one.
    fn decoy_on_the_search_path(&self) -> std::path::PathBuf {
        let directory = self.scratch.path("decoy");
        std::fs::create_dir_all(&directory).unwrap();
        let program = directory.join("cardano-cli");
        let script = format!(
            "#!/bin/sh\necho ran > {}\nexit 1\n",
            self.scratch.path("decoy-ran").display()
        );
        std::fs::write(&program, script).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        warm(&program.display().to_string());
        let _ = std::fs::remove_file(self.scratch.path("decoy-ran"));
        directory
    }

    /// `publish-policy` with no word about the program that asks the node.
    fn publish_without_a_program(&self, path: Option<&Path>) -> Output {
        let funding = reference_text(&FUNDING);
        self.scratch.run_with_path(
            &[
                "publish-policy",
                "--network",
                self.network,
                "--recipient-key",
                "recipient.key",
                "--node-socket",
                "node.sock",
                "--funding",
                &funding,
                "publication.tx",
            ],
            path,
        )
    }

    /// `mint` with no word about the program that asks the node.
    fn mint_without_a_program(&self, extra: &[&str], path: Option<&Path>) -> Output {
        let funding = reference_text(&FUNDING);
        let reference = reference_text(&REFERENCE);
        let mut arguments = vec![
            "mint",
            "--network",
            self.network,
            "--recipient-key",
            "recipient.key",
            "--public-inputs",
            "public-inputs",
            "--proof",
            "proof",
            "--reference-output",
            &reference,
            "--node-socket",
            "node.sock",
            "--funding",
            &funding,
        ];
        arguments.extend_from_slice(extra);
        arguments.push("mint.tx");
        self.scratch.run_with_path(&arguments, path)
    }
}

#[test]
fn the_commands_find_cardano_cli_in_the_archive_without_a_flag_and_not_on_the_search_path() {
    let case = Case::new()
        .publishing(Published::Absent)
        .with_the_tool_in_the_archive();
    let decoy = case.decoy_on_the_search_path();
    let output = case.publish_without_a_program(Some(&decoy));
    assert!(
        !case.scratch.path("decoy-ran").exists(),
        "the tool on the search path ran: {}",
        describe(&output)
    );
    succeeded(output);
    assert!(case.scratch.path("publication.tx").exists());
    assert!(
        calls(&case).contains("query utxo"),
        "the tool of the archive was not asked: {:?}",
        calls(&case)
    );
    assert!(
        !case.scratch.path("decoy-ran").exists(),
        "the tool on the search path ran"
    );
    let case = Case::new()
        .publishing(Published::Policy)
        .with_the_tool_in_the_archive();
    let decoy = case.decoy_on_the_search_path();
    let output = case.mint_without_a_program(&[], Some(&decoy));
    assert!(
        !case.scratch.path("decoy-ran").exists(),
        "the tool on the search path ran: {}",
        describe(&output)
    );
    succeeded(output);
    assert!(case.scratch.path("mint.tx").exists());
    assert!(calls(&case).contains("query utxo"), "{:?}", calls(&case));
    assert!(!case.scratch.path("decoy-ran").exists());
}

#[test]
fn an_archive_without_the_tool_is_refused_naming_where_it_is_looked_for_and_the_search_path_is_not_used(
) {
    let case = Case::new().publishing(Published::Absent);
    case.write_utxos();
    let decoy = case.decoy_on_the_search_path();
    let published = case.publish_without_a_program(Some(&decoy));
    let minted = case.mint_without_a_program(&[], Some(&decoy));
    assert!(
        !case.scratch.path("decoy-ran").exists(),
        "the tool on the search path ran: {} {}",
        describe(&published),
        describe(&minted)
    );
    for (what, output, file) in [
        ("publish-policy", published, "publication.tx"),
        ("mint", minted, "mint.tx"),
    ] {
        let message = refusal(&output);
        assert!(
            message.contains(ARCHIVE_TOOL) && message.contains("archive"),
            "{what} must name where the archive carries the tool: {}",
            describe(&output)
        );
        assert!(!case.scratch.path(file).exists(), "{what} wrote a file");
    }
    assert!(
        !case.scratch.path("decoy-ran").exists(),
        "the tool on the search path ran"
    );
    assert_eq!(calls(&case), "", "a node was asked");
}

// ---------------------------------------------------------------------------------------------
// Refusals come before any question to the chain, each for its own reason.

/// What a refusal before any question to the chain looks like: it says its reason, writes no file,
/// prints no summary and the node was not asked. The reason must be this one and not the other.
fn refused_before_any_query(case: &Case, output: &Output, file: &str, reason: &str, other: &str) {
    let message = refusal(output);
    assert!(
        message.contains(reason),
        "wanted a refusal saying '{reason}': {}",
        describe(output)
    );
    assert!(
        !message.contains(other),
        "the refusal for '{reason}' says '{other}', the reason of another refusal: {}",
        describe(output)
    );
    assert!(!case.scratch.path(file).exists(), "a file was written");
    assert!(
        !stdout(output).contains("token name: ") && !stdout(output).contains("deposit: "),
        "a summary was printed before the refusal: {}",
        describe(output)
    );
    assert_eq!(calls(case), "", "the node was asked before the refusal");
}

#[test]
fn a_malformed_or_invalid_key_is_refused_by_both_commands_before_any_query_and_nothing_is_written()
{
    for (what, key) in [
        ("a point that is not of the subgroup", vec![1u8; 64]),
        ("63 bytes", vec![7u8; 63]),
        ("no bytes", Vec::new()),
    ] {
        let case = Case::new().publishing(Published::Absent);
        case.scratch.write("recipient.key", &key);
        let published = case.publish(&[]);
        refused_before_any_query(
            &case,
            &published,
            "publication.tx",
            "recipient key",
            "is not the policy id",
        );
        let minted = case.mint(&[]);
        refused_before_any_query(
            &case,
            &minted,
            "mint.tx",
            "recipient key",
            "is not the policy id",
        );
        eprintln!("refused before any query: {what}");
    }
}

#[test]
fn a_policy_id_that_differs_from_the_derived_one_is_refused_before_any_query_and_the_derived_one_asks(
) {
    let case = Case::new();
    let (_, id) = case.applied();
    let mut other = unhex(&id);
    other[27] ^= 1;
    let output = case.mint(&["--policy-id", &hex(&other)]);
    refused_before_any_query(
        &case,
        &output,
        "mint.tx",
        &format!("policy id {} is not the policy id {id}", hex(&other)),
        "recipient key: ",
    );
    // The control: the derived id is accepted by the same command, which then asks the node.
    succeeded(case.mint(&["--policy-id", &id]));
    assert!(case.scratch.path("mint.tx").exists());
    assert!(calls(&case).contains("query utxo"), "{:?}", calls(&case));
}

// ---------------------------------------------------------------------------------------------
// The name the commands compute is the name of the shared vectors.

#[test]
fn the_name_a_mint_computes_for_the_vectors_example_is_the_name_of_the_vectors() {
    let corpus: Json = serde_json::from_str(
        &std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/corpus.json"))
            .unwrap(),
    )
    .unwrap();
    let example = &corpus["honest_example"];
    let text = |value: &Json| value.as_str().expect("a hexadecimal string").to_string();
    let vectors_name = text(&example["name"]);
    // The example's recipient key, as the vectors give it: the proof and the public inputs of the
    // example are made by the program for exactly this key and statement.
    let key = unhex(&text(&example["recipient_public_key"]["bytes"]));
    let case = Case::new();
    case.scratch.write("recipient.key", &key);
    // The example is made from the vectors the archive carries beside the program.
    std::fs::create_dir_all(case.scratch.path("archive/vectors")).unwrap();
    std::fs::copy(
        concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/corpus.json"),
        case.scratch.path("archive/vectors/corpus.json"),
    )
    .unwrap();
    succeeded(
        case.scratch
            .run(&["prove-example", "example-proof", "example-public-inputs"]),
    );
    let public_inputs = std::fs::read(case.scratch.path("example-public-inputs")).unwrap();
    assert_eq!(
        hex(&public_inputs[64..]),
        text(&example["name_preimage"]),
        "the example's public inputs are not the vectors' name preimage after the key"
    );
    std::fs::copy(
        case.scratch.path("example-proof"),
        case.scratch.path("proof"),
    )
    .unwrap();
    std::fs::copy(
        case.scratch.path("example-public-inputs"),
        case.scratch.path("public-inputs"),
    )
    .unwrap();
    let output = succeeded(case.mint(&[]));
    let said = stdout(&output);
    assert!(
        said.lines()
            .any(|line| line == format!("token name: {vectors_name}")),
        "the mint names another token than the vectors' name {vectors_name}: {said}"
    );
    // The control: the name of the proof of another statement is not the vectors' name.
    let other = succeeded(Case::new().mint(&[]));
    assert!(
        !stdout(&other).contains(&vectors_name),
        "another statement has the vectors' name"
    );
}
