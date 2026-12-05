//! The capability check of the transaction builder: can the pinned Pallas (0.33.0) build the two
//! transactions this crate sends, with Plutus V3 and a reference script?
//!
//! Result recorded here by the test that runs it on every build: **it can**. A publication that puts a
//! Plutus V3 script in an output as its reference script, and a mint that names that output as a
//! reference input, carries no script, writes a redeemer with the units that Aiken's `uplc`
//! evaluated, and commits to the cost model of Plutus V3 in the hash of its script data. The
//! evaluation accepts the transaction, the hash equals one computed here from the bytes of the
//! transaction by code that shares nothing with Pallas, and a different cost model gives a different
//! hash. A Pallas that failed one of these would fail this test, and the fallback would be a pinned
//! `cardano-cli` called from the command; the node's own acceptance of the built transactions is the
//! live test `just check-mint-tools`.

use pallas_addresses::Address;
use pallas_codec::minicbor::Decoder;
use pallas_crypto::hash::{Hash, Hasher};
use pallas_primitives::conway::{PseudoScript, Redeemers, TransactionOutput, Tx};
use pallas_primitives::Fragment;
use pallas_txbuilder::{BuildConway, ExUnits, Input, Output, ScriptKind, StagingTransaction};
use verifiable_encryption_onchain_evaluation::cbor::Writer;
use verifiable_encryption_onchain_evaluation::data;
use verifiable_encryption_onchain_evaluation::evaluate::{evaluate_within, Outcome};
use verifiable_encryption_onchain_evaluation::parameters;
use verifiable_encryption_onchain_evaluation::script::{accepts_everything, fails_always};
use verifiable_encryption_onchain_evaluation::signed::{output as cbor_output, script_address};
use verifiable_encryption_onchain_evaluation::transaction::Built;
use verifiable_encryption_onchain_vectors::data::Data;

const PARAMETERS: &str = include_str!("../../protocol-parameters/preprod-epoch-329.json");
const FUNDING: [u8; 32] = [0xa1; 32];
const NAME: &[u8] = b"a token";

fn address(bytes: &[u8]) -> Address {
    Address::from_bytes(bytes).expect("an address")
}

struct Built2 {
    publication: Vec<u8>,
    mint: Vec<u8>,
    mint_resolved: Vec<(Vec<u8>, Vec<u8>)>,
    policy: Vec<u8>,
}

fn reference(transaction: &[u8], index: u64) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.array(2).bytes(transaction).unsigned(index);
    writer.into_bytes()
}

/// A publication and a mint of `NAME` under the script `policy`, whose units are the units the
/// evaluation reports, under the cost model given.
fn transactions(cost_model: &[i64]) -> Built2 {
    let parameters = parameters::read(PARAMETERS).unwrap();
    let policy = accepts_everything().unwrap();
    let refusing = fails_always().unwrap();
    let policy_id: Hash<28> = Hash::from(policy.hash());
    let sender = address(&[&[0x60u8][..], &[0x11u8; 28][..]].concat());
    let lock = address(&script_address(&refusing));
    let funding = Hash::<32>::from(FUNDING);

    let publication = StagingTransaction::new()
        .input(Input::new(funding, 0))
        .output(
            Output::new(lock, 30_000_000).set_inline_script(ScriptKind::PlutusV3, policy.0.clone()),
        )
        .output(Output::new(sender.clone(), 900_000_000))
        .fee(500_000)
        .network_id(0)
        .build_conway_raw()
        .expect("the publication builds");

    let redeemer = Data::Constructor(0, vec![Data::Bytes(vec![1, 2, 3])]);
    let published = Hash::<32>::from(publication.tx_hash.0);
    let mint_funding = Hash::<32>::from([0xa2u8; 32]);
    let resolved = vec![
        (
            reference(mint_funding.as_ref(), 0),
            cbor_output(&sender.to_vec(), 1_000_000_000, &None, None),
        ),
        (
            reference(&publication.tx_hash.0, 0),
            cbor_output(&script_address(&refusing), 30_000_000, &None, Some(&policy)),
        ),
    ];
    let mut units = (1_000_000, 1_000_000);
    for _ in 0..4 {
        let mint = StagingTransaction::new()
            .input(Input::new(mint_funding, 0))
            .reference_input(Input::new(published, 0))
            .collateral_input(Input::new(mint_funding, 0))
            .output(
                Output::new(sender.clone(), 2_000_000)
                    .add_asset(policy_id, NAME.to_vec(), 1)
                    .unwrap(),
            )
            .output(Output::new(sender.clone(), 900_000_000))
            .mint_asset(policy_id, NAME.to_vec(), 1)
            .unwrap()
            .add_mint_redeemer(
                policy_id,
                data::encode(&redeemer),
                Some(ExUnits {
                    mem: units.0,
                    steps: units.1,
                }),
            )
            .language_view(ScriptKind::PlutusV3, cost_model.to_vec())
            .fee(1_000_000)
            .network_id(0)
            .build_conway_raw()
            .expect("the mint builds");
        let outcome = evaluate_within(
            &Built {
                transaction: mint.tx_bytes.0.clone(),
                resolved: resolved.clone(),
            },
            &parameters,
            cost_model,
            0,
            (1 << 60, 1 << 60),
            true,
        )
        .expect("the mint evaluates");
        match outcome {
            Outcome::Accepted { steps, memory } if (memory, steps) == units => {
                return Built2 {
                    publication: publication.tx_bytes.0.clone(),
                    mint: mint.tx_bytes.0.clone(),
                    mint_resolved: resolved,
                    policy: policy.0,
                };
            }
            Outcome::Accepted { steps, memory } => units = (memory, steps),
            Outcome::Refused { message, .. } => panic!("the policy refused the mint: {message}"),
        }
    }
    panic!("the units of the mint did not settle");
}

/// The hash of the script data as the ledger forms it, from the bytes of a transaction: the
/// redeemers exactly as the witness set holds them, then the language view of Plutus V3 (language 2
/// and the list of the cost model, of definite length).
fn script_data_hash(transaction: &[u8], cost_model: &[i64]) -> [u8; 32] {
    let mut decoder = Decoder::new(transaction);
    assert_eq!(decoder.array().unwrap(), Some(4));
    decoder.skip().unwrap();
    let entries = decoder
        .map()
        .unwrap()
        .expect("a witness set of definite length");
    let mut redeemers = None;
    for _ in 0..entries {
        let key = decoder.u64().unwrap();
        let start = decoder.position();
        decoder.skip().unwrap();
        if key == 5 {
            redeemers = Some(transaction[start..decoder.position()].to_vec());
        }
    }
    let mut view = Writer::new();
    view.map(1).unsigned(2).array(cost_model.len());
    for parameter in cost_model {
        view.integer(*parameter);
    }
    let mut preimage = redeemers.expect("redeemers in the witness set");
    preimage.extend_from_slice(&view.into_bytes());
    *Hasher::<256>::hash(&preimage)
}

fn committed(transaction: &[u8]) -> [u8; 32] {
    let tx = Tx::decode_fragment(transaction).unwrap();
    *tx.transaction_body
        .script_data_hash
        .expect("a script data hash")
}

#[test]
fn the_publication_puts_a_plutus_v3_script_in_an_output_as_its_reference_script() {
    let parameters = parameters::read(PARAMETERS).unwrap();
    let built = transactions(&parameters.cost_model);
    let tx = Tx::decode_fragment(&built.publication).unwrap();
    let held: Vec<Vec<u8>> = tx
        .transaction_body
        .outputs
        .iter()
        .filter_map(|output| match output {
            TransactionOutput::PostAlonzo(output) => {
                output.script_ref.as_ref().map(|wrapped| match &wrapped.0 {
                    PseudoScript::PlutusV3Script(script) => script.0.to_vec(),
                    other => panic!("a script of another language: {other:?}"),
                })
            }
            other => panic!("an output of the old shape: {other:?}"),
        })
        .collect();
    assert_eq!(held, vec![built.policy]);
}

#[test]
fn the_mint_names_the_output_carries_no_script_and_is_accepted_with_the_units_it_writes() {
    let parameters = parameters::read(PARAMETERS).unwrap();
    let built = transactions(&parameters.cost_model);
    let tx = Tx::decode_fragment(&built.mint).unwrap();
    assert_eq!(
        tx.transaction_body
            .reference_inputs
            .as_ref()
            .unwrap()
            .iter()
            .count(),
        1
    );
    assert!(tx.transaction_witness_set.plutus_v3_script.is_none());
    let written = match tx.transaction_witness_set.redeemer.as_ref().unwrap() {
        Redeemers::List(list) => list
            .iter()
            .map(|r| (r.ex_units.mem, r.ex_units.steps))
            .collect::<Vec<_>>(),
        Redeemers::Map(map) => map
            .iter()
            .map(|(_, v)| (v.ex_units.mem, v.ex_units.steps))
            .collect(),
    };
    let outcome = evaluate_within(
        &Built {
            transaction: built.mint.clone(),
            resolved: built.mint_resolved.clone(),
        },
        &parameters,
        &parameters.cost_model,
        0,
        (1 << 60, 1 << 60),
        true,
    )
    .unwrap();
    match outcome {
        Outcome::Accepted { steps, memory } => assert_eq!(written, vec![(memory, steps)]),
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_script_data_hash_is_the_one_the_ledger_forms_from_the_redeemers_and_the_cost_model() {
    let parameters = parameters::read(PARAMETERS).unwrap();
    let built = transactions(&parameters.cost_model);
    assert_eq!(
        committed(&built.mint),
        script_data_hash(&built.mint, &parameters.cost_model),
        "the hash in the body against a hash formed here from the bytes of the transaction"
    );
}

#[test]
fn a_different_cost_model_commits_to_a_different_hash() {
    let parameters = parameters::read(PARAMETERS).unwrap();
    let mut other = parameters.cost_model.clone();
    other[0] += 1;
    let built = transactions(&other);
    // The same bytes, hashed under the original model, are not what the body commits to.
    assert_ne!(
        committed(&built.mint),
        script_data_hash(&built.mint, &parameters.cost_model)
    );
    assert_eq!(
        committed(&built.mint),
        script_data_hash(&built.mint, &other)
    );
}
