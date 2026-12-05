//! The cost report, as a reader of it would check it: the transactions it ships are decoded with
//! another decoder than the one that wrote them, their signatures are verified, their fee and their
//! deposit are recomputed from the committed file of protocol parameters read here by other code,
//! and every limit is moved to just below the figure it bounds.
//!
//! The scripts are stand-ins that are valid Plutus programs: the report does not read what a script
//! does, only that the policy accepts the mint and that the locking script refuses every spend. The
//! released policy and the released locking script are measured by the build of the report itself.

use pallas_crypto::hash::Hasher;
use pallas_crypto::key::ed25519::{PublicKey, Signature};
use pallas_primitives::conway::{
    MintedTx, PseudoScript, PseudoTransactionOutput, Redeemers, TransactionInput, Value,
};
use pallas_primitives::Fragment;
use verifiable_encryption_onchain_evaluation::evaluate::{evaluate, Outcome};
use verifiable_encryption_onchain_evaluation::parameters::{self, Parameters};
use verifiable_encryption_onchain_evaluation::report::{
    report, require_packaged, Inputs, Mint, Provenance, Report,
};
use verifiable_encryption_onchain_evaluation::script::{accepts_everything, fails_always};
use verifiable_encryption_onchain_evaluation::transaction::{Built, Script};
use verifiable_encryption_onchain_vectors::data::Data;

const PARAMETERS: &str = include_str!("../../protocol-parameters/preprod-epoch-329.json");

const PROVENANCE: Provenance = Provenance {
    parameters_sha256: "1111111111111111111111111111111111111111111111111111111111111111",
    verification_key_sha256: "2222222222222222222222222222222222222222222222222222222222222222",
    revision: "a revision named by the test",
    reproduce: "a command named by the test",
};

fn parameters() -> Parameters {
    parameters::read(PARAMETERS).expect("the committed parameters")
}

fn measure(parameters: &Parameters, policy: &Script, refusing: &Script) -> Result<Report, String> {
    report(&Inputs {
        parameters,
        policy,
        refusing,
        mint: Mint {
            redeemer: Data::Constructor(0, vec![]),
            name: b"token".to_vec(),
        },
        provenance: PROVENANCE,
    })
}

fn honest() -> Report {
    measure(
        &parameters(),
        &accepts_everything().expect("a script"),
        &fails_always().expect("a script"),
    )
    .expect("a report")
}

fn decode(bytes: &[u8]) -> MintedTx<'_> {
    MintedTx::decode_fragment(bytes).expect("a transaction")
}

fn lovelace(output: &PseudoTransactionOutput<impl OutputValue>) -> u64 {
    match output {
        PseudoTransactionOutput::PostAlonzo(output) => output.lovelace(),
        PseudoTransactionOutput::Legacy(_) => panic!("a legacy output"),
    }
}

trait OutputValue {
    fn lovelace(&self) -> u64;
}

impl OutputValue for pallas_primitives::conway::MintedPostAlonzoTransactionOutput<'_> {
    fn lovelace(&self) -> u64 {
        match &self.value {
            Value::Coin(coin) | Value::Multiasset(coin, _) => *coin,
        }
    }
}

/// The size the ledger counts for the fee and the size limit of a transaction, from the ledger's own
/// encoding for that count (`toCBORForSizeComputation` of cardano-ledger: a list of three, the body,
/// the witnesses and the auxiliary data, null here). Built from the parts of the decoded transaction
/// as they were written, not by taking a byte off the length.
fn ledger_size(bytes: &[u8]) -> usize {
    let tx = decode(bytes);
    1 + tx.transaction_body.raw_cbor().len() + tx.transaction_witness_set.raw_cbor().len() + 1
}

/// The identity of a transaction: Blake2b-256 of its body as written.
fn transaction_id(tx: &MintedTx) -> [u8; 32] {
    *Hasher::<256>::hash(tx.transaction_body.raw_cbor())
}

/// A decimal number as a ratio of integers, from the text of the file. Written for this test and
/// sharing nothing with the reader of the file in the crate.
fn ratio(text: &str) -> (u128, u128) {
    let (mantissa, exponent) = match text.split_once('e') {
        Some((mantissa, exponent)) => (mantissa, exponent.parse::<i32>().expect("an exponent")),
        None => (text, 0),
    };
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits: u128 = format!("{whole}{fraction}").parse().expect("digits");
    let scale = fraction.len() as i32 - exponent;
    if scale >= 0 {
        (digits, 10u128.pow(scale as u32))
    } else {
        (digits * 10u128.pow((-scale) as u32), 1)
    }
}

fn from_file(path: &str) -> serde_json::Value {
    let file: serde_json::Value = serde_json::from_str(PARAMETERS).expect("the file");
    path.split('.')
        .fold(&file, |value, key| &value[key])
        .clone()
}

fn number(path: &str) -> u128 {
    let value = from_file(path);
    match &value {
        serde_json::Value::String(text) => text.parse().expect("a number in a string"),
        other => other.as_u64().expect("a number") as u128,
    }
}

fn decimal(path: &str) -> (u128, u128) {
    ratio(&from_file(path).to_string())
}

fn line(report: &Report, key: &str) -> String {
    let prefix = format!("{key}: ");
    let found: Vec<&str> = report
        .text
        .lines()
        .filter(|line| line.starts_with(&prefix))
        .collect();
    assert_eq!(
        found.len(),
        1,
        "exactly one line for {key} in\n{}",
        report.text
    );
    found[0][prefix.len()..].to_string()
}

#[test]
fn the_report_names_its_parameters_and_says_what_is_synthetic() {
    let report = honest();
    let parameters = parameters();
    assert_eq!(
        line(&report, "protocol-parameters"),
        format!("{} epoch {}", parameters.network, parameters.epoch)
    );
    for stated in [
        PROVENANCE.parameters_sha256,
        PROVENANCE.verification_key_sha256,
        PROVENANCE.revision,
        PROVENANCE.reproduce,
        "fixed test key",
        "synthetic",
        "nothing was submitted",
    ] {
        assert!(
            report.text.contains(stated),
            "no {stated:?} in\n{}",
            report.text
        );
    }
}

#[test]
fn every_figure_is_a_line_of_the_report_with_its_limit_beside_it() {
    let report = honest();
    let figures = &report.figures;
    for (key, value) in [
        ("applied-policy-size-bytes", figures.policy_size as u64),
        (
            "always-refusing-script-size-bytes",
            figures.refusing_size as u64,
        ),
        ("reference-script-deposit-lovelace", figures.deposit),
        (
            "publication-transaction-size-bytes",
            figures.publication_size as u64,
        ),
        (
            "publication-transaction-fee-lovelace",
            figures.publication_fee,
        ),
        ("mint-transaction-size-bytes", figures.mint_size as u64),
        ("mint-cpu-steps", figures.mint_steps),
        ("mint-memory-units", figures.mint_memory),
        ("mint-transaction-fee-lovelace", figures.mint_fee),
        (
            "mint-reference-script-fee-lovelace",
            figures.reference_script_fee,
        ),
        ("mint-collateral-lovelace", figures.collateral),
    ] {
        assert_eq!(line(&report, key), value.to_string(), "{key}");
    }
    let parameters = parameters();
    assert_eq!(
        line(&report, "transaction-size-limit-bytes"),
        number("parameters.max_tx_size").to_string()
    );
    assert_eq!(
        line(&report, "transaction-cpu-steps-limit"),
        parameters.maximum_steps.to_string()
    );
    assert_eq!(
        line(&report, "transaction-memory-limit"),
        parameters.maximum_memory.to_string()
    );
}

#[test]
fn the_published_script_is_the_script_measured_and_the_mint_is_under_its_id() {
    let policy = accepts_everything().expect("a script");
    let report =
        measure(&parameters(), &policy, &fails_always().expect("a script")).expect("a report");
    assert_eq!(report.policy_id, policy.hash());
    assert_eq!(report.figures.policy_size, policy.0.len());

    let publication = decode(&report.publication);
    let output = match &publication.transaction_body.outputs[0] {
        PseudoTransactionOutput::PostAlonzo(output) => output,
        PseudoTransactionOutput::Legacy(_) => panic!("a legacy output"),
    };
    let published = match output.script_ref.as_ref().map(|wrapped| &wrapped.0) {
        Some(PseudoScript::PlutusV3Script(script)) => script.0.to_vec(),
        other => panic!("the output holds no Plutus V3 script: {other:?}"),
    };
    assert_eq!(
        published, policy.0,
        "the published script is the script measured"
    );
    assert_eq!(
        Hasher::<224>::hash_tagged(&published, 3).as_ref(),
        report.policy_id.as_ref()
    );

    // The mint is under the policy id of that script, and carries no script of its own.
    let mint = decode(&report.mint);
    let minted = mint.transaction_body.mint.as_ref().expect("a mint");
    assert_eq!(minted.len(), 1);
    assert_eq!(minted[0].0.as_ref(), report.policy_id.as_ref());
}

#[test]
fn the_output_that_holds_the_policy_is_locked_by_the_refusing_script() {
    let refusing = fails_always().expect("a script");
    let report = measure(
        &parameters(),
        &accepts_everything().expect("a script"),
        &refusing,
    )
    .expect("a report");
    assert_eq!(report.figures.refusing_size, refusing.0.len());
    let mut address = vec![0x70];
    address.extend_from_slice(&refusing.hash());
    assert_eq!(report.refusing_address, address);
    let publication = decode(&report.publication);
    match &publication.transaction_body.outputs[0] {
        PseudoTransactionOutput::PostAlonzo(output) => {
            assert_eq!(output.address.to_vec(), address);
        }
        PseudoTransactionOutput::Legacy(_) => panic!("a legacy output"),
    }
}

#[test]
fn a_spend_of_that_output_in_a_complete_transaction_is_refused() {
    let report = honest();
    assert!(
        !report.refused_spend_outcome.accepted(),
        "{:?}",
        report.refused_spend_outcome
    );
    let publication = decode(&report.publication);
    let spend = decode(&report.refused_spend);
    let spent: Vec<&TransactionInput> = spend.transaction_body.inputs.iter().collect();
    assert!(
        spent.iter().any(|input| {
            input.transaction_id.as_ref() == transaction_id(&publication).as_slice()
                && input.index == 0
        }),
        "the spend does not spend the published output"
    );
}

#[test]
fn a_locking_script_that_accepts_a_spend_is_no_report() {
    let error = match measure(
        &parameters(),
        &accepts_everything().expect("a script"),
        &accepts_everything().expect("a script"),
    ) {
        Ok(_) => panic!("a report was made under a locking script that accepts a spend"),
        Err(error) => error,
    };
    assert!(error.contains("accepted a spend"), "{error}");
}

#[test]
fn the_mint_names_the_published_output_as_a_reference_input_and_carries_no_script() {
    let report = honest();
    let publication = decode(&report.publication);
    let mint = decode(&report.mint);
    let references = mint
        .transaction_body
        .reference_inputs
        .as_ref()
        .expect("a reference input");
    assert_eq!(references.len(), 1);
    assert_eq!(
        references[0].transaction_id.as_ref(),
        transaction_id(&publication).as_slice()
    );
    assert_eq!(references[0].index, 0);
    assert!(
        mint.transaction_witness_set.plutus_v3_script.is_none(),
        "the mint carries the script"
    );

    // The script runs from the published output and from nowhere else: the same transaction, with the
    // outputs its inputs resolve to but without the published one, is no outcome. (The evaluation
    // finds a script in any output it is given, so that the transaction names the output as a
    // reference input is what the decoding above establishes, not what the evaluation does.)
    let parameters = parameters();
    let built = |resolved: Vec<(Vec<u8>, Vec<u8>)>| Built {
        transaction: report.mint.clone(),
        resolved,
    };
    assert!(evaluate(
        &built(report.mint_resolved.clone()),
        &parameters,
        &parameters.cost_model,
        0
    )
    .expect("an outcome")
    .accepted());
    let published_reference = {
        let mut writer = Vec::new();
        writer.extend_from_slice(&[0x82, 0x58, 0x20]);
        writer.extend_from_slice(&transaction_id(&publication));
        writer.push(0);
        writer
    };
    let without_the_published_output: Vec<(Vec<u8>, Vec<u8>)> = report
        .mint_resolved
        .iter()
        .filter(|(reference, _)| *reference != published_reference)
        .cloned()
        .collect();
    assert_eq!(
        without_the_published_output.len() + 1,
        report.mint_resolved.len(),
        "the published output was not among the resolved outputs"
    );
    assert!(
        evaluate(
            &built(without_the_published_output),
            &parameters,
            &parameters.cost_model,
            0
        )
        .is_err(),
        "the mint was evaluated without the published output"
    );
}

#[test]
fn the_units_in_the_redeemer_are_the_units_the_evaluation_of_the_final_transaction_reports() {
    let report = honest();
    let parameters = parameters();
    let built = Built {
        transaction: report.mint.clone(),
        resolved: report.mint_resolved.clone(),
    };
    let outcome = evaluate(&built, &parameters, &parameters.cost_model, 0).expect("an outcome");
    assert!(matches!(outcome, Outcome::Accepted { .. }), "{outcome:?}");
    assert_eq!(outcome.steps(), report.figures.mint_steps);
    assert_eq!(outcome.memory(), report.figures.mint_memory);
    let mint = decode(&report.mint);
    let units = match &**mint
        .transaction_witness_set
        .redeemer
        .as_ref()
        .expect("a redeemer")
    {
        Redeemers::Map(map) => map.iter().next().expect("one redeemer").1.ex_units,
        Redeemers::List(list) => list[0].ex_units,
    };
    assert_eq!(
        (units.steps, units.mem),
        (outcome.steps(), outcome.memory())
    );
    assert!(outcome.steps() > 0 && outcome.memory() > 0);
}

#[test]
fn the_deposit_is_the_ledger_minimum_of_the_output_that_holds_the_policy() {
    let report = honest();
    let publication = decode(&report.publication);
    assert_eq!(
        lovelace(&publication.transaction_body.outputs[0]),
        report.figures.deposit
    );
    // The output the deposit was priced for is the output the publication carries, byte for byte.
    assert!(report
        .publication
        .windows(report.reference_output.len())
        .any(|window| window == report.reference_output.as_slice()));
    let minimum =
        (160 + report.reference_output.len() as u128) * number("parameters.coins_per_utxo_size");
    assert_eq!(report.figures.deposit as u128, minimum);
}

#[test]
fn the_fee_of_the_publication_and_of_the_mint_follow_the_committed_parameters() {
    let report = honest();
    let a = number("parameters.min_fee_a");
    let b = number("parameters.min_fee_b");

    let publication = decode(&report.publication);
    assert_eq!(
        publication.transaction_body.fee as u128,
        a * ledger_size(&report.publication) as u128 + b
    );
    assert_eq!(
        report.figures.publication_fee,
        publication.transaction_body.fee
    );

    // The fee of the mint: the size, the units the evaluation reports, and the reference script.
    let (memory_price, memory_scale) = decimal("parameters.price_mem");
    let (steps_price, steps_scale) = decimal("parameters.price_step");
    let numerator = report.figures.mint_memory as u128 * memory_price * steps_scale
        + report.figures.mint_steps as u128 * steps_price * memory_scale;
    let denominator = memory_scale * steps_scale;
    let units = numerator.div_ceil(denominator);
    let reference =
        number("parameters.min_fee_ref_script_cost_per_byte") * report.figures.policy_size as u128;
    let mint = decode(&report.mint);
    assert_eq!(
        mint.transaction_body.fee as u128,
        a * ledger_size(&report.mint) as u128 + b + units + reference
    );
    assert_eq!(report.figures.mint_fee, mint.transaction_body.fee);
    assert_eq!(report.figures.reference_script_fee as u128, reference);
}

#[test]
fn the_deposit_and_the_fee_are_separate_amounts_and_the_publication_balances() {
    let report = honest();
    let publication = decode(&report.publication);
    let outputs = &publication.transaction_body.outputs;
    assert_eq!(outputs.len(), 2);
    let deposit = lovelace(&outputs[0]);
    let change = lovelace(&outputs[1]);
    let fee = publication.transaction_body.fee;
    assert_ne!(deposit, fee);
    assert_eq!(
        report.figures.publication_funding,
        deposit + change + fee,
        "the inputs of the publication pay the deposit, the change and the fee, and nothing else"
    );
    assert!(report.figures.deposit > report.figures.publication_fee);
}

#[test]
fn the_collateral_covers_the_fee_and_the_mint_is_complete() {
    let report = honest();
    let parameters = parameters();
    let mint = decode(&report.mint);
    let body = &mint.transaction_body;
    let collateral = body.collateral.as_ref().expect("collateral");
    assert!(collateral.len() as u128 <= number("parameters.max_collateral_inputs"));
    assert!(
        report.figures.collateral as u128 * 100
            >= body.fee as u128 * number("parameters.collateral_percent")
    );
    assert!(body.script_data_hash.is_some());
    assert!(body.network_id.is_some());
    assert!(body.reference_inputs.is_some());
    assert!(parameters.epoch > 0);
}

#[test]
fn every_transaction_is_signed_by_the_published_test_key_and_a_broken_body_is_not() {
    let report = honest();
    let key_line = line(&report, "test-key-public-key");
    for bytes in [&report.publication, &report.mint, &report.refused_spend] {
        let tx = decode(bytes);
        let witnesses = tx
            .transaction_witness_set
            .vkeywitness
            .as_ref()
            .expect("a signature");
        assert_eq!(witnesses.len(), 1);
        let witness = &witnesses[0];
        assert_eq!(
            witness
                .vkey
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>(),
            key_line
        );
        let key = PublicKey::from(<[u8; 32]>::try_from(&witness.vkey).expect("32 bytes"));
        let signature =
            Signature::from(<[u8; 64]>::try_from(&witness.signature).expect("64 bytes"));
        assert!(key.verify(transaction_id(&tx), &signature));
        let mut broken = transaction_id(&tx);
        broken[0] ^= 1;
        assert!(!key.verify(broken, &signature), "the check cannot fail");
    }
}

/// The measured figures at which each limit is just met, and the name the report gives the limit
/// when one figure is above it.
/// A limit: its name, how to set it in the parameters, and the figure that just meets it.
type Limit = (&'static str, Box<dyn Fn(&mut Parameters, i128)>, i128);

fn limits(report: &Report) -> Vec<Limit> {
    let figures = &report.figures;
    vec![
        (
            "maximum transaction size",
            Box::new(|p: &mut Parameters, value| p.maximum_transaction_size = value as usize),
            ledger_size(&report.publication).max(ledger_size(&report.mint)) as i128,
        ),
        (
            "maximum transaction memory",
            Box::new(|p: &mut Parameters, value| p.maximum_memory = value as u64),
            figures.mint_memory as i128,
        ),
        (
            "maximum transaction steps",
            Box::new(|p: &mut Parameters, value| p.maximum_steps = value as u64),
            figures.mint_steps as i128,
        ),
        (
            "maximum block memory",
            Box::new(|p: &mut Parameters, value| p.maximum_block_memory = value as u64),
            figures.mint_memory as i128,
        ),
        (
            "maximum block steps",
            Box::new(|p: &mut Parameters, value| p.maximum_block_steps = value as u64),
            figures.mint_steps as i128,
        ),
        (
            "maximum value size",
            Box::new(|p: &mut Parameters, value| p.maximum_value_size = value as usize),
            figures.value_size as i128,
        ),
        (
            "maximum reference script size",
            Box::new(|p: &mut Parameters, value| p.maximum_reference_script_bytes = value as usize),
            figures.policy_size as i128,
        ),
        (
            "maximum collateral inputs",
            Box::new(|p: &mut Parameters, value| p.maximum_collateral_inputs = value as usize),
            1,
        ),
    ]
}

#[test]
fn each_limit_met_exactly_is_accepted_and_one_below_is_refused_by_name() {
    let baseline = honest();
    let policy = accepts_everything().expect("a script");
    let refusing = fails_always().expect("a script");
    for (name, set, figure) in limits(&baseline) {
        let mut at_the_limit = parameters();
        set(&mut at_the_limit, figure);
        measure(&at_the_limit, &policy, &refusing)
            .unwrap_or_else(|error| panic!("{name} met exactly is refused: {error}"));

        let mut below = parameters();
        set(&mut below, figure - 1);
        let error = match measure(&below, &policy, &refusing) {
            Ok(_) => panic!("{name} one below the figure is accepted"),
            Err(error) => error,
        };
        assert!(error.contains(name), "{name} is not named by: {error}");
    }
}

#[test]
fn a_script_other_than_the_packaged_one_is_refused() {
    let script = accepts_everything().expect("a script");
    let hex: String = script.0.iter().map(|byte| format!("{byte:02x}")).collect();
    require_packaged(&script, &format!("{hex}\n")).expect("the same script");
    let mut other = script.0.clone();
    *other.last_mut().expect("a byte") ^= 1;
    let other_hex: String = other.iter().map(|byte| format!("{byte:02x}")).collect();
    let error = require_packaged(&script, &other_hex).expect_err("another script");
    assert!(error.contains("not the packaged script"), "{error}");
    let error = require_packaged(&script, &hex[2..]).expect_err("a shorter script");
    assert!(error.contains("not the packaged script"), "{error}");
}

#[test]
fn two_reports_are_byte_for_byte_the_same_and_name_nothing_of_the_machine() {
    let first = honest();
    let second = honest();
    assert_eq!(first.text, second.text);
    assert_eq!(first.publication, second.publication);
    assert_eq!(first.mint, second.mint);
    assert_eq!(first.refused_spend, second.refused_spend);
    for machine in ["/home", "/nix/", "/tmp", "/run", "\r"] {
        assert!(
            !first.text.contains(machine),
            "{machine:?} in\n{}",
            first.text
        );
    }
}

#[test]
fn a_size_is_the_size_the_ledger_counts_and_the_files_are_one_byte_longer() {
    let report = honest();
    assert_eq!(
        report.figures.publication_size,
        ledger_size(&report.publication)
    );
    assert_eq!(report.figures.mint_size, ledger_size(&report.mint));
    assert_eq!(
        report.publication.len(),
        report.figures.publication_size + 1
    );
    assert_eq!(report.mint.len(), report.figures.mint_size + 1);
    assert!(
        report
            .text
            .contains("the transaction without its\nvalidity flag"),
        "the report does not say which size it states:\n{}",
        report.text
    );
}

/// The bytes of reference scripts a transaction touches: those held by the outputs it spends and
/// by the outputs it names as reference inputs, counted once for each input (a collateral input
/// is not counted). Read from the transaction and the outputs its inputs resolve to.
fn reference_script_bytes(bytes: &[u8], resolved: &[(Vec<u8>, Vec<u8>)]) -> usize {
    let tx = decode(bytes);
    let body = &tx.transaction_body;
    let touched: Vec<(Vec<u8>, u64)> = body
        .inputs
        .iter()
        .chain(
            body.reference_inputs
                .iter()
                .flat_map(|inputs| inputs.iter()),
        )
        .map(|input| (input.transaction_id.to_vec(), input.index))
        .collect();
    resolved
        .iter()
        .map(|(reference, output)| {
            let input = TransactionInput::decode_fragment(reference).expect("an input");
            let count = touched
                .iter()
                .filter(|(id, index)| *id == input.transaction_id.to_vec() && *index == input.index)
                .count();
            let script = match pallas_primitives::conway::TransactionOutput::decode_fragment(output)
                .expect("an output")
            {
                PseudoTransactionOutput::PostAlonzo(output) => {
                    match output.script_ref.map(|wrapped| wrapped.0) {
                        Some(PseudoScript::PlutusV3Script(script)) => script.0.len(),
                        Some(_) => panic!("a script that is not Plutus V3"),
                        None => 0,
                    }
                }
                PseudoTransactionOutput::Legacy(_) => 0,
            };
            count * script
        })
        .sum()
}

/// The units a transaction writes into its redeemers, as memory and steps.
fn written_units(bytes: &[u8]) -> (u128, u128) {
    let tx = decode(bytes);
    match tx.transaction_witness_set.redeemer.as_deref() {
        None => (0, 0),
        Some(Redeemers::Map(map)) => map.iter().fold((0, 0), |(memory, steps), (_, value)| {
            (
                memory + value.ex_units.mem as u128,
                steps + value.ex_units.steps as u128,
            )
        }),
        Some(Redeemers::List(list)) => list.iter().fold((0, 0), |(memory, steps), redeemer| {
            (
                memory + redeemer.ex_units.mem as u128,
                steps + redeemer.ex_units.steps as u128,
            )
        }),
    }
}

#[test]
fn every_transaction_pays_the_ledger_minimum_fee_with_every_reference_script_it_touches() {
    let report = honest();
    let a = number("parameters.min_fee_a");
    let b = number("parameters.min_fee_b");
    let (memory_price, memory_scale) = decimal("parameters.price_mem");
    let (steps_price, steps_scale) = decimal("parameters.price_step");
    let per_byte = number("parameters.min_fee_ref_script_cost_per_byte");
    let transactions = [
        ("publication", &report.publication, Vec::new()),
        ("mint", &report.mint, report.mint_resolved.clone()),
        (
            "attempt to spend",
            &report.refused_spend,
            report.spend_resolved.clone(),
        ),
    ];
    for (name, bytes, resolved) in transactions {
        let (memory, steps) = written_units(bytes);
        let units = (memory * memory_price * steps_scale + steps * steps_price * memory_scale)
            .div_ceil(memory_scale * steps_scale);
        let scripts = reference_script_bytes(bytes, &resolved);
        assert!(scripts < 25_600, "the oracle counts the first tier only");
        let minimum = a * ledger_size(bytes) as u128 + b + units + per_byte * scripts as u128;
        assert_eq!(
            decode(bytes).transaction_body.fee as u128,
            minimum,
            "the fee of the {name} is not the ledger minimum ({scripts} bytes of reference scripts)"
        );
    }
    // The attempt to spend and the mint both touch the one script the publication put in the output.
    assert_eq!(
        reference_script_bytes(&report.refused_spend, &report.spend_resolved),
        report.figures.policy_size
    );
    assert_eq!(
        reference_script_bytes(&report.mint, &report.mint_resolved),
        report.figures.policy_size
    );
}

#[test]
fn the_publication_runs_no_script_and_says_so() {
    let report = honest();
    assert_eq!(written_units(&report.publication), (0, 0));
    assert_eq!(report.figures.publication_steps, 0);
    assert_eq!(report.figures.publication_memory, 0);
    assert_eq!(line(&report, "publication-cpu-steps"), "0");
    assert_eq!(line(&report, "publication-memory-units"), "0");
    assert!(report.text.contains("(no script runs in it)"));
}
