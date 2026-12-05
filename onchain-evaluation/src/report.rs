//! The cost of publishing the recipient's policy once as a reference script, and of minting under
//! it, measured in complete signed transactions against the committed protocol parameters.
//!
//! Three transactions are built whole and signed with one fixed test key: the publication of the
//! applied policy in an output locked by a script that refuses every spend, a mint under that
//! policy that names the output as a reference input and carries no script, and an attempt to spend
//! the output. The policy and the mint are evaluated as the ledger evaluates them; the units that
//! the evaluation reports are the units written into the redeemer, and the fee follows from them.
//! Every figure is then checked against its limit in the parameters, and the build fails when one
//! is above it.

use crate::evaluate::{evaluate_within, Outcome};
use crate::fees::reference_script_fee;
use crate::parameters::Parameters;
use crate::script::hex;
use crate::signed::{
    least_lovelace, ledger_size, output, script_address, test_address, test_public_key, value,
    Plan, Utxo, TEST_KEY_LABEL,
};
use crate::transaction::{Built, PolicyId, Script};
use verifiable_encryption_onchain_vectors::data::Data;

/// The mint to measure: the redeemer of the policy and the name of the one token.
pub struct Mint {
    pub redeemer: Data,
    pub name: Vec<u8>,
}

/// Where the figures come from, as the report states it.
pub struct Provenance<'a> {
    pub parameters_sha256: &'a str,
    pub verification_key_sha256: &'a str,
    pub revision: &'a str,
    pub reproduce: &'a str,
}

/// What a report is made from.
pub struct Inputs<'a> {
    pub parameters: &'a Parameters,
    /// The applied policy that is published.
    pub policy: &'a Script,
    /// The script that locks the output the policy is published in.
    pub refusing: &'a Script,
    pub mint: Mint,
    pub provenance: Provenance<'a>,
}

/// The figures of a report.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Figures {
    pub policy_size: usize,
    pub refusing_size: usize,
    /// The ada the output that holds the policy carries.
    pub deposit: u64,
    pub publication_size: usize,
    pub publication_fee: u64,
    /// What the scripts of the publication spend: nothing, as no script runs in it.
    pub publication_memory: u64,
    pub publication_steps: u64,
    /// The ada the publication spends: the deposit, the change and the fee.
    pub publication_funding: u64,
    pub mint_size: usize,
    pub mint_memory: u64,
    pub mint_steps: u64,
    pub mint_fee: u64,
    /// The part of the fee of the mint that is the price of the reference script.
    pub reference_script_fee: u64,
    pub collateral: u64,
    /// The largest value of an output, in bytes.
    pub value_size: usize,
}

/// A report and what it was made from.
pub struct Report {
    pub text: String,
    pub figures: Figures,
    pub policy_id: PolicyId,
    pub refusing_address: Vec<u8>,
    pub publication: Vec<u8>,
    pub mint: Vec<u8>,
    /// The output that holds the policy, as the CBOR the publication carries it in.
    pub reference_output: Vec<u8>,
    /// The inputs of the mint and the outputs they resolve to.
    pub mint_resolved: Vec<(Vec<u8>, Vec<u8>)>,
    /// The inputs of the attempt to spend and the outputs they resolve to.
    pub spend_resolved: Vec<(Vec<u8>, Vec<u8>)>,
    /// The transaction that tries to spend the output that holds the policy, and what the
    /// refusing script did in it.
    pub refused_spend: Vec<u8>,
    pub refused_spend_outcome: Outcome,
}

/// The ada of each synthetic input: a thousand ada to fund a transaction, five to cover collateral.
const FUNDING: u64 = 1_000_000_000;
const COLLATERAL: u64 = 5_000_000;
/// The budget a script is evaluated under: far above every limit, so that a figure above a limit is
/// reported as that figure and not as a script that ran out.
const BUDGET: (u64, u64) = (1 << 60, 1 << 60);
/// The times the units a mint is written with are brought to the units its evaluation reports.
const ROUNDS: usize = 8;

/// A synthetic output at the address of the test key, with a name for the report.
struct Synthetic {
    what: &'static str,
    utxo: Utxo,
    lovelace: u64,
}

fn synthetic(what: &'static str, fill: u8, lovelace: u64) -> Synthetic {
    Synthetic {
        what,
        utxo: Utxo {
            transaction: [fill; 32],
            index: 0,
            output: output(&test_address(), lovelace, &None, None),
        },
        lovelace,
    }
}

fn within<T: PartialOrd + std::fmt::Display>(
    what: &str,
    figure: T,
    limit_name: &str,
    limit: T,
    unit: &str,
) -> Result<(), String> {
    if figure > limit {
        return Err(format!(
            "{what} is {figure} {unit}, above the {limit_name} of {limit} {unit}"
        ));
    }
    Ok(())
}

fn resolved(utxos: &[&Utxo]) -> Vec<(Vec<u8>, Vec<u8>)> {
    utxos
        .iter()
        .map(|utxo| (utxo.reference(), utxo.output.clone()))
        .collect()
}

/// Builds and evaluates the transactions and checks every figure against its limit.
pub fn report(inputs: &Inputs) -> Result<Report, String> {
    let parameters = inputs.parameters;
    let fees = &parameters.fees;
    let policy = inputs.policy;
    let policy_id = policy.hash();
    let refusing_address = script_address(inputs.refusing);
    let recipient_address = {
        let mut address = vec![0x60];
        address.extend_from_slice(&[0x22; 28]);
        address
    };

    // The publication: the policy as the reference script of an output that nobody can spend.
    let publication_funding = synthetic("funds the publication", 0xa1, FUNDING);
    let (deposit, reference_output) = least_lovelace(fees, |lovelace| {
        output(&refusing_address, lovelace, &None, Some(policy))
    })?;
    let publication_change = |fee: u64| -> Result<u64, String> {
        FUNDING
            .checked_sub(deposit)
            .and_then(|left| left.checked_sub(fee))
            .ok_or_else(|| {
                "the funding of the publication does not cover its deposit and fee".to_string()
            })
    };
    let publication = Plan {
        fees,
        outputs: &|fee| {
            vec![
                reference_output.clone(),
                output(
                    &test_address(),
                    publication_change(fee).unwrap_or(0),
                    &None,
                    None,
                ),
            ]
        },
        spent: std::slice::from_ref(&publication_funding.utxo),
        mint: None,
        collateral: None,
        reference_inputs: &[],
        redeemer: None,
        cost_model: &parameters.cost_model,
        scripts: &[],
        reference_script_bytes: 0,
    }
    .build()?;
    let change = publication_change(publication.fee)?;

    // The mint: the token of the honest example, minted under the policy that the publication put
    // in the output, which the mint names as a reference input.
    let published = Utxo {
        transaction: publication.id,
        index: 0,
        output: reference_output.clone(),
    };
    let mint_funding = synthetic("funds the mint", 0xa2, FUNDING);
    let mint_collateral = synthetic("covers the collateral of the mint", 0xa3, COLLATERAL);
    let token = Some((policy_id, inputs.mint.name.as_slice(), 1));
    let (to_recipient, recipient_output) = least_lovelace(fees, |lovelace| {
        output(&recipient_address, lovelace, &token, None)
    })?;
    let mint_change = |fee: u64| FUNDING.saturating_sub(to_recipient).saturating_sub(fee);
    let mint_inputs = resolved(&[&mint_funding.utxo, &mint_collateral.utxo, &published]);
    let mut units = (0, 0);
    let mut settled = None;
    for _ in 0..ROUNDS {
        let signed = Plan {
            fees,
            outputs: &|fee| {
                vec![
                    recipient_output.clone(),
                    output(&test_address(), mint_change(fee), &None, None),
                ]
            },
            spent: std::slice::from_ref(&mint_funding.utxo),
            mint: Some((policy_id, &inputs.mint.name, 1)),
            collateral: Some(&mint_collateral.utxo),
            reference_inputs: std::slice::from_ref(&published),
            redeemer: Some((1, 0, &inputs.mint.redeemer, units)),
            cost_model: &parameters.cost_model,
            scripts: &[],
            reference_script_bytes: policy.0.len(),
        }
        .build()?;
        let built = Built {
            transaction: signed.bytes.clone(),
            resolved: mint_inputs.clone(),
        };
        let outcome = evaluate_within(&built, parameters, &parameters.cost_model, 0, BUDGET, true)?;
        match outcome {
            Outcome::Refused { message, .. } => {
                return Err(format!(
                    "the honest mint was refused by the policy: {message}"
                ));
            }
            Outcome::Accepted { steps, memory } => {
                if (memory, steps) == units {
                    settled = Some(signed);
                    break;
                }
                units = (memory, steps);
            }
        }
    }
    let mint = settled.ok_or("the units of the mint did not settle")?;

    // The attempt to spend the output that holds the policy, under the script that locks it.
    let spend_funding = synthetic("funds the attempt to spend", 0xa4, FUNDING);
    let spend_collateral = synthetic("covers the collateral of the attempt", 0xa5, COLLATERAL);
    let mut spent = vec![spend_funding.utxo.clone(), published.clone()];
    spent.sort_by(|a, b| (a.transaction, a.index).cmp(&(b.transaction, b.index)));
    let position = spent
        .iter()
        .position(|utxo| utxo.transaction == published.transaction)
        .expect("the published output is spent");
    let spend_inputs = resolved(&[&spend_funding.utxo, &spend_collateral.utxo, &published]);
    let unit = Data::Constructor(0, vec![]);
    let mut spend_units = (0, 0);
    let mut refused = None;
    for _ in 0..ROUNDS {
        let signed = Plan {
            fees,
            outputs: &|fee| {
                vec![output(
                    &test_address(),
                    (FUNDING + deposit).saturating_sub(fee),
                    &None,
                    None,
                )]
            },
            spent: &spent,
            mint: None,
            collateral: Some(&spend_collateral.utxo),
            reference_inputs: &[],
            redeemer: Some((0, position, &unit, spend_units)),
            cost_model: &parameters.cost_model,
            scripts: std::slice::from_ref(inputs.refusing),
            // The output that is spent holds the policy as a reference script, and the ledger charges
            // for the reference scripts of the inputs it spends as well as of those it references.
            reference_script_bytes: policy.0.len(),
        }
        .build()?;
        let built = Built {
            transaction: signed.bytes.clone(),
            resolved: spend_inputs.clone(),
        };
        let outcome = evaluate_within(
            &built,
            parameters,
            &parameters.cost_model,
            position as u32,
            BUDGET,
            false,
        )?;
        match outcome {
            Outcome::Accepted { .. } => {
                return Err("the script that locks the output accepted a spend".to_string());
            }
            Outcome::Refused { steps, memory, .. } => {
                if (memory, steps) == spend_units {
                    refused = Some((signed, outcome));
                    break;
                }
                spend_units = (memory, steps);
            }
        }
    }
    let (spend, spend_outcome) =
        refused.ok_or("the units of the attempt to spend did not settle")?;

    let figures = Figures {
        policy_size: policy.0.len(),
        refusing_size: inputs.refusing.0.len(),
        deposit,
        publication_size: ledger_size(&publication.bytes),
        publication_fee: publication.fee,
        publication_memory: publication.units.0,
        publication_steps: publication.units.1,
        publication_funding: FUNDING,
        mint_size: ledger_size(&mint.bytes),
        mint_memory: units.0,
        mint_steps: units.1,
        mint_fee: mint.fee,
        reference_script_fee: u64::try_from(reference_script_fee(fees, policy.0.len()))
            .map_err(|_| "the fee of a reference script does not fit 64 bits")?,
        collateral: COLLATERAL,
        value_size: [
            value(deposit, &None).len(),
            value(change, &None).len(),
            value(to_recipient, &token).len(),
            value(mint_change(mint.fee), &None).len(),
        ]
        .into_iter()
        .max()
        .expect("values"),
    };
    check_limits(parameters, &figures)?;

    let text = render(
        inputs,
        &figures,
        &policy_id,
        &refusing_address,
        &spend_outcome,
        &[
            &publication_funding,
            &mint_funding,
            &mint_collateral,
            &spend_funding,
            &spend_collateral,
        ],
    );
    Ok(Report {
        text,
        figures,
        policy_id,
        refusing_address,
        publication: publication.bytes,
        mint: mint.bytes,
        reference_output,
        mint_resolved: mint_inputs,
        spend_resolved: spend_inputs,
        refused_spend: spend.bytes,
        refused_spend_outcome: spend_outcome,
    })
}

/// Fails, naming the limit, unless every figure is within its limit.
fn check_limits(parameters: &Parameters, figures: &Figures) -> Result<(), String> {
    within(
        "the applied policy",
        figures.policy_size,
        "maximum reference script size",
        parameters.maximum_reference_script_bytes,
        "bytes",
    )?;
    within(
        "the publication transaction",
        figures.publication_size,
        "maximum transaction size",
        parameters.maximum_transaction_size,
        "bytes",
    )?;
    within(
        "the mint transaction",
        figures.mint_size,
        "maximum transaction size",
        parameters.maximum_transaction_size,
        "bytes",
    )?;
    within(
        "the mint",
        figures.mint_memory,
        "maximum transaction memory",
        parameters.maximum_memory,
        "memory units",
    )?;
    within(
        "the mint",
        figures.mint_steps,
        "maximum transaction steps",
        parameters.maximum_steps,
        "CPU steps",
    )?;
    within(
        "the mint",
        figures.mint_memory,
        "maximum block memory",
        parameters.maximum_block_memory,
        "memory units",
    )?;
    within(
        "the mint",
        figures.mint_steps,
        "maximum block steps",
        parameters.maximum_block_steps,
        "CPU steps",
    )?;
    within(
        "the largest output value",
        figures.value_size,
        "maximum value size",
        parameters.maximum_value_size,
        "bytes",
    )?;
    within(
        "the mint",
        1usize,
        "maximum collateral inputs",
        parameters.maximum_collateral_inputs,
        "collateral inputs",
    )?;
    if (figures.collateral as u128) * 100
        < (figures.mint_fee as u128) * (parameters.collateral_percent as u128)
    {
        return Err(format!(
            "the collateral of {} lovelace is below {} percent of the fee of {} lovelace",
            figures.collateral, parameters.collateral_percent, figures.mint_fee
        ));
    }
    Ok(())
}

fn sha256_of_cost_model(cost_model: &[i64]) -> String {
    let text = cost_model
        .iter()
        .map(i64::to_string)
        .collect::<Vec<_>>()
        .join(",");
    crate::checksum::sha256_hex(text.as_bytes())
}

fn render(
    inputs: &Inputs,
    figures: &Figures,
    policy_id: &PolicyId,
    refusing_address: &[u8],
    spend: &Outcome,
    synthetic: &[&Synthetic],
) -> String {
    let parameters = inputs.parameters;
    let provenance = &inputs.provenance;
    let mut lines: Vec<String> = Vec::new();
    let mut add = |line: String| lines.push(line);
    add("Cost of publishing the recipient's policy once as a reference script, and of minting under it".to_string());
    add(String::new());
    add("Every figure was measured by local evaluation of complete signed transactions under the protocol".to_string());
    add("parameters named below. Every input is synthetic and nothing was submitted to any network; every".to_string());
    add(
        "signature is made with a fixed test key that is published here and protects nothing."
            .to_string(),
    );
    add("A size is the size the ledger counts for a fee and for the size limit: the transaction without its".to_string());
    add("validity flag. The transaction files of the archive are one byte longer.".to_string());
    add(String::new());
    add("Where the figures come from".to_string());
    add(format!(
        "protocol-parameters: {} epoch {}",
        parameters.network, parameters.epoch
    ));
    add(format!(
        "protocol-parameters-file-sha256: {}",
        provenance.parameters_sha256
    ));
    add(format!(
        "plutus-v3-cost-model: {} values, sha256 {}",
        parameters.cost_model.len(),
        sha256_of_cost_model(&parameters.cost_model)
    ));
    add(format!(
        "verification-key-sha256: {}",
        provenance.verification_key_sha256
    ));
    add(format!("source-revision: {}", provenance.revision));
    add(format!("reproduce: {}", provenance.reproduce));
    add(format!(
        "test-key: a fixed test key, derived from the public label '{TEST_KEY_LABEL}'"
    ));
    add(format!("test-key-public-key: {}", hex(&test_public_key())));
    for item in synthetic {
        add(format!(
            "synthetic-input-that-{}: {}#{} holds {} lovelace at the address of the test key",
            item.what.replace(' ', "-"),
            hex(&item.utxo.transaction),
            item.utxo.index,
            item.lovelace
        ));
    }
    add(String::new());
    add("The scripts".to_string());
    add(format!("applied-policy-id: {}", hex(policy_id)));
    add(format!(
        "applied-policy-size-bytes: {}",
        figures.policy_size
    ));
    add(format!(
        "always-refusing-script-hash: {}",
        hex(&inputs.refusing.hash())
    ));
    add(format!(
        "always-refusing-script-size-bytes: {}",
        figures.refusing_size
    ));
    add(format!(
        "always-refusing-address: {}",
        hex(refusing_address)
    ));
    add(format!(
        "refused-spend: the locking script refused the spend of the published output after {} CPU steps and {} memory units",
        spend.steps(),
        spend.memory()
    ));
    add(String::new());
    add(
        "The publication transaction, which puts the applied policy in an output nobody can spend (no script runs in it)"
            .to_string(),
    );
    add(format!(
        "reference-script-deposit-lovelace: {}",
        figures.deposit
    ));
    add(format!(
        "publication-transaction-size-bytes: {}",
        figures.publication_size
    ));
    add(format!(
        "publication-transaction-fee-lovelace: {}",
        figures.publication_fee
    ));
    add(format!(
        "publication-cpu-steps: {}",
        figures.publication_steps
    ));
    add(format!(
        "publication-memory-units: {}",
        figures.publication_memory
    ));
    add(String::new());
    add("A mint under the policy that names the published output as a reference input".to_string());
    add(format!(
        "mint-transaction-size-bytes: {}",
        figures.mint_size
    ));
    add(format!("mint-cpu-steps: {}", figures.mint_steps));
    add(format!("mint-memory-units: {}", figures.mint_memory));
    add(format!(
        "mint-transaction-fee-lovelace: {}",
        figures.mint_fee
    ));
    add(format!(
        "mint-reference-script-fee-lovelace: {}",
        figures.reference_script_fee
    ));
    add(format!("mint-collateral-lovelace: {}", figures.collateral));
    add(String::new());
    add("The limits of the parameters, which every figure above is within".to_string());
    add(format!(
        "transaction-size-limit-bytes: {}",
        parameters.maximum_transaction_size
    ));
    add(format!(
        "transaction-cpu-steps-limit: {}",
        parameters.maximum_steps
    ));
    add(format!(
        "transaction-memory-limit: {}",
        parameters.maximum_memory
    ));
    add(format!(
        "block-cpu-steps-limit: {}",
        parameters.maximum_block_steps
    ));
    add(format!(
        "block-memory-limit: {}",
        parameters.maximum_block_memory
    ));
    add(format!(
        "value-size-limit-bytes: {}",
        parameters.maximum_value_size
    ));
    add(format!(
        "reference-script-size-limit-bytes: {} (the ledger fixes it; the file of parameters does not list it)",
        parameters.maximum_reference_script_bytes
    ));
    add(format!(
        "collateral-inputs-limit: {}",
        parameters.maximum_collateral_inputs
    ));
    add(format!(
        "collateral-percent: {}",
        parameters.collateral_percent
    ));
    let mut text = lines.join("\n");
    text.push('\n');
    text
}

/// The script that a file of hex holds, refused unless it is byte for byte the script given.
pub fn require_packaged(script: &Script, packaged: &str) -> Result<(), String> {
    if hex(&script.0) == packaged.trim() {
        Ok(())
    } else {
        Err(format!(
            "the applied policy rebuilt here ({} bytes) is not the packaged script",
            script.0.len()
        ))
    }
}
