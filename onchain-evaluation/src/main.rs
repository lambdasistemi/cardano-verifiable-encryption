//! `policy-evaluation <without-traces> <with-traces> <verification-key> <proof> <public-inputs>
//! <protocol-parameters>`
//!
//! Evaluates the compiled policy, applied to the key of the released proof and to the released
//! verification key, in a complete transaction for each case, under the cost model of the
//! committed protocol parameters. The two blueprints hold the same policy, one built without
//! traces and one with: the first decides every case and gives its execution units, the second
//! says why a case is refused, and the two must agree on every case.
//!
//! Prints one line for each case:
//! `case <name> <accepted|refused> steps=<n> memory=<n> reason=<what the traces said, or ->`

use ark_bls12_381::Bls12_381;
use ark_groth16::VerifyingKey;
use std::fs;
use verifiable_encryption_circuit::proof::{proof_from_bytes, verification_key_from_bytes};
use verifiable_encryption_onchain_evaluation::cases::{cases, Case, Honest};
use verifiable_encryption_onchain_evaluation::evaluate::{evaluate, Outcome};
use verifiable_encryption_onchain_evaluation::parameters::{self, Parameters};
use verifiable_encryption_onchain_evaluation::script::{
    accepts_everything, from_blueprint, hex, recipient_policy,
};
use verifiable_encryption_onchain_evaluation::transaction::{build, Entry, PolicyId, Script, Spec};
use verifiable_encryption_onchain_vectors::data::Data;

const POLICY: &str = "recipient_policy.recipient_policy.mint";

/// What a compiled policy does in the transaction of a case, under a cost model.
struct Evaluation<'a> {
    parameters: &'a Parameters,
    verification_key: &'a VerifyingKey<Bls12_381>,
    unrelated: &'a Script,
}

impl Evaluation<'_> {
    /// The outcome of the case, and the id of the policy the transaction was evaluated under: the
    /// hash of the very script that ran, so that an id printed with an outcome is the id of what
    /// decided it.
    fn run(
        &self,
        case: &Case,
        script: &Script,
        cost_model: &[i64],
    ) -> Result<(Outcome, PolicyId), String> {
        let policy = recipient_policy(script, &case.key[0], &case.key[1], self.verification_key)?;
        let policy_id = policy.hash();
        let unrelated_id = self.unrelated.hash();
        let entry = |policy, (name, quantity): &(Vec<u8>, i64)| Entry {
            policy,
            name: name.clone(),
            quantity: *quantity,
        };
        let mut mint: Vec<Entry> = case.entries.iter().map(|e| entry(policy_id, e)).collect();
        let mut scripts = vec![policy];
        let mut redeemers = vec![(policy_id, case.redeemer.clone())];
        let mut policies = vec![policy_id];
        if !case.unrelated.is_empty() {
            mint.extend(case.unrelated.iter().map(|e| entry(unrelated_id, e)));
            scripts.push(self.unrelated.clone());
            redeemers.push((unrelated_id, Data::Constructor(0, vec![])));
            policies.push(unrelated_id);
        }
        let built = build(&Spec {
            scripts: &scripts,
            mint: &mint,
            redeemers: &redeemers,
            cost_model: &self.parameters.cost_model,
            units: (
                self.parameters.maximum_memory,
                self.parameters.maximum_steps,
            ),
        });
        // The mint field is ordered by policy id, and a redeemer names the position in it.
        policies.sort();
        let position = policies.iter().position(|id| *id == policy_id);
        evaluate(
            &built,
            self.parameters,
            cost_model,
            position.expect("the policy is minted") as u32,
        )
        .map(|outcome| (outcome, policy_id))
    }
}

fn run_all(arguments: &[String]) -> Result<(), String> {
    let [without_traces, with_traces, key_path, proof_path, inputs_path, parameters_path] =
        arguments
    else {
        return Err("usage: policy-evaluation <without-traces> <with-traces> <verification-key> <proof> <public-inputs> <protocol-parameters>".to_string());
    };
    let text =
        |path: &String| fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"));
    let bytes = |path: &String| fs::read(path).map_err(|e| format!("cannot read {path}: {e}"));
    let (silent, blueprint_hash) = from_blueprint(&text(without_traces)?, POLICY)?;
    let (traced, _) = from_blueprint(&text(with_traces)?, POLICY)?;
    if hex(&silent.hash()) != blueprint_hash {
        return Err("the hash of the script is not the hash the blueprint gives".to_string());
    }
    let parameters = parameters::read(&text(parameters_path)?)?;
    let verification_key = verification_key_from_bytes(&bytes(key_path)?)?;
    let proof = proof_from_bytes(&bytes(proof_path)?)?;
    let inputs = bytes(inputs_path)?;
    if inputs.len() != 192 {
        return Err(format!(
            "{inputs_path} is {} bytes where six words have 192",
            inputs.len()
        ));
    }
    let honest = Honest {
        words: std::array::from_fn(|index| {
            inputs[32 * index..32 * index + 32]
                .try_into()
                .expect("32 bytes")
        }),
        proof,
    };
    let unrelated = accepts_everything()?;
    let evaluation = Evaluation {
        parameters: &parameters,
        verification_key: &verification_key,
        unrelated: &unrelated,
    };

    println!(
        "parameters {} epoch {}: the cost model of Plutus V3 has {} values; a transaction may spend {} steps and {} memory",
        parameters.network,
        parameters.epoch,
        parameters.cost_model.len(),
        parameters.maximum_steps,
        parameters.maximum_memory
    );
    println!(
        "script {} bytes without traces, {} with traces; the hash {blueprint_hash} is the one the blueprint gives",
        silent.0.len(),
        traced.0.len(),
    );

    let all = cases(&honest);
    for case in &all {
        let (decided, evaluated_policy) = evaluation.run(case, &silent, &parameters.cost_model)?;
        let (explained, _) = evaluation.run(case, &traced, &parameters.cost_model)?;
        if decided.accepted() != explained.accepted() {
            return Err(format!(
                "the script with traces and the script without disagree on {}",
                case.name
            ));
        }
        let reason = match &explained {
            Outcome::Accepted { .. } => "-".to_string(),
            Outcome::Refused { message, .. } => message.clone(),
        };
        println!(
            "case {} {} steps={} memory={} reason={reason}",
            case.name,
            if decided.accepted() {
                "accepted"
            } else {
                "refused"
            },
            decided.steps(),
            decided.memory(),
        );
        // The policy id of the script that decided this case, for the release check to bind to the
        // packaged one.
        println!("policy-of-case {} {}", case.name, hex(&evaluated_policy));
    }

    // The cost model of the file is the one the evaluation runs under: the same transaction,
    // evaluated under a model of twice the cost, spends more.
    let first = all.first().ok_or("there are no cases")?;
    let (committed, _) = evaluation.run(first, &silent, &parameters.cost_model)?;
    let doubled: Vec<i64> = parameters.cost_model.iter().map(|p| p * 2).collect();
    let (twice, _) = evaluation.run(first, &silent, &doubled)?;
    println!(
        "control cost-models-are-used steps={} steps-under-doubled-model={}",
        committed.steps(),
        twice.steps()
    );
    if twice.steps() <= committed.steps() {
        return Err("the evaluation does not run under the cost model it was given".to_string());
    }
    Ok(())
}

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let Err(message) = run_all(&arguments) {
        eprintln!("{message}");
        std::process::exit(1);
    }
}
