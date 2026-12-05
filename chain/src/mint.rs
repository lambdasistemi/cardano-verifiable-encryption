//! The mint: one token of quantity one under the published policy, with the proof `encrypt-prove`
//! made, naming the output that holds the policy as a reference input.

use crate::build::{address, encoded, input, least_deposit, signed_size, Transaction, ROUNDS};
use crate::documents::{Output as Held, Reference};
use crate::network::{address_network_id, Network};
use pallas_crypto::hash::Hash;
use pallas_txbuilder::{BuildConway, ExUnits, Output, ScriptKind, StagingTransaction};
use verifiable_encryption_circuit::proof::{proof_from_bytes, PROOF_BYTES};
use verifiable_encryption_onchain_evaluation::cases::token_name;
use verifiable_encryption_onchain_evaluation::data;
use verifiable_encryption_onchain_evaluation::evaluate::{evaluate, Outcome};
use verifiable_encryption_onchain_evaluation::fees::{minimum_deposit, transaction_fee};
use verifiable_encryption_onchain_evaluation::parameters::Parameters;
use verifiable_encryption_onchain_evaluation::signed::{output as cbor_output, Utxo};
use verifiable_encryption_onchain_evaluation::transaction::{Built, PolicyId, Script};
use verifiable_encryption_onchain_vectors::data::Data;
use verifiable_encryption_onchain_vectors::proof_data;

/// The bytes of the public inputs of a proof: six words of 32 bytes.
pub const PUBLIC_INPUT_BYTES: usize = 192;

/// What the sender attests: the redeemer the policy reads and the name of the token it asks for.
pub struct Statement {
    pub redeemer: Data,
    pub name: Vec<u8>,
}

/// The statement of a proof and its public inputs for a recipient's key.
///
/// The public inputs are the key (two words), the ephemeral point (two), the digest of the body and
/// the hash of the plaintext. The redeemer carries the last four words and the proof, and the token
/// is named after the last four words: Blake2b-256 of them, in that order.
pub fn statement(key: &[u8], public_inputs: &[u8], proof: &[u8]) -> Result<Statement, String> {
    if public_inputs.len() != PUBLIC_INPUT_BYTES {
        return Err(format!(
            "public inputs: {} bytes where six words have {PUBLIC_INPUT_BYTES}",
            public_inputs.len()
        ));
    }
    if public_inputs[..64] != *key {
        return Err(
            "public inputs: the key they name is not the recipient key; the proof is for another key"
                .to_string(),
        );
    }
    if proof.len() != PROOF_BYTES {
        return Err(format!(
            "proof: {} bytes where a proof has {PROOF_BYTES}",
            proof.len()
        ));
    }
    let proof = proof_from_bytes(proof).map_err(|error| format!("proof: {error}"))?;
    let words: Vec<Vec<u8>> = public_inputs[64..].chunks(32).map(<[u8]>::to_vec).collect();
    let name = token_name(&[
        words[0].clone(),
        words[1].clone(),
        words[2].clone(),
        words[3].clone(),
    ]);
    let mut fields: Vec<Data> = words.into_iter().map(Data::Bytes).collect();
    fields.push(proof_data(&proof));
    Ok(Statement {
        redeemer: Data::Constructor(0, fields),
        name,
    })
}

/// The name of the token an attestation mints: Blake2b-256 of the ephemeral point, the digest of the
/// body and the plaintext hash, in that order. `statement` names the token of a proof by the same
/// function; `verify` asks for the token of a ciphertext by it.
pub fn attestation_name(
    ephemeral: &[u8; 64],
    body_digest: &[u8; 32],
    plaintext_hash: &[u8; 32],
) -> Vec<u8> {
    token_name(&[
        ephemeral[..32].to_vec(),
        ephemeral[32..].to_vec(),
        body_digest.to_vec(),
        plaintext_hash.to_vec(),
    ])
}

/// Refuses an output that is not the publication of this policy on this network: it is absent, it is
/// on the other kind of network, it holds no script, or the script it holds is not the policy.
pub fn check_reference_output(
    reference: &Reference,
    output: Option<&Held>,
    policy_id: &PolicyId,
    network: Network,
) -> Result<(), String> {
    let output = output
        .ok_or_else(|| format!("reference output {reference} is not in the utxos document"))?;
    if address_network_id(&output.address) != Some(network.id()) {
        return Err(format!(
            "reference output {reference} is on {}, the network is {}",
            Network::kind_of_id(address_network_id(&output.address).unwrap_or(0)),
            network.name()
        ));
    }
    let script = output
        .script
        .as_ref()
        .ok_or_else(|| format!("reference output {reference} holds no script"))?;
    if script.language != "PlutusScriptV3" {
        return Err(format!(
            "reference output {reference} holds a {} script, and the policy is Plutus V3",
            script.language
        ));
    }
    let held = Script(script.bytes.clone()).hash();
    if held != *policy_id {
        return Err(format!(
            "reference output {reference} holds a script whose hash is {}, not the policy id {}",
            verifiable_encryption_onchain_evaluation::script::hex(&held),
            verifiable_encryption_onchain_evaluation::script::hex(policy_id)
        ));
    }
    Ok(())
}

/// What a mint is made from.
pub struct Mint<'a> {
    /// The applied policy, which the reference output holds.
    pub policy: &'a Script,
    pub reference: (&'a Reference, &'a Held),
    pub funding: (&'a Reference, &'a Held),
    pub collateral: (&'a Reference, &'a Held),
    pub statement: &'a Statement,
    pub parameters: &'a Parameters,
    pub network: Network,
}

/// A mint, with the units the policy spent in it and what its token output holds.
pub struct Minted {
    pub transaction: Transaction,
    pub units: (u64, u64),
    pub deposit: u64,
}

/// The inputs of the mint with the outputs they resolve to, for the evaluation.
fn resolved(mint: &Mint) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut all = vec![
        (mint.funding, None),
        (mint.collateral, None),
        (mint.reference, Some(mint.policy)),
    ];
    all.dedup_by_key(|((reference, _), _)| **reference);
    all.iter()
        .map(|((reference, held), script)| {
            let utxo = Utxo {
                transaction: reference.transaction,
                index: reference.index,
                output: cbor_output(&held.address, held.lovelace, &None, *script),
            };
            (utxo.reference(), utxo.output)
        })
        .collect()
}

pub fn build_mint(mint: &Mint) -> Result<Minted, String> {
    let parameters = mint.parameters;
    let fees = &parameters.fees;
    let (funding_reference, funding) = mint.funding;
    let (collateral_reference, collateral) = mint.collateral;
    let policy_id: PolicyId = mint.policy.hash();
    let name = &mint.statement.name;
    let sender = address(&funding.address)?;
    let token = |lovelace: u64| {
        Output::new(sender.clone(), lovelace)
            .add_asset(Hash::<28>::from(policy_id), name.clone(), 1)
            .expect("a token name of 32 bytes")
    };
    let deposit = least_deposit(fees, token)?;
    if parameters.maximum_collateral_inputs < 1 {
        return Err("the protocol parameters allow no collateral input".to_string());
    }
    let resolved = resolved(mint);
    let mut fee = 0;
    let mut units = (parameters.maximum_memory, parameters.maximum_steps);
    for _ in 0..ROUNDS {
        let change = funding
            .lovelace
            .checked_sub(deposit)
            .and_then(|left| left.checked_sub(fee))
            .ok_or_else(|| {
                format!(
                    "funding output {funding_reference} holds {} lovelace, which does not cover the token output of {deposit} and the fee of {fee}",
                    funding.lovelace
                )
            })?;
        let change_output = Output::new(sender.clone(), change);
        let needed = minimum_deposit(fees, &encoded(&change_output));
        if change < needed {
            return Err(format!(
                "funding output {funding_reference} leaves {change} lovelace of change, below the {needed} an output needs"
            ));
        }
        let built = StagingTransaction::new()
            .input(input(funding_reference))
            .reference_input(input(mint.reference.0))
            .collateral_input(input(collateral_reference))
            .output(token(deposit))
            .output(change_output)
            .mint_asset(Hash::<28>::from(policy_id), name.clone(), 1)
            .map_err(|error| format!("building the mint: {error}"))?
            .add_mint_redeemer(
                Hash::<28>::from(policy_id),
                data::encode(&mint.statement.redeemer),
                Some(ExUnits {
                    mem: units.0,
                    steps: units.1,
                }),
            )
            .language_view(ScriptKind::PlutusV3, parameters.cost_model.clone())
            .fee(fee)
            .network_id(mint.network.id())
            .build_conway_raw()
            .map_err(|error| format!("building the mint: {error}"))?;
        let spent = match evaluate(
            &Built {
                transaction: built.tx_bytes.0.clone(),
                resolved: resolved.clone(),
            },
            parameters,
            &parameters.cost_model,
            0,
        )? {
            Outcome::Accepted { steps, memory } => (memory, steps),
            Outcome::Refused { message, .. } => {
                return Err(format!("the policy refused the mint: {message}"));
            }
        };
        let size = signed_size(&built)?;
        if size > parameters.maximum_transaction_size {
            return Err(format!(
                "the mint is {size} bytes, above the limit of {} bytes",
                parameters.maximum_transaction_size
            ));
        }
        let least = transaction_fee(fees, size, spent.0, spent.1, mint.policy.0.len());
        if spent == units && least == fee {
            let needed =
                (u128::from(fee) * u128::from(parameters.collateral_percent)).div_ceil(100);
            if u128::from(collateral.lovelace) < needed {
                return Err(format!(
                    "collateral output {collateral_reference} holds {} lovelace, below the {needed} the fee of {fee} requires",
                    collateral.lovelace
                ));
            }
            return Ok(Minted {
                transaction: Transaction::new(built, fee, Some(units)),
                units,
                deposit,
            });
        }
        units = spent;
        fee = least;
    }
    Err("the units and the fee of the mint did not settle".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_inputs_of_the_wrong_length_are_refused() {
        assert!(statement(&[0; 64], &[0; 191], &[0; 192])
            .err()
            .unwrap()
            .contains("191"));
    }

    #[test]
    fn public_inputs_of_another_key_are_refused_before_the_proof_is_read() {
        let mut inputs = vec![0u8; 192];
        inputs[0] = 1;
        let error = statement(&[0; 64], &inputs, &[]).err().unwrap();
        assert!(error.contains("recipient key"), "{error}");
    }
}
