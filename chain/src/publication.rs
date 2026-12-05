//! The publication of the policy: an output that holds the applied policy as its reference script,
//! locked by a script that refuses every spend.

use crate::build::{address, encoded, input, least_deposit, signed_size, Transaction, ROUNDS};
use crate::documents::{Output as Held, Reference};
use crate::network::Network;
use pallas_txbuilder::{BuildConway, Output, ScriptKind, StagingTransaction};
use verifiable_encryption_onchain_evaluation::fees::{minimum_deposit, transaction_fee};
use verifiable_encryption_onchain_evaluation::parameters::Parameters;
use verifiable_encryption_onchain_evaluation::signed::script_address;
use verifiable_encryption_onchain_evaluation::transaction::Script;

/// What a publication is made from.
pub struct Publication<'a> {
    /// The applied policy: the script the output holds.
    pub policy: &'a Script,
    /// The script that refuses every spend: the output is locked by it.
    pub refusing: &'a Script,
    pub funding: (&'a Reference, &'a Held),
    pub parameters: &'a Parameters,
    pub network: Network,
}

/// A publication and the ada its output holds.
pub struct Published {
    pub transaction: Transaction,
    /// The deposit: the least ada the ledger allows for the output.
    pub deposit: u64,
}

/// The address of the script that refuses every spend, on a network.
pub fn lock_address(refusing: &Script, network: Network) -> Vec<u8> {
    let mut address = script_address(refusing);
    address[0] = (address[0] & 0xf0) | network.id();
    address
}

pub fn build_publication(publication: &Publication) -> Result<Published, String> {
    let (reference, funding) = publication.funding;
    let fees = &publication.parameters.fees;
    let sender = address(&funding.address)?;
    let lock = address(&lock_address(publication.refusing, publication.network))?;
    let held = |lovelace: u64| {
        Output::new(lock.clone(), lovelace)
            .set_inline_script(ScriptKind::PlutusV3, publication.policy.0.clone())
    };
    let deposit = least_deposit(fees, held)?;
    let mut fee = 0;
    for _ in 0..ROUNDS {
        let change = funding
            .lovelace
            .checked_sub(deposit)
            .and_then(|left| left.checked_sub(fee))
            .ok_or_else(|| {
                format!(
                    "funding output {reference} holds {} lovelace, which does not cover the deposit of {deposit} and the fee of {fee}",
                    funding.lovelace
                )
            })?;
        let change_output = Output::new(sender.clone(), change);
        let needed = minimum_deposit(fees, &encoded(&change_output));
        if change < needed {
            return Err(format!(
                "funding output {reference} leaves {change} lovelace of change, below the {needed} an output needs"
            ));
        }
        let built = StagingTransaction::new()
            .input(input(reference))
            .output(held(deposit))
            .output(change_output)
            .fee(fee)
            .network_id(publication.network.id())
            .build_conway_raw()
            .map_err(|error| format!("building the publication: {error}"))?;
        let least = transaction_fee(fees, signed_size(&built)?, 0, 0, 0);
        if least == fee {
            return Ok(Published {
                transaction: Transaction::new(built, fee, None),
                deposit,
            });
        }
        fee = least;
    }
    Err("the fee of the publication did not settle".to_string())
}
