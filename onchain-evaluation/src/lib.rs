//! Complete transactions that mint or burn under the recipient's policy, and the evaluation of
//! the compiled policy in each of them.
//!
//! The transactions are built here (`transaction`), the cases are what each one of them does
//! (`cases`), and `evaluate` runs the policy in a transaction as the phase two of the ledger
//! does: it builds the script context from the transaction and the outputs its inputs resolve to,
//! and runs the script under the cost model of the committed protocol parameters (`parameters`).

pub mod cases;
pub mod cbor;
pub mod checksum;
pub mod data;
pub mod evaluate;
pub mod fees;
pub mod parameters;
pub mod report;
pub mod script;
pub mod signed;
pub mod transaction;

#[cfg(test)]
mod tests {
    use crate::evaluate::{evaluate, Outcome};
    use crate::parameters;
    use crate::script::{accepts_everything, fails_always};
    use crate::transaction::{build, Entry, Script, Spec};
    use verifiable_encryption_onchain_vectors::data::Data;

    const PARAMETERS: &str = include_str!("../../protocol-parameters/preprod-epoch-329.json");

    fn run(script: Script) -> Outcome {
        let parameters = parameters::read(PARAMETERS).expect("the committed parameters");
        let policy = script.hash();
        let built = build(&Spec {
            scripts: &[script],
            mint: &[Entry {
                policy,
                name: b"token".to_vec(),
                quantity: 1,
            }],
            redeemers: &[(policy, Data::Constructor(0, vec![]))],
            cost_model: &parameters.cost_model,
            units: (parameters.maximum_memory, parameters.maximum_steps),
        });
        evaluate(&built, &parameters, &parameters.cost_model, 0).expect("a transaction")
    }

    #[test]
    fn a_transaction_that_mints_under_a_script_that_accepts_is_accepted() {
        let outcome = run(accepts_everything().expect("a script"));
        assert!(outcome.accepted(), "{outcome:?}");
        assert!(outcome.steps() > 0 && outcome.memory() > 0);
    }

    #[test]
    fn the_same_transaction_under_a_script_that_fails_is_refused() {
        let outcome = run(fails_always().expect("a script"));
        assert!(!outcome.accepted(), "{outcome:?}");
    }

    #[test]
    fn a_transaction_whose_script_is_missing_is_no_outcome() {
        let parameters = parameters::read(PARAMETERS).expect("the committed parameters");
        let script = accepts_everything().expect("a script");
        let policy = script.hash();
        let built = build(&Spec {
            scripts: &[],
            mint: &[Entry {
                policy,
                name: b"token".to_vec(),
                quantity: 1,
            }],
            redeemers: &[(policy, Data::Constructor(0, vec![]))],
            cost_model: &parameters.cost_model,
            units: (parameters.maximum_memory, parameters.maximum_steps),
        });
        assert!(evaluate(&built, &parameters, &parameters.cost_model, 0).is_err());
    }
}
