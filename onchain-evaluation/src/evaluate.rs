//! The evaluation of the scripts of a transaction as the phase two of the ledger does it.

use crate::cbor::Writer;
use crate::parameters::Parameters;
use crate::transaction::Built;
use pallas_primitives::conway::Redeemer;
use pallas_primitives::Fragment;
use uplc::tx::error::Error;

/// What one script did in one transaction.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The script ended without error, having spent these steps and this memory.
    Accepted { steps: u64, memory: u64 },
    /// The script ended in error, having spent this much, and said this.
    Refused {
        steps: u64,
        memory: u64,
        message: String,
    },
}

impl Outcome {
    pub fn accepted(&self) -> bool {
        matches!(self, Outcome::Accepted { .. })
    }

    pub fn steps(&self) -> u64 {
        match self {
            Outcome::Accepted { steps, .. } | Outcome::Refused { steps, .. } => *steps,
        }
    }

    pub fn memory(&self) -> u64 {
        match self {
            Outcome::Accepted { memory, .. } | Outcome::Refused { memory, .. } => *memory,
        }
    }
}

/// The cost models of a transaction, as the evaluation reads them: Plutus V3 only.
fn cost_models(cost_model: &[i64]) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.map(1).unsigned(2).array(cost_model.len());
    for parameter in cost_model {
        writer.integer(*parameter);
    }
    writer.into_bytes()
}

/// Runs the transaction and reports what the script of the redeemer at `position` of the mint
/// field did.
///
/// The checks of the first phase on scripts and redeemers run too: every script that is needed is
/// present and no other, and every redeemer is for a script that needs one. An error that is not a
/// script ending in error is no outcome, and is returned as an error.
pub fn evaluate(
    built: &Built,
    parameters: &Parameters,
    cost_model: &[i64],
    position: u32,
) -> Result<Outcome, String> {
    let result = uplc::tx::eval_phase_two_raw(
        &built.transaction,
        &built.resolved,
        Some(&cost_models(cost_model)),
        (parameters.maximum_steps, parameters.maximum_memory),
        (
            parameters.zero_time,
            parameters.zero_slot,
            parameters.slot_length,
        ),
        true,
        |_| (),
    );
    match result {
        Ok(redeemers) => {
            for (bytes, _) in redeemers {
                let redeemer =
                    Redeemer::decode_fragment(&bytes).map_err(|error| error.to_string())?;
                if redeemer.index == position {
                    return Ok(Outcome::Accepted {
                        steps: redeemer.ex_units.steps,
                        memory: redeemer.ex_units.mem,
                    });
                }
            }
            Err(format!("no redeemer at position {position}"))
        }
        Err(Error::RedeemerError { index, err, .. }) if index == position => match *err {
            Error::Machine(error, cost, traces) => Ok(Outcome::Refused {
                steps: cost.cpu.max(0) as u64,
                memory: cost.mem.max(0) as u64,
                message: std::iter::once(error.to_string().replace('\n', " "))
                    .chain(traces.iter().map(|trace| trace.to_string()))
                    .collect::<Vec<_>>()
                    .join(" | "),
            }),
            other => Err(format!("the script could not be run: {other}")),
        },
        Err(other) => Err(format!("the transaction could not be evaluated: {other}")),
    }
}
