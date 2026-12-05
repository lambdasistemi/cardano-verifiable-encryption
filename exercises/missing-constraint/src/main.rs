//! A missing constraint lets a false proof verify.
//!
//! One statement is proved with Groth16 over BLS12-381: "I know `x` with `x * x = y`", where `y` is
//! public. The program makes three runs and prints, for each, the public input, the circuit used
//! and whether the proof verifies:
//!
//! 1. the complete circuit, an honest `x`: the proof verifies;
//! 2. the complete circuit, a false claim (a `y` that no `x` squares to): a proof is produced from
//!    a wrong `x` and does not verify;
//! 3. the weakened circuit, the same false claim: the proof verifies.
//!
//! The two circuits below differ in one statement, the multiplication constraint. Keys are
//! development keys, made when the program runs from a fixed seed, so the report is the same on
//! every run. The program exits with a non-zero status, naming the run, when a run does not have the
//! outcome it is meant to show.

use ark_bls12_381::{Bls12_381, Fr};
use ark_ff::Field;
use ark_groth16::Groth16;
use ark_relations::lc;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
use ark_snark::SNARK;
use ark_std::rand::{rngs::StdRng, SeedableRng};
use std::process::ExitCode;

/// The seed of every random choice: the keys and the proofs.
const SEED: u64 = 17;

/// The statement `x * x = y` with every constraint written. `y` is public, `x` is private.
struct CompleteCircuit {
    x: Option<Fr>,
    y: Option<Fr>,
}

impl ConstraintSynthesizer<Fr> for CompleteCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let y = cs.new_input_variable(|| self.y.ok_or(SynthesisError::AssignmentMissing))?;
        let x = cs.new_witness_variable(|| self.x.ok_or(SynthesisError::AssignmentMissing))?;
        cs.enforce_constraint(lc!() + x, lc!() + x, lc!() + y)?;
        Ok(())
    }
}

/// The same circuit with the multiplication constraint removed: `x` and `y` are declared and
/// nothing ties them together.
struct WeakenedCircuit {
    x: Option<Fr>,
    y: Option<Fr>,
}

impl ConstraintSynthesizer<Fr> for WeakenedCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let _y = cs.new_input_variable(|| self.y.ok_or(SynthesisError::AssignmentMissing))?;
        let _x = cs.new_witness_variable(|| self.x.ok_or(SynthesisError::AssignmentMissing))?;
        Ok(())
    }
}

/// Which circuit a run uses.
#[derive(Clone, Copy)]
enum Which {
    Complete,
    Weakened,
}

/// One run: a claim, the witness the prover uses, the circuit, and what verification must say.
struct Run {
    title: &'static str,
    which: Which,
    y: Fr,
    x: Fr,
    must_verify: bool,
}

fn main() -> ExitCode {
    let mut rng = StdRng::seed_from_u64(SEED);

    // Development keys for each circuit, from the one seed.
    let (complete_pk, complete_vk) = Groth16::<Bls12_381>::circuit_specific_setup(
        CompleteCircuit { x: None, y: None },
        &mut rng,
    )
    .expect("setup of the complete circuit");
    let (weakened_pk, weakened_vk) = Groth16::<Bls12_381>::circuit_specific_setup(
        WeakenedCircuit { x: None, y: None },
        &mut rng,
    )
    .expect("setup of the weakened circuit");

    // A public input no `x` squares to: the smallest number whose Legendre symbol is -1, found
    // here and not assumed.
    let false_y = (2u64..)
        .map(Fr::from)
        .find(|candidate| candidate.legendre().is_qnr())
        .expect("a number without a square root exists");
    let honest_x = Fr::from(7u64);

    let runs = [
        Run {
            title: "honest claim, complete circuit",
            which: Which::Complete,
            y: honest_x * honest_x,
            x: honest_x,
            must_verify: true,
        },
        Run {
            title: "false claim, complete circuit",
            which: Which::Complete,
            y: false_y,
            x: honest_x,
            must_verify: false,
        },
        Run {
            title: "false claim, weakened circuit",
            which: Which::Weakened,
            y: false_y,
            x: honest_x,
            must_verify: true,
        },
    ];

    let mut all_as_stated = true;
    for (index, run) in runs.iter().enumerate() {
        let number = index + 1;
        let (x, y) = (Some(run.x), Some(run.y));
        // The prover is not asked whether the claim is true: it proves from whatever it is given.
        let verified = match run.which {
            Which::Complete => {
                let proof =
                    Groth16::<Bls12_381>::prove(&complete_pk, CompleteCircuit { x, y }, &mut rng)
                        .expect("proof of the complete circuit");
                Groth16::<Bls12_381>::verify(&complete_vk, &[run.y], &proof)
            }
            Which::Weakened => {
                let proof =
                    Groth16::<Bls12_381>::prove(&weakened_pk, WeakenedCircuit { x, y }, &mut rng)
                        .expect("proof of the weakened circuit");
                Groth16::<Bls12_381>::verify(&weakened_vk, &[run.y], &proof)
            }
        };
        let verified = verified.expect("verification runs");

        println!("run {number}: {}", run.title);
        println!("  public input y: {}", run.y);
        if run.y.legendre().is_qnr() {
            println!("  legendre symbol of y: -1");
            println!("  square root of y: none");
        }
        println!("  witness x: {}", run.x);
        match run.which {
            Which::Complete => {
                println!("  circuit: complete");
                println!("  multiplication constraint: enforced");
            }
            Which::Weakened => {
                println!("  circuit: weakened");
                println!("  multiplication constraint: removed");
            }
        }
        println!("  proof: produced");
        println!(
            "  verification: {}",
            if verified { "passed" } else { "failed" }
        );
        println!();

        if verified != run.must_verify {
            eprintln!(
                "run {number}: verification {}, expected {}",
                if verified { "passed" } else { "failed" },
                if run.must_verify { "passed" } else { "failed" }
            );
            all_as_stated = false;
        }
    }

    if all_as_stated {
        println!("all three runs have their stated outcome");
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
