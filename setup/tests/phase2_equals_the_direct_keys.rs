//! Phase 2 computes, from the published powers only, the keys arkworks computes from the secrets.
//! A small circuit and a small domain keep this test fast; the released circuit uses the same code.

use ark_bls12_381::{Bls12_381, Fr, G1Affine, G1Projective, G2Affine, G2Projective};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{Field, PrimeField, Zero};
use ark_groth16::r1cs_to_qap::{LibsnarkReduction, R1CSToQAP};
use ark_groth16::Groth16;
use ark_poly::GeneralEvaluationDomain;
use ark_relations::lc;
use ark_relations::r1cs::{
    ConstraintSynthesizer, ConstraintSystem, ConstraintSystemRef, OptimizationGoal, SynthesisError,
    SynthesisMode, Variable,
};
use ark_snark::SNARK;
use ark_std::rand::SeedableRng;
use verifiable_encryption_setup::phase1::{generate, secrets};
use verifiable_encryption_setup::phase2::{check_keys, compute_keys, delta, system_of};
use verifiable_encryption_setup::settings::Settings;

/// `x^3 + x + 5 = y` with `y` public; the constants make some coefficients other than one.
#[derive(Clone)]
struct Cubic {
    x: Option<Fr>,
}

impl ConstraintSynthesizer<Fr> for Cubic {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let x_value = self.x;
        let x = cs.new_witness_variable(|| x_value.ok_or(SynthesisError::AssignmentMissing))?;
        let square = cs.new_witness_variable(|| {
            x_value
                .map(|v| v * v)
                .ok_or(SynthesisError::AssignmentMissing)
        })?;
        let cube = cs.new_witness_variable(|| {
            x_value
                .map(|v| v * v * v)
                .ok_or(SynthesisError::AssignmentMissing)
        })?;
        let y = cs.new_input_variable(|| {
            x_value
                .map(|v| v * v * v + v + Fr::from(5u64))
                .ok_or(SynthesisError::AssignmentMissing)
        })?;
        cs.enforce_constraint(lc!() + x, lc!() + x, lc!() + square)?;
        cs.enforce_constraint(lc!() + square, lc!() + x, lc!() + cube)?;
        cs.enforce_constraint(
            lc!() + cube + x + (Fr::from(5u64), Variable::One),
            lc!() + Variable::One,
            lc!() + y,
        )?;
        Ok(())
    }
}

fn small_settings() -> Settings {
    Settings::parse(
        "supported-degree-log2 4\nphase1-seed a small public seed for the test\nphase2-label a small public label for the test\n",
    )
    .unwrap()
}

#[test]
fn the_keys_from_the_powers_equal_the_keys_from_the_secrets() {
    let settings = small_settings();
    let phase1 = generate(&settings).unwrap();
    phase1.check().expect("the powers are consistent");
    let system = system_of(Cubic { x: None }).unwrap();
    let delta = delta("label", "checksum", &system.identity);
    let keys = compute_keys(&phase1, &system, delta).unwrap();
    check_keys(&phase1, &system, &keys).expect("the keys are consistent with the powers");

    // The direct way: arkworks' own reduction evaluated at tau.
    let (tau, alpha, beta) = secrets(settings.get("phase1-seed").unwrap());
    let cs = ConstraintSystem::<Fr>::new_ref();
    cs.set_optimization_goal(OptimizationGoal::Constraints);
    cs.set_mode(SynthesisMode::Setup);
    Cubic { x: None }.generate_constraints(cs.clone()).unwrap();
    cs.finalize();
    let (a, b, c, zt, variables, m) = LibsnarkReduction::instance_map_with_evaluation::<
        Fr,
        GeneralEvaluationDomain<Fr>,
    >(cs.clone(), &tau)
    .unwrap();
    assert_eq!(a.len(), variables + 1);
    let inputs = cs.num_instance_variables();
    let g1 = G1Projective::from(G1Affine::generator());
    let g2 = G2Projective::from(G2Affine::generator());
    let delta_inverse = delta.inverse().unwrap();
    let combined = |i: usize| beta * a[i] + alpha * b[i] + c[i];
    let to_g1 = |values: Vec<Fr>| -> Vec<G1Affine> {
        G1Projective::normalize_batch(&values.iter().map(|v| g1 * v).collect::<Vec<_>>())
    };
    assert_eq!(keys.a_query, to_g1(a.clone()));
    assert_eq!(keys.b_g1_query, to_g1(b.clone()));
    assert_eq!(
        keys.b_g2_query,
        G2Projective::normalize_batch(&b.iter().map(|v| g2 * v).collect::<Vec<_>>())
    );
    assert_eq!(
        keys.vk.gamma_abc_g1,
        to_g1((0..inputs).map(combined).collect())
    );
    assert_eq!(
        keys.l_query,
        to_g1(
            (inputs..a.len())
                .map(|i| combined(i) * delta_inverse)
                .collect()
        )
    );
    assert_eq!(
        keys.h_query,
        to_g1(
            (0..m - 1)
                .map(|i| zt * delta_inverse * tau.pow([i as u64]))
                .collect()
        )
    );
    assert_eq!(keys.delta_g1, (g1 * delta).into_affine());
    assert_eq!(keys.vk.delta_g2, (g2 * delta).into_affine());
    assert_eq!(keys.vk.alpha_g1, (g1 * alpha).into_affine());
    assert_eq!(keys.vk.beta_g2, (g2 * beta).into_affine());
    assert_eq!(keys.beta_g1, (g1 * beta).into_affine());
    assert!(!tau.is_zero() && tau.into_bigint() != Default::default());
}

#[test]
fn a_proof_made_with_the_phase_two_keys_verifies_and_a_false_statement_is_refused() {
    let phase1 = generate(&small_settings()).unwrap();
    let system = system_of(Cubic { x: None }).unwrap();
    let keys = compute_keys(
        &phase1,
        &system,
        delta("label", "checksum", &system.identity),
    )
    .unwrap();
    let mut rng = ark_std::rand::rngs::StdRng::seed_from_u64(7);
    let x = Fr::from(3u64);
    let y = Fr::from(35u64);
    let proof = Groth16::<Bls12_381>::prove(&keys, Cubic { x: Some(x) }, &mut rng).unwrap();
    assert!(Groth16::<Bls12_381>::verify(&keys.vk, &[y], &proof).unwrap());
    assert!(!Groth16::<Bls12_381>::verify(&keys.vk, &[y + Fr::from(1u64)], &proof).unwrap());
}

#[test]
fn the_transcript_check_refuses_an_h_query_of_the_wrong_length() {
    let phase1 = generate(&small_settings()).unwrap();
    let system = system_of(Cubic { x: None }).unwrap();
    let keys = compute_keys(
        &phase1,
        &system,
        delta("label", "checksum", &system.identity),
    )
    .unwrap();
    // The cubic circuit has 3 constraints and 2 instance variables: a domain of 8 points, 7 powers.
    assert_eq!(keys.h_query.len(), 7);
    check_keys(&phase1, &system, &keys).expect("the honest keys");

    let mut truncated = keys.clone();
    truncated.h_query.pop();
    let message = check_keys(&phase1, &system, &truncated).unwrap_err();
    assert!(message.contains("h query has 6 powers"), "{message}");

    let mut longer = keys.clone();
    longer.h_query.push(longer.h_query[0]);
    assert!(check_keys(&phase1, &system, &longer)
        .unwrap_err()
        .contains("h query has 8"));

    let mut empty = keys.clone();
    empty.h_query.clear();
    assert!(check_keys(&phase1, &system, &empty)
        .unwrap_err()
        .contains("h query has 0"));
}
