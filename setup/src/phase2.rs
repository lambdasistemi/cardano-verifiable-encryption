//! Phase 2: the Groth16 keys of the released constraint system, from the phase 1 powers.
//!
//! The keys are the ones arkworks' own generator computes from `tau`, `alpha`, `beta`, `gamma = 1`
//! and `delta`, except that `tau` is never known: the Lagrange coefficients of the domain are taken
//! in the exponent by an inverse transform of the published powers, and every key element is a sum
//! of them.

use crate::phase1::Phase1;
use crate::{labelled_rng, sha256_hex};
use ark_bls12_381::{Bls12_381, Fr, G1Affine, G1Projective, G2Affine, G2Projective};
use ark_ec::pairing::Pairing;
use ark_ec::{AffineRepr, CurveGroup, PrimeGroup, VariableBaseMSM};
use ark_ff::{Field, One, UniformRand, Zero};
use ark_groth16::{ProvingKey, VerifyingKey};
use ark_poly::{EvaluationDomain, GeneralEvaluationDomain};
use ark_relations::r1cs::{
    ConstraintMatrices, ConstraintSynthesizer, ConstraintSystem, OptimizationGoal, SynthesisMode,
};
use ark_serialize::CanonicalSerialize;
use verifiable_encryption_circuit::circuit::Released;

/// The released constraint system as the prover sees it, and its identity.
pub struct System {
    pub matrices: ConstraintMatrices<Fr>,
    pub identity: String,
}

/// Build the released circuit without values and finalize it as the prover does.
pub fn released_system() -> Result<System, String> {
    system_of(Released::default())
}

/// Any circuit, built without values and finalized as the prover does.
pub fn system_of<C: ConstraintSynthesizer<Fr>>(circuit: C) -> Result<System, String> {
    let cs = ConstraintSystem::<Fr>::new_ref();
    cs.set_optimization_goal(OptimizationGoal::Constraints);
    cs.set_mode(SynthesisMode::Setup);
    circuit
        .generate_constraints(cs.clone())
        .map_err(|e| format!("the released circuit: {e:?}"))?;
    cs.finalize();
    let matrices = cs.to_matrices().ok_or("no matrices")?;
    let identity = identity(&matrices);
    Ok(System { matrices, identity })
}

/// The SHA-256 digest of the counts and of every row of the three matrices.
pub fn identity(matrices: &ConstraintMatrices<Fr>) -> String {
    let mut bytes = Vec::new();
    for count in [
        matrices.num_instance_variables,
        matrices.num_witness_variables,
        matrices.num_constraints,
    ] {
        bytes.extend_from_slice(&(count as u64).to_le_bytes());
    }
    for matrix in [&matrices.a, &matrices.b, &matrices.c] {
        for row in matrix {
            bytes.extend_from_slice(&(row.len() as u64).to_le_bytes());
            for (coefficient, index) in row {
                coefficient
                    .serialize_compressed(&mut bytes)
                    .expect("a field element");
                bytes.extend_from_slice(&(*index as u64).to_le_bytes());
            }
        }
    }
    sha256_hex(&bytes)
}

/// The secret of phase 2, drawn from the label, the phase 1 checksum and the system's identity.
pub fn delta(label: &str, phase1_checksum: &str, identity: &str) -> Fr {
    let mut rng = labelled_rng(&[
        b"phase 2",
        label.as_bytes(),
        phase1_checksum.as_bytes(),
        identity.as_bytes(),
    ]);
    loop {
        let delta = Fr::rand(&mut rng);
        if !delta.is_zero() {
            return delta;
        }
    }
}

fn scaled<G: PrimeGroup<ScalarField = Fr>>(point: G, coefficient: &Fr) -> G {
    if coefficient.is_one() {
        point
    } else {
        point * coefficient
    }
}

/// The proving key (its verifying key inside) for `system`, from the powers and `delta`.
pub fn compute_keys(
    phase1: &Phase1,
    system: &System,
    delta: Fr,
) -> Result<ProvingKey<Bls12_381>, String> {
    let matrices = &system.matrices;
    let inputs = matrices.num_instance_variables;
    let constraints = matrices.num_constraints;
    let variables = inputs + matrices.num_witness_variables;
    let domain = GeneralEvaluationDomain::<Fr>::new(constraints + inputs)
        .ok_or("the system is too large for the domain")?;
    let m = domain.size();
    if m > phase1.size() {
        return Err(format!(
            "the system needs a domain of {m} points, phase 1 supports {}",
            phase1.size()
        ));
    }
    let delta_inverse = delta.inverse().ok_or("delta is zero")?;

    let projective1 = |points: &[G1Affine]| -> Vec<G1Projective> {
        points.iter().map(|p| G1Projective::from(*p)).collect()
    };
    let lagrange_g1 = domain.ifft(&projective1(&phase1.tau_g1[..m]));
    let lagrange_alpha = domain.ifft(&projective1(&phase1.alpha_tau_g1[..m]));
    let lagrange_beta = domain.ifft(&projective1(&phase1.beta_tau_g1[..m]));
    let lagrange_g2 = domain.ifft(
        &phase1.tau_g2[..m]
            .iter()
            .map(|p| G2Projective::from(*p))
            .collect::<Vec<_>>(),
    );

    let mut a_g1 = vec![G1Projective::zero(); variables];
    let mut b_g1 = vec![G1Projective::zero(); variables];
    let mut b_g2 = vec![G2Projective::zero(); variables];
    // beta·A_i + alpha·B_i + C_i at tau, in G1
    let mut sum = vec![G1Projective::zero(); variables];

    for i in 0..inputs {
        a_g1[i] += lagrange_g1[constraints + i];
        sum[i] += lagrange_beta[constraints + i];
    }
    for j in 0..constraints {
        for (coefficient, index) in &matrices.a[j] {
            a_g1[*index] += scaled(lagrange_g1[j], coefficient);
            sum[*index] += scaled(lagrange_beta[j], coefficient);
        }
        for (coefficient, index) in &matrices.b[j] {
            b_g1[*index] += scaled(lagrange_g1[j], coefficient);
            b_g2[*index] += scaled(lagrange_g2[j], coefficient);
            sum[*index] += scaled(lagrange_alpha[j], coefficient);
        }
        for (coefficient, index) in &matrices.c[j] {
            sum[*index] += scaled(lagrange_g1[j], coefficient);
        }
    }

    let g1 = G1Projective::from(G1Affine::generator());
    let g2 = G2Projective::from(G2Affine::generator());
    let gamma_abc_g1 = G1Projective::normalize_batch(&sum[..inputs]);
    let l_query = G1Projective::normalize_batch(
        &sum[inputs..]
            .iter()
            .map(|p| *p * delta_inverse)
            .collect::<Vec<_>>(),
    );
    // tau^i · (tau^m - 1) / delta for i < m - 1
    let h_query = G1Projective::normalize_batch(
        &(0..m - 1)
            .map(|i| {
                (G1Projective::from(phase1.tau_g1[m + i]) - G1Projective::from(phase1.tau_g1[i]))
                    * delta_inverse
            })
            .collect::<Vec<_>>(),
    );
    Ok(ProvingKey {
        vk: VerifyingKey {
            alpha_g1: phase1.alpha_g1,
            beta_g2: phase1.beta_g2,
            gamma_g2: G2Affine::generator(),
            delta_g2: (g2 * delta).into_affine(),
            gamma_abc_g1,
        },
        beta_g1: phase1.beta_g1,
        delta_g1: (g1 * delta).into_affine(),
        a_query: G1Projective::normalize_batch(&a_g1),
        b_g1_query: G1Projective::normalize_batch(&b_g1),
        b_g2_query: G2Projective::normalize_batch(&b_g2),
        h_query,
        l_query,
    })
}

/// The transcript check of phase 2: the keys carry the points of phase 1, `delta` is the same in
/// both groups, and the `h` powers are one geometric progression in the `tau` of phase 1.
pub fn check_keys(
    phase1: &Phase1,
    system: &System,
    keys: &ProvingKey<Bls12_381>,
) -> Result<Vec<String>, String> {
    let fail = |what: &str| Err(format!("phase 2 check failed: {what}"));
    let matrices = &system.matrices;
    let variables = matrices.num_instance_variables + matrices.num_witness_variables;
    let g1 = G1Affine::generator();
    let g2 = G2Affine::generator();
    let mut lines = Vec::new();
    if keys.a_query.len() != variables
        || keys.b_g1_query.len() != variables
        || keys.b_g2_query.len() != variables
        || keys.vk.gamma_abc_g1.len() != matrices.num_instance_variables
        || keys.l_query.len() != matrices.num_witness_variables
    {
        return fail("a query has the wrong length for the constraint system");
    }
    lines.push(format!(
        "query lengths match the constraint system: {} variables, {} public, {} h powers",
        variables,
        matrices.num_instance_variables,
        keys.h_query.len()
    ));
    if keys.vk.alpha_g1 != phase1.alpha_g1
        || keys.vk.beta_g2 != phase1.beta_g2
        || keys.beta_g1 != phase1.beta_g1
        || keys.vk.gamma_g2 != g2
    {
        return fail("alpha, beta or gamma differ from phase 1");
    }
    lines.push("alpha and beta are the points of phase 1; gamma is the generator: ok".to_string());
    if Bls12_381::pairing(keys.delta_g1, g2) != Bls12_381::pairing(g1, keys.vk.delta_g2) {
        return fail("delta differs between the two groups");
    }
    lines.push("delta is the same in both groups: ok".to_string());
    let domain = GeneralEvaluationDomain::<Fr>::new(
        matrices.num_constraints + matrices.num_instance_variables,
    )
    .ok_or("the system is too large for the domain")?;
    if keys.h_query.len() != domain.size() - 1 {
        return fail(&format!(
            "the h query has {} powers, the domain of {} points needs {}",
            keys.h_query.len(),
            domain.size(),
            domain.size() - 1
        ));
    }
    let mut rng = labelled_rng(&[b"phase 2 check", system.identity.as_bytes()]);
    let rho: Vec<Fr> = (0..keys.h_query.len())
        .map(|_| Fr::rand(&mut rng))
        .collect();
    let n = keys.h_query.len() - 1;
    let lhs = G1Projective::msm(&keys.h_query[1..], &rho[..n]).map_err(|e| format!("{e}"))?;
    let rhs = G1Projective::msm(&keys.h_query[..n], &rho[..n]).map_err(|e| format!("{e}"))?;
    if Bls12_381::pairing(lhs.into_affine(), g2)
        != Bls12_381::pairing(rhs.into_affine(), phase1.tau_g2[1])
    {
        return fail("the h powers are not a geometric progression in tau");
    }
    lines.push("the h powers are a geometric progression in the tau of phase 1: ok".to_string());
    Ok(lines)
}
