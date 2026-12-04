//! Phase 1 from the public seed: the same bytes every time, a transcript check that accepts them and
//! refuses a changed power, and a file format that reads back what was written.

use ark_bls12_381::G1Affine;
use ark_ec::AffineRepr;
use verifiable_encryption_setup::phase1::{generate, Phase1};
use verifiable_encryption_setup::settings::Settings;

fn settings(seed: &str) -> Settings {
    Settings::parse(&format!(
        "supported-degree-log2 4\nphase1-seed {seed}\nphase2-label label\n"
    ))
    .unwrap()
}

#[test]
fn the_same_seed_gives_the_same_bytes_and_another_seed_other_bytes() {
    let first = generate(&settings("seed one")).unwrap();
    assert_eq!(
        first.to_bytes(),
        generate(&settings("seed one")).unwrap().to_bytes()
    );
    assert_ne!(
        first.to_bytes(),
        generate(&settings("seed two")).unwrap().to_bytes()
    );
    assert_eq!(first.checksum().len(), 64);
}

#[test]
fn the_phase_one_file_reads_back_what_was_written() {
    let phase1 = generate(&settings("seed one")).unwrap();
    assert_eq!(Phase1::from_bytes(&phase1.to_bytes()).unwrap(), phase1);
    let mut bytes = phase1.to_bytes();
    bytes.push(0);
    assert!(Phase1::from_bytes(&bytes).is_err());
    assert!(Phase1::from_bytes(b"not a file").is_err());
}

#[test]
fn the_transcript_check_accepts_the_powers_and_refuses_each_kind_of_change() {
    let phase1 = generate(&settings("seed one")).unwrap();
    let lines = phase1.check().expect("the generated powers are consistent");
    assert!(lines.len() >= 6, "{lines:?}");

    // One power of tau in G1 replaced by another point.
    let mut changed = phase1.clone();
    changed.tau_g1[5] = (G1Affine::generator() * ark_bls12_381::Fr::from(9u64)).into();
    assert!(changed.check().unwrap_err().contains("tau in G1"));

    // One power of tau in G2 replaced.
    let mut changed = phase1.clone();
    changed.tau_g2[3] = changed.tau_g2[2];
    assert!(changed.check().unwrap_err().contains("G2"));

    // One alpha·tau power replaced.
    let mut changed = phase1.clone();
    changed.alpha_tau_g1[2] = changed.alpha_tau_g1[3];
    assert!(changed.check().unwrap_err().contains("alpha tau"));

    // One beta·tau power replaced.
    let mut changed = phase1.clone();
    changed.beta_tau_g1[4] = changed.beta_tau_g1[5];
    assert!(changed.check().unwrap_err().contains("beta tau"));

    // A list of the wrong length.
    let mut changed = phase1.clone();
    changed.tau_g1.pop();
    assert!(changed.check().unwrap_err().contains("wrong length"));
}

/// The weights of the combined pairing checks come from every point of the file. A change built to
/// cancel in the weights the first 64 bytes would give is therefore refused.
#[test]
fn a_change_that_cancels_in_a_challenge_fixed_by_the_header_is_refused() {
    use ark_bls12_381::{Fr, G2Affine};
    use ark_ec::CurveGroup;
    use ark_ff::{Field, UniformRand};
    use verifiable_encryption_setup::labelled_rng;

    let phase1 = generate(&settings("seed one")).unwrap();
    let size = phase1.size();
    // The weights a challenge drawn from the first 64 bytes only would give.
    let mut rng = labelled_rng(&[b"phase 1 check", &phase1.to_bytes()[..64]]);
    let fixed: Vec<Fr> = (0..2 * size).map(|_| Fr::rand(&mut rng)).collect();

    // tau in G2 changed at two places by P and -(w2/w3)·P: the combination of that list is unchanged.
    let point = (G2Affine::generator() * Fr::from(11u64)).into_affine();
    let mut changed = phase1.clone();
    changed.tau_g2[2] = (changed.tau_g2[2] + point).into_affine();
    let ratio = fixed[2] * fixed[3].inverse().unwrap();
    changed.tau_g2[3] = (changed.tau_g2[3] - point * ratio).into_affine();
    assert_ne!(changed, phase1);
    let message = changed.check().unwrap_err();
    assert!(message.contains("G2"), "{message}");
}
