//! The released keys against the committed vectors: the honest proof verifies and the verifier
//! refuses it for every row's false public inputs. The keys are the ones the development setup
//! produces; these tests are run by `check-circuit`, which names their directory, and are ignored
//! in a plain `cargo test` because producing the keys takes minutes.

#[path = "../../circuit/tests/support/mod.rs"]
mod support;

use ark_bls12_381::Bls12_381;
use ark_groth16::{Proof, ProvingKey, VerifyingKey};
use ark_std::rand::{rngs::StdRng, SeedableRng};
use support::{bytes, refutations, word};
use verifiable_encryption_circuit::assign::{assign_honest, Assignment};
use verifiable_encryption_circuit::proof::{prove, verify};
use verifiable_encryption_setup::keys::{read_proving_key, read_verification_key};

const IGNORED: &str = "run by check-circuit with DEVELOPMENT_KEYS_DIR naming the released keys";

fn keys() -> (ProvingKey<Bls12_381>, VerifyingKey<Bls12_381>) {
    let directory = std::env::var("DEVELOPMENT_KEYS_DIR")
        .expect("DEVELOPMENT_KEYS_DIR names the directory that holds keys/");
    let read = |name: &str| std::fs::read(format!("{directory}/keys/{name}")).expect("a key file");
    (
        read_proving_key(&read("proving-key.bin")).expect("the proving key"),
        read_verification_key(&read("verification-key.bin")).expect("the verification key"),
    )
}

fn honest() -> Assignment {
    let corpus = support::corpus();
    let example = corpus.get("honest_example").unwrap();
    let key: [u8; 64] = bytes(
        example
            .get("recipient_public_key")
            .unwrap()
            .get("bytes")
            .unwrap()
            .as_str()
            .unwrap(),
    )
    .try_into()
    .unwrap();
    let scalar = word(example.get("ephemeral_scalar").unwrap().as_str().unwrap());
    let plaintext: Vec<[u8; 32]> = example
        .get("packed_fields")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|f| word(f.as_str().unwrap()))
        .collect();
    assign_honest(&key, &scalar, &plaintext.try_into().unwrap()).unwrap()
}

fn honest_proof(proving: &ProvingKey<Bls12_381>) -> (Assignment, Proof<Bls12_381>) {
    let assignment = honest();
    let mut rng = StdRng::seed_from_u64(1);
    let proof = prove(proving, &assignment.public, &assignment.witness, &mut rng)
        .expect("the proof is made");
    (assignment, proof)
}

#[test]
#[ignore = "run by check-circuit with DEVELOPMENT_KEYS_DIR naming the released keys"]
fn the_honest_proof_verifies_under_the_released_verification_key() {
    let _ = IGNORED;
    let (proving, verifying) = keys();
    let (assignment, proof) = honest_proof(&proving);
    assert_eq!(verify(&verifying, &assignment.public, &proof), Ok(true));
}

#[test]
#[ignore = "run by check-circuit with DEVELOPMENT_KEYS_DIR naming the released keys"]
fn the_released_verifier_refuses_the_honest_proof_for_each_rows_false_public_inputs() {
    let (proving, verifying) = keys();
    let (assignment, proof) = honest_proof(&proving);
    let honest_verdict = verify(&verifying, &assignment.public, &proof);
    println!("the honest statement: the released verifier returned {honest_verdict:?}");
    assert_eq!(honest_verdict, Ok(true));
    let rows = refutations();
    assert_eq!(rows.len(), 4);
    for row in &rows {
        assert_ne!(
            row.public, assignment.public,
            "{}: the row presents false public inputs",
            row.theorem
        );
        let verdict = verify(&verifying, &row.public, &proof);
        println!(
            "{}: the released verifier returned {verdict:?}",
            row.theorem
        );
        assert_eq!(
            verdict,
            Ok(false),
            "{}: the released verifier must refuse",
            row.theorem
        );
    }
    // What each row substitutes, as the issue's table says.
    let substituted = |row: usize| {
        let p = &rows[row].public;
        let h = &assignment.public;
        (
            p.ephemeral != h.ephemeral,
            p.body_digest != h.body_digest,
            p.plaintext_hash != h.plaintext_hash,
            p.key != h.key,
        )
    };
    assert_eq!(substituted(0), (true, true, false, false));
    assert_eq!(substituted(1), (false, true, false, false));
    assert_eq!(substituted(2), (false, true, false, false));
    assert_eq!(substituted(3), (false, false, true, false));
}

#[test]
#[ignore = "run by check-circuit with DEVELOPMENT_KEYS_DIR naming the released keys"]
fn the_verifier_reads_the_public_inputs_in_the_lean_order() {
    let (proving, verifying) = keys();
    let (assignment, proof) = honest_proof(&proving);
    let mut swapped = assignment.public.clone();
    std::mem::swap(&mut swapped.body_digest, &mut swapped.plaintext_hash);
    assert_ne!(swapped, assignment.public);
    assert_eq!(verify(&verifying, &swapped, &proof), Ok(false));
    let mut other_key = assignment.public.clone();
    other_key.key = assignment.public.ephemeral;
    assert_eq!(verify(&verifying, &other_key, &proof), Ok(false));
}

/// The prover is given each row's own assignments: its false public inputs and the witness the row
/// holds. The proof it makes is presented for those public inputs and the released verifier must
/// refuse it, because the released constraint system is unsatisfied for the row. What this shows is
/// the behaviour of this prover and these keys: it is not a proof that no verifying proof exists,
/// and whoever has the published seed can forge one. It does depend on the constraint groups:
/// keys of a circuit that dropped a group let the same call produce a verifying proof, which the
/// other tests cannot show, since Groth16 ties the honest proof to its public inputs whatever the
/// circuit constrains.
#[test]
#[ignore = "run by check-circuit with DEVELOPMENT_KEYS_DIR naming the released keys"]
fn the_proof_the_prover_makes_for_each_rows_false_statement_is_refused() {
    let (proving, verifying) = keys();
    for (index, row) in refutations().iter().enumerate() {
        let mut rng = StdRng::seed_from_u64(10 + index as u64);
        let proof = prove(&proving, &row.public, &row.witness, &mut rng)
            .unwrap_or_else(|e| panic!("{}: the proof was not made: {e:?}", row.theorem));
        let verdict = verify(&verifying, &row.public, &proof);
        println!(
            "{}: the proof made for the row's own false statement, the released verifier returned {verdict:?}",
            row.theorem
        );
        assert_eq!(
            verdict,
            Ok(false),
            "{}: the proof made for the false statement is refused",
            row.theorem
        );
    }
}

#[test]
#[ignore = "run by check-circuit with DEVELOPMENT_KEYS_DIR naming the released keys"]
fn the_proof_and_public_inputs_files_carry_a_proof_that_verifies() {
    use verifiable_encryption_circuit::circuit::PublicInputs;
    use verifiable_encryption_circuit::proof::{proof_from_bytes, proof_to_bytes};
    let (proving, verifying) = keys();
    let (assignment, proof) = honest_proof(&proving);
    let proof_file = proof_to_bytes(&proof);
    let public_file = assignment.public.to_bytes();
    assert_eq!((proof_file.len(), public_file.len()), (192, 192));
    let read_proof = proof_from_bytes(&proof_file).expect("the proof file");
    let read_public = PublicInputs::from_bytes(&public_file).expect("the public inputs file");
    assert_eq!(verify(&verifying, &read_public, &read_proof), Ok(true));
    // Each word of the file, changed, is another statement.
    for word in 0..6 {
        let mut changed = public_file.clone();
        changed[32 * word + 31] ^= 1;
        let public = PublicInputs::from_bytes(&changed).expect("still canonical");
        assert_eq!(
            verify(&verifying, &public, &read_proof),
            Ok(false),
            "word {word}"
        );
    }
}

#[test]
#[ignore = "run by check-circuit with DEVELOPMENT_KEYS_DIR naming the released keys"]
fn the_same_seed_gives_the_same_proof_bytes_and_another_seed_another_proof_that_verifies() {
    use verifiable_encryption_circuit::proof::{proof_to_bytes, prove_with_seed};
    let (proving, verifying) = keys();
    let assignment = honest();
    let make = |seed: [u8; 32]| {
        prove_with_seed(&proving, &assignment.public, &assignment.witness, seed).unwrap()
    };
    let first = make([1u8; 32]);
    assert_eq!(proof_to_bytes(&first), proof_to_bytes(&make([1u8; 32])));
    let second = make([2u8; 32]);
    assert_ne!(proof_to_bytes(&first), proof_to_bytes(&second));
    for proof in [&first, &second] {
        assert_eq!(verify(&verifying, &assignment.public, proof), Ok(true));
    }
}
