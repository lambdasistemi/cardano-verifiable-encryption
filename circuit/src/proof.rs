//! Groth16 proving and verification of the released circuit on BLS12-381, and the files that carry
//! keys and proofs.

use crate::circuit::{PublicInputs, Released, Witness};
use ark_bls12_381::Bls12_381;
use ark_groth16::{Groth16, PreparedVerifyingKey, Proof, ProvingKey, VerifyingKey};
use ark_relations::r1cs::SynthesisError;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_snark::SNARK;
use ark_std::rand::{rngs::StdRng, CryptoRng, RngCore, SeedableRng};

/// What every program that loads the development keys says, in the archive and in the notes of the
/// prerelease too.
pub const DEVELOPMENT_KEYS_NOTICE: &str =
    "development keys, test networks only, whoever ran the setup could forge attestations";

/// The bytes of a proof file: the compressed arkworks encoding of three points.
pub const PROOF_BYTES: usize = 192;

/// A proof that the witness satisfies the released circuit for these public inputs. The proof is
/// made for whatever assignments are given: a false statement gives a proof that verification
/// refuses.
pub fn prove<R: RngCore + CryptoRng>(
    key: &ProvingKey<Bls12_381>,
    public: &PublicInputs,
    witness: &Witness,
    rng: &mut R,
) -> Result<Proof<Bls12_381>, SynthesisError> {
    let circuit = Released {
        public: Some(public.clone()),
        witness: Some(witness.clone()),
    };
    Groth16::<Bls12_381>::prove(key, circuit, rng)
}

/// The same, with the proof randomness drawn from a 32-byte seed. The seed is the only source of
/// randomness: a fixed seed gives the same proof bytes every time.
pub fn prove_with_seed(
    key: &ProvingKey<Bls12_381>,
    public: &PublicInputs,
    witness: &Witness,
    seed: [u8; 32],
) -> Result<Proof<Bls12_381>, SynthesisError> {
    prove(key, public, witness, &mut StdRng::from_seed(seed))
}

/// Whether the proof verifies for these public inputs, given to the verifier in the order of
/// `ByteFormat.publicInputs`. A refusal is `Ok(false)`; an error is a malformed key or input.
pub fn verify(
    key: &VerifyingKey<Bls12_381>,
    public: &PublicInputs,
    proof: &Proof<Bls12_381>,
) -> Result<bool, SynthesisError> {
    let prepared: PreparedVerifyingKey<Bls12_381> = key.clone().into();
    Groth16::<Bls12_381>::verify_with_processed_vk(&prepared, &public.to_field_elements(), proof)
}

pub fn proving_key_to_bytes(key: &ProvingKey<Bls12_381>) -> Vec<u8> {
    let mut bytes = Vec::new();
    key.serialize_compressed(&mut bytes)
        .expect("a proving key writes to memory");
    bytes
}

pub fn verification_key_to_bytes(key: &VerifyingKey<Bls12_381>) -> Vec<u8> {
    let mut bytes = Vec::new();
    key.serialize_compressed(&mut bytes)
        .expect("a verification key writes to memory");
    bytes
}

pub fn proving_key_from_bytes(bytes: &[u8]) -> Result<ProvingKey<Bls12_381>, String> {
    ProvingKey::deserialize_compressed(bytes).map_err(|e| format!("proving key: {e}"))
}

pub fn verification_key_from_bytes(bytes: &[u8]) -> Result<VerifyingKey<Bls12_381>, String> {
    VerifyingKey::deserialize_compressed(bytes).map_err(|e| format!("verification key: {e}"))
}

pub fn proof_to_bytes(proof: &Proof<Bls12_381>) -> Vec<u8> {
    let mut bytes = Vec::new();
    proof
        .serialize_compressed(&mut bytes)
        .expect("a proof writes to memory");
    bytes
}

/// A proof from its file: exactly [`PROOF_BYTES`] bytes of valid points.
pub fn proof_from_bytes(bytes: &[u8]) -> Result<Proof<Bls12_381>, String> {
    if bytes.len() != PROOF_BYTES {
        return Err(format!(
            "wrong length, {} bytes where a proof has {PROOF_BYTES}",
            bytes.len()
        ));
    }
    Proof::deserialize_compressed(bytes).map_err(|e| format!("not a proof: {e}"))
}
