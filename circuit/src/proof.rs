//! Groth16 proving and verification of the released circuit on BLS12-381.

use crate::circuit::{PublicInputs, Released, Witness};
use ark_bls12_381::Bls12_381;
use ark_groth16::{Groth16, PreparedVerifyingKey, Proof, ProvingKey, VerifyingKey};
use ark_relations::r1cs::SynthesisError;
use ark_snark::SNARK;
use ark_std::rand::{CryptoRng, RngCore};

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
