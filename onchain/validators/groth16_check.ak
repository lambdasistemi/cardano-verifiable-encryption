use groth16.{Proof, VerificationKey}

/// What the check of the verifier sends as the redeemer: the six public inputs and the proof.
pub type Request {
  public_inputs: List<ByteArray>,
  proof: Proof,
}

/// Runs the verifier alone, under the verification key given as the parameter. The check applies
/// the released key and evaluates this compiled script on each case.
validator groth16_check(key: VerificationKey) {
  mint(request: Request, _policy_id: ByteArray, _transaction: Data) {
    groth16.verify(key, request.public_inputs, request.proof)
  }

  else(_) {
    fail
  }
}
