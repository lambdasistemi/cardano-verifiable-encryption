use aiken/collection/dict
use cardano/assets.{PolicyId}
use cardano/transaction.{Transaction}
use groth16.{VerificationKey}
use policy.{Redeemer}

/// The minting policy of a recipient. Its parameters are the two words of the recipient's key
/// and the verification key of the circuit; nothing in a transaction replaces either. The
/// entries it decides on are its own: the names and quantities that the transaction mints or
/// burns under this policy.
validator recipient_policy(
  key_x: ByteArray,
  key_y: ByteArray,
  verification_key: VerificationKey,
) {
  mint(redeemer: Redeemer, policy_id: PolicyId, self: Transaction) {
    policy.decide(
      key_x,
      key_y,
      verification_key,
      redeemer,
      dict.to_pairs(assets.tokens(self.mint, policy_id)),
    )
  }

  else(_) {
    fail
  }
}
