//// The two shapes of mint that the recipient's policy accepts (`policy` in the Lean model).
////
//// An attestation carries a proof for the statement `(key, ephemeral point, body digest,
//// plaintext hash)`, and the policy's own entries are exactly one token, quantity one, named
//// after those values. A pure burn has entries that are all negative and needs no proof.
////
//// Decision, point membership of the ephemeral point: this module checks that each coordinate
//// is a canonical 32-byte word (through the verifier, which reads every public input before any
//// arithmetic), and does not check that the point is on the curve or in the subgroup. The circuit
//// constrains the ephemeral point to be the product of the sender's scalar and the generator, so
//// a proof that verifies for a point is a proof that the point is in the subgroup. The check on
//// chain would cost Jubjub arithmetic in a script that has only field builtins, and it would add
//// nothing the proof does not already give. A check of the recipient's key is made once, when
//// the key is installed in the policy.

use aiken/builtin.{blake2b_256}
use aiken/collection/list
use aiken/primitive/bytearray
use groth16.{Proof, VerificationKey}

/// What a transaction sends to the policy: an attestation of one ciphertext, or a pure burn.
pub type Redeemer {
  Attest {
    ephemeral_x: ByteArray,
    ephemeral_y: ByteArray,
    body_digest: ByteArray,
    plaintext_hash: ByteArray,
    proof: Proof,
  }
  Burn
}

/// The name of the token an attestation mints: the hash of the ephemeral point, the body digest
/// and the plaintext hash, each as the 32 bytes it was sent in (`namePreimage`).
pub fn token_name(
  ephemeral_x: ByteArray,
  ephemeral_y: ByteArray,
  body_digest: ByteArray,
  plaintext_hash: ByteArray,
) -> ByteArray {
  blake2b_256(
    bytearray.concat(
      ephemeral_x,
      bytearray.concat(
        ephemeral_y,
        bytearray.concat(body_digest, plaintext_hash),
      ),
    ),
  )
}

/// Whether the mint is accepted, given the policy's own entries (names with signed quantities)
/// and the recipient's key as the two words of the policy's parameter.
pub fn decide(
  key_x: ByteArray,
  key_y: ByteArray,
  verification_key: VerificationKey,
  redeemer: Redeemer,
  entries: List<Pair<ByteArray, Int>>,
) -> Bool {
  when redeemer is {
    Attest { ephemeral_x, ephemeral_y, body_digest, plaintext_hash, proof } -> {
      let name =
        token_name(ephemeral_x, ephemeral_y, body_digest, plaintext_hash)
      if entries == [Pair(name, 1)] {
        groth16.verify(
          verification_key,
          [key_x, key_y, ephemeral_x, ephemeral_y, body_digest, plaintext_hash],
          proof,
        )
      } else {
        trace @"the entries are not exactly the computed name at quantity one"
        False
      }
    }
    Burn ->
      if entries == [] {
        trace @"a burn has no entries"
        False
      } else if list.all(entries, fn(Pair(_, quantity)) { quantity < 0 }) {
        True
      } else {
        trace @"a burn has an entry that is not negative"
        False
      }
  }
}

fn some_proof() -> Proof {
  Proof { a: #"", b: #"", c: #"" }
}

fn some_key() -> VerificationKey {
  VerificationKey {
    alpha: #"",
    beta: #"",
    gamma: #"",
    delta: #"",
    input_points: [],
  }
}

test empty_burn_is_refused() {
  !decide(#"", #"", some_key(), Burn, [])
}

test a_burn_of_one_name_is_accepted() {
  decide(#"", #"", some_key(), Burn, [Pair(#"01", -1)])
}

test a_burn_of_two_names_is_accepted() {
  decide(#"", #"", some_key(), Burn, [Pair(#"01", -1), Pair(#"02", -5)])
}

test a_burn_beside_a_mint_is_refused() {
  !decide(#"", #"", some_key(), Burn, [Pair(#"01", -1), Pair(#"02", 1)])
}

test an_attestation_that_does_not_name_its_token_is_refused() {
  let attest =
    Attest {
      ephemeral_x: #"01",
      ephemeral_y: #"02",
      body_digest: #"03",
      plaintext_hash: #"04",
      proof: some_proof(),
    }
  !decide(#"", #"", some_key(), attest, [Pair(#"00", 1)])
}

test the_name_is_the_hash_of_the_four_words_in_order() {
  token_name(#"01", #"02", #"03", #"04") == blake2b_256(#"01020304")
}
