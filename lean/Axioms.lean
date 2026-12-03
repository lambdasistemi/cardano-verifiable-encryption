import VerifiableEncryption

/-! The axioms behind each main theorem. The check allows only Lean's standard
axioms (`propext`, `Quot.sound`, `Classical.choice`). -/

open VerifiableEncryption

#print axioms shared_secret
#print axioms decrypt_encrypt
#print axioms encrypt_satisfies_circuit
#print axioms key_holder_recovers_preimage
#print axioms mintedNames_of_all_negative
#print axioms burn_keeps_the_ledger
#print axioms every_name_has_a_proof
#print axioms verifier_soundness
#print axioms honest_encryption_can_be_attested
#print axioms Toy.one_mint_is_reachable
#print axioms Toy.the_run_attests_the_ciphertext
#print axioms Toy.wrong_hash_is_refused
#print axioms Toy.other_key_is_refused
#print axioms Toy.two_tokens_are_refused
#print axioms Toy.burn_after_mint_keeps_the_attestation
#print axioms Toy.mint_then_burn_is_reachable
#print axioms Toy.burn_with_a_mint_is_refused
#print axioms Toy.empty_burn_is_refused
#print axioms Toy.ephemeral_binding_is_necessary
#print axioms Toy.masking_is_necessary
#print axioms Toy.digest_binding_is_necessary
#print axioms Toy.hash_binding_is_necessary
