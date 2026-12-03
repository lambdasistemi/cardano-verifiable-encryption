import VerifiableEncryption

/-! The axioms behind each main theorem. The check fails on `sorryAx`. -/

open VerifiableEncryption

#print axioms shared_secret
#print axioms decrypt_encrypt
#print axioms encrypt_satisfies_circuit
#print axioms key_holder_recovers_preimage
#print axioms every_name_has_a_proof
#print axioms verifier_soundness
#print axioms honest_encryption_can_be_attested
#print axioms Toy.one_mint_is_reachable
#print axioms Toy.the_run_attests_the_ciphertext
#print axioms Toy.wrong_hash_is_refused
#print axioms Toy.other_key_is_refused
#print axioms Toy.ephemeral_binding_is_necessary
#print axioms Toy.masking_is_necessary
#print axioms Toy.digest_binding_is_necessary
#print axioms Toy.hash_binding_is_necessary
