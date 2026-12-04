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

#print axioms ByteFormat.readLittle_lt
#print axioms ByteFormat.writeLittle_readLittle
#print axioms ByteFormat.bigEndian_unsigned
#print axioms ByteFormat.slot_round_trip
#print axioms ByteFormat.decode_pack
#print axioms ByteFormat.round_trip
#print axioms ByteFormat.bigEndian_length
#print axioms ByteFormat.unsigned_bigEndian
#print axioms ByteFormat.pack_of_decode
#print axioms ByteFormat.trailing_zero_round_trip
#print axioms ByteFormat.fields_of_encode_lt
#print axioms ByteFormat.decrypt_encoded
#print axioms ByteFormat.decodeField_encodeField
#print axioms ByteFormat.encodeField_decodeField
#print axioms ByteFormat.decodeWords_encodeWords
#print axioms ByteFormat.encodeWords_decodeWords
#print axioms ByteFormat.decodeBody_encodeWords
#print axioms ByteFormat.decodeBody_injective
#print axioms ByteFormat.decodePoint_spec
#print axioms ByteFormat.decodePoint_injective
#print axioms ByteFormat.padFrame_injective
#print axioms ByteFormat.bodyFrame_payload
#print axioms ByteFormat.bodyFrame_injective
#print axioms ByteFormat.witnessFrame_spec
#print axioms ByteFormat.padFrame_ne_bodyFrame
#print axioms ByteFormat.padFrame_ne_witnessFrame
#print axioms ByteFormat.bodyFrame_ne_witnessFrame
#print axioms ByteFormat.witnessFrame_payload
#print axioms ByteFormat.witnessFrame_injective
#print axioms ByteFormat.witnessFrame_of_hashFrame
#print axioms ByteFormat.hashFrame_injective
#print axioms ByteFormat.publicInputs_injective
#print axioms ByteFormat.namePreimage_length
#print axioms ByteFormat.namePreimage_injective
#print axioms ByteFormat.body_bytes_of_digest_eq
#print axioms ByteFormat.namePreimage_of_decode
#print axioms ByteFormat.name_inputs_unique
#print axioms ByteFormat.name_bytes_of_name_eq
#print axioms ByteFormat.name_bytes_of_crypto_name_eq
