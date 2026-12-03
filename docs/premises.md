# Premises and limits

This page is for an auditor deciding what the Lean proofs establish. The model keeps every
primitive abstract (`Crypto` and `ProofSystem` in `lean/VerifiableEncryption`); each premise below
is a field of those structures, so no theorem holds for an implementation that breaks one.

## The story

An auditor reads "the verifier's check is sound" and needs to know on what it rests. Each row
names the premise, the primitive that has to honour it, and where the model idealises.

```mermaid
flowchart TD
  soundness["verifier_soundness"]
  recovers["key_holder_recovers_preimage"]
  everyName["every_name_has_a_proof"]
  shared["shared_secret"]
  knowledge["knowledge soundness<br/>(Groth16, trusted setup)"]
  nameInj["name collision resistance<br/>(Blake2b-256)"]
  digestInj["digest collision resistance<br/>(Poseidon)"]
  curve["scalar multiplication laws<br/>(Jubjub subgroup)"]
  field["field subtraction undoes addition"]

  soundness -- "uses" --> everyName
  soundness -- "uses" --> recovers
  soundness -- "assumes" --> knowledge
  soundness -- "assumes" --> nameInj
  recovers -- "assumes" --> digestInj
  recovers -- "uses" --> shared
  recovers -- "assumes" --> field
  shared -- "assumes" --> curve
```

## Premises

| Premise in the model | Honoured by | Idealisation |
|---|---|---|
| `smul_smul`, `mul_comm` | scalar multiplication on Jubjub's prime-order subgroup | none, for keys and ephemeral points in that subgroup |
| `add_sub_cancel` | addition and subtraction in the BLS12-381 scalar field | none |
| `digest_injective` | Poseidon over the ciphertext body | collision resistance is modelled as injectivity |
| `name_injective` | Blake2b-256 over ephemeral point, digest and hash | collision resistance is modelled as injectivity |
| `knowledge_sound` | Groth16 with an honest setup | a dishonest setup forges proofs, so the setup ceremony is a trust assumption |
| `complete` | Groth16 | none |

## What the model does not claim

- **Secrecy.** The proofs establish correctness and binding, not that the ciphertext hides the
  plaintext. Hiding rests on the pads being pseudorandom (Poseidon as a keyed stream) and on the
  hardness of the discrete logarithm on Jubjub; neither is modelled.
- **Key validity.** The model takes the key as `sk·G` for some secret. A key outside the
  prime-order subgroup would make the shared secret guessable; rejecting such keys is the job of
  whoever installs the key (the policy parameter here, the roll of the key series later).
- **Encoding.** Bytes become field elements of at most 31 bytes, with the length inside the hash.
  The model works on lists of field elements and does not model the byte encoding.
- **The toy instance is not secure.** `Toy.lean` implements the primitives on natural numbers only
  to show that the premises can hold together and that each circuit constraint is needed.
