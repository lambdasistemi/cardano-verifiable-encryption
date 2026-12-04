# Premises and limits

This page is for an auditor deciding what the Lean proofs establish, and for anyone deciding how
far to rely on an attestation. The model keeps every primitive abstract (`Crypto` and
`ProofSystem` in `lean/VerifiableEncryption`); each premise below is a field of those structures,
so no theorem holds for an implementation that breaks one.

## The story

An auditor reads "the verifier's check is sound" and needs to know on what it rests. Each row
below names the premise, the primitive that has to honour it, and where the model idealises. A
second list says what the model does not claim at all.

```mermaid
flowchart TB
  soundness["verifier_soundness"]
  recovers["key_holder_recovers_preimage"]
  everyName["every_name_has_a_proof"]
  knowledge["knowledge soundness<br/>(Groth16, trusted setup)"]
  nameInj["name collision resistance<br/>(Blake2b-256)"]

  soundness -- "uses" --> everyName
  soundness -- "uses" --> recovers
  soundness -- "assumes" ---> knowledge
  soundness -- "assumes" ---> nameInj
```

```mermaid
flowchart TB
  recovers["key_holder_recovers_preimage"]
  shared["shared_secret"]
  digestInj["digest collision resistance<br/>(Poseidon)"]
  curve["scalar multiplication laws<br/>(Jubjub subgroup)"]
  field["field subtraction<br/>undoes addition"]

  recovers -- "assumes" --> digestInj
  recovers -- "uses" --> shared
  recovers -- "assumes" --> field
  shared -- "assumes" --> curve
```

The first diagram reads from the top: the verifier's guarantee uses two other theorems and
assumes two premises. The second continues from one of those theorems, the key holder's recovery
of a preimage, down to the remaining premises. Nothing else is assumed.

## Premises

| Premise in the model | In plain words | Honoured by | Idealisation |
|---|---|---|---|
| `smul_smul`, `mul_comm` | multiplying a point by `b` and then by `a` is multiplying it by `a·b`, and `a·b = b·a` | scalar multiplication on Jubjub's prime-order subgroup | none, for keys and ephemeral points in that subgroup |
| `add_sub_cancel` | adding a number and subtracting it again returns the original | addition and subtraction in the BLS12-381 scalar field | none |
| `digest_injective` | two different bodies never have the same digest | Poseidon over the ciphertext body | collision resistance is modelled as injectivity |
| `name_injective` | two different triples of ephemeral point, digest and hash never have the same name | Blake2b-256 over ephemeral point, digest and hash | collision resistance is modelled as injectivity |
| `knowledge_sound` | a proof that verifies has a witness | Groth16 with an honest setup | a dishonest setup forges proofs, so the setup ceremony is a trust assumption |
| `complete` | a witness yields a proof that verifies | Groth16 | none |

Background for each row: [scalar multiplication](../tutorial/elliptic-curves.md#multiplying-a-point-by-a-number),
[field arithmetic](../tutorial/fields.md#arithmetic-on-a-clock),
[collision resistance and its idealisation](../tutorial/hashes.md#what-a-hash-function-promises),
[knowledge soundness](../tutorial/zero-knowledge.md#knowledge-soundness) and
[completeness](../tutorial/zero-knowledge.md#completeness).

### The setup as a trust assumption

`knowledge_sound` holds for Groth16 only when nobody knows the secret of its setup. Who has to
take part in the setup for that to be credible depends on who relies on the attestations, and is
worked out under
[Who must contribute to the setup](../tutorial/zero-knowledge.md#who-must-contribute-to-the-setup).
In short: for a sender proving something to a key holder, a setup run by the key holder alone is
sound; a third party that relies on attestations against the key holder must add a contribution
of its own.

A compromised setup affects soundness only. It does not expose any plaintext.

Until the ceremony has run, the project uses
[development keys](../tutorial/zero-knowledge.md#development-keys-before-the-ceremony): keys from
a setup run on a single machine. For them the premise rests on that one machine's operator.
Prereleases for test networks may ship them, labelled *development keys, test networks only,
whoever ran the setup could forge attestations*. No release for the main network ships them.

## What the model does not claim

- **Secrecy.** The proofs establish correctness and binding, not that the ciphertext hides the
  plaintext. Hiding rests on the pads being pseudorandom (Poseidon as a keyed stream) and on the
  hardness of the Diffie–Hellman problem on Jubjub (computing `e·pk` from `pk` and `E`); neither
  is modelled. The
  [zero-knowledge property](../tutorial/zero-knowledge.md#zero-knowledge) of the proof is not
  modelled either.
- **Key validity.** The abstract soundness theorem takes the key as `sk·G` for some secret. A key that is the
  identity `(0, 1)`, or that lies outside the prime-order subgroup, would make the shared secret
  known or guessable. A valid key is on the curve, is not `(0, 1)`, and gives `(0, 1)` when
  multiplied by `s`; rejecting any other key is the job of whoever installs the key (the policy
  parameter here, the roll of the key series later). `ByteFormat.decodePoint` specifies
  those checks using Jubjub multiplication by the integer subgroup order. See
  [Not every point is a good key](../tutorial/elliptic-curves.md#not-every-point-is-a-good-key).
- **A non-zero ephemeral scalar.** With `e = 0` the ephemeral point is the identity and anyone
  computes the pads. The abstract relation carries no scalar range or identity check.
  `ByteFormat.validScalar` defines the range for tools. The planned circuit must
  constrain its scalar and refuse an identity ephemeral point.
  [Requirements beyond the Lean relation](circuit.md#requirements-beyond-the-lean-relation).
- **Encoding.** The abstract circuit and policy admit arbitrary field lists and do
  not call the byte decoder. Conformance of a deployed tool remains open.
  For an accepted encoding, `ByteFormat.decrypt_encoded` proves that decryption with
  the matching secret and decoding recover the salt and exact bytes.
  `pack_of_decode` rules out a second set of accepted plaintext fields for those bytes and salt.
  The pad, body and plaintext frames have distinct tags, and each accepted frame determines
  its inputs. For two independently decoded bodies, equal digests identify the same wire
  bytes by `Crypto.digest_injective`. For two token names, `name_bytes_of_name_eq` uses
  the byte hash's collision premise and the 128-byte layout to identify the original point,
  digest and hash bytes. The same wire guarantee follows from `Crypto.name_injective`
  when the decoded points and digests map injectively into the abstract types and the
  abstract field is the specified field.
  The concrete Poseidon body digest and Blake2b-256 name still rely on collision resistance.
  [Worked encodings](construction.md#encryption).
- **That the hash identifies one plaintext.** The theorems end at "the decrypted plaintext has
  hash `h`". That `h` stands for a single plaintext is Poseidon's collision resistance; the model
  does not need it for its theorems and does not assume it.
- **Who the sender is.** The policy checks a proof, not a signature. An attestation names no
  sender, and the model's ledger records names only. Submitting again a request that was already
  accepted adds the same name a second time, which changes nothing for a verifier.
- **Availability of the ciphertext.** The chain binds the body's digest, not the body. Whether
  the body can still be found is outside the model; see
  [Where the ciphertext lives](roadmap.md#where-the-ciphertext-lives).
- **Costs.** Nothing has been measured on chain.
- **The toy instance is not secure.** `Toy.lean` implements the primitives on natural numbers only
  to show that the premises can hold together and that each circuit constraint is needed. See
  [A worked example with small numbers](worked-example.md).
