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

## Premises of the checkpoint model

The [checkpoint model](lean-model.md#the-checkpoint-model) rests on other premises than the
guarantee for a fixed key. It uses no primitive of `Crypto` and no proof system. It assumes how
the ledger behaves and that a hash binds an output reference. Its theorems about keys assume, in
addition, how the key holder builds its commitments and derives its keys.

```mermaid
flowchart TB
  history["Theorems about<br/>reachable histories"]
  keys["Theorems about<br/>keys by position"]
  ledger["Eight ledger premises<br/>(Cardano's ledger rules)"]
  hash["The hash binds<br/>the output reference"]
  commitments["Three premises on keys<br/>a root opens,<br/>its leaves are derived,<br/>derivation separates"]

  history -- "assume" --> ledger
  history -- "assume" --> hash
  keys -- "use" --> history
  keys -- "assume" --> commitments
```

The theorems about histories assume the ledger premises and the binding hash. The theorems
about keys use those theorems and assume three more premises. No premise is a Lean axiom: each
is a hypothesis of the theorems that need it.

| Premise in the model | In plain words | Honoured by | Idealisation |
|---|---|---|---|
| `Ledger.Premises`, eight fields | an output reference identifies a unique output; an output is spent at most once; a reference input stays unspent; tokens are conserved across inputs, outputs, mint and burn; a token is minted only under its policy; spending a script output runs its validator; each script sees its own transaction's spending inputs, reference inputs, outputs, mint and signers; the mint field holds one net quantity for each asset, so no asset is both minted and burned in one transaction | Cardano's ledger rules | the model has nothing else of the ledger: no fee, no balance of ada, no validity interval, no guard on an ordinary output |
| `Setting.HashBinds` | two different output references never have the same hash | the hash that names a checkpoint after the output its onboarding consumes; it is fixed with the byte formats | collision resistance is modelled as injectivity |
| `Setting.RootsOpen` | a root of the commitment scheme has a leaf at every offset below the capacity | the commitment scheme, and the key holder who builds the tree behind each root | the rules can check only that a value has the form of a root; that a tree stands behind it is assumed |
| `Provisioned` | every genuine checkpoint created by a transaction the key holder signs holds, at each position of its range, the public key derived for that checkpoint identity and position | the key holder's tool | nothing on chain checks a leaf; the sender's tool can check every key it receives |
| `Separates` | derivation gives distinct public keys to distinct pairs of checkpoint identity and position | hardened derivation from the key holder's seed | assumed |

Each premise has a checked counterexample of what its absence allows: the ledger premises under
[The ledger the model runs on](lean-model.md#the-ledger-the-model-runs-on), the binding hash
with the theorems about identities, and the three premises about keys under
[The premises about keys](lean-model.md#the-premises-about-keys).

### Signatures

The checkpoint rules never verify a signature themselves. They compare two key hashes, the owner
recorded in the checkpoint and the key holder's, with the list of signers of the transaction
(`Tx.signers`). The ledger is assumed to put a key hash in that list only when the transaction
carries a valid signature for it. That is part of the ledger premise that a script sees its own
transaction's signers.

Who holds a key is outside the model. Whoever has the sender's signing key spends as the sender
while the checkpoint is live. Whoever has the key holder's authorising key can onboard, refill
and retire, and can install keys the key holder cannot open.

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
  multiplied by `s`; rejecting any other key is the job of whoever installs the key.
  `ByteFormat.decodePoint` specifies those checks using Jubjub multiplication by the integer
  subgroup order. For a fixed key the installer is whoever sets the policy's parameter. With checkpoints the key holder
  installs many keys at once, as the leaves under a root, at onboarding and at every refill.
  The checkpoint rules check that the range is not empty and fits the tree and that the root
  is a root of the commitment scheme. They cannot look at a leaf. That each leaf is the key
  derived for its position is the [provisioning premise](#premises-of-the-checkpoint-model).
  That a derived key is a valid key is for the key holder to ensure, and the sender's tool is
  expected to check every key it is given. Two positions hold different keys only under the
  further premise that derivation gives distinct keys to distinct pairs of checkpoint identity
  and position. See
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
- **Who the sender is.** For a fixed key the policy checks a proof, not a signature. An
  attestation names no sender, and the model's ledger records names only. Submitting again a
  request that was already accepted adds the same name a second time, which changes nothing for
  a verifier. A checkpoint spend is different: it is [signed](#signatures), and the rules
  compare its signers with the owner recorded in the checkpoint. All mints of one checkpoint
  identity are therefore linked to one another and to the key hashes that owned it. The model
  says nothing about who holds a key.
- **Availability of the ciphertext.** The chain binds the body's digest, not the body. Whether
  the body can still be found is outside the model; see
  [Where the ciphertext lives](roadmap.md#where-the-ciphertext-lives).
- **Costs.** Nothing has been measured on chain.
- **The toy instance is not secure.** `Toy.lean` implements the primitives on natural numbers only
  to show that the premises can hold together and that each circuit constraint is needed. See
  [A worked example with small numbers](worked-example.md).
