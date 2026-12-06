# Premises and limits

This page is for an auditor deciding what the Lean proofs establish, and for anyone deciding how
far to rely on an attestation. The model keeps every primitive abstract. For a fixed key the
premises are fields of two structures (`Crypto` and `ProofSystem` in
`lean/VerifiableEncryption`). For checkpoints they are propositions that each theorem takes as a
hypothesis. Either way no theorem holds for an implementation that breaks one.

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

The circuit for a checkpoint is another circuit, with a setup of its own, and the same holds for
it. With checkpoints an honest setup is not all that such a third party relies on: see
[Provisioning is trust in the key holder](#provisioning-is-trust-in-the-key-holder).

A compromised setup affects soundness only. It does not expose any plaintext.

Until the ceremony has run, the project uses
[development keys](../tutorial/zero-knowledge.md#development-keys-before-the-ceremony): keys from
a setup run on a single machine from a published seed. For them the premise rests on whoever ran
the setup, and on anyone with the seed, who can recompute its secrets. Prereleases for test networks
ship them, labelled *development keys, test networks only, whoever ran the setup could forge
attestations*; every command that loads them says so, and packaging refuses to put them into any
release that is not a test prerelease. No release for the main network ships them. How they are
made and checked is on [The development setup](circuit.md#the-development-setup).

### The history source reports the canonical chain truthfully

*For the verifier who relies on an answer about the chain.* The model's ledger is every name ever
minted on the canonical chain. The verifier cannot read the chain itself; it asks a history source, and
the answer is only as good as that source. Two sources are supported. On a local network the source is a
history index that follows one node from its genesis, drops what a roll-backward removes and answers over
a socket. On preprod the source is a public Koios service, asked without a key.

| What the verifier relies on | What the verifier checks | What it cannot check |
|---|---|---|
| the source reports the canonical chain | the network of the answer, against the genesis of the source or the magic of the node; the pagination of every list, so that a page as full as the service's limit is never taken for the whole; the chain links of the confirmation rule, three blocks that each name the one before as their parent, with the block of the mint read again at the end; that all answers agree | that a public service tells the truth about blocks it names consistently, or about a chain it has not shown |

A search that completed and matched nothing is the answer *not found*. After a roll-backward removes the block
of a mint, the completed search on a local network reports *not found*: the mint is no longer in the history.
An answer that is cut, a service that errs, a range that is not the whole of its total, answers that
contradict each other, an answer about another asset and a block that a Koios service named and then no longer
knows are *unavailable*, and never an absence.
The source and the network that gave the answer are printed with it, so a reader can see what was relied on.
This project has not shown that a public source tells the truth, and it shows nothing about a chain a source
has not shown.

### The recorded run on preprod: what it covers

*For the reader deciding what the record of a run shows.* The repository keeps the public record of a run
of [the walkthrough](../walkthrough.md), made from a published prerelease with a funded key on the preprod
test network. The record is a file of facts: the release followed, the key holder's public key, the
ciphertext, the plaintext hash, the transaction that minted the attestation as the public service served
it, the answers of the service that the verifier read, and the result of each command. It holds no signing
key, no secret key, no salt and no witness, and a check refuses a record that does.

| What the record and its two checks show | What they do not show |
|---|---|
| The transaction was accepted by preprod and mints exactly one token of the computed name under the policy of the key holder's public key | That the public service told the truth: the replay trusts the answers the record holds, and the live recheck trusts the answers the service gives today |
| The verifier's own lookup, over the recorded answers, finds the mint with at least three blocks linked after its block, and finds nothing for the ciphertext with the first byte of its body changed | That the same answers can be had today: after a reset of preprod the live recheck finds nothing |
| The key holder opened the ciphertext to a file equal to the original | That the development keys protect anything: whoever ran the setup could forge attestations |
| The run followed the walkthrough as published, in an environment that held only the programs it lists | Anything about the main network, or about a key that is not the one of the run |

The output of the verifier that the record quotes names, as its source, an address on the machine of the run:
a recorder sat between the verifier and `https://preprod.koios.rest`, passed every request on unchanged and logged
the answers of the lookup endpoints. The answers in the record are the service's; the address is the recorder's.

**A replay is not a recheck.** `verifiable-encryption check-run` replays the record with no network and no
key: it recomputes what can be recomputed and asks the verifier's lookup of the recorded answers, so it
shows that the record is consistent and that the verifier would have found the mint then. `just
recheck-release-run` asks the public service again, with no wallet and no key, and says *confirmed* only
when the service still holds the recorded transaction, with the recorded bytes, with three blocks linked
after it, and still finds nothing for the changed ciphertext. A missing transaction, an incomplete answer,
a depth below three, bytes that differ or a service that cannot be reached each give *unconfirmed* and a
non-zero status, never a pass.

**If preprod is reset.** A reset starts a new chain. The dated record stays as it is and is never edited:
it says what was observed on the chain that existed on its date. The live recheck then finds no such
transaction and reports it unconfirmed, and the record is labelled as one whose live lookup is
unavailable. Live confirmation is claimed again only after a fresh run on the new chain, which adds a new
dated record beside the old one.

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
| `Setting.HashBinds` | two different output references never have the same hash | the hash that names a checkpoint after the output its onboarding consumes: by design Blake2b-256 over [40 bytes](key-checkpoints.md#the-bytes) | collision resistance is modelled as injectivity |
| `Setting.RootsOpen` | a root of the commitment scheme has a leaf at every offset below the capacity | the commitment scheme, and the key holder who builds the tree behind each root | the rules can check only that a value has the form of a root; that a tree stands behind it is assumed |
| `Provisioned` | every genuine checkpoint created by a transaction the key holder signs holds, at each position of its range, the public key derived for that checkpoint identity and position | the key holder's tool | nothing on chain checks a leaf; the sender's tool can check every key it receives |
| `Separates` | derivation gives distinct public keys to distinct pairs of checkpoint identity and position | hardened derivation from the key holder's seed | assumed |

Each premise has a checked counterexample of what its absence allows: the ledger premises under
[The ledger the model runs on](lean-model.md#the-ledger-the-model-runs-on), the binding hash
with the theorems about identities, and the three premises about keys under
[The premises about keys](lean-model.md#the-premises-about-keys).

### Signatures

*Background: [Spending scripts and required signatures](../tutorial/cardano.md#spending-scripts-and-required-signatures).*

The checkpoint rules never verify a signature themselves. They compare two key hashes, the owner
recorded in the checkpoint and the key holder's, with the list of signers of the transaction
(`Tx.signers`). The ledger is assumed to put a key hash in that list only when the transaction
carries a valid signature for it. That is part of the ledger premise that a script sees its own
transaction's signers.

Who holds a key is outside the model. Whoever has the sender's signing key spends as the sender
while the checkpoint is live. Whoever has the key holder's authorising key can onboard, refill
and retire, and can install keys the key holder cannot open.

## Premises of attestation through a checkpoint

The proof of [which secret opens an attested ciphertext](lean-model.md#attestation-through-a-checkpoint)
joins the two models above. It keeps their premises and adds its own: about the name, about the
way a root is opened, about the proof system for the checkpoint circuit, and about the secrets
behind the keys.

```mermaid
flowchart TB
  opens["the_derived_secret_opens_<br/>an_attested_ciphertext"]
  matching["a_matching_mint_<br/>identifies_its_checkpoint"]
  fixed["key_holder_recovers_preimage<br/>and its premises"]
  own["Five premises<br/>of its own, about<br/>the proof, the tree<br/>and the keys"]
  history["Theorems about<br/>reachable histories,<br/>and their premises"]
  name["The name binds<br/>its five inputs"]

  opens -- "uses" --> matching
  opens -- "uses" --> fixed
  opens -- "assumes" --> own
  matching -- "uses" --> history
  matching -- "assumes" --> name
```

The diagram reads from the top: the theorem about decryption uses the theorem about a matching
mint and the recovery theorem of the fixed key, and assumes five premises of its own beside
theirs. The theorem about a matching mint adds a sixth, about the name. No premise is a Lean
axiom.

| Premise in the model | In plain words | Honoured by | Idealisation |
|---|---|---|---|
| `Scheme.NameBinds` | two different tuples of checkpoint identity, position, ephemeral point, body digest and plaintext hash never have the same name | the hash that names an attestation token: by design Blake2b-256 over [168 bytes](key-checkpoints.md#the-bytes) at fixed widths | collision resistance is modelled as injectivity |
| `Scheme.PathsBind` | two valid paths at one offset of one root give the same public key | the commitment scheme: by design a [Poseidon tree](key-checkpoints.md#the-tree-of-keys) whose root is in the checkpoint | collision resistance of the tree is modelled as a root that binds each position to one key |
| `Scheme.LeavesOpen` | the public key a root holds at an offset has a path | the commitment scheme, and the key holder who gives the sender the keys and their paths | assumed |
| `Scheme.Sound` | a proof that verifies has a witness for the relation of the checkpoint circuit | Groth16 with an honest setup for that circuit | a dishonest setup forges proofs |
| `Scheme.Complete` | a witness yields a proof that verifies | Groth16 | none |
| `Provisioned` | every genuine checkpoint created by a transaction the key holder signs holds, at each position of its range, the public key derived for that checkpoint identity and position | the key holder's tool | nothing on chain checks a leaf. The premise covers the positions of the range and no leaf beyond its end |
| `Scheme.DerivesFrom` | the public key derived for a checkpoint identity and a position is the public key of the secret the key holder derives for them | the key holder's derivation from its seed | assumed |
| `Separates`, on the points of the keys | derivation gives distinct public keys to distinct pairs of checkpoint identity and position | hardened derivation from the key holder's seed | assumed. Only the theorem that one key encrypts at most one mint needs it |

Each premise has a checked counterexample of what its absence allows, under
[What every reachable chain satisfies](lean-model.md#what-every-reachable-chain-satisfies).

### Binding

Four things are bound by a hash, and each binding is a premise. The body digest binds the body
(`digest_injective`). The name binds the checkpoint identity, the position, the ephemeral point,
the body digest and the plaintext hash (`Scheme.NameBinds`). The checkpoint identity binds the
output reference consumed at onboarding (`Setting.HashBinds`). The root binds each position to
one public key (`Scheme.PathsBind`). Break any one and a verifier accepts something other than
what was proved. The Lean model has the counterexample for each. How a root binds a position
is explained with small numbers under
[Committing to many values with one hash](../tutorial/hashes.md#committing-to-many-values-with-one-hash).

### Validity of a one-time key

The relation takes the one-time public key from the witness and reads it as a point
(`Scheme.point`). It does not ask that the point is a valid key. A leaf that holds the identity,
or a point outside the prime-order subgroup, would be a key whose ciphertexts others can read:
see **Key validity** under [What the model does not claim](#what-the-model-does-not-claim).
The sender's tool is expected to check every key it is given before it encrypts to one.

### Provisioning is trust in the key holder

The chain checks that a root was installed with the key holder's signature and that a mint uses
the leaf at its position. It cannot check what the leaves are. That every leaf of an installed
range is a key the key holder can open is the provisioning premise together with the derivation
premise, and both rest on the key holder.

So even with an honest setup, the key holder can commit to keys it cannot decrypt, and so can a
thief who has its authorising key. A sender then encrypts honestly to the key its checkpoint
offers, the proof verifies, the mint is accepted, and the derived secret does not open the
ciphertext (`Toy.a_wrongly_provisioned_key_is_attested_and_stays_closed`). No check on chain and
no contribution to the setup prevents it.

Who is deceived depends on who relies on the mint:

| Who relies on what | What a wrongly provisioned key does to them |
|---|---|
| The **key holder**, relying on being able to read what senders attest | it cannot read. If it committed the keys itself it only harmed itself. If a thief did, the key holder finds out when decryption fails |
| A **sender**, relying on the secrecy of its plaintext | whoever knows the secret of the committed key reads the plaintext. A thief who installed keys of its own reads what the sender meant for the key holder |
| A **third party**, relying on "the key holder can open every attested ciphertext" | the mint shows what the theorem shows only under the premise. A contribution to the setup does not help here |

A sender can check that the keys it receives are valid points and that their paths open the
root of its checkpoint. It cannot check that the key holder holds their secrets.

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
- **That decrypted fields are bytes.** The theorems for a checkpoint end, like those for a fixed
  key, at a plaintext with the attested hash. Decoding it to bytes is the byte format's part.
- **Costs.** No transaction was submitted to a chain, so nothing has been measured on one. The cost
  of the policy was measured by local evaluation: see [What the policy costs](#what-the-policy-costs).
  Off chain, the constraint count and the proving time of the fixed-key circuit are
  [measured](circuit.md#what-the-circuit-costs-measured).
- **The toy instances are not secure.** `Toy.lean` implements the primitives on natural numbers
  only to show that the premises can hold together and that each circuit constraint is needed,
  and `CheckpointAttestationToy.lean` does the same for checkpoints. See
  [A worked example with small numbers](worked-example.md).

## What the policy costs

*For whoever relies on the policy being affordable.* The compiled policy, applied to the example
recipient's key, was evaluated in a complete signed mint by local evaluation, under the committed
protocol parameters of preprod epoch 329. The figure measures the policy as released and not a
rule of the ledger; a different epoch has other parameters. [What publishing and minting
cost](construction.md#what-publishing-and-minting-cost) gives every figure and its limit.

| What | Figure |
|---|---|
| CPU steps of a mint | 2,718,466,821 CPU steps |
| Memory of a mint | 209,454 memory units |
| Fee of a mint | 428,990 lovelace |

The measurement says nothing about what a node will accept: nothing was submitted. It also leaves
out the cost of the proof system's setup and of proving, which is off chain.
