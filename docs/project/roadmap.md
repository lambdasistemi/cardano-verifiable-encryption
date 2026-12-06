# Open questions and roadmap

This page is for someone planning to build on this project or to contribute to it. It separates
what is settled from what is not, gives the candidates for each open question, and gives the
order of the milestones.

The abstract construction, the bounded byte format and the checkpoint layer exist in Lean. The
fixed-key circuit and its development setup exist in Rust, with their constraint count and proving
time [measured](circuit.md#what-the-circuit-costs-measured). The minting policy is built, and its cost [measured by local evaluation](#what-the-policy-costs).
The transaction tools are still planned, and what they cost on a chain is unmeasured.

## The story

An integrator has read the construction and wants to know what is still missing before it can be
used: how does the key change over time, where does the ciphertext go, what
happens with data larger than the circuit, and can the key be held by several custodians instead
of one? These are the four subjects of this page, in the order in which the project takes them
up. The first is decided and its guarantee is proved in Lean. The other three are open.

Before any of them comes a first milestone: the construction as it stands, with one fixed key,
running on a test network. After all of them comes the setup ceremony and the first release for
the main network. [The last section](#what-comes-next) gives the whole order.

## One-time keys through per-sender checkpoints

In this first version the key is a parameter of the policy: one key, one policy id, for ever.
Every sender encrypts to that key, and whoever learns its secret reads everything ever sent.

The layer that follows is decided. Each sender gets a **checkpoint** of its own: an output that
commits to a list of one-time public keys and counts the positions already used. The sender
spends it at every attestation, encrypts to the key at the counter, and gets it back with the
counter one higher. [Checkpoints: who spends and who signs](construction.md#checkpoints-who-spends-and-who-signs)
gives the rules and the lifecycle, and
[Checkpoints: one-time keys for each sender](key-checkpoints.md) is the design in full, with the
decisions and what they rejected. Two tutorial sections give the background:
[Spending scripts and required signatures](../tutorial/cardano.md#spending-scripts-and-required-signatures)
and [Committing to many values with one hash](../tutorial/hashes.md#committing-to-many-values-with-one-hash).

```mermaid
sequenceDiagram
  participant K as Key holder
  participant S as Sender
  participant C as Chain
  K->>S: one-time public keys for the range
  S->>C: onboarding, signed by both
  S->>S: encrypt to the key at the counter, prove
  S->>C: spend the checkpoint, mint, sign
  C->>C: checkpoint rules, then the proof
  C-->>S: checkpoint back, counter one higher
  S->>K: ciphertext
  K->>K: derive the secret for this position, decrypt
```

The sequence is the planned exchange. Of it, the checkpoint rules, the attestation policy and
the verifier's check exist today, as a model in Lean, and the proof and its check exist as the
commands `prove-example` and `verify-proof` with development keys. No script and no transaction
tool exists.

```mermaid
flowchart TB
  rules["Checkpoint rules in Lean<br/>who spends,<br/>a position once<br/>proved"]
  decrypt["Proof of decryption<br/>the name, the secret<br/>that opens<br/>proved"]
  design["Design page<br/>data, scripts, bytes,<br/>a worked example<br/>written"]
  circuit["Circuit with the key's<br/>place under the root<br/>not started"]
  scripts["Checkpoint scripts<br/>not started"]
  tools["Commands to onboard,<br/>attest, refill, close<br/>not started"]
  run["Two senders and a refill<br/>on preprod<br/>not started"]

  rules -- "then" --> decrypt
  decrypt -- "then" --> design
  design -- "settles the bytes for" --> circuit
  design -- "settles the layout for" --> scripts
  circuit -- "proving key" --> tools
  scripts -- "validators" --> tools
  tools -- "used in" --> run
```

Proved in [the Lean model](lean-model.md#the-checkpoint-model): each checkpoint identity starts
once and with both signatures; every spend is signed by the current owner, except a retirement,
which the key holder signs; every root a mint uses was installed with the key holder's
signature; no position is used twice, and every position below the counter of a live
checkpoint is used exactly once; one sender cannot block another.

Proved as well, under [more premises](premises.md#premises-of-attestation-through-a-checkpoint),
in [the part about attestation](lean-model.md#attestation-through-a-checkpoint):

- the name of an attestation binds the checkpoint identity, the position, the ciphertext and
  the plaintext hash, and a verifier that finds the name minted knows which checkpoint was
  spent, at which position;
- the secret the key holder derives for that identity and position decrypts the ciphertext to a
  plaintext with that hash;
- every mint is at a position of the installed range, and one public key encrypts at most one
  mint;
- a sender with a key left can always attest;
- a refill, a change of owner, a close, a retirement and a burn of the token leave an earlier
  mint verifiable.

The statement of the proof is fixed there too: the root and the leaf offset are public beside
the ephemeral point, the body digest and the plaintext hash, and the one-time key stays private.

Both attestation policies refuse a burn beside a mint under the same policy. For checkpoints,
removing `mintBurnsNoAttestationUnit` lets the sender burn an earlier unit as it mints the
next one ([`Toy.without_the_burn_check_a_mint_can_burn_an_earlier_unit`](lean-model.md#the-attestation-policy)).

Designed on [Checkpoints: one-time keys for each sender](key-checkpoints.md), as choices that
the circuit, the scripts and the commands have to implement:

- [the data of a checkpoint](key-checkpoints.md#the-bytes), as inline data in a fixed order;
- [two scripts](key-checkpoints.md#how-many-scripts-and-how-each-finds-the-other) and how each
  finds the other;
- [the bytes](key-checkpoints.md#the-bytes) of the checkpoint identity and of the name;
- [the tree behind a root](key-checkpoints.md#the-tree-of-keys): its hash, the order of a path
  and its padding;
- [where the verifier obtains](key-checkpoints.md#the-public-mint-record) the checkpoint
  identity and the position of a mint;
- [who provides the locked ada](key-checkpoints.md#the-locked-ada) and where it returns: to an
  address fixed at onboarding, which does not follow the owner when the owner changes;
- [what the command does](key-checkpoints.md#at-exhaustion) when a range is used up;
- the check, by the sender's tool, that each one-time key it receives is a
  [valid key](../tutorial/elliptic-curves.md#not-every-point-is-a-good-key).

[Still open](key-checkpoints.md#open-decisions):

- the depth of the tree, to be chosen from measurements when the membership circuit is built;
- whether the key holder's authorising key is one key or a condition on several.

## Where the ciphertext lives

The chain binds only the body's digest. The verifier and the key holder both need the body
itself: the verifier to recompute the digest, the key holder to decrypt. Where the body is kept
is not decided.

| Candidate | How the body is found | What it costs | What can go wrong |
|---|---|---|---|
| An [inline datum](../tutorial/cardano.md#datums-and-reference-inputs) on the output that carries the token | on the chain itself, in the minting transaction | the transaction grows with the data, within the transaction size limit; fees and the ada locked in the output grow with it | large content does not fit |
| Content-addressed storage, with the body filed under its digest | from a storage service, by digest | nothing on chain | the body is available only as long as someone stores it |

```mermaid
flowchart TB
  body["Body of the ciphertext"]
  datum["Inline datum next to the token<br/>kept by the chain"]
  storage["Content-addressed storage<br/>kept by whoever stores it"]
  reader["Verifier or key holder"]
  check["Recompute the digest,<br/>compare with the token's name"]

  body -- "candidate: on chain" --> datum
  body -- "candidate: off chain" --> storage
  datum -- "read from the chain" --> reader
  storage -- "fetched by digest" --> reader
  reader -- "either way" --> check
```

In both cases the reader recomputes the digest, so a wrong body is always detected. The choice is
about availability and cost, not about integrity.

## Content larger than one circuit

A circuit has a [fixed shape](../tutorial/zero-knowledge.md#a-circuit-checks-it-does-not-compute).
This one takes a plaintext of five elements, which holds
[at most 93 bytes of data](../tutorial/fields.md#why-31-bytes-per-element). Longer content needs
something more.

The route is chosen: **one encrypted content key**. The content is encrypted with an ordinary
cipher under a fresh key, outside the circuit, and the attestation covers only the encryption of
that key, which fits in 93 bytes.

| Route | Idea | Still open |
|---|---|---|
| One encrypted content key (planned) | encrypt the content with an ordinary cipher under a fresh key, outside the circuit, and attest only the encryption of that key | what ties the attested key to the content and to the content's hash |
| Several attestations (not pursued) | cut the content into pieces that each fit the circuit, and attest every piece | how the pieces would be tied to one hash of the whole content |

```mermaid
flowchart TB
  content["Content<br/>of any size"]
  key["Fresh content key<br/>fits in 93 bytes"]
  cipher["Content encrypted<br/>with an ordinary cipher"]
  plain["Plaintext of the circuit<br/>salt, byte length,<br/>the key"]
  attest["Attestation<br/>as for any plaintext"]
  open["Not designed:<br/>what ties the key<br/>to the content and<br/>to the content's hash"]

  content -- "encrypted under" --> cipher
  key -- "is the key of" --> cipher
  key -- "is the data of" --> plain
  plain -- "encrypted and proved" --> attest
  cipher -. "link to the attestation" .-> open
  attest -. "link to the content" .-> open
```

Only the route is settled. How the attested key is tied to the content is not designed.

## Threshold custody of the secret key

A single secret key is a single point of failure: whoever holds it reads everything, and whoever
loses it loses everything. The alternative is to split the secret among several custodians so
that a chosen number of them must cooperate to decrypt and fewer learn nothing.

The construction is well suited to this. Decrypting needs the secret key for one thing only:
computing the point `sk·E`. Custodians who each hold a share of `sk` can each multiply `E` by
their share; a fixed, public combination of enough of those partial results is `sk·E`. Nobody
reassembles `sk`, and for a fixed key nothing changes for senders, verifiers, the circuit or the
policy: the public key is still one point.

```mermaid
flowchart TB
  point["Ephemeral point E<br/>from the ciphertext"]
  first["Custodian with a share<br/>multiplies E by it"]
  second["Another custodian<br/>does the same"]
  combine["Combine enough<br/>partial results"]
  secret["The secret point sk·E"]
  plain["Pads, then the plaintext"]

  point -- "sent to" --> first
  point -- "sent to" --> second
  first -- "partial result" --> combine
  second -- "partial result" --> combine
  combine -- "gives" --> secret
  secret -- "as in ordinary decryption" --> plain
```

With checkpoints the key holder's secret is no longer one key. It is a seed from which the
secret of every checkpoint identity and position is derived. The
[fifth milestone](#what-comes-next) has to choose how those one-time secrets are shared: the
custodians derive each one jointly from shares, or hold shares of keys placed in escrow for each
batch, or the key holder keeps a single seed offline.

Not designed yet: how a shared secret is generated without anyone ever holding the whole of it,
how custodians prove that their partial results are correct, and which of the three ways above
is taken.

## What comes next

The milestones come in this order, each building on the one before.

```mermaid
flowchart TB
  one["First milestone<br/>fixed key on preprod,<br/>with development keys"]
  two["Second milestone<br/>one-time keys through<br/>per-sender checkpoints"]
  three["Third milestone<br/>where the<br/>ciphertext lives"]
  four["Fourth milestone<br/>larger content,<br/>through an encrypted<br/>content key"]
  five["Fifth milestone<br/>threshold custody"]
  six["Sixth milestone<br/>ceremony on the<br/>frozen circuit, then the<br/>first mainnet release"]

  one -- "then" --> two
  two -- "then" --> three
  three -- "then" --> four
  four -- "then" --> five
  five -- "then" --> six
```

| Milestone | What it delivers |
|---|---|
| 1. Fixed key on preprod, with development keys | the circuit, the policy, the off-chain tools and the byte formats, working end to end on the preprod test network; the key is the policy's parameter; costs are measured for the first time |
| 2. One-time keys through per-sender checkpoints | [One-time keys through per-sender checkpoints](#one-time-keys-through-per-sender-checkpoints) |
| 3. Where the ciphertext lives | [Where the ciphertext lives](#where-the-ciphertext-lives) |
| 4. Content larger than one circuit | [an encrypted content key](#content-larger-than-one-circuit) |
| 5. Threshold custody | [Threshold custody of the secret key](#threshold-custody-of-the-secret-key) |
| 6. The ceremony, then mainnet | the setup ceremony on the frozen circuit, then the first release for the main network |

### The first milestone, part by part

```mermaid
flowchart TB
  model["Lean model<br/>exists, proved"]
  circuit["Circuit<br/>Rust, arkworks<br/>built, measured"]
  setup["Development setup<br/>from a public seed<br/>built, keys in the<br/>test prerelease"]
  policy["Minting policy<br/>Aiken, a reference script<br/>built, published once<br/>on preprod"]
  tools["Off-chain tools in Rust:<br/>encrypt and prove, publish,<br/>mint, decrypt, verify<br/>run on a local network<br/>and once on preprod"]
  preprod["Run on preprod<br/>done once, recorded"]
  measure["Measured costs<br/>constraints, proving time,<br/>local evaluation and<br/>the run on the chain"]

  model -- "defines the relation<br/>it must enforce" --> circuit
  circuit -- "is the input of" --> setup
  setup -- "development<br/>verification key" --> policy
  setup -- "development<br/>proving key" --> tools
  policy -- "published once" --> preprod
  tools -- "build and submit<br/>the transactions" --> preprod
  circuit -- "constraint counts,<br/>proving time" --> measure
  preprod -- "execution units,<br/>fees" --> measure
```

| Part | Built with | What it needs | What it settles |
|---|---|---|---|
| Circuit | Rust, with the arkworks libraries | the relation of the Lean model; the [plaintext layout](construction.md#encryption); the [Poseidon parameters](../tutorial/hashes.md#poseidon-inputs-and-parameters) and [six public fields](circuit.md#public-points-and-scalars) | the number of constraints and the proving time, [measured](circuit.md#what-the-circuit-costs-measured): 8,764 and about 7 seconds |
| Byte formats | Lean | five plaintext fields for 0–93 bytes | exact byte recovery and a unique accepted encoding are proved; the Rust tools still need to match the fixed body and token-name layouts |
| Development setup | a program of this repository on arkworks, on a single machine, from a public seed ([how it was chosen](circuit.md#how-the-setup-tooling-was-chosen-and-what-was-rejected)) | the finished circuit | a development proving key and a development verification key, in every test prerelease |
| Minting policy | Aiken, for Plutus V3 | the verification key; the byte layout of the token's name | the script, to be published once on preprod as a [reference script](../tutorial/cardano.md#datums-and-reference-inputs): built, with the publication and a mint [measured by local evaluation](#what-the-policy-costs) and published once on preprod by [the recorded run](#the-run-on-preprod) |
| Off-chain tools | Rust, built with Nix; transactions built with Pallas; execution units computed with Aiken's evaluator; the chain queried through the node and a history index on a local network, and through Koios on preprod | the proving key; the byte formats | a usable system on preprod |

Background for the last row: [Test networks and tools](../tutorial/cardano.md#test-networks-and-tools).

### What the policy costs

The policy and its publication as a reference script were measured by local evaluation, under the
protocol parameters of preprod epoch 329, in complete signed transactions that were not
submitted. The measurement on the network is [the run on preprod](#the-run-on-preprod).

| What | Figure |
|---|---|
| Serialized size of the applied policy | 1,866 bytes |
| Deposit of the reference script output | 8,947,560 lovelace |
| CPU steps of a mint | 2,718,466,821 CPU steps |
| Memory of a mint | 209,454 memory units |
| Fee of a mint | 428,990 lovelace |

[What publishing and minting cost](construction.md#what-publishing-and-minting-cost) lists the
limits the figures are checked against.

### The run on preprod

The first milestone's workflow ran once on the preprod test network, on 6 December 2026, from the
published prerelease `v0.1.0-pre.7`, and the run is recorded in
[`release-runs/2026-12-06-v0.1.0-pre.7/record.json`](https://github.com/lambdasistemi/cardano-verifiable-encryption/blob/main/release-runs/2026-12-06-v0.1.0-pre.7/record.json).
The steps are those of [the walkthrough](../walkthrough.md): download and check the archive, make a key
holder's key pair and a plaintext hash of a small public file, encrypt and prove, publish the policy once as
a reference script, mint the attestation, wait until the verifier reports it confirmed, look for the
ciphertext with one byte of its body changed, and decrypt. The figures below are the ones the record holds,
read from the transactions the network accepted.

```mermaid
flowchart LR
  download["Download<br/>v0.1.0-pre.7"] --> publish["Publish the policy<br/>once, fee 248,661"]
  publish --> mint["Mint, fee 429,122<br/>857 bytes"]
  mint --> confirmed["Verifier: attested,<br/>3 blocks after block 5,497,703"]
  confirmed --> changed["Changed ciphertext:<br/>not found"]
  confirmed --> opened["Key holder decrypts:<br/>file equals original"]
```

| What | Measured on preprod | Measured by local evaluation |
|---|---|---|
| In the run: size of the applied policy | 1,866 bytes | 1,866 bytes |
| In the run: deposit of the reference script output | 8,947,560 lovelace | 8,947,560 lovelace |
| In the run: fee of the publication | 248,661 lovelace | 248,485 lovelace |
| In the run: size of the mint transaction | 857 bytes | 853 bytes |
| In the run: fee of the mint | 429,122 lovelace | 428,990 lovelace |
| In the run: CPU steps of the mint | 2,718,466,821 | 2,718,466,821 |
| In the run: memory of the mint | 209,454 | 209,454 |
| In the run: blocks after the inclusion block when the verifier reported the mint confirmed | 3 | not applicable |

The units are the same as the local evaluation's although the two measurements used different applied
policies, made for different keys, and different statements. What the two share is the compiled validator,
whose code is the same before a key is applied, and the shape of its check: one Groth16 verification of a proof
with six public values. That the work of such a check does not depend on the values it checks is what the equal
figures agree with; the two measurements do not prove it for every key. The fees differ with the sizes of the
transactions, 857 bytes for the mint against 853. The verifier
reported the mint `attested` under its rule of three blocks linked to the block that holds it; the ciphertext
with one byte of its body changed gave `not found`. The attestation is made with
[development keys](#development-keys): it shows that the tools, the policy and the verifier work together on a
public test network, and nothing about the secrecy of the setup.

The record can be checked in two ways, and they are not the same check. `verifiable-encryption check-run` and
the hosted job named *Recorded run replay* replay it with no network: they recompute the digest, the token
name and the policy id, read the recorded transaction bytes, and run the verifier's own lookup over the
answers of the service that the record holds. `just recheck-release-run` asks the public service again with no
wallet and no key, and says *confirmed* only if the transaction, its bytes and its depth are still there. If
preprod is reset the record stays as it is, the recheck reports it unconfirmed, and a new run on the new chain
adds a new dated record ([premises](premises.md#the-recorded-run-on-preprod-what-it-covers)).

### Development keys

The keys of the first five milestones are
[development keys](../tutorial/zero-knowledge.md#development-keys-before-the-ceremony): they come
from a setup run on a single machine from a published seed, and whoever ran it could forge
attestations. [The development setup](circuit.md#the-development-setup) says how to rebuild them.

Prereleases for test networks ship them, labelled: *development keys, test networks only, whoever
ran the setup could forge attestations.* Every command that loads them, the archive and the notes of
the prerelease say it, and packaging refuses to put them into any release that is not a test
prerelease. No release for the main network ships them.

### The ceremony comes last

The setup is [per circuit](../tutorial/zero-knowledge.md#why-the-setup-is-per-circuit): every
change to the circuit calls for a new circuit phase. The ceremony is therefore run once, on the
frozen circuit, after the milestones that could still change it.

| The ceremony needs | State |
|---|---|
| the frozen circuit | after the fifth milestone |
| a universal phase (phase 1) to start from | an existing public ceremony for BLS12-381 can be reused; whether its output converts into the format arkworks needs has not been checked |
| a tool for a circuit phase (phase 2) with several participants | the program of the development setup runs phase 2 with one participant, from a label; a version that chains the contributions of several participants is a named item of the milestone |
| [the right contributors](../tutorial/zero-knowledge.md#who-must-contribute-to-the-setup) | depends on who relies on the attestations |

The first release for the main network follows the ceremony, with the keys it produced.

Every part, when written, has to be shown to agree with [the Lean model](lean-model.md).
