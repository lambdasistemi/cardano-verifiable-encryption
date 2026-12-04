# Open questions and roadmap

This page is for someone planning to build on this project or to contribute to it. It separates
what is settled from what is not, gives the candidates for each open question, and gives the
order of the milestones.

The abstract construction and the bounded byte format exist in Lean. The circuit, policy
and off-chain tools are still planned, and their costs remain unmeasured.

## The story

An integrator has read the construction and wants to know what is still missing before it can be
used: what happens when the key holder changes its key, where does the ciphertext go, what
happens with data larger than the circuit, and can the key be held by several custodians instead
of one? These are the four open questions, in the order in which the project takes them up.

Before any of them comes a first milestone: the construction as it stands, with one fixed key,
running on a test network. After all of them comes the setup ceremony and the first release for
the main network. [The last section](#what-comes-next) gives the whole order.

## The rolling key

In this first version the key is a parameter of the policy: one key, one policy id, for ever. A
key holder that wants to replace its key, on a schedule or after an incident, would have to
announce a new policy id every time.

The planned layer keeps one policy and lets the key change. The current key lives in a **series
token**:

- The series is started by a mint that can happen **only once**. The usual way to obtain that on
  Cardano is a minting policy that requires a particular output to be spent by the minting
  transaction; an output can be spent only once.
- A **roll** burns the current series token and mints the next one in the same transaction, so
  **exactly one series token exists at any time**.
- The series token lives under a policy of its own. It cannot live under the attestation policy,
  which refuses any transaction that both burns and mints.
- Each series token is named `Blake2b(n ‖ pk ‖ history)`: the index `n` of the key, the key `pk`
  itself, and a value that commits to the series so far.
- The attestation policy no longer has the key as a parameter. It reads the key from the live
  series token, through a
  [reference input](../tutorial/cardano.md#datums-and-reference-inputs), and checks the proof
  against it.

```mermaid
stateDiagram-v2
  state "Key 0 is live" as Zero
  state "Key 1 is live" as One
  state "A later key is live" as Later
  [*] --> Zero: first mint, once only
  Zero --> One: roll
  One --> Later: further rolls
```

At every moment exactly one key is live. Each arrow labelled "roll" is one transaction that burns
the live series token and mints the next.

```mermaid
sequenceDiagram
  participant S as Sender
  participant T as Output with the live series token
  participant P as Attestation policy
  S->>S: read the current key from the series token, encrypt, prove
  S->>P: mint an attestation, with the series output as reference input
  P->>T: read the key, without spending the output
  T-->>P: key number n
  P->>P: verify the proof for that key
  P-->>S: attestation minted
```

Not designed yet:

- who may roll the key, and how that is authorised;
- how a verifier learns which key of the series an attestation was checked against (today the
  policy id answers that; with a rolling key it no longer does);
- the check, at each roll, that the new key is a
  [valid key](../tutorial/elliptic-curves.md#not-every-point-is-a-good-key);
- what happens to ciphertexts encrypted to an earlier key.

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
reassembles `sk`, and nothing changes for senders, verifiers, the circuit or the policy: the
public key is still one point.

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

Not designed yet: how the shared key is generated without anyone ever holding the whole secret,
how custodians prove that their partial results are correct, and how this meets the rolling key.

## What comes next

The milestones come in this order, each building on the one before.

```mermaid
flowchart TB
  one["First milestone<br/>fixed key on preprod,<br/>with development keys"]
  two["Second milestone<br/>rolling key series"]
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
| 2. Rolling key series | [The rolling key](#the-rolling-key) |
| 3. Where the ciphertext lives | [Where the ciphertext lives](#where-the-ciphertext-lives) |
| 4. Content larger than one circuit | [an encrypted content key](#content-larger-than-one-circuit) |
| 5. Threshold custody | [Threshold custody of the secret key](#threshold-custody-of-the-secret-key) |
| 6. The ceremony, then mainnet | the setup ceremony on the frozen circuit, then the first release for the main network |

### The first milestone, part by part

```mermaid
flowchart TB
  model["Lean model<br/>exists, proved"]
  circuit["Circuit<br/>Rust, arkworks<br/>not started"]
  setup["Development setup<br/>on a single machine<br/>not started"]
  policy["Minting policy<br/>Aiken, a reference script<br/>not started"]
  tools["Off-chain tools in Rust:<br/>encrypt and prove,<br/>submit, decrypt, verify<br/>not started"]
  preprod["Run on preprod<br/>not started"]
  measure["Measured costs<br/>none yet"]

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
| Circuit | Rust, with the arkworks libraries | the relation of the Lean model; the [plaintext layout](construction.md#encryption); the [Poseidon parameters](../tutorial/hashes.md#poseidon-inputs-and-parameters) and [six public fields](circuit.md#public-points-and-scalars) | the number of constraints and the proving time |
| Byte formats | Lean | five plaintext fields for 0–93 bytes | exact byte recovery and a unique accepted encoding are proved; the Rust tools still need to match the fixed body and token-name layouts |
| Development setup | arkworks, on a single machine | the finished circuit | a development proving key and a development verification key |
| Minting policy | Aiken, for Plutus V3 | the verification key; the byte layout of the token's name | the script, published once on preprod as a [reference script](../tutorial/cardano.md#datums-and-reference-inputs); whether the check fits a transaction, and what it costs |
| Off-chain tools | Rust, built with Nix; transactions built with Pallas; execution units computed with Aiken's evaluator; the chain queried through Koios | the proving key; the byte formats | a usable system on preprod |

Background for the last row: [Test networks and tools](../tutorial/cardano.md#test-networks-and-tools).

### Development keys

The keys of the first five milestones are
[development keys](../tutorial/zero-knowledge.md#development-keys-before-the-ceremony): they come
from a setup run on a single machine, and whoever ran it could forge attestations.

Prereleases for test networks may ship them, labelled: *development keys, test networks only,
whoever ran the setup could forge attestations.* No release for the main network ships them.

### The ceremony comes last

The setup is [per circuit](../tutorial/zero-knowledge.md#why-the-setup-is-per-circuit): every
change to the circuit calls for a new circuit phase. The ceremony is therefore run once, on the
frozen circuit, after the milestones that could still change it.

| The ceremony needs | State |
|---|---|
| the frozen circuit | after the fifth milestone |
| a universal phase (phase 1) to start from | an existing public ceremony for BLS12-381 can be reused; whether its output converts into the format arkworks needs has not been checked |
| a tool for a circuit phase (phase 2) with several participants | arkworks has none built in: one has to be adapted or written. This is a named item of the milestone |
| [the right contributors](../tutorial/zero-knowledge.md#who-must-contribute-to-the-setup) | depends on who relies on the attestations |

The first release for the main network follows the ceremony, with the keys it produced.

Every part, when written, has to be shown to agree with [the Lean model](lean-model.md).
