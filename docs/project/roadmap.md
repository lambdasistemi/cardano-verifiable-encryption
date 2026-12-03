# Open questions and roadmap

This page is for someone planning to build on this project or to contribute to it. It separates
what is settled from what is not, gives the candidates for each open question, and says in which
order the missing parts depend on each other.

Nothing on this page is implemented, and no cost on it has been measured.

## The story

An integrator has read the construction and wants to know what is still missing before it can be
used: where does the ciphertext go, what happens with a document larger than the circuit, what
happens when the key holder changes its key, and can the key be held by several custodians
instead of one? These are the four open questions. The last section lists the work that comes
before any of them.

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

A circuit has a [fixed shape](../tutorial/zero-knowledge.md#a-circuit-checks-it-does-not-compute),
and therefore a fixed maximum plaintext length. Longer content needs something more.

| Candidate | Idea | Still open |
|---|---|---|
| Several attestations | cut the content into pieces that each fit the circuit, and attest every piece | how the pieces are tied to one hash of the whole content |
| One encrypted content key | encrypt the content with an ordinary cipher under a fresh key, outside the circuit, and attest only the encryption of that key | what then ties the attested key to the content and to the content's hash |

Neither is designed.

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

The order is imposed by what depends on what, not by a schedule.

```mermaid
flowchart TB
  model["Lean model<br/>exists, proved"]
  circuit["Circuit<br/>not started"]
  setup["Setup for that circuit<br/>not started"]
  policy["Minting policy<br/>not started"]
  tools["Off-chain tools: encrypt and prove,<br/>decrypt, verify<br/>not started"]
  measure["Measured costs<br/>none yet"]

  model -- "defines the relation<br/>it must enforce" --> circuit
  circuit -- "is the input of" --> setup
  setup -- "gives the verification key to" --> policy
  setup -- "gives the proving key to" --> tools
  circuit -- "constraint counts,<br/>proving time" --> measure
  policy -- "CPU steps, memory,<br/>fees" --> measure
```

| Step | What it needs | What it settles |
|---|---|---|
| Circuit, planned in circom | the relation of the Lean model; choices for Poseidon's parameters, for the maximum plaintext length and for how points are laid out as public inputs | the number of constraints and the proving time |
| Setup | the finished circuit; a universal phase to start from; [the right contributors](../tutorial/zero-knowledge.md#who-must-contribute-to-the-setup) | the proving key and the verification key |
| Minting policy | the verification key; the byte layout of the token's name | whether the check fits a transaction, and what it costs |
| Off-chain tools | the proving key; the packing of bytes into field elements | a usable system |

Every part, when written, has to be shown to agree with [the Lean model](lean-model.md).
