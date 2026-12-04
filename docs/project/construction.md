# The construction, end to end

This page is for whoever implements the circuit, the policy or the off-chain tools, and for
whoever audits them. It states what each part does and must enforce, which decisions were taken
and what they rejected, and the Lean theorem that pins each claim.

Each section names the background it relies on and links to the tutorial page that explains it.

## The story this design serves

A sender proves that a ciphertext encrypts, to the policy's public key, a plaintext whose hash the
verifier already knows. The proof is checked once, on chain, when the attestation token is minted.
From then on the mint is the evidence: a verifier holding the ciphertext and the hash needs only
to find the token's name among the policy's mints.

Three parties take part, and the chain stands between them:

| Party | Holds | Does | Never learns |
|---|---|---|---|
| **Sender** | the data, a salt, a one-time scalar `e` | encrypts, proves, submits one minting transaction | the secret key |
| **Verifier** | the ciphertext and the hash `h` | recomputes the token's name and looks for its mint | the plaintext, the secret key |
| **Key holder** | the secret key `sk` | decrypts, whenever it wants | the ephemeral scalar `e` |

## The whole exchange

```mermaid
sequenceDiagram
  participant S as Sender
  participant P as Attestation policy
  participant V as Verifier
  participant K as Key holder
  S->>S: pick e, compute E = e·G<br/>and the pads from e·pk
  S->>S: body = plaintext + pads
  S->>S: digest = Poseidon(body)<br/>h = Poseidon(plaintext)
  S->>P: mint one token<br/>redeemer: E, digest, h, proof
  P->>P: verify the proof for<br/>(policy key, E, digest, h)
  P-->>S: token named<br/>Blake2b(E ‖ digest ‖ h)
  S->>V: ciphertext (E, body) and h
  V->>V: recompute the name,<br/>find it minted under the policy
  S->>K: ciphertext (E, body)
  K->>K: sk·E = e·pk,<br/>remove the pads, hash is h
```

The sections below take the steps in order.

## Encryption

*Background: [Encrypting to a public key](../tutorial/encryption.md).*

A plaintext is a list of five elements of the BLS12-381 scalar field,
`[salt, byte length, d1, d2, d3]`:

| Element | Content |
|---|---|
| salt | a random field element |
| byte length | the number of bytes of data, at most 93 |
| `d1`, `d2`, `d3` | the data, up to 31 bytes in each element |

The byte length is an element of the plaintext like the others. It is encrypted, so the key
holder reads it after decrypting and strips the padding of data shorter than 93 bytes. The hash
covers it too: `h = Poseidon(plaintext)`, over all five elements. The exact packing of bytes into
the elements is settled by the byte-format work of the
[first milestone](roadmap.md#what-comes-next).

The sender picks an ephemeral scalar `e`, never `0`, publishes the ephemeral point `E = e·G` on
Jubjub, and masks element `i` by adding the pad `Poseidon(y(e·pk), y(E), i)` to it. The key
holder computes `sk·E = e·pk` and subtracts the same pads (`decrypt_encrypt`). Why `e` is never
`0` is explained with [the first constraint group](circuit.md#first-group-the-ephemeral-point-is-eg).

```mermaid
flowchart TB
  plaintext["Plaintext<br/>salt, byte length,<br/>three data elements"]
  scalar["Ephemeral scalar e"]
  key["Public key pk"]
  ephemeral["Ephemeral point<br/>E = e·G"]
  pads["Pads<br/>Poseidon(y(e·pk), y(E), i)"]
  body["Body<br/>plaintext + pads"]
  digest["Body digest<br/>Poseidon(body)"]
  hash["Plaintext hash h<br/>Poseidon(plaintext)"]

  scalar -- "times the generator" --> ephemeral
  scalar -- "times the key" --> pads
  key -- "times e" --> pads
  ephemeral -- "its y coordinate" --> pads
  plaintext -- "plus" --> body
  pads -- "plus" --> body
  body -- "hashed" --> digest
  plaintext -- "hashed" --> hash
```

The ciphertext is the pair `(E, body)`. Of everything in this picture, four values become public
inputs of the proof: the key, `E`, the body digest and `h`.

## The circuit's relation

*Background: [Zero-knowledge proofs](../tutorial/zero-knowledge.md), in particular
[statement and witness](../tutorial/zero-knowledge.md#statement-and-witness) and
[a missing constraint is a hole](../tutorial/zero-knowledge.md#a-missing-constraint-is-a-hole).*

Public: the key, the ephemeral point, the body's digest, the plaintext hash. Private: the scalar
`e` and the plaintext. The circuit holds four constraint groups (`Circuit` in
`lean/VerifiableEncryption/Circuit.lean`):

| Constraint | Without it (`Toy.lean` exhibits each case) |
|---|---|
| The ephemeral point is `e·G` | the pads can come from a secret unrelated to the published point, and the key holder decrypts to something else |
| The body is the plaintext masked with the pads of `e·pk` | the body can be anything |
| The body's digest is the public digest | the proof says nothing about the ciphertext the verifier holds |
| The plaintext's hash is the public hash | the attested hash is unrelated to the plaintext |

The main property (`key_holder_recovers_preimage`): when the key belongs to `sk`, any ciphertext
carrying the statement's ephemeral point and a body with the statement's digest decrypts under
`sk` to the witness's plaintext, whose hash is the statement's.

[The circuit, constraint by constraint](circuit.md) walks through each group: what it computes,
what kind of cost it has, and the attack that works without it.

## The minting policy

*Background: [Minting policies](../tutorial/cardano.md#minting-policies) and
[the verifier supplies the public inputs](../tutorial/zero-knowledge.md#public-and-private-inputs).*

The policy is parameterised by the key. Cardano runs it on every transaction that mints or burns
under its policy id, and hands it that transaction's entries for the policy: token names with
signed quantities. The policy accepts exactly two kinds of transaction (`policy` in
`lean/VerifiableEncryption/Policy.lean`):

| Kind | Redeemer | What the policy requires |
|---|---|---|
| **Attestation** | the ephemeral point, the digest, the hash and the proof | the proof verifies for the policy's key, and the policy's entries are exactly one token, quantity +1, named after the ephemeral point, the digest and the hash |
| **Pure burn** | the word "burn", nothing else | the policy's entries are not empty and every quantity is negative |

Nothing else is accepted.

```mermaid
stateDiagram-v2
  direction LR
  [*] --> Requested: transaction mints or burns under the policy
  Requested --> Attested: valid attestation
  Requested --> Burned: pure burn
  Requested --> Refused: anything else
  Attested --> [*]: the mint event stays in the chain's history
  Burned --> [*]: the history is unchanged
  Refused --> [*]: nothing happens
```

### An attestation

The policy checks three things, and each closes a door:

| Check | What it prevents |
|---|---|
| The proof verifies, with the **policy's own key** as a public input | an attestation made for another key: the sender does not get to say which key the proof is about |
| The token's name is `Blake2b-256(E ‖ digest ‖ h)` for the `E`, digest and `h` the proof was checked against | a name that speaks about a different ciphertext or hash than the one proved |
| The policy's entries in the transaction are exactly that one token, with quantity +1 | further tokens, with names no proof was checked for, minted in the same transaction (`Toy.two_tokens_are_refused`); a burn slipped in next to the mint |

### A burn

Whoever holds a token may burn it, alone or with other tokens of the policy. A pure burn needs no
proof, because it creates nothing: the policy checks only that every one of its entries in the
transaction is negative.

A burn records nothing and removes no mint event. The evidence is the mint in the chain's
history, and it survives every later burn (`burn_keeps_the_ledger`,
`Toy.burn_after_mint_keeps_the_attestation`).

A burn mixed with any mint is refused (`Toy.burn_with_a_mint_is_refused`). Without that rule a
transaction could burn one token and mint, next to it, a token with a name of its own choosing,
with no proof checked.

### Where the script lives

The policy's script is published on chain once, as a
[reference script](../tutorial/cardano.md#datums-and-reference-inputs). Minting and burning
transactions point to it instead of carrying it.

## What the verifier does

*Background: [Which hash is used where](../tutorial/hashes.md#which-hash-is-used-where) and
[A script sees one transaction, not the history](../tutorial/cardano.md#a-script-sees-one-transaction-not-the-history).*

The verifier holds a ciphertext `(E, body)` and a hash `h`, and knows the policy id, which is
determined by the policy's code and the key. It:

1. computes the body's digest, `Poseidon(body)`;
2. computes the name, `Blake2b-256(E ‖ digest ‖ h)`;
3. looks in the chain's history for a mint of that name under the policy id.

```mermaid
flowchart TB
  ct["Ciphertext<br/>E and body"]
  h["Hash h"]
  digest["Body digest"]
  name["Expected token name"]
  lookup{"Minted under<br/>the policy id?"}
  yes["Attested: the key holder<br/>decrypts it to data with hash h"]
  no["Not attested:<br/>nothing is known"]

  ct -- "Poseidon of the body" --> digest
  ct -- "E" --> name
  digest -- "digest" --> name
  h -- "h" --> name
  name -- "search the chain's history" --> lookup
  lookup -- "yes" --> yes
  lookup -- "no" --> no
```

Changing a single element of the body changes the digest and therefore the name: an altered
ciphertext has no attestation. A missing attestation proves nothing in either direction; it only
means that nobody has minted one.

The exact byte layout of `E ‖ digest ‖ h` is not fixed yet; it belongs to the byte-format work
of the [first milestone](roadmap.md#what-comes-next).

## The guarantees

*Background: [What a proof guarantees](../tutorial/zero-knowledge.md#what-a-proof-guarantees).*

- **Soundness for the verifier** (`verifier_soundness`): on any ledger the chain can reach, an
  attested ciphertext and hash decrypt, under the key's secret, to a plaintext with that hash.
  This rests on the proof system's
  [knowledge soundness](../tutorial/zero-knowledge.md#knowledge-soundness).
- **Liveness for an honest sender** (`honest_encryption_can_be_attested`): from any reachable
  ledger, any plaintext encrypted to the key can be attested. This rests on the proof system's
  [completeness](../tutorial/zero-knowledge.md#completeness).
- **Non-vacuity** (`Toy.one_mint_is_reachable`, `Toy.the_run_attests_the_ciphertext`): a concrete
  instance runs one attestation end to end; another key or another hash is refused
  (`Toy.other_key_is_refused`, `Toy.wrong_hash_is_refused`).
  [A worked example with small numbers](worked-example.md) follows that instance by hand.

What these guarantees assume, and what they leave out (secrecy among other things), is on
[Premises and limits](premises.md).

## Decisions

| Decision | Chosen | Rejected, and why |
|---|---|---|
| Where the proof is checked | once, in the minting policy | a spending validator: it runs only when something is spent, and the evidence would depend on keeping a UTxO alive |
| What the evidence is | the mint event of a token named after the statement | the token's continued existence: a token can be burned, and the evidence would go with it |
| Burns | allowed as a pure burn: every entry of the policy negative, no proof | a burn in a transaction that also mints under the policy: a token no proof was checked for could be minted next to it |
| Where the policy's script lives | on chain, published once as a reference script | inside every minting transaction: each one would grow by the size of the script |
| Proof system | Groth16 over BLS12-381 | systems with a universal setup or with none: see [Alternatives to Groth16](../tutorial/zero-knowledge.md#alternatives-to-groth16) |
| Hash inside the circuit | Poseidon over the BLS12-381 scalar field | SHA-256 or Blake2b: tens of thousands of constraints per 64 bytes |
| Hash of the token name | Blake2b-256, a Plutus builtin | Poseidon: expensive in Plutus, and the circuit never needs the name |
| What reaches the chain about the ciphertext | its digest | the body itself: it would grow every transaction with the data and is not needed to check the proof |
| Salt in the plaintext | required, first element | none: a low-entropy plaintext (an amount, a date) falls to brute force over the public hash |
| Curve | Jubjub, whose base field is the circuit's field | BLS12-381's first group: every point operation in the circuit would be non-native arithmetic |

## Checkpoints: who spends and who signs

*Background: [Outputs and transactions](../tutorial/cardano.md#outputs-and-transactions) and
[Datums and reference inputs](../tutorial/cardano.md#datums-and-reference-inputs).*

Everything above encrypts to one key, fixed in the policy. The next layer gives each sender its
own one-time keys. Its rules are decided and are in the
[Lean model](lean-model.md#the-checkpoint-model). Nothing of it is built, and the proof that the
key holder decrypts an attestation made this way is pending.

A sender and the key holder create a **checkpoint** together: an output at a protected address
that holds one token, a commitment to an ordered list of one-time public keys that the key
holder derived for this sender, and a counter. To attest, the sender spends the checkpoint and
encrypts to the key at the counter. The checkpoint comes back with the counter one higher. No
other sender touches that output, so two senders never wait for each other. Two spends of the
same checkpoint compete, and only one is accepted.

```mermaid
stateDiagram-v2
  state "Ended identity" as Over
  [*] --> Live: onboarding
  state "Live checkpoint" as Live {
    state "Positions left" as HasKeys
    state "Range used up" as UsedUp
    [*] --> HasKeys
    HasKeys --> UsedUp: last attestation
    UsedUp --> HasKeys: refill
  }
  Live --> Over: close or retirement
```

The diagram follows the positions of one checkpoint. Every attestation uses one position. A
refill is also valid while positions are left, and a change of owner leaves the checkpoint in
the state it was in. A close or a retirement ends it from either state.

| Spend | Who signs | What happens |
|---|---|---|
| **Onboarding** | the key holder and the sender | an output is consumed and its reference, hashed, becomes the checkpoint identity; one token of that name is minted and locked at the protected address with the sender's key hash, a root, its range and a counter at zero |
| **Attestation** | the current sender | the checkpoint is spent and recreated with the counter one higher; one unit is minted for this identity and this position |
| **Refill** | the key holder and the current sender | a root for a new range is installed, starting at the counter; the counter continues |
| **Change of owner** | the current sender | the owner becomes a new signing key; later spends need that key's signature |
| **Close** | the current sender | the token is burned and the locked ada goes to the payee recorded in the checkpoint |
| **Retirement** | the key holder alone | the same as a close: this is how the key holder revokes a sender |

The rules that go with the table, each with its theorem:

- **Genuine means the token.** A checkpoint is the output that carries the single token named
  after its identity. The same data without the token is not a checkpoint
  (`a_token_holder_is_a_genuine_checkpoint`, `at_most_one_output_holds_a_checkpoint_token`).
- **No spend without the owner.** Every spend of a checkpoint is signed by its current owner.
  Only a retirement, signed by the key holder, does without (`every_checkpoint_spend_has_consent`).
- **No root without the key holder.** Every root a mint uses was installed by a transaction the
  key holder signed (`every_root_used_by_a_mint_was_installed_by_the_key_holder`).
- **A position is used once.** Every position below the counter has exactly one mint, and no
  position at or above it has one (`positions_below_the_counter_are_minted_once`).
- **A continuing spend changes only what it is for.** An attestation moves the counter, a refill
  replaces the root and the range, a change of owner replaces the owner
  (`a_successor_follows_its_action`).
- **An ended identity stays ended.** After a close or a retirement no mint is ever made for that
  identity again (`a_terminal_identity_never_attests_again`). A sender who lost its signing key
  is onboarded again with a fresh key, under a fresh identity.

Each rule comes with a checked counterexample of what its absence allows:
[What every reachable history satisfies](lean-model.md#what-every-reachable-history-satisfies).

| Decision | Chosen | Rejected, and why |
|---|---|---|
| How the key changes over time | one-time keys for each sender, committed in a checkpoint that the sender spends at every attestation | one key for all senders, replaced from time to time: a key would serve a whole period, and one leaked secret would open every message of that period |
| Who shares a counter | each sender has its own checkpoint and its own counter | one counter or one pool of keys for all senders: unrelated senders would compete for the same output |
| What makes a checkpoint genuine | a token minted once and named after the hash of an output that onboarding consumes | the data alone: anyone can write the same data at the protected address |
| Who agrees to a checkpoint | the key holder and the sender both sign the onboarding | the key holder alone: the recorded owner would never have agreed |
| The counter after a refill | it continues | a restart at zero: a position would stand for more than one key |
| When a refill is allowed | at any time, with both signatures | only when the range is used up: no refill could be made while keys are left |
| A lost sender key | the key holder retires the checkpoint and onboards the sender again | a power for the key holder to move a checkpoint to another key: the key holder could then take over any sender's positions |
| Where a one-time key comes from | it is derived from the key holder's seed, the checkpoint identity and the position | a private record of the keys handed out: no record is needed, and a refill that is tried again commits to the same keys |

## Open questions

Three parts of the design are not decided: where the ciphertext is kept, how to handle content
larger than one circuit, and how the key holder's secret can be shared among several custodians.
How the key changes over time is decided:
[Checkpoints: who spends and who signs](#checkpoints-who-spends-and-who-signs).
[Open questions and roadmap](roadmap.md) discusses each open question with its candidates, says
what is still to do for checkpoints, and gives the order in which the work is taken up.
