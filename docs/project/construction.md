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
  S->>S: digest = Poseidon(2, b1, b2, b3, b4, b5)<br/>h = Poseidon(3, length, salt, d1, d2, d3)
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

The sender appends zeros on the right to reach 93 bytes, splits the result into three
31-byte slots and reads each slot as an unsigned big-endian integer. All five fields enter
`encrypt`, including the length. The plaintext hash takes the byte length **first**, then
the salt and the three complete slots. The three Poseidon uses have distinct
[frames and parameters](../tutorial/hashes.md#poseidon-inputs-and-parameters).

With salt 7, these messages give the following plaintext fields. Hexadecimal pairs are bytes.

| Sender's bytes | Five fields before masking |
|---|---|
| empty | `[7, 0, 0, 0, 0]` |
| `00` | `[7, 1, 0, 0, 0]` |
| `41` | `[7, 1, 65 × 256³⁰, 0, 0]` |
| `41 00` | `[7, 2, 65 × 256³⁰, 0, 0]` |
| 31 copies of `ff`, followed by `42` | `[7, 32, 2²⁴⁸ − 1, 66 × 256³⁰, 0]` |

A 32-byte key leaves 61 bytes for a label. The sender refuses a 94th byte. After unmasking,
the key holder requires exactly five fields, a canonical salt, length 0 through 93 and each
slot below `2^248`. The holder expands every slot to exactly 31 bytes and checks that every
byte past the length is zero. Only then does it return the salt and the indicated prefix.
For example, length 1 with first slot `65 × 256³⁰ + 1` is refused because the last byte
of that slot is hidden beyond the declared length.

The sender picks an ephemeral scalar `e`, never `0`, publishes the ephemeral point `E = e·G` on
Jubjub, and masks element `i` by adding the pad `Poseidon(1, y(e·pk), y(E), i)` to it. The key
holder computes `sk·E = e·pk` and subtracts the same pads (`decrypt_encrypt`). Why `e` is never
`0` is explained with [the first constraint group](circuit.md#first-group-the-ephemeral-point-is-eg).

```mermaid
flowchart TB
  plaintext["Plaintext<br/>salt, byte length,<br/>three data elements"]
  scalar["Ephemeral scalar e"]
  key["Public key pk"]
  ephemeral["Ephemeral point<br/>E = e·G"]
  pads["Pads<br/>Poseidon(1, y(e·pk), y(E), i)"]
  body["Body<br/>plaintext + pads"]
  digest["Body digest<br/>Poseidon(2, b1, b2, b3, b4, b5)"]
  hash["Plaintext hash h<br/>Poseidon(3, length, salt, d1, d2, d3)"]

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

1. computes the body's digest, `Poseidon(2, b1, b2, b3, b4, b5)`;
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

A field word is exactly 32 unsigned big-endian bytes. Read the integer and refuse values
at or above the [field modulus](../tutorial/fields.md#the-field-this-project-uses) before
performing arithmetic. This applies to every coordinate, masked field, digest and hash.
An affine Jubjub point occupies two words, first `x` then `y`. The verifier checks the
[curve and subgroup](circuit.md#public-points-and-scalars) and reads exactly five masked
words (160 bytes) for the body. Removing a word or appending a zero word fails before hashing.

The token name is Blake2b-256 of exactly 128 bytes. The four words at byte offsets
0, 32, 64 and 96 are `E.x`, `E.y`, the body digest and `h`, respectively. Fixed widths
preserve leading zeros and give the verifier a unique split without separators.

```mermaid
flowchart LR
  point["E.x and E.y<br/>64 bytes"] --> preimage["Four words in order<br/>128 bytes"]
  digest["Body digest<br/>32 bytes"] --> preimage
  hash["Plaintext hash<br/>32 bytes"] --> preimage
  preimage --> blake["Blake2b-256<br/>32-byte token name"]
```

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
| Data slots | append zeros on the right, preserve byte order and read each slot big-endian | stripping zeros on read would lose a final data zero. Left padding would move the first byte as the message grows. |
| Byte length | encrypt the exact length alongside the salt and slots | a public length would reveal where the data ends. Inferring length from padding would confuse `41` and `41 00`. |
| Plaintext hash input | absorb the tag, then length, salt and all three slots | hashing only the padded slots would give both messages above the same input. Length first lets the sponge absorb the tag and byte count as its first pair. |
| Byte validity | the holder checks length, slot size and zero padding after decryption | enforcing these checks inside the circuit would add byte decomposition and padding constraints. The verifier starts with the hash of a valid encoding, so a different encoding with that hash would require a Poseidon collision. |
| Field and point words | write each field as 32 unsigned big-endian bytes and each point as `x ‖ y` | variable widths would need delimiters. Compressed points would require coordinate recovery before passing both coordinates to the proof. Big-endian uses the same byte order for slots and words. |
| Poseidon parameters | use the published width-three, fifth-power permutation with two input lanes and a distinct tag for each use | two lanes would leave room for only one input alongside the capacity lane. Cubing would map distinct field elements to the same value because 3 divides the field modulus minus one. An untagged sponge could absorb identical inputs for different uses. |

## Open questions

Four parts of the design are not decided: how the key rolls over time, where the ciphertext is
kept, how to handle content larger than one circuit, and how the secret key can be shared among
several custodians. [Open questions and roadmap](roadmap.md) discusses each with its candidates
and gives the order in which they are taken up.
