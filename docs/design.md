# Design

This page is for whoever implements the circuit, the policy or the off-chain tools, and for
whoever audits them. It states what each part must enforce and why, with the Lean theorem that
pins each claim.

## The story this design serves

A sender proves that a ciphertext encrypts, to the policy's public key, a plaintext whose hash the
verifier already knows. The proof is checked once, on chain, when the attestation token is minted.
From then on the mint is the evidence: a verifier holding the ciphertext and the hash needs only
to find the token's name among the policy's mints.

## Encryption

A plaintext is a list of field elements of the BLS12-381 scalar field; its first element is a
random salt. The sender picks an ephemeral scalar `e`, publishes the ephemeral point `E = e·G`, and
masks element `i` with the pad `Poseidon(y(e·pk), y(E), i)`. The key holder computes
`sk·E = e·pk` and removes the same pads (`decrypt_encrypt`).

```mermaid
sequenceDiagram
  participant S as Sender
  participant P as Attestation policy
  participant V as Verifier
  participant K as Key holder
  S->>S: pick e, compute E = e·G and the pads from e·pk
  S->>S: body = plaintext + pads, digest = Poseidon(body), h = Poseidon(plaintext)
  S->>P: mint one token, redeemer: E, digest, h, proof
  P->>P: verify the proof for (policy key, E, digest, h)
  P-->>S: token named Blake2b(E ‖ digest ‖ h)
  S->>V: ciphertext (E, body) and h
  V->>V: recompute the name, find it minted under the policy
  S->>K: ciphertext (E, body)
  K->>K: sk·E = e·pk, remove the pads, hash is h
```

## The circuit's relation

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

## The minting policy

The policy is parameterised by the key. A transaction may mint under it only when the redeemer's
proof verifies for that key, and then it mints exactly one token, named after the ephemeral point,
the digest and the hash (`policy` in `lean/VerifiableEncryption/Policy.lean`).

```mermaid
stateDiagram-v2
  direction LR
  [*] --> Requested: transaction mints under the policy
  Requested --> Refused: proof fails, or not exactly one token, or wrong name
  Requested --> Attested: proof verifies for the policy's key
  Refused --> [*]: nothing recorded
  Attested --> [*]: the mint event stays in the chain's history
```

The guarantees:

- **Soundness for the verifier** (`verifier_soundness`): on any ledger the chain can reach, an
  attested ciphertext and hash decrypt, under the key's secret, to a plaintext with that hash.
- **Liveness for an honest sender** (`honest_encryption_can_be_attested`): from any reachable
  ledger, any plaintext encrypted to the key can be attested.
- **Non-vacuity** (`Toy.one_mint_is_reachable`, `Toy.the_run_attests_the_ciphertext`): a concrete
  instance runs one attestation end to end; another key or another hash is refused
  (`Toy.other_key_is_refused`, `Toy.wrong_hash_is_refused`).

## Decisions

| Decision | Chosen | Rejected, and why |
|---|---|---|
| Where the proof is checked | once, in the minting policy | a spending validator: it runs only when something is spent, and the evidence would depend on keeping a UTxO alive |
| What the evidence is | the mint event of a token named after the statement | the token's continued existence: a burn would erase it, so burns are left unchecked and play no part |
| Hash inside the circuit | Poseidon over the BLS12-381 scalar field | SHA-256 or Blake2b: tens of thousands of constraints per 64 bytes |
| Hash of the token name | Blake2b-256, a Plutus builtin | Poseidon: expensive in Plutus, and the circuit never needs the name |
| What reaches the chain about the ciphertext | its digest | the body itself: it would grow every transaction with the data and is not needed to check the proof |
| Salt in the plaintext | required, first element | none: a low-entropy plaintext (an amount, a date) falls to brute force over the public hash |
| Curve | Jubjub, whose base field is the circuit's field | BLS12-381 G1: every point operation in the circuit would be non-native arithmetic |

## Open questions

- **Where the ciphertext lives.** The chain binds only its digest. Keeping the body available
  (an inline datum on the output that carries the token, or content-addressed storage named by the
  digest) is not decided.
- **Content larger than one circuit.** The circuit has a fixed maximum length. Longer content needs
  either several attestations or one encrypted content key.
- **The rolling key.** The key is a policy parameter here; the later layer reads it from a series
  token instead.
