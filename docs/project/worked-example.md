# A worked example with small numbers

This page is for a reader who wants to see the whole construction happen with numbers small
enough to check by hand: one honest attestation, two refused requests, what a burn changes, and
the four forgeries that the [four constraint groups](circuit.md#the-four-constraint-groups) exist
to stop.

Every number on this page comes from the toy instance of the Lean model,
[`Toy.lean`](https://github.com/lambdasistemi/cardano-verifiable-encryption/blob/main/lean/VerifiableEncryption/Toy.lean),
and was evaluated with Lean; [the last section](#checking-the-numbers-with-lean) shows how to
repeat that.

!!! warning "The toy instance is not secure"
    The toy replaces every primitive by arithmetic on ordinary whole numbers. Its "curve" is
    multiplication: the generator is `1` and `k·P` is the product of two numbers, so anyone can
    recover a secret scalar by dividing. Its "proof" is the witness itself, shown in the clear.
    Its hash is easy to fool: the one-element list `7081` has the same hash as `7, 11, 13`.

    It exists for two purposes only: to show that the model's premises can all hold at once, so
    the theorems are not empty, and to show that each constraint of the circuit is needed.

## The story

A sender encrypts the three numbers `7, 11, 13` to a key holder whose secret is `3`, obtains an
attestation, and a verifier checks it. Then a dishonest sender tries four shortcuts, one for each
constraint group, and each time the key holder ends up with something other than what was
attested.

## The toy primitives

| Primitive | In the real design | In the toy |
|---|---|---|
| scalars, points, field elements | Jubjub scalars and points, numbers modulo `r` | whole numbers `0, 1, 2, …` |
| generator `G` | a fixed Jubjub point | `1` |
| scalar multiplication `k·P` | on Jubjub | the product `k × P` |
| coordinate `y(P)` | the `y` coordinate | the number itself |
| masking and unmasking | addition and subtraction modulo `r` | addition, and subtraction that stops at `0` |
| `pad(secret, tag, i)` | Poseidon | `secret + tag + i` |
| plaintext | five elements: salt, byte length, three data elements | a salt and two data elements; no byte length |
| plaintext hash | Poseidon over the whole plaintext | start from `0`; for each element, multiply by `31` and add the element |
| body digest | Poseidon | the body itself |
| token's name | Blake2b-256 of the three parts | the three parts as they are |
| proof | a Groth16 proof | the witness and the body, checked in the clear |

Positions are counted from `0`.

## An honest attestation

| Step | Who | Computation | Result |
|---|---|---|---|
| secret key | key holder | chosen | `sk = 3` |
| public key | key holder | `sk·G = 3 × 1` | `3` |
| plaintext | sender | salt `7`, then data `11, 13` | `7, 11, 13` |
| ephemeral scalar | sender | chosen | `e = 5` |
| ephemeral point | sender | `e·G = 5 × 1` | `E = 5` |
| secret point | sender | `e·pk = 5 × 3` | `15` |
| pads | sender | `15 + 5 + i` for `i = 0, 1, 2` | `20, 21, 22` |
| body | sender | plaintext plus pads | `27, 32, 35` |
| body digest | sender | the body itself | `27, 32, 35` |
| plaintext hash | sender | `(7 × 31 + 11) × 31 + 13` | `h = 7081` |
| token's name | policy | the three parts | `(5, [27, 32, 35], 7081)` |

```mermaid
flowchart TB
  e["e = 5"]
  key["key = 3"]
  point["E = 5"]
  secret["secret point = 15"]
  pads["pads = 20, 21, 22"]
  plain["plaintext = 7, 11, 13"]
  body["body = 27, 32, 35"]
  hash["h = 7081"]

  e -- "× 1" --> point
  e -- "× key" --> secret
  key -- "× e" --> secret
  secret -- "15 + 5 + i" --> pads
  point -- "the 5 in each pad" --> pads
  pads -- "+" --> body
  plain -- "+" --> body
  plain -- "× 31, +, repeated" --> hash
```

**The policy** receives `E = 5`, the digest `27, 32, 35`, `h = 7081` and the proof, and holds the
key `3`. It checks the four groups:

| Group | Check | Holds |
|---|---|---|
| the ephemeral point is `e·G` | `5 = 5 × 1` | yes |
| the body is the masked plaintext | `7 + 20, 11 + 21, 13 + 22 = 27, 32, 35` | yes |
| the digest is the body's | `27, 32, 35` both times | yes |
| the hash is the plaintext's | `7081` both times | yes |

Exactly one token is minted, with the expected name. The policy accepts
(`Toy.one_mint_is_reachable`).

**The verifier** holds the ciphertext `(5, [27, 32, 35])` and the hash `7081`. It forms the name
`(5, [27, 32, 35], 7081)` and finds it minted (`Toy.the_run_attests_the_ciphertext`).

**The key holder** computes `sk·E = 3 × 5 = 15`, the same secret point as the sender, hence the
same pads `20, 21, 22`. Subtracting them from the body gives `7, 11, 13`, whose hash is `7081`.
This is what the attestation promised.

## Two requests the policy refuses

**A wrong hash.** The sender submits the same request but claims the hash `0`. The fourth group
fails, `7081` is not `0`, and the policy refuses the mint (`Toy.wrong_hash_is_refused`).

**Another key.** The same request is submitted to the policy of another key holder, whose secret
is `4` and whose key is `4`. That policy checks the proof against *its* key: the secret point
would be `5 × 4 = 20`, the pads `25, 26, 27`, the body `32, 37, 40`. The submitted body is
`27, 32, 35`. The second group fails and the policy refuses (`Toy.other_key_is_refused`). This is
[the verifier supplying the public inputs](../tutorial/zero-knowledge.md#public-and-private-inputs):
the sender does not choose the key.

## Two tokens, and burns

The policy looks at its entries in the transaction: names with quantities, `+1` for a mint and
negative numbers for burns. Write `N` for the name `(5, [27, 32, 35], 7081)` of the honest
attestation.

| Transaction | The policy's entries | Outcome | Theorem |
|---|---|---|---|
| the honest attestation | `N: +1` | accepted, `N` is on the ledger | `Toy.one_mint_is_reachable` |
| the same proof, two tokens | `N: +2` | refused | `Toy.two_tokens_are_refused` |
| a pure burn of the token | `N: −1` | accepted, and `N` is still on the ledger | `Toy.mint_then_burn_is_reachable`, `Toy.burn_after_mint_keeps_the_attestation` |
| a burn that also mints | `N: −1` and another name `+1` | refused | `Toy.burn_with_a_mint_is_refused` |
| a burn of nothing | none | refused | `Toy.empty_burn_is_refused` |

After the burn the verifier's lookup gives the same answer as before: the ledger is the list of
names ever minted, and a burn adds nothing to it and removes nothing from it.

## Four forgeries, one per missing constraint

Each case below removes one group from the circuit, shows a request that the weakened circuit
accepts, and shows what the key holder then finds. In all four the full circuit refuses the
request.

### The forged ephemeral point

*Removed: the ephemeral point is `e·G`.*

The sender keeps `e = 5` and the honest secret point `15`, but publishes the point `2` in place
of `E = 5`.

| | Sender, inside the proof | Key holder, from what is published |
|---|---|---|
| ephemeral point used | `2` (forged) | `2` |
| secret point | `e·pk = 5 × 3 = 15` | `sk·E = 3 × 2 = 6` |
| pads | `15 + 2 + i`: `17, 18, 19` | `6 + 2 + i`: `8, 9, 10` |
| body | `7 + 17, 11 + 18, 13 + 19 = 24, 29, 32` | receives `24, 29, 32` |
| plaintext | `7, 11, 13` | `24 − 8, 29 − 9, 32 − 10 = 16, 20, 22` |
| hash | `7081` | `(16 × 31 + 20) × 31 + 22 = 16018` |

```mermaid
flowchart TB
  forged["Published point: 2<br/>the real e·G is 5"]
  senderSecret["Sender's secret point<br/>5 × 3 = 15"]
  holderSecret["Key holder's secret point<br/>3 × 2 = 6"]
  body["Body<br/>24, 29, 32"]
  out["Key holder reads<br/>16, 20, 22<br/>hash 16018, not 7081"]

  senderSecret -- "pads 17, 18, 19<br/>mask 7, 11, 13" --> body
  forged -- "times sk" --> holderSecret
  holderSecret -- "pads 8, 9, 10" --> out
  body -- "minus the<br/>key holder's pads" --> out
```

The three remaining groups all hold: the body is the plaintext masked with pads the proof knows,
the digest is the body's, the hash is the plaintext's. An attestation for
`(2, [24, 29, 32], 7081)` would be minted, and it would be false: the key holder reads
`16, 20, 22`, whose hash is `16018` (`Toy.ephemeral_binding_is_necessary`).

With the first group in place this witness fails, because `2` is not `5 × 1`. No other witness
can take its place: by `key_holder_recovers_preimage`, a satisfied circuit would mean that the
key holder reads data with hash `7081`, and it reads data with hash `16018`.

### A body that masks nothing

*Removed: the body is the plaintext masked with the pads.*

The sender publishes the honest `E = 5` and the honest hash `7081`, and as body the three zeros
`0, 0, 0`, with their digest.

The remaining groups hold: `E` is `e·G`, the digest is that of `0, 0, 0`, and the hash is that of
the plaintext the sender knows. The key holder computes the pads `20, 21, 22` and subtracts them
from `0, 0, 0`. In the toy, subtraction stops at `0`, so it reads `0, 0, 0`, whose hash is `0`,
not `7081` (`Toy.masking_is_necessary`).

### A digest of something else

*Removed: the digest of the body is the public digest.*

The sender encrypts honestly inside the proof (body `27, 32, 35`) but declares as public digest
that of another body, `1, 2, 3`.

The remaining groups hold, since they speak only about the honest body. The token is named
`(5, [1, 2, 3], 7081)`. A verifier who was handed the ciphertext `(5, [1, 2, 3])` finds that name
minted. The key holder decrypts `1, 2, 3` with the pads `20, 21, 22` and reads `0, 0, 0`, whose
hash is `0`, not `7081` (`Toy.digest_binding_is_necessary`).

### A hash of something else

*Removed: the hash of the plaintext is the public hash.*

The sender encrypts honestly and publishes the honest ciphertext `(5, [27, 32, 35])`, but
declares the hash `0`.

The remaining groups hold. The token is named `(5, [27, 32, 35], 0)`. The key holder decrypts to
`7, 11, 13`, whose hash is `7081`, not the attested `0` (`Toy.hash_binding_is_necessary`).

### The four side by side

| Removed group | Published | Key holder reads | Its hash | Attested hash |
|---|---|---|---|---|
| ephemeral point is `e·G` | `E = 2`, body `24, 29, 32` | `16, 20, 22` | `16018` | `7081` |
| body is the masked plaintext | `E = 5`, body `0, 0, 0` | `0, 0, 0` | `0` | `7081` |
| digest is the body's | `E = 5`, body `1, 2, 3` | `0, 0, 0` | `0` | `7081` |
| hash is the plaintext's | `E = 5`, body `27, 32, 35` | `7, 11, 13` | `7081` | `0` |

In every row the attested hash and the hash of what the key holder reads differ. That is the
content of the sentence
[a missing constraint is a hole](../tutorial/zero-knowledge.md#a-missing-constraint-is-a-hole).

## Why the toy cannot be used for anything real

Anyone who sees the key `3` and the generator `1` gets the secret by dividing: `3 ÷ 1 = 3`.
Anyone who sees `E = 5` gets `e = 5` the same way, and the secret point `15` is just the product
of the two public numbers `5` and `3`. On a real curve these steps are the
[discrete logarithm problem](../tutorial/elliptic-curves.md#the-one-way-street) and are
infeasible. The toy shows the *logic* of the construction, which is all the Lean theorems are
about; its secrecy is nil.

## Checking the numbers with Lean

Put the following in a file `Scratch.lean` inside `lean/`:

```lean
import VerifiableEncryption
open VerifiableEncryption VerifiableEncryption.Toy

#eval key                                    -- 3
#eval ct.ephemeral                           -- 5
#eval ct.body                                -- [27, 32, 35]
#eval toy.hash plaintext                     -- 7081
#eval decrypt toy sk ct                      -- [7, 11, 13]
#eval request.name toy toyProofs             -- (5, [27, 32, 35], 7081)

-- the forged ephemeral point
#eval mask toy (toy.smul e key) 2 0 plaintext            -- [24, 29, 32]
#eval decrypt toy sk ⟨2, [24, 29, 32]⟩                    -- [16, 20, 22]
#eval toy.hash (decrypt toy sk ⟨2, [24, 29, 32]⟩)         -- 16018
```

and run, from `lean/` inside `nix develop`:

```sh
lake build
lake env lean Scratch.lean
```

Next: [The Lean model](lean-model.md).
