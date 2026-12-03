# Hash functions

This page is for a reader who has used a hash function (to compare files, to store passwords)
without asking what exactly it promises. After it, it is clear what a verifier learns from a
published hash, why the plaintext starts with a salt, and why this project uses two different
hash functions in two different places.

!!! note "Skip this page if you already know…"
    …preimage resistance and collision resistance, why a low-entropy input needs a salt, and why
    circuits use Poseidon while blockchains use Blake2b or SHA-256. Next:
    [Zero-knowledge proofs](zero-knowledge.md).

## The story

A verifier holds a hash `h` and a ciphertext. It will never see the plaintext. For "this
ciphertext contains the data with hash `h`" to mean anything, `h` must pin down one piece of data,
and it must do so without giving the data away. Those are two separate promises of a hash
function.

## What a hash function promises

A hash function turns an input of any length into a short output of fixed length, always the
same output for the same input. A cryptographic hash function adds:

| Promise | Meaning | What it gives this project |
|---|---|---|
| **Preimage resistance** | given an output, finding *any* input that hashes to it is infeasible | publishing `h` does not hand out the plaintext |
| **Collision resistance** | finding *two different inputs* with the same output is infeasible | `h` stands for one plaintext; a token's name stands for one ciphertext and one hash |

Collisions must exist, since there are more possible inputs than outputs. The promise is that
nobody can find one. For an output of 256 bits, the best generic search needs on the order of
`2^128` attempts.

The Lean model states collision resistance in an idealised way: it assumes that the digest of the
body and the token's name are *injective*, meaning two different inputs never share an output
(`digest_injective`, `name_injective`). No real hash function is injective. The idealisation says
"nobody will ever exhibit two inputs with the same output", and
[Premises and limits](../project/premises.md) lists it as such.

## Guessing when there are few possibilities

Preimage resistance protects inputs that are hard to guess. It does nothing for inputs that are
easy to guess: the function is public, so anyone can hash every candidate and compare.

Suppose the data is a date of birth. There are fewer than 50,000 dates in a human lifetime. An
attacker hashes them all in a fraction of a second and finds the one whose hash is `h`.

```mermaid
flowchart TB
  h["Published hash h"]
  guess["Attacker picks the next<br/>plausible plaintext"]
  compute["Attacker hashes it"]
  compare{"Equal to h?"}
  found["Plaintext found"]
  salted["A salt adds one random<br/>field element to guess"]

  h -- "target" --> compare
  guess -- "candidate" --> compute
  compute -- "candidate's hash" --> compare
  compare -- "no: try the next" --> guess
  compare -- "yes" --> found
  salted -. "too many<br/>candidates" .-> guess
```

The defence is the **salt**: a random field element placed in front of the data and hashed with
it. The attacker would have to guess the salt as well, and there are about `2^255` possible salts.
In this project:

- the salt is the first element of the plaintext, so it is encrypted along with the data;
- the hash covers the whole plaintext: the salt, the byte length and the data;
- the key holder obtains the salt by decrypting and can recompute `h`;
- to show the data to a third party later, one hands over the data *and* the salt, and the third
  party recomputes `h`.

## Two families of hash functions

Hash functions fall into two families by what they are made of, and each is cheap in one place
and very expensive in the other.

| | Blake2b, SHA-256 | Poseidon |
|---|---|---|
| Built from | operations on bits and bytes: shifts, rotations, exclusive-or | additions and multiplications of [field elements](fields.md) |
| On an ordinary processor, and in a Cardano script | cheap: Cardano offers both as built-in functions | no built-in function; it would have to be computed step by step with number arithmetic |
| Inside a zero-knowledge proof | very expensive: every single bit becomes its own variable; published circuits need tens of thousands of constraints per 64 bytes hashed | cheap: it uses the proof's native arithmetic directly |

The reason for the difference is how zero-knowledge proofs count cost, explained on the
[next page](zero-knowledge.md#what-is-free-and-what-costs): inside a proof, a field multiplication
is the unit of cost, and a bit operation has to be assembled from several of them, bit by bit.

Poseidon was designed for this setting. It keeps a small state of field elements, mixes in the
input, and repeatedly applies a round made of additions, a fixed linear mix, and raising to a
small power. Its parameters for this project (state size, number of rounds) will be fixed with
the circuit, which does not exist yet.

## Which hash is used where

The design follows one rule: **whatever the proof must compute uses Poseidon; whatever only the
chain must compute uses Blake2b-256.**

| What is hashed | Function | Computed by | Why this function |
|---|---|---|---|
| the pads, from the secret point, the ephemeral point and the position | Poseidon | the sender, the proof, the key holder | the proof must recompute every pad |
| the **body digest**, from the body | Poseidon | the sender, the proof, the verifier | the proof must show that the body it speaks about has this digest |
| the **plaintext hash** `h`, from the whole plaintext: salt, byte length and data | Poseidon | the sender, the proof, the key holder | the proof must show the plaintext has this hash |
| the **token's name**, from ephemeral point, body digest and `h` | Blake2b-256 | the minting policy, the verifier | only the chain computes it; the proof never needs it |

```mermaid
flowchart TB
  secret["Secret point<br/>and position"]
  point["Ephemeral point E"]
  pads["Pads"]
  plain["Plaintext<br/>salt, byte length, data"]
  body["Body"]
  digest["Body digest"]
  hash["Plaintext hash h"]
  name["Token's name"]

  secret -- "Poseidon" --> pads
  point -- "Poseidon" --> pads
  pads -- "added" --> body
  plain -- "added" --> body
  body -- "Poseidon" --> digest
  plain -- "Poseidon" --> hash
  point -- "Blake2b-256" --> name
  digest -- "Blake2b-256" --> name
  hash -- "Blake2b-256" --> name
```

The token's name has one more reason to be a Blake2b-256 hash: a token name on Cardano is
[at most 32 bytes](cardano.md#tokens-and-their-names), and Blake2b-256 outputs exactly 32 bytes.
The ephemeral point, the digest and the hash together are longer than that, so they are hashed
down to one name.

Neither the cost of Poseidon inside this project's circuit nor the cost of the check on chain has
been measured in this repository.

## What to keep

- A hash pins down one input (collision resistance) without revealing it (preimage resistance),
  provided the input is hard to guess.
- The salt makes the plaintext hard to guess.
- Poseidon inside the proof, Blake2b-256 on chain.

Next: [Zero-knowledge proofs](zero-knowledge.md), the page the design depends on most.
