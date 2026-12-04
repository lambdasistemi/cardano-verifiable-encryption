# Hash functions

This page is for a reader who has used a hash function (to compare files, to store passwords)
without asking what exactly it promises. After it, it is clear what a verifier learns from a
published hash, why the plaintext starts with a salt, why this project uses two different
hash functions in two different places, and how one hash can stand for a whole list of keys.

!!! note "Skip this page if you already know…"
    …preimage resistance and collision resistance, why a low-entropy input needs a salt, why
    circuits use Poseidon while blockchains use Blake2b or SHA-256, and how a Merkle tree
    commits to a list with one root. Next:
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
- the hash absorbs the byte length, the salt and the three data slots, in that order;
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
small power. The exact permutation and its uses are given below: three for a fixed key, and
two more for the tree of keys of a checkpoint.

## Which hash is used where

The design follows one rule: **whatever the proof must compute uses Poseidon; whatever only the
chain must compute uses Blake2b-256.**

| What is hashed | Function | Computed by | Why this function |
|---|---|---|---|
| the pads, from the secret point, the ephemeral point and the position | Poseidon | the sender, the proof, the key holder | the proof must recompute every pad |
| the **body digest**, from the body | Poseidon | the sender, the proof, the verifier | the proof must show that the body it speaks about has this digest |
| the **plaintext hash** `h`, from the byte length, salt and padded data slots | Poseidon | the sender, the proof, the key holder | the proof must show the plaintext has this hash |
| the **token's name** for a fixed key, from ephemeral point, body digest and `h` | Blake2b-256 | the minting policy, the verifier | only the chain computes it; the proof never needs it |
| the **token's name** for a checkpoint, from checkpoint identity, position, ephemeral point, body digest and `h`, in this order | Blake2b-256, over [168 bytes](../project/key-checkpoints.md#the-bytes) | the attestation policy, the verifier | the same; the two extra inputs say which checkpoint was spent, and at which position |
| the **checkpoint identity**, from the reference of the output that onboarding consumed | Blake2b-256 | the checkpoint script, the tools | a script computes it, and the proof never needs it |
| the leaves and parents of the **tree of one-time keys**, up to the root in a checkpoint | Poseidon | the key holder, the sender, the proof | the proof must recompute one path of the tree: [Committing to many values with one hash](#committing-to-many-values-with-one-hash) |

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

The diagram shows the name for a fixed key. A token minted through a
[checkpoint](../project/construction.md#the-name) has five inputs in its name:

```mermaid
flowchart LR
  identity["Checkpoint identity"] -- "first" --> name["Token's name<br/>for a checkpoint"]
  position["Position"] -- "second" --> name
  point["Ephemeral point E"] -- "third" --> name
  digest["Body digest"] -- "fourth" --> name
  hash["Plaintext hash h"] -- "fifth" --> name
```

Leave the checkpoint identity or the position out of the name, and a mint of one checkpoint or
position passes for another. The Lean model has both cases:
[A matching mint identifies its checkpoint](../project/lean-model.md#a-matching-mint-identifies-its-checkpoint).

Neither the cost of Poseidon inside this project's circuit nor the cost of the check on chain has
been measured in this repository.

## Committing to many values with one hash

A [checkpoint](../project/key-checkpoints.md) has to promise a whole list of public keys, one
for each position, and it has room for one short value. A hash of the whole list would do as a
promise, but showing that one key belongs to the list would mean showing the whole list. A
**Merkle tree** gives a promise of the same size that can be opened one key at a time.

Build it from the bottom. Each value of the list becomes a **leaf**. Two neighbouring leaves
are hashed together into a **parent**, two neighbouring parents into a parent of their own, and
so on until one hash is left: the **root**. The root is the commitment.

The example below uses a made-up rule that is easy to follow by hand: a parent is ten times its
left child plus its right child. The four leaves are `3`, `1`, `4` and `5`, at the positions
`0` to `3`.

```mermaid
---
config:
  flowchart:
    nodeSpacing: 16
---
flowchart TB
  root["Root 355<br/>10 × 31 + 45"]
  left["Parent 31<br/>10 × 3 + 1"]
  right["Parent 45<br/>10 × 4 + 5"]
  l0["Leaf 3<br/>position 0"]
  l1["Leaf 1<br/>position 1"]
  l2["Leaf 4<br/>position 2"]
  l3["Leaf 5<br/>position 3"]

  root -- "left" --> left
  root -- "right" --> right
  left -- "left" --> l0
  left -- "right" --> l1
  right -- "left" --> l2
  right -- "right" --> l3
```

The diagram reads from the root down. The two parents are `10 × 3 + 1 = 31` and
`10 × 4 + 5 = 45`, and the root is `10 × 31 + 45 = 355`. Left and right matter: the rule
treats its two inputs differently, so swapping two children changes the parent.

To show that the leaf at position `2` is `4`, hand over the leaf and its **path**: the
**siblings** met on the way up, in order. Here they are `5`, the leaf beside it, and `31`, the
parent beside its parent. Whoever knows the root rebuilds the way up, and the position says at
each step on which side the value stands. Position `2` is `10` in binary. Read the digits from
the right: `0` means left, `1` means right.

| Step | Digit of the position | Computation | Result |
|---|---|---|---|
| leaf with its sibling `5` | `0`: the leaf is on the left | `10 × 4 + 5` | `45` |
| that parent with its sibling `31` | `1`: it is on the right | `10 × 31 + 45` | `355`, the root |

The same path does not open anything else:

| Claim | Computation | Result |
|---|---|---|
| the leaf `4` is at position `3` | `10 × 5 + 4 = 54`, then `10 × 31 + 54` | `364`, not the root |
| the leaf at position `2` is `7` | `10 × 7 + 5 = 75`, then `10 × 31 + 75` | `385`, not the root |

A path has one sibling for each level, so it grows with the depth of the tree and not with the
number of leaves: a tree with about a million leaves has paths of twenty siblings.

The made-up rule is easy to fool: the children `30` and `55` give the root `355` as well. A real
tree uses a collision-resistant hash, and then a root binds every position to one leaf, because
a second leaf with a valid path would be a collision. The Lean model takes exactly that as a
premise: [Binding](../project/premises.md#binding).

In this project the leaves are the one-time public keys of a checkpoint, the root is in the
checkpoint, and the position is the leaf offset. A sender proves, inside the
[zero-knowledge proof](zero-knowledge.md), that the key it encrypted to has a path to that root
at that offset. The tree therefore uses Poseidon. A leaf and a parent are hashed with different
inputs, so that neither can pass for the other:
[The tree of keys](../project/key-checkpoints.md#the-tree-of-keys). The
[worked example](../project/worked-example.md#the-toy-checkpoint) uses a toy commitment that
does not hash at all: its path is the list of the other keys.

## Poseidon inputs and parameters

A key holder and a verifier must obtain the same field word from the same inputs.
The first field identifies the use. Each frame has a fixed length and contains whole
field elements. Pad positions start at zero.

| Use | Complete input, in absorption order |
|---|---|
| Pad for position `i` | `[1, y(e·pk), y(E), i]`, where `0 ≤ i < 5`; the holder uses `y(sk·E)` |
| Body digest | `[2, b1, b2, b3, b4, b5]`, the five masked fields in transmission order |
| Plaintext hash | `[3, byte length, salt, d1, d2, d3]`, including all three padded slots |

The checkpoint layer adds two frames, with the tags `4` and `5`, for a leaf and a parent of the
tree of keys. They are a design choice that the Lean model does not execute yet:
[The tree of keys](../project/key-checkpoints.md#the-tree-of-keys).

Start each hash with three zero field elements. For each successive pair `(a, b)`,
add `a` to lane 0 and `b` to lane 1, keep lane 2, then apply the permutation.
After the final permutation return lane 0. Each permitted frame fills a whole number
of pairs. There is no final delimiter, implicit zero, byte conversion or extra
permutation. Check length and field range before absorption. A truncated body and
a body with an appended zero field both fail. The tags distinguish the digest of five
ciphertext fields from the hash of five plaintext fields even when their values coincide.

```mermaid
flowchart LR
  start["State (0, 0, 0)"] --> add["Add next two inputs<br/>to lanes 0 and 1"]
  add --> perm["Permute all three lanes"]
  perm -->|another pair| add
  perm -->|last pair| result["Return lane 0"]
```

| Permutation parameter | Value and derivation |
|---|---|
| Field | BLS12-381 scalar prime `0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001` |
| Width, rate, capacity | Three field elements, two input lanes and one capacity lane |
| Exponent | 5, the power map in the original Poseidon width-three instance |
| Rounds | 4 full, 57 partial, 4 full, as in the paper's width-three parameter set |
| Round constants | 195 field elements, three per round in lane order, generated by the Grain shift register |
| Mixing matrix | Three rows of three field elements, multiplying the state as a column vector |

In every round add its three constants, raise each lane to the fifth power in a full round
or just lane 0 in a partial round, then multiply by the matrix. All operations use the
field above. The permutation and round counts come from the authors' original
[Poseidon paper, Table 2](https://www.usenix.org/system/files/sec21summer_grassi.pdf)
and [reference permutation](https://extgit.isec.tugraz.at/krypto/hadeshash/-/blob/208b5a164c6a252b137997694d90931b2bb851c5/code/poseidonperm_x5_255_3.sage).

To regenerate the round constants and mixing matrix in `Poseidon.lean`, run the authors'
script with the prime-field selector, power-map
selector, field bit length, width, full rounds, partial rounds and modulus in that order.
It rejection-samples round constants below the modulus, then draws the coordinates for
the matrix entries `1/(x[i] + y[j])` from the continuing stream.
[Parameter generator at the same revision](https://extgit.isec.tugraz.at/krypto/hadeshash/-/blob/208b5a164c6a252b137997694d90931b2bb851c5/code/generate_parameters_grain.sage).

```sh
sage generate_parameters_grain.sage 1 0 255 3 8 57 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001
```

The complete round constants, matrix and checked copies of all four vectors below are in
[the executable Lean permutation](https://github.com/lambdasistemi/cardano-verifiable-encryption/blob/main/lean/VerifiableEncryption/Poseidon.lean).
From the repository root, run `nix build -L .#checks.x86_64-linux.lean` to run its checks for
the reference permutation and the pad, body and plaintext frames.

The reference permutation on the column `[0, 1, 2]` yields the following three
words. This checks lane order, partial rounds and matrix orientation.
[Authors' permutation vectors](https://extgit.isec.tugraz.at/krypto/hadeshash/-/blob/208b5a164c6a252b137997694d90931b2bb851c5/code/test_vectors.txt).

```text
28ce19420fc246a05553ad1e8c98f5c9d67166be2c18e9e4cb4b4e317dd2a78a
51f3e312c95343a896cfd8945ea82ba956c1118ce9b9859b6ea56637b4b1ddc4
3b2b69139b235626a0bfb56c9527ae66a7bf486ad8c11c14d1da0c69bbe0f79a
```

The format's three distinct frames give these check values. The last row hashes the
message `41 00` with salt 7.

| Input fields | Output field in hexadecimal |
|---|---|
| `[1, 6, 7, 4]` | `256cd44d65ced9b9a5ea9e1a792f8dea7cb8f008fc2d99793994b1833a2c43bd` |
| `[2, 1, 2, 3, 4, 5]` | `03d14e458c653a560d2cb75bcb355619129d6092d664e603873952446d309336` |
| `[3, 2, 7, 65 × 256³⁰, 0, 0]` | `0029bd9db1681eb36010de5c9c4c27b1c7a0ac97dc7a31d139eda42a66508861` |

## What to keep

- A hash pins down one input (collision resistance) without revealing it (preimage resistance),
  provided the input is hard to guess.
- The salt makes the plaintext hard to guess.
- Poseidon inside the proof, Blake2b-256 on chain.
- A Merkle root commits to a list. A leaf, its position and the siblings on its way up rebuild
  the root, and nothing else does.

Next: [Zero-knowledge proofs](zero-knowledge.md), the page the design depends on most.
