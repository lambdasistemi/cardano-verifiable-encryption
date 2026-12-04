# Modules

| Module | Responsibility | Depends on |
|---|---|---|
| field arithmetic | the BLS12-381 scalar field: canonical values, addition, subtraction, multiplication, inverse, power | nothing |
| Poseidon | the width-three permutation with the constants of `Poseidon.lean`, and the sponge | field arithmetic |
| Jubjub | affine and projective points, the curve, subgroup and identity checks, scalar multiplication by an integer | field arithmetic |
| Blake2b-256 | the hash of the name preimage | nothing |
| byte format | encode, checked decode, field words, body, point, frames, name preimage | field arithmetic, Jubjub |
| reference encryption | encrypt, decrypt, pads, digest, plaintext hash, name, the circuit equations evaluated | all of the above |
| test vectors | corpus types, serialisation, generation from fixed test inputs, comparison | reference encryption |
| command line | `example`, `reference encrypt`, `reference decrypt`, `format` | reference encryption, byte format |

The generator and the fixed test inputs belong to a target that is not part of the released
executable. The toy example of the earlier release stays as it is and is not shared with the
reference.

Data shapes: `data-model.md`. Signatures: `functions-model.md`.
