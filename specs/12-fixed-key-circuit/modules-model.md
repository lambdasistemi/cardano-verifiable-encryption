# Modules

| Module | Responsibility | Depends on |
|---|---|---|
| circuit | the constraint system of `Circuit` over the BLS12-381 scalar field: Jubjub fixed-base and variable-base multiplication, the scalar range and identity refusals, Poseidon with its own constants, masking, digest and hash frames; four named groups; the released synthesis and a diagnostic synthesis of the same gadgets | pinned arkworks only |
| witness assignment | from the bytes of a key, a scalar and five plaintext fields to the private witness and the four public inputs | circuit |
| setup | phase 1 from the test seed, phase 2 for the released constraint system, transcript checks, key files and their manifest | circuit (constraint system), pinned setup tooling |
| proving and verifying | Groth16 proof of the honest example, verification against public inputs, the development-keys notice | circuit, setup outputs |
| command line | adds `prove-example` and `verify-proof` | proving and verifying |
| reference (unchanged) | the independent arithmetic of the earlier ticket | nothing |
| test vectors (unchanged) | the committed corpus, the oracle every circuit comparison reads | reference |

Dependency direction: the reference and the circuit never depend on each other. A test that
compares the circuit with the corpus reads `vectors/corpus.json`; it does not call the reference.
The command line depends on both. The toy example stays as it is.

Data shapes: `data-model.md`. Signatures: `functions-model.md`.
