# Data

| Data | Fields | Rules |
|---|---|---|
| public inputs | policy key, ephemeral point, body digest, plaintext hash | the six field words of `ByteFormat.publicInputs`, in that order; points are affine `(x, y)` |
| private witness | ephemeral scalar, five plaintext fields | `1 ≤ e < s`; each field a canonical word |
| body | five field words | allocated explicitly in the diagnostic synthesis |
| named group | ephemeral binding, masking, digest binding, hash binding | each holds a set of constraints that can be evaluated on its own |
| refutation row | Lean theorem, private witness, body the prover used, claimed public inputs | taken from `vectors/corpus.json` `refutations`; exactly one named group fails |
| setup settings | public test seed, generator, randomness algorithm, curve, supported degree, serialization, phase 2 label | committed; the seed is published and protects nothing |
| key manifest | phase 1 checksum, constraint-system identity, proving key path and checksum, verification key path and checksum, notice | committed; the archive carries the keys at its paths |
| example proof | proof bytes, public inputs | published for Aiken tests; verifies under the manifest's verification key |
| measurement | quantity, value, command, machine, revision, input size | recorded only after the command ran |
