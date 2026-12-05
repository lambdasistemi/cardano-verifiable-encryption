# Data

| Shape | Fields | Validation |
|---|---|---|
| recipient key (policy parameter) | x, y as canonical field elements | checked once at installation: canonical, on curve, not the identity, in the prime-order subgroup (`decodePoint`) |
| verification key (policy parameter) | alpha in G1; beta, gamma, delta in G2; seven G1 points for the constant and six public inputs | compressed points that decode; the same key as `keys/verification-key.bin` |
| attestation redeemer | E x, E y, body digest, plaintext hash (32 bytes each, big-endian), proof (A in G1, B in G2, C in G1, compressed) | each word below the modulus before reduction; points decode |
| burn redeemer | none | entries not empty, all negative |
| token name | 32 bytes | Blake2b-256 of `namePreimage`: the four words in that order |
| public inputs | six field elements | `publicInputs` order: key x, key y, E x, E y, digest, hash |
| reference-script output | always-refusing script address, ada deposit, the applied policy as reference script | deposit at least the ledger minimum for that output under the committed parameters |
| protocol parameters | the preprod epoch, cost models, size and execution limits, fee coefficients, ada per UTxO byte | committed file; the epoch named in the report |
| cost report | script size; publication and mint transaction sizes, execution units, fees; deposit; inputs, revisions, key checksum, command | every figure below its limit in the committed parameters |

Lean names stay the domain names: `MintRequest`, `Redeemer` with `attest` and `burn`, `statement`,
`name`, entries.
