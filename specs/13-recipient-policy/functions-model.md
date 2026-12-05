# Functions

Only new or changed signatures; names are descriptive, final names are the implementer's.

| Function | Arguments | Result | Constraint or effect |
|---|---|---|---|
| verify groth16 | verification key, public inputs, proof | accepted or refused | Plutus V3 builtins only |
| policy | recipient key, verification key, redeemer, script context | accepted or refused | the attest and burn branches of Lean `policy` |
| token name | E, body digest, plaintext hash | 32-byte name | `namePreimage` then Blake2b-256 |
| decode field word | 32 bytes | field element or refusal | refused at or above the modulus |
| install key | key bytes, compiled policy, verification key | applied script, policy id | refuses identity, small-order, off-curve, noncanonical |
| evaluate mint | applied script, transaction, resolved inputs, protocol parameters | outcome, execution units | the ledger's evaluation of a complete transaction |
| report costs | applied script, publication and mint transactions, protocol parameters | cost report | reproducible; every figure checked against its limit |
