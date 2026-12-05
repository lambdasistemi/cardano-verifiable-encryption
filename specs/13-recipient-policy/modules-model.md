# Modules

| Module | Responsibility | Depends on |
|---|---|---|
| on-chain verifier | Groth16 verification over BLS12-381 with Plutus V3 builtins: proof and key decoding, the linear combination of public inputs, the pairing equation | Aiken standard library only |
| on-chain policy | the two branches of `policy`: canonical decoding, statement with the parameter key, the computed name, the exact entries; the pure burn | on-chain verifier |
| always-refusing spending script | locks the reference-script output for ever | nothing |
| policy evaluation | builds complete transactions with resolved inputs, evaluates the applied scripts as the ledger does with committed cost models, reports outcome and execution units | compiled policy, released proof, vectors, protocol parameters |
| key installation | `policy-id`: checks a key, applies both parameters to the compiled policy, computes the policy id | compiled policy, verification key |
| cost report | sizes, execution units, fees and deposit of the publication and mint transactions against committed parameters | policy evaluation |
| release (extended) | packages the compiled policy, the applied example policy and the cost report; `check-release` runs `policy-id` | key installation, cost report |
| reference, circuit, setup (unchanged) | as merged | as merged |

Dependency direction: the on-chain code depends on nothing in Rust; Rust reads the compiled
blueprint. Key installation and policy evaluation never call the reference. Data shapes:
`data-model.md`. Signatures: `functions-model.md`.
