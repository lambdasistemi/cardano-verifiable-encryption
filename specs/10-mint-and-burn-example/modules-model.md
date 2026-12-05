# Modules

| Module | Responsibility after this ticket | Depends on |
|---|---|---|
| `src/toy.rs` | the toy primitives and the toy policy, now with both redeemers, the names a transaction mints and the ledger step | nothing new |
| burn example module in `src/` (new) | the four transactions of `example burn` and their `label: value` lines | `src/toy.rs` |
| `src/example.rs` | unchanged in output; follows the policy's new redeemer argument | `src/toy.rs` |
| `src/main.rs` | dispatches `example` and `example burn`; usage names both | the two example modules |
| Lean burn evaluation file in `lean/` (new) | prints the four transactions as `VerifiableEncryption.Toy` evaluates them | `VerifiableEncryption` |
| `nix/release.nix` | builds the Lean burn evaluation like `lean-example` | |
| `nix/checks.nix` | `check-release` runs and compares `example burn`, with its refusal leg | `nix/compare-example.py` unchanged |

Data rules are in `data-model.md`; signatures in `functions-model.md`.
