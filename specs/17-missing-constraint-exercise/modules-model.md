# Modules

| Module | Responsibility | Depends on | Must not depend on |
|---|---|---|---|
| `exercises/missing-constraint` (crate `missing-constraint-exercise`, one program) | the complete and the weakened circuit for `x·x = y`, setup from a fixed seed, the three runs, their printed report and exit status | `ark-groth16`, `ark-bls12-381`, `ark-relations`, `ark-ff`, `ark-snark`, `ark-std` at the circuit's pinned versions | every crate of this workspace |
| `nix/checks.nix` | the script `missing-constraint-exercise` (flake check and app); the new directory in the Rust check source; the crate in the isolation check | the crate, the tutorial page | — |
| `.github/workflows/ci.yml` | the build gate builds the check; the job "Missing constraint exercise" runs the app | the flake | — |
| `docs/tutorial/zero-knowledge.md` | the section with the command, the source location and the expected output; the link from "A missing constraint is a hole" | the crate's output and source | — |

Data and signatures: see `data-model.md` and `functions-model.md`.
