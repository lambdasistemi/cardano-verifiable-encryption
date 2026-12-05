# Modules

| Module | Responsibility | Depends on | Must not depend on |
|---|---|---|---|
| production encryption (in the circuit crate, or a new crate checked like it) | sampling rules, key pair, byte packing and its checked decoding, plaintext hash, `encrypt`, `decrypt`, the hash comparison | circuit arithmetic (`assign`, `poseidon`, `words`), arkworks | the reference crate, the command line crate |
| command line (`src/main.rs` and its modules) | argument parsing, reading bounded files, operating-system randomness, private file modes, all-or-none writes, messages | production encryption, `proving` | the reference crate, for the four new commands |
| test entry point (excluded from the archive) | the same encryption with a supplied salt, ephemeral scalar and proof seed, for comparison with the vectors | production encryption | the reference crate |
| `nix/checks.nix`, `justfile`, `.github/workflows/ci.yml` | `check-encryption` as check, app, recipe and hosted job; the release legs | the archive, the vectors | — |

`proving` keeps loading keys and verifying; `encrypt-prove` reuses `verify-proof`'s loaders and the
manifest. The data and functions models list fields and signatures.
