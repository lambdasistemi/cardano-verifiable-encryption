# Modules

| Module | Responsibility | Depends on | Must not depend on |
|---|---|---|---|
| chain transactions (a crate, or modules of the command crate checked like one) | building the publication, mint, spend and burn transactions; execution units from `uplc`; fee, collateral and change; signing on test networks; submission | the compiled policy and always-refusing script, the circuit crate for the name and digest, Pallas, `uplc` | the reference crate, any history source |
| history (one interface, two sources) | the mint lookup with its distinct results, the confirmation rule, ancestry after rollback | the interface only, for the verifier | — |
| local history index | following the node from genesis, applying rollbacks, answering the history interface; stoppable, so the source can fail | the node's local protocols | the verifier's decision logic |
| Koios source | queries to public keyless Koios and the mapping of its responses to the history interface | an HTTP client pinned in `Cargo.lock` | the verifier's decision logic |
| command line (`src/main.rs` and its modules) | `publish-policy`, `mint`, `verify`: arguments, file reading, the summary before signing, results and exit statuses | chain transactions, history, production encryption | the reference crate |
| `nix/`, `justfile`, `.github/workflows/ci.yml` | the packaged node and genesis, `check-mint-tools` as app, recipe and hosted job; the archive's added tools; `just check-release` running the live test | the archive | — |

`policy-id` keeps applying the policy; `publish-policy`, `mint` and `verify` reuse it rather than a
second derivation. The cost report keeps its synthetic evaluation; the builder shares its fee and
evaluation code where both compute the same quantity. The data and functions models list fields and
signatures.
