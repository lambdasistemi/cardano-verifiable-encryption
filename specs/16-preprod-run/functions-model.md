# Functions

Only the decisions that cross a module boundary. Names are indicative; the implementer may rename
within the vocabulary of the model.

| Function | Arguments | Result | Constraints |
|---|---|---|---|
| `check-run` (command) | record directory | one line per recomputation and lookup, then pass or the first failure | no network; exit zero only when every check holds and the changed-body lookup finds nothing |
| `replay_lookup` | recorded Koios answers, key, ciphertext, plaintext hash | the verifier's lookup result | the same lookup and confirmation code `verify` uses, over a transport that serves recorded answers only and fails on any request it has no answer for |
| `run-test-network-release` (recipe) | tag; signing key path from outside | a record directory | runs the walkthrough's own commands in the clean environment |
| `recheck-release-run` (recipe) | record directory | recheck result | keyless Koios only |
