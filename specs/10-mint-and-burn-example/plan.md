# Plan

Class: behaviour change (the released program gains a command). One slice.

## Strategy

The Rust toy module gains the burn redeemer, `mintedNames` and the ledger step. A new example
module, beside the small-number one, runs the four transactions and prints their lines. `main`
dispatches `example burn` to it.

Lean evaluates the same four transactions in a second evaluation file beside
`lean/ExampleOutput.lean`, built the same way as `lean-example`. `check-release` runs `example burn`
from the unpacked archive in the clean root, compares it with that evaluation, and keeps one more
refusal leg: the program's output with `N` removed from `burn, mint history` is refused, naming
that value.

The executable that erases the mint on burn is built once, in a disposable copy, and recorded for
the pull request; it is not committed.

## Constraints

- No file under `lean/VerifiableEncryption/` and no `lean/VerifiableEncryption.lean` changes. The
  checks `lean`, `worked-example`, `docs-presentation` and `census` keep passing.
- Every new package, check or app is run by a workflow step (the census requires it), including
  the build-gate list in `.github/workflows/ci.yml`.
- `check-published` builds the release check of the tag's revision, so it covers `example burn`
  with no change of its own.
- Rust unit tests, clippy with warnings as errors, rustfmt and the crate isolation check pass.
