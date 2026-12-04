# Plan

Class: changes behaviour (new reference arithmetic, new commands, new hosted check). Topology:
one commit owner with a persistent auditor, per slice.

## Slices, in order

1. **Reference arithmetic and test vectors.** Field, Poseidon, Jubjub, Blake2b-256 and the byte
   format in the Rust crate; the independent published answers with provenance; the checkout-only
   generator and the committed JSON corpus (honest example, byte-format cases, refusals, the four
   refutations); `check-vectors` as a flake check, a `just` recipe and a hosted job; the Lean cases
   reproduced in Rust tests; the byte-format specification page, the comparison in the Lean-model
   page and the real values in the worked example.
2. **Reference commands in the archive.** `reference encrypt`, `reference decrypt` and `format`
   on the reference of slice 1; the archive ships the corpus and the specification; `check-release`
   gains the encrypt and decrypt round trip, the malformed-ciphertext refusal and the format
   comparison; installation instructions and the tools rows.

Each slice ends as one signed behaviour commit; the second starts from the first.

## Constraints

- Builds stay offline in the Nix sandbox. A crate dependency is a recorded decision and is vendored
  through the Nix build from `Cargo.lock`; no zero-knowledge or curve crate in any case.
- The clean root of the release check holds only the unpacked archive. Fresh randomness has to work
  there and on a reader's machine; how it is obtained is a recorded decision.
- Lean files are read, never edited. Gaps the model leaves (file layouts of keys and ciphertexts,
  scalar encoding) are written in the specification page as choices the model does not state.
- Every check cited as evidence runs in a hosted job. `check-vectors` is a new job; its exact
  check-run name goes in the pull request description.
