# Plan

Class: changes behaviour (a new circuit, a setup, two commands, a new hosted check). One commit
owner, with a persistent auditor answering at each checkpoint.

## Slices, in order

Each slice ends on one signed behaviour commit with every hosted check green; the next starts
from it.

1. **Circuit and constraint tests.** Pinned arkworks over BLS12-381 with offline, vendored builds in
   every Rust check; the circuit with its four named groups and the requirements beyond the
   relation; the honest assignment compared with the corpus; the four rows at the diagnostic and the
   released constraint level; the build-enforced independence of reference and circuit; the
   constraint count printed by a check.
2. **Setup and keys.** Phase 1 from the documented test seed and phase 2 for the released
   constraint system, built by Nix; committed inputs, settings, transcript checks and checksums;
   the key manifest; `just check-circuit` as a flake check, a `just` recipe and a hosted job that
   rebuilds both phases and compares with the manifest; the honest proof verifies and each row's
   false public inputs are refused by the released verifier.
3. **Proof, verifier and release commands.** `prove-example` and `verify-proof`; keys, manifest,
   example proof and its inputs in the archive; the notice in the archive, the prerelease notes and
   both commands; the packaging test that strips the notice; the mainnet refusal as decided;
   `check-release` runs both commands from the archive with the honest and the four false inputs.
4. **Measurements and documentation.** Constraint count and proving time measured with command,
   machine, revision and input size; every page the issue names.

Documentation that a slice changes travels in that slice's commit; slice 4 completes the rest.

## Constraints

- Builds stay offline in the Nix sandbox. arkworks crates are pinned to exact versions in
  `Cargo.toml` and `Cargo.lock` and vendored through Nix for every check that runs cargo.
- The reference keeps no dependency: it uses no arkworks crate and no circuit code. The circuit
  uses no reference code. Both are enforced by the build.
- Lean files are read, never edited, unless the maintainer's answer on the byte layout needs a
  Lean change first.
- The clean root of the release check holds only the unpacked archive.
- Every check cited as evidence runs in a hosted job. `check-circuit` is a new hosted job; its
  exact check-run name goes in the pull request description.
- The setup tooling is a recorded decision with the alternatives rejected and why (constitution,
  principle 8): established ceremony tooling packaged in Nix, or a project-owned setup program built
  by Nix. Whichever is chosen, phase 2 visibly consumes the checksummed phase 1 output.
