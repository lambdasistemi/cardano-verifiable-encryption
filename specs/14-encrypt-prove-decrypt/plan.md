# Plan

Class: changes behaviour (new released commands, new hosted check). One commit owner per slice,
with a persistent auditor answering at each checkpoint.

## Slices, in order

Each slice ends on one signed behaviour commit with every hosted check green; the next starts from
it.

1. **Keys and the plaintext hash.** The production encryption module outside the reach of the
   reference; system sampling of the secret key and the salt; `keygen` and `prepare-hash` with the
   salt record, private file modes and all-or-none writes; unit tests against the shared vectors'
   public key and plaintext hash.
2. **Encryption with proof, checked decryption and `check-encryption`.** `encrypt-prove` with the
   manifest check, the hash comparison before any output and three all-or-none files; `decrypt` with
   E checked before multiplication, hash, length and padding checked before writing; the test entry
   point with fixed values excluded from the archive; `check-encryption` as a flake check, app,
   `just` recipe and hosted job; the policy evaluation of an `encrypt-prove` proof where the tooling
   takes one.
3. **The release flow, its refusals and the documentation.** `check-release` runs the five commands
   from the archive with fresh randomness and compares the recovered file with the input; the
   wrong-key, wrong-hash, raw-salt and raw-scalar refusals by exit status and absent output; the
   secrets-stay-private checks on public files and output; every page the issue names.

Documentation for the commands a slice adds may travel in that slice; slice 3 completes it.

## Constraints

- Lean files are read, never edited.
- The released encryption path depends on the circuit's arithmetic, never on the reference crate.
  The reference stays independent of everything.
- Builds stay offline in the Nix sandbox; every crate stays pinned in `Cargo.lock`.
- Every check cited as evidence runs in a hosted job; a check runs in exactly one hosted job.
- The new hosted job's check-run name goes in the pull request description.
