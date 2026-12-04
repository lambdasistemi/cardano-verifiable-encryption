# Plan

Class: changes behaviour (on-chain code, a new command, new hosted checks). One commit owner, with
a persistent auditor answering at each checkpoint.

## Slices, in order

Each slice ends on one signed behaviour commit with every hosted check green; the next starts
from it.

1. **Groth16 verifier in Aiken.** The Aiken project built by Nix (pinned compiler, offline); a
   Groth16 verifier written in the repository over the Plutus V3 pairing builtins; the released
   verification key and example proof converted from the archive's files by a Nix build, never
   copied by hand; the verifier accepts the example proof and refuses it with each one of the six
   public inputs changed; arkworks used only to cross-check the converted vectors. A flake check, a
   `just` recipe and a hosted job run it.
2. **Policy and `check-policy`.** The Plutus V3 policy parameterized by key and verification key,
   both branches of `policy`; the compiled, applied script evaluated inside complete transactions
   with resolved inputs and committed preprod cost models; every accepted and refused case of the
   specification, including the other-key case that keeps proof and name.
3. **`policy-id` and the release.** The command, its point refusals, the applied script and policy
   id; the packaged policy in the archive; `check-release` runs the command from the archive,
   compares with the packaged policy and shows the three refusals.
4. **Reference script, cost report and documentation.** The always-refusing spending script, the
   publication and mint transactions, the deposit; the cost report as a Nix build in the archive;
   committed preprod protocol parameters named by epoch; a check that the pages state the measured
   figures; every page the issue names.

Documentation a slice changes travels in that slice's commit; slice 4 completes the rest.

## Constraints

- Builds stay offline in the Nix sandbox; the Aiken compiler and every Rust crate are pinned.
- The policy depends on no third-party Groth16 or pairing library; the Aiken standard library is
  allowed.
- The verifier accepts what `verify-proof` accepts; the public inputs, their order and encoding come
  from `publicInputs`, never re-derived.
- Gate on the compiled script bytes: a change to a shared library changes them.
- The reference keeps no dependency on the circuit or the policy; existing build boundaries stay.
- Lean files are read, never edited.
- No network submission. Fetching public preprod protocol parameters once, to commit them, is
  allowed; no build reads the network.
- Every check cited as evidence runs in a hosted job; each new job's check-run name goes in the pull
  request description.
