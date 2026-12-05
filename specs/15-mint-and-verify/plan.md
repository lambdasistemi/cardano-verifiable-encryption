# Plan

Class: changes behaviour (new released commands, a new hosted job running a local network). One
commit owner per slice, with a persistent auditor answering at each checkpoint.

## Slices, in order

Each slice ends on one signed behaviour commit, pushed only after its checkpoints are approved, with
every hosted check green; the next starts from it.

1. **Local network, history index and the confirmation convention.** A Nix-packaged local network
   (node and genesis reused from what this machine already runs where it fits), each run in its own
   short temporary directory, block production under the test's control. A history index that
   follows the node from genesis and applies rollbacks. The confirmation rule as a pure function
   with its boundary table. `check-mint-tools` as an app, a `just` recipe and a new hosted job,
   exercising the network, the index from genesis, a controlled rollback and the stopped source.
2. **`publish-policy` and `mint`.** The Pallas transaction builder, or the recorded capability
   failure and the packaged `cardano-cli` fallback; `uplc` execution units; reading funding and
   protocol parameters; unsigned output, test-network-only signing, submission; the reference
   output checks. The live test publishes, mints with an `encrypt-prove` proof and sees the node
   accept it.
3. **`verify`.** Name and policy id derivation, the local index source and the Koios source with
   pinned response examples; on preprod the Koios source also serves the funding, protocol
   parameters and reference output that `publish-policy` and `mint` read, its network checked
   against its genesis; distinct results, inspection of the found mint, the confirmation
   boundary, rollback and unavailable source in the live test, spend and burn in separate
   transactions, supply back to zero.
4. **Release legs, refusals and documentation.** The live test runs the commands from the unpacked
   archive, and `just check-release` runs it; the download carries every needed tool; the refusals;
   every page the issue names.

Documentation for the commands a slice adds may travel in that slice; slice 4 completes it.

## Constraints

- Lean files are read, never edited.
- The released commands depend on the production and circuit crates, never on the reference crate.
- Builds stay offline in the Nix sandbox; every crate stays pinned in `Cargo.lock`, every tool
  pinned in `flake.lock`.
- The live test needs a running node, so it is an app run by a hosted job, not a flake check. Every
  other new check is a flake check run by an existing hosted job.
- No fixed temporary path: parallel runs must not share a node.
- No timing-dependent assertion: the pending and confirmed observations come from controlled block
  production, not from waiting a guessed time.
- Every check cited as evidence runs in a hosted job; a check runs in exactly one hosted job.
- The new hosted job's check-run name goes in the pull request description.
- The archive stays byte-reproducible (`nix build --rebuild .#release`).
