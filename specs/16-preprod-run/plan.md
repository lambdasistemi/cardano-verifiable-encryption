# Plan

Class: changes behaviour (a new released command, a record the release carries, a new hosted job
and a new release leg). One commit owner per slice, with a persistent auditor answering at each
checkpoint.

## Decisions

- **The run uses `v0.1.0-pre.7`.** It is the latest tag with the mint tools. The record must exist
  before the release that carries it, so the run cannot use the release this work produces.
- **Submission goes through Koios's public submit endpoint.** The archive of `v0.1.0-pre.7` signs
  transactions but submits only through a node. The walkthrough sends the signed transaction's bytes
  to the preprod Koios submit endpoint with a program it lists. Rejected: a new `submit` command. It
  would not exist in the tag that runs, and a node is not something a first-time user has.
- **The live runner is a tool, not a hosted check.** It needs a funded key and spends test ada. Its
  product, the record, is what the hosted replay checks. Nothing declares an app or check only to
  satisfy the workflow census.
- **The live recheck is not a required hosted check.** It reads the network. It runs from `just` and
  its receipts go in the pull request.

## Slices, in order

Each slice ends on one signed behaviour commit, pushed only after its checkpoints are approved, with
every hosted check green; the next starts from it.

1. **Walkthrough, runner and record writer.** The walkthrough as one source shipped on the site and
   in the archive; `just run-test-network-release TAG` with the clean environment, the outside key
   path and the record writer; the check that a record holds no secret. No funds needed: the runner
   is exercised up to the first transaction and its record writer on test data.
2. **The run on preprod, its record and the offline replay.** One live run with `v0.1.0-pre.7`, its
   record committed; `verifiable-encryption check-run`; `just check-release-run` as app, recipe and
   new hosted job; the changed-body negative case; `just recheck-release-run` run once live, its
   receipt kept.
3. **The release carries the record, and the documentation.** The archive gains the record,
   `just check-release` runs the unpacked `check-run` on it; README, `docs/index.md`,
   `docs/project/roadmap.md` with measured fees, `docs/project/premises.md`, and the reset policy.

## Constraints

- Lean files are read, never edited.
- Funds: about 20 test ada at the operator's preprod address. At most two policy publications in the
  whole ticket; every later run reuses a published output. Every live transaction is recorded with
  its fee in the slice's receipts.
- The signing key stays at its path outside the repository. It is passed in, never copied into the
  worktree, a commit, a log, the record, the pull request or an evidence file. Only its address may
  appear. It signs nothing for another network.
- Builds stay offline in the Nix sandbox; crates pinned in `Cargo.lock`, tools in `flake.lock`.
- Every check cited as evidence runs in a hosted job; a check runs in exactly one hosted job.
- The archive stays byte-reproducible (`nix build --rebuild .#release`).
- The new hosted job's check-run name goes in the pull request description.
