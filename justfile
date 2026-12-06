# Every check CI runs (the Lean proofs, the documentation checks, the worked
# example against what Lean prints, the workflow census), and the documentation site.
ci:
    nix flake check --no-eval-cache -L
    nix build --no-link -L .#docs

# Build the Lean model in place.
lean:
    cd lean && lake build && lake env lean Axioms.lean && lake env lean CheckpointMints.lean

# Build the documentation site into ./result (a warning fails the build).
docs:
    nix build -L .#docs

# Serve the documentation locally, rebuilding on every change.
docs-serve:
    mkdocs serve --strict

# The reference arithmetic against published answers, and the committed test vectors (one flake check).
check-vectors:
    nix build --no-link -L .#checks.x86_64-linux.check-vectors

# The downloadable example: checksum, clean root, comparison with Lean (one flake check), then the live test of the mint tools run from the unpacked archive (runs a node; needs no network).
check-release:
    nix build --no-link -L .#checks.x86_64-linux.check-release
    nix run --quiet .#check-mint-tools

# The committed record of the run on preprod replayed offline by the program of the archive, and refused when a transaction byte or a block answer is changed (one flake check).
check-release-run:
    nix run --quiet .#check-release-run

# The published prerelease TAG, checked against its checksum, its build and Lean (needs the network).
check-published TAG:
    nix run .#check-published -- {{TAG}}

# The development setup rebuilt, its keys checked against the manifest, the honest proof verified and every false statement refused (one flake check).
check-circuit:
    nix build --no-link -L .#checks.x86_64-linux.check-circuit

# The compiled verifier run on each change of the released proof, then the compiled policy run in a complete transaction for each mint and burn (one flake check).
check-policy:
    nix build --no-link -L .#checks.x86_64-linux.check-policy

# The production encryption path compared with the shared test vectors through the test entry point, every proof verified, and the archive's program searched for the entry point (one flake check).
check-encryption:
    nix build --no-link -L .#checks.x86_64-linux.check-encryption

# A local network of one node, the history index following it from genesis, blocks produced one at a time, a roll-backward of the node and a stopped index (runs a node; needs no network).
check-mint-tools:
    nix run --quiet .#check-mint-tools

# Tool, not a guarantee: the walkthrough of the published release TAG, run on the preprod test network in an environment that holds only the programs the page lists. KEY is a funded payment signing key kept outside this repository; the run spends its test ada, and the key is shown to the run read-only and printed nowhere. OPTIONS are those of the script (--work, --state, --offline, --local-archive, --walkthrough).
run-test-network-release TAG KEY *OPTIONS:
    nix develop --quiet -c bash nix/run-test-network-release.sh {{OPTIONS}} {{TAG}} {{KEY}}

# Tool, not a guarantee: the recorded run RECORD (default: the newest under release-runs/) read again from the public preprod service with no wallet and no key: the transaction bytes against the record, the mint and its confirming blocks, and the lookup of the changed ciphertext. It prints "confirmed" and ends with 0, or "unconfirmed: REASON" and ends with 1.
recheck-release-run RECORD='' *OPTIONS:
    #!/usr/bin/env bash
    set -euo pipefail
    record={{RECORD}}
    [ -n "$record" ] || record=$(ls -d release-runs/*/ | sort | tail -n 1)
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    release=$(nix build --no-link --print-out-paths .#release)
    tar -xzf "$release/verifiable-encryption-x86_64-linux.tar.gz" -C "$work"
    "$work"/verifiable-encryption-*-x86_64-linux/verifiable-encryption recheck-run {{OPTIONS}} "$record"

# Tool, not a guarantee: asks the public preprod service whether each endpoint of nix/koios-endpoints.txt exists, with a request shaped as the real one that names nothing; a 404 means the service has no such endpoint. Nothing is submitted.
probe-koios-endpoints:
    nix develop --quiet -c bash nix/probe-koios-endpoints.sh
