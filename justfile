# Every check CI runs.
ci:
    nix build --no-link -L .#checks.x86_64-linux.lean .#checks.x86_64-linux.docs

# Build the Lean model in place.
lean:
    cd lean && lake build && lake env lean Axioms.lean
