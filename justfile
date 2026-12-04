# Every check CI runs, and the documentation site.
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
