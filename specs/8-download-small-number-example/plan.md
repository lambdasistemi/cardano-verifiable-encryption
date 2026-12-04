# Plan

## Strategy

One Rust executable, `verifiable-encryption`, built by Nix as a statically linked x86-64 Linux
program so that it runs with nothing beside it. Its `example` command evaluates the toy instance
and prints the values of the reader's story. A Nix package wraps it with the instructions, licence
and a version file into one reproducible archive, plus a checksum file.

Lean evaluates the same values from `VerifiableEncryption.Toy` in a small evaluation file next to
`lean/CheckpointMints.lean`. The release check compares the program's output with that evaluation,
value by value.

The release check `check-release` runs in the Nix sandbox: it checks the archive against its
checksum file, unpacks it into an otherwise empty root, runs the program there with an empty
environment, and compares. Before trusting itself it refuses three broken inputs: a changed
expected recovered number, a damaged archive, and a program that needs the Nix store.

A tag-triggered workflow publishes the archive and checksum file as a prerelease and then runs
`check-published` against the tag. The maintainer runs the same command after each tag.

## Constraints

- The Lean definitions and theorems do not change. The existing checks `lean`, `worked-example`,
  `docs-presentation` and `census` keep passing; in particular `worked-example.py` still reads only
  mints after the verdict line of the `lean` check, and that check still prints exactly four mints.
- Every new check, app and package is run by a workflow step (the census requires it).
- The Rust code is checked by unit tests, `clippy` with warnings as errors and `rustfmt`, in a
  hosted job.
- If the development shell gains Rust tools, the dev-shell job builds the Rust code in it.
- No new network access inside flake checks. `check-published` needs the network and is an app.

## Order

One slice: executable, Lean evaluation, archive, release check with its negative cases, hosted
jobs, prerelease workflow, `check-published`, documentation.

## Open after merge

The first tag `v0.1.0-pre.1` and `just check-published v0.1.0-pre.1` are run by the maintainer
after merge. The prerelease workflow's first real run happens then.
