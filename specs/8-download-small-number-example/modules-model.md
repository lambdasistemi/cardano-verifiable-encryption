# Modules

| Module | Responsibility | Depends on |
|---|---|---|
| Rust crate `verifiable-encryption` (executable) | the `example` command: evaluates the toy instance and prints the reader's values | nothing outside the Rust standard library |
| toy arithmetic inside that crate | the toy primitives, the circuit relation checked in the clear, the policy | nothing; independent of any later production arithmetic |
| Lean evaluation file beside `lean/CheckpointMints.lean` | prints the same values as Lean evaluates them | `VerifiableEncryption.Toy` |
| Nix package for the executable | static x86-64 Linux build from the committed `Cargo.lock` | the flake's pinned nixpkgs |
| Nix package for the archive | executable, instructions, licence, version and revision, in a byte-reproducible archive, plus its checksum file | the executable package, `LICENSE`, the version source |
| flake check `check-release` | checksum, clean root, comparison with Lean, three negative cases | the archive package, the Lean evaluation |
| flake app `check-published` | download the published asset for a tag, compare, run in the clean root | the network, the archive at the tag's revision |
| prerelease workflow | publish on a `v0.1.0-pre.N` tag, then run `check-published` | the archive package |

Data shapes: [data-model.md](data-model.md). Signatures: [functions-model.md](functions-model.md).

The clean-root runner and the comparison are shared by `check-release` and `check-published`; one
implementation of each.
