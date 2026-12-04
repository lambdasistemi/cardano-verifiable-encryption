# Commands and functions

| Name | Arguments | Result | Constraint |
|---|---|---|---|
| `verifiable-encryption example` | none | the example's values on standard output, exit 0 | runs with an empty environment in a root holding only the archive |
| `verifiable-encryption` with no or an unknown command | the command | usage on standard error, exit non-zero | |
| `just check-release` | none | builds `checks.x86_64-linux.check-release` | |
| `just check-published TAG` | `TAG`, a `v0.1.0-pre.N` tag | exit 0 only if the published archive matches its checksum file and the archive built at the tag's revision, and its output matches Lean | needs the network |
| comparison | the program's output, Lean's evaluation | exit 0, or exit non-zero naming the first differing value and both sides | refuses a missing value as a difference |
| clean-root runner | an unpacked archive directory, a command | the command's output and exit status | the root holds nothing else: no Nix store, no checkout, no build tools; empty environment |
