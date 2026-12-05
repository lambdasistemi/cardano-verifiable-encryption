# Plan

One slice. The program is a new crate in its own directory, a member of the workspace, so the
existing Rust checks (tests, clippy, formatting, the build inside the development shell) cover it
with no new wiring. Its dependencies are arkworks crates already in `Cargo.lock` at the versions the
circuit pins; the lock gains only the new crate's own entry.

The flake check and the flake app come from one new entry in the verification scripts of
`nix/checks.nix`, which already exposes each entry as both. That entry builds the crate offline from
the vendored lock, runs it, and compares its outcomes, its output and the named source line with the
tutorial. The Rust check source gains the new directory; the isolation check gains the crate, built
from a copy of its own directory alone.

CI: the build gate builds the new check; a new job, "Missing constraint exercise", runs the app. The
census then sees both.

The deliberate break (the constraint restored in the weakened circuit) is shown once, its failing
output kept and quoted in the pull request; it is not committed.
