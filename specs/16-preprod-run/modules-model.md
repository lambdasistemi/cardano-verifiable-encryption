# Modules

| Module | Responsibility | Depends on | Must not depend on |
|---|---|---|---|
| walkthrough (one source, rendered on the site and shipped in the archive) | the first-time user's commands, from checksum to recovered file | the archive's commands, the listed programs | a checkout, `just` |
| live runner (a tool under `nix/` with its `just` recipe) | download and checksum of a tag, the clean environment, running the walkthrough's commands, writing the record | the walkthrough source, the published archive | the repository's own build of the program for the run itself |
| run record (data under the repository) | the public evidence of one run | — | any secret |
| replay (`check-run` in the command line, a recorded Koios transport) | offline recomputation and lookups against recorded answers | the circuit crate for name and digest, the policy application, the Koios mapping, the confirmation rule | the network |
| live recheck (a tool with its `just` recipe) | rereading the recorded mint from keyless Koios and repeating the lookups | the archive's or the build's `verify`, the record | wallet credentials |
| `nix/`, `justfile`, `.github/workflows/ci.yml` | the replay as app, recipe and hosted job; the archive carrying the record; `check-release` running the unpacked `check-run` | the archive | — |

The replay reuses the existing name, digest, policy-id derivation, Koios mapping and confirmation
rule; it adds no second implementation of any of them. The data and functions models list fields
and signatures.
