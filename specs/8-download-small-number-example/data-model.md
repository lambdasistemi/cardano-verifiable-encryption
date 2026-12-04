# Data

## The example's values

| Value | From Lean | Expected |
|---|---|---|
| recovered numbers | `decrypt toy sk ct` | `[7, 11, 13]` |
| minted name | `request.name toy toyProofs`, accepted by `policy toy toyProofs key` | `(5, [27, 32, 35], 7081)` |
| first refused request | `other_key_is_refused`: the honest request, policy key `toy.publicKey 4` | key `4`, ephemeral point `5`, body digest `[27, 32, 35]`, hash `7081`, refused |
| second refused request | `wrong_hash_is_refused`: the honest request with hash `0`, policy key `key` | key `3`, ephemeral point `5`, body digest `[27, 32, 35]`, hash `0`, refused |

Lean is the source of each expected value; the column "Expected" only helps the reader.

## The archive

| Entry | Content |
|---|---|
| executable | `verifiable-encryption`, statically linked, x86-64 Linux |
| instructions | how to check the checksum, unpack and run, and what the output means |
| licence | the repository's `LICENSE` (Apache-2.0) |
| version file | the version from the repository's single version source, and the revision |

Invariants: one top-level directory; fixed ordering, times and owners so two builds are
byte-identical; the checksum file names the archive and holds its SHA-256.

## Tags

`v0.1.0-pre.N`, `N` from 1, one per merged ticket. A tag selects a revision; the archive does not
depend on the tag's name.
