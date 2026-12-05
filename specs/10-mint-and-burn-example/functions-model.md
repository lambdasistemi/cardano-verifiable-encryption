# Commands and functions

| Name | Arguments | Result | Constraint |
|---|---|---|---|
| `verifiable-encryption example burn` | none | the twelve lines of `spec.md` on standard output, exit 0 | runs with an empty environment in a root holding only the archive |
| `verifiable-encryption example <other>` | anything but nothing or `burn` | usage on standard error, exit non-zero | |
| toy policy | `key`, `redeemer`, `entries` | accepted or refused, or a toy arithmetic error | `VerifiableEncryption.policy` |
| minted names | `entries` | the names of the positive entries, in order | `VerifiableEncryption.mintedNames` |
| ledger step | `history`, `key`, `redeemer`, `entries` | the history extended by the minted names when accepted, unchanged when refused | `VerifiableEncryption.Step.transact` |
| burn example lines | none | the twelve `label: value` lines, or a toy arithmetic error | |
