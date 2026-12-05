# Data

| Item | Fields | Rule |
|---|---|---|
| redeemer | an attestation carrying its request, or a burn | mirrors `VerifiableEncryption.Redeemer` |
| entries | a list of a name and a signed whole quantity | mirrors `VerifiableEncryption.Entries` |
| mint history | the list of names ever minted, in order | mirrors `VerifiableEncryption.Ledger`; grows only by `mintedNames` of an accepted transaction; a refused transaction leaves it as it was |
| burn verdict | accepted or refused | accepted exactly when the entries are not empty and every quantity is below zero |
| example line | `label: value` | labels unique in one output; the twelve labels of `spec.md`, in its order |
