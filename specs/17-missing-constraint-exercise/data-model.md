# Data

| Item | Fields | Rule |
|---|---|---|
| a run | which circuit (complete or weakened), the public input `y`, the witness `x` used to prove, whether verification passed | runs 2 and 3 share one `y` with no square root in the scalar field |
| the report | one block per run, in run order | identical on every invocation |
| the exit status | zero when every run has its stated outcome, otherwise non-zero with the failing run named | the flake check relies on it |
