# Functions

Only new or changed signatures; names are descriptive, final names are the implementer's.

| Function | Arguments | Result | Constraint or effect |
|---|---|---|---|
| synthesize released circuit | public inputs, private witness | constraint system | the released shape; the one phase 2 consumes |
| synthesize diagnostic circuit | public inputs, private witness, body | four named groups with their evaluations | same gadgets; body allocated; no simplification |
| assign honest example | corpus honest example | public inputs, private witness, body | equals the corpus value for value |
| run phase 1 | test seed, settings | phase 1 output, transcript | deterministic from the seed |
| run phase 2 | phase 1 output, constraint system, phase 2 label | proving key, verification key, transcript | refuses a phase 1 output whose checksum differs from the manifest |
| prove example | proving key, honest example | proof, public inputs | prints the notice |
| verify proof | verification key, proof, public inputs | accepted or refused | prints the notice |
