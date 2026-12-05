# A missing constraint lets a false proof verify

Issue: https://github.com/lambdasistemi/cardano-verifiable-encryption/issues/17

Position relative to the Lean model: below it. The exercise is teaching material; it does not touch
the product circuit, its setup or the Lean model.

## Story

A reader who has finished the zero-knowledge tutorial wants to see, on their own machine, why the
design insists that every circuit constraint is necessary. They run one command,
`nix run .#missing-constraint-exercise`, and watch three runs:

1. the complete circuit for "I know `x` with `x·x = y`" proves and verifies for an honest `x`;
2. the complete circuit refuses a false claim: a proof built from a wrong `x` fails verification;
3. a weakened copy of the circuit, identical except that the multiplication constraint is removed,
   produces a proof of a false claim that verifies.

They then open the source at the place the tutorial names and see the line whose absence made the
forgery possible.

## Requirements

- **three-runs-with-stated-outcomes.** The program makes the three runs above, in that order, and
  prints for each the public input, which circuit was used and whether verification passed.
- **the-false-claim-is-false.** The public input of runs 2 and 3 is a value that has no square root
  in the scalar field of BLS12-381, so no `x` with `x·x = y` exists. The program establishes this
  at run time and prints it.
- **the-prover-does-not-refuse.** In run 2 a proof is produced from the wrong `x`; the refusal is
  observed at verification, not at proving.
- **deterministic.** A fixed seed drives every random choice, so the output is the same on every run
  and in CI.
- **independent-of-the-product.** The program uses `ark-groth16` and `ark-bls12-381` at the exact
  versions `circuit/Cargo.toml` pins, depends on no crate of this workspace and builds from a copy
  of its own directory alone. Its keys are development keys generated when it runs.
- **check-binds-the-outcomes.** The flake check `missing-constraint-exercise` runs the program in
  the sandbox and fails unless each of the three runs has its stated outcome.
- **the-check-can-fail-for-the-intended-reason.** With the multiplication constraint restored in
  the weakened circuit, the forgery no longer verifies and the check fails, naming run 3.
- **hosted.** A hosted CI step runs the app, a hosted step builds the check, and the workflow census
  passes with both.
- **tutorial-section.** `docs/tutorial/zero-knowledge.md` gains a short section with the command,
  the source location of the removed line and the expected output, linked from the section "A
  missing constraint is a hole". It ties the exercise to the four constraint groups of the
  project's circuit and to their refutations in `lean/VerifiableEncryption/Toy.lean`
  (`ephemeral_binding_is_necessary`, `masking_is_necessary`, `digest_binding_is_necessary`,
  `hash_binding_is_necessary`): dropping any one of them admits a forgery the same way.
- **the-tutorial-tells-the-truth.** The expected output the tutorial shows is the program's output,
  byte for byte, and the source location it names holds the constraint line in the complete circuit;
  the flake check fails when either stops being true.

## Not in this change

The product circuit, its setup, the Lean model and the release archive.
