# Prove a fixed-key encryption and check all four refusals

Issue: https://github.com/lambdasistemi/cardano-verifiable-encryption/issues/12

Position relative to the Lean model: inside. The work implements, at revision `46e9c5e`, the
relation `Circuit` of `lean/VerifiableEncryption/Circuit.lean` with its four constraint groups, the
honest case `encrypt_satisfies_circuit`, the encodings of `ByteFormat.lean` (`padFrame`, `bodyFrame`,
`witnessFrame`, `publicInputs`, `validScalar`, `decodePoint`) and the four refutations
`Toy.ephemeral_binding_is_necessary`, `Toy.masking_is_necessary`, `Toy.digest_binding_is_necessary`
and `Toy.hash_binding_is_necessary`. No definition or theorem of the model changes.

## The reader's story

A sender downloads the test prerelease, runs `verifiable-encryption prove-example` and gets a proof
for the published example. A verifier runs `verifiable-encryption verify-proof` with the
verification key the archive ships and the proof is accepted. When any one of the four public
values the proof speaks about is replaced (the ephemeral point, the masked body, the body digest or
the plaintext hash), the verifier refuses the proof. Both of them read, wherever the keys appear,
that these are development keys for test networks only and that whoever ran the setup, or anyone
with its published seed, could forge attestations.

## What the reader observes

- **Prove the example.** `verifiable-encryption prove-example` loads the proving key from the
  archive, proves the honest example of the test corpus and writes the proof and its public inputs.
  It prints the development-keys notice.
- **Verify a proof.** `verifiable-encryption verify-proof` loads the verification key, a proof and
  public inputs (the policy key, the ephemeral point, the body digest and the plaintext hash) and
  says whether the proof verifies. It prints the notice. A proof presented with any row's false
  public inputs is refused.
- **The keys come from a reproducible development setup.** Phase 1 from a documented public test
  seed, phase 2 for the exact released constraint system from separately labelled test randomness.
  Inputs, settings, transcript checks and checksums are in the repository; the keys are in the
  archive, at paths its manifest names.
- **The example proof is published**, with its public inputs, for Aiken tests.
- **Measured cost.** The constraint count and the proving time, each with the command, machine,
  revision and input size that produced it.

## Requirements

Each requirement has a descriptive name; acceptance checks name it.

- **circuit-equals-lean-relation.** The circuit over the BLS12-381 scalar field has the four groups
  of `Circuit`, one named group each: the ephemeral point is `e·G` (with the same nonzero scalar used
  for `e·pk`), the body is the plaintext masked with the pads `Poseidon(y(e·pk), y(E), i)` for
  `i` from zero, the body has the public digest, the plaintext has the public hash. Pinned arkworks
  supplies the field, Jubjub, Poseidon constraints, witness assignment and Groth16.
- **public-inputs-in-lean-order.** The public inputs are the policy key, `E`, the body digest and
  the plaintext hash, in the order and encoding of `ByteFormat.publicInputs`.
- **requirements-beyond-the-relation.** As the circuit page lists: `1 ≤ e < s` in the circuit,
  `E` not the identity, exactly five plaintext fields, every field a canonical word, the pad, digest
  and hash frames with their domain tags and word order. The circuit does not check the byte
  layout (length above 93, a slot at or above 256^31, nonzero padding): as Lean
  `ByteFormat.witnessFrame` and its guard state, the key holder refuses an invalid layout at checked
  decoding. Decided by the maintainer: a sender who proves invalid words attests to a hash that no
  valid message has, so the refusal at decoding loses nothing a verifier relies on.
- **honest-case-equals-corpus.** For the corpus's honest example the circuit's witness assignment,
  the body, the pads and the four public inputs equal `vectors/corpus.json` value for value, and the
  released constraint system is satisfied (binding `encrypt_satisfies_circuit`).
- **each-refutation-fails-its-own-group.** For each of the four rows of the issue's table, the row's
  assignments, fed directly to a diagnostic synthesis of the same gadgets that allocates the
  intermediate body explicitly and keeps the four named groups with simplification disabled, make
  exactly the named group fail and the other three hold, evaluated before any folding.
- **each-refutation-unsatisfies-the-released-system.** The same assignment, translated through the
  released synthesis, leaves the released constraint system unsatisfied once eliminated expressions
  are evaluated. Where the body variable is eliminated, the released system is checked with its
  retained inputs and the row's false public digest. A witness-builder error never counts as either
  failure.
- **each-refutation-refused-by-the-released-verifier.** For each row separately, the released
  Groth16 verifier refuses the honest proof presented with that row's false public inputs. The
  masking and digest rows may present identical public inputs; their private body assignments are
  what tell the two diagnostic failures apart.
- **reproducible-development-setup.** Phase 1 runs on one machine from a documented public test
  seed with the generator, randomness algorithm, curve, supported degree and serialization pinned.
  Phase 2 consumes that verified phase 1 output (shown by its checksum) for the exact released
  constraint system with separately labelled reproducible test randomness. The setup tooling is
  built by Nix. Inputs, settings, transcript checks and checksums are committed.
- **keys-checked-against-the-manifest.** The archive carries the proving and verification keys at
  paths its manifest names. `just check-circuit` rebuilds both phases and checks the circuit, the
  transcripts and the key checksums against that manifest. Fresh proof randomness may change proof
  bytes; it never changes keys.
- **development-keys-notice.** The archive, the prerelease notes and every command that loads the
  keys display: "development keys, test networks only, whoever ran the setup could forge
  attestations". A packaging test strips the notice and requires packaging to fail.
- **no-mainnet-use-of-development-keys.** The key manifest marks the keys as development keys,
  every command that loads them prints the notice, and packaging refuses to put them into an
  archive whose release is not a test prerelease; `check-release` shows that refusal. No network
  argument: chain access, and with it a network refusal, belongs to a later change.
- **release-check-proves-and-verifies.** `just check-release` runs `prove-example` and
  `verify-proof` from the archive in the clean root; the verifier accepts the honest proof and
  refuses it against each row's false public inputs.
- **reference-stays-independent.** No circuit or arkworks code in `src/reference/`, and no
  reference code in the circuit, enforced by the build (a dependency or compile boundary), not by
  a search of the source text. The circuit's Poseidon constants come from no file of the reference;
  a test shows they equal the corpus's pinned constants.
- **measured-cost.** Constraint count and proving time, with command, machine, revision and input
  size, after they were run.
- **documentation-in-the-same-diff.** The circuit row of the README and `docs/index.md`,
  `docs/project/circuit.md`, the setup and measurements in `docs/project/roadmap.md` and
  `docs/project/premises.md`, the setup example in `docs/tutorial/zero-knowledge.md`, the archive's
  instructions.

## Every check seen failing

Each acceptance check is shown failing for its own reason before it is trusted: the first observed
constraint failure of each row, each proof refusal, and the missing-notice packaging failure, each
followed by the restored passing run. The pull request quotes them under "How to verify".

## Not in this ticket

A public ceremony, a minting policy, chain access.
