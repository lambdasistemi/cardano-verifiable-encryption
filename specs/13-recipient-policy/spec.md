# Accept one correctly named mint under the recipient's policy

Issue: https://github.com/lambdasistemi/cardano-verifiable-encryption/issues/13

Position relative to the Lean model: inside. The work implements, at Lean revision `b3b1bbd`
(unchanged on `main` at `912a6ef`), the definitions `policy`, `MintRequest.statement`,
`MintRequest.name`, `Redeemer` and `mintedNames` of `lean/VerifiableEncryption/Policy.lean`, the
theorem `every_name_has_a_proof`, the toy cases `Toy.one_mint_is_reachable`,
`Toy.other_key_is_refused`, `Toy.wrong_hash_is_refused`, `Toy.two_tokens_are_refused`,
`Toy.mint_then_burn_is_reachable`, `Toy.burn_with_a_mint_is_refused` and
`Toy.empty_burn_is_refused`, and the encodings `decodeField`, `decodePoint`, `publicInputs` and
`namePreimage` of `ByteFormat.lean`. No definition or theorem of the model changes.

## The reader's story

A sender holds a ciphertext, its plaintext hash and the proof that `prove-example` wrote. Before
spending anything, the sender runs `just check-policy` and sees that the released policy, applied to
the recipient's key, accepts a transaction that mints exactly one token with the computed name, and
refuses the same proof presented for another key, a second token, a wrong hash or a malformed
value. A verifier who never trusted the archive's policy file installs the recipient's public key
with `verifiable-encryption policy-id`, gets the same applied script and the same policy id, and can
then look for the token under that id. Both read what publishing the policy once as a reference
script costs, and what each mint costs, measured against named preprod protocol parameters.

## What the reader observes

- **The policy decides a mint.** Applied to the recipient's key and the circuit's verification key,
  the compiled Plutus V3 policy accepts an attestation whose proof verifies for the statement
  `(key, E, body digest, plaintext hash)` and whose entries under its own policy id are exactly one
  token, quantity one, named `Blake2b-256(encode(E.x) ‖ encode(E.y) ‖ encode(body digest) ‖
  encode(h))`. It accepts a pure burn: entries all negative, no proof. It refuses everything else.
- **`just check-policy`** runs the compiled policy inside full transactions evaluated as the ledger
  evaluates them, with the released proof and the shared vectors, and prints each accepted and
  refused case with its outcome and execution units.
- **`verifiable-encryption policy-id`** takes a recipient key, refuses it unless it is a canonical,
  on-curve, non-identity point of the prime-order subgroup, and prints the applied script and the
  policy id, or the paths of the files it wrote.
- **`just check-release`** also runs `policy-id` from the archive on the example key and compares
  the result with the packaged policy, and shows the command refusing an identity point, a
  small-order point and an off-curve point.
- **A cost report in the archive.** Serialized script size; a complete signed publication
  transaction and a complete signed mint referencing the script, with sizes, execution units, fees
  and the reference script deposit as separate amounts; all checked against committed preprod
  protocol parameters identified by their epoch; with inputs, cost parameters, revision, key checksum
  and the command that reproduces it.

## Requirements

- **groth16-verifier-from-scratch.** The repository's own Aiken code verifies a Groth16 proof over
  BLS12-381 with the Plutus V3 pairing builtins. No third-party verifier library is a dependency of
  the policy. A public verifier (arkworks) may cross-check test vectors only.
- **verifier-agrees-with-verify-proof.** The Aiken verifier accepts exactly the proofs
  `verify-proof` accepts, on the same six public inputs in the order of `publicInputs`: key x, key
  y, E x, E y, body digest, plaintext hash. The released example proof is accepted; the same proof
  with any one public input changed is refused, in the compiled policy, not only in a unit test.
- **policy-parameters.** The policy is parameterized by the checked fixed Jubjub recipient key and
  the circuit verification key; nothing a transaction supplies replaces either.
- **statement-and-name-bound.** The statement uses the policy's own key; the token name is computed
  on chain from the redeemer's E, body digest and plaintext hash (`MintRequest.statement`,
  `MintRequest.name`, `namePreimage`).
- **canonical-before-reduction.** Each coordinate, digest and hash is 32 bytes big-endian and is
  refused at or above the field modulus before any reduction or arithmetic (`decodeField`). Proof
  points that do not decode are refused. Where point membership is required and where the proof
  already enforces it is a documented decision (constitution, principle 1), with the alternative
  rejected.
- **exact-attestation-entries.** For an attestation, the executing policy's whole entry list is the
  single computed name at +1 (`policy`, attest branch). Refused: wrong hash, other key, wrong name,
  quantity two, a second positive name, a mint mixed with a burn, an invalid proof, a noncanonical
  field. Accepted: an entry under an unrelated policy alongside the attestation.
- **pure-burn.** A burn redeemer is accepted when the entries are not empty and every quantity is
  negative, with no proof (`policy`, burn branch, `Toy.mint_then_burn_is_reachable`); a burn with a
  mint is refused (`Toy.burn_with_a_mint_is_refused`).
- **other-key-keeps-proof-and-name.** One `check-policy` case keeps the proof and the expected token
  name and changes only the recipient key of the applied policy; it is refused
  (`Toy.other_key_is_refused`).
- **real-ledger-contexts.** `check-policy` evaluates the compiled, applied script bytes inside
  complete transactions whose script context the ledger evaluation builds from the transaction and
  its resolved inputs, with the committed preprod cost models. A hand-built context or an Aiken
  test alone is not this evidence.
- **policy-id-command.** `verifiable-encryption policy-id` installs a key: refuses identity,
  small-order, off-curve and noncanonical points (`decodePoint`), applies the parameters to the
  compiled policy, and prints the applied script and the policy id or their paths. Its result equals
  the packaged policy for the example key.
- **reference-script-design.** Documented and measured: the applied policy published once as a
  reference script in an output locked by an always-refusing spending script; that script; the
  publication transaction; the required ada (the deposit); how a mint names that output as a
  reference input. Not submitted to any network.
- **reproducible-cost-report.** Serialized script size; complete signed publication and mint
  transactions; sizes and execution units checked against committed preprod protocol parameters
  named by epoch; deposit and fee as separate amounts; inputs, cost parameters, CPU steps, memory,
  revisions, key checksum and reproduction command. Built by Nix, shipped in the archive, and two
  builds are byte-identical.
- **release-check-installs-the-key.** `just check-release` runs `policy-id` from the archive on the
  example key, compares it with the packaged policy, and shows the three point refusals.
- **every-check-hosted.** `check-policy` is a flake check, a `just` recipe and a hosted job; every
  check cited as evidence runs in a hosted job.
- **documentation-in-the-same-diff.** The policy row of `README.md` and `docs/index.md`; the burn and
  reference-script rules in `docs/project/construction.md`; the cost statements in
  `docs/project/premises.md`, `docs/project/roadmap.md`, `docs/tutorial/cardano.md` and
  `docs/tutorial/zero-knowledge.md`, each naming local evaluation and the protocol parameters used.

## Every check seen failing

Each acceptance check is seen failing for its own reason before it is trusted. The pull request
quotes, under "How to verify", the first proof refusal and the restored pass, and the observed
failure of each other deliberate change.

## Not in this ticket

Submitting the reference script or a mint to any network. The checkpoint layer's policy.
