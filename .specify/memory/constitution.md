# Cardano verifiable encryption constitution

A verifier has a ciphertext, a known plaintext hash and a policy tied to the recipient's
public key. The verifier wants to know whether the recipient can decrypt that ciphertext
to data with that hash. The evidence the verifier looks for is a mint under that policy.
This constitution governs what the project may claim about that mint and how a change
earns acceptance.

## 1. Lean defines the behaviour

The [specification in Lean](../../lean/VerifiableEncryption/) governs the circuit, the
Aiken minting policy, the off-chain tools, the generated test vectors and the documentation.
Repair any code that contradicts clear Lean. Before relying on a detail that Lean leaves
to an implementation, document the gap, the choice made and how it will be checked.

**Why.** The sender, key holder and verifier must be able to rely on the same meaning of
a mint, whichever tool they use.

**Check.** For each changed outcome, identify the Lean revision and definition and check
the corresponding accepted and refused cases. If Lean is wrong, ambiguous or incomplete
for that outcome, hold acceptance. Give the maintainer a user story with the starting
conditions, the action, the observed or competing outcomes and the decision needed.
After the ruling, correct Lean and its proofs first, align the written expectations and
change the implementation last.

## 2. The written record comes first

The project's purpose, specifications, user documentation and acceptance criteria always
take precedence over implementation. Before writing code, describe what the user must
be able to observe. Every pull request includes its user-facing documentation in the
same diff. If time runs short, deliver a smaller implementation and preserve the record
of the full requirement and what remains open.

**Why.** A clear record lets a contributor rebuild the code. Code alone cannot recover
the user's original need, the alternatives considered or the reasons for a decision.

**Check.** Read the acceptance criteria from the user's perspective, then compare them
with the evidence and documentation in the pull request. Mark deferred behaviour as open.

## 3. Name every cryptographic premise

For each guarantee, list every assumption, the primitive that must honour it and any
idealisation in Lean. The following premises apply to the base design.

| What the guarantee uses | What must be established or assumed |
|---|---|
| Binding a body to its digest and a mint to its name | Lean treats collision resistance as injectivity for the Poseidon body digest and the Blake2b-256 token name. |
| A verified proof has a satisfying witness | Lean takes this consequence of Groth16 knowledge soundness as a premise. It depends on a trustworthy setup for the circuit being checked. Honest senders also rely on Groth16 completeness. |
| The sender and key holder derive the same pads and recover the plaintext | State the Jubjub subgroup and scalar multiplication laws, how the installed key is checked, and the field arithmetic that undoes the mask. |
| Bytes identify the intended values | Lean operates on field elements and points. Specify how bytes, lengths, points and field elements are encoded before any tool relies on their representation. |

**Why.** A proof of what decryption returns establishes correctness under its premises.
Secrecy requires evidence about what an observer can learn.

**Check.** Trace every published secrecy or soundness claim to evidence for that claim
and state its limits. Report a measurement only after running it, alongside the exact
command that produced it.

## 4. Show why each circuit constraint is necessary

For each constraint group, give a counterexample in Lean that satisfies the remaining
groups yet permits a false attestation. The four groups bind the ephemeral point, the
masked body, the body digest and the plaintext hash.

**Why.** A proof covers only the constraints written into the circuit. Omitting even
the digest check breaks the connection to the ciphertext in the verifier's hands.

**Check.** Pair each Lean counterexample with an implementation test for the same
violation. Show that the compiled circuit rejects the invalid inputs and that the
verifier rejects a proof presented for the false statement. Check that the corresponding
honest proof verifies.

## 5. Govern the trusted setup

Reuse compatible phase 1 parameters from a public ceremony, or document the alternative
and its trust assumptions. Run phase 2 once per circuit version and publish its
transcripts. Include at least one contributor whom every party relying on the
attestations trusts to discard their secret contribution.

**Why.** Soundness depends on the setup secret staying unknown. Changing the circuit
invalidates its circuit-specific setup and requires a fresh phase 2.

**Check.** Before release, verify the transcripts and trace the verification key used
by the policy to the exact circuit and phase 1 parameters. Record the contributors so
relying parties can assess the trust assumption.

**Development keys.** Until the ceremony has run, test-network prereleases may ship
proving and verification keys from a single-machine development setup. Every such
release, its notes and the tools that load the keys say plainly: development keys,
test networks only, whoever ran the setup could forge attestations. No mainnet release
ships development keys.

## 6. Keep on-chain work minimal and measure it

The planned Aiken policy runs on every transaction that mints or burns under it and
accepts two shapes only. An attestation verifies the proof using the public key from
the policy's own fixed parameter, and its entries under the policy are exactly one
token, quantity one, with the expected name. A pure burn has entries that are all
negative, and needs no proof. A burn mixed with any mint is refused. The key's source
is part of the check. A rolling key series belongs to a later layer.

```mermaid
flowchart LR
  sender["Sender"] -->|"Proof, ephemeral point, body digest and plaintext hash"| policy["Minting policy"]
  key["Fixed policy parameter"] -->|"Recipient's public key"| policy
  policy -->|"Proof verifies and mint matches"| mint["One token with the computed name"]
```

**Why.** Poseidon suits arithmetic inside the planned Rust circuit (arkworks) over the BLS12-381
scalar field. Cardano supplies Blake2b-256 for the token name. The policy hashes the
encoded ephemeral point, body digest and plaintext hash, concatenated in that order.
The digest lets the ciphertext body stay off chain.

**Check.** Test the proof against the policy's key and check the exact name and quantity
under that policy. Before each release, measure every validator's execution cost and
publish its steps and memory use with the inputs, revision and command used.

## 7. See every check fail

A gate, test or check counts as evidence only once a deliberate break has made it fail
for the intended reason. Lean proofs must contain no `sorry`. Print and inspect the
axioms of every main theorem with `#print axioms`.

**Why.** A passing theorem can survive a mistaken definition if its statement is too
weak to distinguish the intended behaviour.

**Check.** Record the deliberate break, the observed failure and the passing run after
restoring the original. Include changes to Lean definitions that should invalidate the
claimed property, and confirm the corresponding theorem or check detects each change.

## 8. Write for the reader

Use plain language throughout the repository. Open each page with the reader's story.
Use descriptive names for files, examples and concepts. Words joined by dashes work
well. Avoid coined abbreviations and opaque identifiers. Show structures with diagrams.
Record decisions alongside the alternatives rejected and the reason for each rejection.

**Why.** A reader deciding whether to rely on an attestation needs to understand both
how the pieces fit together and why the design chose them.

**Check.** Read the opening from the intended reader's perspective, follow the labels
in the diagram and check that each decision explains its alternatives.

## 9. Deliver through reviewed pull requests

File one issue per pull request and assign the issue to a milestone. All changes to
`main` go through pull requests. Sign every commit and follow Conventional Commits.
Define continuous integration checks in Nix and require every hosted check for merge.
Merge with a merge commit. Direct pushes to `main` and rebase-merges are prohibited.

**Why.** The milestone and issue explain the change. The merge commit preserves the
signed commits that passed review, and Nix makes the hosted checks reproducible.

**Check.** Before merging, verify the linked issue and milestone, commit signatures and
messages, the required status of every hosted check and its result on the proposed
revision. Use the merge-commit option.

## Governance and amendments

The maintainer amends this constitution through a pull request. Each amendment records
the reason, the affected principles and the guidance that must change with them, and
increments the version. An incompatible change raises the major version, a new or
expanded principle raises the minor version and a clarification raises the patch version.
Review each proposed change against the principles before accepting it.

**Version 1.0.0** · Ratified 2026-12-03
