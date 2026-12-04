# Cardano verifiable encryption constitution

A verifier has a ciphertext, a known plaintext hash and a policy tied to the recipient's
public key. The verifier wants to know whether the recipient can decrypt that ciphertext
to data with that hash. The evidence the verifier looks for is a mint under that policy.
This constitution governs what the project may claim about that mint and how a change
earns acceptance.

The project makes that claim in two layers and keeps them apart. The **fixed-key guarantee** is
for a policy bound to one public key: Lean proves that a mint under it means the holder of that
key decrypts the ciphertext to data with the hash. The **checkpoint layer** gives each sender
one-time keys through an output, the checkpoint, that the sender spends at every attestation.
For it Lean proves who can spend a checkpoint and that a position is used once. Lean also proves
that a mint found for a checkpoint identity and a position means that the secret derived for
them decrypts the ciphertext to data with the hash. This second guarantee rests on more premises
than the first, among them that the key holder committed to keys it can open, which nothing on
chain checks. No part of the project may state it without them, or present a result checked in
Lean as a released command.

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
| A checkpoint is spent only by who may spend it, and a position is used once | Lean takes Cardano's ledger rules as named premises: an output reference identifies a unique output and is spent at most once, a reference input stays unspent, tokens are conserved and minted only under their policy, spending a script output runs its validator, each script sees its own transaction with the signers the ledger authenticated, and the mint field holds one net quantity for each asset. |
| A checkpoint identity names one checkpoint | Lean treats collision resistance as injectivity for the hash of the output reference consumed at onboarding. |
| A position selects one key, and two positions select different keys | State how a root commits to its leaves, that the key holder installs under each root the keys derived for that checkpoint identity and those positions, and that hardened derivation gives distinct keys to distinct pairs. Lean takes all three as premises. |
| An attestation made through a checkpoint names one checkpoint identity, position, ciphertext and hash | Lean treats collision resistance as injectivity for the name of that attestation, over its five inputs in order: the checkpoint identity, the position, the ephemeral point, the body digest and the plaintext hash. |
| The key of an attested position is one key | State how a root binds a position. Lean takes as premises that two valid membership paths at one offset of one root give the same key, and that the key a root holds at an offset has a path. |
| A proof made through a checkpoint has a witness | Lean takes knowledge soundness and completeness as premises for the circuit of the checkpoint layer. It is another circuit than the one for a fixed key, with a setup of its own. |
| The key holder can open what was attested through a checkpoint | Lean takes as premises that every root the key holder signs for holds, at each position of its range, the key derived for that checkpoint identity and position, and that a derived key is the public key of the derived secret. The first covers no leaf beyond the end of the range. Nothing on chain checks either, and an honest setup does not replace them: the key holder, or a thief using its authorising key, can commit to keys the key holder cannot decrypt. |

**Why.** A proof of what decryption returns establishes correctness under its premises.
Secrecy requires evidence about what an observer can learn.

**Check.** Trace every published secrecy or soundness claim to evidence for that claim
and state its limits. Report a measurement only after running it, alongside the exact
command that produced it.

## 4. Show why each circuit constraint is necessary

For each constraint group, give a counterexample in Lean that satisfies the remaining
groups yet permits a false attestation. The four groups bind the ephemeral point, the
masked body, the body digest and the plaintext hash.

The circuit of the checkpoint layer has a fifth group: a membership path opens the public
root, at the public offset, to the key of the encryption. Give a counterexample for each of
its three parts, the root, the offset and the key, and keep the four counterexamples next to
an honest membership.

What the policy checks outside the circuit is held to the same rule. Give a counterexample
for a root, a range start and a counter supplied by the sender in place of the values of the
consumed checkpoint, for the check of the position against the installed range, and for each
input of the name.

**Why.** A proof covers only the constraints written into the circuit. Omitting even
the digest check breaks the connection to the ciphertext in the verifier's hands. With
checkpoints a sound proof about the wrong root or the wrong position is as bad as a wrong
proof: the key holder derives a secret that does not open the ciphertext.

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
is part of the check. This is the policy of the fixed-key guarantee.

```mermaid
flowchart LR
  sender["Sender"] -->|"Proof, ephemeral point, body digest and plaintext hash"| policy["Minting policy"]
  key["Fixed policy parameter"] -->|"Recipient's public key"| policy
  policy -->|"Proof verifies and mint matches"| mint["One token with the computed name"]
```

In the checkpoint layer the key comes from the checkpoint that the transaction spends, and three
more checks run on chain. The checkpoint is recognised by its token. The spend is signed by the
owner recorded in it, by the key holder as well for a refill, and by the key holder alone for a
retirement. The units minted match the checkpoints spent to attest, one to one.

The attestation policy of the checkpoint layer reads the checkpoint identity, the root, the
range and the counter from the genuine checkpoint that the transaction consumes, never from the
sender. It checks that the counter lies in the installed range, `start ≤ counter < end` over
integers, and computes the leaf offset. It verifies the proof for five public values, in this
order: the root, the offset, the ephemeral point, the body digest and the plaintext hash. The
one-time public key stays private. It names the token after the checkpoint identity, the
counter, the ephemeral point, the body digest and the plaintext hash, in this order. A
transaction that mints an attestation unit must burn none under that policy
(`mintBurnsNoAttestationUnit`). Removing this check allows a sender to mint the next
position while burning the earlier unit (`Toy.without_the_burn_check_a_mint_can_burn_an_earlier_unit`).
A pure burn needs no proof and no checkpoint. Lean defines
these rules and the verifier's check, which takes a checkpoint identity and a position as
arguments. No script enforces them yet.

```mermaid
flowchart LR
  spender["Sender"] -->|"Signature, ephemeral point, body digest, plaintext hash and proof"| rules["Checkpoint rules and attestation policy"]
  spent["Checkpoint being spent"] -->|"Identity, owner, root, range and counter"| rules
  rules -->|"Every check holds"| next["Checkpoint with the counter one higher, and one token named after identity, position and ciphertext"]
```

**Why.** Poseidon suits arithmetic inside the planned Rust circuit (arkworks) over the BLS12-381
scalar field. Cardano supplies Blake2b-256 for the token name. The policy hashes the
encoded ephemeral point, body digest and plaintext hash, concatenated in that order.
The digest lets the ciphertext body stay off chain. In the checkpoint layer the policy
computes the offset and the key stays private, so the proof check has as many public field
elements as for a fixed key, six. The root is one field element: the top of a Poseidon tree
over the one-time keys. That encoding, the tree and the byte layouts of the checkpoint identity
and of the name are design choices, recorded on the
[design page for checkpoints](../../docs/project/key-checkpoints.md). Lean does not model them.

**Check.** Test the proof against the policy's key and check the exact name and quantity
under that policy. For a checkpoint, test each obligation of the Lean rule and each check of
the attestation policy with an accepted case and with the refused case that its counterexample
in Lean describes. Before each release,
measure every validator's execution cost and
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

### Amendments

| Version | Date | Reason | Principles affected | Guidance that changes with it |
|---|---|---|---|---|
| 1.1.0 | 2026-12-04 | One-time keys through per-sender checkpoints replace the rolling key series as the layer after the fixed key. Lean defines the checkpoint transitions and proves who can spend a checkpoint and that a position is used once. The proof of decryption for checkpoints is pending. | the opening; 3, name every cryptographic premise; 6, keep on-chain work minimal and measure it | `docs/project/lean-model.md`, `docs/project/construction.md`, `docs/project/premises.md`, `docs/project/roadmap.md`, `docs/index.md`, `docs/glossary.md`, `docs/tutorial/cardano.md` |
| 1.2.0 | 2026-12-04 | Lean proves which secret opens a ciphertext attested through a checkpoint. The statement of the proof, the attestation policy, the name of an attestation and the verifier's check are fixed. The guarantee rests on new premises, among them that the key holder committed to keys it can open. | the opening; 3, name every cryptographic premise; 4, show why each circuit constraint is necessary; 6, keep on-chain work minimal and measure it | `docs/project/lean-model.md`, `docs/project/construction.md`, `docs/project/premises.md`, `docs/project/roadmap.md`, `docs/project/circuit.md`, `docs/tutorial/zero-knowledge.md`, `docs/tutorial/cardano.md`, `docs/tutorial/hashes.md`, `docs/glossary.md`, `docs/index.md`, `README.md` |
| 1.2.1 | 2026-12-04 | The design of the checkpoint layer fixes how a root is encoded: one field element, the top of a Poseidon tree over the one-time keys. The constitution said that this was not fixed yet. It now names the choice, says that it is a design choice which Lean does not model, and points to the page that records it. | 6, keep on-chain work minimal and measure it | `docs/project/key-checkpoints.md`, `docs/project/worked-example.md`, `docs/project/construction.md`, `docs/project/circuit.md`, `docs/project/premises.md`, `docs/project/roadmap.md`, `docs/project/lean-model.md`, `docs/tutorial/hashes.md`, `docs/tutorial/cardano.md`, `docs/glossary.md` |
| 1.2.2 | 2026-12-04 | Both attestation policies refuse a burn beside a mint under the same policy. A pure burn still needs no proof. | 6, keep on-chain work minimal and measure it | `docs/project/key-checkpoints.md`, `docs/project/construction.md`, `docs/project/lean-model.md`, `docs/glossary.md`, `docs/tutorial/cardano.md`, `docs/project/roadmap.md` |

**Version 1.2.2** · Ratified 2026-12-03 · Last amended 2026-12-04
