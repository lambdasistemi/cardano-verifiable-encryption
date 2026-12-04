# The Lean model

This page is for an auditor or an implementer who wants to check the claims of this site against
something stricter than prose. It explains what the Lean model is, how to read it without knowing
Lean well, what each theorem says in plain words, and how to make a machine re-check every proof.

## The story

A reader meets the sentence "an attested ciphertext decrypts to data with the attested hash" and
asks: says who? In this repository the answer is a proof that a computer checks line by line.
[Lean](https://lean-lang.org/) is a language for writing definitions and theorems, with a small
trusted program, the kernel, that accepts a theorem only when its proof is complete.

The model is the authority on behaviour for everything else in the project: when the circuit, the
policy and the tools are written, they must do what the model says.

## What is in it

The model is twelve files under
[`lean/VerifiableEncryption/`](https://github.com/lambdasistemi/cardano-verifiable-encryption/tree/main/lean/VerifiableEncryption),
in three groups, and a thirteenth that audits them. The first group is the guarantee for a fixed
key: the abstract construction, its worked example, the bounded byte format and its Poseidon
parameters. The second group is [the checkpoint model](#the-checkpoint-model), which says who
spends a checkpoint and stands on its own. The third group is
[attestation through a checkpoint](#attestation-through-a-checkpoint). It joins the first two:
it puts the encryption and the proof of the first group on the ledger of the second, and proves
which secret opens a ciphertext attested through a checkpoint.

```mermaid
flowchart TB
  crypto["Crypto.lean<br/>the primitives<br/>and their premises"]
  circuit["Circuit.lean<br/>encryption, decryption,<br/>the circuit's relation,<br/>the proof system"]
  policy["Policy.lean<br/>the minting policy,<br/>the ledger,<br/>the verifier's check"]
  toy["Toy.lean<br/>a concrete instance<br/>and the four refutations"]
  bytes["ByteFormat.lean<br/>the bounded byte format"]
  poseidon["Poseidon.lean<br/>permutation and sponge"]
  axioms["Axioms.lean<br/>prints what every<br/>main theorem<br/>depends on"]

  crypto -- "imported by" --> circuit
  circuit -- "imported by" --> policy
  policy -- "imported by" --> toy
  circuit -- "imported by" --> bytes
  bytes -- "imported by" --> poseidon
  toy -- "audited by" --> axioms
  bytes -- "audited by" --> axioms
```

```mermaid
flowchart TB
  checkpoint["Checkpoint.lean<br/>the ledger, its premises,<br/>the six transitions"]
  history["CheckpointHistory.lean<br/>what every reachable<br/>history satisfies"]
  circuit["Circuit.lean<br/>the encryption<br/>equations"]
  checkpointToy["CheckpointToy.lean<br/>every transition run,<br/>a counterexample<br/>for each rule"]
  attestation["CheckpointAttestation.lean<br/>the statement, the policy,<br/>the name, the verifier"]
  decryption["CheckpointDecryption.lean<br/>which secret opens<br/>an attested ciphertext"]
  toy["Toy.lean<br/>primitives on<br/>whole numbers"]
  attestationToy["CheckpointAttestationToy.lean<br/>the worked example and<br/>a counterexample for<br/>each rule and premise"]

  checkpoint -- "imported by" --> history
  history -- "imported by" --> checkpointToy
  history -- "imported by" --> attestation
  circuit -- "imported by" --> attestation
  attestation -- "imported by" --> decryption
  decryption -- "imported by" --> attestationToy
  checkpointToy -- "imported by" --> attestationToy
  toy -- "imported by" --> attestationToy
```

The first diagram is the guarantee for a fixed key. The second is the two checkpoint groups: the
files about attestation through a checkpoint import both the encryption equations and the
checkpoint ledger. `Axioms.lean` audits `CheckpointToy.lean` and `CheckpointAttestationToy.lean`
in the way it audits the files of the first diagram, and `CheckpointMints.lean` prints the mints
of the worked example.

| File | Defines | Proves |
|---|---|---|
| `Crypto.lean` | scalars, points, field elements, digests and names; scalar multiplication, masking arithmetic, the pad, the two hashes, the name | both sides of the key agreement reach the same point |
| `Circuit.lean` | masking and unmasking, ciphertexts, encryption and decryption, the statement, the witness, the circuit's relation, the proof system | decryption undoes encryption; honest encryption satisfies the circuit; the key holder recovers a preimage |
| `Policy.lean` | the mint request, the redeemer (an attestation or a burn), the policy, the ledger, what "reachable" and "attested" mean | a burn leaves the ledger as it was; every minted name had a verifying proof; soundness for the verifier; an honest sender can be attested |
| `ByteFormat.lean` | bounded bytes, field words, point checks, public inputs and hash frames | decryption and decoding recover the exact bytes, and accepted word and frame encodings are unique |
| `Poseidon.lean` | round constants, mixing matrix, permutation and sponge | executable checks match the reference permutation and all three hash frames |
| `Toy.lean` | every primitive on whole numbers, a proof system that shows the witness | one mint really happens; two requests are refused; two tokens are refused; a pure burn is accepted and erases nothing, a burn mixed with a mint is refused; each constraint group is necessary |
| `Checkpoint.lean` | outputs, transactions and signers; the ledger and its premises; the six checkpoint transitions as named obligations; weakened rules; what "reachable", "genuine", "live" and "terminal" mean | nothing: it only defines, so that every rule exists before any proof |
| `CheckpointHistory.lean` | the invariant of reachable states | each identity starts once with both consents; one token and one live checkpoint; every spend has consent; every position is used once; senders do not block each other; a position keeps its key |
| `CheckpointToy.lean` | a protected address, a key holder, two senders, a stranger and a commitment scheme on small numbers | every transition really runs; one counterexample for each rule and for each premise |
| `CheckpointAttestation.lean` | the public statement and the private witness of the checkpoint circuit and the relation between them; how a root is opened; the name of an attestation; the request; the attestation policy as five named checks; weakened policies; the chain with its mints; the verifier's check | nothing: it only defines |
| `CheckpointDecryption.lean` | the record of what the attestation policy checked | a matching mint identifies its checkpoint and binds the ciphertext; the derived secret opens it; every attested position has a provisioned secret; a public key encrypts at most one unit; an honest sender with a key left can attest; a burn and every later transaction keep an earlier match |
| `CheckpointAttestationToy.lean` | the primitives of `Toy.lean` on the setting of `CheckpointToy.lean`: derived secrets, a membership path, a proof that shows the witness | every premise holds; the worked example runs and is printed; one counterexample for each check, each part of the relation and of the name, and each premise |

`Axioms.lean` lists theorems of every file but three. `Poseidon.lean` has executable
comparisons and states no theorem, and `Checkpoint.lean` and `CheckpointAttestation.lean` only
define. It reaches the files through `VerifiableEncryption.lean`, which only imports them.
`CheckpointMints.lean` is not part of the model: it prints the mints of the worked example.

The model uses no library beyond Lean's own core, and Lean version 4.27.0. Every concrete run is
checked by the kernel through `decide`. `native_decide`, which trusts compiled code, is not used.

## How to read it

### Primitives are abstract, premises are explicit

The abstract construction takes Jubjub, Poseidon, Blake2b and Groth16 as parameters.
The byte-format modules separately define concrete Jubjub point checks and the Poseidon sponge. `Crypto` is a list of types, operations and **premises**:

```lean
structure Crypto where
  Scalar : Type
  Point : Type
  Field : Type
  …
  smul : Scalar → Point → Point
  mul : Scalar → Scalar → Scalar
  /-- Premise: multiplying twice is multiplying by the product. -/
  smul_smul : ∀ a b P, smul a (smul b P) = smul (mul a b) P
  …
```

`smul` is an operation: it takes a scalar and a point and gives a point. `smul_smul` is a
premise: a property the operation is required to have. The symbol `∀` reads "for all".

Every theorem of the guarantee for a fixed key begins, in effect, with "for any `C : Crypto`…".
It is therefore
proved for *every* choice of primitives that honours the premises, and its proof can use nothing
about the primitives except the premises. [Premises and limits](premises.md) lists them and says
which real primitive is expected to honour each.

The proof system is treated the same way. `ProofSystem` has a type of proofs, a `verify`
function, and two premises taken from the
[properties of a proof system](../tutorial/zero-knowledge.md#what-a-proof-guarantees):
`knowledge_sound` and `complete`.

### The chain is a list of names

For a fixed key the model of the chain is deliberately small. A transaction shows the policy its
**entries**: a
list of names with signed quantities, positive for a mint and negative for a burn. The **ledger**
is the list of every name ever minted under the policy. One **step** is one transaction the
policy accepted; it appends the names with a positive quantity to the ledger. A ledger is
**reachable** when it can be obtained from the empty ledger by such steps. A ciphertext and a
hash are **attested** when their name is in the ledger.

The policy accepts two kinds of transaction, told apart by the redeemer:

```lean
def policy (key : C.Point) : Redeemer C P → Entries C → Bool
  | .attest r, entries =>
      P.verify (r.statement C P key) r.proof && decide (entries = [(r.name C P, 1)])
  | .burn, entries =>
      !entries.isEmpty && entries.all (fun entry => decide (entry.2 < 0))
```

An attestation needs a verifying proof and entries that are exactly one token, quantity `1`, with
the request's name. A burn needs entries that are not empty and all negative. A burn therefore
appends nothing to the ledger, and nothing is ever removed from it: the mint is all the verifier
looks for, and it survives every later burn.

### Reading a theorem

The main theorem, as written:

```lean
theorem verifier_soundness {sk : C.Scalar} {l : Ledger C} {ct : Ciphertext C}
    {h : C.Field}
    (hreach : Reachable C P (C.publicKey sk) l)
    (hattested : Attested C l ct h) :
    C.hash (decrypt C sk ct) = h
```

Read from the top: for any secret `sk`, ledger `l`, ciphertext `ct` and hash `h`; *given* that
`l` is reachable under the policy whose key is the public key of `sk`, and *given* that `ct` and
`h` are attested on `l`; *then* the hash of the decryption of `ct` under `sk` is `h`. Everything
before the last colon is an assumption; what follows it is the conclusion.

## The theorems in plain words

These are the theorems of the guarantee for a fixed key. The theorems about checkpoints are under
[What every reachable history satisfies](#what-every-reachable-history-satisfies).

Each row gives the reader's situation first, then the theorem that covers it.

| Who, and what they rely on | Statement | Name |
|---|---|---|
| Sender and key holder: they reach the same secret | the key holder's `sk·E` and the sender's `e·pk` are the same point | `shared_secret` |
| Key holder: decrypting works | decrypting, with the secret key, a plaintext encrypted to the matching public key gives back that plaintext | `decrypt_encrypt` |
| Honest sender: its proof will exist | an honest encryption, with its ephemeral point, digest and hash as the statement, satisfies all four constraint groups | `encrypt_satisfies_circuit` |
| Key holder: a satisfied circuit means a readable ciphertext | if the key belongs to `sk` and the circuit holds for a statement, then any ciphertext with the statement's ephemeral point and a body with the statement's digest decrypts under `sk` to the witness's plaintext, and that plaintext has the statement's hash | `key_holder_recovers_preimage` |
| Verifier: a burn erases nothing | an accepted burn leaves the ledger exactly as it was | `burn_keeps_the_ledger` |
| Verifier: nothing is on the ledger without a proof | on a reachable ledger, every name came from a request whose proof verified for the policy's key | `every_name_has_a_proof` |
| Verifier: what an attestation means | on a reachable ledger, an attested ciphertext decrypts, under the secret of the policy's key, to a plaintext with the attested hash | `verifier_soundness` |
| Honest sender: it can always be attested | from any reachable ledger, any plaintext encrypted to the policy's key can be attested | `honest_encryption_can_be_attested` |

`honest_encryption_can_be_attested` quantifies over every list of abstract fields.
The bounded byte format supplies only five-field encodings of at most 93 data bytes.
`ByteFormat.decrypt_encoded` proves exact salt and byte recovery through encryption,
decryption and decoding when the field is `Fin modulus`. `ByteFormat.pack_of_decode` excludes a second encoding of that result.

How the main theorem is assembled:

```mermaid
flowchart TB
  attested["A name is on<br/>a reachable ledger"]
  proof["Some request with<br/>that name had<br/>a verifying proof"]
  parts["The request spoke about<br/>this ephemeral point,<br/>digest and hash"]
  witness["A witness satisfies the<br/>four constraint groups"]
  result["The key holder decrypts<br/>to a plaintext<br/>with that hash"]

  attested -- "every_name_has_a_proof" --> proof
  proof -- "premise: one name,<br/>one triple" --> parts
  parts -- "premise: knowledge<br/>soundness" --> witness
  witness -- "key_holder_recovers_preimage" --> result
```

## The theorems that show the model is not empty

A theorem that assumes premises proves nothing if the premises contradict each other. `Toy.lean`
builds a concrete instance in which every premise holds, and runs it. The numbers are followed by
hand on [A worked example with small numbers](worked-example.md).

| Statement | Name |
|---|---|
| starting from the empty ledger, one attestation mint is accepted | `Toy.one_mint_is_reachable` |
| after it, the ciphertext and its hash are attested | `Toy.the_run_attests_the_ciphertext` |
| a request claiming another hash is refused | `Toy.wrong_hash_is_refused` |
| the same request under another key's policy is refused | `Toy.other_key_is_refused` |
| an attestation that mints two tokens is refused | `Toy.two_tokens_are_refused` |
| after the mint, a pure burn of the token is accepted | `Toy.mint_then_burn_is_reachable` |
| after that burn, the ciphertext and its hash are still attested | `Toy.burn_after_mint_keeps_the_attestation` |
| a burn that also mints another name is refused | `Toy.burn_with_a_mint_is_refused` |
| a burn with no entries is refused | `Toy.empty_burn_is_refused` |

## The four refutations

For each of the circuit's four constraint groups, the model defines the circuit *without* that
group and exhibits, in the toy instance, a statement the weakened circuit accepts while the key
holder decrypts to something whose hash is not the attested one. Each group is therefore
necessary: this is the formal content of
[a missing constraint is a hole](../tutorial/zero-knowledge.md#a-missing-constraint-is-a-hole).

| Group removed | What the cheating sender does | Name | Followed by hand |
|---|---|---|---|
| the ephemeral point is `e·G` | publishes a point unrelated to the pads | `Toy.ephemeral_binding_is_necessary` | [The forged ephemeral point](worked-example.md#the-forged-ephemeral-point) |
| the body is the plaintext masked with the pads | publishes an arbitrary body | `Toy.masking_is_necessary` | [A body that masks nothing](worked-example.md#a-body-that-masks-nothing) |
| the digest of the body is the public digest | declares the digest of another body | `Toy.digest_binding_is_necessary` | [A digest of something else](worked-example.md#a-digest-of-something-else) |
| the hash of the plaintext is the public hash | declares another hash | `Toy.hash_binding_is_necessary` | [A hash of something else](worked-example.md#a-hash-of-something-else) |

[The circuit, constraint by constraint](circuit.md) describes the same four cases in terms of the
real design.

## The checkpoint model

*Background: [Outputs and transactions](../tutorial/cardano.md#outputs-and-transactions),
[Minting policies](../tutorial/cardano.md#minting-policies) and
[Spending scripts and required signatures](../tutorial/cardano.md#spending-scripts-and-required-signatures).*

### The story behind checkpoints

A key holder does not want every sender to encrypt to one key for ever. With each sender it
creates a **checkpoint**: an output at a protected address that holds one token, a commitment to
an ordered list of one-time public keys, and a counter of the positions already used. The sender
spends the checkpoint at every attestation, and the checkpoint comes back with its counter one
higher.

Three readers have a question each:

- **A sender:** can anyone else use the sender's positions, close the checkpoint or take it over?
- **A key holder:** can a sender or a stranger attest under a root the key holder never installed,
  or use a position twice?
- **A second sender:** can the first sender block the second?

`Checkpoint.lean` defines the ledger and the rules, `CheckpointHistory.lean` answers the three
questions with theorems, and `CheckpointToy.lean` runs every transition and shows, with one
counterexample for each rule, what goes wrong when that rule is left out.

!!! note "Two parts"
    This part of the model says who can spend a checkpoint and why a position cannot be used
    twice. It knows nothing of ciphertexts: here a mint is a unit for a checkpoint identity and a
    position. Which secret opens a ciphertext attested through a checkpoint is proved in the next
    part, [Attestation through a checkpoint](#attestation-through-a-checkpoint), which builds on
    this one. The guarantee for a fixed key, described above, depends on neither.

### A checkpoint and its life

```mermaid
stateDiagram-v2
  state "Live checkpoint" as Live
  state "Ended identity" as Ended
  [*] --> Live: onboarding
  Live --> Ended: close or retirement
  Ended --> [*]: never attests again
  note right of Live
    Attestation, refill and change of owner
    spend it and recreate it
  end note
```

The diagram reads from the top: onboarding creates the checkpoint, the three continuing spends
named in the note recreate it, and a close or a retirement ends its identity for good.

A checkpoint is **genuine** (`Genuine`) when it sits at the protected address and carries its
data and exactly the one token that its data names. The token is named after the **checkpoint
identity**: the hash of the output reference that onboarding consumed. The output reference
changes at every spend. The identity never changes, not even when the sender changes signing
key.

Anyone can put the same data at the protected address without the token. That output is not a
checkpoint: the rules refuse to spend it
(`Toy.anyone_can_place_a_lookalike_and_it_cannot_attest`). The validator also refuses an output at
the protected address that comes without data or without an action, since it would have
nothing to judge (`Toy.a_protected_spend_without_an_action`).

| Field of the data (`Checkpoint`) | Meaning |
|---|---|
| `identity` | the hash of the output reference consumed at onboarding, and the name of the token |
| `owner` | the hash of the sender's verification key |
| `root` | the commitment to the one-time public keys |
| `rangeStart`, `rangeEnd` | the positions the root commits to: from the start up to, but excluding, the end |
| `counter` | the next unused position |
| `payee` | the address the locked ada returns to |

The key a checkpoint offers at a position is the leaf at the offset `position − rangeStart`. The
model checks that the position lies in the range before it subtracts (`Checkpoint.offset`,
`Setting.keyAt`).

### The ledger the model runs on

```mermaid
flowchart TB
  tx["Transaction<br/>spending inputs, reference inputs,<br/>collateral, outputs,<br/>mint, burn, signers"]
  ledger["Ledger checks<br/>inputs are unspent,<br/>tokens are conserved,<br/>the mint is net"]
  scripts["Script obligations<br/>one named check for<br/>each rule of a transition"]
  accepted["Accepted"]
  state["Unspent outputs<br/>after the transaction"]
  history["History<br/>every accepted transaction<br/>as its scripts saw it"]
  refused["Refused<br/>nothing changes"]

  tx -- "submitted" --> ledger
  ledger -- "admitted" --> scripts
  ledger -- "not admitted" --> refused
  scripts -- "every check holds" --> accepted
  accepted -- "spent outputs out,<br/>new outputs in" --> state
  accepted -- "appended to" --> history
  scripts -- "a check fails" --> refused
```

A transaction lists its spending inputs, its reference inputs, its collateral, its outputs, the
units it mints and burns, and its signers. The state of the chain is the list of unspent outputs
together with every accepted transaction as its scripts saw it. The **positive mint history**
(`State.minted`) is read from that list, so a unit that is burned later is still counted.

An **ordinary transaction** spends no output at the protected address and mints neither a
checkpoint token nor an attestation unit. It meets every obligation whatever outputs it creates,
at the protected address too (`the_scripts_accept_an_ordinary_transaction`). The model guards
nothing at ordinary addresses, not even with a signature, so the theorems hold against anyone
who can spend any ordinary output.

The ledger is assumed to keep eight premises. Each is a switch on `Ledger`, the eight together
are `Ledger.Premises`, and every theorem about histories takes them as a hypothesis. For each
one a counterexample shows what a ledger without it would let through.

| Ledger premise | Field of `Ledger` | Without it |
|---|---|---|
| An output reference identifies a unique output | `referencesAreUnique` | `Toy.references_that_are_not_unique_let_an_identity_start_twice` |
| An output is spent at most once | `outputsAreSpentOnce` | `Toy.spending_an_output_twice_leaves_the_position_reusable` |
| A reference input stays unspent | `referenceInputsStayUnspent` | `Toy.a_reference_input_that_is_consumed_destroys_the_checkpoint` |
| Tokens are conserved across inputs, outputs, mint and burn | `tokensAreConserved` | `Toy.a_ledger_that_copies_a_token_forks_the_checkpoint` |
| A token is minted only under its policy | `mintingRunsThePolicy` | `Toy.a_token_minted_without_its_policy_forks_the_checkpoint` |
| Spending a script output runs its validator | `spendingRunsTheValidator` | `Toy.a_spend_that_bypasses_the_validator` |
| Each script sees its own transaction's spending inputs, reference inputs, outputs, mint and signers | `scriptsSeeTheirOwnTransaction` | `Toy.crediting_another_transactions_spend_leaves_the_position_reusable` |
| The mint field holds one net quantity for each asset, so no asset is both minted and burned in one transaction | `mintIsNet` | `Toy.a_mint_field_that_is_not_net_records_a_unit_nobody_holds` |

Four more premises are about hashes, commitments and key derivation. They are on
[Premises and limits](premises.md#premises-of-the-checkpoint-model), and each has a
counterexample too: see [The premises about keys](#the-premises-about-keys).

### The six transitions

Each transition is a group of named obligations on one transaction (`Obligation`,
`Transition.obligations`). A transaction is accepted when the ledger admits it and every
obligation holds (`accepts`). All obligations are defined before any theorem is stated.

| Transition | Who signs | What the transaction must do |
|---|---|---|
| **Onboarding** | the key holder and the sender | consume the output whose reference hashes to the identity; mint exactly one checkpoint token of that name; create an output that receives it, at the protected address, holding nothing else, under data that names it; record the sender as owner; start the counter at zero and the range at the counter |
| **Attestation** | the current sender | spend the genuine checkpoint and no other; mint exactly one unit for this identity and its counter; recreate the checkpoint at the protected address with the same token, identity, owner, root, range and payee, with at least the same ada, and with the counter one higher |
| **Refill** | the key holder and the current sender | recreate the checkpoint with the same token, identity, owner, counter and payee and at least the same ada, under a root for a new range that starts at the counter; mint no unit. A refill is valid before the range is used up and when it is |
| **Change of owner** | the current sender | recreate the checkpoint with the signing key the action names as owner, at least the same ada and everything else unchanged; mint no unit |
| **Close** | the current sender | burn the token and pay the locked ada to the payee. No output can then hold the token |
| **Retirement** | the key holder alone | burn the token and pay the locked ada to the payee |

Every installation of a root, at onboarding and at refill, requires a range that is not empty
and fits the tree, and a root of the commitment scheme. After a lost signing key the key holder
retires the checkpoint and onboards the sender again with a fresh signing key. That consumes a
fresh output, so the new checkpoint has a fresh identity
(`Toy.a_retirement_and_a_fresh_onboarding_run`).

The match between spent checkpoints and minted units is stated once
(`Obligation.unitsMatchAttestingSpends`): the units a transaction mints are exactly the
identities and counters of the checkpoints it spends to attest, each once, and a transaction
that attests spends exactly one checkpoint. The checkpoint validator can enforce it from the
side of the spend and the attestation policy from the side of the mint. A transaction that
attests for two checkpoints is refused even with a unit for each, and so is one that attests
for one checkpoint and refills another
(`Toy.one_transaction_cannot_attest_for_two_checkpoints`). A unit carries a checkpoint identity
and a position and nothing else here. The name that also binds the ciphertext is defined under
[The name and the verifier's check](#the-name-and-the-verifiers-check).

```mermaid
sequenceDiagram
  participant S as Sender
  participant L as Ledger
  participant R as Checkpoint rules
  S->>L: spend the checkpoint, mint one unit, sign
  L->>L: the checkpoint is unspent, tokens are conserved
  L->>R: show this transaction and nothing else
  R->>R: the input is a genuine checkpoint
  R->>R: its owner signed
  R->>R: one unit for its identity and counter
  R->>R: the successor differs by the counter only
  R-->>L: accept
  L-->>S: checkpoint recreated, unit in the history
```

The sequence shows one attestation. The ledger checks what any transaction needs, shows the
rules this transaction only, and applies it when every obligation holds.

`Follows` says in one place what each continuing action makes of the data: an attestation moves
the counter by one and changes nothing else, a refill keeps the identity, the owner, the counter
and the payee and starts its range at the counter, and a change of owner replaces the owner and
changes nothing else.

### What every reachable history satisfies

A state is **reachable** when accepted transactions lead to it from the empty chain
(`Reachable`). Every theorem below is proved for the full rule (`Rules.full`) on a ledger that
keeps its premises, and, where an identity has to be unique, for a hash that binds the output
reference (`Setting.HashBinds`). The proofs share one invariant of reachable states
(`Invariant`).

Under each group a second table lists the rules and premises the group needs. Each row drops or
weakens exactly the one named in its first column, keeps all the others, and names the checked
counterexample: a story the weakened rule accepts, that the full rule on a sound ledger refuses,
and that breaks a theorem of the group (`Toy.Refuted`). Two rows have another shape, and each
says so: the transaction that only reads a checkpoint, and the onboarding that creates no
checkpoint.

#### Each identity starts once, and every root is the key holder's

| Reader's question | Statement | Name |
|---|---|---|
| Can an identity be started twice? | each checkpoint token is minted at most once | `each_identity_starts_once` |
| Did both parties agree to it? | a transaction that mints a checkpoint token is signed by the key holder and consumes the output the token is named after; some output receives the token, and every output that receives it is a genuine checkpoint whose recorded owner signed and whose counter is zero | `onboarding_has_both_consents` |
| Whose root does a mint use? | every unit was minted by a transaction that spent, to attest, the genuine checkpoint of that identity at that position, and an earlier transaction that the key holder signed created a genuine checkpoint with that identity, root and range | `every_root_used_by_a_mint_was_installed_by_the_key_holder` |

| Weakened | The accepted story | Counterexample |
|---|---|---|
| a spent output at the protected address carries data and an action | a stranger spends the checkpoint with no action, nothing is judged, and the stranger takes the output and the token | `Toy.a_protected_spend_without_an_action` |
| a spent checkpoint holds one token of its identity's name | a stranger places the data without a token, attests, and a unit exists under a root the key holder never installed | `Toy.data_without_the_token_lets_a_stranger_install_a_root` |
| that token is the key holder's checkpoint token | the same, with a token of that name from another policy | `Toy.a_token_of_another_policy_lets_a_stranger_install_a_root` |
| onboarding consumes the output its token is named after | after a close the same token is minted from another output, and position zero is minted twice | `Toy.without_the_named_reference_a_closed_identity_starts_again` |
| premise: the hash binds the output reference | with a hash that gives every reference one identity, the full rule accepts that same story | `Toy.a_hash_that_does_not_bind_lets_a_closed_identity_start_again` |
| ledger premise: an output reference is unique | one reference is consumed by two onboardings | `Toy.references_that_are_not_unique_let_an_identity_start_twice` |
| the key holder signs onboarding | a checkpoint is live that the key holder never signed for | `Toy.onboarding_without_the_key_holders_signature` |
| the sender signs onboarding | a checkpoint is live whose recorded owner never signed | `Toy.onboarding_without_the_senders_signature` |
| onboarding locks the token at the protected address | the token goes to a wallet and comes back under a root of its holder's choosing | `Toy.a_token_that_is_not_locked_at_onboarding_returns_under_any_root` |
| onboarding locks the token alone | the token is locked next to another token, and the output that holds it is no checkpoint | `Toy.a_token_locked_with_another_token_is_no_checkpoint` |
| onboarding locks the token under data that names it | the data names another identity, and the output that holds the token is no checkpoint | `Toy.a_token_locked_under_another_name_is_no_checkpoint` |
| onboarding creates an output that receives the token | another shape: a sound ledger already enforces this, because a token that is minted, conserved and not burned in the same transaction is in an output. On a ledger whose mint field is not net the key holder mints and burns the token in one transaction, alone: with the obligation that ledger refuses it, without it an identity starts and ends with no sender and no checkpoint | `Toy.an_onboarding_that_creates_no_checkpoint_needs_no_sender` |
| the key holder signs a refill | the sender installs a root and the next mint uses it | `Toy.a_refill_without_the_key_holders_signature` |
| an attestation keeps the root | an attestation replaces the root and the next mint uses it | `Toy.an_attestation_that_replaces_the_root` |
| a change of owner keeps the root | a change of owner replaces the root and the next mint uses it | `Toy.a_change_of_owner_that_replaces_the_root` |

#### One token, one live checkpoint, until close or retirement

| Reader's question | Statement | Name |
|---|---|---|
| Can a checkpoint fork? | two unspent outputs that hold the same checkpoint token are the same output | `at_most_one_output_holds_a_checkpoint_token` |
| Can the token sit under other data? | an unspent output that holds a checkpoint token is a genuine checkpoint | `a_token_holder_is_a_genuine_checkpoint` |
| Can a live checkpoint disappear? | after any accepted transaction a live checkpoint is still live with the same identity, unless that transaction spends it to close or to retire it and burns its token | `a_live_checkpoint_continues_until_close_or_retirement` |
| What does a close or a retirement leave? | after an accepted close or retirement of a live checkpoint its identity is terminal: it started, and no unspent output holds its token | `a_close_or_retirement_ends_the_identity` |
| Can an ended identity come back? | a terminal identity stays terminal, and no unit is ever minted for it again | `a_terminal_identity_never_attests_again` |

| Weakened | The accepted story | Counterexample |
|---|---|---|
| onboarding mints one unit | two units are minted and two genuine checkpoints are live | `Toy.onboarding_that_mints_two_units_forks_the_checkpoint` |
| ledger premise: tokens are conserved | a stranger's transaction copies the token | `Toy.a_ledger_that_copies_a_token_forks_the_checkpoint` |
| ledger premise: a token is minted only under its policy | a stranger mints a second token under data of their own | `Toy.a_token_minted_without_its_policy_forks_the_checkpoint` |
| a continuing spend has a successor | an attestation burns the token and leaves nothing | `Toy.a_missing_successor_loses_the_checkpoint` |
| the successor keeps the identity | the successor's data names another identity than its token | `Toy.a_renamed_successor_loses_the_checkpoint` |
| the successor stays at the protected address | the successor goes to a wallet | `Toy.a_redirected_successor_loses_the_checkpoint` |
| the successor holds the token and nothing else | the successor holds a second token and is no longer recognised | `Toy.a_successor_with_other_tokens_loses_the_checkpoint` |
| a close burns the token | the token is released, locked again with counter zero, and position zero is minted twice | `Toy.a_close_that_releases_the_token_lets_it_return` |
| a retirement burns the token | the same, after a retirement | `Toy.a_retirement_that_releases_the_token_lets_it_return` |

#### Consent, the owner and the locked ada

| Reader's question | Statement | Name |
|---|---|---|
| Who can spend a checkpoint? | every spend of a genuine checkpoint is signed by the owner recorded in it, unless it is a retirement signed by the key holder | `every_checkpoint_spend_has_consent` |
| Who agrees to new keys? | a refill is also signed by the key holder | `every_refill_has_the_key_holders_consent` |
| Who can revoke a sender? | a retirement is signed by the key holder, whoever else signs | `every_retirement_has_the_key_holders_consent` |
| What can a spend change? | when a transaction spends a genuine checkpoint and creates a genuine checkpoint of the same identity, the new data is what the action makes of the old (`Follows`) | `a_successor_follows_its_action` |
| When does the owner change? | only through a change of owner, and then to the signing key the action names | `the_owner_changes_only_by_a_change_of_owner` |
| Can a spend take the locked ada? | when a transaction spends a genuine checkpoint and creates its genuine successor, the successor holds at least the ada the spent checkpoint held | `a_continuing_spend_keeps_the_locked_ada` |
| Where does the locked ada go? | a close or a retirement pays, to the payee recorded in the checkpoint, at least the ada of every checkpoint the transaction ends for that payee | `a_terminal_spend_returns_the_locked_ada` |

| Weakened | The accepted story | Counterexample |
|---|---|---|
| the sender signs an attestation | a stranger uses the position | `Toy.an_attestation_without_the_senders_signature` |
| the sender signs a refill | the key holder replaces the sender's keys alone | `Toy.a_refill_without_the_senders_signature` |
| the sender signs a close | a stranger ends the checkpoint | `Toy.a_close_without_the_senders_signature` |
| the sender signs a change of owner | a stranger takes the checkpoint | `Toy.a_change_of_owner_without_the_senders_signature` |
| the key holder signs a retirement | a stranger revokes the sender | `Toy.a_retirement_without_the_key_holders_signature` |
| ledger premise: spending a script output runs its validator | a stranger takes the output and the token | `Toy.a_spend_that_bypasses_the_validator` |
| an attestation keeps the owner | an attestation installs another key, which then attests without the sender | `Toy.an_attestation_that_changes_the_owner` |
| a refill keeps the owner | a refill installs another key, which then attests without the sender | `Toy.a_refill_that_changes_the_owner` |
| a change of owner installs the key it names | the former key stays and spends after the change | `Toy.the_former_owner_spends_after_a_change_of_owner` |
| a close pays the payee | the payment goes elsewhere | `Toy.a_close_that_pays_someone_else` |
| a retirement pays the payee | the payment goes elsewhere | `Toy.a_retirement_that_pays_someone_else` |
| the successor keeps the payee | an attestation changes the payee and the close pays the new one | `Toy.a_successor_that_changes_the_payee` |
| the successor keeps the locked ada | an attestation empties the checkpoint and the close has nothing to return | `Toy.a_successor_that_holds_less_ada` |

#### Every position once, and a counter that never goes back

| Reader's question | Statement | Name |
|---|---|---|
| Which positions are used? | for a live checkpoint, every position below its counter has exactly one unit in the mint history, and no position at or above it has one | `positions_below_the_counter_are_minted_once` |
| Can a position be used twice? | no identity and position ever has two units, live or ended | `no_position_is_minted_twice` |
| Can the counter go back? | a checkpoint that is live now and live later has a counter at least as large later | `the_counter_never_decreases` |

| Weakened | The accepted story | Counterexample |
|---|---|---|
| an attestation moves the counter forward | the counter stays, and position zero is minted twice | `Toy.an_unchanged_counter_permits_reuse` |
| an attestation moves the counter forward | the counter goes back, and position zero is minted twice | `Toy.a_rewound_counter_permits_reuse` |
| an attestation moves the counter by one | the counter is two and position one has no unit | `Toy.a_skipped_counter_leaves_a_gap` |
| onboarding starts the counter at zero | the counter is one and position zero has no unit | `Toy.a_nonzero_initial_counter_invents_history` |
| a change of owner keeps the counter | the counter is reset and position zero is minted twice | `Toy.a_change_of_owner_that_resets_the_counter` |
| a refill keeps the counter | the counter is rewound and position zero is minted twice | `Toy.a_refill_that_rewinds_the_counter` |
| the match counts: units and attesting spends only have to cover each other | one spend mints two units for its position | `Toy.a_second_unit_counts_the_position_twice` |
| the match credits a unit to any spent checkpoint, whatever its action | a refill mints a unit while the counter stays at zero | `Toy.a_refill_that_also_mints` |
| the same | a change of owner mints a unit while the counter stays at zero | `Toy.a_change_of_owner_that_also_mints` |
| the match also credits a checkpoint among the reference inputs | a stranger mints position zero twice by reading the checkpoint, which stays unspent | `Toy.crediting_a_reference_input_leaves_the_position_reusable` |
| ledger premise: a script sees its own transaction | a later transaction mints position zero again on the strength of an earlier spend | `Toy.crediting_another_transactions_spend_leaves_the_position_reusable` |
| ledger premise: an output is spent at most once | the spent checkpoint attests position zero again | `Toy.spending_an_output_twice_leaves_the_position_reusable` |

#### Each advance has its own mint, and senders do not block each other

| Reader's question | Statement | Name |
|---|---|---|
| Does every unit have its spend? | in every accepted transaction the units minted for an identity and a position are as many as the checkpoints of that identity and position spent to attest, and that is at most one | `units_match_attesting_spends` |
| Does every advance have its unit? | a transaction that spends a genuine checkpoint to attest mints exactly one unit for that checkpoint's own identity and counter | `each_advance_accounts_for_its_own_mint` |
| How many checkpoints does an attestation spend? | a transaction that spends a genuine checkpoint to attest spends no other genuine checkpoint | `a_transaction_that_attests_spends_one_checkpoint` |
| Can a refill or a change of owner mint? | a transaction that spends a genuine checkpoint with any action but attest mints no attestation unit at all | `only_an_attestation_mints` |
| Is a unit in the history a real mint? | every token a transaction mints is held by one of its outputs | `every_minted_token_reaches_an_output` |
| Can a transaction touch a checkpoint it does not spend? | a transaction leaves every unspent output it does not spend where it was, unchanged | `an_untouched_output_stays` |
| Can one transaction block another? | an accepted transaction stays accepted after another transaction that spends none of its spending inputs, reference inputs or collateral | `a_disjoint_spend_stays_enabled` |
| What if two transactions spend the same output? | once one is accepted the other is refused | `competing_spends_exclude_each_other` |

| Weakened | The accepted story | Counterexample |
|---|---|---|
| the match asks an attesting spend only that some unit is minted | two checkpoints advance on one unit, and the second has counter one with no unit at position zero | `Toy.one_mint_for_two_checkpoints_costs_the_second_its_position` |
| the match counts units but lets a transaction attest for several checkpoints | one transaction attests for two checkpoints, with a unit for each | `Toy.without_the_limit_one_transaction_attests_for_two_checkpoints` |
| ledger premise: the mint field is net | an attestation mints its unit and burns it in the same transaction: the history counts a unit that no output ever held | `Toy.a_mint_field_that_is_not_net_records_a_unit_nobody_holds` |
| ledger premise: a reference input stays unspent | a stranger who only reads the first sender's checkpoint destroys it. Another shape: on a sound ledger the same transaction is accepted and leaves it live | `Toy.a_reference_input_that_is_consumed_destroys_the_checkpoint` |

The full rule refuses the transactions of the first two rows. Two senders with their own
checkpoints attest in either order with the same result for each
(`Toy.independent_senders_attest_in_either_order`).

#### The next key is found by its position

| Reader's question | Statement | Name |
|---|---|---|
| Is the range of a live checkpoint usable? | a live checkpoint has a range that is not empty, fits the tree, has a root of the commitment scheme and starts at or before the counter, and that root and range were installed by a transaction the key holder signed | `a_live_checkpoint_has_an_installed_range` |
| Is there a key for the next position? | while a live checkpoint has a position left, that position selects a leaf of its root. This also needs the premise that a root opens at every offset below the capacity | `the_next_position_has_a_leaf` |
| Does a position keep its key? | an attestation and a change of owner leave every position with the key it had; a refill keeps the counter and starts its new range there | `a_position_keeps_its_key_until_a_refill` |
| Which key is at a position? | under the provisioning premise, every position of a live checkpoint's range holds the public key derived for its identity and that position | `every_installed_position_holds_its_derived_key` |
| Can two positions share a key? | under the provisioning premise and the premise that derivation separates pairs, two different pairs of live identity and installed position hold different public keys | `distinct_positions_hold_distinct_keys` |

| Weakened | The accepted story | Counterexample |
|---|---|---|
| an attestation keeps the range | the range is shifted, and position one selects the key of position zero | `Toy.an_attestation_that_shifts_the_range` |
| a change of owner keeps the range | the range is shifted, and the next position has no leaf | `Toy.a_change_of_owner_that_shifts_the_range` |
| a refill starts at the counter | the range starts beyond the counter, and the next position has no leaf | `Toy.a_refill_that_starts_beyond_the_counter` |
| the first range starts at the counter | the first position has no leaf | `Toy.an_onboarding_range_that_starts_beyond_the_counter` |
| an installed range fits the tree | position five is inside the range and selects nothing | `Toy.an_oversized_range_advertises_a_position_with_no_leaf` |
| an installed range is not empty | a refill at the end of the range delivers no key | `Toy.an_empty_refill_delivers_no_key` |
| an installed root is a root of the commitment scheme | even the first position has no path | `Toy.a_root_outside_the_commitment_domain_opens_nowhere` |

#### The premises about keys

The rules never look at a leaf, so no rule can stand in for the three premises about keys. For
each one, the full rule on a sound ledger accepts a story in which the premise fails, and the
conclusion of the theorem that assumes it fails with it.

| Premise weakened | What the accepted story shows | Counterexample |
|---|---|---|
| a root of the commitment scheme opens at every offset below the capacity (`Setting.RootsOpen`) | the checkpoint is live, a position is left, and the position selects no key | `Toy.a_root_that_does_not_open_leaves_the_next_position_without_a_key` |
| every root the key holder signs for holds the derived keys (`Provisioned`) | the key holder signs for a root with other keys, and position zero holds a key that is not the one derived for it | `Toy.a_root_with_other_keys_gives_a_position_another_key` |
| derivation gives distinct keys to distinct pairs (`Separates`) | the roots hold the derived keys, and the first positions of two senders hold the same key | `Toy.a_derivation_that_does_not_separate_gives_two_senders_one_key` |

With the three premises in force, the key theorems apply to a state where both senders'
checkpoints are live (`Toy.both_checkpoints_are_live_and_provisioned`,
`Toy.the_key_theorems_apply_to_two_live_checkpoints`).

Distinct positions hold distinct keys only under the provisioning premise and the premise that
derivation separates pairs. The key holder needs no private record of which key it gave to
whom: a key is a function of the seed, the checkpoint identity and the position.

### Every transition, run

`CheckpointToy.lean` fixes a protected address, a key holder, two senders, a stranger and a
commitment scheme on small numbers, and runs the rules. It is not secure: nothing in it is
hashed or signed.

| What is run | Name |
|---|---|
| onboarding, with both signatures and the named output consumed | `Toy.onboarding_runs` |
| an attestation: the counter is one and position zero has its unit | `Toy.attestation_runs` |
| a refill before the range is used up; position one keeps its derived key | `Toy.an_early_refill_runs` |
| a refill when the range is used up; position two gets its derived key | `Toy.a_refill_at_exhaustion_runs` |
| a change of owner; the new key attests and the former key is refused | `Toy.a_change_of_owner_runs` |
| a close; the token is burned and the payee receives the locked ada | `Toy.a_close_runs` |
| a retirement by the key holder alone, then a fresh onboarding | `Toy.a_retirement_and_a_fresh_onboarding_run` |
| an ended identity can neither start again nor attest | `Toy.a_closed_identity_cannot_start_again`, `Toy.a_closed_identity_cannot_attest` |
| two competing spends of one output: each is accepted alone, the second is refused | `Toy.of_two_competing_spends_one_is_refused` |
| a transaction that attests for two checkpoints is refused | `Toy.one_transaction_cannot_attest_for_two_checkpoints` |
| the key holder alone cannot start an identity by minting the token and burning it in the same transaction | `Toy.the_key_holder_cannot_start_an_identity_alone` |
| two senders attest in either order | `Toy.independent_senders_attest_in_either_order` |
| one story with all six transitions, both senders and a refill | `Toy.the_story_runs` |

The premises hold together in the toy instance (`Toy.the_sound_ledger_keeps_its_premises`,
`Toy.the_toy_hash_binds`, `Toy.the_toy_roots_open`, `Toy.the_toy_derivation_separates`,
`Toy.the_story_is_provisioned`), the state the story reaches is reachable
(`Toy.the_story_is_reachable`), and a theorem about histories applies to it
(`Toy.the_theorems_apply_to_the_story`). The checks the counterexamples use find nothing wrong
in the honest story (`Toy.the_story_breaks_nothing`). Every obligation belongs to one of the six
transitions (`Toy.every_obligation_belongs_to_a_transition`).

### What the checkpoint model leaves out

- **Which secret opens an attested ciphertext.** Not in this part: the unit carries a checkpoint
  identity and a position only. It is proved under
  [Attestation through a checkpoint](#attestation-through-a-checkpoint).
- **A mint beyond the installed end.** The checkpoint rules do not compare the counter with the
  end of the range. The attestation policy does, so such a mint is refused
  (`a_mint_past_the_installed_end_is_refused`), and the next part needs it:
  [The attestation policy](#the-attestation-policy).
- **Where the locked ada comes from.** A continuing spend never takes ada out of a checkpoint,
  and a close or a retirement pays what the checkpoint holds. Who provides that ada at
  onboarding is not modelled.
- **Guards at ordinary addresses.** The model lets anyone spend any output outside the
  protected address. The theorems hold all the same.
- **Bytes, scripts and costs.** No tree depth, no script and no transaction bytes are modelled.

## Attestation through a checkpoint

*Background: [The checkpoint model](#the-checkpoint-model),
[statement and witness](../tutorial/zero-knowledge.md#statement-and-witness) and
[what a proof guarantees](../tutorial/zero-knowledge.md#what-a-proof-guarantees).*

### The story behind the proof of decryption

A sender spent its checkpoint, encrypted to the key at the counter and minted an attestation.
Later the checkpoint was refilled, changed owner, was closed or retired, or the attestation
token was burned. Three readers have a question each:

- **A verifier** holds a ciphertext and a plaintext hash and was told a checkpoint identity and a
  position. Does the mint it finds mean that the key holder can open this ciphertext to data with
  this hash? Does it still mean so after everything that happened to the checkpoint and to the
  token?
- **A key holder** receives the ciphertext. Which secret opens it?
- **A sender** has a checkpoint with a key left. Can it always attest?

`CheckpointAttestation.lean` defines the statement of the proof, the attestation policy, the
name and the verifier's check. `CheckpointDecryption.lean` answers the three questions with
theorems. `CheckpointAttestationToy.lean` runs a worked example, applies the theorems to it and
shows, with one counterexample for each check and each premise, what goes wrong without it.

### The statement of the checkpoint circuit

The proof is about a public statement and a private witness, fixed in this order
(`PublicStatement`, `PrivateWitness`):

| Public, in order | Private |
|---|---|
| the root of the consumed checkpoint | the one-time public key the plaintext is encrypted to |
| the leaf offset, `counter − start` | the membership path of that key |
| the ephemeral point | the ephemeral scalar |
| the body digest | the plaintext |
| the plaintext hash | |

The relation between them (`Scheme.Relation`) has two parts: the path opens the public root at
the public offset to the one-time public key, and the four constraint groups of the
[fixed-key circuit](circuit.md#the-four-constraint-groups) hold for **that same key**.

```lean
def Scheme.Relation (K : Scheme C S) (s : PublicStatement C) (w : PrivateWitness K)
    (body : List C.Field) : Prop :=
  K.opens s.root s.offset w.path w.key = true ∧
    Circuit C ⟨K.point w.key, s.ephemeral, s.bodyDigest, s.plaintextHash⟩
      ⟨w.scalar, w.plaintext⟩ body
```

`K.point` reads a one-time public key as a point of the curve. In the checkpoint model a public
key is a value the model never looks inside, and this is where the encryption looks inside it.

```mermaid
flowchart TB
  spent["Consumed checkpoint<br/>root, range start,<br/>range end, counter"]
  request["Request of the sender<br/>ephemeral point,<br/>body digest,<br/>plaintext hash, proof"]
  policy["Attestation policy<br/>checks the range,<br/>subtracts"]
  statement["Public statement<br/>root, offset,<br/>ephemeral point,<br/>body digest,<br/>plaintext hash"]
  witness["Private witness<br/>one-time public key,<br/>path, ephemeral scalar,<br/>plaintext"]
  proof["Proof check"]

  spent -- "root" --> statement
  spent -- "range and counter" --> policy
  policy -- "offset" --> statement
  request -- "three values" --> statement
  statement -- "put in by the policy" --> proof
  request -- "proof" --> proof
  witness -. "proved, never shown" .-> proof
```

The diagram shows where each public value comes from. The sender supplies the ephemeral point,
the body digest, the plaintext hash and the proof. The root and the offset never come from the
sender: the policy takes them from the checkpoint that the transaction consumes.

The statement is decided here, before any theorem uses it:

| Decision | Chosen | Rejected, and why |
|---|---|---|
| Who computes the offset | the policy reads the range and the counter from the consumed checkpoint, checks `start ≤ counter < end` over integers and subtracts; the root and the offset are public | making the range start and the counter public and checking the subtraction inside the circuit: one more public value, more constraints, and the policy still has to enforce the installed end |
| Where the one-time public key is | in the witness, and the relation uses one key for the membership and for the encryption | making the key public: two more field elements for the verifier, and nothing it would check that the membership does not check already |
| What stays public in either design | the ephemeral point, the body digest and the plaintext hash | hiding any of them: the name could no longer bind the ciphertext and the hash |

With a point counted as two field elements, and the root taken as one, the chosen statement is
six field elements: the root, the offset, the two coordinates of the ephemeral point, the body
digest and the plaintext hash. That is as many as the
[statement for a fixed key](circuit.md#public-points-and-scalars), which has the two coordinates
of the key where this one has the root and the offset. Range start and counter as public values
would make seven, and a public key two more in either design.

The check on chain does
[one scalar multiplication for each public input](../tutorial/zero-knowledge.md#verification-one-equation),
so the chosen statement asks of the proof check what the statement for a fixed key asks. Beside
it the policy does two integer comparisons and one subtraction, and hashes two more inputs into
the name. Nothing of this is measured. The projection has to be compared with the measured cost
of the policy for a fixed key before a setup is generated for this circuit.

### The attestation policy

A transaction that mints a unit hands the policy a **request** (`Request`): the ephemeral point,
the body digest, the plaintext hash, the proof, and the name it gives the unit. The policy
applies five named checks (`Check`) to that transaction and its request.

| Check | What the policy requires | Without it |
|---|---|---|
| `carriesARequest` | a transaction that mints a unit comes with a request | `Toy.a_mint_without_a_request_has_no_proof` |
| `positionIsInTheRange` | the counter of the consumed checkpoint lies in its installed range, `start ≤ counter < end`, whatever the tree could still hold beyond the end | `Toy.a_mint_past_the_end_uses_a_key_nobody_provisioned` |
| `proofVerifies` | the proof verifies for the statement built from the root, the range start and the counter of the consumed checkpoint, and from the request | `Toy.a_mint_without_a_verified_proof_attests_garbage` |
| `nameIsDerived` | the unit is named after the identity and the counter of the consumed checkpoint, and after the request | `Toy.a_name_the_sender_chooses_speaks_for_another_ciphertext` |
| `mintBurnsNoAttestationUnit` | a transaction that mints an attestation unit burns none under that policy | `Toy.without_the_burn_check_a_mint_can_burn_an_earlier_unit` |

A weakened policy drops one check and may put a weaker one in its place (`Policy.without`,
`Policy.replacing`), in the way the weakened checkpoint rules do.

```mermaid
sequenceDiagram
  participant S as Sender
  participant L as Ledger
  participant R as Checkpoint rules
  participant P as Attestation policy
  S->>S: take the key and its path at the counter
  S->>S: encrypt, prove
  S->>L: spend the checkpoint, mint one unit, sign
  L->>R: show this transaction and nothing else
  R->>R: genuine checkpoint, owner signed, one unit, counter one higher
  R-->>L: accept
  L->>P: show this transaction and the request
  P->>P: start ≤ counter < end
  P->>P: the proof verifies for root, offset and the request
  P->>P: the unit is named after identity, counter and the request
  P->>P: no attestation unit is burned alongside the mint
  P-->>L: accept
  L-->>S: checkpoint recreated, mint in the history
```

The sequence is one attestation. The checkpoint rules are those of
[The six transitions](#the-six-transitions), unchanged. The attestation policy runs beside them
on the same transaction.

The chain of this part (`Chain`) is the ledger of the checkpoint model, with all six
transitions, together with the **mints**: every accepted transaction that minted a unit, as the
scripts saw it, with its request. A transaction is accepted when the ledger admits it, the
checkpoint rules accept it and the attestation policy accepts it (`Chain.accepts`). The ledger
under a reachable chain is reachable for the checkpoint rules, so every theorem of
[What every reachable history satisfies](#what-every-reachable-history-satisfies) applies to it
(`the_ledger_under_a_chain_moves_by_accepted_transactions`,
`the_ledger_under_a_reachable_chain_is_reachable`).

Nothing is ever removed from the mints. A transaction that mints no unit adds nothing to them,
whatever it burns.

### The name and the verifier's check

The name of an attestation (`Scheme.name`) is computed from five inputs, in this order: the
checkpoint identity, the position, the ephemeral point, the body digest and the plaintext hash.

The verifier's check (`Chain.Attests`) takes a checkpoint identity and a position as arguments.
The verifier holds a ciphertext and a plaintext hash, computes the body's digest, recomputes the
name from all five values and looks for it among the names minted under the attestation policy.

```mermaid
flowchart TB
  told["Checkpoint identity<br/>and position<br/>as told"]
  ct["Ciphertext<br/>ephemeral point and body"]
  hash["Plaintext hash"]
  name["Expected name"]
  lookup{"Minted under the<br/>attestation policy?"}
  yes["The secret derived<br/>for that identity<br/>and position opens<br/>the ciphertext"]
  no["Nothing is known"]

  told -- "two inputs" --> name
  ct -- "ephemeral point,<br/>digest of the body" --> name
  hash -- "one input" --> name
  name -- "search the mint history" --> lookup
  lookup -- "yes" --> yes
  lookup -- "no" --> no
```

The checkpoint identity and the position reach the verifier from outside: from the sender, or
from the minting transaction. Either way they are only a claim until the name matches. How the
verifier obtains them is not modelled here. It is designed as
[the public mint record](key-checkpoints.md#the-public-mint-record).

### What every reachable chain satisfies

Every theorem below is proved for the full checkpoint rule and the full attestation policy
(`Rules.full`, `Policy.full`) on a ledger that keeps its premises, with a hash that binds the
output reference. The premises about the name, the commitment, the proof system, the
provisioning and the derivation are hypotheses of the theorems that need them, and none is a
Lean axiom. They are listed on
[Premises and limits](premises.md#premises-of-attestation-through-a-checkpoint).

Under each group a second table lists what the group needs. Each row weakens exactly the one
thing named in its first column and names the checked counterexample. Most have one shape
(`Toy.Refutes`): with the weakened part a story is accepted and reaches a chain where a theorem
of the group fails, and with every part honest the same story is refused or reaches no such
chain. A failed decryption is seen: the derived secret returns a plaintext whose hash is not the
attested one.

#### A matching mint identifies its checkpoint

| Reader's question | Statement | Name |
|---|---|---|
| What does a matching name tell a verifier? | when the verifier's check passes for a checkpoint identity, a position, a ciphertext and a plaintext hash, some accepted transaction spent, to attest, the genuine checkpoint with that identity and with its counter at that position, and minted the unit of that identity and position; the request of that transaction carried the ephemeral point of the ciphertext, the digest of its body and that hash; the position lay in the installed range of the checkpoint; the proof verified for the statement built from the root and the range of that checkpoint; and that root and range were installed by a transaction the key holder signed | `a_matching_mint_identifies_its_checkpoint` |
| Can one name stand for two things? | two tuples of checkpoint identity, position, ciphertext and plaintext hash that give the same name are the same tuple, bodies included | `a_name_binds_the_checkpoint_the_ciphertext_and_the_hash` |

| Weakened | The accepted story | Counterexample |
|---|---|---|
| the name includes the checkpoint identity | a mint of the second sender's checkpoint passes the check for the first sender's, with position, ciphertext and hash unchanged | `Toy.a_name_without_the_checkpoint_identity_credits_another_checkpoint` |
| the name includes the position | the mint of position zero passes the check for position one, which was never minted | `Toy.a_name_without_the_position_credits_another_position` |
| the name includes the ephemeral point | a ciphertext with another ephemeral point passes | `Toy.a_name_without_the_ephemeral_point_lets_another_point_pass` |
| the name includes the body digest | another body passes | `Toy.a_name_without_the_body_digest_lets_another_body_pass` |
| the name includes the plaintext hash | the ciphertext passes for another hash | `Toy.a_name_without_the_plaintext_hash_lets_another_hash_pass` |
| premise: the digest binds the body | with a digest that keeps one element of the body, another body with the same digest passes | `Toy.a_digest_that_does_not_bind_lets_another_body_pass` |
| the policy derives the name | the proof of one ciphertext mints the name of another | `Toy.a_name_the_sender_chooses_speaks_for_another_ciphertext` |
| the same | a mint that consumed the first sender's checkpoint carries the name of the second sender's | `Toy.a_name_the_sender_chooses_speaks_for_another_checkpoint` |
| checkpoint rule: a spent checkpoint holds its token | a stranger places the data without the token and attests under the first sender's identity with a root of its own | `Toy.a_lookalike_that_attests_opens_under_a_root_of_its_own` |
| ledger premise: a script sees its own transaction | a stranger mints the unit again on the strength of an earlier spend, with a request for garbage; the policy finds no checkpoint in that transaction and checks nothing | `Toy.a_spend_of_another_transaction_lets_a_stranger_attest_garbage` |
| ledger premise: a token is minted only under its policy | the owner mints a unit named after garbage, and no proof was checked | `Toy.a_unit_minted_without_its_policy_attests_garbage` |
| the mint is found under the expected policy | in a deployment whose key holder is a stranger, the stranger onboards itself and attests; a verifier that reads that policy's history finds the name | `Toy.a_mint_under_another_policy_is_not_the_expected_mint` |

#### The derived secret opens an attested ciphertext

| Reader's question | Statement | Name |
|---|---|---|
| Which secret opens it? | when the verifier's check passes for a checkpoint identity, a position, a ciphertext and a plaintext hash, the secret the key holder derives for that identity and position decrypts the ciphertext to a plaintext with that hash | `the_derived_secret_opens_an_attested_ciphertext` |

| Weakened | The accepted story | Counterexample |
|---|---|---|
| the policy takes the root from the consumed checkpoint | the sender supplies the root of another checkpoint, and a sound proof for a key installed there passes | `Toy.a_root_the_sender_supplies_lets_another_installed_key_pass` |
| the policy takes the range start from the consumed checkpoint | at counter one the sender supplies start one, the offset becomes zero, and a sound proof for the key of position zero passes under the name of position one | `Toy.a_range_start_the_sender_supplies_lets_another_installed_key_pass` |
| the policy takes the counter from the consumed checkpoint | at counter one the sender states counter zero, with the same result | `Toy.a_counter_the_sender_supplies_lets_another_installed_key_pass` |
| the policy verifies the proof | garbage is attested | `Toy.a_mint_without_a_verified_proof_attests_garbage` |
| the relation binds the root | a proof made under another root passes | `Toy.a_relation_that_does_not_bind_the_root_lets_another_tree_pass` |
| the relation binds the position | the adjacent key of the same tree passes, with a valid encryption | `Toy.a_relation_that_does_not_bind_the_position_lets_the_adjacent_key_pass` |
| the relation uses one key for the membership and the encryption | the membership of the right key carries an encryption to a key of the sender's own | `Toy.a_relation_that_does_not_bind_the_encryption_key_lets_another_key_pass` |
| the encryption equations, one group at a time, next to an honest membership | the four counterexamples of the fixed key hold unchanged for the key at position zero | `Toy.with_an_honest_membership_the_ephemeral_binding_is_necessary`, `Toy.with_an_honest_membership_the_masking_is_necessary`, `Toy.with_an_honest_membership_the_digest_binding_is_necessary`, `Toy.with_an_honest_membership_the_hash_binding_is_necessary` |
| premise: a verifying proof has a witness | a forged proof verifies and garbage is attested | `Toy.a_forged_proof_attests_garbage` |
| premise: the root binds a position | two paths open position zero to two keys, and a sound proof for the second passes | `Toy.an_ambiguous_opening_lets_another_key_pass` |
| premise: the key a root holds has a path | the only path leads to a key the root does not hold, and a sound proof for that key passes | `Toy.a_path_to_a_key_the_root_does_not_hold_lets_that_key_pass` |
| premise: every root the key holder signs for holds the derived keys | another shape: the full rule and the full policy accept the story; the sender encrypts to the key the checkpoint offers, and the derived secret does not open the ciphertext | `Toy.a_wrongly_provisioned_key_is_attested_and_stays_closed` |
| premise: the derived public key is the public key of the derived secret | another shape: the honest mint passes, and a secret that is not behind the key does not open it | `Toy.a_secret_that_is_not_behind_the_key_does_not_open` |
| checkpoint rule: the key holder signs a refill | the sender installs a root of its own and attests under it | `Toy.a_root_the_sender_installs_alone_cannot_be_opened` |

The rules of the checkpoint scripts and the ledger premises enter this theorem through
`every_root_used_by_a_mint_was_installed_by_the_key_holder`. Each has its own counterexample
under
[Each identity starts once, and every root is the key holder's](#each-identity-starts-once-and-every-root-is-the-key-holders),
where the story ends with a unit under a root the key holder never installed. Four of them are
carried through on this page to a ciphertext that stays closed: the token that recognises a
checkpoint and the two ledger premises, in the table of the group before this one, and the key
holder's signature on a refill, in the last row above.

#### Every attested position has a provisioned secret

| Reader's question | Statement | Name |
|---|---|---|
| Does every unit have a key the key holder can open? | every unit was minted by a transaction that spent, to attest, the genuine checkpoint of that identity with its counter at that position; the position lay at or after the start of the installed range and before its end; and the checkpoint holds at that position the public key derived for its identity and that position, which is the public key of the derived secret | `every_attested_position_has_a_provisioned_secret` |
| Is a mint past the end refused? | from any chain, a transaction that spends, to attest, an unspent genuine checkpoint whose counter is at or beyond the end of its range is not accepted, by the attestation policy alone and whatever the checkpoint scripts allow, whatever request and proof it carries and whatever leaf the tree holds at that offset | `a_mint_past_the_installed_end_is_refused` |

The provisioning premise covers the positions of the installed range and nothing beyond its
end. A tree can have more leaves than the range has positions, and what the spare leaves hold
is not constrained.

| Weakened | The accepted story | Counterexample |
|---|---|---|
| the position is checked against the installed end | in a setting whose spare leaves hold keys nobody derived for them, a policy that only asks for a leaf in the tree accepts a mint past the end: the proof verifies for the spare leaf, and the secret derived for that position does not open the ciphertext. The provisioning premise holds all along. The full range check refuses that mint | `Toy.a_mint_past_the_end_uses_a_key_nobody_provisioned` |

#### A public key encrypts at most one mint unit

A public key **encrypts** a unit (`Chain.EncryptsTo`) when an accepted transaction minted that
unit and the statement the policy built for it holds for a witness with that key.

| Reader's question | Statement | Name |
|---|---|---|
| Which key encrypts a unit? | the public key that encrypts the unit of a checkpoint identity and a position is the key derived for them, and that unit was minted exactly once | `the_key_that_encrypts_a_mint_is_the_derived_key` |
| Can one key encrypt two units? | when one public key encrypts the unit of one identity and position and the unit of another, the two are the same identity and position | `a_public_key_encrypts_at_most_one_mint_unit` |
| Does every unit have such a key? | every unit in the mint history has a public key that encrypts it | `every_mint_unit_has_an_encryption_key` |

| Weakened | The accepted story | Counterexample |
|---|---|---|
| a mint comes with a request | a unit is minted with no request: no name is recorded and no proof was checked, so the unit has no key that encrypts it. The verifier's check passes for nothing, so the theorems about a matching mint are not touched | `Toy.a_mint_without_a_request_has_no_proof` |
| premise: derivation gives distinct keys to distinct pairs | another shape: with a derivation that forgets the position the roots hold the derived keys, both counters are spent correctly, each position has its one unit, and the two accepted mints use one key, so one secret opens both ciphertexts | `Toy.a_key_reused_at_two_positions_encrypts_two_mints` |

The first theorem also uses `no_position_is_minted_twice` and the rule that a transaction that
attests spends one checkpoint, both from the checkpoint model.

#### An honest sender with a key left can attest

| Reader's question | Statement | Name |
|---|---|---|
| Can an honest sender always attest? | take a reachable chain, a live checkpoint whose counter is before the end of its range, funding inputs that are unspent ordinary outputs without tokens, collateral that is unspent, a path that opens the root at the counter's offset to a public key, and a secret behind that key. For any ephemeral scalar and any plaintext, the transaction that spends the checkpoint and the funding, recreates the checkpoint with the counter one higher, mints the unit and is signed by the owner (`attestingTx`) is accepted with a request the sender can build. Afterwards the successor is live, the verifier's check passes for the ciphertext and the hash of the plaintext, and the secret recovers the plaintext | `an_honest_sender_with_a_key_left_can_attest` |
| Where do the key, the path and the secret come from? | when every root the key holder signed for holds the derived keys, every leaf has a path and the derived public key is the public key of the derived secret, a live checkpoint with a key left lets its owner attest any plaintext, and the secret derived for the identity and the position used recovers it | `a_provisioned_checkpoint_with_a_key_left_can_attest` |

The abstract model accepts any list of field elements as a plaintext. The
[bounded byte format](construction.md#encryption) uses only the five-field encodings of at most
93 bytes.

| Weakened | The story | Counterexample |
|---|---|---|
| the range check admits the last position | with a bound that leaves out the last leaf the mint of position zero is accepted and the mint of position one, the last of the range, is refused although its key was installed | `Toy.a_stricter_bound_costs_the_last_leaf` |
| premise: the key a root holds has a path | the checkpoint is live with a key left and the honest mint is refused: no witness has a path, so no proof verifies | `Toy.without_a_path_an_honest_sender_cannot_attest` |
| premise: a witness yields a verifying proof | the honest witness satisfies the relation, no proof verifies, and the honest mint is refused | `Toy.without_completeness_an_honest_sender_cannot_attest` |
| the funding and the collateral are unspent | the honest mint is accepted while they are; once another transaction has spent the funding input, or the collateral, the ledger refuses it | `Toy.without_its_funding_or_its_collateral_an_honest_mint_cannot_be_built` |
| the current owner signs | the mint without the owner's signature is refused; after a change of owner the mint signed by the former key is refused and the one signed by the current key is accepted | `Toy.without_the_owners_signature_an_honest_mint_cannot_be_built` |

The model has no fee and no balance of ada, so funding is not needed for acceptance here. What
the model shows is that a named funding input or collateral that is no longer unspent stops the
transaction.

#### A burn, and every later transaction, keep an earlier match

| Reader's question | Statement | Name |
|---|---|---|
| Does anything later undo a match? | once the verifier's check passes for a checkpoint identity, a position, a ciphertext and a plaintext hash, it passes in every chain reached afterwards, whatever the later transactions do and whatever the scripts enforce | `an_earlier_match_survives_every_later_transaction` |
| What does a burn need? | the checkpoint rules and the attestation policy ask nothing of a transaction that spends no output at the protected address and mints nothing: it may burn any unit it holds, and it comes with no request | `a_pure_burn_needs_no_proof_and_no_checkpoint` |
| Does a burn change the mint history? | a transaction that mints no unit adds nothing to the mints and removes nothing from them | `a_transaction_that_mints_no_unit_keeps_the_mint_history` |
| Is the ciphertext still open afterwards? | in every chain reached afterwards the check still passes and the derived secret still decrypts the ciphertext to a plaintext with the attested hash | `an_attested_ciphertext_stays_open` |

A refill, a change of owner, a close and a retirement are among the later transactions of the
first row. The second row is about what the scripts ask of a burn. The ledger's own checks on
a burn, that its input is unspent and that tokens are conserved, are run in the toy instance:
one story runs all four transitions and a burn, and every earlier mint still passes (`Toy.an_earlier_mint_is_still_verified_after_every_transition`,
`Toy.the_burn_needs_no_request`).

| Weakened | The story | Counterexample |
|---|---|---|
| the verifier reads the mint history | a verifier that looks for a unit some output still holds finds the mint before the burn and not after, while the mint history still has it | `Toy.a_verifier_that_looks_for_the_token_loses_a_burned_mint` |

### How the theorems depend on each other

```mermaid
flowchart TB
  found["The verifier finds the<br/>name for an identity,<br/>a position, a ciphertext<br/>and a hash"]
  spent["A transaction spent<br/>the genuine checkpoint<br/>of that identity at that<br/>position, with a proof for<br/>its root and its offset"]
  witness["A witness: a path<br/>to a key, and the<br/>encryption equations<br/>for that key"]
  derived["That key is the key<br/>derived for the identity<br/>and the position"]
  result["The derived secret<br/>decrypts to a plaintext<br/>with that hash"]

  found -- "a_matching_mint_<br/>identifies_its_checkpoint" --> spent
  spent -- "premise: a verifying<br/>proof has a witness" --> witness
  witness -- "premises: the root<br/>binds, a leaf has<br/>a path, provisioning" --> derived
  derived -- "premise: derivation, and<br/>key_holder_recovers_preimage" --> result
```

The diagram is how `the_derived_secret_opens_an_attested_ciphertext` is assembled, from the
verifier's check at the top to the decryption at the bottom. Each arrow names the theorem or the
premises that carry the step. The table gives the same for every theorem of this part. All of
them but the last three rows also assume the ledger premises, and all of those but the refusal
of a mint past the end assume the binding hash.

| Theorem | Uses | Assumes |
|---|---|---|
| `a_matching_mint_identifies_its_checkpoint` | `every_root_used_by_a_mint_was_installed_by_the_key_holder`; the checks for the range, the proof and the name | the name binds |
| `the_derived_secret_opens_an_attested_ciphertext` | the theorem above; `key_holder_recovers_preimage` | the name binds; a verifying proof has a witness; the root binds a position; a leaf has a path; provisioning; derivation |
| `every_attested_position_has_a_provisioned_secret` | `every_root_used_by_a_mint_was_installed_by_the_key_holder`; the range check | provisioning; derivation |
| `a_mint_past_the_installed_end_is_refused` | the range check | nothing more, and not the binding hash: it holds from any chain, reachable or not |
| `the_key_that_encrypts_a_mint_is_the_derived_key` | `every_root_used_by_a_mint_was_installed_by_the_key_holder`; `no_position_is_minted_twice`; a transaction that attests spends one checkpoint; the range check | the root binds a position; a leaf has a path; provisioning |
| `a_public_key_encrypts_at_most_one_mint_unit` | the theorem above | the same, and distinct keys for distinct pairs |
| `every_mint_unit_has_an_encryption_key` | `every_root_used_by_a_mint_was_installed_by_the_key_holder`; the checks for a request and for its proof | a verifying proof has a witness |
| `an_honest_sender_with_a_key_left_can_attest` | `a_live_checkpoint_has_an_installed_range`; `encrypt_satisfies_circuit`; `decrypt_encrypt` | a witness yields a verifying proof |
| `a_provisioned_checkpoint_with_a_key_left_can_attest` | the theorem above; `every_installed_position_holds_its_derived_key` | a witness yields a verifying proof; a leaf has a path; provisioning; derivation |
| `an_attested_ciphertext_stays_open` | `an_earlier_match_survives_every_later_transaction`; `the_derived_secret_opens_an_attested_ciphertext` | what the second of them assumes |
| `an_earlier_match_survives_every_later_transaction` | nothing: the mint history only grows | nothing |
| `a_pure_burn_needs_no_proof_and_no_checkpoint` | `the_scripts_accept_an_ordinary_transaction` | nothing |
| `a_transaction_that_mints_no_unit_keeps_the_mint_history` | nothing | nothing |

### The worked example, printed

`CheckpointAttestationToy.lean` puts the primitives of
[the toy instance for a fixed key](worked-example.md#the-toy-primitives) on the setting of
[Every transition, run](#every-transition-run). It is not secure.

| Part | In the toy instance |
|---|---|
| secret derived for a checkpoint identity and a position | `2^position × (2 × identity + 1)` |
| one-time public key | the secret times the generator `1`, so the same number |
| what a root commits to | four keys: those of one identity and four consecutive positions |
| membership path of an offset | the public keys at the other three offsets |
| name | the five inputs as they are |
| proof | the witness and the body, checked in the clear |
| plaintext | a salt, then one number for each byte |

Both senders are onboarded with a range of two positions. The first sender attests positions
zero and one, the last of its range. A mint at position two is refused until a refill at counter
two installs positions two and three, and then the first sender attests position two. The second
sender attests its own position zero. The four mints, as Lean prints them:

| Checkpoint identity | Position | Public key | Path | Name | Recovered | Plaintext hash |
|---|---|---|---|---|---|---|
| `1000` | `0` | `2001` | `[4002, 8004, 16008]` | `(1000, 0, 5, [10017, 10115, 10117], 10056)` | `[7, 104, 105]` | `10056` |
| `1000` | `1` | `4002` | `[2001, 8004, 16008]` | `(1000, 1, 6, [24029, 24130, 24127], 14119)` | `[11, 111, 107]` | `14119` |
| `1000` | `2` | `8004` | `[16008, 32016, 64032]` | `(1000, 2, 7, [56048, 56134, 56158, 56139], 485313)` | `[13, 98, 121, 101]` | `485313` |
| `1002` | `0` | `2005` | `[4010, 8020, 16040]` | `(1002, 0, 8, [16065, 16153, 16151, 16172], 609643)` | `[17, 104, 101, 121]` | `609643` |

The column "Recovered" is what the secret derived for that row's identity and position returns
from the ciphertext: the salt, then the bytes of "hi", "ok", "bye" and "hey". The same rows are a
theorem checked by the kernel (`Toy.the_worked_example_prints`), and
[How to verify](#how-to-verify) says how to print them. A second check compares this table, and
the one on [A worked example](worked-example.md#the-four-mints-as-lean-prints-them), with what
Lean prints: [How to verify](key-checkpoints.md#how-to-verify). The worked example follows these
mints by hand.

| What is run | Name |
|---|---|
| consecutive mints: positions zero and one each have their unit, each passes the verifier's check, and each derived secret recovers its plaintext | `Toy.consecutive_mints_run` |
| the last leaf: position one is the last of the range, its mint is accepted, and the secret of position zero does not open it | `Toy.the_last_leaf_is_attested` |
| exhaustion: with the range used up the next mint is refused although the tree has a leaf there and the proof verifies; only the range check refuses it | `Toy.a_mint_at_exhaustion_is_refused` |
| exhaustion again, by the general theorem and not by running: every transaction that spends the used-up checkpoint to attest is refused, whatever request it carries | `Toy.every_mint_at_exhaustion_is_refused` |
| a refill at a nonzero counter and a later mint: position two is attested and recovered, and the two earlier mints still pass | `Toy.a_refill_at_a_nonzero_counter_and_a_later_mint_run` |
| an independent sender attests before or after the first, with the same result | `Toy.an_independent_sender_attests_in_either_order` |
| the transaction `attestingTx` builds is the attestation the stories use | `Toy.the_honest_transaction_is_the_attestation_of_the_stories` |
| all six transitions and a burn, after which every mint still passes | `Toy.an_earlier_mint_is_still_verified_after_every_transition` |

Every premise holds in the instance (`Toy.the_toy_paths_bind`, `Toy.the_toy_leaves_open`,
`Toy.the_toy_name_binds`, `Toy.the_toy_proofs_are_sound`, `Toy.the_toy_proofs_are_complete`,
`Toy.the_toy_keys_derive_from_the_secrets`, `Toy.the_toy_points_separate`), next to the premises
of the checkpoint model. The worked example is not refused (`Toy.the_worked_example_runs`), and
the chain it reaches is reachable and provisioned (`Toy.the_worked_example_is_reachable`,
`Toy.the_worked_example_is_provisioned`, `a_chain_run_moves_by_accepted_transactions`). The
theorems are stated for that chain as one that exists, with all their hypotheses together
(`Toy.the_theorems_apply_to_the_worked_example`). Both checkpoints are
then live with a key left and with funding at hand
(`Toy.the_worked_example_leaves_keys_and_funding`), so the theorem about the honest sender
applies as well (`Toy.an_honest_sender_can_continue_the_worked_example`). The check the
counterexamples use finds nothing wrong in the worked example
(`Toy.the_worked_example_breaks_nothing`).

#### Minting and burning in the worked example

| What the sender does | What the chain records | Theorem |
|---|---|---|
| Runs the honest worked example | The full policy accepts the story. None of its recorded mints burns an attestation unit. | `Toy.the_worked_example_mints_without_burning_attestation_units` |
| Tries to mint position one and burn the unit of position zero in the same transaction | The full policy refuses the transaction. Dropping only `mintBurnsNoAttestationUnit` records a mint whose transaction burns the earlier unit. | `Toy.without_the_burn_check_a_mint_can_burn_an_earlier_unit` |

### What this part leaves out

- **Secrecy.** As for a fixed key, the theorems are about what decryption returns. They say
  nothing about what an observer learns.
- **Bytes.** The theorems end at a plaintext with the attested hash, a list of field elements.
  That those elements decode to bytes is the subject of the
  [bounded byte format](construction.md#encryption), which is proved separately for an honest
  encryption.
- **How a key is derived.** The derived secret is a function of a checkpoint identity and a
  position. Its seed and the derivation itself are not modelled.
- **What a path is.** A tree, its depth and its hash are not modelled: a path is whatever opens
  a root at an offset, under the two premises about it.
- **Where the verifier's arguments come from.** The checkpoint identity and the position are
  arguments of the check.
- **Bytes, scripts and costs.** No script and no transaction bytes are modelled, and nothing is
  measured.

## The example program is compared with Lean

The small-number example that the project releases, `verifiable-encryption example`, is a program
in Rust that does its own arithmetic. Its numbers are not trusted because it prints them. The file
`lean/ExampleOutput.lean` has Lean evaluate the same definitions of
[`Toy.lean`](https://github.com/lambdasistemi/cardano-verifiable-encryption/blob/main/lean/VerifiableEncryption/Toy.lean)
at build time: the numbers `decrypt toy sk ct` recovers, the name `request.name toy toyProofs`, and
the verdict of the policy for the honest request and for the two requests of
`Toy.other_key_is_refused` and `Toy.wrong_hash_is_refused`, with their keys, ephemeral points, body
digests and claimed hashes. No definition or theorem of the model changes for this.

The release check unpacks the archive in a root that holds nothing else, runs the program with an
empty environment and compares each printed line with the matching line from Lean. It names the
first line that differs, with both sides, and a line missing on either side is a difference. Before
the real comparison it shows that the comparison can fail: one expected number changed makes it
fail naming that number, one changed byte of the archive makes the checksum check fail, and a
program that needs the Nix store does not run in the empty root. The page
[Run the example from a download](worked-example.md#run-the-example-from-a-download) shows the same
program from a reader's side. The comparison covers the toy instance only, not the real
primitives.

## The reference implementation is compared with Lean

This section is for a reader who wants to know how far the Rust reference of the real primitives
is tied to the Lean model, and what is not tied. The reference lives in the module `reference` of the
Rust crate. It does its own arithmetic: no cryptographic library is used, and it shares no code with
the small-number example of the previous section.

```mermaid
flowchart LR
  lean["Lean files<br/>ByteFormat, Poseidon, Circuit, Crypto, Toy"]
  guards["Lean guards<br/>accepted values and refusals"]
  tests["Rust tests<br/>same inputs, same value, same reason"]
  reference["Reference<br/>field, Poseidon, Jubjub,<br/>Blake2b-256, byte format"]
  published["Published answers<br/>Poseidon permutation, Jubjub public keys"]
  corpus["vectors/corpus.json<br/>pinned to the hash of each Lean file"]

  lean -- "states" --> guards
  guards -- "copied one by one" --> tests
  tests -- "run against" --> reference
  published -- "compared first" --> reference
  reference -- "generates" --> corpus
  lean -. "hash of each file pinned in" .-> corpus
```

The diagram shows three links between Lean and the reference. Each is a check that fails when it
should:

| What Lean fixes | What the reference does | How it is compared |
|---|---|---|
| the guards of `ByteFormat.lean`: every length at a slot boundary round trips, a length of 94 is refused, a salt at the modulus is refused, a slot of 256 to the power 31 is refused, nonzero padding is refused, the trailing-zero example | the same accepted values, and for each refusal the reason it names | one Rust test for each group of guards, quoting the guard; a refusal is tested with its reason and not only as an error |
| the guards of `Poseidon.lean`: the permutation of `[0, 1, 2]`, and the pad, body and plaintext-hash frames | the same words | one Rust test for each |
| the round constants and the matrix of `Poseidon.lean` | the same words | the check compares them, word by word, with the constants the authors of Poseidon published |
| the circuit `Circuit` and the theorems `encrypt_satisfies_circuit` and `decrypt_encrypt` | the four equations, evaluated with the real curve and hash; the key holder recovers the bytes that were given to the encoder | Rust tests, with the recovered bytes compared with the original input and not with a decoded copy |
| the four refutations of `Toy.lean` | the same four weakened circuits with the real curve and hash: the dropped equation false, the other three true, and a key holder who cannot read back data with the claimed hash | a Rust test, and the cases in the corpus |
| the Lean files themselves | the corpus records the revision and the hash of each file the reference implements | the check refuses a corpus whose pinned hash differs from the checkout, naming the file |

The reference is also compared with answers that nobody on this project computed: the
permutation of the authors of Poseidon on `[0, 1, 2]` and seven public keys of the generator of the
Jubjub subgroup, with their sources, revisions and hashes in the repository, and Blake2b-256 against
the `b2sum` tool. [The byte format](byte-format.md) says what is encoded and what is refused;
[the worked example](worked-example.md#real-values-from-the-reference) shows the values.

What the comparison does not cover. The pad, body and plaintext-hash frames are compared with Lean
only: the authors publish the permutation and not the frames. The published public keys come from one
implementation. The reference is not shown to be constant time and is not meant for secrets: its
inputs in the corpus are public test values. Lean's small-number examples stay in their own
files and pages; the corpus does not repeat them.

Which commands already work. The commands `reference encrypt` and `reference decrypt` run this
reference on files: encrypting a file of at most 93 bytes to a recipient key, and opening the
ciphertext with the secret key, which gives back the file with its final zero bytes. `format` prints
[the byte format](byte-format.md). They cover what the byte-format page states: the recovered file
is compared with the file that went in, and each refusal that a file given to a command can meet is
shown at the command line with its reason and without an output file. A salt at or above the modulus
cannot reach a command: encryption draws its salt below the modulus and the words that decryption
unmasks are field elements, so that refusal is exercised by the library tests and the corpus. They make no proof and no token. The circuit, the
proof, the minting policy and every command that touches Cardano do not exist yet, and Lean's
statements about them have no counterpart in code.

## How to verify

```sh
nix build .#checks.x86_64-linux.lean
cat result
```

The check does five things and fails if any of them fails:

1. it makes Lean check every definition and every proof;
2. it rejects any use of `sorry`, Lean's placeholder for a missing proof;
3. it prints, for every main theorem, the axioms the proof depends on, and accepts only the three
   standard axioms of Lean's logic: `propext`, `Quot.sound` and `Classical.choice`. Anything else
   fails: a hidden `sorry`, a result taken from compiled code and not checked by the kernel, or
   an axiom declared in the model itself;
4. it requires one message, read in full however Lean wrapped it, for each theorem listed in
   [`Axioms.lean`](https://github.com/lambdasistemi/cardano-verifiable-encryption/blob/main/lean/Axioms.lean),
   so that none is skipped silently;
5. it prints the mints of the worked example and requires exactly four lines, one for each
   mint, and nothing else.

The file `result` holds what the check printed: the lists of axioms, the verdict, and then
every mint of [the worked example](#the-worked-example-printed), one line for each:

```text
checkpoint identity 1000, position 0, public key 2001, path [4002, 8004, 16008], name (1000, 0, 5, [10017, 10115, 10117], 10056), recovered [7, 104, 105], plaintext hash 10056
checkpoint identity 1000, position 1, public key 4002, path [2001, 8004, 16008], name (1000, 1, 6, [24029, 24130, 24127], 14119), recovered [11, 111, 107], plaintext hash 14119
checkpoint identity 1000, position 2, public key 8004, path [16008, 32016, 64032], name (1000, 2, 7, [56048, 56134, 56158, 56139], 485313), recovered [13, 98, 121, 101], plaintext hash 485313
checkpoint identity 1002, position 0, public key 2005, path [4010, 8020, 16040], name (1002, 0, 8, [16065, 16153, 16151, 16172], 609643), recovered [17, 104, 101, 121], plaintext hash 609643
```

The check fails unless the worked example prints exactly four lines, one for each mint.

The example program is compared with Lean by a separate check, which also builds the archive, runs
it in an empty root and runs the failing cases first:

```sh
nix build -L .#checks.x86_64-linux.check-release
```

[The example program is compared with Lean](#the-example-program-is-compared-with-lean) says what
it compares.

The reference implementation is compared with Lean, with published answers and with the committed
test vectors by one more check:

```sh
just check-vectors
```

[The reference implementation is compared with Lean](#the-reference-implementation-is-compared-with-lean)
says what it compares.

To work on the model directly, inside `nix develop`:

```sh
just lean        # lake build, print the axioms, print the mints of the worked example
```

### A counter the sender supplies, and the counter the policy consumes

The attestation policy takes the counter from the checkpoint that the transaction consumes.
What happens when it takes the counter from the sender is checked twice.

**As a theorem.** `Toy.a_counter_the_sender_supplies_lets_another_installed_key_pass` runs one
story under two policies. The first sender has used position zero, so its checkpoint is at
counter one. It encrypts again to the key of position zero, `2001`, and states counter zero.

| Policy | Result, checked by the kernel |
|---|---|
| the proof is checked for the counter the sender supplies | accepted. The proof is sound: the statement has offset zero, and the root holds key `2001` there. The mint is named after position one, the verifier's check passes for position one, and the secret derived for position one, `4002`, does not open the ciphertext to a plaintext with the attested hash |
| the proof is checked for the counter of the consumed checkpoint | refused. The statement has offset one, the root holds key `4002` there, and the proof for key `2001` does not verify |

`Toy.a_root_the_sender_supplies_lets_another_installed_key_pass` and
`Toy.a_range_start_the_sender_supplies_lets_another_installed_key_pass` do the same for the root
and for the range start.

**As a deliberate break.** In a disposable copy of the repository, in
`CheckpointAttestation.lean`, the statement the policy builds,

```lean
  ⟨c.root, c.counter - c.rangeStart, r.ephemeral, r.bodyDigest, r.plaintextHash⟩
```

was changed to read the counter from the request:

```lean
  ⟨c.root, r.supplied.counter - c.rangeStart, r.ephemeral, r.bodyDigest, r.plaintextHash⟩
```

The check, run as under [A check that was seen to fail](#a-check-that-was-seen-to-fail), fails:

```text
lean> ✖ [11/15] Building VerifiableEncryption.CheckpointDecryption (2.8s)
lean> error: VerifiableEncryption/CheckpointDecryption.lean:285:2: Type mismatch
lean>   hproof
lean> has type
lean>   K.verify (K.statement c r) r.proof = true
lean> but is expected to have type
lean>   K.verify
lean>       { root := c.root, offset := c.counter - c.rangeStart, ephemeral := r.ephemeral, bodyDigest := r.bodyDigest,
lean>         plaintextHash := r.plaintextHash }
lean>       r.proof =
lean>     true
lean> error: build failed
```

Three proofs stop compiling. The first, quoted above, is
`a_matching_mint_identifies_its_checkpoint`, on which
`the_derived_secret_opens_an_attested_ciphertext` rests: the proof that the policy checked is no
longer a proof for the position of the mint. The other two are
`the_key_that_encrypts_a_mint_is_the_derived_key` and
`an_honest_sender_with_a_key_left_can_attest`. With the line restored the same command passes.
It reports the axiom check before printing the four mints of the worked example.

```text
lean> self-test: 21 cases, every planted axiom refused
lean> 264 theorems, standard axioms only
```

The range check was broken in the same way: in `Check.holds`, the lines for
`positionIsInTheRange` were replaced by `true`. The check fails in the lemma about what the
policy checked for a mint, in `every_attested_position_has_a_provisioned_secret`, quoted below,
and in `a_mint_past_the_installed_end_is_refused`:

```text
lean> error: VerifiableEncryption/CheckpointDecryption.lean:363:35: Application type mismatch: The argument
lean>   checked hruns hacc Check.positionIsInTheRange
lean> has type
lean>   Check.holds K ctx request Check.positionIsInTheRange = true
lean> but is expected to have type
lean>   decide ?m.209 = true
```

With the lines restored it passes.

Replacing the body of `mintBurnsNoAttestationUnit` in `Check.holds` with `true` admits the
transaction that mints position one and burns position zero. The proof of
`Toy.without_the_burn_check_a_mint_can_burn_an_earlier_unit` then fails:

```text
lean>   let story := onboarded ++ [firstMint, mintAndBurnTheFirstUnit];
lean>   (Refutes toy id { } Ledger.sound Rules.full (Policy.without Check.mintBurnsNoAttestationUnit) story fun x x_1 x_2 s =>
lean>       s.mints.any fun m => m.fst.tx.burn.any fun asset => asset.unit?.isSome) ∧
lean>     turnedDown story = true
lean> is false
```

With the check restored the Lean build reports `264 theorems, standard axioms only`
and prints all four mints of the worked example.

The count of printed mints was broken too: in `CheckpointMints.lean` the loop was changed to
print the first mint only. The proofs pass, and the check fails at its last step:

```text
lean> checkpoint identity 1000, position 0, public key 2001, path [4002, 8004, 16008], name (1000, 0, 5, [10017, 10115, 10117], 10056), recovered [7, 104, 105], plaintext hash 10056
lean> the worked example printed 1 mints in 1 lines, expected 4 in 4
```

With the loop restored it passes.

### A check that was seen to fail

A passing check is evidence only when a deliberate break makes it fail. The breaks below were
made in a disposable copy of the repository, never in the repository itself, and each was
checked with

```sh
nix build -L --no-link "path:$COPY#checks.x86_64-linux.lean"
```

**Sender consent removed from attestation.** In `Checkpoint.lean`, in `Obligation.holds`, the
line for the sender's signature on an attestation,

```lean
    decide (∀ sp ∈ ctx.attesting S, sp.data.owner ∈ ctx.tx.signers)
```

was replaced by `true`. The check fails:

```text
lean> ✖ [9/15] Building VerifiableEncryption.CheckpointHistory (3.3s)
lean> error: VerifiableEncryption/CheckpointHistory.lean:1268:36: Application type mismatch: The argument
lean>   A.holds (Obligation.attestation Attestation.senderSigns)
lean> has type
lean>   Obligation.holds S ctx (Obligation.attestation Attestation.senderSigns) = true
lean> but is expected to have type
lean>   decide ?m.145 = true
lean> in the application
lean>   of_decide_eq_true (A.holds (Obligation.attestation Attestation.senderSigns))
lean> error: build failed
```

The theorem that stops compiling is the consent theorem, `every_checkpoint_spend_has_consent`,
in its case for an attestation. With the line restored the same command passes.
It reports the axiom check before printing the mints of the worked example.

```text
lean> self-test: 21 cases, every planted axiom refused
lean> 264 theorems, standard axioms only
```

**An axiom planted in every wrapping shape.** Lean wraps a long message wherever the message
has a space. The check reads the lists of axioms through
[`nix/axioms-allowed.sh`](https://github.com/lambdasistemi/cardano-verifiable-encryption/blob/main/nix/axioms-allowed.sh),
which puts the whole output on one line and then requires that every message was read: the lists
it read and the messages without axioms must add up to the number of `#print axioms` lines. Each
time it runs, the script first tests itself on a planted axiom on one line, after a wrap, before
a wrap, with the wrap before the list, inside the sentence, after the opening bracket, and under
a name that differs from an allowed one by a single character. It must refuse every one of
them, which is the first of the two lines above.

Lean itself produces three of these shapes, and each was planted in the copy as an axiom
`(1 : Nat) = 1` used in a proof. The check fails every time, with the last line
`a theorem depends on an axiom outside the allowed list`.

On one line, under the short name `shared_secret`:

```text
lean> 'VerifiableEncryption.shared_secret' depends on axioms: [planted]
```

Wrapped, the planted axiom on a continuation line:

```text
lean> 'VerifiableEncryption.Checkpoints.Toy.a_root_outside_the_commitment_domain_opens_nowhere' depends on axioms: [propext,
lean>  Quot.sound,
lean>  VerifiableEncryption.Checkpoints.Toy.planted]
```

Wrapped, the planted axiom on the first line:

```text
lean> 'VerifiableEncryption.Checkpoints.Toy.a_root_outside_the_commitment_domain_opens_nowhere' depends on axioms: [aa_planted,
lean>  propext,
lean>  Quot.sound]
```

With the planted axiom removed the check passes.

## What the model does not say

The model proves that the construction is *correct and binding* given its premises, that a
checkpoint is spent only by who may spend it and never gives a position twice, and that the
secret derived for a checkpoint identity and a position opens what was attested for them. It
does not prove that ciphertexts hide their plaintext, that the proof is zero-knowledge, that
keys are well formed, that the key holder commits to keys it can open, or that a deployed tool
implements the specified byte format. Those limits, and the premises themselves, are on
[Premises and limits](premises.md).

No circuit, policy or tool exists yet, so there is nothing to compare with the model. When they
are written, each must be shown to agree with it.
