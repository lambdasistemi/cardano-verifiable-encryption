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

The model is nine files under
[`lean/VerifiableEncryption/`](https://github.com/lambdasistemi/cardano-verifiable-encryption/tree/main/lean/VerifiableEncryption),
in two groups, and a tenth that audits them. The first group is the guarantee for a fixed key:
the abstract construction, its worked example, the bounded byte format and its Poseidon
parameters. The second group is [the checkpoint model](#the-checkpoint-model), which stands on
its own.

```mermaid
flowchart TB
  crypto["Crypto.lean<br/>the primitives<br/>and their premises"]
  circuit["Circuit.lean<br/>encryption, decryption,<br/>the circuit's relation,<br/>the proof system"]
  policy["Policy.lean<br/>the minting policy,<br/>the ledger,<br/>the verifier's check"]
  toy["Toy.lean<br/>a concrete instance<br/>and the four refutations"]
  checkpoint["Checkpoint.lean<br/>the ledger, its premises,<br/>the six transitions"]
  history["CheckpointHistory.lean<br/>what every reachable<br/>history satisfies"]
  checkpointToy["CheckpointToy.lean<br/>every transition run,<br/>a counterexample<br/>for each rule"]
  bytes["ByteFormat.lean<br/>the bounded byte format"]
  axioms["Axioms.lean<br/>prints what every<br/>main theorem<br/>depends on"]
  poseidon["Poseidon.lean<br/>permutation and sponge"]

  crypto -- "imported by" --> circuit
  circuit -- "imported by" --> policy
  policy -- "imported by" --> toy
  circuit -- "imported by" --> bytes
  checkpoint -- "imported by" --> history
  history -- "imported by" --> checkpointToy
  toy -- "audited by" --> axioms
  bytes -- "audited by" --> axioms
  checkpointToy -- "audited by" --> axioms
  bytes -- "imported by" --> poseidon
```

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

`Axioms.lean` lists theorems of every file but `Poseidon.lean`, whose checks are executable
comparisons and state no theorem. It reaches the files through `VerifiableEncryption.lean`, which
only imports them.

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

*Background: [Outputs and transactions](../tutorial/cardano.md#outputs-and-transactions) and
[Minting policies](../tutorial/cardano.md#minting-policies).*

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

!!! note "What is not proved yet"
    This part of the model says who can spend a checkpoint and why a position cannot be used
    twice. It does not yet say which secret opens a ciphertext attested through a checkpoint.
    That proof is pending. The guarantee for a fixed key, described above, does not depend on it.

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
and a position and nothing else here. The name that also binds the ciphertext is defined with
the proof of decryption.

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

- **Which secret opens an attested ciphertext.** Pending, as said above. The unit carries a
  checkpoint identity and a position only.
- **A mint beyond the installed end.** An attestation here does not compare the counter with
  the end of the range. That check belongs with the proof of decryption, which needs it.
- **Where the locked ada comes from.** A continuing spend never takes ada out of a checkpoint,
  and a close or a retirement pays what the checkpoint holds. Who provides that ada at
  onboarding is not modelled.
- **Guards at ordinary addresses.** The model lets anyone spend any output outside the
  protected address. The theorems hold all the same.
- **Bytes, scripts and costs.** No tree depth, no proof verification, no script and no
  transaction bytes are modelled.

## How to verify

```sh
nix build .#checks.x86_64-linux.lean
cat result
```

The check does four things and fails if any of them fails:

1. it makes Lean check every definition and every proof;
2. it rejects any use of `sorry`, Lean's placeholder for a missing proof;
3. it prints, for every main theorem, the axioms the proof depends on, and accepts only the three
   standard axioms of Lean's logic: `propext`, `Quot.sound` and `Classical.choice`. Anything else
   fails: a hidden `sorry`, a result taken from compiled code and not checked by the kernel, or
   an axiom declared in the model itself;
4. it requires one message, read in full however Lean wrapped it, for each theorem listed in
   [`Axioms.lean`](https://github.com/lambdasistemi/cardano-verifiable-encryption/blob/main/lean/Axioms.lean),
   so that none is skipped silently.

The file `result` holds what the check printed: the lists of axioms, then the verdict.

To work on the model directly, inside `nix develop`:

```sh
just lean        # lake build, then print the axioms
```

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
lean> ✖ [9/12] Building VerifiableEncryption.CheckpointHistory (3.2s)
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
in its case for an attestation. With the line restored the same command passes, and the check
ends with

```text
lean> self-test: 21 cases, every planted axiom refused
lean> 183 theorems, standard axioms only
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

The model proves that the construction is *correct and binding* given its premises, and that a
checkpoint is spent only by who may spend it and never gives a position twice. It does not
prove that ciphertexts hide their plaintext, that the proof is zero-knowledge, that keys are well
formed, or that a deployed tool implements the specified byte format. It does not yet prove
which secret opens a ciphertext attested through a checkpoint. Those limits, and the premises
themselves, are on [Premises and limits](premises.md).

No circuit, policy or tool exists yet, so there is nothing to compare with the model. When they
are written, each must be shown to agree with it.
