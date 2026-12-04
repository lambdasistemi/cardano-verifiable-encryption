# Checkpoints: one-time keys for each sender

This page is for whoever writes the membership circuit, the checkpoint scripts or the commands,
and for a sender, a key holder or a verifier who wants to know what a checkpoint lets them rely
on. It draws the life of a checkpoint and one attestation through it, follows two attestations
of one sender, and settles the decisions that the circuit and the scripts depend on.

!!! note "Three kinds of statement on this page"
    - **Proved in Lean.** The sentence names its theorem and what the theorem assumes. The
      statements in full are on [The Lean model](lean-model.md#the-checkpoint-model).
    - **Design choice.** The Lean model leaves the point open: a byte layout, an arrangement of
      scripts, what a command does. The page says so, and the circuit, the scripts and the
      commands must implement the choice. No theorem covers it yet.
      [What the model leaves to this page](#what-the-model-leaves-to-this-page) lists every
      such choice with the way it will be checked.
    - **Open.** Not decided: [Open decisions](#open-decisions).

    Nothing of this layer is built. No script, circuit or command exists.

## The story

**A sender** attests more than once to the same key holder. With one fixed key every ciphertext
of every sender depends on one secret. With a checkpoint the sender encrypts each time to
another key, and can still say later which key a given ciphertext used: the checkpoint identity
and a position name it. A sender follows its earlier ciphertext through a refill, a change of
signing key and the end of the checkpoint.

**A verifier** holds a ciphertext and the hash of its plaintext, and is handed a checkpoint
identity and a position. It recomputes a name and finds it minted. It reads the history of mints
and never the checkpoint that the mint consumed, which is spent by then. When the identity or
the position is wrong, the name differs and nothing is found.

**The key holder** receives the ciphertext with the same identity and position, derives the
secret for them from its seed and decrypts. It keeps no list of the keys it gave out.

```mermaid
flowchart TB
  holder["Key holder<br/>seed, authorising key"]
  sender["Sender<br/>signing key, data"]
  checkpoint["Checkpoint on chain<br/>token, root, range, counter"]
  history["Mint history<br/>names of attestation tokens"]
  verifier["Verifier<br/>ciphertext and hash"]

  holder -- "public keys of a range,<br/>off chain" --> sender
  holder -- "retirement,<br/>alone" --> checkpoint
  sender -- "attestations alone,<br/>onboarding and refill<br/>with the key holder" --> checkpoint
  checkpoint -- "an attestation<br/>mints one token" --> history
  sender -- "ciphertext, hash,<br/>public mint record" --> verifier
  verifier -- "is the name<br/>minted?" --> history
  sender -- "ciphertext, identity,<br/>position" --> holder
```

The diagram shows who hands what to whom. The key holder gives the sender public keys, never a
secret. The two meet on chain at onboarding and at each refill, and the key holder can retire a
checkpoint alone. Between refills the sender attests alone. The verifier's only question to the
chain is whether a name was minted.

Background: [Spending scripts and required signatures](../tutorial/cardano.md#spending-scripts-and-required-signatures)
and [Committing to many values with one hash](../tutorial/hashes.md#committing-to-many-values-with-one-hash).
The same story with small numbers is on
[A worked example](worked-example.md#two-senders-each-with-a-checkpoint).

## The checkpoint and its token

A checkpoint is an output at the **protected address**, the address of the checkpoint script.
It holds one token, some ada and this data (`Checkpoint` in
[`Checkpoint.lean`](https://github.com/lambdasistemi/cardano-verifiable-encryption/blob/main/lean/VerifiableEncryption/Checkpoint.lean)):

| Field | Name in the model | Meaning | Changed by |
|---|---|---|---|
| checkpoint identity | `identity` | the hash of the output reference that onboarding consumed, and the name of the token | nothing |
| owner | `owner` | the hash of the sender's verification key | a change of owner |
| root | `root` | the commitment to the one-time public keys of the range | a refill |
| range | `rangeStart`, `rangeEnd` | the positions the root commits to, from the start up to, but excluding, the end | a refill |
| counter | `counter` | the next unused position | an attestation |
| return address | `payee` | where the locked ada goes when the checkpoint ends | nothing: it is fixed at onboarding |

The scripts add one field that the model does not have, the **attestation policy**: the hash
of the policy under which this checkpoint attests. It is written at onboarding and no spend
changes it: [How many scripts](#how-many-scripts-and-how-each-finds-the-other).

### Why a token, and why it is named after a consumed output

Anyone can create an output at the protected address and write any data in it. A script runs
when an output is spent, not when it is created. A copy of the data is therefore no evidence
of anything.

The token is the evidence. Its policy lets it be minted once, in a transaction that the key
holder and the sender both sign and that **consumes the output the token is named after**. An
output reference is spent at most once, so the same name cannot be minted a second time, not
even after the checkpoint has ended. The token is locked at the protected address from its
first transaction, and every spend that continues the checkpoint must pass it on.

| Guarantee | Theorem | Assumes |
|---|---|---|
| a checkpoint token is minted at most once | [`each_identity_starts_once`](lean-model.md#each-identity-starts-once-and-every-root-is-the-key-holders) | the eight [ledger premises](premises.md#premises-of-the-checkpoint-model); the identity hash binds the output reference |
| the transaction that mints it is signed by the key holder and by the recorded owner, consumes the named output and creates a checkpoint with the counter at zero | [`onboarding_has_both_consents`](lean-model.md#each-identity-starts-once-and-every-root-is-the-key-holders) | the same |
| two unspent outputs with the same checkpoint token are the same output | [`at_most_one_output_holds_a_checkpoint_token`](lean-model.md#one-token-one-live-checkpoint-until-close-or-retirement) | the same |
| an unspent output with a checkpoint token is a genuine checkpoint | [`a_token_holder_is_a_genuine_checkpoint`](lean-model.md#one-token-one-live-checkpoint-until-close-or-retirement) | the same |
| the same data without the token cannot attest | [`Toy.anyone_can_place_a_lookalike_and_it_cannot_attest`](lean-model.md#a-checkpoint-and-its-life), in the toy instance | nothing: it is a run |

The statements are under
[Each identity starts once](lean-model.md#each-identity-starts-once-and-every-root-is-the-key-holders)
and [One token, one live checkpoint](lean-model.md#one-token-one-live-checkpoint-until-close-or-retirement).
Every theorem of this page about histories is proved for the full rules, on states that
accepted transactions reach from the empty chain.

## The six transitions

A checkpoint is created by an onboarding. Three spends continue it: an attestation, a refill and
a change of owner. Two spends end it: a close and a retirement.

### What an onboarding signs and creates

```mermaid
flowchart TB
  named["Output of the sender<br/>its reference names<br/>the identity"]
  onboarding["Onboarding<br/>key holder and<br/>sender sign<br/>mints the<br/>checkpoint token"]
  created["New checkpoint<br/>identity, owner, root,<br/>range from 0, counter 0,<br/>return address,<br/>attestation policy,<br/>locked ada"]

  named -- "consumed" --> onboarding
  onboarding -- "creates, at the<br/>protected address" --> created
```

Onboarding spends no checkpoint. It consumes an ordinary output, whose reference hashed is the
identity, mints the one token of that name and locks it at the protected address. Both the key
holder and the sender sign. Every field starts here: the identity, the owner, the root and its
range, which starts at zero, the counter at zero, the return address and the attestation policy.

### The life that follows

```mermaid
stateDiagram-v2
  state "Live, positions left<br/>stays here after<br/>an attestation,<br/>an early refill,<br/>a change of owner" as Left
  state "Live, range used up<br/>this is exhaustion<br/>stays here after<br/>a change of owner,<br/>attestation refused" as Used
  state "Ended identity<br/>token burned,<br/>ada returned" as Ended
  [*] --> Left: onboarding
  Left --> Used: last position
  Used --> Left: refill
  Left --> Ended: close or retirement
  Used --> Ended: close or retirement
```

The diagram reads from the top, and each box lists the spends that leave the checkpoint where
it is. Onboarding creates the checkpoint with positions left. Each attestation uses one
position, and the attestation of the last position of the range leaves the range used up: this
is **exhaustion**. There the attestation policy refuses a further attestation until a refill
installs a new range. A refill is also accepted while positions are left: this is an **early
refill**. A change of owner leaves the checkpoint in the state it was in. A close and a
retirement end the checkpoint from either state, and both return the locked ada.

### What a continuing spend signs, keeps and changes

```mermaid
flowchart TB
  before["Checkpoint that is spent"]
  attest["Attestation<br/>owner signs<br/>counter + 1<br/>keeps owner,<br/>root, range<br/>mints a token"]
  refill["Refill<br/>key holder and<br/>owner sign<br/>new root, range<br/>from the counter<br/>keeps owner,<br/>counter"]
  owner["Change of owner<br/>owner signs<br/>new owner<br/>keeps root,<br/>range, counter"]
  after["Successor<br/>same token, address,<br/>identity, return address,<br/>attestation policy,<br/>at least the same ada"]

  before -- "to attest" --> attest
  before -- "to refill" --> refill
  before -- "to change<br/>owner" --> owner
  attest -- "creates" --> after
  refill -- "creates" --> after
  owner -- "creates" --> after
```

Each box in the middle is one spend: who signs it, what it changes and what it keeps. The box
at the bottom lists what all three keep: the token, the protected address, the identity, the
return address, the attestation policy and at least the same ada. An attestation changes the
counter only. A refill changes the root and the range, and the new range starts at the counter.
A change of owner changes the owner only, to the key the spend names. Every continuing spend
creates exactly one successor.

### What a terminal spend signs and pays

```mermaid
flowchart TB
  live["Live checkpoint<br/>token and locked ada"]
  close["Close<br/>signed by the owner"]
  retire["Retirement<br/>signed by the<br/>key holder alone"]
  ended["Ended identity<br/>token burned,<br/>locked ada paid to<br/>the return address"]

  live -- "the sender<br/>ends it" --> close
  live -- "the key holder<br/>revokes it" --> retire
  close -- "burns<br/>and pays" --> ended
  retire -- "burns<br/>and pays" --> ended
```

The two terminal spends differ only in who signs: the owner for a close, the key holder alone
for a retirement. Both burn the token, so no output can hold it again and the identity never
attests again, and both pay the locked ada to the return address recorded in the checkpoint.

### The rules, with their theorems

| Transition | Signed by | Changes | Keeps |
|---|---|---|---|
| **Onboarding** | the key holder and the sender | creates the checkpoint: the counter at zero, the range from zero | nothing existed |
| **Attestation** | the current owner | the counter, by one; mints one token for this identity and position | identity, owner, root, range, return address, attestation policy, ada |
| **Refill** | the key holder and the current owner | the root and the range; the new range starts at the counter | identity, owner, counter, return address, attestation policy, ada |
| **Change of owner** | the current owner | the owner, to the key the spend names | identity, root, range, counter, return address, attestation policy, ada |
| **Close** | the current owner | burns the token, pays the locked ada to the return address | nothing remains |
| **Retirement** | the key holder alone | the same as a close | nothing remains |

Each cell of the table is a rule of the model, and the theorems below say what follows from
the rules in every reachable history.

| What the table says | Theorem |
|---|---|
| onboarding is signed by the key holder and by the recorded owner, consumes the named output and starts the counter at zero | [`onboarding_has_both_consents`](lean-model.md#each-identity-starts-once-and-every-root-is-the-key-holders) |
| the range of a live checkpoint is not empty, fits the tree and starts at or before the counter, so at zero while the counter is zero | [`a_live_checkpoint_has_an_installed_range`](lean-model.md#the-next-key-is-found-by-its-position) |
| every spend of a checkpoint is signed by its owner, except a retirement, which the key holder signs | [`every_checkpoint_spend_has_consent`](lean-model.md#consent-the-owner-and-the-locked-ada) |
| a refill is signed by the key holder as well | [`every_refill_has_the_key_holders_consent`](lean-model.md#consent-the-owner-and-the-locked-ada) |
| a retirement is signed by the key holder | [`every_retirement_has_the_key_holders_consent`](lean-model.md#consent-the-owner-and-the-locked-ada) |
| the successor's data is what the action makes of the spent data: an attestation moves the counter by one and changes nothing else; a refill keeps the identity, the owner, the counter and the return address and starts its range at the counter; a change of owner replaces the owner and changes nothing else | [`a_successor_follows_its_action`](lean-model.md#consent-the-owner-and-the-locked-ada) |
| the owner changes only through a change of owner, to the key the spend names | [`the_owner_changes_only_by_a_change_of_owner`](lean-model.md#consent-the-owner-and-the-locked-ada) |
| an attestation mints exactly one token for the identity and the counter of the checkpoint it spends, and no other spend mints one | [`each_advance_accounts_for_its_own_mint`](lean-model.md#each-advance-has-its-own-mint-and-senders-do-not-block-each-other), [`only_an_attestation_mints`](lean-model.md#each-advance-has-its-own-mint-and-senders-do-not-block-each-other) |
| a successor holds at least the ada of the checkpoint it replaces | [`a_continuing_spend_keeps_the_locked_ada`](lean-model.md#consent-the-owner-and-the-locked-ada) |
| a close or a retirement pays at least that ada to the return address | [`a_terminal_spend_returns_the_locked_ada`](lean-model.md#consent-the-owner-and-the-locked-ada) |
| a close or a retirement ends the identity, and an ended identity never attests again | [`a_close_or_retirement_ends_the_identity`](lean-model.md#one-token-one-live-checkpoint-until-close-or-retirement), [`a_terminal_identity_never_attests_again`](lean-model.md#one-token-one-live-checkpoint-until-close-or-retirement) |

All of these assume the eight ledger premises and that the identity hash binds the output
reference. The statements are under
[What every reachable history satisfies](lean-model.md#what-every-reachable-history-satisfies),
each with a checked counterexample of what its absence allows. The attestation policy is not
a field of the model. That every continuing spend keeps it is a design choice for the scripts,
and no theorem covers it yet.

Four more facts follow the diagrams:

- **Exhaustion.** A transaction that spends, to attest, a checkpoint whose counter is at or
  beyond the end of its range is refused, whatever proof it carries and whatever the tree holds
  at that offset ([`a_mint_past_the_installed_end_is_refused`](lean-model.md#every-attested-position-has-a-provisioned-secret); it assumes the ledger
  premises only).
- **An early refill, on chain.** A refill starts its range at the counter and keeps the
  counter, so the positions that were still unused are the first positions of the new range
  ([`a_position_keeps_its_key_until_a_refill`](lean-model.md#the-next-key-is-found-by-its-position), and in the toy instance
  [`Toy.an_early_refill_runs`](lean-model.md#every-transition-run)). The rules say nothing about which keys the new root holds.
- **An early refill, the keys.** Every position of the new range holds the key derived for the
  identity and that position ([`every_installed_position_holds_its_derived_key`](lean-model.md#the-next-key-is-found-by-its-position)). This
  needs the provisioning premise: the key holder committed to the keys it derives, which
  nothing on chain checks. Under it, a position that was unused before the refill holds after
  it the same key as before, because a derived key depends only on the seed, the identity and
  the position.
- **Every position once.** For a live checkpoint every position below the counter has exactly
  one mint and no other position has one, and no identity and position ever has two
  ([`positions_below_the_counter_are_minted_once`](lean-model.md#every-position-once-and-a-counter-that-never-goes-back), [`no_position_is_minted_twice`](lean-model.md#every-position-once-and-a-counter-that-never-goes-back)).

## How the keys reach the sender

The key holder derives the secret of a position from three inputs: its **seed**, the
**checkpoint identity** and the **position**. The one-time public key is that secret times the
generator. The derivation is **hardened**: it starts from the secret seed, so nobody without the
seed can compute a key, public or secret. The word comes from hierarchical wallets, where a
hardened child key is derived from the parent's secret and a public child key can be derived
from the parent's public key alone.

```mermaid
sequenceDiagram
  participant K as Key holder
  participant S as Sender
  participant C as Chain
  Note over K,C: Onboarding
  S->>K: output to consume, signing key hash, return address
  K->>K: identity = hash of that output reference
  K->>K: derive the keys of the range, build the tree
  K->>S: bundle: identity, range, root, public keys, paths
  K->>S: onboarding transaction, signed by the key holder
  S->>S: check every key, rebuild the root, compare
  S->>C: the transaction, now signed by both
  Note over K,C: Refill, at any counter
  S->>K: ask for a range that starts at the counter
  K->>K: derive the keys of the new range, build the tree
  K->>S: bundle for the new range
  K->>S: refill transaction, signed by the key holder
  S->>S: check every key, rebuild the root, compare
  S->>C: the transaction, now signed by both
```

The sequence shows the two moments at which keys change hands. Both end in one transaction that
carries both signatures. The sender signs last, after it has compared the root it rebuilt with
the root in the transaction. Nothing secret travels: the bundle holds public keys and their
paths.

What follows from deriving a key from the seed, the identity and the position:

- **No private allocation record.** The key holder needs no list of which key it gave to whom.
  To decrypt it needs the seed and what the verifier needs too: the identity and the position.
- **A refill tried again commits to the same keys.** The same identity and positions give the
  same keys and the same root.
- **A second onboarding gives fresh keys.** A sender who is onboarded again gets a checkpoint
  named after another consumed output, so another identity. The keys derived for it differ from
  every key derived for the first checkpoint: that is the premise that derivation gives distinct
  keys to distinct pairs of identity and position (`Separates`), and it holds whether the first
  checkpoint is still live or has ended. That each checkpoint actually holds its derived keys is
  the provisioning premise. Under both, with the ledger premises and the binding identity hash,
  two checkpoints that are live at the same time hold different keys at any two positions of
  their ranges ([`distinct_positions_hold_distinct_keys`](lean-model.md#the-next-key-is-found-by-its-position)).
  If the root also binds each position, every leaf has a path and the derived keys are
  distinct as curve points, one public key encrypts at most one mint, even after the
  checkpoint ends ([`a_public_key_encrypts_at_most_one_mint_unit`](lean-model.md#a-public-key-encrypts-at-most-one-mint-unit)).
- **The counter continues across refills, so a position means one thing.** Position `5` of an
  identity is one key for the whole life of the checkpoint, whatever root was installed when it
  was used. A counter that restarted at zero at each refill would make position `0` stand for
  one key per refill. The name of a mint, the verifier's check and the key holder's derivation
  would then all need a refill number beside the position.

**The sender checks every key.** Before signing an onboarding or a refill, the sender's tool
checks that each public key of the bundle is on the curve, is not the identity `(0, 1)` and
lies in the prime-order subgroup:
[Not every point is a good key](../tutorial/elliptic-curves.md#not-every-point-is-a-good-key).
It rebuilds the tree from the keys and compares its root with the root in the transaction it is
asked to sign. This is a design choice. The model does not ask it of a key
([Validity of a one-time key](premises.md#validity-of-a-one-time-key)). The sender cannot check
that the key holder holds the secrets:
[Provisioning is trust in the key holder](premises.md#provisioning-is-trust-in-the-key-holder).

## One attestation, from the checkpoint to the decryption

```mermaid
sequenceDiagram
  participant S as Sender
  participant C as Chain
  S->>C: read the live checkpoint
  C-->>S: identity, root, range, counter
  S->>S: take the key and its path at the counter
  S->>S: encrypt to that key
  S->>S: prove that the path opens the root and the encryption is to that key
  S->>S: sign the transaction
  S->>C: spend the checkpoint, mint one token
  C->>C: checkpoint script checks the token, the owner's signature, the counter one higher
  C->>C: attestation policy checks the range, proof, name and absence of burns under its policy
  C-->>S: successor checkpoint, token minted
```

The first sequence is one attestation, from reading the checkpoint to the mint. The sender
needs nobody's help between the first step and the last. The path is public material, since it
holds no secret. In the proof it is a private input, and so is the key: the chain sees the root
and the offset, not which key was used.

```mermaid
sequenceDiagram
  participant V as Verifier
  participant C as Chain
  participant K as Key holder
  Note over V: from the sender, ciphertext, hash, public mint record
  V->>V: recompute the name from identity, position, ciphertext, hash
  V->>C: is this name minted under the policy?
  C-->>V: yes, in a confirmed transaction
  Note over K: from the sender, ciphertext, identity, position
  K->>K: derive the secret for that identity and position
  K->>K: decrypt, compare the hash
```

The second sequence is what the verifier and the key holder do with the mint, at any later
time. Each receives its inputs from the sender, outside the chain. The verifier recomputes the
name and asks the chain one question. The key holder asks the chain nothing.

The statement of the proof is fixed in the Lean model (`PublicStatement`, `PrivateWitness`):

| Public, in this order | Where it comes from | Private |
|---|---|---|
| the root | the checkpoint that the transaction spends | the one-time public key |
| the leaf offset, `counter − start` | computed by the policy after checking `start ≤ counter < end` | the membership path of that key |
| the ephemeral point | the sender's request | the ephemeral scalar |
| the body digest | the sender's request | the plaintext |
| the plaintext hash | the sender's request | |

As field elements the public values are six: `root, offset, E.x, E.y, body digest, h`. The
relation has two parts: the path opens the root at the offset to the key, and the
[four constraint groups](circuit.md#the-four-constraint-groups) hold for that same key
([The circuit for a checkpoint](circuit.md#the-circuit-for-a-checkpoint)).

The name of the token is computed by the policy from five inputs, in this order: the checkpoint
identity, the position, the ephemeral point, the body digest and the plaintext hash
(`Scheme.name`). The first two come from the spent checkpoint and the other three from the
request.

## The public mint record

A **public mint record** is what a verifier is handed, beside the ciphertext and the plaintext
hash, to check a mint made through a checkpoint. It holds nothing private: no one-time key, no
path, no scalar, no plaintext and no salt.

| Field of the record | Meaning |
|---|---|
| network and attestation policy | where the mint is |
| mint reference | the transaction that minted the token. Optional when the mint is looked up by name; when present it is checked |
| checkpoint identity | 32 bytes |
| position | the counter of the checkpoint that the transaction spent |
| ephemeral point, body digest, plaintext hash | the three values of the sender's request |
| name | the 32-byte name of the token |

This record and its two sources are a design choice. In the model the checkpoint identity and
the position are arguments of the verifier's check (`Chain.Attests`), and where they come from
is left open.

### Where the verifier obtains it

```mermaid
flowchart TB
  file["From the sender<br/>the record, as a file"]
  tx["From the chain<br/>the minting transaction"]
  claim["Claimed identity<br/>and position"]
  own["The verifier's own<br/>ciphertext and hash"]
  name["Expected name"]
  lookup{"Minted under the<br/>expected policy,<br/>and confirmed?"}
  yes["Attested for that<br/>identity and position"]
  no["No match"]

  file -- "read" --> claim
  tx -- "read" --> claim
  claim -- "first two<br/>inputs" --> name
  own -- "point, digest<br/>of the body, hash" --> name
  name -- "search the<br/>mint history" --> lookup
  lookup -- "yes" --> yes
  lookup -- "no" --> no
```

The record reaches the verifier in one of two ways, and both end in the same name check.

- **From the sender.** The command that attests writes the record to a file, and the sender
  hands it over with the ciphertext. The verifier looks the mint up by name under the expected
  policy. The mint reference narrows the search. If the record has one, the transaction that
  the search finds must be that transaction. If it has none, the search by name is enough.
- **From the minting transaction.** Given only a reference to the transaction, the verifier
  reads the record from the transaction itself, as the block recorded it. The three values of
  the request are in the redeemer of the attestation policy. The name is in the mint field. The
  identity and the position are in the successor checkpoint that the same transaction creates.
  The verifier considers outputs at the expected checkpoint script's address that hold its
  checkpoint token. An onboarding in the same transaction can add a second such output,
  with counter zero. Among those with a positive counter, the verifier takes the output
  whose identity and counter minus one, together with the ephemeral point, body digest and
  plaintext hash, reproduce the minted name. The verifier reads the outputs from the recorded
  transaction, so it can find the successor even after the sender has spent it.

### What is a claim, and which check settles it

| Value | Supplied by | Settled by |
|---|---|---|
| the ciphertext | whoever asks | it is the subject of the check |
| the plaintext hash | the verifier's own source, not the sender's record | it is the subject of the check |
| the key holder's authorising key, the network, the two published scripts and the verification key of the checkpoint circuit | the verifier's own knowledge and the release it trusts | from them the verifier computes the two script hashes itself: [How many scripts](#how-many-scripts-and-how-each-finds-the-other) |
| the attestation policy in the record | the record | it must equal the hash the verifier computed. A mint under another policy is not the expected mint ([`Toy.a_mint_under_another_policy_is_not_the_expected_mint`](lean-model.md#a-matching-mint-identifies-its-checkpoint)) |
| the ephemeral point, body digest and plaintext hash in the record | the record | they must equal the point of the ciphertext, the digest the verifier computes from the body, and the verifier's own hash. If not, the record does not belong to this ciphertext |
| the checkpoint identity and the position | the record | the name computed from them, the ciphertext and the hash is found minted. One name stands for one tuple ([`a_name_binds_the_checkpoint_the_ciphertext_and_the_hash`](lean-model.md#a-matching-mint-identifies-its-checkpoint)), and a match means the genuine checkpoint of that identity was spent at that position ([`a_matching_mint_identifies_its_checkpoint`](lean-model.md#a-matching-mint-identifies-its-checkpoint)) |
| the name in the record | the record | the verifier recomputes it |
| the mint reference, when the record has one | the record | it must be the transaction that the search by name finds. With or without it, the transaction found is on the chain, succeeded, and mints exactly that name with quantity one under the expected policy |

A wrong identity or a wrong position gives another name, and no mint is found. The verifier
reports that differently from a search it could not complete.

**Confirmation.** A mint counts once it is confirmed. What confirmed means is one convention
for the whole project: the convention of the verifier for a fixed key, published with that
verifier, which is not written yet. This page defines no other. Until the condition holds the
verifier reports the mint as pending, and after a rollback it checks again that the mint is on
the chain it follows.

## Two attestations of one sender, followed

[The worked example](worked-example.md#two-senders-each-with-a-checkpoint) runs this design on
small numbers, and Lean evaluates every one of them. For each mint it gives:

| What | Where |
|---|---|
| the original output, the successor, the counter, the range and the leaf offset | [Each mint: outputs, counter, range and offset](worked-example.md#each-mint-outputs-counter-range-and-offset) |
| the one-time key, its path and the encryption | [Each mint: the key and the encryption](worked-example.md#each-mint-the-key-and-the-encryption) |
| the inputs of the name and the name the policy checks, for every mint | [What the policy checks for each mint](worked-example.md#what-the-policy-checks-for-each-mint) |
| the rows Lean prints, which a check compares with the page | [The four mints, as Lean prints them](worked-example.md#the-four-mints-as-lean-prints-them) |
| the verifier's check of the first mint after the refill, with a wrong position and a wrong identity | [The verifier checks the first mint after the refill](worked-example.md#the-verifier-checks-the-first-mint-after-the-refill) |
| the earlier secret, derived again after the refill, and the plaintext hash it reproduces | [The key holder opens the first ciphertext after the refill](worked-example.md#the-key-holder-opens-the-first-ciphertext-after-the-refill) |

```mermaid
flowchart TB
  first["Position 0 attested<br/>output 6 spent,<br/>output 8 created"]
  second["Position 1 attested<br/>output 8 spent,<br/>output 10 created,<br/>range used up"]
  refill["Refill<br/>output 10 spent,<br/>output 12 created,<br/>new root, range 2 to 4"]
  third["Position 2 attested<br/>output 12 spent,<br/>output 13 created"]
  verifier["Verifier<br/>name for identity 1000,<br/>position 0: found minted"]
  holder["Key holder<br/>secret 2001 derived,<br/>hash 10056 reproduced"]

  first -- "next counter" --> second
  second -- "key holder<br/>and sender sign" --> refill
  refill -- "next counter" --> third
  third -- "afterwards: first<br/>ciphertext and hash" --> verifier
  third -- "afterwards: first<br/>ciphertext" --> holder
```

The diagram is the first sender of the worked example, from the top. The verifier and the key
holder come back to the first mint after the refill and the third attestation. Output `6`,
which that mint consumed, is spent, and the live checkpoint has another root. Neither of them
reads it: the verifier finds the name for identity `1000`, position `0` in the mint
history, and the key holder derives the secret `2001` again and reproduces the hash `10056`.

## What a mint through a checkpoint guarantees

Each row names the theorem and every premise it takes. "The ledger premises" are the eight of
[Premises of the checkpoint model](premises.md#premises-of-the-checkpoint-model). Unless a row
says otherwise, it is about a chain that accepted transactions reach from the empty one under
the full checkpoint rules and the full attestation policy. The premises about the primitives of
the encryption, which the fixed key needs too, are on [Premises](premises.md#premises). One of
them is that the digest binds the body: the theorems speak of the digest of a body, and it is
that premise which makes the digest stand for one body.

| Guarantee | Theorem | Assumes |
|---|---|---|
| A matching name means that a transaction spent, to attest, the genuine checkpoint of that identity at that position, with a proof that verified for its root, its offset, the ephemeral point of the ciphertext, the digest of its body and this hash, and that the key holder signed for that root | [`a_matching_mint_identifies_its_checkpoint`](lean-model.md#a-matching-mint-identifies-its-checkpoint) | the ledger premises; the identity hash binds; the name binds its five inputs |
| The secret derived for that identity and position decrypts the ciphertext to a plaintext with that hash | [`the_derived_secret_opens_an_attested_ciphertext`](lean-model.md#the-derived-secret-opens-an-attested-ciphertext) | the three above; a verifying proof has a witness; the root binds a position; a leaf has a path; the key holder committed to the derived keys (provisioning); a derived key is the public key of the derived secret |
| Every mint is at a position of the installed range, where the checkpoint holds the derived key | [`every_attested_position_has_a_provisioned_secret`](lean-model.md#every-attested-position-has-a-provisioned-secret) | the ledger premises; the identity hash binds; provisioning; a derived key is the public key of the derived secret |
| A mint at or beyond the end of the range is refused | [`a_mint_past_the_installed_end_is_refused`](lean-model.md#every-attested-position-has-a-provisioned-secret) | the ledger premises, from any chain and under any checkpoint rules |
| One public key encrypts at most one mint | [`a_public_key_encrypts_at_most_one_mint_unit`](lean-model.md#a-public-key-encrypts-at-most-one-mint-unit) | the ledger premises; the identity hash binds; the root binds a position; a leaf has a path; provisioning; derivation gives distinct keys, as points of the curve, to distinct pairs of identity and position |
| A sender with a key left can attest any plaintext, and the secret recovers it | [`an_honest_sender_with_a_key_left_can_attest`](lean-model.md#an-honest-sender-with-a-key-left-can-attest) | the ledger premises; the identity hash binds; a witness yields a verifying proof; a live checkpoint with a position left; funding inputs that are unspent ordinary outputs without tokens; unspent collateral; a path for the key at the counter and a secret behind that key |
| A match found once is found in every later chain, whatever the later transactions do | [`an_earlier_match_survives_every_later_transaction`](lean-model.md#a-burn-and-every-later-transaction-keep-an-earlier-match) | nothing: it holds from any chain and under any rules, because the mint history only grows |
| After a refill, a change of owner, a close, a retirement or a burn the check still passes and the derived secret still opens the ciphertext | [`an_attested_ciphertext_stays_open`](lean-model.md#a-burn-and-every-later-transaction-keep-an-earlier-match) | what the second row assumes |
| Once a transaction that spends an output is accepted, another transaction that spends the same output is refused | [`competing_spends_exclude_each_other`](lean-model.md#each-advance-has-its-own-mint-and-senders-do-not-block-each-other) | the ledger premises. It is proved for the ledger and the checkpoint rules, whatever the rules. The chain with the attestation policy accepts nothing that they refuse (`Chain.accepts`), so the refusal holds there too |
| A transaction that the ledger and the checkpoint rules accept is still accepted by them after another transaction that spends none of its spending inputs, reference inputs or collateral | [`a_disjoint_spend_stays_enabled`](lean-model.md#each-advance-has-its-own-mint-and-senders-do-not-block-each-other) | the ledger premises. It is proved for the ledger and the checkpoint rules, whatever the rules, and not for the attestation policy |

The statements in full and a checked counterexample for each rule and each premise are under
[What every reachable chain satisfies](lean-model.md#what-every-reachable-chain-satisfies). The
second row holds only under the provisioning premise, which nothing on chain checks.

## Why this design, and what it rejected

| Design | How it would work | Why it was rejected |
|---|---|---|
| **One-time keys in a checkpoint for each sender** | each sender spends its own output at every attestation and encrypts to the key at its counter | chosen: a leaked one-time secret opens what was encrypted to one key, two senders never spend the same output, and no key can be computed without the seed |
| A rolling series of keys | one key for all senders, replaced at the end of each period | a key is reused throughout a period, so one leaked secret opens every message of that period |
| A shared pool of keys | one output holds keys, and whoever attests takes the next one | every attestation spends the same output, so senders who have nothing to do with each other compete for it, and all but one must build their transaction again |
| Public child derivation | the key holder publishes a parent public key, and the sender computes the key of each position from it, with no tree and no refill | with the additive public derivation considered here, a child secret is the parent secret plus a number anyone computes from the public parent material. One leaked child secret, minus that number, is the parent secret, and with it every other key |
| A strict global counter | one counter for all senders orders every attestation | unrelated senders are serialised: each attestation waits for the one before it |
| A counter that restarts at each refill | positions count from zero under every root | a position stands for one key per refill, so the name, the verifier and the key holder need a refill number as well |

The price of the chosen design is the tree, the refill and the proof of membership.

## What a checkpoint reveals, and what can go wrong

### What an observer learns

- **A checkpoint identity links its mints.** Every attestation of one checkpoint spends the
  same chain of outputs and is signed by its owner. The mints of one identity are linked to one
  another and to the keys that owned it.
- **The counter counts.** The data of a checkpoint is readable by anyone, and its counter is
  the number of attestations that checkpoint has made.

### Limits of one-time keys

- **Concurrent spends compete.** Two transactions that spend the same checkpoint cannot both
  be accepted ([`competing_spends_exclude_each_other`](lean-model.md#each-advance-has-its-own-mint-and-senders-do-not-block-each-other)). The one that loses has to be built again:
  the counter moved, so it needs the next key, a fresh encryption and a fresh proof.
- **One mint for a key, not one ciphertext.** The chain lets a public key encrypt at most one
  mint ([`a_public_key_encrypts_at_most_one_mint_unit`](lean-model.md#a-public-key-encrypts-at-most-one-mint-unit)). It cannot stop anyone who has the public
  key from encrypting more to it off chain. A leaked one-time secret opens every ciphertext
  encrypted to that key, attested or not.
- **What hardened derivation is assumed to give.** A derived secret reveals nothing about the
  seed, so a leaked one-time secret does not expose the parent. Derived secrets of different
  identities and positions are unrelated, so it does not expose a sibling either. Distinct pairs
  give distinct keys. The model takes the last as the premise `Separates` and that a derived
  public key belongs to the derived secret as `Scheme.DerivesFrom`. It does not model the first
  two: secrecy is outside the model. The derivation function itself is pinned with the commands.
- **The seed opens everything.** Whoever has the seed derives every one-time secret: of every
  checkpoint, of positions already used and of positions not yet installed. A refill installs
  new keys from the same seed and does not help.
- **The key holder can withhold a refill.** A refill needs the key holder's signature
  ([`every_refill_has_the_key_holders_consent`](lean-model.md#consent-the-owner-and-the-locked-ada)). A sender whose range is used up cannot attest
  until the key holder signs one. It can still close the checkpoint and get the ada back.

### A lost or stolen key

| What happened | What follows | What can be done |
|---|---|---|
| The sender loses its signing key | It cannot attest, refill, change the owner or close: each needs the owner's signature ([`every_checkpoint_spend_has_consent`](lean-model.md#consent-the-owner-and-the-locked-ada)). The ada stays locked | The key holder retires the checkpoint, alone, and the ada goes to the return address. It onboards the sender again with a fresh signing key. The new checkpoint has a fresh identity and fresh keys ([`Toy.a_retirement_and_a_fresh_onboarding_run`](lean-model.md#every-transition-run)). Earlier mints stay verifiable and readable ([`an_attested_ciphertext_stays_open`](lean-model.md#a-burn-and-every-later-transaction-keep-an-earlier-match)) |
| A thief has the sender's signing key | While the checkpoint is live the thief does what the sender can: it attests and uses positions, changes the owner to a key of its own, or closes. It cannot refill alone, and it cannot take the locked ada: a close pays the return address fixed at onboarding, whoever the owner is by then | The key holder retires the checkpoint |
| A thief has the key holder's authorising key | It can retire any checkpoint alone. With a sender's signature it can onboard and refill, and so install keys of its own, which the key holder cannot open. The sender cannot tell: the keys are valid points and their paths open the root | Nothing on chain detects the substitution: the proof shows that the ciphertext is encrypted to the key the checkpoint holds, and cannot show whose key that is ([`Toy.a_wrongly_provisioned_key_is_attested_and_stays_closed`](lean-model.md#the-derived-secret-opens-an-attested-ciphertext)) |

The last row is the provisioning premise seen from the outside:
[Provisioning is trust in the key holder](premises.md#provisioning-is-trust-in-the-key-holder).

## Decisions

Every row is a design choice in the sense of the note at the top, except where it names a
theorem. The sections after the table give the details that the circuit and the scripts need.

| Question | Chosen | Why | Rejected, and why |
|---|---|---|---|
| Where a spender reads the checkpoint data | inline data on the output, with the identity, owner, root, range, counter, return address and attestation policy in a fixed order | the sender's tool, both scripts and a verifier read every field from the output or the transaction, with nothing else to supply | a commitment to the fields with an opening supplied at every spend: each spend carries and checks the opening, and nobody reads the counter or the root from the chain. A token whose name changes with the state: the name could not be the permanent identity |
| How many scripts run | two: one checkpoint script that is both the policy of the checkpoint tokens and the validator of the protected address, and a separate attestation policy that has the hash of the first as a parameter | the two kinds of token have different policies, a refill or a close does not carry the proof verifier, and no hash depends on itself | one script for everything: [the comparison below](#how-many-scripts-and-how-each-finds-the-other) |
| May a transaction that attests through a checkpoint also burn other attestation tokens? | no. This is the model's rule (`mintBurnsNoAttestationUnit`, [`Toy.without_the_burn_check_a_mint_can_burn_an_earlier_unit`](lean-model.md#minting-and-burning-in-the-worked-example)) | both policies follow one rule. Every run of the attestation policy either mints or burns | allow it, saving a fee when a sender folds a new attestation into a payment that burns, at the cost of a second case in the script |
| What bytes are signed, committed and hashed | fixed-width fields in every hashed input; the identity and the position at fixed widths in the name; the fields of the checkpoint data in a fixed order; signatures are ordinary transaction signatures | a fixed width needs no separator, keeps leading zeros and splits in one way only, as for [the name for a fixed key](construction.md#what-the-verifier-does) | a canonical length-delimited encoding of the fields: also unambiguous, but every tool has to reproduce one serialiser's canonical form byte for byte. A separately signed message: the scripts would verify signatures themselves, where the model takes the signers from the ledger |
| Where a verifier obtains the public mint record | from the sender, for a lookup by name, or from the minting transaction, given its reference; the same name check for both | a verifier with only a transaction reference is served, and nothing is added to the transaction | extra data carried with the mint, in the transaction's metadata or on the output that receives the token: more bytes for values the transaction already holds |
| Who provides and receives the locked ada | the sender funds it; it returns to an address designated at onboarding | the ada serves the sender's checkpoint, and no party has to trust the other with it | the key holder sponsors the ada and recovers it: the key holder would lock ada of its own for every sender it onboards, and get it back only when each checkpoint ends |
| Whether the return address follows the owner | no: the return address is fixed at onboarding, and no spend changes it, a change of owner included. This is the model's rule (`Successor.keepsThePayee`, [`a_successor_follows_its_action`](lean-model.md#consent-the-owner-and-the-locked-ada)) | a thief who holds the sender's signing key can attest, change the owner or close, but cannot redirect the locked ada. A sender who changes wallet keeps the original address to recover it | the address follows the current owner: a stolen signing key would take the ada by changing the owner and then closing |
| What the command does at exhaustion | it reports that the range is used up and stops; a refill is a separate transaction signed by both | a refill needs the key holder's signature and a new bundle, which the sender's command cannot obtain alone | arranging the refill, waiting for its confirmed successor and then preparing the attestation in one command: it hides a wait on another party inside an attestation |

### How many scripts, and how each finds the other

```mermaid
flowchart TB
  key["Key holder's<br/>authorising key"]
  checkpoint["Checkpoint script<br/>policy of its tokens,<br/>validator of the<br/>protected address"]
  vk["Verification key<br/>of the circuit"]
  attestation["Attestation policy<br/>mints attestation tokens"]
  data["Checkpoint data<br/>names the<br/>attestation policy"]

  key -- "parameter" --> checkpoint
  checkpoint -- "its hash is<br/>a parameter" --> attestation
  vk -- "parameter" --> attestation
  attestation -- "its hash is written<br/>at onboarding" --> data
  data -- "read at<br/>every spend" --> checkpoint
```

The diagram is the order of application. The checkpoint script is fixed first, from the key
holder's authorising key. The attestation policy is fixed second, from the hash of the
checkpoint script and the verification key. Its hash is then written in the data of each
checkpoint at onboarding. The checkpoint script never contains the hash of the attestation
policy: it reads it from the data. No hash depends on itself.

| | Two scripts (chosen) | One script for every purpose (rejected) |
|---|---|---|
| Order of application | the authorising key gives the checkpoint script; its hash and the verification key give the attestation policy; onboarding writes the hash of the attestation policy in the data | the authorising key and the verification key give the one script |
| How a verifier derives the expected policies | from the key holder's authorising key, the two published scripts and the verification key it computes both hashes | it computes the one hash from the same material |
| Which hashes a spender checks | the checkpoint script recognises a checkpoint by a token under its own hash, and requires the mint under the policy named in the data. The attestation policy requires a spent input at the address of the checkpoint script, holding a token of that script, whose data names the attestation policy's own hash | only its own hash |
| How a burn of an attestation token and the end of a checkpoint stay distinct | by the policy: a negative entry under the attestation policy is a burn of an attestation token, and in a transaction that mints nothing under that policy it asks for nothing. A negative entry under the checkpoint script is the end of a checkpoint and is reached only through a close or a retirement | by the name alone: both names are hashes of 32 bytes, so one kind needs a marker, and each burn has to be told apart by it |
| What every spend carries | a refill, a change of owner, a close and a retirement run the checkpoint script only | every spend runs the script that contains the proof verifier |

What each script checks is the Lean rule, obligation by obligation
([The six transitions](lean-model.md#the-six-transitions),
[The attestation policy](lean-model.md#the-attestation-policy)). The arrangement adds the
following, as design choices:

- **The attestation policy is named in the data.** The field is written at onboarding and every
  continuing spend keeps it, like the identity. The two signers of an onboarding agree to it:
  each tool computes the hash of the attestation policy itself and refuses to sign another
  value. The attestation policy refuses to mint through a checkpoint whose data names another
  policy, so a checkpoint onboarded with a wrong value never produces a mint that a verifier
  accepts.
- **The match between spends and mints is enforced from both sides**, as the model allows
  (`Obligation.unitsMatchAttestingSpends`). Both sides count **minted** tokens: the entries of
  the mint field with a positive quantity. To attest, the checkpoint script requires that
  exactly one token is minted under the policy named in its data, with quantity one and with
  the name computed from its own identity and counter and from the request. For every other
  action it requires that no token is minted under that policy. The attestation policy, when
  a token is minted under it, requires exactly one spent checkpoint, spent to attest, and
  exactly one minted token, with quantity one.
- **A mint cannot burn another attestation unit.** The attestation policy refuses a mint
  with any negative quantity under that same policy. Without `mintBurnsNoAttestationUnit`,
  the sender can mint position one and burn the unit of position zero in one transaction
  ([`Toy.without_the_burn_check_a_mint_can_burn_an_earlier_unit`](lean-model.md#the-attestation-policy)).
  A pure burn still needs no request and spends no checkpoint.
- **Where the checkpoint script finds the request.** Its own redeemer carries the action and,
  for a change of owner, the new key. It does not repeat the request. The checkpoint script
  reads the ephemeral point, the body digest and the plaintext hash from the redeemer that the
  same transaction passes to the attestation policy named in the data: a script is shown the
  redeemers of every script of its transaction. Two alternatives were rejected. A second copy
  of the three values in the spending redeemer would have to be compared with the first. And
  leaving the name to the attestation policy alone would make the checkpoint script count a
  mint for its position on the word of a hash it cannot check.
- **A minted checkpoint token is always an onboarding.** As a policy, the checkpoint script
  checks every entry with a positive quantity under its hash against all the rules of an
  onboarding, each on its own and whatever else the transaction does: one token of that name,
  named after an output the transaction consumes, locked alone at the protected address under
  data that names it, both signatures, the counter at zero. Entries with a negative quantity
  in the same transaction change none of this. So a transaction that closes one checkpoint
  and onboards another meets the rules of both.
- **A burned checkpoint token is always a close or a retirement.** As a policy, the checkpoint
  script asks nothing of an entry with a negative quantity. It does not need to: a checkpoint
  token is held only by a checkpoint, at the protected address, so it reaches the mint field
  only through a spend that the same script judges as a validator, and a continuing spend has
  to pass the token on. In the model this is [`a_token_holder_is_a_genuine_checkpoint`](lean-model.md#one-token-one-live-checkpoint-until-close-or-retirement);
  the scripts have to keep it true, which is what the onboarding rules and the rules for a
  successor are for.
- **Both scripts are published once as reference scripts**, like
  [the policy for a fixed key](construction.md#where-the-script-lives).

The model has one protected address, one checkpoint policy and one attestation policy, and no
field for a policy in the data. That the scripts as arranged here enforce the obligations of
the model, the extra field included, has to be shown when they are written, with an accepted
and a refused case for each obligation.

### The bytes

Every integer in a hashed input is written at a fixed width, unsigned and big-endian. A field
element is 32 bytes and a point is 64 bytes, first `x` then `y`, as for
[a fixed key](construction.md#what-the-verifier-does). A value that does not fit its width, or
a field word at or above the modulus, is refused before anything is hashed.

**The checkpoint identity** is Blake2b-256 of 40 bytes:

| Bytes | Content |
|---|---|
| 0 to 31 | the identifier of the transaction that created the consumed output |
| 32 to 39 | the index of that output in its transaction, 8 bytes |

**The name of an attestation token** is Blake2b-256 of 168 bytes:

| Bytes | Content | From |
|---|---|---|
| 0 to 31 | the checkpoint identity | the spent checkpoint |
| 32 to 39 | the position, 8 bytes | the counter of the spent checkpoint |
| 40 to 71 | `E.x` | the request |
| 72 to 103 | `E.y` | the request |
| 104 to 135 | the body digest | the request |
| 136 to 167 | the plaintext hash | the request |

```mermaid
flowchart TB
  spent["From the spent checkpoint<br/>identity, 32 bytes<br/>position, 8 bytes"]
  request["From the request<br/>E.x and E.y, 64 bytes<br/>body digest, 32 bytes<br/>plaintext hash, 32 bytes"]
  preimage["Six fields in order<br/>168 bytes"]
  name["Token name<br/>32 bytes"]

  spent -- "bytes 0 to 39" --> preimage
  request -- "bytes 40 to 167" --> preimage
  preimage -- "Blake2b-256" --> name
```

The diagram is the name: two fields from the spent checkpoint, then four from the request,
hashed together. Every field has one width, so the 168 bytes split in one way and two
different tuples never give the same input. That the hash itself gives two inputs different
names is the premise `Scheme.NameBinds`.

**The position has a bound.** A position is at most `2^64 − 2`, and the end of a range at most
`2^64 − 1`. An installation with a larger end is refused. Every position that can be attested
then fits 8 bytes, and so does its successor counter, which is at most the end of the range. A
conversion that does not fit 8 bytes fails, and the script fails with it. The model has no such
bound: its positions are natural numbers of any size.

**The checkpoint data** is the inline datum of the output. As script data it is one
constructor, with index `0`, and exactly eight fields in this order:

| Order | Field | Encoding as script data |
|---|---|---|
| 1 | checkpoint identity | a byte string of 32 bytes |
| 2 | owner | a byte string of 28 bytes, the hash of a verification key |
| 3 | root | a byte string of 32 bytes: one field element, unsigned and big-endian, below the modulus. It is the same word as in a hashed input |
| 4 | range start | an integer |
| 5 | range end | an integer |
| 6 | counter | an integer |
| 7 | return address | an address in the form in which scripts are shown the address of an output: a payment credential and an optional staking credential (the `Address` type of Plutus). It is not the byte string of an address as a wallet displays it |
| 8 | attestation policy | a byte string of 28 bytes, the hash of a script |

The data is not a list, and it has no ninth field. The scripts refuse a spend of an output
whose data has another constructor, another number of fields, a byte string of another length
or a negative integer.

Any address that an output can have may be a return address: with a key or a script as its
payment credential, with or without a staking credential. A close and a retirement pay an
output whose address equals it in both parts.

An installation requires `0 ≤ start < end`, `end − start ≤ capacity`, `end ≤ 2^64 − 1` and a
root below the modulus. The first two and the last are the model's obligations for an
installation (`Installation`); the model's test that a value is a root at all
(`Setting.inDomain`) becomes "a field element below the modulus". The fit in the tree is
written as `end − start ≤ capacity` on purpose. It is the model's `end ≤ start + capacity`,
and a tool that keeps positions in 64 bits cannot overflow on it, because `start < end` was
checked first.

**What is signed.** Nothing but transactions. The key holder and the sender sign the
transaction that onboards or refills, with ordinary keys, and the ledger checks the signatures.
The scripts compare key hashes with the list of signers:
[Signatures](premises.md#signatures).

### The tree of keys

The root commits to the keys with a hash tree:
[Committing to many values with one hash](../tutorial/hashes.md#committing-to-many-values-with-one-hash).
The proof has to recompute one path of it, so the tree uses Poseidon, with the permutation, the
sponge and the parameters of
[Poseidon inputs and parameters](../tutorial/hashes.md#poseidon-inputs-and-parameters). Their
source is recorded there: the parameter table of the Poseidon paper and the authors' generator
at a pinned revision. Blake2b-256 is the function built into Cardano scripts.

Two frames are added to the three of the fixed key, each with a tag of its own:

| Use | Complete input, in absorption order |
|---|---|
| Leaf | `[4, 0, x(pk), y(pk)]`, for the one-time public key `pk`; the second element is the height, `0` for a leaf |
| Parent at height `k` | `[5, k, left, right]`, where `1 ≤ k ≤ depth`: a parent of two leaves has height `1`, and the root has height `depth` |

```mermaid
---
config:
  flowchart:
    nodeSpacing: 16
---
flowchart TB
  root["Root<br/>height 2"]
  left["Parent<br/>height 1"]
  right["Parent<br/>height 1"]
  l0["Leaf 0<br/>key"]
  l1["Leaf 1<br/>key"]
  l2["Leaf 2<br/>key"]
  l3["Leaf 3<br/>padding"]

  root -- "left" --> left
  root -- "right" --> right
  left -- "left" --> l0
  left -- "right" --> l1
  right -- "left" --> l2
  right -- "right" --> l3
```

The diagram is a tree of depth two with a range of three positions. The leaves at the offsets
`0`, `1` and `2` are the leaf frames of three keys, the leaf at offset `3` is padding, and
each parent is the parent frame of its left and its right child, with its height.

- **Distinct inputs.** A leaf and a parent have different tags, and a parent carries its
  height. A parent hashes its left child before its right child, so swapping two subtrees
  changes the root. Each frame is four field elements, two pairs for the sponge, with no
  filler.
- **Path order.** A path is `depth` field elements, numbered `0` to `depth − 1`: element `i` is
  the sibling of the node of height `i` on the way up, so element `0` is the sibling of the
  leaf and element `depth − 1` is the other child of the root. As bytes the path is those
  elements as 32-byte words in that order. The offset has `depth` bits, and bit `i`, counting
  the lowest bit as bit `0`, says on which side the node of height `i` stands. With bit `i`
  equal to `0` that node is the left input and path element `i` the right input. With `1` it is
  the other way round. Either way the result is the parent of height `i + 1`, hashed with the
  frame `[5, i + 1, left, right]`. Step `i = 0` starts from the leaf and step `i = depth − 1`
  gives the root.
- **No wrapping.** The circuit splits the public offset into exactly `depth` bits and requires
  that they add up to it. An offset at or beyond the capacity, `2^depth`, has no such bits and
  no proof. The policy has already refused a range that does not fit the tree.
- **Padding.** A range may be shorter than the capacity: a shorter range fits the same tree.
  Every leaf at an offset beyond the range is the leaf frame of the pair `(0, 0)`, which is not
  a point of the curve and so not the encoding of any key. A subtree that holds only padding has the same
  hash as every other such subtree of its height, so the sender rebuilds a root from the keys of
  a short range without hashing every spare leaf. No guarantee rests on what a spare leaf holds: a mint beyond the
  end of the range is refused by the policy ([`a_mint_past_the_installed_end_is_refused`](lean-model.md#every-attested-position-has-a-provisioned-secret)).
- **Paths are public.** Anyone with the public keys of a range rebuilds the tree and every
  path, without the seed.

These frames are not in the executable Poseidon of the Lean model, which has the three frames
of the fixed key. The shared byte vectors are published with the membership circuit: leaves, parents,
roots, paths, checkpoint data and complete names, with a short range under a padded root.

**The depth is not chosen here.** It is chosen from measurements when the membership circuit
is built, and recorded on this page. What the choice weighs:

- each extra level adds one hash to the proof, on the proving side only. The transaction still
  carries one root and a proof of the same size, and the check on chain has the same six public
  field elements;
- the number of keys committed at once sets how many keys the key holder derives, how large the
  bundle is and how often a refill is needed;
- the depth is fixed in the circuit, so changing it requires a new setup for the circuit.

### The locked ada

- **Who funds it.** The sender. The output that onboarding consumes, the one the identity is
  named after, is one of the sender's own, so the sender chooses the identity's source and the
  key holder derives the keys from it.
- **Both sign either way.** Onboarding carries the key holder's and the sender's signatures
  whoever funds it ([`onboarding_has_both_consents`](lean-model.md#each-identity-starts-once-and-every-root-is-the-key-holders)). With sender funding the two also agree on
  the sender's inputs before the key holder derives anything, because one of them names the
  identity.
- **Who is paid at the end.** The return address recorded in the checkpoint, at a close and at
  a retirement alike ([`a_terminal_spend_returns_the_locked_ada`](lean-model.md#consent-the-owner-and-the-locked-ada)).
- **Principal and fees are separate.** The ada in the checkpoint is the principal. Fees and
  collateral come from other inputs of each transaction, never from the checkpoint: a successor
  holds at least the ada it found ([`a_continuing_spend_keeps_the_locked_ada`](lean-model.md#consent-the-owner-and-the-locked-ada)). The model has no
  fee and no balance of ada, so it shows only that the principal is not reduced. How much ada a
  checkpoint has to hold is measured with the scripts.
- **The return address does not follow the owner.** It is fixed at onboarding. A change of owner
  replaces the owner and nothing else ([`a_successor_follows_its_action`](lean-model.md#consent-the-owner-and-the-locked-ada)), so the ada of a
  checkpoint whose owner changed still returns to the address designated at onboarding. A
  thief who holds the sender's signing key can attest, change the owner or close, and cannot
  redirect the ada. A sender who changes wallet keeps the original address to recover it. The
  alternative, an address that follows the current owner, was rejected: a stolen signing key
  would take the ada by changing the owner and then closing.

### At exhaustion

When the counter has reached the end of the range, the command that attests builds no
transaction. It reports that the range is used up, with the identity, the counter and the end
of the range, and names the refill as the next step. A refill is a transaction of its own, with
a new bundle and both signatures. After it is confirmed the sender attests as before. Neither
this path nor the rejected one tries to mint past the end, and the chain would refuse it
([`a_mint_past_the_installed_end_is_refused`](lean-model.md#every-attested-position-has-a-provisioned-secret)).

## Open decisions

| Question | State | What is known |
|---|---|---|
| How deep is the tree? | Chosen from measurements when the membership circuit is built | [The tree of keys](#the-tree-of-keys) |
| Is the key holder's authorising key one key or a condition on several? | Decided when the checkpoint script is written | The model has one key hash (`Setting.keyHolder`). The scripts publish the exact condition and what a verifier needs to recompute the script hashes |

## What the model leaves to this page

The Lean model is the authority for behaviour. Each row below is a point the model leaves
open, the choice made here, and how the choice will be checked once it is implemented.

| The model has | This page chooses | Checked by |
|---|---|---|
| a hash of an output reference, with the premise that it binds (`Setting.identityOf`, `Setting.HashBinds`) | Blake2b-256 of 40 bytes | shared byte vectors; the scripts and the tools compute the same identity |
| a name of five inputs, with the premise that it binds (`Scheme.name`, `Scheme.NameBinds`) | Blake2b-256 of 168 bytes | shared byte vectors; a changed identity and a changed position each give another name |
| a root that opens to a key at an offset, with two premises (`Scheme.opens`, `Scheme.PathsBind`, `Scheme.LeavesOpen`) and a capacity (`Setting.capacity`) | a Poseidon tree with tagged leaves and parents, a path order and padding | shared vectors for an ordinary leaf, the last leaf and the first leaf after a refill; the compiled circuit refuses the adjacent key under the claimed offset |
| positions of any size | positions up to `2^64 − 2` | the scripts accept an end of `2^64 − 1` and refuse `2^64` |
| one checkpoint policy and one attestation policy, with no field for a policy in the data | two scripts and the hash of the attestation policy in the data | each obligation of the model with its accepted and its refused case on the compiled scripts; the field is kept by every continuing spend |
| a checkpoint identity and a position as arguments of the verifier's check (`Chain.Attests`) | the public mint record and its two sources | the verifier refuses a record with another position, and one with another identity, for the same mint |
| no fee and no balance of ada | sender funding, fees outside the checkpoint | the commands, on a local network |
| a refusal past the end of the range | the command stops with a result that names the refill | the command, at the end of a range |
| a derived key and a derived secret as functions, with two premises (`Scheme.DerivesFrom`, `Separates`) | hardened derivation from the seed, the identity and the position; the function is pinned with the commands | vectors for adjacent positions and for two identities of one sender |
| no requirement that a one-time key is a valid key | the sender's tool checks every key of a bundle | the tool refuses an off-curve point, a small-order point and the identity |
| a mint history that is final at once | the confirmation convention of the verifier for a fixed key | that verifier, on a local network |

## How to verify

The mints of the worked example are printed by Lean, and a check compares the pages with them:

```sh
nix build .#checks.x86_64-linux.worked-example
cat result
```

The check starts from everything the check of the Lean model printed after its verdict on the
axioms. There must be at least one line, and every line must be a mint. Each page that shows
the mints, [A worked example](worked-example.md#the-four-mints-as-lean-prints-them) and
[The Lean model](lean-model.md#the-worked-example-printed), must have exactly one table of
them, with exactly one row for each printed mint. A row is found by its checkpoint identity and
position, and its public key, path, name, recovered bytes and plaintext hash must equal what
Lean printed. A missing row, a row for a mint that Lean did not print and two rows for one mint
are refused. Before it reads a page the check hands itself a correct page and seventeen broken
pages and outputs, and requires a refusal for each broken one. The file `result` holds what it
printed when it passed:

```text
self-test: 17 cases, every broken page and output refused
Lean printed 4 mints:
  checkpoint identity 1000, position 0
  checkpoint identity 1000, position 1
  checkpoint identity 1000, position 2
  checkpoint identity 1002, position 0
docs/project/worked-example.md: one row for each of the 4 mints, every value as printed
docs/project/lean-model.md: one row for each of the 4 mints, every value as printed
```

### A check that was seen to fail

The breaks below were made in a disposable copy of the repository, never in the repository
itself, and each was checked with

```sh
nix build -L --no-link "path:$COPY#checks.x86_64-linux.worked-example"
```

**The row of the second mint deleted.** In `docs/project/worked-example.md`, in the table of
the four mints, the row for identity `1000`, position `1` was removed. The check fails and
names the missing mint:

```text
worked-example> Lean printed 4 mints:
worked-example>   checkpoint identity 1000, position 0
worked-example>   checkpoint identity 1000, position 1
worked-example>   checkpoint identity 1000, position 2
worked-example>   checkpoint identity 1002, position 0
worked-example> docs/project/worked-example.md: missing row: no row for the mint of checkpoint identity 1000, position 1
worked-example> docs/project/lean-model.md: one row for each of the 4 mints, every value as printed
```

With the row restored the check passes.

**The counters of two rows swapped, the names unchanged.** In the same table the position of
the first row was changed from `0` to `1` and that of the second from `1` to `0`, and nothing
else. The check fails, first for the earlier mint: the row that now claims position `0` holds
the key, the path, the name and the plaintext of position `1`. The first six of its ten lines:

```text
worked-example> docs/project/worked-example.md: mismatch for the mint of checkpoint identity 1000, position 0: public key: the page has 4002, Lean printed 2001
worked-example> docs/project/worked-example.md: mismatch for the mint of checkpoint identity 1000, position 0: path: the page has [2001,8004,16008], Lean printed [4002,8004,16008]
worked-example> docs/project/worked-example.md: mismatch for the mint of checkpoint identity 1000, position 0: name: the page has (1000,1,6,[24029,24130,24127],14119), Lean printed (1000,0,5,[10017,10115,10117],10056)
worked-example> docs/project/worked-example.md: mismatch for the mint of checkpoint identity 1000, position 0: recovered: the page has [11,111,107], Lean printed [7,104,105]
worked-example> docs/project/worked-example.md: mismatch for the mint of checkpoint identity 1000, position 0: plaintext hash: the page has 14119, Lean printed 10056
worked-example> docs/project/worked-example.md: mismatch for the mint of checkpoint identity 1000, position 1: public key: the page has 2001, Lean printed 4002
```

With both rows restored the check passes, with the output quoted at the top of this section.

Next: [A worked example with small numbers](worked-example.md).
