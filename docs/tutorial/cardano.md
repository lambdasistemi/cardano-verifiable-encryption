# Cardano for this project

This page is for a reader who knows what a blockchain is in general but not how Cardano works.
After it, the sentence "the sender mints one token under the attestation minting policy, and the
verifier finds it minted" is fully understood: what a token is, what a minting policy is, when it
runs, what it can see, and what limits it works under.

!!! note "Skip this page if you already know…"
    …the UTxO model, minting policies and when they run, redeemers, the 32-byte limit on asset
    names, reference inputs, spending scripts and required signatures, and the BLS12-381
    built-in functions of Plutus V3. Next:
    [The construction, end to end](../project/construction.md).

## The story

A sender has a [proof](zero-knowledge.md) that its ciphertext is what it claims. It wants the
proof checked once, by something nobody controls, and it wants the result to stay on public
record so that any verifier, at any later time, can look it up without redoing the check.

Cardano offers both: a script that the whole network executes, and a ledger whose history cannot
be rewritten.

## Outputs and transactions

Cardano's ledger is not a table of account balances. It is a set of **unspent transaction
outputs**, UTxO for short. An output is a box that holds:

- an **address**, saying who or what may spend it;
- a **value**: an amount of ada, the native currency, and possibly other tokens;
- optionally a **datum**: a piece of data attached to the output.

A **transaction** consumes some existing outputs, its inputs, and creates new ones. It is applied
entirely or not at all. Once an output is consumed it is gone; the new outputs take its place.

```mermaid
flowchart TB
  inputs["Inputs<br/>outputs being spent"]
  refs["Reference inputs<br/>outputs only read"]
  redeemers["Redeemers<br/>arguments for the scripts"]
  tx["Transaction"]
  outputs["New outputs<br/>address, value, datum"]
  mint["Mint field<br/>tokens created<br/>or destroyed"]

  inputs -- "consumed" --> tx
  refs -- "read, not consumed" --> tx
  redeemers -- "passed to scripts" --> tx
  tx -- "creates" --> outputs
  tx -- "declares" --> mint
```

Three parts of a transaction matter to this project today: the mint field, the redeemers and the
reference inputs. The planned
[checkpoints](../project/construction.md#checkpoints-who-spends-and-who-signs) add two more: the
inputs a transaction spends and the keys that signed it. Both are explained under
[Spending scripts and required signatures](#spending-scripts-and-required-signatures).

## Tokens and their names

Besides ada, an output can hold **native tokens**. A kind of token is identified by two things:

| Part | What it is | Size |
|---|---|---|
| **Policy id** | the hash of the script that controls minting | 28 bytes |
| **Asset name** | free bytes chosen by whoever mints | at most 32 bytes |

Two tokens with the same policy id and the same asset name are interchangeable. The 32-byte limit
on names shapes this project's design: the name must stand for an ephemeral point, a digest and a
hash, which together are longer than 32 bytes, so the name is their
[Blake2b-256 hash](hashes.md#which-hash-is-used-where), exactly 32 bytes. A token minted through
a checkpoint has two more inputs in its name: the checkpoint identity and the position.

## Minting policies

Tokens come into existence, or leave it, through a transaction's **mint field**, which lists how
many tokens of which kind are created (minted) or destroyed (burned).

A **minting policy** is the script that decides whether that is allowed. Its hash is the policy
id, so every token is tied for ever to the rule under which it was minted.

When the policy runs matters as much as what it checks:

- It runs **once per transaction, for each policy the transaction mints or burns under**.
- It does **not** run when tokens merely move from one output to another.
- It sees the whole transaction (inputs, outputs, mint field and more) and its own redeemer.
- It answers yes or no. On "no" the whole transaction is invalid and nothing it contains
  happens.

A minting policy is therefore a check that runs at the moment of minting and whose passing leaves
a permanent trace: the minted token. This project uses exactly that. The check is the
verification of a zero-knowledge proof, and the trace is the token.

```mermaid
sequenceDiagram
  participant S as Sender
  participant N as Cardano node
  participant P as Minting policy (script)
  participant L as Ledger
  S->>N: transaction with a mint field and a redeemer
  N->>P: run with the transaction and the redeemer
  alt the policy accepts
    P-->>N: yes
    N->>L: apply the transaction, the token now exists
  else the policy refuses
    P-->>N: no
    N-->>S: transaction rejected, nothing recorded
  end
```

### Burning

A burn is an entry of the mint field with a negative quantity. The policy runs on it exactly as
it runs on a mint, and each policy decides what it allows.

This project's policy for a fixed key accepts two kinds of transaction and nothing else:

| Kind | What the policy requires |
|---|---|
| an **attestation** | a proof that verifies, and the policy's entries in the mint field are exactly one token, quantity +1, with the expected name |
| a **pure burn** | the policy's entries in the mint field are not empty and every quantity is negative |

A transaction that burns and mints under the policy at once is refused. Otherwise a burn could
carry along the mint of a token that no proof was checked for. See
[The minting policy](../project/construction.md#the-minting-policy).

The checkpoint attestation policy also accepts a pure burn without a proof or a checkpoint.
Its `mintBurnsNoAttestationUnit` check refuses a mint alongside a burn under the same policy.
Without that check a sender can mint the next position and burn the previous unit in one
transaction ([`Toy.without_the_burn_check_a_mint_can_burn_an_earlier_unit`](../project/lean-model.md#the-attestation-policy)).

### Redeemers

A **redeemer** is the argument a transaction passes to a script. For an attestation, this
project's redeemer carries the ephemeral point, the body digest, the plaintext hash and the
proof. For a burn it only says "burn". The redeemer never carries the key, and with checkpoints
it carries neither the root nor the position: the policy finds those itself.

### Parameters

A script can have **parameters**: values fixed into the script's code before it is hashed.
Different parameter values give different code, a different hash, and therefore a different
policy id.

The policy of the guarantee for a fixed key has the public key as its parameter. Each key gives
its own policy id, and the policy id is itself a commitment to the key: a verifier who knows the
script and the key can compute the policy id and be sure that tokens under it were checked
against that key.

That holds for a fixed key only. The attestation policy of the
[checkpoint layer](../project/construction.md#checkpoints-the-name-and-the-verifier) has no key
as a parameter. Every mint uses another one-time key, and the policy takes the commitment to
those keys, with the range and the counter, from the checkpoint that the transaction spends.
Its planned parameters are the hash of the checkpoint script and the verification key of the
proof system:
[How many scripts, and how each finds the other](../project/key-checkpoints.md#how-many-scripts-and-how-each-finds-the-other).

### Datums and reference inputs

Three more features appear in the design:

- An **inline datum** is data stored directly in an output. The planned checkpoints keep their
  data in one: [The bytes](../project/key-checkpoints.md#the-bytes). It is also one candidate
  place for the ciphertext; see
  [Where the ciphertext lives](../project/roadmap.md#where-the-ciphertext-lives).
- A **reference input** lets a transaction *read* an output, its value and its datum, without
  consuming it. A script can so consult a piece of on-chain state that many transactions share.
  The output stays unspent. That matters for the planned
  [checkpoints](../project/construction.md#checkpoints-who-spends-and-who-signs): an attestation
  has to spend its checkpoint, because one that was only read could be used again.
- A **reference script** is a script stored in an output. A transaction that runs the script
  points to that output, as a reference input, instead of carrying the script itself. This
  project plans to publish the fixed-key policy this way. In the checkpoint layer both the
  checkpoint script and the attestation policy are published once as reference scripts.

## Spending scripts and required signatures

A minting policy guards the creation of tokens. A **spending script**, also called a validator,
guards an output. The address of an output can be the hash of a script in place of the hash of
a key. Such an output is spent only by a transaction that the script accepts.

Two facts about spending scripts shape the planned
[checkpoints](../project/key-checkpoints.md):

- **The script runs when the output is spent, not when it is created.** Anyone can create an
  output at a script's address, with any ada and any datum. Nothing checks it at that moment.
- **The script is given** the datum of the output being spent, a redeemer that says what the
  spender asks for, and the whole transaction: its inputs, its outputs, its mint field and its
  signers.

A script does not check signatures. A transaction lists the key hashes whose signatures it
requires, the **required signers**, and the ledger refuses the transaction unless it carries a
valid signature for each. The script sees that list and compares key hashes with it. "Signed by
the owner" in this project always means: the hash of the owner's key is among the signers that
the ledger verified.

One script can serve two purposes. The planned checkpoint script is the minting policy of the
checkpoint tokens and the spending script of the address where they are locked. It has one
hash, which is both the policy id of the tokens and the script hash in the address.

### A genuine checkpoint and a lookalike

The numbers are those of the
[worked example](../project/worked-example.md#two-senders-each-with-a-checkpoint). The script's
address is `100`. The key holder signs with the key `1`, the sender with `7`, a stranger with
`66`.

| | Genuine checkpoint | Lookalike |
|---|---|---|
| Created by | the onboarding transaction, signed by `1` and `7`, which consumes output `0` and mints the token named `1000` | a transaction of the stranger, signed by `66` |
| Address | `100` | `100` |
| Datum | identity `1000`, owner `7`, root `100000`, range `0` to `2`, counter `0` | the same, copied |
| Tokens | exactly one: the token named `1000`, minted under the checkpoint script | none |
| Accepted when created | yes: the minting policy ran and checked both signatures | yes: creating an output runs no script |
| Spent to attest, signed by `7` | accepted | refused |

```mermaid
flowchart TB
  spend["A transaction spends an<br/>output at address 100<br/>to attest"]
  token{"Does the output hold<br/>exactly one token,<br/>the one its datum names,<br/>under the checkpoint<br/>script?"}
  signer{"Is the owner in the<br/>datum among the<br/>required signers?"}
  rest["The remaining rules<br/>of an attestation"]
  refused["Refused"]

  spend -- "the script runs" --> token
  token -- "yes: genuine" --> signer
  token -- "no: lookalike" --> refused
  signer -- "yes" --> rest
  signer -- "no" --> refused
```

The diagram is what the script asks first of a spend that attests. The first question is the
same for every spend: the output must hold exactly one token, the one its datum names, and
nothing else. The lookalike stops there: its datum is right and its token is missing. A copy
of the datum costs nothing to make. The token cannot be copied, because its minting policy ran
when it was created and required both signatures and the consumption of output `0`, which can
be spent once.

The second question depends on what the spend asks for. An attestation, a refill, a change of
owner and a close need the owner among the required signers, and a refill needs the key holder
as well. A retirement is the exception: it needs the key holder and not the owner, so that a
checkpoint whose owner lost its key can still be ended.

So the lookalike sits at the address for ever and harms nobody: it cannot attest, and the
genuine checkpoint is untouched. The Lean model runs this case
(`Toy.anyone_can_place_a_lookalike_and_it_cannot_attest`) and proves the general statements:
[One token, one live checkpoint](../project/lean-model.md#one-token-one-live-checkpoint-until-close-or-retirement).

A genuine checkpoint spent to attest by a transaction that the owner did not sign stops at the
second question (`Toy.an_attestation_without_the_senders_signature` shows what would follow
without it).

## A script sees one transaction, not the history

A script is given the transaction being validated and nothing else. It cannot ask "was this token
minted last year?".

Looking into the past is done off chain. The chain's history is public and cannot be rewritten:
anyone running a node, or using an indexing service built on one, can search it for the mint of
a given policy id and asset name. This project's `verify` command asks one of two sources: on a local
network, a history index that follows one node from its genesis; on preprod, the public service Koios.

This is why the design says that **the evidence is the mint event**, not the token's continued
existence. A token can later be moved, or burned in a transaction that only burns. Neither
changes the past: a burn records nothing and removes no mint event. The fact that the token was
minted, and therefore that the policy accepted a proof, stays in the history.

### Looking a mint up in the history

*For the verifier, who holds a key, a ciphertext and a plaintext hash.* `verify` derives the policy id
from the key and the token name from the ciphertext and the hash, then asks the history source for a mint of
that name under that policy id. A mint counts as confirmed when three blocks follow its block and each of them names the
block before it as its parent. Suppose the block that holds the mint is at height 100. The verifier reads the blocks at
heights 101, 102 and 103 and checks that each names the one before as its parent, starting from block 100, and reads
block 100 again by its hash to see it is still at height 100. The answers are then:

| Blocks linked after the block of the mint | Answer | Exit status |
|---|---|---|
| 0, 1 or 2 | `pending`: the mint is there and not yet confirmed | 2 |
| 3 | `attested`: the mint is confirmed | 0 |
| no mint of that name under that policy id, in a search that completed | `not found` | 3 |
| the source could not give a whole answer | `unavailable` | 4 |

Spending the token output or burning the token later changes none of this: the mint is still in the history,
and the answer stays `attested`. After a roll-backward that removes the block of the mint the mint is no
longer in the history, and `verify` no longer reports it. Every `attested` and `pending` answer also says that
the development keys could let whoever ran the setup forge attestations. A change to one byte of the ciphertext
body changes the token name, so the same search finds no mint for it.

### What a transaction costs, worked once

*For the sender who wants to know what the publication and the mint cost.* The fee of a transaction is a
fixed amount plus a price for each byte, plus the prices of the script's work. Under the protocol parameters of
preprod epoch 329 the fixed amount is 155,381 lovelace and a byte costs 44. The publication transaction is 2,116
bytes and runs no script, so its fee is 155,381 + 44 × 2,116 = 248,485 lovelace. The output that holds the policy
as a reference script also locks a deposit of 8,947,560 lovelace, which stays with the output. The mint
transaction is 853 bytes and runs the policy, so its fee adds the price of the script's CPU steps and memory
units to the same two terms; the commands compute the units with Aiken's evaluator on the exact bytes they
write, and the node refuses a mint written with fewer. The figures are in
[What publishing and minting cost](../project/construction.md#what-publishing-and-minting-cost).

## The built-in functions for BLS12-381

Scripts are written in a small language called Plutus, usually through a higher-level language
compiled to it; this project plans to use Aiken. Plutus provides **built-in functions**, executed
natively by the node and priced accordingly.

The version of Plutus called V3 added built-in functions for the curve BLS12-381, specified in
the Cardano improvement proposal CIP-0381. They cover:

| Family | What the functions do |
|---|---|
| Points of the first and of the second group | add, negate, multiply by a scalar, compare, compress and uncompress, hash bytes to a point |
| Pairing | compute the first half of a pairing, multiply two such results, and run the final check that compares two of them |

These are exactly the operations of the
[Groth16 verification equation](zero-knowledge.md#verification-one-equation): one scalar
multiplication per public input, a few pairings, one final comparison.

Hash functions are built in too, Blake2b-256 and SHA-256 among them. There is **no** built-in
function for Poseidon and none for Jubjub. That is the reason for the rule
[Poseidon inside the proof, Blake2b-256 on chain](hashes.md#which-hash-is-used-where): the policy
never has to compute a Poseidon hash or a Jubjub operation; the proof vouches for those.

## What a script may spend

Every script execution is metered in two units, CPU steps and memory, and every transaction is
limited in size. A transaction states in advance how many units its scripts will use: its
**execution units**. The limits are protocol parameters, which can change through on-chain
governance. At the time of writing:

| Limit | Value |
|---|---|
| CPU steps of all scripts in one transaction | 10 billion |
| Size of one transaction | 16,384 bytes |

A proof check is among the heaviest things a script does, so these limits decide which proof
systems are usable at all; see
[Alternatives to Groth16](zero-knowledge.md#alternatives-to-groth16).

This repository has submitted two transactions to the preprod test network, the publication of the
policy and one mint ([the record](../project/roadmap.md#the-run-on-preprod)). It had measured the fixed-key
policy by local evaluation first: the compiled script was run in complete signed transactions under the protocol
parameters of preprod epoch 329, with the phase-two evaluation of the Aiken toolchain's library.
The table gives what one publication of the script and one mint cost. The limits above are the ones
of that epoch.

| What | Figure |
|---|---|
| Serialized size of the applied policy | 1,866 bytes |
| Deposit of the reference script output | 8,947,560 lovelace |
| Size of a mint that references the script | 853 bytes |
| CPU steps of a mint | 2,718,466,821 CPU steps |
| Memory of a mint | 209,454 memory units |
| Fee of a mint | 428,990 lovelace |

How the figures were made, and what each limit is checked against, is on [What publishing and
minting cost](../project/construction.md#what-publishing-and-minting-cost).

## Test networks and tools

Cardano has public test networks. They follow the rules of the main network, and their coins
have no value. This project's first milestone runs on the one called **preprod**.

The off-chain tool is written in Rust. For the Cardano side it relies on three things:

| Task | Done with |
|---|---|
| building the transactions | Pallas, a set of Rust libraries for Cardano |
| computing the execution units of the policy | Aiken's evaluator, which runs the script off chain as a node would |
| reading the chain: outputs to spend, the history of mints | the node, through the pinned `cardano-cli` of the archive, and a history index that follows it; on preprod, Koios, a public query service |

The release test runs the commands on a local network. A run on preprod has not been made.

## What to keep

- A token is identified by its policy id, the hash of the minting script, and a name of at most
  32 bytes.
- A minting policy runs once for each transaction that mints or burns under it, sees that
  transaction and its redeemer, and accepts or refuses.
- Both attestation policies refuse a transaction that mixes a mint and a burn under the same
  policy. A pure burn removes no mint event.
- A spending script runs when its output is spent, never when an output is created at its
  address. Data alone proves nothing. A token does, because its policy ran.
- A script compares key hashes with the signers that the ledger verified.
- A script cannot see the past; a verifier reads the past off chain.
- Plutus V3 has built-in functions for BLS12-381 and for Blake2b-256, none for Poseidon or
  Jubjub.

The tutorial ends here. Next: [The construction, end to end](../project/construction.md).
