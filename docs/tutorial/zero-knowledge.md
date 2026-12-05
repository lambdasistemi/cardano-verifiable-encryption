# Zero-knowledge proofs

This page is for a reader who has never used a zero-knowledge proof and needs to judge what one
is worth. After it, three things are clear: how a claim such as "this ciphertext contains the
data with hash `h`" is turned into something a machine can prove, what exactly a verifying proof
guarantees and what it does not, and what the "trusted setup" is and who has to take part in it.

The design of this project cannot be understood without these ideas. This is the longest page of
the tutorial for that reason.

!!! note "Skip this page if you already know…"
    …statements and witnesses, rank-1 constraints and what costs a constraint, public and private
    inputs, completeness, knowledge soundness and zero knowledge, and Groth16 with its two-phase
    setup and its pairing check. Even then, read
    [Who must contribute to the setup](#who-must-contribute-to-the-setup), which is specific to
    this project. Next: [Cardano for this project](cardano.md).

    Do not skip [The circuit, constraint by constraint](../project/circuit.md). It is not
    tutorial: it is the part of the design where these ideas are applied, and the whole guarantee
    depends on it.

## The story

A sender hands a verifier a ciphertext and a hash `h`, and claims: "the key holder can decrypt
this, and what comes out has hash `h`".

The verifier cannot check the claim the obvious way. It cannot decrypt, because it has no secret
key. It must not be shown the plaintext, because the plaintext is private. The key holder could
check, but the verifier wants to know *now*, without asking the key holder and without trusting
it.

A zero-knowledge proof is a short piece of data, computed by the sender, that convinces anyone
that the claim is true and tells them nothing else.

## Statement and witness

Every proof is about a claim with a fixed shape:

> I know some secret values which, together with these public values, pass this fixed check.

- The public values are the **statement**. Everyone sees them.
- The secret values are the **witness**. Only the prover has them.
- The fixed check is the **relation**. It is public and the same for every proof.

A small example, used through the first half of this page:

| | Example | This project |
|---|---|---|
| Relation (the fixed check) | `x·x·x + x + 5 = out` | [the four constraint groups of the circuit](../project/circuit.md) |
| Statement (public) | `out = 35` | the public key, the ephemeral point, the body digest, the plaintext hash |
| Witness (secret) | `x = 3` | the ephemeral scalar `e` and the plaintext, salt included |
| The claim | "I know an `x` with `x·x·x + x + 5 = 35`" | "I know an `e` and a plaintext that produce this ciphertext for this key, and the plaintext has this hash" |

The party that makes the proof is the **prover**; the party that checks it is the **verifier**.
In this project the prover is a program on the sender's machine and the verifier is the minting
policy on chain.

## From a computation to constraints

A proof system cannot prove facts about arbitrary programs. It proves that a list of very simple
equations holds. The first job is therefore to rewrite the check as such a list.

### An arithmetic circuit

Write the check using only additions and multiplications of [field elements](fields.md), and
give a name to every intermediate result. For `x·x·x + x + 5 = out`:

```mermaid
flowchart TB
  x["x<br/>private"]
  m1["multiply"]
  m2["multiply"]
  add["add"]
  out["out<br/>public"]

  x -- "x, twice" --> m1
  m1 -- "a = x·x" --> m2
  x -- "x" --> m2
  m2 -- "b = a·x" --> add
  x -- "x, and the<br/>constant 5" --> add
  add -- "b + x + 5" --> out
```

Such a diagram of additions and multiplications is an **arithmetic circuit**. Its named values
`x`, `a`, `b`, `out` are the circuit's **variables**. All of them are numbers modulo the prime
`r`.

### One constraint, one multiplication

Each multiplication becomes one equation, called a **constraint**:

```text
x · x = a
a · x = b
```

and the final addition ties the result to the public value:

```text
b + x + 5 = out
```

With `x = 3` the variables are `a = 9`, `b = 27`, `out = 35`, and every line holds.

The proof system accepts constraints of exactly one shape:

```text
(a sum of variables) · (a sum of variables) = (a sum of variables)
```

where each sum may weigh the variables with fixed constants and may include a constant. A
constraint of this shape is a **rank-1 constraint**, and the list of them is a **rank-1 constraint
system**, R1CS in the literature. The simplest instance is the first line above: `x · x = a`.

The addition `b + x + 5 = out` needs no line of its own. A sum is allowed on either side of a
constraint, so it is folded into the second line:

```text
x · x = a
a · x = out − x − 5
```

Two multiplications of unknown values, two constraints. That is the whole circuit.

### What is free and what costs

Because sums fit inside a constraint, the cost of a circuit is counted in constraints, and only
some operations produce one:

| Operation | Cost | Why |
|---|---|---|
| add or subtract two values | free | sums fold into a constraint |
| multiply a value by a known constant | free | constants are weights inside a sum |
| multiply two unknown values | 1 constraint | this is what a constraint is |
| divide `a` by `b`, when `b` is already known not to be `0` | 1 constraint | the prover supplies `c`, the circuit checks `c · b = a` |
| divide `a` by `b`, otherwise | 2 constraints | `b · inv = 1` shows that `b` is not `0`, then `c · b = a`; without the first, `a = 0` and `b = 0` would let any `c` pass |
| force a value `b` to be a bit, `0` or `1` | 1 constraint | `b · (b − 1) = 0` |
| split a field element into its bits | about 255 constraints, plus a range check | one per bit; 255 bits can also spell numbers above `r`, which wrap around, so the split is unique only when the circuit also checks that the bits spell a number below `r` |
| exclusive-or, shift, rotate, compare | many constraints | they work on bits, which have to be split out first |

Everything that makes proofs fast or slow follows from this table, and so do three decisions of
this project:

- **Poseidon instead of SHA-256 or Blake2b** inside the circuit. Poseidon is made of field
  additions and multiplications; the others are made of bit operations.
  See [Two families of hash functions](hashes.md#two-families-of-hash-functions).
- **Jubjub instead of BLS12-381** for the keys. A Jubjub point's coordinates are the circuit's own
  numbers, so adding two points is a handful of multiplications.
  See [Two moduli, and two curves](elliptic-curves.md#two-moduli-and-two-curves).
- **Masking by addition.** `body(i) = plaintext(i) + pad(i)` is a sum, so masking the plaintext
  costs nothing; the cost is all in computing the pads.

### A circuit checks, it does not compute

A circuit does not run. The prover computes every variable by any means it likes, outside the
circuit, and the constraints only *check* the filled-in values. Division shows the difference:
nobody computes `a / b` with constraints; the prover supplies the quotient and a constraint
checks it by multiplying back. A second constraint is needed whenever `b` could be `0`, as the
table above says: a circuit that forgets it lets the prover choose the quotient freely.

Two consequences:

- **The shape is fixed.** The list of constraints is written once, before any proof is made. It
  cannot loop "as long as there is data". A circuit therefore handles a fixed maximum amount of
  plaintext, 93 bytes of data in this project; see [Content larger than one circuit](../project/roadmap.md#content-larger-than-one-circuit).
- **Every variable is the prover's to choose**, unless a constraint ties it down.

### A missing constraint is a hole

The second consequence is the most important sentence of this page:

> A proof speaks only about the constraints that were actually written.

Suppose a circuit uses a variable `b` as a bit and its author forgets `b · (b − 1) = 0`. Nothing
then stops a prover from setting `b = 5`. Every remaining constraint can still hold, the proof
verifies, and what was "proved" is not what the author had in mind.

A missing constraint is not a slightly weaker guarantee. It is a hole through which a dishonest
prover can pass a false claim, with a proof that verifies perfectly.

This is why this project's circuit is described
[constraint by constraint](../project/circuit.md), and why the Lean model contains, for each of
its four constraint groups, a concrete false claim that passes when that one group is removed
(see [The four refutations](../project/lean-model.md#the-four-refutations)).

To watch a forged proof verify on a machine, see
[Watch a missing constraint admit a forgery](#watch-a-missing-constraint-admit-a-forgery).

### Watch a missing constraint admit a forgery

The smallest circuit shows the hole at work. A prover claims to know a number `x` whose square is
the public number `y`; the circuit has one constraint, `x · x = y`. The exercise makes three runs
with the same proof system as the project, Groth16 over BLS12-381, with development keys made from
a fixed seed. From a checkout of the repository:

```sh
nix run .#missing-constraint-exercise
```

The output is the same on every run:

```text
run 1: honest claim, complete circuit
  public input y: 49
  witness x: 7
  circuit: complete
  multiplication constraint: enforced
  proof: produced
  verification: passed

run 2: false claim, complete circuit
  public input y: 5
  legendre symbol of y: -1
  square root of y: none
  witness x: 7
  circuit: complete
  multiplication constraint: enforced
  proof: produced
  verification: failed

run 3: false claim, weakened circuit
  public input y: 5
  legendre symbol of y: -1
  square root of y: none
  witness x: 7
  circuit: weakened
  multiplication constraint: removed
  proof: produced
  verification: passed

all three runs have their stated outcome
```

- **Run 1** is the honest case. `y` is 49 and the prover knows `x = 7`; the proof verifies.
- **Run 2** is a false claim: 5 has no square root in the scalar field (its Legendre symbol is
  −1, which the program finds at run time rather than assuming). The prover is not stopped. It
  takes the wrong `x = 7`, makes a proof, and the refusal comes at verification, which fails.
  A proof system does not stop a dishonest prover from trying; it makes the attempt useless.
- **Run 3** repeats the false claim against a copy of the circuit that differs in exactly one
  statement: the multiplication constraint is gone. `x` and `y` are still declared, and nothing ties
  them together. The same false claim now verifies.

The line whose absence made run 3 possible is the multiplication constraint of the complete
circuit, at `exercises/missing-constraint/src/main.rs`, line 39. The weakened circuit below it has
no counterpart. The flake check of the exercise runs the program, requires each run
to end as shown, and fails when this page shows another output or names a line that does not hold
that constraint.

The project's circuit has four groups of constraints, listed in
[The four constraint groups](../project/circuit.md#the-four-constraint-groups). Dropping any one
of them opens the same kind of hole: the Lean model gives, for each group, a false claim that passes
when only that group is removed
([The four refutations](../project/lean-model.md#the-four-refutations)), as the theorems
`ephemeral_binding_is_necessary`, `masking_is_necessary`, `digest_binding_is_necessary` and
`hash_binding_is_necessary` in `lean/VerifiableEncryption/Toy.lean`. The exercise is the
smallest instance of what those theorems state.

## Why the numbers must be the curve's scalar field

So far "numbers modulo `r`" was taken as given. The reason is in how the proof is made.

A proof in the system used here consists of **points on the curve BLS12-381**. Very roughly, the
setup publishes a long list of points, and the prover multiplies those points by the values of
its circuit's variables and adds the results up. A variable's value `w` enters the proof only as
a [scalar multiplying a point](elliptic-curves.md#multiplying-a-point-by-a-number): `w·P`.

The group of those points has exactly `r` elements. So `w·P` and `(w + r)·P` are the same point:
the proof cannot distinguish a number from that number plus `r`. Whatever arithmetic the proof
can vouch for is arithmetic modulo `r`.

The numbers that multiply the points of a curve are called that curve's **scalar field**. Hence
the rule: **a circuit's variables live in the scalar field of the curve the proof system uses.**

For this project the chain of consequences is:

```mermaid
flowchart TB
  builtins["Cardano scripts have<br/>built-in functions<br/>for BLS12-381"]
  proofs["Proofs are points<br/>of BLS12-381,<br/>a group of r elements"]
  field["Every circuit variable<br/>is a number modulo r"]
  poseidon["Hashes in the circuit:<br/>Poseidon over<br/>numbers modulo r"]
  jubjub["Keys and encryption:<br/>Jubjub, coordinates<br/>modulo r"]
  chunks["Data: chunks of<br/>31 bytes, one number<br/>modulo r each"]

  builtins -- "fixes the proof's curve" --> proofs
  proofs -- "fixes the field" --> field
  field -- "fixes the hash" --> poseidon
  field -- "fixes the curve for keys" --> jubjub
  field -- "fixes the chunk size" --> chunks
```

One point of vocabulary: Jubjub has scalars of its own, the numbers modulo `s` that multiply
Jubjub points, such as the ephemeral scalar `e`. They are not circuit variables as such. Inside
the circuit, `e` is represented by its bits, about 252 of them, each a variable constrained to be
`0` or `1`.

## Public and private inputs

The variables of a circuit are of three kinds:

| Kind | Who chooses it | Who sees it |
|---|---|---|
| **Public inputs**: the statement | fixed by what is being claimed | everyone, the verifier included |
| **Private inputs**: the witness | the prover | the prover only |
| Intermediate variables, such as `a` and `b` above | the prover, forced by the constraints | the prover only |

The verifier works with three things and nothing else: the **verification key** (a short public
description of the circuit, produced by the setup), the **public inputs**, and the **proof**.

```mermaid
flowchart TB
  private["Private inputs<br/>the witness"]
  public["Public inputs<br/>the statement"]
  prover["Prover"]
  proof["Proof<br/>a short piece of data"]
  verifier["Verifier<br/>has the verification key"]
  verdict["Accept or refuse"]

  private -- "stay with the prover" --> prover
  public -- "known to the prover" --> prover
  prover -- "computes" --> proof
  proof -- "sent" --> verifier
  public -- "supplied by the verifier itself" --> verifier
  verifier -- "decides" --> verdict
```

One detail in this picture carries a lot of weight: **the verifier supplies the public inputs
itself.** The proof is checked against the values the verifier puts in. A proof made for other
public values does not verify.

In this project that is how the key is enforced. The minting policy does not take the public key
from the sender. It takes it from its own fixed parameter and checks the proof against that. A
proof made for any other key fails, and the mint is refused. The Lean model shows this on a
concrete case: `Toy.other_key_is_refused`.

With [checkpoints](../project/construction.md#checkpoints-the-name-and-the-verifier) the key is
not a public input at all. The public inputs that stand for it are the root of a
[tree of keys](hashes.md#committing-to-many-values-with-one-hash) and a leaf offset in that tree. The policy takes the root from the checkpoint that the
transaction spends and computes the offset from the counter and the range of that checkpoint.
Neither comes from the sender.

## What a proof guarantees

A proof system is defined by three properties. Each has a precise meaning, a consequence for this
project, and a place in the Lean model.

### Completeness

*If the prover really holds values that satisfy every constraint, it can always produce a proof,
and that proof verifies.*

An honest party is never turned away. In this project: a sender who encrypted correctly can
always obtain its attestation. The model takes this as the premise `complete` and derives
`honest_encryption_can_be_attested`.

### Knowledge soundness

*If a proof verifies for some public inputs, then whoever produced it knew private values that
satisfy every constraint together with those public inputs.*

This is stronger than "such values exist somewhere". It says the prover actually had them:
technically, the values could be extracted from any program able to produce the proof.

In this project: a minted attestation means that somebody knew a scalar `e` and a plaintext that
make the published ephemeral point, the body behind the published digest, and the published
hash. The attestation implies that whoever made the proof **knew the plaintext**: nobody can make
a proof for a ciphertext whose content they do not know.

The model takes this as the premise `knowledge_sound` and derives the main theorem,
`verifier_soundness`. The premise is stated in its weaker form, "a verifying proof has a
witness", because that is all the theorem needs.

The property holds against provers with realistic computing power, under standard cryptographic
assumptions, and provided the setup was honest; see
[What the setup's secret would let someone forge](#what-the-setups-secret-would-let-someone-forge).

### Zero knowledge

*The proof reveals nothing about the private inputs beyond what already follows from the public
inputs and from the claim being true.*

Technically: anyone who knew a secret of the setup could produce, *without the witness*, proofs
that look exactly like real ones. If a proof can be faked without the witness, a real proof
cannot be leaking it. Each proof also contains fresh randomness, so two proofs of the same
statement look unrelated.

In this project: the proof is published on chain, for ever, for everyone. It reveals nothing
about `e` or about the plaintext.

Zero knowledge covers the proof, not the public inputs. The public inputs are published as they
are. The plaintext hash `h` is one of them, which is why it must not be guessable, and that is
the job of the [salt](hashes.md#guessing-when-there-are-few-possibilities), not of the proof.

The Lean model does not model zero knowledge, nor the secrecy of the encryption; see
[Premises and limits](../project/premises.md#what-the-model-does-not-claim).

### The three together

| Property | Protects | Against | In the Lean model |
|---|---|---|---|
| Completeness | the honest sender | being refused | premise `complete`, theorem `honest_encryption_can_be_attested` |
| Knowledge soundness | the verifier and the key holder | a sender who lies | premise `knowledge_sound`, theorem `verifier_soundness` |
| Zero knowledge | the sender | everyone who reads the chain | not modelled |

Two more words describe the kind of proof used here. It is **succinct**: the proof is short
(192 bytes in this project) and checking it is fast, however large the circuit. It is **non-interactive**: the
prover computes it alone and publishes it; no conversation with the verifier is needed. A
succinct, non-interactive proof with knowledge soundness is called a SNARK.

### What a proof does not guarantee

- **Nothing beyond the written constraints.** See
  [A missing constraint is a hole](#a-missing-constraint-is-a-hole).
- **Nothing about the world.** A proof shows that the plaintext has hash `h`. It does not show
  that the plaintext is true, meaningful, or the document someone promised.
- **Nothing about who made it.** A proof is not a signature. With a fixed key an attestation
  does not name its sender, and anyone who sees a valid proof can submit it again: a mint says
  nothing about who submitted it. A mint made through a
  [checkpoint](../project/construction.md#checkpoints-who-spends-and-who-signs) is different, and
  not because of the proof. Its transaction spends the checkpoint, so it is signed by the owner
  of the checkpoint, and all mints of one checkpoint are linked to one another and to the keys
  that owned it. The anonymity of the fixed key does not carry over to checkpoints.
- **Nothing about the keys behind a commitment.** With checkpoints the proof shows that the
  ciphertext is encrypted to the key that a root holds at an offset. It does not show that the
  key holder can open that key. The key holder, or a thief using its authorising key, can commit
  to keys the key holder cannot decrypt, and every proof made for them is still valid. See
  [Provisioning is trust in the key holder](../project/premises.md#provisioning-is-trust-in-the-key-holder).
- **Nothing if the setup's secret is known to a cheat.** That is the subject of the next section.

## Groth16

Several proof systems offer the three properties. This project uses **Groth16**, named after
Jens Groth, who published it in 2016. Its proofs are among the smallest of any system in use, and
its verification is a single equation. Its price is a setup that must be run once for each
circuit.

### The trusted setup, in two phases

Before any proof can be made, two keys are generated: a **proving key** for provers and a short
**verification key** for verifiers. Generating them uses random numbers that must afterwards be
*forgotten*. This is the **trusted setup**, and its random numbers are its secret.

Nobody is asked to trust a single machine. The setup is a chain of contributions: each
participant takes the current parameters, mixes in random numbers of its own, publishes the
result with a short proof that it followed the procedure, and deletes its random numbers. The
final secret is a combination of all the contributions. **It is unknown to everyone as long as at
least one participant really deleted theirs.**

The setup has two phases:

| Phase | Depends on | Reused |
|---|---|---|
| **Universal phase** (phase 1), often called "powers of tau" | only the curve and a maximum circuit size | by every circuit up to that size |
| **Circuit phase** (phase 2) | the exact list of constraints | by every proof for that one circuit |

The two are also called phase 1 and phase 2; this site says universal phase and circuit phase.

```mermaid
flowchart TB
  first["Universal phase<br/>(phase 1)<br/>a chain of contributions"]
  universal["Universal parameters<br/>for any circuit up to a size"]
  circuit["The circuit<br/>its exact list of constraints"]
  second["Circuit phase<br/>(phase 2)<br/>a second chain<br/>of contributions"]
  pkey["Proving key<br/>used by every sender"]
  vkey["Verification key<br/>used by the minting policy"]

  first -- "produces" --> universal
  universal -- "input" --> second
  circuit -- "input" --> second
  second -- "produces" --> pkey
  second -- "produces" --> vkey
```

For the universal phase, an existing public ceremony for BLS12-381 can be reused: both Zcash and
Filecoin ran one, with many participants. This project's prover is written in Rust with the
arkworks libraries; whether one of those ceremonies converts directly into the format arkworks
needs has not been checked yet. Until the ceremony, the project runs both phases itself, from a
published seed ([an example below](#a-setup-you-can-rerun)).

### Why the setup is per circuit

The circuit phase combines the secret with the circuit's own constraints: the keys that come out
encode *this* list of constraints and no other. Change one constraint and the keys no longer
match the circuit.

Whenever the circuit changes, the circuit phase is run again and gives a new verification key.
The universal phase is not affected. The minting policy checks proofs against one verification
key, so a new circuit also means a policy bound to the new key.

### What the setup's secret would let someone forge

Someone who knew the complete secret of the setup could produce proofs that verify for **any**
public inputs, true or false, without any witness.

In this project such a person could mint an attestation for a ciphertext that does *not* decrypt
to data with hash `h`: garbage, attested.

That is all the setup protects, and it is worth being precise about both sides:

- **The setup protects soundness only.** A compromised setup lets someone *lie* through a forged
  attestation.
- **Privacy is not at risk.** Groth16 keeps its zero-knowledge property even when the setup was
  run maliciously, provided the published parameters are checked to be well formed, a check
  anyone can run. A bad setup does not let anyone read a plaintext, and it does not help anyone
  decrypt: decryption needs the key holder's secret key, which has nothing to do with the setup.

### Who must contribute to the setup

A forgery deceives whoever acts on an attestation. The rule follows:

> The setup must include at least one contributor whom every party relying on the attestations
> trusts. For each party, the simplest such contributor is itself.

Who that is depends on what the attestations are used for.

| Who relies on what | Is a setup run by the key holder alone enough? | Why |
|---|---|---|
| The **key holder**, relying on "what senders submit is really the data with hash `h`, encrypted to my key" | Yes | Senders do not know the secret, so they cannot forge. The key holder could forge, but would only deceive itself. |
| A **sender**, relying on the privacy of its plaintext | Yes | The setup does not affect zero knowledge once the published parameters are checked. |
| A **regulator or auditor**, relying on "the key holder can open every attested ciphertext" | No: it must contribute | The key holder, colluding with a sender, could circulate ciphertexts it cannot open while the chain shows them attested, and so fake the visibility the regulator demands. |
| A **counterparty**, relying on "the key holder holds the data behind `h`", as in escrow or custody | No: it must contribute | The key holder could claim to hold data that it does not hold. |
| **Senders**, if attestations are ever used as evidence that a particular sender submitted something | No: they must contribute | An attestation names no sender. If it is used as such evidence anyway, a forging key holder could fabricate submissions. |

So:

- For this repository's base scope, a sender proving something to a key holder, **a setup run by
  the key holder alone is sound**.
- In any setting where third parties rely on attestations *against* the key holder, **each such
  party adds one contribution to the circuit phase**.

The table is about attestations to one fixed key. With
[checkpoints](../project/construction.md#checkpoints-who-spends-and-who-signs) two things change.

**An honest setup is no longer enough for a third party.** Even with an honest setup, the key
holder, or a thief using its authorising key, can commit to keys the key holder cannot decrypt.
The proofs made for those keys are honest proofs, the chain shows the ciphertexts attested, and
the key holder cannot open them. A regulator that contributed to the setup is protected against
a forged proof and not against this. What it relies on beside the setup is on
[Provisioning is trust in the key holder](../project/premises.md#provisioning-is-trust-in-the-key-holder).

**A mint is linked to a signer.** The last row says that an attestation names no sender. That is
the claim for a fixed key: there a mint carries no signature that the policy looks at. A mint
through a checkpoint is in a transaction that the owner of the checkpoint signed, and the chain
links all mints of that checkpoint. A forging key holder would still need that owner's signature
to mint through the owner's checkpoint. It could mint through a checkpoint of its own.

| Who relies on what, with checkpoints | Is an honest setup enough? | Why |
|---|---|---|
| The **key holder**, relying on reading what senders attest | Yes, if it commits to keys it derived and keeps its authorising key | The rest is checked on chain: the root is the one it installed, and the key is the one at the position. |
| A **sender**, relying on the privacy of its plaintext | No | The setup does not affect zero knowledge, but the sender encrypts to a key it was given. If that key is not the key holder's, someone else reads the plaintext. |
| A **regulator or auditor**, relying on "the key holder can open every attested ciphertext" | No | It must contribute to the setup, and it still relies on the key holder having committed to keys it can open. |

### Does someone have to be paid to run it?

No. The cost of a setup is coordination, not fees. Each participant runs one program on its own
machine and publishes the resulting transcript, and anyone can check the whole chain of
transcripts afterwards. A handful of participants is enough, as long as every relying party finds
among them one it trusts.

What it does cost is repetition: the circuit phase is redone whenever the circuit changes. That
is why this project runs the ceremony last, on a circuit that no longer changes; see
[What comes next](../project/roadmap.md#what-comes-next).

It also costs a tool. arkworks has no built-in program for a circuit phase with several
participants, so one has to be adapted or written before the ceremony. This is a known item of
the last milestone.

### Development keys, before the ceremony

Until the ceremony has run, the project works with **development keys**: a proving key and a
verification key from a setup run on a single machine. Whoever ran that setup could forge
attestations.

Prereleases for test networks may ship development keys. Each one says so in plain words:
*development keys, test networks only, whoever ran the setup could forge attestations.* No
release for the main network ships them.

### A setup you can rerun

A reader who wants to see what "anyone who knew the secret could forge" means can rebuild the
project's own development setup. Its universal phase draws its three secrets from a public seed,
written in `setup/settings.txt`, and publishes the powers of the first of them. Its circuit phase
reads that file, the exact list of constraints and a label, and writes the two keys without ever
knowing the first secret. With the repository checked out:

    just check-circuit

runs both phases from the seed and compares the file and the two keys, byte for byte, with the
checksums committed in `setup/manifest.txt`. The seed is public, so the secrets are too: this is
the whole point of the word *development*. What the check shows is the shape of a real setup (two
phases, a checksummed file passed from the first to the second, a manifest that names the keys), with
nothing in it that deserves trust. [The development setup](../project/circuit.md#the-development-setup)
lists what the program does, how it was chosen and what it measured.

### The proof: three group elements

BLS12-381 provides two groups of points, here called the first group and the second group. A
Groth16 proof is three points: `A` and `C` in the first group and `B` in the second. In their
compressed encodings these take 48, 48 and 96 bytes, 192 bytes in all, whatever the size of the
circuit and of the plaintext.

### Verification: one equation

BLS12-381 has one operation that ordinary curves such as Jubjub lack: the **pairing**. It takes a
point of the first group and a point of the second and returns a value in a third group, written
here `pair(P, Q)`, such that scalars come out as products:

```text
pair(a·P, b·Q) = pair(P, Q)^(a·b)
```

The pairing lets a verifier check that hidden numbers *multiply* correctly while seeing only
points. A multiplication is exactly what a constraint is, and Groth16 arranges for all the
constraints to be checked by one equation:

```text
pair(A, B) = pair(alpha, beta) · pair(L, gamma) · pair(C, delta)

where  L = K0 + x1·K1 + x2·K2 + … + xn·Kn
```

- `A`, `B`, `C` are the proof.
- `alpha`, `beta`, `gamma`, `delta` and `K0 … Kn` are the verification key: fixed points, the
  same for every proof.
- `x1 … xn` are the public inputs, each multiplying one point of the key.

The cost of verification is therefore a fixed number of pairings plus **one scalar multiplication
per public input**. It does not depend on the number of constraints, nor on the size of the
witness. It grows only with the number of public inputs.

This is why the circuit of this project has few public inputs, and in particular why the
ciphertext's body is not one of them: only its digest is.
See [Why the chain needs only a proof and its public values](../project/circuit.md#why-the-chain-needs-only-a-proof-and-its-public-values).

### Why this suits a check on chain

A script on Cardano works under a
[size limit and an execution budget](cardano.md#what-a-script-may-spend). Groth16 fits both by
construction:

- the proof is three points, a small part of a transaction;
- verifying is a fixed, short sequence of operations;
- every one of those operations (adding and multiplying BLS12-381 points, the pairing, the final
  comparison) is a [built-in function of Plutus V3](cardano.md#the-built-in-functions-for-bls12-381).

The cost of this check was measured by local evaluation, not on a chain: the compiled policy that
verifies the proof was run in a complete signed mint under the protocol parameters of
preprod epoch 329. The figures are those of [What publishing and minting
cost](../project/construction.md#what-publishing-and-minting-cost).

| What | Figure |
|---|---|
| Serialized size of the applied policy | 1,866 bytes |
| CPU steps of a mint | 2,718,466,821 CPU steps |
| Memory of a mint | 209,454 memory units |

### Alternatives to Groth16

| Choice | Status | Reason |
|---|---|---|
| Groth16, with a setup per circuit | chosen | three group elements, one pairing equation, built-in functions for every step |
| Systems with a universal setup, the PLONK family | deferred | one setup serves every circuit, so a change of circuit needs no new ceremony; verification is heavier, and its cost on Plutus has not been measured here |
| Systems without any setup: STARKs, systems built on inner-product arguments | rejected for now | their typical proof size or verification cost does not fit a Cardano transaction's limits of 16 KB and 10 billion CPU steps |

## Setup, prove, verify

The three moments in the life of a proof system, with the parties of this project:

```mermaid
sequenceDiagram
  participant C as Setup contributors
  participant P as Prover (sender)
  participant V as Verifier (minting policy)
  Note over C: once per circuit
  C->>C: each mixes in randomness, publishes a transcript, deletes its randomness
  C->>P: proving key
  C->>V: verification key
  Note over P: once per ciphertext
  P->>P: fill in every variable from the witness
  P->>P: compute the proof A, B, C
  P->>V: public inputs and proof
  Note over V: once per proof
  V->>V: evaluate the pairing equation
  V-->>P: accept or refuse
```

The same exchange with this project's real values is drawn on
[the circuit page](../project/circuit.md#setup-prove-and-verify-in-this-project).

## Where each idea is used in this project

| Idea from this page | Where the design relies on it |
|---|---|
| Statement and witness | [The circuit's inputs](../project/circuit.md#what-goes-in): four public values, a private scalar and a private plaintext; for a checkpoint, [five public values](../project/circuit.md#the-circuit-for-a-checkpoint) and a private key and path as well |
| Multiplications cost, additions are free | [The cost of each constraint group](../project/circuit.md#what-each-group-costs); the choice of Poseidon and Jubjub in the [decisions](../project/construction.md#decisions) |
| A missing constraint is a hole | [The four constraint groups](../project/circuit.md#the-four-constraint-groups) and [The four refutations](../project/lean-model.md#the-four-refutations) |
| The verifier supplies the public inputs | [The minting policy](../project/construction.md#the-minting-policy) checks the proof against its own key; [with a checkpoint](../project/construction.md#what-the-attestation-policy-checks) against the root of the checkpoint it spends and the leaf offset it computes from that checkpoint |
| Completeness | an honest sender can always be attested: [The guarantees](../project/construction.md#the-guarantees) |
| Knowledge soundness | the verifier's guarantee, and the sender knew the plaintext: [The guarantees](../project/construction.md#the-guarantees) |
| Zero knowledge | the proof on chain reveals nothing; secrecy is outside the model: [Premises and limits](../project/premises.md#what-the-model-does-not-claim) |
| Verification grows with the public inputs | [Only the digest of the body reaches the chain](../project/circuit.md#why-the-chain-needs-only-a-proof-and-its-public-values) |
| The trusted setup | a trust assumption listed in [Premises and limits](../project/premises.md#premises); the ceremony itself is on the [roadmap](../project/roadmap.md#what-comes-next) |

## What to keep

- A proof shows that the prover knew private values which, with the public ones, satisfy a fixed
  list of constraints. Only those constraints.
- Multiplying two unknown values costs one constraint; adding is free.
- The verifier sees the public inputs and the proof, never the witness.
- Groth16: three points, one pairing equation, a setup per circuit whose secret, if known, allows
  forged proofs and nothing else.

Next: [Cardano for this project](cardano.md). Then, whatever was skipped,
[The circuit, constraint by constraint](../project/circuit.md).
