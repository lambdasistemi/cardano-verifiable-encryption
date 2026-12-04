# The circuit, constraint by constraint

This page is for anyone who needs to know *why* a minted attestation means what it says: an
implementer writing the circuit, an auditor reviewing it, a verifier deciding whether to rely on
it. It walks through everything the proof checks, one group of constraints at a time, and shows
for each group the false claim that would pass without it.

!!! warning "This page is part of the design"
    Readers who skipped the tutorial should still read this page. A zero-knowledge proof
    guarantees exactly the constraints that are written and nothing more:
    [a missing constraint is a hole](../tutorial/zero-knowledge.md#a-missing-constraint-is-a-hole).
    The four groups below *are* the guarantee.

    The page uses these ideas from the tutorial:
    [statement and witness](../tutorial/zero-knowledge.md#statement-and-witness),
    [what costs a constraint](../tutorial/zero-knowledge.md#what-is-free-and-what-costs),
    [public and private inputs](../tutorial/zero-knowledge.md#public-and-private-inputs) and
    [knowledge soundness](../tutorial/zero-knowledge.md#knowledge-soundness).

The circuit is written in Rust, with the pinned arkworks libraries, in the `circuit` crate of the
repository. This page describes the relation it enforces, which the Lean model defines as `Circuit` in
[`Circuit.lean`](https://github.com/lambdasistemi/cardano-verifiable-encryption/blob/main/lean/VerifiableEncryption/Circuit.lean),
what it costs ([measured](#what-the-circuit-costs-measured)), and how its development keys are made and
used ([the development setup](#the-development-setup), [prove and verify from the download](#prove-and-verify-from-the-download)).
The circuit for a checkpoint, described at the end, is not written.

Most of the page is about the circuit for a fixed key, which has four public values. The
circuit for a [checkpoint](construction.md#checkpoints-who-spends-and-who-signs) keeps its four
groups and adds a fifth, and has five public values:
[The circuit for a checkpoint](#the-circuit-for-a-checkpoint).

## The story

A sender is about to claim, in public and for ever: "the key holder can decrypt this ciphertext,
and what it gets has hash `h`". Nobody will check the claim by decrypting. The only check that
will ever run is the verification of one short proof by the minting policy. Whatever the proof
does not force, a dishonest sender is free to get wrong.

The question this page answers is therefore: *what, exactly, does the proof force?*

## What goes in

```mermaid
flowchart TB
  e["Private<br/>ephemeral scalar e"]
  point["Public<br/>ephemeral point E"]
  key["Public<br/>key pk"]
  plain["Private<br/>plaintext: salt,<br/>byte length, data"]
  hash["Public<br/>plaintext hash h"]
  digest["Public<br/>body digest"]
  one["First group<br/>E is e·G"]
  two["Second group<br/>body is plaintext plus<br/>pads of e·pk and E"]
  four["Fourth group<br/>hash of the plaintext<br/>is h"]
  three["Third group<br/>digest of the body<br/>is the public digest"]

  e -- "scalar" --> one
  point -- "must equal e·G" --> one
  one -- "same e,<br/>same E" --> two
  key -- "multiplied by e" --> two
  plain -- "masked" --> two
  plain -- "hashed" --> four
  hash -- "must match" --> four
  two -- "body" --> three
  digest -- "must match" --> three

  classDef private stroke-dasharray: 6 4
  class e,plain private
```

Boxes with a dashed border are private: they never leave the sender's machine. The other inputs
are published in the minting transaction. Every arrow is one use of a value by a constraint
group. The arrow from the first group to the second says that the second group works with the
very same `e` and `E` that the first group tied together.

| Value | Kind | Who knows it |
|---|---|---|
| the public key `pk` | public input | everyone; the policy supplies it from its own parameter |
| the ephemeral point `E` | public input | everyone; it is half of the ciphertext |
| the body digest | public input | everyone; anyone holding the body can recompute it |
| the plaintext hash `h` | public input | everyone; it is what the verifier already knows |
| the ephemeral scalar `e` | private input | the sender only |
| the plaintext: salt, byte length, three data elements | private input | the sender, and the key holder after decrypting |
| the secret point `e·pk`, the pads, the body | intermediate values | computed inside the proof from the inputs |

The plaintext has a fixed layout of five field elements, `[salt, byte length, d1, d2, d3]`: a
random salt, the number of bytes of data, and three data elements of up to 31 bytes each. That is
93 bytes of data at most. The byte length is encrypted like every other element; the key holder
checks it after decrypting. The holder accepts lengths from 0 to 93, slots below
`2^248` and zero bytes throughout the padding. The verifier starts with `h` from
a valid encoding. A different five-field witness hashing to that same value would
give a Poseidon collision. In Lean, `witnessFrame` fixes the hash input order for
any five fields. The byte-format function `hashFrame` checks the encoding and
then uses that same order.
[Why 31 bytes per element](../tutorial/fields.md#why-31-bytes-per-element) explains the layout.

The body deserves a remark. It is not secret: it is the other half of the ciphertext and the
sender hands it out. But it is not a public input of the proof either. The proof computes it
internally and exposes only its digest.
[Why the chain needs only a proof and its public values](#why-the-chain-needs-only-a-proof-and-its-public-values)
explains why.

## The four constraint groups

The proof shows that the sender knew an `e` and a plaintext for which all four groups hold at
once, with the four public values the policy puts in. In the Lean model:

```lean
def Circuit (s : Statement C) (w : Witness C) (body : List C.Field) : Prop :=
  s.ephemeral = C.smul w.scalar C.generator ∧
  body = mask C (C.coordinate (C.smul w.scalar s.key)) (C.coordinate s.ephemeral) 0
    w.plaintext ∧
  C.digest body = s.bodyDigest ∧
  C.hash w.plaintext = s.plaintextHash
```

Four lines joined by "and" (`∧`), one per group. Each section below gives the group in plain
words, what it computes, the kind of cost it has, and what goes wrong without it. Every "without
it" is a theorem of the model, proved on a
[small instance with ordinary numbers](worked-example.md).

### First group: the ephemeral point is `e·G`

**What it says.** The published point `E` is the generator multiplied by the sender's private
scalar: `E = e·G`.

**What it computes.** One scalar multiplication on Jubjub. The scalar `e` enters as bits, each
constrained to be `0` or `1`. The generator is a constant known when the circuit is written, so
its multiples can be prepared in advance.

**Kind of cost.** A number of Jubjub point additions proportional to the number of bits of `e`,
each a handful of field multiplications, plus one constraint per bit.

**Without it.** The pads are derived from the secret point `e·pk`, while the key holder derives
its pads from `sk·E`. The two agree only if `E` really is `e·G`. Without this group a sender can
mask the plaintext with the pads of `e·pk` and publish *any other point* as `E`. All other groups
hold: the body is correctly masked with pads the proof knows, its digest is right, the hash is
right. But the key holder, starting from the published `E`, computes different pads and decrypts
to garbage. The attestation would claim a decryption that does not happen.

Model: `Toy.ephemeral_binding_is_necessary`.
Numbers: [The forged ephemeral point](worked-example.md#the-forged-ephemeral-point).

This group does a second job. `G` lies in Jubjub's
[prime-order subgroup](../tutorial/elliptic-curves.md#not-every-point-is-a-good-key), and so does
every `e·G`. The proof therefore excludes every point outside that subgroup: every mixed point,
and every small-order point except one.

The exception is the identity `(0, 1)`, which belongs to the subgroup. It is `e·G` when `e` is
`0`. Then the secret point `e·pk` is the identity as well, both inputs of every pad are public,
and anyone computes the pads and reads the plaintext. Two things close this case:

- the sender's tool never picks `e = 0`;
- the circuit also refuses `E = (0, 1)`, so no attestation exists for such a ciphertext.

This is a safeguard for secrecy. The Lean model does not cover it: secrecy is not modelled, and
the relation above has no such clause. It is listed with the circuit's
[requirements beyond the Lean relation](#requirements-beyond-the-lean-relation).

### Second group: the body is the plaintext masked with the pads of `e·pk`

**What it says.** For every position `i`, `body(i) = plaintext(i) + Poseidon(1, y(e·pk), y(E), i)`,
with the *same* `e` as in the first group and the policy's key as `pk`.

**What it computes.** One more scalar multiplication on Jubjub, `e·pk`, then one pad per plaintext
element, then one addition per element.

**Kind of cost.**

- The scalar multiplication is of the more expensive kind: `pk` is an input, not a constant, so
  nothing can be prepared in advance.
- The pads cost a number of Poseidon computations proportional to the number of plaintext
  elements, five in this layout.
- The additions that do the actual masking are
  [free](../tutorial/zero-knowledge.md#what-is-free-and-what-costs).

**Without it.** Nothing ties the body to the plaintext. A sender can publish a body of its own
invention (zeros, noise, another document) with a correct digest and the hash of a plaintext it
knows. The key holder decrypts the body to something that has nothing to do with `h`.

Model: `Toy.masking_is_necessary`.
Numbers: [A body that masks nothing](worked-example.md#a-body-that-masks-nothing).

Because `pk` here is the value the policy supplies, this is also the group that makes the
ciphertext readable by *the policy's* key holder and by no other.

### Third group: the digest of the body is the public digest

**What it says.** `Poseidon(2, b1, b2, b3, b4, b5)` equals the public input "body digest".

**What it computes.** A Poseidon hash over the whole body.

**Kind of cost.** A number of Poseidon computations proportional to the number of body elements,
five in this layout.

**Without it.** The proof would be about a body that exists only inside the proof, while the
public digest, and with it the token's name, could be that of any other body. A sender could
prove an honest encryption of one document and attach the attestation to an unrelated body. The
verifier holding that unrelated body would find its name minted. The proof would say nothing
about the ciphertext the verifier actually holds.

Model: `Toy.digest_binding_is_necessary`.
Numbers: [A digest of something else](worked-example.md#a-digest-of-something-else).

The verifier's side of this binding is
[collision resistance](../tutorial/hashes.md#what-a-hash-function-promises): one digest, one body.

### Fourth group: the hash of the plaintext is `h`

**What it says.** `Poseidon(3, length, salt, d1, d2, d3)` equals the public input `h`. The hash covers all five
elements in the order byte length, salt and the three complete slots. The
[Poseidon framing](../tutorial/hashes.md#poseidon-inputs-and-parameters) also distinguishes this use from the body digest.

**What it computes.** A Poseidon hash over the whole plaintext.

**Kind of cost.** A number of Poseidon computations proportional to the number of plaintext
elements, five in this layout.

**Without it.** The ciphertext would be a perfectly good encryption of *something*, and `h` could
be the hash of anything: for example of the document the sender promised, while the ciphertext
holds a different one. The key holder decrypts successfully and finds data that does not have
hash `h`.

Model: `Toy.hash_binding_is_necessary`.
Numbers: [A hash of something else](worked-example.md#a-hash-of-something-else).

### The four at a glance

| Group | Ties together | Dropped, a cheating sender can… | Refutation in `Toy.lean` |
|---|---|---|---|
| `E = e·G` | the published point and the secret behind the pads | publish a point the key holder cannot use | `ephemeral_binding_is_necessary` |
| body = plaintext + pads of `e·pk` | the body, the plaintext and the policy's key | publish an arbitrary body | `masking_is_necessary` |
| digest of the body = public digest | the proof and the ciphertext the verifier holds | attach the proof to another body | `digest_binding_is_necessary` |
| hash of the plaintext = `h` | the ciphertext's content and the known hash | claim any hash | `hash_binding_is_necessary` |

With all four, the chain of reasoning closes: the name on chain fixes `E`, the digest and `h`;
the digest fixes the body; the body and `E` fix what the key holder decrypts; the proof says that
this is the plaintext the sender hashed to `h`. The Lean model proves that chain as
`key_holder_recovers_preimage`.

## What each group costs

| Group | Dominant work inside the proof | Grows with |
|---|---|---|
| First | one scalar multiplication on Jubjub, by a constant point | nothing: fixed |
| Second | one scalar multiplication on Jubjub, by a variable point; the pads, with Poseidon | the number of plaintext elements |
| Third | Poseidon over the body | the number of plaintext elements |
| Fourth | Poseidon over the plaintext | the number of plaintext elements |

Two scalar multiplications are a fixed overhead; the rest is proportional to the number of
plaintext elements. The layout fixes that number at five, so the circuit has one fixed size, for
data of up to 93 bytes. Larger data needs another route; see
[Content larger than one circuit](roadmap.md#content-larger-than-one-circuit).

The measured constraint count and proving time of the fixed-key circuit are in
[What the circuit costs, measured](#what-the-circuit-costs-measured). Nothing on chain has been measured.

One thing is known without measuring: the size of the circuit affects only the sender, who makes
the proof. The proof stays [three points](../tutorial/zero-knowledge.md#the-proof-three-group-elements)
and the check on chain stays the same, whatever the size of the circuit.

## Why the chain needs only a proof and its public values

For a fixed key the proof has four public values: the key, the ephemeral point, the body digest
and the plaintext hash. The minting policy receives the last three and the proof, and takes the
key from its own parameter. For a checkpoint the proof has five: the root and the leaf offset
stand where the key stood, and the policy takes both from the checkpoint that the transaction
spends. In neither case does the policy receive the plaintext or the body.

**Not the plaintext**, because of
[zero knowledge](../tutorial/zero-knowledge.md#zero-knowledge): the proof is enough to convince,
and reveals nothing about the private inputs. Publishing the plaintext would defeat the purpose.

**Not the body**, for a reason of cost. The body is not secret, but as a public input it would be
one field element per position, and
[verification costs one scalar multiplication per public input](../tutorial/zero-knowledge.md#verification-one-equation),
on chain, in every minting transaction. The transaction would also grow with the data. The
design instead makes the proof compute the body's digest and exposes that single value. The
third constraint group is what makes the digest a faithful stand-in for the body.

**The key from the parameter**, because
[the verifier supplies the public inputs](../tutorial/zero-knowledge.md#public-and-private-inputs).
If the sender could choose the key, it could prove an encryption to a key of its own. The model
shows the refusal on a concrete case: `Toy.other_key_is_refused`.

**The root and the offset from the spent checkpoint**, for the same reason. If the sender could
supply the root, the range start or the counter, it could prove an encryption to another
installed key, and the key holder would derive a secret that does not open the ciphertext. The
model has the three cases: `Toy.a_root_the_sender_supplies_lets_another_installed_key_pass`,
`Toy.a_range_start_the_sender_supplies_lets_another_installed_key_pass` and
`Toy.a_counter_the_sender_supplies_lets_another_installed_key_pass`.

### Public points and scalars

For a fixed key the four public values expand to six ordered scalar-field inputs,
`pk.x, pk.y, E.x, E.y, body digest, h`. The policy supplies both key coordinates. For a
checkpoint the five public values expand to six as well, with the root taken as one field
element: `root, offset, E.x, E.y, body digest, h`. The policy supplies the first two.
The verifier parses every field word at its fixed width and rejects an out-of-range
integer before arithmetic. A digest covers exactly five masked fields.

Use Jubjub in twisted Edwards coordinates over the BLS12-381 scalar field, with
`−x² + y² = 1 − (10240/10241)x²y²`. The cofactor is 8. The subgroup order and generator
are the following integers, in the coordinates used by arkworks.
[Curve and generator](https://docs.rs/ark-ed-on-bls12-381/0.5.0/src/ark_ed_on_bls12_381/curves/mod.rs.html)
and [subgroup order](https://docs.rs/ark-ed-on-bls12-381/0.5.0/src/ark_ed_on_bls12_381/fields/fr.rs.html).

```text
s   = 6554484396890773809930967563523245729705921265872317281365359162392183254199
G.x = 8076246640662884909881801758704306714034609987455869804520522091855516602923
G.y = 13262374693698910701929044844600465831413122818447359594527400194675274060458
```

For both the installed key and the ephemeral point, require canonical coordinates, the
curve equation, a point distinct from the identity `(0, 1)`, and `s·P = (0, 1)`.
Check with integer multiplication by `s`; converting `s` to a subgroup scalar first
would turn the check into multiplication by zero for every point. Require secret and
ephemeral scalars in `1 ≤ scalar < s`. The circuit constrains the ephemeral scalar to
that interval and checks `E = e·G`. The installer validates the recipient key.

## The circuit for a checkpoint

A sender with a [checkpoint](construction.md#checkpoints-the-name-and-the-verifier) encrypts to
the one-time key at the counter of the checkpoint. The key holder will decrypt with the secret
it derives for that checkpoint and that position. The proof therefore has to force one more
thing: the key of the encryption is the key that the checkpoint's root holds at that position.

```mermaid
flowchart TB
  root["Public<br/>root of the<br/>checkpoint"]
  offset["Public<br/>leaf offset"]
  path["Private<br/>membership path"]
  key["Private<br/>one-time<br/>public key"]
  rest["Public<br/>ephemeral point,<br/>body digest,<br/>plaintext hash"]
  five["Fifth group<br/>the path opens the root<br/>at the offset to the key"]
  four["The four groups<br/>with that key as pk"]

  root -- "must be reached" --> five
  offset -- "selects the leaf" --> five
  path -- "leads from the leaf<br/>to the root" --> five
  key -- "is the leaf" --> five
  five -- "same key" --> four
  rest -- "as for a fixed key" ---> four

  classDef private stroke-dasharray: 6 4
  class key,path private
```

Boxes with a dashed border are private. The arrow from the fifth group to the four says that
the four groups work with the very key that the fifth group found under the root.

| Value | Kind | Who supplies or knows it |
|---|---|---|
| the root | public input | the policy, from the checkpoint the transaction spends |
| the leaf offset, `counter − start` | public input | the policy, which computes it after checking `start ≤ counter < end` |
| the ephemeral point, the body digest, the plaintext hash | public inputs | the sender, in the request |
| the one-time public key | private input | the sender; the key holder gave it with its path |
| the membership path | private input | the sender |
| the ephemeral scalar, the plaintext | private inputs | the sender |

In the Lean model (`Scheme.Relation` in
[`CheckpointAttestation.lean`](https://github.com/lambdasistemi/cardano-verifiable-encryption/blob/main/lean/VerifiableEncryption/CheckpointAttestation.lean)):

```lean
def Scheme.Relation (K : Scheme C S) (s : PublicStatement C) (w : PrivateWitness K)
    (body : List C.Field) : Prop :=
  K.opens s.root s.offset w.path w.key = true ∧
    Circuit C ⟨K.point w.key, s.ephemeral, s.bodyDigest, s.plaintextHash⟩
      ⟨w.scalar, w.plaintext⟩ body
```

### Fifth group: the key is the leaf at the offset

**What it says.** The membership path opens the public root, at the public offset, to the
one-time public key, and that key is the `pk` of the four groups.

**What it computes.** The hashes along one path of the tree, from the leaf to the root, with the
offset deciding at each level on which side the path continues.

**Kind of cost.** A number of hash computations proportional to the depth of the tree. The depth
is chosen from measurements when this circuit is built. It adds work for the prover and no
public value. The hash inputs of a leaf and of a parent, the order of a path and the padding of
a short range are fixed, as a design choice, under
[The tree of keys](key-checkpoints.md#the-tree-of-keys), and
[Committing to many values with one hash](../tutorial/hashes.md#committing-to-many-values-with-one-hash)
introduces such a tree.

**Without it.** Three things can go wrong, one for each part of the group, and the model has a
case for each. In every one the mint is accepted under the name of a checkpoint identity and a
position, and the secret the key holder derives for them returns a plaintext with another hash.

| Part dropped | What a cheating sender does | Model |
|---|---|---|
| the path reaches the **public** root | proves the membership under another root, for example the root of another checkpoint | `Toy.a_relation_that_does_not_bind_the_root_lets_another_tree_pass` |
| the path starts at the **public** offset | encrypts to the adjacent key of the same tree; the encryption itself is valid | `Toy.a_relation_that_does_not_bind_the_position_lets_the_adjacent_key_pass` |
| the leaf is the key of the **encryption** | shows the membership of the right key and encrypts to a key of its own | `Toy.a_relation_that_does_not_bind_the_encryption_key_lets_another_key_pass` |

The four groups stay necessary next to an honest membership
(`Toy.with_an_honest_membership_the_ephemeral_binding_is_necessary` and the three theorems named
like it).

The proof says nothing about the range of the checkpoint. A tree can have more leaves than the
installed range has positions, and a proof for a spare leaf verifies. The policy refuses it by
comparing the counter with the installed end
(`Toy.a_mint_past_the_end_uses_a_key_nobody_provisioned`).

## Setup, prove and verify in this project

```mermaid
sequenceDiagram
  participant C as Setup contributors
  participant S as Sender (prover)
  participant P as Attestation policy
  participant V as Verifier
  Note over C: once, for this circuit
  C->>S: proving key
  C->>P: verification key
  Note over S: for each ciphertext
  S->>S: choose e and a salt, encrypt
  S->>S: prove the four groups, with e and the plaintext as private inputs
  S->>P: redeemer: E, body digest, h, proof
  P->>P: check the proof for (own key, E, body digest, h)
  P->>P: check that one token is minted, named Blake2b-256(E ‖ digest ‖ h)
  P-->>S: mint accepted
  S->>V: ciphertext (E, body) and h, outside the chain
  V->>V: recompute digest and name, find the mint in the chain's history
```

The verifier's last step is a lookup in the chain's history, not an execution of the policy: the
policy ran once, at the mint. Who takes part in the setup, and why, is discussed under
[Who must contribute to the setup](../tutorial/zero-knowledge.md#who-must-contribute-to-the-setup).

## The development setup

A contributor who wants to know where the keys come from, or to check that the keys of a download
are the ones the repository describes, can rebuild them. The setup is one program,
`development-setup`, built by Nix, run in two phases, and every input and every expected result
is committed under `setup/`.

```mermaid
flowchart TB
  settings["setup/settings.txt<br/>public seed, label, curve,<br/>generator, degree 2^14,<br/>serialization"]
  one["Phase 1<br/>powers of tau, alpha, beta<br/>from the seed, with a<br/>pairing check of the file"]
  file["Phase 1 file<br/>4.7 MB, its checksum<br/>is in the manifest"]
  system["The released<br/>constraint system<br/>its identity is in the manifest"]
  two["Phase 2<br/>reads the phase 1 file,<br/>refuses it if its checksum<br/>is not the manifest's"]
  keys["Proving key and<br/>verification key"]
  record["Manifest, settings and<br/>both transcripts<br/>committed under setup/"]
  check["just check-circuit<br/>runs both phases again<br/>and compares"]

  settings -- "seed" --> one
  one -- "writes" --> file
  file -- "input" --> two
  system -- "input" --> two
  settings -- "label" --> two
  two -- "writes" --> keys
  record -- "expected checksums" --> check
  keys -- "checksums" --> check
  file -- "checksum" --> check
```

Phase 1 draws three secrets, tau, alpha and beta in that order, by arkworks' uniform sampling of
the scalar field from a ChaCha20 generator (`rand_chacha` 0.3.1). The generator is seeded with the
SHA-256 digest of the bytes `phase 1`, a zero byte, the text of the public seed and a zero byte.
With the domain of 2^14 points it publishes, over the standard generators of the two groups of
BLS12-381: tau^i in the first group for i below 2^15 − 1 and in the second group for i below 2^14;
alpha·tau^i and beta·tau^i in the first group for i below 2^14; and the points alpha and beta in the
first group and beta in the second. Phase 2 never learns the secrets: it takes the Lagrange
coefficients of the circuit's domain from those powers by an inverse transform in the exponent,
adds its own secret delta, and writes the Groth16 keys. Delta is drawn the same way from the SHA-256
digest of the bytes `phase 2`, the phase 2 label, the checksum of the phase 1 file as lowercase
hexadecimal text and the identity of the constraint system as lowercase hexadecimal text, each
followed by a zero byte. On a small
circuit the test of the setup compares every point of the keys with what arkworks' own generator
computes from the same secrets, and then proves and verifies with them.

Both phases are deterministic, so the keys never depend on proof randomness: a proof made with
fresh randomness has other bytes and verifies under the same keys. The manifest names the checksum
of the phase 1 file, the identity of the constraint system, and the path and checksum of each key.
Changing one constraint changes the identity, and the setup then refuses to run until the manifest
is regenerated, which is the [per-circuit setup](../tutorial/zero-knowledge.md#why-the-setup-is-per-circuit)
made visible.

**What the keys protect: nothing.** The seed is published. Anyone can rerun the two phases, learn
every secret and forge a proof of a false statement that the verification key accepts. They are
*development keys, test networks only, whoever ran the setup could forge attestations*, and the
sentence is printed by every command that loads them, written in the archive, in its manifest and in
the notes of the prerelease. Packaging reads the sentence from the settings and refuses to build when
a text file of the archive lacks it. It also refuses to put the keys into any release that is not a
test prerelease: the version must be the placeholder of a checkout (`0.0.0`) or end in `-pre.N`. The
only workflow that publishes an archive runs on tags of that shape. No command takes a network
argument, so there is nothing yet to refuse for the main network.

### How the setup tooling was chosen, and what was rejected

| Option | Verdict | Why |
|---|---|---|
| A program of this repository, built by Nix on the pinned arkworks libraries | chosen | its keys are in the format the arkworks prover and verifier read; one deterministic command per phase; it runs offline in the sandbox and gives the same bytes every time; its phase 2 is tested against arkworks' own generator |
| Ceremony tools of the circom family (snarkjs) | rejected | they work on circom constraint files and their own key format; converting an arkworks constraint system and its keys would be new, untested code, and they need a Node toolchain |
| The Zcash and bellman powers-of-tau and phase 2 tools | rejected | they produce bellman parameters, another key format, for a fixed large degree |
| arkworks' random parameter generator | rejected | it draws everything in one step from one generator, so there is no phase 1 file for phase 2 to consume and no checksum to show it consumed |
| The output of a public ceremony as phase 1 | postponed | whether it converts into the format arkworks needs has not been checked; it belongs to the ceremony before the first release for the main network |

The limits are plain. The setup has one participant and a published seed. Phase 2 runs on one
thread and takes about four minutes ([measured](#what-the-circuit-costs-measured)). The verification
key fixes gamma at one, as the usual two-phase tools do. The key manifest marks the keys as development
keys by carrying the notice.

## Prove and verify from the download

A sender who downloads a test prerelease wants a proof for the published example; a verifier wants
to check it, and to see the check refuse every changed value. Both run the same program, which
finds the keys beside itself.

```mermaid
sequenceDiagram
  participant S as Sender
  participant P as Program
  participant K as Keys beside the program
  participant V as Verifier
  S->>P: prove-example proof public-inputs
  P-->>S: the notice
  P->>K: reads the proving key and the vectors file
  P-->>S: proof (192 bytes), public inputs (192 bytes)
  S->>V: proof and public inputs
  V->>P: verify-proof proof public-inputs
  P-->>V: the notice
  P->>K: reads the verification key
  P-->>V: "proof accepted", or "proof refused" with a nonzero status
```

After unpacking the archive, in its directory:

    ./verifiable-encryption prove-example proof public-inputs
    ./verifiable-encryption verify-proof proof public-inputs
    ./verifiable-encryption verify-proof example/proof.bin example/public-inputs.bin

Each prints the notice first. `prove-example` reads the honest example from `vectors/corpus.json`,
makes a proof with fresh randomness from `/dev/urandom` and writes it with its public inputs; the
public inputs equal `example/public-inputs.bin`, and the proof bytes differ from `example/proof.bin`
because the published proof was made with the randomness of a fixed label
(`prove-example --randomness-file FILE` makes it again, byte for byte). The public inputs file is six
32-byte words in the order the Lean model fixes: the policy key (x, then y), the ephemeral point
(x, then y), the body digest and the plaintext hash.

`verify-proof` refuses the published proof when any of the six words is changed. The four changes
of the four refutations are the four rows of the test vectors, and each one is refused separately: a
substituted ephemeral point with its recomputed digest, the digest of a substituted body (two rows
that differ in their private body), and a substituted plaintext hash. The message is:

    development keys, test networks only, whoever ran the setup could forge attestations
    verifiable-encryption: proof refused: it does not verify for these public inputs

`just check-release` runs all of this from the archive in a root that holds nothing else, and
`just check-circuit` shows the same refusals with the keys it rebuilt, together with what the
constraint tests cannot show: the proof the prover makes for each row's own false statement is
refused too. Keys built from a circuit that drops the ephemeral, digest or hash group let that
proof verify, which is how the check was seen failing.

## What the circuit costs, measured

| Quantity | Value |
|---|---|
| Constraints of the released system | 8,764 |
| Public inputs | 6 |
| Private variables | 8,626 |
| Evaluation domain | 2^14 points (8,764 constraints and 7 instance variables fill 8,771 of 16,384) |
| Proof | 192 bytes |
| Public inputs file | 192 bytes |
| Proving key | 2,858,784 bytes |
| Verification key | 680 bytes |
| `prove-example`, five runs | 6.81 to 6.85 s, 36 MiB at most; the time includes reading the proving key |
| `verify-proof`, five runs | under 0.01 s |
| Phase 1 | 6.6 s |
| Phase 2 | 253 s |
| Checking the keys against the manifest | 17 s |

The commands: `development-setup constraints` for the counts; the program of the archive, run as
`./verifiable-encryption prove-example proof public-inputs` and
`./verifiable-encryption verify-proof example/proof.bin example/public-inputs.bin`, each timed with
`/usr/bin/time -f "%e s, %M KiB"`; `development-setup phase1`, `phase2` and `check` for the setup.
The measurements were made on an AMD EPYC 7502P (32 cores, 64 threads, 251 GiB) under Linux 6.12.67,
with one thread, on the archive built from revision `54c1cad` (the commit that holds the program and
the keys; the commit that adds these pages changes documentation only). The input is the honest
example of the test vectors: five field elements of plaintext (16 bytes of data in the 93 the
layout allows) and an ephemeral scalar. The circuit has one fixed shape, so another plaintext of the
same layout costs the same. The cost of each group alone has not been measured, and nothing on chain
has been measured.

## Requirements beyond the Lean relation

The circuit also enforces the following requirements. The key installer separately
validates the recipient point. The abstract relation takes the installed key as given.

| Requirement | Reason and cost | How to check it |
|---|---|---|
| `1 ≤ e < s` | the sender needs a nonzero, canonical secret. The circuit compares the scalar bits with the subgroup order. | The Lean predicate `validScalar` accepts 1 and `s − 1` and refuses 0 and `s`. Exercise the same bounds in the compiled circuit. |
| `E ≠ (0, 1)` | the identity makes the pads public. The circuit checks the point alongside `E = e·G`. | The Lean point decoder refuses the identity. Check that the circuit refuses the identity and accepts the generator for `e = 1`. |
| Exactly five plaintext fields | the compiled circuit has five positions for masking and hashing. The abstract relation accepts lists of any length. | Compare the five inputs with the Lean layout and check the compiled circuit's fixed shape. |

The circuit tests (`circuit/tests/requirements.rs`) exercise each row on the compiled circuit: the
scalars 1 and `s − 1` are accepted; 0, `s`, `s + 1` and a scalar with a bit above the 252nd are
refused, each by the range constraint alone; the identity as the published point is refused and the
generator is accepted for `e = 1`; and the circuit has one shape, five fields and six public inputs.
Each of those checks was seen failing by removing the constraint it covers.

### The byte layout is not a constraint

The circuit does not inspect the byte layout of the plaintext. A length above 93, a data slot at or
above `256^31` and nonzero padding are not constraints: they stay with the key holder's checked
decoding after the pads are removed, which is what the Lean model says. `ByteFormat.witnessFrame`
"hashes five witness fields without inspecting their byte layout", `witnessFrame_of_hashFrame` shows
that an encoding the byte-format function accepts is hashed by the same frame, and the guard in
`Poseidon.lean` that hashes the frame of the encoding of the salt 7 and the two bytes `0x41, 0` fixes
the order of its words, which the circuit tests reproduce. The maintainer decided to keep the
circuit to what Lean states; a sender whose plaintext has an invalid layout gets a proof, and the key
holder refuses what it decrypts.
## What the circuit does not check

- **That the key is a proper key.** The circuit takes the key as given. A key that is the
  identity, or that lies outside the prime-order subgroup, would make every ciphertext readable
  by anyone; rejecting such a key is the job of whoever installs it. For a fixed key that is
  whoever sets the policy's parameter. For a checkpoint the key is a leaf under a root that the
  key holder installed, and the sender's tool is expected to check every key it is given. See
  [Premises and limits](premises.md#what-the-model-does-not-claim).
- **That the root is the key holder's.** The circuit for a checkpoint proves a membership under
  the root it is given. That the root comes from a genuine checkpoint, installed with the key
  holder's signature, is checked by the checkpoint rules and the policy.
- **That the position is one of the installed range.** The policy compares the counter with the
  range. The circuit sees only an offset.
- **That the key holder can open the committed keys.** Nothing on chain looks at a leaf. That
  each leaf is a key the key holder derived, and holds the secret of, is a
  [premise](premises.md#provisioning-is-trust-in-the-key-holder).
- **Who the sender is.** The proof is not a signature. For a fixed key the attestation names
  nobody. A mint made through a checkpoint is in a transaction signed by the owner of the
  checkpoint, which the checkpoint rules check and the circuit knows nothing of.
- **What the plaintext means.** The proof ties the ciphertext to `h` and to nothing else.
- **Byte validity.** After removing the pads, the key holder checks the length, slot sizes
  and padding before returning the bytes. The application decides what those bytes mean. See
  [The byte layout is not a constraint](#the-byte-layout-is-not-a-constraint).

Next: [Checkpoints: one-time keys for each sender](key-checkpoints.md), the design of the layer
after the fixed key, and then [A worked example with small numbers](worked-example.md), where
each of the four failures is carried out by hand.
