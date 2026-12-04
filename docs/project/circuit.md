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

The circuit is not written yet; it is planned in Rust, with the arkworks libraries. This page
describes the relation it must enforce, which the Lean model defines as `Circuit` in
[`Circuit.lean`](https://github.com/lambdasistemi/cardano-verifiable-encryption/blob/main/lean/VerifiableEncryption/Circuit.lean).
No number of constraints is given anywhere on this page: none has been measured.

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
[The last section](#why-the-chain-needs-only-a-proof-and-four-public-values) explains why.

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

No constraint counts, proving times or on-chain costs have been measured. They will be when the
circuit exists.

One thing is known without measuring: the size of the circuit affects only the sender, who makes
the proof. The proof stays [three points](../tutorial/zero-knowledge.md#the-proof-three-group-elements)
and the check on chain stays the same, whatever the size of the circuit.

## Why the chain needs only a proof and four public values

The minting policy receives the ephemeral point, the body digest, the plaintext hash and the
proof, and takes the key from its own parameter. It never receives the plaintext and never
receives the body.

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

### Public points and scalars

The four public values expand to the ordered scalar-field inputs
`pk.x, pk.y, E.x, E.y, body digest, h`. The policy supplies both key coordinates.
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

## Requirements beyond the Lean relation

The planned circuit also enforces the following requirements. The key installer separately
validates the recipient point. The abstract relation takes the installed key as given.

| Requirement | Reason and cost | How to check it |
|---|---|---|
| `1 ≤ e < s` | the sender needs a nonzero, canonical secret. The circuit compares the scalar bits with the subgroup order. | The Lean predicate `validScalar` accepts 1 and `s − 1` and refuses 0 and `s`. Exercise the same bounds in the compiled circuit. |
| `E ≠ (0, 1)` | the identity makes the pads public. The circuit checks the point alongside `E = e·G`. | The Lean point decoder refuses the identity. Check that the circuit refuses the identity and accepts the generator for `e = 1`. |
| Exactly five plaintext fields | the compiled circuit has five positions for masking and hashing. The abstract relation accepts lists of any length. | Compare the five inputs with the Lean layout and check the compiled circuit's fixed shape. |

## What the circuit does not check

- **That the key is a proper key.** The circuit takes the key as given. A key that is the
  identity, or that lies outside the prime-order subgroup, would make every ciphertext readable
  by anyone; rejecting such a key is the job of whoever installs it. See
  [Premises and limits](premises.md#what-the-model-does-not-claim).
- **Who the sender is.** The proof is not a signature and the attestation names nobody.
- **What the plaintext means.** The proof ties the ciphertext to `h` and to nothing else.
- **Byte validity.** After removing the pads, the key holder checks the length, slot sizes
  and padding before returning the bytes. The application decides what those bytes mean.

Next: [A worked example with small numbers](worked-example.md), where each of the four failures
is carried out by hand.
