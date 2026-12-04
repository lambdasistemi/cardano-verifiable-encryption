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

Six modules define the abstract construction, its worked example, the bounded byte format
and its Poseidon parameters. The top-level module imports all six.
[Lean sources](https://github.com/lambdasistemi/cardano-verifiable-encryption/tree/main/lean).

```mermaid
flowchart TB
  crypto["Crypto.lean<br/>the primitives<br/>and their premises"]
  circuit["Circuit.lean<br/>encryption, decryption,<br/>the circuit's relation,<br/>the proof system"]
  policy["Policy.lean<br/>the minting policy,<br/>the ledger,<br/>the verifier's check"]
  toy["Toy.lean<br/>a concrete instance<br/>and the four refutations"]
  axioms["Axioms.lean<br/>prints what every<br/>main theorem depends on"]

  crypto -- "imported by" --> circuit
  circuit -- "imported by" --> policy
  policy -- "imported by" --> toy
  bytes["ByteFormat.lean<br/>the bounded byte format"]
  poseidon["Poseidon.lean<br/>permutation and sponge"]
  root["VerifiableEncryption.lean<br/>imports all six modules"]
  circuit --> bytes
  bytes --> poseidon
  toy --> root
  poseidon --> root
  root -- "imported by" --> axioms
```

| File | Defines | Proves |
|---|---|---|
| `Crypto.lean` | scalars, points, field elements, digests and names; scalar multiplication, masking arithmetic, the pad, the two hashes, the name | both sides of the key agreement reach the same point |
| `Circuit.lean` | masking and unmasking, ciphertexts, encryption and decryption, the statement, the witness, the circuit's relation, the proof system | decryption undoes encryption; honest encryption satisfies the circuit; the key holder recovers a preimage |
| `Policy.lean` | the mint request, the redeemer (an attestation or a burn), the policy, the ledger, what "reachable" and "attested" mean | a burn leaves the ledger as it was; every minted name had a verifying proof; soundness for the verifier; an honest sender can be attested |
| `ByteFormat.lean` | bounded bytes, field words, point checks, public inputs and hash frames | decryption and decoding recover the exact bytes, and accepted word and frame encodings are unique |
| `Poseidon.lean` | round constants, mixing matrix, permutation and sponge | executable checks match the reference permutation and all three hash frames |
| `Toy.lean` | every primitive on whole numbers, a proof system that shows the witness | one mint really happens; two requests are refused; two tokens are refused; a pure burn is accepted and erases nothing, a burn mixed with a mint is refused; each constraint group is necessary |

The model uses no library beyond Lean's own core, and Lean version 4.27.0.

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

Every theorem of the model begins, in effect, with "for any `C : Crypto`…". It is therefore
proved for *every* choice of primitives that honours the premises, and its proof can use nothing
about the primitives except the premises. [Premises and limits](premises.md) lists them and says
which real primitive is expected to honour each.

The proof system is treated the same way. `ProofSystem` has a type of proofs, a `verify`
function, and two premises taken from the
[properties of a proof system](../tutorial/zero-knowledge.md#what-a-proof-guarantees):
`knowledge_sound` and `complete`.

### The chain is a list of names

The model of the chain is deliberately small. A transaction shows the policy its **entries**: a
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

## Build and check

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
4. it requires one printed line per theorem listed in
   [`Axioms.lean`](https://github.com/lambdasistemi/cardano-verifiable-encryption/blob/main/lean/Axioms.lean),
   so that none is skipped silently.

The file `result` holds what the check printed, the list of axioms last.

To work on the model directly, inside `nix develop`:

```sh
just lean        # lake build, then print the axioms
```

## What the model does not say

The model proves that the construction is *correct and binding* given its premises. It does not
prove that ciphertexts hide their plaintext, that the proof is zero-knowledge, that keys are well
formed, or that a deployed tool implements the specified byte format. Those limits, and the premises themselves,
are on [Premises and limits](premises.md).

No circuit, policy or tool exists yet, so there is nothing to compare with the model. When they
are written, each must be shown to agree with it.
