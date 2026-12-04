import VerifiableEncryption.Circuit
import VerifiableEncryption.CheckpointHistory

/-!
# Attestation through a checkpoint: the statement, the policy and the verifier

`Checkpoint.lean` says who may spend a checkpoint and that a position is used
once. There an attestation unit carries a checkpoint identity and a position and
nothing else. This file adds what the unit says about a ciphertext: the
statement the proof is about, the attestation policy that builds that statement
from the checkpoint the transaction consumes, the name of the unit, and the
check a verifier makes.

This file only defines. It gives

* the public statement and the private witness of the checkpoint circuit, in
  the order fixed here, and the relation between them: a membership path opens
  the root at an offset to a one-time public key, and the encryption equations
  of `Circuit` hold for that same key;
* what an attestation adds to a setting (`Scheme`): how a root is opened, the
  point of the curve a one-time public key is, the name of an attestation and
  the proof system. Every premise about them is a proposition that the theorems
  take as a hypothesis;
* the request a transaction hands the attestation policy, and the policy as
  five named checks, next to weakened policies that drop one check and may put
  a weaker one in its place;
* the chain with its attestation mints: the ledger of `Checkpoint.lean`, all
  six transitions included, together with every accepted mint as the policy saw
  it. A burn removes nothing from it;
* the verifier's check, which takes a checkpoint identity and a position as
  arguments and recomputes the name from them.

The theorems are in `CheckpointDecryption.lean`. The instance that runs the
worked example, and the refutations, are in `CheckpointAttestationToy.lean`.

## The public statement, decided here

Public, in order: the root, the leaf offset, the ephemeral point, the body
digest, the plaintext hash. Private: the one-time public key, its membership
path, the ephemeral scalar, the plaintext.

The policy computes the offset. It reads the range and the counter from the
checkpoint the transaction consumes, checks `start ≤ counter < end` over
integers, and subtracts. The one-time public key stays in the witness, and the
relation uses one key for the membership and for the encryption.

With a point as two field elements and the root as one, the statement is six field elements, as many
as the statement of the circuit for a fixed key, which has the two coordinates of
the key where this one has the root and the offset. The alternatives are larger.
Supplying the range start and the counter, with the subtraction checked in the
circuit, makes seven, and the policy still has to enforce the installed end.
Exposing the one-time public key adds two more to either choice.
-/

namespace VerifiableEncryption.Checkpoints

/-! ## The statement, the witness and the relation -/

/-- What the checkpoint circuit makes public, in this order. -/
structure PublicStatement (C : Crypto) where
  /-- The root of the consumed checkpoint. -/
  root : Root
  /-- The offset of the position in the installed range: `counter − start`. -/
  offset : Nat
  ephemeral : C.Point
  bodyDigest : C.Digest
  plaintextHash : C.Field

/-- What an attestation through a checkpoint adds to a setting. Nothing here is
a premise: the premises are the propositions below, and every theorem that
needs one takes it as a hypothesis. -/
structure Scheme (C : Crypto) (S : Setting) where
  /-- A membership path: what shows that a root holds a public key at an offset. -/
  Path : Type
  /-- Whether a path opens a root at an offset to a public key. -/
  opens : Root → Nat → Path → S.PublicKey → Bool
  /-- The point of the curve that a one-time public key is. -/
  point : S.PublicKey → C.Point
  /-- An attestation's asset name. -/
  Name : Type
  [nameDecEq : DecidableEq Name]
  /-- The name of an attestation, from the checkpoint identity, the position,
  the ephemeral point, the body digest and the plaintext hash, in this order. -/
  name : Identity → Nat → C.Point → C.Digest → C.Field → Name
  Proof : Type
  verify : PublicStatement C → Proof → Bool

attribute [instance] Scheme.nameDecEq

section
variable {C : Crypto} {S : Setting}

/-- What the prover keeps private. -/
structure PrivateWitness (K : Scheme C S) where
  /-- The one-time public key the plaintext is encrypted to. -/
  key : S.PublicKey
  /-- The membership path of that key. -/
  path : K.Path
  scalar : C.Scalar
  plaintext : List C.Field

/-- The relation of the checkpoint circuit: the path opens the public root at
the public offset to the one-time public key, and the encryption equations of
`Circuit` hold for that same key. -/
def Scheme.Relation (K : Scheme C S) (s : PublicStatement C) (w : PrivateWitness K)
    (body : List C.Field) : Prop :=
  K.opens s.root s.offset w.path w.key = true ∧
    Circuit C ⟨K.point w.key, s.ephemeral, s.bodyDigest, s.plaintextHash⟩
      ⟨w.scalar, w.plaintext⟩ body

/-! ## Premises about the commitment, the name, the proof and the derivation -/

/-- Premise (the root binds a position): two valid paths at one offset of one
root give the same public key. -/
def Scheme.PathsBind (K : Scheme C S) : Prop :=
  ∀ root offset path path' key key',
    K.opens root offset path key = true → K.opens root offset path' key' = true → key = key'

/-- Premise: the public key a root commits to at an offset has a path. -/
def Scheme.LeavesOpen (K : Scheme C S) : Prop :=
  ∀ root offset key, S.leaf root offset = some key → ∃ path, K.opens root offset path key = true

/-- Premise (idealised collision resistance): one name, one tuple of checkpoint
identity, position, ephemeral point, body digest and plaintext hash. -/
def Scheme.NameBinds (K : Scheme C S) : Prop :=
  ∀ identity position ephemeral digest plaintextHash identity' position' ephemeral' digest'
    plaintextHash',
    K.name identity position ephemeral digest plaintextHash =
        K.name identity' position' ephemeral' digest' plaintextHash' →
      identity = identity' ∧ position = position' ∧ ephemeral = ephemeral' ∧
        digest = digest' ∧ plaintextHash = plaintextHash'

/-- Premise (knowledge soundness): a verifying proof has a witness. -/
def Scheme.Sound (K : Scheme C S) : Prop :=
  ∀ s π, K.verify s π = true → ∃ (w : PrivateWitness K) (body : List C.Field), K.Relation s w body

/-- Premise (completeness): a witness yields a verifying proof. -/
def Scheme.Complete (K : Scheme C S) : Prop :=
  ∀ s (w : PrivateWitness K) body, K.Relation s w body → ∃ π, K.verify s π = true

/-- Premise (derivation): the public key derived for a checkpoint identity and a
position is the public key of the secret derived for them. -/
def Scheme.DerivesFrom (K : Scheme C S) (derive : Identity → Nat → S.PublicKey)
    (secret : Identity → Nat → C.Scalar) : Prop :=
  ∀ identity position, K.point (derive identity position) = C.publicKey (secret identity position)

/-! ## The request and the policy -/

/-- A root, a range start and a counter that the sender states. The policy never
reads them: it takes all three from the checkpoint the transaction consumes.
Only a weakened policy reads them, to show what the sender could then do. -/
structure Supplied where
  root : Root := 0
  rangeStart : Nat := 0
  counter : Nat := 0
  deriving DecidableEq, Repr

/-- What a transaction that mints an attestation unit hands the attestation
policy: the redeemer, and the name it gives the unit. -/
structure Request (K : Scheme C S) where
  ephemeral : C.Point
  bodyDigest : C.Digest
  plaintextHash : C.Field
  proof : K.Proof
  /-- The asset name the transaction gives the unit it mints. -/
  name : K.Name
  supplied : Supplied := {}

/-- The statement the policy builds: the root and the offset come from the
consumed checkpoint, the rest from the request. -/
def Scheme.statement (K : Scheme C S) (c : Checkpoint) (r : Request K) : PublicStatement C :=
  ⟨c.root, c.counter - c.rangeStart, r.ephemeral, r.bodyDigest, r.plaintextHash⟩

/-- The name the policy derives: the checkpoint identity and the position come
from the consumed checkpoint, the rest from the request. -/
def Scheme.nameFor (K : Scheme C S) (c : Checkpoint) (r : Request K) : K.Name :=
  K.name c.identity c.counter r.ephemeral r.bodyDigest r.plaintextHash

/-- The checks of the attestation policy on its own transaction and request. -/
inductive Check
  /-- A transaction that mints a unit comes with a request. -/
  | carriesARequest
  /-- The counter of the consumed checkpoint lies in its installed range:
  `start ≤ counter < end`, whatever the tree could still hold beyond the end. -/
  | positionIsInTheRange
  /-- The proof verifies for the statement built from the consumed checkpoint. -/
  | proofVerifies
  /-- The unit is named after the consumed checkpoint and the request. -/
  | nameIsDerived
  /-- A transaction minting an attestation unit burns none under this policy. -/
  | mintBurnsNoAttestationUnit
  deriving DecidableEq, Repr

def Check.holds (K : Scheme C S) (ctx : Context) (request : Option (Request K)) : Check → Bool
  | .carriesARequest => decide (ctx.units ≠ [] → request.isSome = true)
  | .positionIsInTheRange =>
    decide (∀ sp ∈ ctx.attesting S,
      sp.data.rangeStart ≤ sp.data.counter ∧ sp.data.counter < sp.data.rangeEnd)
  | .proofVerifies =>
    request.all fun r => (ctx.attesting S).all fun sp => K.verify (K.statement sp.data r) r.proof
  | .nameIsDerived =>
    request.all fun r => (ctx.attesting S).all fun sp => decide (r.name = K.nameFor sp.data r)
  | .mintBurnsNoAttestationUnit =>
    ctx.units.isEmpty || !ctx.tx.burn.any (fun asset => asset.unit?.isSome)

/-- Every check. -/
def Check.all : List Check :=
  [.carriesARequest, .positionIsInTheRange, .proofVerifies, .nameIsDerived, .mintBurnsNoAttestationUnit]

/-- Which checks the attestation policy enforces. The full policy enforces all
of them. A weakened policy drops one and may check something weaker in its
place. -/
structure Policy (K : Scheme C S) where
  enforces : Check → Bool := fun _ => true
  /-- What a weakened policy checks in place of the check it drops. -/
  instead : Context → Option (Request K) → Bool := fun _ _ => true

/-- Every check, nothing in place of any. -/
def Policy.full {K : Scheme C S} : Policy K := {}

/-- The full policy without one check. -/
def Policy.without {K : Scheme C S} (dropped : Check) : Policy K :=
  { enforces := fun c => decide (c ≠ dropped) }

/-- The full policy with one check replaced by a weaker one. -/
def Policy.replacing {K : Scheme C S} (dropped : Check)
    (weaker : Context → Option (Request K) → Bool) : Policy K :=
  { enforces := fun c => decide (c ≠ dropped), instead := weaker }

/-- The attestation policy accepts what it is shown. It is a minting policy: on
a ledger that mints a token without running its policy it checks nothing. -/
def Policy.accept {K : Scheme C S} (A : Policy K) (ctx : Context)
    (request : Option (Request K)) : Bool :=
  !ctx.policyRuns ||
    (Check.all.all (fun c => !A.enforces c || c.holds K ctx request) && A.instead ctx request)

/-! ## The chain with its attestation mints -/

/-- A transaction, with what it hands the attestation policy. -/
structure Submission (K : Scheme C S) where
  tx : Tx
  request : Option (Request K) := none

/-- The chain of `Checkpoint.lean` together with every accepted transaction
that minted a unit and carried a request, as the scripts saw it, newest first.
This is the positive mint history under the attestation policy: nothing is ever
removed from it. -/
structure Chain (K : Scheme C S) where
  state : State := {}
  mints : List (Context × Request K) := []

/-- The chain before any transaction. -/
def Chain.empty {K : Scheme C S} : Chain K := {}

/-- Every name ever minted under the attestation policy. -/
def Chain.names {K : Scheme C S} (s : Chain K) : List K.Name := s.mints.map (·.2.name)

/-- A transaction is accepted: the ledger admits it, the checkpoint scripts
accept it and the attestation policy accepts it. -/
def Chain.accepts {K : Scheme C S} (L : Ledger) (R : Rules) (A : Policy K) (s : Chain K)
    (x : Submission K) : Bool :=
  Checkpoints.accepts S L R s.state x.tx && A.accept (L.shows S s.state x.tx) x.request

/-- The chain after an accepted transaction. A transaction that mints no unit
adds nothing to the mints, whatever it burns. -/
def Chain.after {K : Scheme C S} (L : Ledger) (s : Chain K) (x : Submission K) : Chain K :=
  { state := transact S L s.state x.tx
    mints :=
      (if (L.shows S s.state x.tx).units.isEmpty then []
        else x.request.toList.map (fun r => (L.shows S s.state x.tx, r))) ++ s.mints }

/-- The chain moves by accepted transactions. -/
inductive Chain.Steps {K : Scheme C S} (L : Ledger) (R : Rules) (A : Policy K) (s : Chain K) :
    Chain K → Prop
  | here : Chain.Steps L R A s s
  | step {s' : Chain K} (x : Submission K) :
      Chain.Steps L R A s s' → s'.accepts L R A x = true → Chain.Steps L R A s (s'.after L x)

/-- The chains that can be reached from the empty one. -/
def Chain.Reachable {K : Scheme C S} (L : Ledger) (R : Rules) (A : Policy K) (s : Chain K) : Prop :=
  Chain.Steps L R A Chain.empty s

/-- Run a list of transactions, stopping at the first one refused. -/
def Chain.run {K : Scheme C S} (L : Ledger) (R : Rules) (A : Policy K) :
    Chain K → List (Submission K) → Option (Chain K)
  | s, [] => some s
  | s, x :: rest => if s.accepts L R A x then Chain.run L R A (s.after L x) rest else none

/-! ## The verifier and the vocabulary of the theorems -/

/-- The verifier's check. The verifier is given a checkpoint identity and a
position, holds a ciphertext and a plaintext hash, recomputes the name from all
of them, and looks for it among the names minted under the attestation policy.
A checkpoint identity or a position copied from somewhere is only a claim until
the name matches. -/
def Chain.Attests {K : Scheme C S} (s : Chain K) (identity : Identity) (position : Nat)
    (ct : Ciphertext C) (plaintextHash : C.Field) : Prop :=
  K.name identity position ct.ephemeral (C.digest ct.body) plaintextHash ∈ s.names

instance {K : Scheme C S} (s : Chain K) (identity : Identity) (position : Nat)
    (ct : Ciphertext C) (plaintextHash : C.Field) :
    Decidable (s.Attests identity position ct plaintextHash) :=
  inferInstanceAs (Decidable (_ ∈ _))

/-- A public key encrypts the unit of a checkpoint identity and a position: an
accepted transaction minted that unit, and the statement the policy built for
it holds for a witness with that key. -/
def Chain.EncryptsTo {K : Scheme C S} (s : Chain K) (key : C.Point) (identity : Identity)
    (position : Nat) : Prop :=
  ∃ ctx r, (ctx, r) ∈ s.mints ∧ ∃ sp ∈ ctx.attesting S,
    sp.data.identity = identity ∧ sp.data.counter = position ∧
      ∃ (w : PrivateWitness K) (body : List C.Field),
        K.Relation (K.statement sp.data r) w body ∧ K.point w.key = key

/-- The transaction an honest sender builds to attest with a checkpoint: it
spends the checkpoint and the funding inputs, recreates the checkpoint with the
counter one higher, mints the unit of its identity and counter to a receiver,
and is signed by the owner. -/
def attestingTx (S : Setting) (reference ada : Nat) (c : Checkpoint)
    (funding collateral : List Nat) (receiver : Address) : Tx :=
  { inputs := { reference := reference, action := some .attest } ::
      funding.map (fun r => { reference := r })
    collateral := collateral
    outputs :=
      [ { address := S.protectedAddress, ada := ada, tokens := [.checkpoint c.identity],
          data := some { c with counter := c.counter + 1 } },
        { address := receiver, tokens := [.attestation c.identity c.counter] } ]
    mint := [.attestation c.identity c.counter]
    signers := [c.owner] }

end

end VerifiableEncryption.Checkpoints
