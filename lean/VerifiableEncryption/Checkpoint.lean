/-!
# Checkpoints: the ledger, the six transitions and what a history is

A checkpoint is an output the key holder creates with one sender. It sits at a
protected address and holds one checkpoint token, a commitment (a root) to an
ordered range of one-time public keys, and a counter of the positions already
used. The checkpoint identity is the hash of the output reference consumed when
the checkpoint was created, and it is the name of the token.

This file only defines. It gives

* the ledger: unspent outputs, transactions with their signers, and the list of
  every accepted transaction, from which the positive mint history is read;
* the ledger premises, as switches on `Ledger` that every theorem takes as
  hypotheses (`Ledger.Premises`);
* the six transitions (onboarding, attestation, refill, close, change of owner,
  retirement) as named obligations on one transaction, next to ordinary
  transactions, which may create any output, also at the protected address;
* weakened rules, which drop one obligation and may put a weaker check in its
  place, so that every refutation is a statement about the same rule minus one
  obligation;
* the vocabulary the theorems use: a genuine checkpoint, a live or terminal
  identity, an installation, the leaf a position selects.

The theorems are in `CheckpointHistory.lean`. The instance that runs every
transition, and the refutations, are in `CheckpointToy.lean`.
-/

namespace VerifiableEncryption.Checkpoints

/-! ## Values

An output reference is a number: the ledger numbers outputs as it creates them,
and keeps an unspent output as a pair of its number and the output. The other
values are numbers too, each under its own name. -/

/-- The hash of a verification key: who signs. -/
abbrev KeyHash := Nat
abbrev Address := Nat
/-- A checkpoint identity: the hash of the output reference consumed at
onboarding, and the name of the checkpoint token. -/
abbrev Identity := Nat
/-- A commitment to an ordered list of one-time public keys. -/
abbrev Root := Nat

/-- What is fixed before any transaction: the protected address, the key
holder's authorising key, the hash that names a checkpoint after an output
reference, and the commitment scheme. -/
structure Setting where
  /-- One-time public keys. This model never looks inside one. -/
  PublicKey : Type
  /-- The address whose outputs only the checkpoint rules may spend. -/
  protectedAddress : Address
  /-- The key holder's authorising key. -/
  keyHolder : KeyHash
  /-- The hash of an output reference. `HashBinds` is the premise about it. -/
  identityOf : Nat → Identity
  /-- How many leaves a root commits to. -/
  capacity : Nat
  /-- Whether a value is a root of the commitment scheme at all. -/
  inDomain : Root → Bool
  /-- The public key a root commits to at an offset, when a path exists. -/
  leaf : Root → Nat → Option PublicKey

/-- A token. The key holder's checkpoint policy names its tokens after
checkpoint identities. The attestation policy records one unit for a checkpoint
identity and a position. Every other policy is `other`. -/
inductive Asset
  | checkpoint (identity : Identity)
  | attestation (identity : Identity) (position : Nat)
  | other (policy : Nat) (name : Nat)
  deriving DecidableEq, Repr

/-- Whether a token carries a given name, under whatever policy. -/
def Asset.named : Asset → Identity → Bool
  | .checkpoint identity, name => identity == name
  | .other _ own, name => own == name
  | .attestation _ _, _ => false

/-- The identity and position of an attestation unit. -/
def Asset.unit? : Asset → Option (Identity × Nat)
  | .attestation identity position => some (identity, position)
  | _ => none

/-- The identity a checkpoint token starts. -/
def Asset.onboards? : Asset → Option Identity
  | .checkpoint identity => some identity
  | _ => none

/-- The data of a checkpoint. The range runs from `rangeStart` up to, but
excluding, `rangeEnd`. `counter` is the next unused position. `payee` is the
address the locked ada returns to. -/
structure Checkpoint where
  identity : Identity
  owner : KeyHash
  root : Root
  rangeStart : Nat
  rangeEnd : Nat
  counter : Nat
  payee : Address
  deriving DecidableEq, Repr

/-- The offset of a position in the committed range. The bounds are checked
before the subtraction. -/
def Checkpoint.offset (c : Checkpoint) (position : Nat) : Option Nat :=
  if c.rangeStart ≤ position ∧ position < c.rangeEnd then some (position - c.rangeStart)
  else none

/-- The public key a checkpoint offers at a position: the leaf at that
position's offset. -/
def Setting.keyAt (S : Setting) (c : Checkpoint) (position : Nat) : Option S.PublicKey :=
  (c.offset position).bind (S.leaf c.root)

structure Output where
  address : Address
  ada : Nat := 0
  tokens : List Asset := []
  data : Option Checkpoint := none
  deriving DecidableEq, Repr

/-- An output claims an identity when it holds that checkpoint token or carries
data naming it. A continuing spend constrains every such output. -/
def Output.claims (o : Output) (identity : Identity) : Bool :=
  o.tokens.contains (.checkpoint identity) || o.data.any (fun c => c.identity == identity)

/-- A genuine checkpoint: at the protected address, carrying its data and
exactly the single checkpoint token its data names. -/
def Genuine (S : Setting) (o : Output) (c : Checkpoint) : Prop :=
  o.address = S.protectedAddress ∧ o.data = some c ∧ o.tokens = [.checkpoint c.identity]

/-! ## Transactions -/

/-- What a spender asks of a checkpoint. Onboarding is not here: it spends no
checkpoint and is recognised by the checkpoint token it mints. -/
inductive Action
  | attest
  | refill
  | close
  | changeOwner (newOwner : KeyHash)
  | retire
  deriving DecidableEq, Repr

/-- Attestation, refill and change of owner recreate the checkpoint. -/
def Action.continues : Action → Bool
  | .attest | .refill | .changeOwner _ => true
  | .close | .retire => false

/-- Close and retirement end the checkpoint. -/
def Action.ends (a : Action) : Bool := !a.continues

structure Input where
  reference : Nat
  /-- The redeemer, when the output is at the protected address. -/
  action : Option Action := none
  deriving DecidableEq, Repr

structure Tx where
  /-- Spending inputs. -/
  inputs : List Input := []
  /-- Reference inputs: read, not spent. -/
  references : List Nat := []
  collateral : List Nat := []
  outputs : List Output := []
  /-- Units minted, one entry per unit. -/
  mint : List Asset := []
  /-- Units burned, one entry per unit. -/
  burn : List Asset := []
  /-- The key hashes whose signatures the ledger checked. -/
  signers : List KeyHash := []
  deriving DecidableEq, Repr

def Tx.spends (tx : Tx) (r : Nat) : Bool :=
  tx.inputs.any (fun i => i.reference == r)

def Tx.actionOn (tx : Tx) (r : Nat) : Option Action :=
  (tx.inputs.find? (fun i => i.reference == r)).bind (·.action)

/-- What the scripts of a transaction are shown. The last three fields record
what the ledger did for them: under the ledger premises, `elsewhere` is empty
and both scripts run. -/
structure Context where
  tx : Tx
  /-- The spending inputs, resolved to the outputs they consume. -/
  spent : List (Nat × Output)
  /-- The reference inputs, resolved. -/
  referenced : List (Nat × Output) := []
  /-- Attesting spends of other transactions shown to this one. -/
  elsewhere : List (Identity × Nat) := []
  /-- Spending an output at the protected address runs the validator. -/
  validatorRuns : Bool := true
  /-- Minting a checkpoint token runs the checkpoint policy. -/
  policyRuns : Bool := true

/-- A spent output the validator judges: at the protected address, with its
data and the action asked of it. -/
structure Spend where
  reference : Nat
  output : Output
  data : Checkpoint
  action : Action

/-- How the validator reads one spent output: only at the protected address,
and only with data and an action. -/
def Context.judge (S : Setting) (ctx : Context) (e : Nat × Output) : Option Spend :=
  if e.2.address = S.protectedAddress then
    e.2.data.bind fun c => (ctx.tx.actionOn e.1).map fun a => ⟨e.1, e.2, c, a⟩
  else none

/-- The spent outputs the validator judges. -/
def Context.spends (S : Setting) (ctx : Context) : List Spend :=
  if ctx.validatorRuns then ctx.spent.filterMap (ctx.judge S) else []


def Context.attesting (S : Setting) (ctx : Context) : List Spend :=
  (ctx.spends S).filter (fun sp => sp.action == .attest)

def Context.refilling (S : Setting) (ctx : Context) : List Spend :=
  (ctx.spends S).filter (fun sp => sp.action == .refill)

def Context.closing (S : Setting) (ctx : Context) : List Spend :=
  (ctx.spends S).filter (fun sp => sp.action == .close)

def Context.retiring (S : Setting) (ctx : Context) : List Spend :=
  (ctx.spends S).filter (fun sp => sp.action == .retire)

/-- The spends that change the owner, each with the new signing key. -/
def Context.transferring (S : Setting) (ctx : Context) : List (Spend × KeyHash) :=
  (ctx.spends S).filterMap fun sp =>
    match sp.action with
    | .changeOwner newOwner => some (sp, newOwner)
    | _ => none

def Context.continuing (S : Setting) (ctx : Context) : List Spend :=
  (ctx.spends S).filter (fun sp => sp.action.continues)

def Context.ending (S : Setting) (ctx : Context) : List Spend :=
  (ctx.spends S).filter (fun sp => sp.action.ends)

/-- The identities whose checkpoint token this transaction mints. -/
def Context.onboarded (ctx : Context) : List Identity :=
  if ctx.policyRuns then ctx.tx.mint.filterMap Asset.onboards? else []

/-- The data of the outputs that receive a newly minted checkpoint token. -/
def Context.fresh (ctx : Context) (identity : Identity) : List Checkpoint :=
  (ctx.tx.outputs.filter (fun o => o.tokens.contains (.checkpoint identity))).filterMap (·.data)

/-- The outputs that claim the identity of a spent checkpoint. -/
def Context.successors (ctx : Context) (sp : Spend) : List Output :=
  ctx.tx.outputs.filter (fun o => o.claims sp.data.identity)

def Context.successorData (ctx : Context) (sp : Spend) : List Checkpoint :=
  (ctx.successors sp).filterMap (·.data)

/-- The checkpoint data this transaction installs a root in: at onboarding and
at refill. -/
def Context.installed (S : Setting) (ctx : Context) : List Checkpoint :=
  ctx.onboarded.flatMap ctx.fresh ++ (ctx.refilling S).flatMap ctx.successorData

/-- The attestation units this transaction mints. -/
def Context.units (ctx : Context) : List (Identity × Nat) :=
  ctx.tx.mint.filterMap Asset.unit?

/-- The identity and position of every checkpoint this transaction spends to
attest. -/
def Context.attestedHere (S : Setting) (ctx : Context) : List (Identity × Nat) :=
  (ctx.attesting S).map (fun sp => (sp.data.identity, sp.data.counter))

/-- The attesting spends a mint is matched with. -/
def Context.attested (S : Setting) (ctx : Context) : List (Identity × Nat) :=
  ctx.attestedHere S ++ ctx.elsewhere

/-- A transaction that attests spends exactly one checkpoint. -/
def Context.attestsWithOneCheckpoint (S : Setting) (ctx : Context) : Prop :=
  ctx.attesting S ≠ [] → (ctx.spends S).length = 1

instance (S : Setting) (ctx : Context) : Decidable (ctx.attestsWithOneCheckpoint S) :=
  inferInstanceAs (Decidable (_ → _))

/-- The ada a list of outputs pays to an address. -/
def paidTo (a : Address) : List Output → Nat
  | [] => 0
  | o :: os => (if o.address = a then o.ada else 0) + paidTo a os

/-- The ada locked in the given spent checkpoints whose payee is an address. -/
def lockedFor (a : Address) : List Spend → Nat
  | [] => 0
  | sp :: sps => (if sp.data.payee = a then sp.output.ada else 0) + lockedFor a sps

/-- Two lists hold the same elements the same number of times. This is the
one-to-one match, and the conservation of tokens. -/
def Balanced {α : Type} [BEq α] (l r : List α) : Prop :=
  ∀ x ∈ l ++ r, l.count x = r.count x

instance {α : Type} [BEq α] (l r : List α) : Decidable (Balanced l r) :=
  inferInstanceAs (Decidable (∀ x ∈ l ++ r, l.count x = r.count x))

/-! ## The six transitions, as obligations

Each constructor below is one independent obligation. A transaction is accepted
when every obligation holds. An obligation speaks only about the spends or
mints it concerns, so an ordinary transaction, which spends no protected output
and mints no checkpoint token or attestation unit, meets all of them. -/

/-- How a spent output is recognised as a checkpoint. -/
inductive Recognition
  /-- A spent output at the protected address carries data and comes with an
  action. Without either the validator has nothing to judge. -/
  | carriesDataAndAnAction
  /-- It holds exactly one token, and that token carries the name in its data. -/
  | holdsOneNamedUnit
  /-- A token of that name is the key holder's checkpoint token. -/
  | unitIsUnderTheCheckpointPolicy
  deriving DecidableEq, Repr

/-- Onboarding: minting a checkpoint token. -/
inductive Onboarding
  | mintsOneUnit
  /-- The token is named after the hash of a reference this transaction consumes. -/
  | consumesTheNamedReference
  /-- Some output of the transaction receives the token. -/
  | createsTheCheckpoint
  /-- An output that receives the token is at the protected address. -/
  | locksItAtTheProtectedAddress
  /-- An output that receives the token holds nothing else. -/
  | locksItAlone
  /-- An output that receives the token carries data naming it. -/
  | namesItInItsData
  | keyHolderSigns
  /-- The sender recorded as owner signs. -/
  | senderSigns
  | counterStartsAtZero
  | rangeStartsAtTheCounter
  deriving DecidableEq, Repr

/-- Installing a root, at onboarding and at refill. -/
inductive Installation
  | rangeIsNotEmpty
  | rangeFitsTheTree
  | rootIsInTheDomain
  deriving DecidableEq, Repr

/-- The successor of every continuing spend: attestation, refill and change of
owner. -/
inductive Successor
  | isPresent
  | staysAtTheProtectedAddress
  | keepsTheToken
  | keepsTheIdentity
  | keepsThePayee
  /-- The successor holds at least the ada the spent checkpoint held. -/
  | keepsTheLockedAda
  deriving DecidableEq, Repr

inductive Attestation
  | senderSigns
  | counterMovesForward
  | counterMovesByOne
  | keepsTheOwner
  | keepsTheRoot
  | keepsTheRange
  deriving DecidableEq, Repr

inductive Refill
  | senderSigns
  | keyHolderSigns
  | keepsTheOwner
  | keepsTheCounter
  /-- The new range starts at the current counter. -/
  | startsAtTheCounter
  deriving DecidableEq, Repr

/-- Change of owner. -/
inductive Transfer
  | senderSigns
  /-- The successor's owner is the signing key the action names. -/
  | installsTheNewKey
  | keepsTheRoot
  | keepsTheRange
  | keepsTheCounter
  deriving DecidableEq, Repr

inductive Close
  | senderSigns
  | burnsTheToken
  | paysThePayee
  deriving DecidableEq, Repr

inductive Retirement
  | keyHolderSigns
  | burnsTheToken
  | paysThePayee
  deriving DecidableEq, Repr

inductive Obligation
  | recognition (check : Recognition)
  | onboarding (check : Onboarding)
  | installation (check : Installation)
  | successor (check : Successor)
  | attestation (check : Attestation)
  | refill (check : Refill)
  | transfer (check : Transfer)
  | close (check : Close)
  | retirement (check : Retirement)
  /-- The one-to-one match: the attestation units a transaction mints are
  exactly the identities and positions of the checkpoints it spends to attest,
  each once, and a transaction that attests spends exactly one checkpoint. The
  checkpoint validator and the attestation policy can each enforce it from
  their side. Nothing else mints a unit. -/
  | unitsMatchAttestingSpends
  deriving DecidableEq, Repr

def Obligation.holds (S : Setting) (ctx : Context) : Obligation → Bool
  | .recognition .carriesDataAndAnAction =>
    decide (ctx.validatorRuns = true → ∀ e ∈ ctx.spent, e.2.address = S.protectedAddress →
      e.2.data.isSome = true ∧ (ctx.tx.actionOn e.1).isSome = true)
  | .recognition .holdsOneNamedUnit =>
    decide (∀ sp ∈ ctx.spends S, sp.output.tokens.length = 1 ∧
      ∀ a ∈ sp.output.tokens, a.named sp.data.identity = true)
  | .recognition .unitIsUnderTheCheckpointPolicy =>
    decide (∀ sp ∈ ctx.spends S, ∀ a ∈ sp.output.tokens,
      a.named sp.data.identity = true → a = .checkpoint sp.data.identity)
  | .onboarding .mintsOneUnit =>
    decide (∀ identity ∈ ctx.onboarded, ctx.tx.mint.count (.checkpoint identity) = 1)
  | .onboarding .consumesTheNamedReference =>
    decide (∀ identity ∈ ctx.onboarded, ∃ e ∈ ctx.spent, S.identityOf e.1 = identity)
  | .onboarding .createsTheCheckpoint =>
    decide (∀ identity ∈ ctx.onboarded, ∃ o ∈ ctx.tx.outputs, .checkpoint identity ∈ o.tokens)
  | .onboarding .locksItAtTheProtectedAddress =>
    decide (∀ identity ∈ ctx.onboarded, ∀ o ∈ ctx.tx.outputs,
      .checkpoint identity ∈ o.tokens → o.address = S.protectedAddress)
  | .onboarding .locksItAlone =>
    decide (∀ identity ∈ ctx.onboarded, ∀ o ∈ ctx.tx.outputs,
      .checkpoint identity ∈ o.tokens → o.tokens = [.checkpoint identity])
  | .onboarding .namesItInItsData =>
    decide (∀ identity ∈ ctx.onboarded, ∀ o ∈ ctx.tx.outputs,
      .checkpoint identity ∈ o.tokens → o.data.map (·.identity) = some identity)
  | .onboarding .keyHolderSigns =>
    decide (∀ _identity ∈ ctx.onboarded, S.keyHolder ∈ ctx.tx.signers)
  | .onboarding .senderSigns =>
    decide (∀ identity ∈ ctx.onboarded, ∀ c ∈ ctx.fresh identity, c.owner ∈ ctx.tx.signers)
  | .onboarding .counterStartsAtZero =>
    decide (∀ identity ∈ ctx.onboarded, ∀ c ∈ ctx.fresh identity, c.counter = 0)
  | .onboarding .rangeStartsAtTheCounter =>
    decide (∀ identity ∈ ctx.onboarded, ∀ c ∈ ctx.fresh identity, c.rangeStart = c.counter)
  | .installation .rangeIsNotEmpty =>
    decide (∀ c ∈ ctx.installed S, c.rangeStart < c.rangeEnd)
  | .installation .rangeFitsTheTree =>
    decide (∀ c ∈ ctx.installed S, c.rangeEnd ≤ c.rangeStart + S.capacity)
  | .installation .rootIsInTheDomain =>
    decide (∀ c ∈ ctx.installed S, S.inDomain c.root = true)
  | .successor .isPresent =>
    decide (∀ sp ∈ ctx.continuing S, ctx.successors sp ≠ [])
  | .successor .staysAtTheProtectedAddress =>
    decide (∀ sp ∈ ctx.continuing S, ∀ o ∈ ctx.successors sp,
      o.address = S.protectedAddress)
  | .successor .keepsTheToken =>
    decide (∀ sp ∈ ctx.continuing S, ∀ o ∈ ctx.successors sp, o.tokens = sp.output.tokens)
  | .successor .keepsTheIdentity =>
    decide (∀ sp ∈ ctx.continuing S, ∀ o ∈ ctx.successors sp,
      o.data.map (·.identity) = some sp.data.identity)
  | .successor .keepsThePayee =>
    decide (∀ sp ∈ ctx.continuing S, ∀ c ∈ ctx.successorData sp, c.payee = sp.data.payee)
  | .successor .keepsTheLockedAda =>
    decide (∀ sp ∈ ctx.continuing S, ∀ o ∈ ctx.successors sp, sp.output.ada ≤ o.ada)
  | .attestation .senderSigns =>
    decide (∀ sp ∈ ctx.attesting S, sp.data.owner ∈ ctx.tx.signers)
  | .attestation .counterMovesForward =>
    decide (∀ sp ∈ ctx.attesting S, ∀ c ∈ ctx.successorData sp, sp.data.counter < c.counter)
  | .attestation .counterMovesByOne =>
    decide (∀ sp ∈ ctx.attesting S, ∀ c ∈ ctx.successorData sp,
      c.counter ≤ sp.data.counter + 1)
  | .attestation .keepsTheOwner =>
    decide (∀ sp ∈ ctx.attesting S, ∀ c ∈ ctx.successorData sp, c.owner = sp.data.owner)
  | .attestation .keepsTheRoot =>
    decide (∀ sp ∈ ctx.attesting S, ∀ c ∈ ctx.successorData sp, c.root = sp.data.root)
  | .attestation .keepsTheRange =>
    decide (∀ sp ∈ ctx.attesting S, ∀ c ∈ ctx.successorData sp,
      c.rangeStart = sp.data.rangeStart ∧ c.rangeEnd = sp.data.rangeEnd)
  | .refill .senderSigns =>
    decide (∀ sp ∈ ctx.refilling S, sp.data.owner ∈ ctx.tx.signers)
  | .refill .keyHolderSigns =>
    decide (∀ _sp ∈ ctx.refilling S, S.keyHolder ∈ ctx.tx.signers)
  | .refill .keepsTheOwner =>
    decide (∀ sp ∈ ctx.refilling S, ∀ c ∈ ctx.successorData sp, c.owner = sp.data.owner)
  | .refill .keepsTheCounter =>
    decide (∀ sp ∈ ctx.refilling S, ∀ c ∈ ctx.successorData sp, c.counter = sp.data.counter)
  | .refill .startsAtTheCounter =>
    decide (∀ sp ∈ ctx.refilling S, ∀ c ∈ ctx.successorData sp,
      c.rangeStart = sp.data.counter)
  | .transfer .senderSigns =>
    decide (∀ t ∈ ctx.transferring S, t.1.data.owner ∈ ctx.tx.signers)
  | .transfer .installsTheNewKey =>
    decide (∀ t ∈ ctx.transferring S, ∀ c ∈ ctx.successorData t.1, c.owner = t.2)
  | .transfer .keepsTheRoot =>
    decide (∀ t ∈ ctx.transferring S, ∀ c ∈ ctx.successorData t.1, c.root = t.1.data.root)
  | .transfer .keepsTheRange =>
    decide (∀ t ∈ ctx.transferring S, ∀ c ∈ ctx.successorData t.1,
      c.rangeStart = t.1.data.rangeStart ∧ c.rangeEnd = t.1.data.rangeEnd)
  | .transfer .keepsTheCounter =>
    decide (∀ t ∈ ctx.transferring S, ∀ c ∈ ctx.successorData t.1,
      c.counter = t.1.data.counter)
  | .close .senderSigns =>
    decide (∀ sp ∈ ctx.closing S, sp.data.owner ∈ ctx.tx.signers)
  | .close .burnsTheToken =>
    decide (∀ sp ∈ ctx.closing S, .checkpoint sp.data.identity ∈ ctx.tx.burn)
  | .close .paysThePayee =>
    decide (∀ sp ∈ ctx.closing S,
      lockedFor sp.data.payee (ctx.ending S) ≤ paidTo sp.data.payee ctx.tx.outputs)
  | .retirement .keyHolderSigns =>
    decide (∀ _sp ∈ ctx.retiring S, S.keyHolder ∈ ctx.tx.signers)
  | .retirement .burnsTheToken =>
    decide (∀ sp ∈ ctx.retiring S, .checkpoint sp.data.identity ∈ ctx.tx.burn)
  | .retirement .paysThePayee =>
    decide (∀ sp ∈ ctx.retiring S,
      lockedFor sp.data.payee (ctx.ending S) ≤ paidTo sp.data.payee ctx.tx.outputs)
  | .unitsMatchAttestingSpends =>
    decide (Balanced ctx.units (ctx.attested S) ∧ ctx.attestsWithOneCheckpoint S)

/-- Every obligation. -/
def Obligation.all : List Obligation :=
  [ .recognition .carriesDataAndAnAction, .recognition .holdsOneNamedUnit,
    .recognition .unitIsUnderTheCheckpointPolicy,
    .onboarding .mintsOneUnit, .onboarding .consumesTheNamedReference,
    .onboarding .createsTheCheckpoint, .onboarding .locksItAtTheProtectedAddress,
    .onboarding .locksItAlone, .onboarding .namesItInItsData,
    .onboarding .keyHolderSigns, .onboarding .senderSigns,
    .onboarding .counterStartsAtZero, .onboarding .rangeStartsAtTheCounter,
    .installation .rangeIsNotEmpty, .installation .rangeFitsTheTree,
    .installation .rootIsInTheDomain,
    .successor .isPresent, .successor .staysAtTheProtectedAddress,
    .successor .keepsTheToken, .successor .keepsTheIdentity, .successor .keepsThePayee,
    .successor .keepsTheLockedAda,
    .attestation .senderSigns, .attestation .counterMovesForward,
    .attestation .counterMovesByOne, .attestation .keepsTheOwner,
    .attestation .keepsTheRoot, .attestation .keepsTheRange,
    .refill .senderSigns, .refill .keyHolderSigns, .refill .keepsTheOwner,
    .refill .keepsTheCounter, .refill .startsAtTheCounter,
    .transfer .senderSigns, .transfer .installsTheNewKey, .transfer .keepsTheRoot,
    .transfer .keepsTheRange, .transfer .keepsTheCounter,
    .close .senderSigns, .close .burnsTheToken, .close .paysThePayee,
    .retirement .keyHolderSigns, .retirement .burnsTheToken, .retirement .paysThePayee,
    .unitsMatchAttestingSpends ]

/-- The six transitions. -/
inductive Transition
  | onboarding
  | attestation
  | refill
  | close
  | changeOfOwner
  | retirement
  deriving DecidableEq, Repr

/-- The obligations that make up each transition. -/
def Transition.obligations : Transition → List Obligation
  | .onboarding =>
    [ .onboarding .mintsOneUnit, .onboarding .consumesTheNamedReference,
      .onboarding .createsTheCheckpoint, .onboarding .locksItAtTheProtectedAddress,
      .onboarding .locksItAlone, .onboarding .namesItInItsData,
      .onboarding .keyHolderSigns, .onboarding .senderSigns,
      .onboarding .counterStartsAtZero, .onboarding .rangeStartsAtTheCounter,
      .installation .rangeIsNotEmpty, .installation .rangeFitsTheTree,
      .installation .rootIsInTheDomain ]
  | .attestation =>
    [ .recognition .carriesDataAndAnAction, .recognition .holdsOneNamedUnit,
      .recognition .unitIsUnderTheCheckpointPolicy,
      .successor .isPresent, .successor .staysAtTheProtectedAddress,
      .successor .keepsTheToken, .successor .keepsTheIdentity, .successor .keepsThePayee,
      .successor .keepsTheLockedAda,
      .attestation .senderSigns, .attestation .counterMovesForward,
      .attestation .counterMovesByOne, .attestation .keepsTheOwner,
      .attestation .keepsTheRoot, .attestation .keepsTheRange,
      .unitsMatchAttestingSpends ]
  | .refill =>
    [ .recognition .carriesDataAndAnAction, .recognition .holdsOneNamedUnit,
      .recognition .unitIsUnderTheCheckpointPolicy,
      .successor .isPresent, .successor .staysAtTheProtectedAddress,
      .successor .keepsTheToken, .successor .keepsTheIdentity, .successor .keepsThePayee,
      .successor .keepsTheLockedAda,
      .refill .senderSigns, .refill .keyHolderSigns, .refill .keepsTheOwner,
      .refill .keepsTheCounter, .refill .startsAtTheCounter,
      .installation .rangeIsNotEmpty, .installation .rangeFitsTheTree,
      .installation .rootIsInTheDomain, .unitsMatchAttestingSpends ]
  | .changeOfOwner =>
    [ .recognition .carriesDataAndAnAction, .recognition .holdsOneNamedUnit,
      .recognition .unitIsUnderTheCheckpointPolicy,
      .successor .isPresent, .successor .staysAtTheProtectedAddress,
      .successor .keepsTheToken, .successor .keepsTheIdentity, .successor .keepsThePayee,
      .successor .keepsTheLockedAda,
      .transfer .senderSigns, .transfer .installsTheNewKey, .transfer .keepsTheRoot,
      .transfer .keepsTheRange, .transfer .keepsTheCounter, .unitsMatchAttestingSpends ]
  | .close =>
    [ .recognition .carriesDataAndAnAction, .recognition .holdsOneNamedUnit,
      .recognition .unitIsUnderTheCheckpointPolicy,
      .close .senderSigns, .close .burnsTheToken, .close .paysThePayee,
      .unitsMatchAttestingSpends ]
  | .retirement =>
    [ .recognition .carriesDataAndAnAction, .recognition .holdsOneNamedUnit,
      .recognition .unitIsUnderTheCheckpointPolicy,
      .retirement .keyHolderSigns, .retirement .burnsTheToken, .retirement .paysThePayee,
      .unitsMatchAttestingSpends ]

def Transition.all : List Transition :=
  [.onboarding, .attestation, .refill, .close, .changeOfOwner, .retirement]

/-- Which obligations the scripts enforce. The full rule enforces all of them.
A weakened rule drops one and may check something weaker in its place. -/
structure Rules where
  enforces : Obligation → Bool := fun _ => true
  /-- What a weakened rule checks in place of the obligation it drops. -/
  instead : Setting → Context → Bool := fun _ _ => true

/-- Every obligation, nothing in place of any. -/
def Rules.full : Rules := {}

/-- The full rule without one obligation. -/
def Rules.without (dropped : Obligation) : Rules :=
  { enforces := fun o => decide (o ≠ dropped) }

/-- The full rule with one obligation replaced by a weaker check. -/
def Rules.replacing (dropped : Obligation) (weaker : Setting → Context → Bool) : Rules :=
  { enforces := fun o => decide (o ≠ dropped), instead := weaker }

/-- The scripts accept what they are shown. -/
def Rules.accept (R : Rules) (S : Setting) (ctx : Context) : Bool :=
  Obligation.all.all (fun o => !R.enforces o || o.holds S ctx) && R.instead S ctx

/-! ## The ledger -/

/-- The ledger premises, as switches. Cardano keeps all of them, and every
theorem about histories assumes them through `Ledger.Premises`. A refutation
turns one off. -/
structure Ledger where
  /-- An output reference identifies a unique output. -/
  referencesAreUnique : Bool := true
  /-- An output is spent at most once. -/
  outputsAreSpentOnce : Bool := true
  /-- A reference input stays unspent. -/
  referenceInputsStayUnspent : Bool := true
  /-- Tokens are conserved across inputs, outputs, mint and burn. -/
  tokensAreConserved : Bool := true
  /-- A token is minted only under its policy. -/
  mintingRunsThePolicy : Bool := true
  /-- Spending a script output runs its validator. -/
  spendingRunsTheValidator : Bool := true
  /-- Each script sees its own transaction's spending inputs, reference inputs,
  outputs, mint and signers. -/
  scriptsSeeTheirOwnTransaction : Bool := true
  /-- The mint field holds one net quantity for each asset, so no asset is both
  minted and burned in one transaction. -/
  mintIsNet : Bool := true

/-- The ledger premises, named. -/
structure Ledger.Premises (L : Ledger) : Prop where
  referencesAreUnique : L.referencesAreUnique = true
  outputsAreSpentOnce : L.outputsAreSpentOnce = true
  referenceInputsStayUnspent : L.referenceInputsStayUnspent = true
  tokensAreConserved : L.tokensAreConserved = true
  mintingRunsThePolicy : L.mintingRunsThePolicy = true
  spendingRunsTheValidator : L.spendingRunsTheValidator = true
  scriptsSeeTheirOwnTransaction : L.scriptsSeeTheirOwnTransaction = true
  mintIsNet : L.mintIsNet = true

/-- The ledger with every premise in force. -/
def Ledger.sound : Ledger := {}

/-- What the chain has reached: the unspent outputs, the outputs already
spent, the number of outputs ever created, and every accepted transaction as
its scripts saw it, newest first. -/
structure State where
  unspent : List (Nat × Output) := []
  /-- Kept only so that a weakened ledger can spend an output twice. -/
  spentBefore : List (Nat × Output) := []
  created : Nat := 0
  history : List Context := []

/-- The chain before any transaction. -/
def State.empty : State := {}

/-- Number a transaction's outputs. -/
def label : Nat → List Output → List (Nat × Output)
  | _, [] => []
  | n, o :: os => (n, o) :: label (n + 1) os

/-- Every token held in a list of outputs, one entry per unit. -/
def tokensOf : List (Nat × Output) → List Asset
  | [] => []
  | e :: es => e.2.tokens ++ tokensOf es

/-- Every unit minted by a list of accepted transactions. -/
def mintedIn : List Context → List Asset
  | [] => []
  | ctx :: rest => ctx.tx.mint ++ mintedIn rest

/-- The positive mint history: every unit ever minted, including units burned
later. -/
def State.minted (s : State) : List Asset := mintedIn s.history

/-- How many units were ever minted for a checkpoint identity and a position. -/
def State.unitsAt (s : State) (identity : Identity) (position : Nat) : Nat :=
  s.minted.count (.attestation identity position)

def attestedIn (S : Setting) : List Context → List (Identity × Nat)
  | [] => []
  | ctx :: rest => ctx.attestedHere S ++ attestedIn S rest

/-- The outputs a transaction may spend. -/
def Ledger.spendable (L : Ledger) (s : State) : List (Nat × Output) :=
  if L.outputsAreSpentOnce then s.unspent else s.unspent ++ s.spentBefore

/-- What the ledger shows the scripts of a transaction. -/
def Ledger.shows (L : Ledger) (S : Setting) (s : State) (tx : Tx) : Context :=
  { tx := tx
    spent := (L.spendable s).filter (fun e => tx.spends e.1)
    referenced := s.unspent.filter (fun e => tx.references.contains e.1)
    elsewhere := if L.scriptsSeeTheirOwnTransaction then [] else attestedIn S s.history
    validatorRuns := L.spendingRunsTheValidator
    policyRuns := L.mintingRunsThePolicy }

/-- The ledger's own checks: every input is spendable, every reference input
and collateral input is unspent, tokens are conserved, and no asset is both
minted and burned. -/
def Ledger.admits (L : Ledger) (s : State) (ctx : Context) : Bool :=
  decide (∀ i ∈ ctx.tx.inputs, ∃ e ∈ L.spendable s, e.1 = i.reference) &&
    decide (∀ r ∈ ctx.tx.references ++ ctx.tx.collateral, ∃ e ∈ s.unspent, e.1 = r) &&
    (!L.tokensAreConserved ||
      decide (Balanced (tokensOf ctx.spent ++ ctx.tx.mint)
        (tokensOf (label 0 ctx.tx.outputs) ++ ctx.tx.burn))) &&
    (!L.mintIsNet || decide (∀ a ∈ ctx.tx.mint, a ∉ ctx.tx.burn))

/-- A transaction is accepted: the ledger admits it and the scripts accept it. -/
def accepts (S : Setting) (L : Ledger) (R : Rules) (s : State) (tx : Tx) : Bool :=
  L.admits s (L.shows S s tx) && R.accept S (L.shows S s tx)

/-- Whether an accepted transaction removes an unspent output. -/
def Ledger.removes (L : Ledger) (tx : Tx) (e : Nat × Output) : Bool :=
  tx.spends e.1 || (!L.referenceInputsStayUnspent && tx.references.contains e.1)

/-- The chain after an accepted transaction. -/
def transact (S : Setting) (L : Ledger) (s : State) (tx : Tx) : State :=
  { unspent := s.unspent.filter (fun e => !L.removes tx e) ++
      label (if L.referencesAreUnique then s.created else 0) tx.outputs
    spentBefore := s.unspent.filter (fun e => L.removes tx e) ++ s.spentBefore
    created := s.created + tx.outputs.length
    history := L.shows S s tx :: s.history }

/-- The chain moves from one state to another by accepted transactions. -/
inductive Steps (S : Setting) (L : Ledger) (R : Rules) (s : State) : State → Prop
  | here : Steps S L R s s
  | step {s' : State} (tx : Tx) :
      Steps S L R s s' → accepts S L R s' tx = true → Steps S L R s (transact S L s' tx)

/-- The states the chain can reach from the empty one. -/
def Reachable (S : Setting) (L : Ledger) (R : Rules) (s : State) : Prop :=
  Steps S L R State.empty s

/-- Run a list of transactions, stopping at the first one refused. -/
def run (S : Setting) (L : Ledger) (R : Rules) : State → List Tx → Option State
  | s, [] => some s
  | s, tx :: rest => if accepts S L R s tx then run S L R (transact S L s tx) rest else none

/-! ## The vocabulary of the theorems -/

/-- A checkpoint identity has started: its token was minted. -/
def State.Started (s : State) (identity : Identity) : Prop :=
  .checkpoint identity ∈ s.minted

/-- A checkpoint is live: an unspent output is its genuine checkpoint. -/
def State.Live (S : Setting) (s : State) (c : Checkpoint) : Prop :=
  ∃ e ∈ s.unspent, Genuine S e.2 c

/-- An identity is terminal: it started and no unspent output holds its token. -/
def State.Terminal (s : State) (identity : Identity) : Prop :=
  s.Started identity ∧ ∀ e ∈ s.unspent, .checkpoint identity ∉ e.2.tokens

/-- What each continuing action makes of a checkpoint's data. An attestation
moves the counter by one and changes nothing else. A refill keeps the identity,
the owner, the counter and the payee, and its new range starts at the counter.
A change of owner replaces the owner and changes nothing else. Close and
retirement leave no successor. -/
def Follows : Action → Checkpoint → Checkpoint → Prop
  | .attest, c, c' => c' = { c with counter := c.counter + 1 }
  | .refill, c, c' =>
    c'.identity = c.identity ∧ c'.owner = c.owner ∧ c'.counter = c.counter ∧
      c'.payee = c.payee ∧ c'.rangeStart = c.counter
  | .changeOwner newOwner, c, c' => c' = { c with owner := newOwner }
  | .close, _, _ => False
  | .retire, _, _ => False

/-- The data of an output when it is a genuine checkpoint. -/
def Setting.genuine? (S : Setting) (o : Output) : Option Checkpoint :=
  o.data.bind fun c =>
    if o.address = S.protectedAddress ∧ o.tokens = [.checkpoint c.identity] then some c
    else none

/-- The data of every live checkpoint, for running examples. -/
def State.live (S : Setting) (s : State) : List Checkpoint :=
  s.unspent.filterMap (fun e => S.genuine? e.2)

/-- A transaction signed by the key holder created a genuine checkpoint with
this identity, root and range. -/
def Installs (S : Setting) (ctx : Context) (c : Checkpoint) : Prop :=
  S.keyHolder ∈ ctx.tx.signers ∧
    ∃ o ∈ ctx.tx.outputs, ∃ c₀, Genuine S o c₀ ∧ c₀.identity = c.identity ∧
      c₀.root = c.root ∧ c₀.rangeStart = c.rangeStart ∧ c₀.rangeEnd = c.rangeEnd

/-- Some accepted transaction installed this checkpoint's root and range. -/
def InstalledIn (S : Setting) (history : List Context) (c : Checkpoint) : Prop :=
  ∃ ctx ∈ history, Installs S ctx c

/-- The installed range is not empty, fits the tree, has a root of the
commitment scheme, and starts at or before the counter. -/
def Checkpoint.WellRanged (S : Setting) (c : Checkpoint) : Prop :=
  c.rangeStart ≤ c.counter ∧ c.rangeStart < c.rangeEnd ∧
    c.rangeEnd ≤ c.rangeStart + S.capacity ∧ S.inDomain c.root = true

/-! ## Premises about hashes, commitments and derivation -/

/-- Premise (idealised collision resistance): the hash binds the output
reference. -/
def Setting.HashBinds (S : Setting) : Prop :=
  ∀ a b, S.identityOf a = S.identityOf b → a = b

/-- Premise: a root of the commitment scheme opens at every offset below the
capacity. -/
def Setting.RootsOpen (S : Setting) : Prop :=
  ∀ root offset, S.inDomain root = true → offset < S.capacity →
    (S.leaf root offset).isSome = true

/-- Premise (provisioning): every root the key holder signs for commits, at
each position of its range, to the public key derived for that checkpoint
identity and position. -/
def Provisioned (S : Setting) (derive : Identity → Nat → S.PublicKey)
    (history : List Context) : Prop :=
  ∀ ctx ∈ history, S.keyHolder ∈ ctx.tx.signers →
    ∀ o ∈ ctx.tx.outputs, o.address = S.protectedAddress → ∀ c ∈ o.data.toList,
      o.tokens = [.checkpoint c.identity] →
      ∀ position < c.rangeEnd, c.rangeStart ≤ position →
        S.keyAt c position = some (derive c.identity position)

/-- Premise (hardened derivation): distinct pairs of checkpoint identity and
position derive distinct public keys. -/
def Separates {Key : Type} (derive : Identity → Nat → Key) : Prop :=
  ∀ identity position identity' position',
    derive identity position = derive identity' position' →
      identity = identity' ∧ position = position'

end VerifiableEncryption.Checkpoints
