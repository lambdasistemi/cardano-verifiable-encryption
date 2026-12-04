import VerifiableEncryption.CheckpointHistory

/-!
# Checkpoints: a toy instance, every transition run, and the refutations

`toy` fixes a protected address, a key holder and a commitment scheme on small
numbers. The first half runs each of the six transitions, an early refill and a
refill at exhaustion, two competing spends and two independent senders, and
shows that the premises of the theorems hold together. It is not secure:
nothing here is hashed or signed.

The second half is the refutations. Each one keeps the whole rule but one
obligation, or the whole ledger but one premise, and exhibits a story that the
weakened rule accepts and that breaks a theorem of `CheckpointHistory.lean`.
The same story is refused by the full rule on a sound ledger (`Refuted`). Two
refutations have another shape. A transaction that only reads a checkpoint is
accepted on a sound ledger and leaves the checkpoint live, and destroys it on a
ledger that consumes reference inputs. And a sound ledger already makes
onboarding create its checkpoint, so the obligation that asks for it is dropped
on a ledger whose mint field is not net.
Every obligation of `Obligation.all` and every premise of `Ledger` is weakened
at least once.

The last section weakens the three premises about keys. The rules never look at
a leaf, so there the full rule accepts the story and the conclusion of a theorem
fails with its premise.

Every run and every refutation is checked by the kernel through `decide`.
-/

namespace VerifiableEncryption.Checkpoints.Toy

open VerifiableEncryption.Checkpoints

/-! ## The instance -/

/-- A root is `100 × identity + first position`. It commits to four keys, the
pairs of that identity with four consecutive positions. Values below 100000 are
not roots. -/
abbrev toy : Setting where
  PublicKey := Nat × Nat
  protectedAddress := 100
  keyHolder := 1
  identityOf reference := 1000 + reference
  capacity := 4
  inDomain root := decide (100000 ≤ root)
  leaf root offset :=
    if 100000 ≤ root ∧ offset < 4 then some (root / 100, root % 100 + offset) else none

/-- The key the key holder derives for a checkpoint identity and a position. -/
def derive (identity : Identity) (position : Nat) : Nat × Nat := (identity, position)

/-- The key holder signs with 1, the first sender with 7 and later with 8, the
second sender with 9, a stranger with 66. Key `k` has its wallet at `200 + k`. -/
def wallet (key : KeyHash) : Address := 200 + key

def plain (address : Address) : Output := { address := address, ada := 50 }

/-- Six plain outputs, numbered 0 to 5: the first sender's at 0, 1 and 4, the
second sender's at 2 and 5, the stranger's at 3. -/
def funding : Tx :=
  { outputs := [plain 207, plain 207, plain 209, plain 266, plain 207, plain 209] }

/-- The first sender's checkpoint, created from output 0. -/
def first : Checkpoint :=
  { identity := 1000, owner := 7, root := 100000, rangeStart := 0, rangeEnd := 2,
    counter := 0, payee := 207 }

/-- The second sender's checkpoint, created from output 2. -/
def second : Checkpoint :=
  { identity := 1002, owner := 9, root := 100200, rangeStart := 0, rangeEnd := 2,
    counter := 0, payee := 209 }

/-- The first sender's second checkpoint, under a fresh signing key, created
from output 1. -/
def fresh : Checkpoint :=
  { identity := 1001, owner := 8, root := 100100, rangeStart := 0, rangeEnd := 2,
    counter := 0, payee := 207 }

/-- A genuine checkpoint output. -/
def locked (c : Checkpoint) : Output :=
  { address := 100, ada := 20, tokens := [.checkpoint c.identity], data := some c }

/-- The output that receives the attestation unit of a checkpoint's position. -/
def unitTo (c : Checkpoint) : Output :=
  { address := wallet c.owner, tokens := [.attestation c.identity c.counter] }

def advanced (c : Checkpoint) : Checkpoint := { c with counter := c.counter + 1 }

/-- A new range from the counter up to a new end, under the root that commits
to the keys derived for those positions. -/
def refilled (c : Checkpoint) (newEnd : Nat) : Checkpoint :=
  { c with root := 100 * c.identity + c.counter, rangeStart := c.counter, rangeEnd := newEnd }

def onboard (reference : Nat) (c : Checkpoint) : Tx :=
  { inputs := [{ reference := reference }], outputs := [locked c],
    mint := [.checkpoint c.identity], signers := [1, c.owner] }

def attest (reference : Nat) (c : Checkpoint) : Tx :=
  { inputs := [{ reference := reference, action := some .attest }],
    outputs := [locked (advanced c), unitTo c],
    mint := [.attestation c.identity c.counter], signers := [c.owner] }

def refill (reference : Nat) (c : Checkpoint) (newEnd : Nat) : Tx :=
  { inputs := [{ reference := reference, action := some .refill }],
    outputs := [locked (refilled c newEnd)], signers := [1, c.owner] }

def changeOwner (reference : Nat) (c : Checkpoint) (newOwner : KeyHash) : Tx :=
  { inputs := [{ reference := reference, action := some (.changeOwner newOwner) }],
    outputs := [locked { c with owner := newOwner }], signers := [c.owner] }

def close (reference : Nat) (c : Checkpoint) : Tx :=
  { inputs := [{ reference := reference, action := some .close }],
    outputs := [{ address := c.payee, ada := 20 }], burn := [.checkpoint c.identity],
    signers := [c.owner] }

def retire (reference : Nat) (c : Checkpoint) : Tx :=
  { inputs := [{ reference := reference, action := some .retire }],
    outputs := [{ address := c.payee, ada := 20 }], burn := [.checkpoint c.identity],
    signers := [1] }

/-- Funding, then the first sender's onboarding. The checkpoint is output 6. -/
def start : List Tx := [funding, onboard 0 first]

/-- Funding, then both senders' onboardings. The checkpoints are outputs 6 and 7. -/
def both : List Tx := [funding, onboard 0 first, onboard 2 second]

/-- The live checkpoints after a story, under the full rule on a sound ledger. -/
def liveAfter (story : List Tx) : Option (List Checkpoint) :=
  (run toy .sound .full .empty story).map (·.live toy)

/-- The units ever minted for an identity and a position after a story. -/
def unitsAfter (story : List Tx) (identity : Identity) (position : Nat) : Option Nat :=
  (run toy .sound .full .empty story).map (·.unitsAt identity position)

def refused (story : List Tx) : Bool := (run toy .sound .full .empty story).isNone

/-! ## The premises hold together -/

theorem the_sound_ledger_keeps_its_premises : Ledger.sound.Premises :=
  ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩

theorem the_toy_hash_binds : toy.HashBinds := by
  intro a b h
  exact Nat.add_left_cancel h

theorem the_toy_roots_open : toy.RootsOpen := by
  intro root offset hroot hoffset
  have hroot : 100000 ≤ root := of_decide_eq_true hroot
  have hoffset : offset < 4 := hoffset
  show (if 100000 ≤ root ∧ offset < 4 then some (root / 100, root % 100 + offset)
    else none).isSome = true
  rw [if_pos ⟨hroot, hoffset⟩]
  rfl

theorem the_toy_derivation_separates : Separates derive := by
  intro identity position identity' position' h
  exact Prod.mk.inj h

/-- Every obligation belongs to at least one of the six transitions. -/
theorem every_obligation_belongs_to_a_transition :
    ∀ o ∈ Obligation.all, ∃ t ∈ Transition.all, o ∈ t.obligations := by
  decide

/-! ## Every transition, run -/

/-- Onboarding: both signatures, the named output consumed, one token locked. -/
theorem onboarding_runs : liveAfter start = some [first] := by decide

/-- Attestation: the counter moves to one and position zero has its unit. -/
theorem attestation_runs :
    liveAfter (start ++ [attest 6 first]) = some [advanced first] ∧
      unitsAfter (start ++ [attest 6 first]) 1000 0 = some 1 ∧
      unitsAfter (start ++ [attest 6 first]) 1000 1 = some 0 := by
  decide

/-- An early refill: at counter one, before the range of two is used up. The
new range starts at one, and position one keeps the key derived for it. -/
theorem an_early_refill_runs :
    liveAfter (start ++ [attest 6 first, refill 7 (advanced first) 4]) =
        some [refilled (advanced first) 4] ∧
      toy.keyAt (advanced first) 1 = some (derive 1000 1) ∧
      toy.keyAt (refilled (advanced first) 4) 1 = some (derive 1000 1) := by
  decide

/-- A refill at exhaustion: at counter two, the end of the range. The new
range starts at two, and position two selects the key derived for it. -/
theorem a_refill_at_exhaustion_runs :
    liveAfter (start ++ [attest 6 first, attest 7 (advanced first),
        refill 9 (advanced (advanced first)) 4]) =
        some [refilled (advanced (advanced first)) 4] ∧
      toy.keyAt (advanced (advanced first)) 2 = none ∧
      toy.keyAt (refilled (advanced (advanced first)) 4) 2 = some (derive 1000 2) := by
  decide

/-- Change of owner: afterwards the new key attests, and the former key is
refused. -/
theorem a_change_of_owner_runs :
    liveAfter (start ++ [changeOwner 6 first 8, attest 7 { first with owner := 8 }]) =
        some [{ first with owner := 8, counter := 1 }] ∧
      refused (start ++ [changeOwner 6 first 8,
        { attest 7 { first with owner := 8 } with signers := [7] }]) = true := by
  decide

/-- Close: the sender alone ends the checkpoint, the token is burned and the
payee receives the locked ada. -/
theorem a_close_runs :
    (run toy .sound .full .empty (start ++ [close 6 first])).map
        (fun s => (s.live toy, s.unspent.filter (fun e => e.2.address == 207 && e.1 == 7))) =
      some ([], [(7, { address := 207, ada := 20 })]) := by
  decide

/-- Retirement: the key holder alone ends the checkpoint. After a lost sender
key the sender is onboarded again under a fresh signing key, from a fresh
output, and so under a fresh identity. -/
theorem a_retirement_and_a_fresh_onboarding_run :
    liveAfter (start ++ [retire 6 first]) = some [] ∧
      liveAfter (start ++ [retire 6 first, onboard 1 fresh]) = some [fresh] := by
  decide

/-- An ended identity cannot be started again: the token would have to be
named after an output that is already spent. -/
theorem a_closed_identity_cannot_start_again :
    refused (start ++ [close 6 first, onboard 1 first]) = true := by
  decide

/-- An ended identity cannot attest: its output is gone. -/
theorem a_closed_identity_cannot_attest :
    refused (start ++ [close 6 first, attest 6 first]) = true := by
  decide

/-- Two spends of the same output compete: each is accepted alone, and after
either one the other is refused. -/
theorem of_two_competing_spends_one_is_refused :
    refused (start ++ [attest 6 first]) = false ∧
      refused (start ++ [close 6 first]) = false ∧
      refused (start ++ [attest 6 first, close 6 first]) = true ∧
      refused (start ++ [close 6 first, attest 6 first]) = true := by
  decide

/-- Two senders use their own checkpoints in either order, with the same
result for each. -/
theorem independent_senders_attest_in_either_order :
    liveAfter (both ++ [attest 6 first, attest 7 second]) =
        some [advanced first, advanced second] ∧
      liveAfter (both ++ [attest 7 second, attest 6 first]) =
        some [advanced second, advanced first] ∧
      unitsAfter (both ++ [attest 7 second, attest 6 first]) 1000 0 = some 1 ∧
      unitsAfter (both ++ [attest 7 second, attest 6 first]) 1002 0 = some 1 := by
  decide

/-- A transaction that attests for two checkpoints, with a unit for each. -/
def attestBoth : Tx :=
  { inputs := [{ reference := 6, action := some .attest },
      { reference := 7, action := some .attest }],
    outputs := [locked (advanced first), locked (advanced second), unitTo first,
      unitTo second],
    mint := [.attestation 1000 0, .attestation 1002 0], signers := [7, 9] }

/-- A transaction that attests spends exactly one checkpoint: one that attests
for two is refused, even with a unit for each. So is one that attests for one
checkpoint and refills another. -/
theorem one_transaction_cannot_attest_for_two_checkpoints :
    refused (both ++ [attestBoth]) = true ∧
      refused (both ++
        [{ inputs := [{ reference := 6, action := some .attest },
             { reference := 7, action := some .refill }],
           outputs := [locked (advanced first), locked (refilled second 4), unitTo first],
           mint := [.attestation 1000 0], signers := [1, 7, 9] }]) = true := by
  decide

/-- The key holder cannot start an identity alone by minting the token and
burning it in the same transaction: the ledger refuses a mint field that is not
net, and on a ledger that allowed it the rule still asks for an output that
receives the token. -/
def mintAndBurn : Tx :=
  { inputs := [{ reference := 0 }], outputs := [plain 207], mint := [.checkpoint 1000],
    burn := [.checkpoint 1000], signers := [1] }

theorem the_key_holder_cannot_start_an_identity_alone :
    refused [funding, mintAndBurn] = true ∧
      (run toy { mintIsNet := false } .full .empty [funding, mintAndBurn]).isNone = true := by
  decide

/-- Anyone can place the data of a checkpoint at the protected address without
the token. It is not a checkpoint, and it cannot attest. -/
def lookalike : Tx :=
  { inputs := [{ reference := 3 }],
    outputs := [{ address := 100, ada := 5, data := some first }], signers := [66] }

theorem anyone_can_place_a_lookalike_and_it_cannot_attest :
    liveAfter (start ++ [lookalike]) = some [first] ∧
      refused (start ++ [lookalike,
        { inputs := [{ reference := 7, action := some .attest }],
          outputs := [{ address := 100, ada := 5, data := some (advanced first) }, unitTo first],
          mint := [.attestation 1000 0], signers := [7] }]) = true := by
  decide

/-- One story with all six transitions, both senders, a refill at exhaustion
and a change of owner. -/
def story : List Tx :=
  [ funding, onboard 0 first, onboard 2 second,
    attest 6 first, attest 7 second, attest 8 (advanced first),
    refill 12 (advanced (advanced first)) 4,
    attest 14 (refilled (advanced (advanced first)) 4),
    changeOwner 15 (advanced (refilled (advanced (advanced first)) 4)) 8,
    attest 17 { advanced (refilled (advanced (advanced first)) 4) with owner := 8 },
    close 18 { advanced (advanced (refilled (advanced (advanced first)) 4)) with owner := 8 },
    retire 10 (advanced second) ]

theorem the_story_runs :
    liveAfter story = some [] ∧
      unitsAfter story 1000 0 = some 1 ∧ unitsAfter story 1000 1 = some 1 ∧
      unitsAfter story 1000 2 = some 1 ∧ unitsAfter story 1000 3 = some 1 ∧
      unitsAfter story 1000 4 = some 0 ∧ unitsAfter story 1002 0 = some 1 ∧
      unitsAfter story 1002 1 = some 0 := by
  decide

/-- The state the story reaches is reachable, so every theorem about reachable
histories applies to it. -/
theorem the_story_is_reachable :
    ∀ s, run toy .sound .full .empty story = some s → Reachable toy .sound .full s :=
  fun _ h => a_run_moves_by_accepted_transactions story h

/-- The hypotheses of the theorems hold together: on the story's ledger, with
the toy hash, no position is minted twice, by the theorem and not by running. -/
theorem the_theorems_apply_to_the_story :
    ∀ s, run toy .sound .full .empty story = some s →
      ∀ identity position, s.unitsAt identity position ≤ 1 :=
  fun s h => no_position_is_minted_twice the_sound_ledger_keeps_its_premises
    the_toy_hash_binds (the_story_is_reachable s h)

instance : DecidableEq toy.PublicKey := inferInstanceAs (DecidableEq (Nat × Nat))

instance (S : Setting) [DecidableEq S.PublicKey] (derive : Identity → Nat → S.PublicKey)
    (history : List Context) : Decidable (Provisioned S derive history) :=
  haveI : ∀ ctx : Context, Decidable (S.keyHolder ∈ ctx.tx.signers →
      ∀ o ∈ ctx.tx.outputs, o.address = S.protectedAddress → ∀ c ∈ o.data.toList,
        o.tokens = [.checkpoint c.identity] →
          ∀ position < c.rangeEnd, c.rangeStart ≤ position →
            S.keyAt c position = some (derive c.identity position)) := fun _ => inferInstance
  List.decidableBAll _ history

/-- Every root the key holder signed for in the story commits to the derived
keys: the provisioning premise holds. -/
theorem the_story_is_provisioned :
    (run toy .sound .full .empty story).all
      (fun s => decide (Provisioned toy derive s.history)) = true := by
  decide

/-- With both senders onboarded, both checkpoints are live and the provisioning
premise holds. -/
theorem both_checkpoints_are_live_and_provisioned :
    liveAfter both = some [first, second] ∧
      (run toy .sound .full .empty both).all
        (fun s => decide (Provisioned toy derive s.history)) = true := by
  decide

/-- The theorems about keys apply to that state, with all their premises
together: each live checkpoint has a key at its counter, every position of its
range holds its derived key, and two different pairs of identity and position
hold different keys. -/
theorem the_key_theorems_apply_to_two_live_checkpoints :
    ∀ s, run toy .sound .full .empty both = some s →
      (∀ c, s.Live toy c → c.counter < c.rangeEnd → ∃ key, toy.keyAt c c.counter = some key) ∧
        (∀ c, s.Live toy c → ∀ position, c.rangeStart ≤ position → position < c.rangeEnd →
          toy.keyAt c position = some (derive c.identity position)) ∧
        (∀ c c', s.Live toy c → s.Live toy c' → ∀ position position',
          c.rangeStart ≤ position → position < c.rangeEnd →
          c'.rangeStart ≤ position' → position' < c'.rangeEnd →
          (c.identity ≠ c'.identity ∨ position ≠ position') →
            toy.keyAt c position ≠ toy.keyAt c' position') := by
  intro s hs
  have hreach : Reachable toy .sound .full s := a_run_moves_by_accepted_transactions both hs
  have hprovisioned : Provisioned toy derive s.history := by
    have h := both_checkpoints_are_live_and_provisioned.2
    rw [hs] at h
    exact of_decide_eq_true h
  exact
    ⟨fun c hc hleft =>
        the_next_position_has_a_leaf the_sound_ledger_keeps_its_premises the_toy_hash_binds
          the_toy_roots_open hreach hc hleft,
      fun c hc position hfrom hbelow =>
        every_installed_position_holds_its_derived_key the_sound_ledger_keeps_its_premises
          the_toy_hash_binds hreach hprovisioned hc position hfrom hbelow,
      fun c c' hc hc' position position' hfrom hbelow hfrom' hbelow' hdistinct =>
        distinct_positions_hold_distinct_keys the_sound_ledger_keeps_its_premises
          the_toy_hash_binds hreach hprovisioned the_toy_derivation_separates hc hc' hfrom
          hbelow hfrom' hbelow' hdistinct⟩

/-! ## What a weakened rule lets through -/

/-- The full rule on a sound ledger refuses the story. The weakened setting,
ledger or rule accepts it and reaches a state where `bad` holds. -/
def Refuted (S : Setting) (L : Ledger) (R : Rules) (story : List Tx)
    (bad : State → Bool) : Prop :=
  refused story = true ∧ (run S L R .empty story).any bad = true

instance (S : Setting) (L : Ledger) (R : Rules) (story : List Tx) (bad : State → Bool) :
    Decidable (Refuted S L R story bad) :=
  inferInstanceAs (Decidable (_ ∧ _))

/-- A spend of a genuine checkpoint without the consent that
`every_checkpoint_spend_has_consent` proves. -/
def aSpendLacksConsent (s : State) : Bool :=
  s.history.any fun ctx => ctx.spent.any fun e =>
    match toy.genuine? e.2 with
    | some c =>
      !ctx.tx.signers.contains c.owner &&
        !(ctx.tx.actionOn e.1 == some .retire && ctx.tx.signers.contains toy.keyHolder)
    | none => false

def installedAnywhere (history : List Context) (c : Checkpoint) : Bool :=
  history.any fun ctx => ctx.tx.signers.contains toy.keyHolder &&
    ctx.tx.outputs.any fun o =>
      match toy.genuine? o with
      | some c₀ =>
        c₀.identity == c.identity && c₀.root == c.root && c₀.rangeStart == c.rangeStart &&
          c₀.rangeEnd == c.rangeEnd
      | none => false

/-- A unit minted without spending, to attest, a genuine checkpoint of its
identity and position whose root the key holder installed: what
`every_root_used_by_a_mint_was_installed_by_the_key_holder` excludes. -/
def aMintUsesARootTheKeyHolderNeverInstalled (s : State) : Bool :=
  s.history.any fun ctx => ctx.units.any fun u =>
    !(ctx.spent.any fun e =>
      match toy.genuine? e.2 with
      | some c =>
        c.identity == u.1 && c.counter == u.2 && ctx.tx.actionOn e.1 == some .attest &&
          installedAnywhere s.history c
      | none => false)

def follows? : Action → Checkpoint → Checkpoint → Bool
  | .attest, c, c' => c' == { c with counter := c.counter + 1 }
  | .refill, c, c' =>
    c'.identity == c.identity && c'.owner == c.owner && c'.counter == c.counter &&
      c'.payee == c.payee && c'.rangeStart == c.counter
  | .changeOwner newOwner, c, c' => c' == { c with owner := newOwner }
  | .close, _, _ => false
  | .retire, _, _ => false

/-- A genuine successor whose data is not what the action makes of the spent
data: what `a_successor_follows_its_action` excludes. -/
def aSuccessorDeviates (s : State) : Bool :=
  s.history.any fun ctx => ctx.spent.any fun e =>
    match toy.genuine? e.2 with
    | some c =>
      ctx.tx.outputs.any fun o =>
        match toy.genuine? o with
        | some c' =>
          c'.identity == c.identity && !((ctx.tx.actionOn e.1).any fun a => follows? a c c')
        | none => false
    | none => false

/-- A close or retirement that pays the recorded payee less than the checkpoint
held: what `a_terminal_spend_returns_the_locked_ada` excludes. -/
def aPayeeIsShort (s : State) : Bool :=
  s.history.any fun ctx => ctx.spent.any fun e =>
    match toy.genuine? e.2 with
    | some c =>
      (ctx.tx.actionOn e.1 == some .close || ctx.tx.actionOn e.1 == some .retire) &&
        decide (paidTo c.payee ctx.tx.outputs < e.2.ada)
    | none => false

/-- How many unspent outputs hold a checkpoint token. -/
def holders (s : State) (identity : Identity) : Nat :=
  (s.unspent.filter fun e => e.2.tokens.contains (.checkpoint identity)).length

def aCloseOrRetirementHappened (s : State) : Bool :=
  s.history.any fun ctx => ctx.tx.inputs.any fun i =>
    i.action == some .close || i.action == some .retire

/-- The live checkpoint is gone although nothing closed or retired it: what
`a_live_checkpoint_continues_until_close_or_retirement` excludes. -/
def theLiveCheckpointIsLost (s : State) : Bool :=
  s.live toy == [] && !aCloseOrRetirementHappened s

/-- A genuine successor that holds less ada than the checkpoint it continues:
what `a_continuing_spend_keeps_the_locked_ada` excludes. -/
def aSuccessorHoldsLessAda (s : State) : Bool :=
  s.history.any fun ctx => ctx.spent.any fun e =>
    match toy.genuine? e.2 with
    | some c =>
      ctx.tx.outputs.any fun o =>
        match toy.genuine? o with
        | some c' => c'.identity == c.identity && decide (o.ada < e.2.ada)
        | none => false
    | none => false

/-- A transaction that spends a genuine checkpoint to attest and spends another
genuine checkpoint too: what `a_transaction_that_attests_spends_one_checkpoint`
excludes. -/
def aTransactionAttestsWithTwoCheckpoints (s : State) : Bool :=
  s.history.any fun ctx => ctx.spent.any fun e₁ =>
    (toy.genuine? e₁.2).isSome && ctx.tx.actionOn e₁.1 == some .attest &&
      ctx.spent.any fun e₂ => (toy.genuine? e₂.2).isSome && e₂ != e₁

/-- A minted token that no output of its transaction holds: what
`every_minted_token_reaches_an_output` excludes. -/
def aMintedTokenReachesNoOutput (s : State) : Bool :=
  s.history.any fun ctx => ctx.tx.mint.any fun a =>
    !(ctx.tx.outputs.any fun o => o.tokens.contains a)

/-- The checks above find nothing wrong in the honest story, so a refutation
that satisfies one of them shows a real difference. -/
theorem the_story_breaks_nothing :
    (run toy .sound .full .empty story).all (fun s =>
      !aSpendLacksConsent s && !aMintUsesARootTheKeyHolderNeverInstalled s &&
        !aSuccessorDeviates s && !aPayeeIsShort s && !aSuccessorHoldsLessAda s &&
        !aTransactionAttestsWithTwoCheckpoints s && !aMintedTokenReachesNoOutput s) = true := by
  decide

/-! ## Identity, consent at onboarding, and the key holder's roots -/

/-- A record a stranger writes: the first sender's identity, the stranger's own
key and a root the key holder never installed. -/
def strangers : Checkpoint :=
  { identity := 1000, owner := 66, root := 424200, rangeStart := 0, rangeEnd := 2,
    counter := 0, payee := 266 }

/-- Accept matching data without the token, and a stranger installs the root. -/
theorem data_without_the_token_lets_a_stranger_install_a_root :
    Refuted toy .sound (.without (.recognition .holdsOneNamedUnit))
      [ funding,
        { inputs := [{ reference := 3 }],
          outputs := [{ address := 100, ada := 5, data := some strangers }], signers := [66] },
        { inputs := [{ reference := 6, action := some .attest }],
          outputs := [{ address := 100, ada := 5, data := some (advanced strangers) },
            unitTo strangers],
          mint := [.attestation 1000 0], signers := [66] } ]
      aMintUsesARootTheKeyHolderNeverInstalled := by
  decide

/-- The stranger's record under a token of the right name from another policy. -/
def disguised (c : Checkpoint) : Output :=
  { address := 100, ada := 5, tokens := [.other 5 1000], data := some c }

/-- Accept a token of the right name from another policy, and a stranger
installs the root. -/
theorem a_token_of_another_policy_lets_a_stranger_install_a_root :
    Refuted toy .sound (.without (.recognition .unitIsUnderTheCheckpointPolicy))
      [ funding,
        { inputs := [{ reference := 3 }],
          outputs := [disguised strangers],
          mint := [.other 5 1000], signers := [66] },
        { inputs := [{ reference := 6, action := some .attest }],
          outputs := [disguised (advanced strangers), unitTo strangers],
          mint := [.attestation 1000 0], signers := [66] } ]
      aMintUsesARootTheKeyHolderNeverInstalled := by
  decide

/-- The story that starts the first identity, uses position zero, closes, then
mints the same token again from another output and uses position zero again. -/
def startTwice : List Tx :=
  start ++ [attest 6 first, close 7 (advanced first), onboard 1 first, attest 10 first]

def startedTwiceAndPositionZeroReused (s : State) : Bool :=
  s.minted.count (.checkpoint 1000) == 2 && s.unitsAt 1000 0 == 2

/-- Without binding the token's name to a consumed reference, onboarding reuses
a closed identity. -/
theorem without_the_named_reference_a_closed_identity_starts_again :
    Refuted toy .sound (.without (.onboarding .consumesTheNamedReference)) startTwice
      startedTwiceAndPositionZeroReused := by
  decide

/-- Weakened premise: a hash that maps two output references to one identity.
The full rule then lets a closed identity start again. -/
theorem a_hash_that_does_not_bind_lets_a_closed_identity_start_again :
    Refuted { toy with identityOf := fun _ => 1000 } .sound .full startTwice
      startedTwiceAndPositionZeroReused := by
  decide

/-- Weakened ledger premise: output references that are not unique. The same
reference is consumed by two onboardings. -/
theorem references_that_are_not_unique_let_an_identity_start_twice :
    Refuted toy { referencesAreUnique := false } .full
      [funding, onboard 0 first, close 0 first, onboard 0 first]
      (fun s => s.minted.count (.checkpoint 1000) == 2) := by
  decide

/-- Omit the key holder's onboarding signature, and the key holder never
agreed to the checkpoint or its root. -/
theorem onboarding_without_the_key_holders_signature :
    Refuted toy .sound (.without (.onboarding .keyHolderSigns))
      [funding, { onboard 0 first with signers := [7] }]
      (fun s => s.live toy == [first] && s.history.any fun ctx =>
        ctx.tx.mint.contains (.checkpoint 1000) && !ctx.tx.signers.contains 1) := by
  decide

/-- Omit the sender's onboarding signature, and the recorded owner never
agreed. -/
theorem onboarding_without_the_senders_signature :
    Refuted toy .sound (.without (.onboarding .senderSigns))
      [funding, { onboard 0 first with signers := [1] }]
      (fun s => s.live toy == [first] && s.history.any fun ctx =>
        ctx.tx.mint.contains (.checkpoint 1000) && !ctx.tx.signers.contains 7) := by
  decide

/-- Let onboarding send the token to another address, and its holder locks it
later under a root of their own. -/
theorem a_token_that_is_not_locked_at_onboarding_returns_under_any_root :
    Refuted toy .sound (.without (.onboarding .locksItAtTheProtectedAddress))
      [ funding,
        { onboard 0 first with outputs := [{ locked first with address := 207 }] },
        { inputs := [{ reference := 6 }], outputs := [locked { first with root := 424200 }],
          signers := [7] },
        attest 7 { first with root := 424200 } ]
      aMintUsesARootTheKeyHolderNeverInstalled := by
  decide

/-- Let onboarding lock the token next to another token, and the output that
holds it is no checkpoint: it is never recognised. -/
theorem a_token_locked_with_another_token_is_no_checkpoint :
    Refuted toy .sound (.without (.onboarding .locksItAlone))
      [ funding,
        { onboard 0 first with
          outputs := [{ locked first with tokens := [.checkpoint 1000, .other 5 5] }],
          mint := [.checkpoint 1000, .other 5 5] } ]
      (fun s => holders s 1000 == 1 && s.live toy == []) := by
  decide

/-- Let onboarding lock the token under data that names another identity, and
the output that holds it is no checkpoint. -/
theorem a_token_locked_under_another_name_is_no_checkpoint :
    Refuted toy .sound (.without (.onboarding .namesItInItsData))
      [ funding,
        { onboard 0 first with
          outputs := [{ locked first with data := some { first with identity := 4242 } }] } ]
      (fun s => holders s 1000 == 1 && s.live toy == []) := by
  decide

/-- The ledger already makes onboarding create its checkpoint: a token that is
minted, conserved and not burned in the same transaction is in an output. On a
ledger whose mint field is not net the rule has to ask for it. Without that
obligation the key holder starts and ends an identity alone, with no sender and
no checkpoint. With it the same ledger refuses the transaction. -/
theorem an_onboarding_that_creates_no_checkpoint_needs_no_sender :
    (run toy { mintIsNet := false } .full .empty [funding, mintAndBurn]).isNone = true ∧
      (run toy { mintIsNet := false } (.without (.onboarding .createsTheCheckpoint)) .empty
        [funding, mintAndBurn]).any
        (fun s => s.minted.count (.checkpoint 1000) == 1 && holders s 1000 == 0 &&
          !(s.history.any fun ctx => ctx.tx.signers.contains 7)) = true := by
  decide

/-- Weakened ledger premise: a mint field that is not net. An attestation mints
its unit and burns it in the same transaction: the history counts a unit that
no output ever held and that the chain does not show as minted. -/
theorem a_mint_field_that_is_not_net_records_a_unit_nobody_holds :
    Refuted toy { mintIsNet := false } .full
      (start ++
        [{ attest 6 first with
           outputs := [locked (advanced first)], burn := [.attestation 1000 0] }])
      (fun s => aMintedTokenReachesNoOutput s && s.unitsAt 1000 0 == 1) := by
  decide

/-- Omit the key holder's refill signature, and the sender installs a root a
later mint uses. -/
theorem a_refill_without_the_key_holders_signature :
    Refuted toy .sound (.without (.refill .keyHolderSigns))
      (start ++
        [ { inputs := [{ reference := 6, action := some .refill }],
            outputs := [locked { first with root := 424200, rangeEnd := 3 }], signers := [7] },
          attest 7 { first with root := 424200, rangeEnd := 3 } ])
      aMintUsesARootTheKeyHolderNeverInstalled := by
  decide

/-- Let an attestation replace the root, and the next mint uses it. -/
theorem an_attestation_that_replaces_the_root :
    Refuted toy .sound (.without (.attestation .keepsTheRoot))
      (start ++
        [ { attest 6 first with
            outputs := [locked { advanced first with root := 424200 }, unitTo first] },
          attest 7 { advanced first with root := 424200 } ])
      aMintUsesARootTheKeyHolderNeverInstalled := by
  decide

/-- Let a change of owner replace the root, and the next mint uses it. -/
theorem a_change_of_owner_that_replaces_the_root :
    Refuted toy .sound (.without (.transfer .keepsTheRoot))
      (start ++
        [ { changeOwner 6 first 8 with
            outputs := [locked { first with owner := 8, root := 424200 }] },
          attest 7 { first with owner := 8, root := 424200 } ])
      aMintUsesARootTheKeyHolderNeverInstalled := by
  decide

/-! ## One token, one live checkpoint -/

/-- Let onboarding mint two units, and the checkpoint forks. -/
theorem onboarding_that_mints_two_units_forks_the_checkpoint :
    Refuted toy .sound (.without (.onboarding .mintsOneUnit))
      [ funding,
        { inputs := [{ reference := 0 }], outputs := [locked first, locked first],
          mint := [.checkpoint 1000, .checkpoint 1000], signers := [1, 7] } ]
      (fun s => holders s 1000 == 2 && s.live toy == [first, first]) := by
  decide

/-- Weakened ledger premise: tokens are not conserved. A stranger's
transaction copies the token, and the checkpoint forks. -/
theorem a_ledger_that_copies_a_token_forks_the_checkpoint :
    Refuted toy { tokensAreConserved := false } .full
      (start ++ [{ inputs := [{ reference := 3 }], outputs := [locked first], signers := [66] }])
      (fun s => holders s 1000 == 2 && s.live toy == [first, first]) := by
  decide

/-- Weakened ledger premise: a token minted without its policy. A stranger
mints a second checkpoint token under a record of their own. -/
theorem a_token_minted_without_its_policy_forks_the_checkpoint :
    Refuted toy { mintingRunsThePolicy := false } .full
      (start ++
        [{ inputs := [{ reference := 3 }], outputs := [locked strangers],
           mint := [.checkpoint 1000], signers := [66] }])
      (fun s => holders s 1000 == 2 && s.live toy == [first, strangers]) := by
  decide

/-- Let a continuing spend leave no successor, and the live checkpoint is lost. -/
theorem a_missing_successor_loses_the_checkpoint :
    Refuted toy .sound (.without (.successor .isPresent))
      (start ++
        [{ inputs := [{ reference := 6, action := some .attest }], outputs := [unitTo first],
           mint := [.attestation 1000 0], burn := [.checkpoint 1000], signers := [7] }])
      theLiveCheckpointIsLost := by
  decide

/-- Let the successor's data name another identity than its token, and the
live checkpoint is lost. -/
theorem a_renamed_successor_loses_the_checkpoint :
    Refuted toy .sound (.without (.successor .keepsTheIdentity))
      (start ++
        [{ attest 6 first with
           outputs := [{ locked (advanced first) with
             data := some { advanced first with identity := 4242 } }, unitTo first] }])
      theLiveCheckpointIsLost := by
  decide

/-- Let the successor go to another address, and the live checkpoint is lost. -/
theorem a_redirected_successor_loses_the_checkpoint :
    Refuted toy .sound (.without (.successor .staysAtTheProtectedAddress))
      (start ++
        [{ attest 6 first with
           outputs := [{ locked (advanced first) with address := 207 }, unitTo first] }])
      theLiveCheckpointIsLost := by
  decide

/-- Let the successor hold other tokens next to its own, and it is no longer
the single unit a checkpoint is recognised by. -/
theorem a_successor_with_other_tokens_loses_the_checkpoint :
    Refuted toy .sound (.without (.successor .keepsTheToken))
      (start ++
        [{ attest 6 first with
           outputs := [{ locked (advanced first) with
             tokens := [.checkpoint 1000, .other 5 5] }, unitTo first],
           mint := [.attestation 1000 0, .other 5 5] }])
      theLiveCheckpointIsLost := by
  decide

/-- Let a close release the token, and it returns: position zero is used again. -/
theorem a_close_that_releases_the_token_lets_it_return :
    Refuted toy .sound (.without (.close .burnsTheToken))
      (start ++
        [ attest 6 first,
          { inputs := [{ reference := 7, action := some .close }],
            outputs := [{ address := 207, ada := 20, tokens := [.checkpoint 1000] }],
            signers := [7] },
          { inputs := [{ reference := 9 }], outputs := [locked first], signers := [7] },
          attest 10 first ])
      (fun s => aCloseOrRetirementHappened s && s.unitsAt 1000 0 == 2) := by
  decide

/-- Let a retirement release the token, and it returns: position zero is used
again. -/
theorem a_retirement_that_releases_the_token_lets_it_return :
    Refuted toy .sound (.without (.retirement .burnsTheToken))
      (start ++
        [ attest 6 first,
          { inputs := [{ reference := 7, action := some .retire }],
            outputs := [{ address := 207, ada := 20 },
              { address := 201, tokens := [.checkpoint 1000] }],
            signers := [1] },
          { inputs := [{ reference := 10 }], outputs := [locked first], signers := [1] },
          attest 11 first ])
      (fun s => aCloseOrRetirementHappened s && s.unitsAt 1000 0 == 2) := by
  decide

/-! ## Consent, the owner and the locked ada -/

/-- Let the validator pass a protected output that comes with no action, and it
judges nothing: a stranger takes the output and the token. -/
theorem a_protected_spend_without_an_action :
    Refuted toy .sound (.without (.recognition .carriesDataAndAnAction))
      (start ++
        [{ inputs := [{ reference := 6 }],
           outputs := [{ address := 266, ada := 20, tokens := [.checkpoint 1000] }],
           signers := [66] }])
      aSpendLacksConsent := by
  decide

/-- Omit the sender's signature on an attestation, and a stranger uses the
position. -/
theorem an_attestation_without_the_senders_signature :
    Refuted toy .sound (.without (.attestation .senderSigns))
      (start ++ [{ attest 6 first with signers := [66] }]) aSpendLacksConsent := by
  decide

/-- Omit the sender's signature on a refill, and the key holder replaces the
sender's keys alone. -/
theorem a_refill_without_the_senders_signature :
    Refuted toy .sound (.without (.refill .senderSigns))
      (start ++ [{ refill 6 first 4 with signers := [1] }]) aSpendLacksConsent := by
  decide

/-- Omit the sender's signature on a close, and a stranger ends the checkpoint. -/
theorem a_close_without_the_senders_signature :
    Refuted toy .sound (.without (.close .senderSigns))
      (start ++ [{ close 6 first with signers := [66] }]) aSpendLacksConsent := by
  decide

/-- Omit the sender's signature on a change of owner, and a stranger takes the
checkpoint. -/
theorem a_change_of_owner_without_the_senders_signature :
    Refuted toy .sound (.without (.transfer .senderSigns))
      (start ++ [{ changeOwner 6 first 66 with signers := [66] }]) aSpendLacksConsent := by
  decide

/-- Omit the key holder's signature on a retirement, and a stranger revokes the
sender. -/
theorem a_retirement_without_the_key_holders_signature :
    Refuted toy .sound (.without (.retirement .keyHolderSigns))
      (start ++ [{ retire 6 first with signers := [66] }]) aSpendLacksConsent := by
  decide

/-- Weakened ledger premise: spending the protected output does not run the
validator. A stranger takes the output and the token. -/
theorem a_spend_that_bypasses_the_validator :
    Refuted toy { spendingRunsTheValidator := false } .full
      (start ++
        [{ inputs := [{ reference := 6 }],
           outputs := [{ address := 266, ada := 20, tokens := [.checkpoint 1000] }],
           signers := [66] }])
      aSpendLacksConsent := by
  decide

/-- Let an attestation change the owner, and the substituted key attests next
without the sender. -/
theorem an_attestation_that_changes_the_owner :
    Refuted toy .sound (.without (.attestation .keepsTheOwner))
      (start ++
        [ { attest 6 first with
            outputs := [locked { advanced first with owner := 66 }, unitTo first] },
          attest 7 { advanced first with owner := 66 } ])
      (fun s => aSuccessorDeviates s && s.unitsAt 1000 1 == 1) := by
  decide

/-- Let a refill change the owner, and the substituted key attests next
without the sender. -/
theorem a_refill_that_changes_the_owner :
    Refuted toy .sound (.without (.refill .keepsTheOwner))
      (start ++
        [ { refill 6 first 4 with outputs := [locked { refilled first 4 with owner := 66 }] },
          attest 7 { refilled first 4 with owner := 66 } ])
      (fun s => aSuccessorDeviates s && s.unitsAt 1000 0 == 1) := by
  decide

/-- Let a change of owner leave the former key in place, and the former owner
spends after the change. -/
theorem the_former_owner_spends_after_a_change_of_owner :
    Refuted toy .sound (.without (.transfer .installsTheNewKey))
      (start ++ [{ changeOwner 6 first 8 with outputs := [locked first] }, attest 7 first])
      (fun s => aSuccessorDeviates s && s.unitsAt 1000 0 == 1) := by
  decide

/-- Let a close pay someone else, and the recorded payee loses the locked ada. -/
theorem a_close_that_pays_someone_else :
    Refuted toy .sound (.without (.close .paysThePayee))
      (start ++ [{ close 6 first with outputs := [{ address := 266, ada := 20 }] }])
      aPayeeIsShort := by
  decide

/-- Let a retirement pay someone else, and the recorded payee loses the locked
ada. -/
theorem a_retirement_that_pays_someone_else :
    Refuted toy .sound (.without (.retirement .paysThePayee))
      (start ++ [{ retire 6 first with outputs := [{ address := 201, ada := 20 }] }])
      aPayeeIsShort := by
  decide

/-- Let a continuing spend change the payee, and the close pays the new one:
the payee recorded at onboarding receives nothing. -/
theorem a_successor_that_changes_the_payee :
    Refuted toy .sound (.without (.successor .keepsThePayee))
      (start ++
        [ { attest 6 first with
            outputs := [locked { advanced first with payee := 266 }, unitTo first] },
          close 7 { advanced first with payee := 266 } ])
      (fun s => aSuccessorDeviates s &&
        (s.unspent.filter fun e => e.2.address == 207 && e.2.ada == 20) == []) := by
  decide

/-- Let a continuing spend take ada out of the checkpoint, and the close has
nothing left to return: the payee receives no ada. -/
theorem a_successor_that_holds_less_ada :
    Refuted toy .sound (.without (.successor .keepsTheLockedAda))
      (start ++
        [ { attest 6 first with
            outputs := [{ locked (advanced first) with ada := 0 }, unitTo first] },
          { close 7 (advanced first) with outputs := [{ address := 207, ada := 0 }] } ])
      (fun s => aSuccessorHoldsLessAda s &&
        (s.unspent.filter fun e => e.2.address == 207 && e.2.ada == 20) == []) := by
  decide

/-! ## Positions and the counter -/

/-- An unchanged counter permits reuse: position zero is minted twice. -/
theorem an_unchanged_counter_permits_reuse :
    Refuted toy .sound (.without (.attestation .counterMovesForward))
      (start ++
        [{ attest 6 first with outputs := [locked first, unitTo first] }, attest 7 first])
      (fun s => s.unitsAt 1000 0 == 2) := by
  decide

/-- A rewound counter permits reuse: position zero is minted twice. -/
theorem a_rewound_counter_permits_reuse :
    Refuted toy .sound (.without (.attestation .counterMovesForward))
      (start ++
        [ attest 6 first,
          { attest 7 (advanced first) with outputs := [locked first, unitTo (advanced first)] },
          attest 9 first ])
      (fun s => s.unitsAt 1000 0 == 2) := by
  decide

/-- A skipped counter leaves a gap: the counter is two and position one has no
unit. -/
theorem a_skipped_counter_leaves_a_gap :
    Refuted toy .sound (.without (.attestation .counterMovesByOne))
      (start ++
        [{ attest 6 first with outputs := [locked (advanced (advanced first)), unitTo first] }])
      (fun s => s.live toy == [advanced (advanced first)] && s.unitsAt 1000 1 == 0) := by
  decide

/-- A first record whose counter and range start at one. -/
def startedLate : Checkpoint :=
  { first with counter := 1, rangeStart := 1, rangeEnd := 3, root := 100001 }

/-- A nonzero initial counter invents history: the counter is one and position
zero has no unit. -/
theorem a_nonzero_initial_counter_invents_history :
    Refuted toy .sound (.without (.onboarding .counterStartsAtZero))
      [funding, onboard 0 startedLate]
      (fun s => (s.live toy).map (·.counter) == [1] && s.unitsAt 1000 0 == 0) := by
  decide

/-- Let a change of owner reset the counter, and a later mint repeats position
zero. -/
theorem a_change_of_owner_that_resets_the_counter :
    Refuted toy .sound (.without (.transfer .keepsTheCounter))
      (start ++
        [ attest 6 first,
          { changeOwner 7 (advanced first) 8 with outputs := [locked { first with owner := 8 }] },
          attest 9 { first with owner := 8 } ])
      (fun s => s.unitsAt 1000 0 == 2) := by
  decide

/-- Let a refill rewind the counter, and a later mint repeats position zero. -/
theorem a_refill_that_rewinds_the_counter :
    Refuted toy .sound (.without (.refill .keepsTheCounter))
      (start ++
        [ attest 6 first,
          { refill 7 (advanced first) 4 with
            outputs := [locked { refilled (advanced first) 4 with counter := 0 }] },
          attest 9 { refilled (advanced first) 4 with counter := 0 } ])
      (fun s => s.unitsAt 1000 0 == 2) := by
  decide

/-- A weakened match that lets units and attesting spends cover each other
without counting. -/
def coverWithoutCounting (S : Setting) (ctx : Context) : Bool :=
  decide ((∀ u ∈ ctx.units, u ∈ ctx.attested S) ∧ (∀ a ∈ ctx.attested S, a ∈ ctx.units) ∧
    ctx.attestsWithOneCheckpoint S)

/-- A second unit counts the position twice. -/
theorem a_second_unit_counts_the_position_twice :
    Refuted toy .sound (.replacing .unitsMatchAttestingSpends coverWithoutCounting)
      (start ++
        [{ attest 6 first with
           outputs := [locked (advanced first), unitTo first, unitTo first],
           mint := [.attestation 1000 0, .attestation 1000 0] }])
      (fun s => s.unitsAt 1000 0 == 2) := by
  decide

/-- A weakened match that credits a unit to any spent checkpoint, whatever its
action, while every attesting spend still mints its own unit. -/
def creditAnyAction (S : Setting) (ctx : Context) : Bool :=
  decide ((∀ u ∈ ctx.units,
      u ∈ (ctx.spends S).map (fun sp => (sp.data.identity, sp.data.counter))) ∧
    (∀ a ∈ ctx.attested S, ctx.units.count a = 1) ∧ ctx.attestsWithOneCheckpoint S)

/-- Let a refill also mint, and it inserts a unit without consuming a
position: the counter is zero and position zero has a unit. -/
theorem a_refill_that_also_mints :
    Refuted toy .sound (.replacing .unitsMatchAttestingSpends creditAnyAction)
      (start ++
        [{ refill 6 first 4 with
           outputs := [locked (refilled first 4), unitTo first],
           mint := [.attestation 1000 0] }])
      (fun s => s.live toy == [refilled first 4] && s.unitsAt 1000 0 == 1) := by
  decide

/-- Let a change of owner also mint, and it inserts a unit without consuming a
position. -/
theorem a_change_of_owner_that_also_mints :
    Refuted toy .sound (.replacing .unitsMatchAttestingSpends creditAnyAction)
      (start ++
        [{ changeOwner 6 first 8 with
           outputs := [locked { first with owner := 8 }, unitTo first],
           mint := [.attestation 1000 0] }])
      (fun s => s.live toy == [{ first with owner := 8 }] && s.unitsAt 1000 0 == 1) := by
  decide

/-- A weakened match that also credits a genuine checkpoint among the
reference inputs. -/
def creditReferenceInputs (S : Setting) (ctx : Context) : Bool :=
  decide (ctx.attestsWithOneCheckpoint S ∧ Balanced ctx.units
    (ctx.attested S ++ ctx.referenced.filterMap
      (fun e => (S.genuine? e.2).map (fun c => (c.identity, c.counter)))))

/-- A stranger's mint that only reads the checkpoint. -/
def mintByReading (reference : Nat) : Tx :=
  { inputs := [{ reference := reference }], references := [6],
    outputs := [{ address := 266, tokens := [.attestation 1000 0] }],
    mint := [.attestation 1000 0], signers := [66] }

/-- Crediting a reference input leaves the position reusable: a reference
input stays unspent, so position zero is minted twice while the counter is
zero, and without the sender. -/
theorem crediting_a_reference_input_leaves_the_position_reusable :
    Refuted toy .sound (.replacing .unitsMatchAttestingSpends creditReferenceInputs)
      (start ++ [mintByReading 3, mintByReading 4])
      (fun s => s.live toy == [first] && s.unitsAt 1000 0 == 2) := by
  decide

/-- Weakened ledger premise: a script is shown another transaction's spends.
A later transaction mints position zero again on the strength of the first. -/
theorem crediting_another_transactions_spend_leaves_the_position_reusable :
    Refuted toy { scriptsSeeTheirOwnTransaction := false } .full
      (start ++
        [ attest 6 first,
          { inputs := [{ reference := 3 }],
            outputs := [{ address := 266, tokens := [.attestation 1000 0] }],
            mint := [.attestation 1000 0], signers := [66] } ])
      (fun s => s.unitsAt 1000 0 == 2) := by
  decide

/-- Weakened ledger premise: an output can be spent twice. The spent
checkpoint attests position zero again. -/
theorem spending_an_output_twice_leaves_the_position_reusable :
    Refuted toy { outputsAreSpentOnce := false } .full
      (start ++ [attest 6 first, attest 6 first])
      (fun s => s.unitsAt 1000 0 == 2) := by
  decide

/-! ## Each advance and its own mint, and independent senders -/

/-- A weakened match in which every unit is some attesting spend's, and an
attesting spend only asks that some unit is minted. -/
def anyUnitWillDo (S : Setting) (ctx : Context) : Bool :=
  decide ((∀ u ∈ ctx.units, u ∈ ctx.attested S) ∧ (ctx.attested S ≠ [] → ctx.units ≠ []))

/-- Both checkpoints advance on one unit. -/
def attestBothOnOneUnit : Tx :=
  { inputs := [{ reference := 6, action := some .attest },
      { reference := 7, action := some .attest }],
    outputs := [locked (advanced first), locked (advanced second), unitTo first],
    mint := [.attestation 1000 0], signers := [7, 9] }

/-- Let one mint satisfy two spent checkpoints, and the second loses its
position with no mint: its counter is one and its position zero has no unit.
The full rule refuses the same transaction. -/
theorem one_mint_for_two_checkpoints_costs_the_second_its_position :
    Refuted toy .sound (.replacing .unitsMatchAttestingSpends anyUnitWillDo)
      (both ++ [attestBothOnOneUnit])
      (fun s => s.live toy == [advanced first, advanced second] && s.unitsAt 1002 0 == 0) := by
  decide

/-- A weakened match that still counts units against attesting spends but lets
a transaction attest for more than one checkpoint. -/
def matchWithoutTheLimit (S : Setting) (ctx : Context) : Bool :=
  decide (Balanced ctx.units (ctx.attested S))

/-- Let a transaction attest for two checkpoints, and it does: each gets its
unit, in one transaction. The full rule refuses it. -/
theorem without_the_limit_one_transaction_attests_for_two_checkpoints :
    Refuted toy .sound (.replacing .unitsMatchAttestingSpends matchWithoutTheLimit)
      (both ++ [attestBoth])
      (fun s => aTransactionAttestsWithTwoCheckpoints s &&
        s.live toy == [advanced first, advanced second]) := by
  decide

/-- Weakened ledger premise: a reference input is consumed. A stranger who only
reads the first sender's checkpoint destroys it. On a sound ledger the same
transaction leaves it live. -/
theorem a_reference_input_that_is_consumed_destroys_the_checkpoint :
    liveAfter (start ++
        [{ inputs := [{ reference := 3 }], references := [6], outputs := [plain 266],
           signers := [66] }]) = some [first] ∧
      (run toy { referenceInputsStayUnspent := false } .full .empty
        (start ++
          [{ inputs := [{ reference := 3 }], references := [6], outputs := [plain 266],
             signers := [66] }])).map (fun s => (s.live toy, holders s 1000)) =
        some ([], 0) := by
  decide

/-! ## Keys by position -/

/-- Let an attestation shift the range, and the next position selects another
leaf: position one now selects the key of position zero. -/
theorem an_attestation_that_shifts_the_range :
    Refuted toy .sound (.without (.attestation .keepsTheRange))
      (start ++
        [{ attest 6 first with
           outputs := [locked { advanced first with rangeStart := 1, rangeEnd := 3 },
             unitTo first] }])
      (fun s => (s.live toy).map (fun c => (c.counter, toy.keyAt c c.counter)) ==
        [(1, some (derive 1000 0))]) := by
  decide

/-- Let a change of owner shift the range, and the next position has no leaf. -/
theorem a_change_of_owner_that_shifts_the_range :
    Refuted toy .sound (.without (.transfer .keepsTheRange))
      (start ++
        [{ changeOwner 6 first 8 with
           outputs := [locked { first with owner := 8, rangeStart := 2, rangeEnd := 4 }] }])
      (fun s => (s.live toy).map (fun c => (c.counter, toy.keyAt c c.counter)) ==
        [(0, none)]) := by
  decide

/-- Start a refill beyond the counter, and the next position has no leaf. -/
theorem a_refill_that_starts_beyond_the_counter :
    Refuted toy .sound (.without (.refill .startsAtTheCounter))
      (start ++
        [{ refill 6 first 4 with
           outputs := [locked { first with root := 100001, rangeStart := 1, rangeEnd := 4 }] }])
      (fun s => (s.live toy).map (fun c => (c.counter, toy.keyAt c c.counter)) ==
        [(0, none)]) := by
  decide

/-- Start the first range beyond the counter, and the first position has no
leaf. -/
theorem an_onboarding_range_that_starts_beyond_the_counter :
    Refuted toy .sound (.without (.onboarding .rangeStartsAtTheCounter))
      [funding, onboard 0 { first with root := 100001, rangeStart := 1, rangeEnd := 3 }]
      (fun s => (s.live toy).map (fun c => (c.counter, toy.keyAt c c.counter)) ==
        [(0, none)]) := by
  decide

/-- Accept an oversized range, and it advertises a position with no leaf:
position five is inside the range and selects nothing. -/
theorem an_oversized_range_advertises_a_position_with_no_leaf :
    Refuted toy .sound (.without (.installation .rangeFitsTheTree))
      [funding, onboard 0 { first with rangeEnd := 6 }]
      (fun s => (s.live toy).map (fun c => (decide (5 < c.rangeEnd), toy.keyAt c 5)) ==
        [(true, none)]) := by
  decide

/-- Accept an empty refill, and it delivers no usable key. -/
theorem an_empty_refill_delivers_no_key :
    Refuted toy .sound (.without (.installation .rangeIsNotEmpty))
      (start ++
        [attest 6 first, attest 7 (advanced first), refill 9 (advanced (advanced first)) 2])
      (fun s => (s.live toy).map (fun c => (c.counter, c.rangeEnd, toy.keyAt c c.counter)) ==
        [(2, 2, none)]) := by
  decide

/-- Accept a root outside the commitment domain, and even the first position
has no path. -/
theorem a_root_outside_the_commitment_domain_opens_nowhere :
    Refuted toy .sound (.without (.installation .rootIsInTheDomain))
      [funding, onboard 0 { first with root := 7 }]
      (fun s => (s.live toy).map (fun c => (c.counter, toy.keyAt c c.counter)) ==
        [(0, none)]) := by
  decide

/-! ## The premises about keys

The rules never look at a leaf, so the full rule on a sound ledger accepts
these stories. What fails is a premise, and with it the conclusion of the theorem
that assumes it. -/

/-- A commitment scheme whose roots open nowhere. -/
abbrev hollow : Setting := { toy with leaf := fun _ _ => none }

/-- Weakened premise: a root that does not open. The checkpoint is live, a
position is left, and the position selects no key. -/
theorem a_root_that_does_not_open_leaves_the_next_position_without_a_key :
    ¬ hollow.RootsOpen ∧
      (run hollow .sound .full .empty start).map
        (fun s => (s.live hollow).map
          fun c => (decide (c.counter < c.rangeEnd), (hollow.keyAt c c.counter).isNone)) =
        some [(true, true)] := by
  refine ⟨fun h => ?_, by decide⟩
  have hsome := h 100000 0 (by decide) (by decide)
  exact absurd hsome (by decide)

/-- A first record under a root that commits to keys of another identity. -/
def misprovisioned : Checkpoint := { first with root := 424200 }

/-- Weakened premise: a root the key holder signs for that does not hold the
derived keys. Position zero holds a key that is not the one derived for it. -/
theorem a_root_with_other_keys_gives_a_position_another_key :
    (run toy .sound .full .empty [funding, onboard 0 misprovisioned]).map
        (fun s => (decide (Provisioned toy derive s.history),
          (s.live toy).map fun c => (toy.keyAt c 0, derive c.identity 0))) =
      some (false, [(some (4242, 0), (1000, 0))]) := by
  decide

/-- A commitment scheme and a derivation that forget the identity. -/
abbrev shared : Setting :=
  { toy with
    leaf := fun root offset =>
      if 100000 ≤ root ∧ offset < 4 then some (0, root % 100 + offset) else none }

def sharedDerive (_identity : Identity) (position : Nat) : Nat × Nat := (0, position)

instance : DecidableEq shared.PublicKey := inferInstanceAs (DecidableEq (Nat × Nat))

/-- Weakened premise: a derivation that gives two identities the same key. The
roots hold the derived keys, and the two senders' first positions hold one key. -/
theorem a_derivation_that_does_not_separate_gives_two_senders_one_key :
    ¬ Separates sharedDerive ∧
      (run shared .sound .full .empty both).map
        (fun s => (decide (Provisioned shared sharedDerive s.history),
          (s.live shared).map fun c => shared.keyAt c 0)) =
        some (true, [some (0, 0), some (0, 0)]) := by
  refine ⟨fun h => ?_, by decide⟩
  exact absurd (h 0 0 1 0 rfl).1 (by decide)

end VerifiableEncryption.Checkpoints.Toy
