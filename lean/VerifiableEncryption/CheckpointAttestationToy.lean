import VerifiableEncryption.CheckpointDecryption
import VerifiableEncryption.CheckpointToy
import VerifiableEncryption.Toy

/-!
# Attestation through a checkpoint: a toy instance, the worked example and the refutations

The instance puts the primitives of `Toy.lean` (whole numbers) on the setting of
`CheckpointToy.lean` (a protected address, a key holder, two senders and a
commitment scheme on small numbers). It is not secure: the "curve" is
multiplication, the proof shows the witness, and nothing is hashed or signed.

The first half shows that every premise of `CheckpointDecryption.lean` holds in
the instance, runs the worked example (consecutive mints, the last leaf of a
range, a refused mint at exhaustion, a refill at a nonzero counter, a later mint
and an independent sender), states every mint of it as a theorem, and applies
the theorems to it with all their hypotheses together. `CheckpointMints.lean`
prints the same mints.

The second half is the refutations. Each one weakens one check of the
attestation policy, one rule of the checkpoint scripts, one ledger premise, one
part of the relation or of the name, or one premise, keeps the rest, and
exhibits a story in which a theorem fails. Secrets and plaintext hashes are
distinguishable, so a decryption that fails is seen: the derived secret returns
a plaintext with another hash.

Every run and every refutation is checked by the kernel through `decide`.
-/

namespace VerifiableEncryption.Checkpoints.Toy

open VerifiableEncryption VerifiableEncryption.Checkpoints

/-! ## The instance -/

/-- The primitives of `Toy.lean`: scalars, points and field elements are whole
numbers, the generator is one and a public key is its own secret. -/
abbrev numbers : Crypto := VerifiableEncryption.Toy.toy

/-- The secret the key holder derives for a checkpoint identity and a position. -/
def secret (identity : Identity) (position : Nat) : Nat := 2 ^ position * (2 * identity + 1)

/-- The point of a one-time public key. The tree of the toy setting holds a key
as the pair of the checkpoint identity and the position it was derived for. -/
def point (key : Nat × Nat) : Nat := secret key.1 key.2

/-- The toy membership path of an offset: the points at the other offsets under
the root. -/
def beside (leaf : Root → Nat → Option (Nat × Nat)) (capacity : Nat) (root : Root)
    (offset : Nat) : List Nat :=
  ((List.range capacity).filter (· != offset)).filterMap (fun o => (leaf root o).map point)

/-- A path opens a root at an offset to a key when the root holds that key
there and the path lists the points beside it. -/
def opensHonestly (leaf : Root → Nat → Option (Nat × Nat)) (capacity : Nat) (root : Root)
    (offset : Nat) (path : List Nat) (key : Nat × Nat) : Bool :=
  leaf root offset == some key && path == beside leaf capacity root offset

/-- The toy proof: the witness and the body, in the clear. The last three fields
are read only by a weakened relation, which lets the prover choose them. -/
structure Shown where
  key : Nat × Nat
  path : List Nat
  scalar : Nat
  plaintext : List Nat
  body : List Nat
  root : Root := 0
  offset : Nat := 0
  encryptedTo : Nat × Nat := (0, 0)
  deriving DecidableEq, Repr

/-- The toy name: the five inputs as they are. -/
abbrev Named := Identity × Nat × Nat × List Nat × Nat

/-- The encryption equations of `Circuit` hold for a key, a statement and what a
proof shows. -/
def encrypts (key : Nat × Nat) (s : PublicStatement numbers) (π : Shown) : Bool :=
  decide (Circuit numbers ⟨point key, s.ephemeral, s.bodyDigest, s.plaintextHash⟩
    ⟨π.scalar, π.plaintext⟩ π.body)

/-- The toy verifier checks the relation in the clear: the path opens the public
root at the public offset to the key, and the encryption equations hold for
that same key. -/
def verifiesHonestly (opens : Root → Nat → List Nat → Nat × Nat → Bool)
    (s : PublicStatement numbers) (π : Shown) : Bool :=
  opens s.root s.offset π.path π.key && encrypts π.key s π

/-- What a toy scheme is made of. The defaults are the honest parts, and a
refutation replaces one. -/
structure Parts where
  opens : (Root → Nat → Option (Nat × Nat)) → Nat → Root → Nat → List Nat → Nat × Nat → Bool :=
    opensHonestly
  name : Identity → Nat → Nat → List Nat → Nat → Named :=
    fun identity position ephemeral digest plaintextHash =>
      (identity, position, ephemeral, digest, plaintextHash)
  verify : (Root → Nat → List Nat → Nat × Nat → Bool) → PublicStatement numbers → Shown → Bool :=
    verifiesHonestly

/-- The toy scheme on a setting whose public keys are read as pairs. -/
abbrev scheme (S : Setting) (read : S.PublicKey → Nat × Nat) (parts : Parts := {}) :
    Scheme numbers S where
  Path := List Nat
  opens root offset path key :=
    parts.opens (fun r o => (S.leaf r o).map read) S.capacity root offset path (read key)
  point key := point (read key)
  Name := Named
  name := parts.name
  Proof := Shown
  verify := parts.verify (parts.opens (fun r o => (S.leaf r o).map read) S.capacity)

/-- The honest scheme on the toy setting. -/
abbrev honest : Scheme numbers toy := scheme toy id

/-! ## The premises hold together -/

theorem the_toy_paths_bind : honest.PathsBind := by
  intro root offset path path' key key' h h'
  have h : opensHonestly (fun r o => (toy.leaf r o).map id) 4 root offset path key = true := h
  have h' : opensHonestly (fun r o => (toy.leaf r o).map id) 4 root offset path' key' = true := h'
  simp only [opensHonestly, Bool.and_eq_true, beq_iff_eq] at h h'
  exact Option.some.inj (h.1.symm.trans h'.1)

theorem the_toy_leaves_open : honest.LeavesOpen := by
  intro root offset key h
  refine ⟨beside (fun r o => (toy.leaf r o).map id) 4 root offset, ?_⟩
  show opensHonestly (fun r o => (toy.leaf r o).map id) 4 root offset _ key = true
  show ((toy.leaf root offset).map id == some key &&
    beside (fun r o => (toy.leaf r o).map id) 4 root offset ==
      beside (fun r o => (toy.leaf r o).map id) 4 root offset) = true
  rw [h]
  simp

theorem the_toy_name_binds : honest.NameBinds := by
  intro identity position ephemeral digest plaintextHash identity' position' ephemeral' digest'
    plaintextHash' h
  have h : (identity, position, ephemeral, digest, plaintextHash) =
      (identity', position', ephemeral', digest', plaintextHash') := h
  simp only [Prod.mk.injEq] at h
  exact h

theorem the_toy_proofs_are_sound : honest.Sound := by
  intro s π h
  have h : verifiesHonestly (opensHonestly (fun r o => (toy.leaf r o).map id) 4) s π = true := h
  simp only [verifiesHonestly, encrypts, Bool.and_eq_true, decide_eq_true_eq] at h
  exact ⟨⟨π.key, π.path, π.scalar, π.plaintext⟩, π.body, h.1, h.2⟩

theorem the_toy_proofs_are_complete : honest.Complete := by
  intro s w body h
  refine Exists.intro (Shown.mk w.key w.path w.scalar w.plaintext body 0 0 (0, 0)) ?_
  show verifiesHonestly (opensHonestly (fun r o => (toy.leaf r o).map id) 4) s _ = true
  simp only [verifiesHonestly, encrypts, Bool.and_eq_true, decide_eq_true_eq]
  exact h

theorem the_toy_keys_derive_from_the_secrets : honest.DerivesFrom derive secret := by
  intro identity position
  exact (Nat.mul_one _).symm

private theorem odd_part {a b c d : Nat} :
    2 ^ a * (2 * b + 1) = 2 ^ c * (2 * d + 1) → a = c ∧ b = d := by
  induction a generalizing c with
  | zero =>
    intro h
    cases c with
    | zero => exact And.intro rfl (by omega)
    | succ c =>
      rw [Nat.pow_succ, Nat.mul_comm (2 ^ c) 2, Nat.mul_assoc] at h
      generalize 2 ^ c * (2 * d + 1) = x at h
      omega
  | succ a ih =>
    intro h
    cases c with
    | zero =>
      rw [Nat.pow_succ, Nat.mul_comm (2 ^ a) 2, Nat.mul_assoc] at h
      generalize 2 ^ a * (2 * b + 1) = x at h
      omega
    | succ c =>
      rw [Nat.pow_succ, Nat.pow_succ, Nat.mul_comm (2 ^ a) 2, Nat.mul_comm (2 ^ c) 2,
        Nat.mul_assoc, Nat.mul_assoc] at h
      obtain ⟨h1, h2⟩ := ih (Nat.eq_of_mul_eq_mul_left (by decide) h)
      exact ⟨by rw [h1], h2⟩

/-- Distinct pairs of checkpoint identity and position have distinct public
keys, as points. -/
theorem the_toy_points_separate :
    Separates (fun identity position => honest.point (derive identity position)) := by
  intro identity position identity' position' h
  have h : 2 ^ position * (2 * identity + 1) = 2 ^ position' * (2 * identity' + 1) := h
  obtain ⟨h1, h2⟩ := odd_part h
  exact ⟨h2, h1⟩

/-! ## Stories -/

/-- A request as numbers, before it is handed to a scheme. -/
structure Asked where
  ephemeral : Nat
  bodyDigest : List Nat
  plaintextHash : Nat
  proof : Shown
  name : Named
  supplied : Supplied := {}
  deriving Repr

/-- A transaction of a story, with its request. -/
structure Sent where
  tx : Tx
  asked : Option Asked := none

instance : Coe Tx Sent := ⟨fun tx => { tx := tx }⟩

/-- A transaction of a story as a scheme receives it. -/
def Sent.under {S : Setting} {read : S.PublicKey → Nat × Nat} {parts : Parts} (x : Sent) :
    Submission (scheme S read parts) :=
  { tx := x.tx
    request := x.asked.map fun a =>
      { ephemeral := a.ephemeral, bodyDigest := a.bodyDigest, plaintextHash := a.plaintextHash,
        proof := a.proof, name := a.name, supplied := a.supplied } }

/-- Run a story in a setting, with a scheme, on a ledger, under a rule and a
policy. -/
def runUnder (S : Setting) (read : S.PublicKey → Nat × Nat) (parts : Parts) (L : Ledger)
    (R : Rules) (A : Policy (scheme S read parts)) (story : List Sent) :
    Option (Chain (scheme S read parts)) :=
  Chain.run L R A .empty (story.map Sent.under)

/-- Run a story with the honest scheme, on a sound ledger, under the full rule
and the full policy. -/
def ran (story : List Sent) : Option (Chain honest) :=
  runUnder toy id {} .sound .full .full story

def turnedDown (story : List Sent) : Bool := (ran story).isNone

/-- The ciphertext a sender makes for a key. -/
def sealed (key : Nat × Nat) (scalar : Nat) (plaintext : List Nat) : Ciphertext numbers :=
  encrypt numbers (point key) scalar plaintext

/-- A request for a ciphertext made for a key, with a path, under the name of a
checkpoint's identity and counter. -/
def askFor (key : Nat × Nat) (path : List Nat) (c : Checkpoint) (scalar : Nat)
    (plaintext : List Nat) : Asked :=
  { ephemeral := (sealed key scalar plaintext).ephemeral
    bodyDigest := numbers.digest (sealed key scalar plaintext).body
    plaintextHash := numbers.hash plaintext
    proof := Shown.mk key path scalar plaintext (sealed key scalar plaintext).body 0 0 (0, 0)
    name := (c.identity, c.counter, (sealed key scalar plaintext).ephemeral,
      numbers.digest (sealed key scalar plaintext).body, numbers.hash plaintext) }

/-- The key a checkpoint offers at its counter in the toy setting. -/
def offered (c : Checkpoint) : Nat × Nat := (toy.keyAt c c.counter).getD (0, 0)

/-- The path of that key. -/
def pathOf (c : Checkpoint) : List Nat := beside toy.leaf 4 c.root (c.counter - c.rangeStart)

/-- What an honest sender asks: a ciphertext for the key at the counter. -/
def ask (c : Checkpoint) (scalar : Nat) (plaintext : List Nat) : Asked :=
  askFor (offered c) (pathOf c) c scalar plaintext

/-- An honest attestation: the transaction of `CheckpointToy.lean` with the
honest request. -/
def attesting (reference : Nat) (c : Checkpoint) (scalar : Nat) (plaintext : List Nat) : Sent :=
  { tx := attest reference c, asked := some (ask c scalar plaintext) }

/-- The ciphertext of an honest attestation. -/
def ciphertext (c : Checkpoint) (scalar : Nat) (plaintext : List Nat) : Ciphertext numbers :=
  sealed (offered c) scalar plaintext

/-- Whether the verifier's check passes. -/
def attests {S : Setting} {K : Scheme numbers S} (identity : Identity) (position : Nat)
    (ct : Ciphertext numbers) (plaintextHash : Nat) (s : Chain K) : Bool :=
  decide (s.Attests identity position ct plaintextHash)

/-- What the secret derived for a checkpoint identity and a position recovers
from a ciphertext. -/
def recovered (identity : Identity) (position : Nat) (ct : Ciphertext numbers) : List Nat :=
  decrypt numbers (secret identity position) ct

/-- The derived secret opens the ciphertext to a plaintext with the hash. -/
def opens (identity : Identity) (position : Nat) (ct : Ciphertext numbers)
    (plaintextHash : Nat) : Bool :=
  numbers.hash (recovered identity position ct) == plaintextHash

/-- The verifier's check passes and the derived secret does not open the
ciphertext to a plaintext with the attested hash: what
`the_derived_secret_opens_an_attested_ciphertext` excludes. -/
def attestedAndClosed {S : Setting} {K : Scheme numbers S} (identity : Identity)
    (position : Nat) (ct : Ciphertext numbers) (plaintextHash : Nat) (s : Chain K) : Bool :=
  attests identity position ct plaintextHash s && !opens identity position ct plaintextHash

/-! ## The worked example

A plaintext is a salt followed by one number for each byte. -/

/-- Salt 7, then the bytes of "hi". -/
def firstMessage : List Nat := [7, 104, 105]
/-- Salt 11, then the bytes of "ok". -/
def secondMessage : List Nat := [11, 111, 107]
/-- Salt 13, then the bytes of "bye". -/
def thirdMessage : List Nat := [13, 98, 121, 101]
/-- Salt 17, then the bytes of "hey". -/
def otherMessage : List Nat := [17, 104, 101, 121]

/-- The first sender after two attestations: the range of two is used up. -/
def usedUp : Checkpoint := advanced (advanced first)

/-- The first sender after the refill at counter two: positions two and three. -/
def again : Checkpoint := refilled usedUp 4

/-- Both senders are onboarded. The first sender attests positions zero and one,
the last of its range. A refill at counter two installs positions two and three,
and the first sender attests position two. The second sender attests its own
position zero. The checkpoints are outputs 6 and 7, then 8, 10, 12 and 13 for
the first sender and 15 for the second. -/
def worked : List Sent :=
  [ funding, onboard 0 first, onboard 2 second,
    attesting 6 first 5 firstMessage,
    attesting 8 (advanced first) 6 secondMessage,
    refill 10 usedUp 4,
    attesting 12 again 7 thirdMessage,
    attesting 7 second 8 otherMessage ]

/-- One mint, as the worked example prints it. -/
structure Row where
  identity : Identity
  position : Nat
  /-- The one-time public key, as a point. -/
  key : Nat
  path : List Nat
  name : Named
  /-- What the derived secret recovers: the salt, then the bytes. -/
  recovered : List Nat
  plaintextHash : Nat
  deriving DecidableEq, Repr

/-- Every mint of a chain, oldest first. -/
def rows (s : Chain honest) : List Row :=
  s.mints.reverse.flatMap fun m => m.1.units.map fun u =>
    { identity := u.1, position := u.2, key := point m.2.proof.key, path := m.2.proof.path,
      name := m.2.name, recovered := recovered u.1 u.2 ⟨m.2.ephemeral, m.2.bodyDigest⟩,
      plaintextHash := m.2.plaintextHash }

/-- The worked example, printed: for every mint its checkpoint identity, its
position, the one-time public key, the path, the name, what the derived secret
recovers and the plaintext hash. `CheckpointMints.lean` prints the same rows. -/
theorem the_worked_example_prints :
    (ran worked).map rows = some
      [ ⟨1000, 0, 2001, [4002, 8004, 16008], (1000, 0, 5, [10017, 10115, 10117], 10056),
          [7, 104, 105], 10056⟩,
        ⟨1000, 1, 4002, [2001, 8004, 16008], (1000, 1, 6, [24029, 24130, 24127], 14119),
          [11, 111, 107], 14119⟩,
        ⟨1000, 2, 8004, [16008, 32016, 64032], (1000, 2, 7, [56048, 56134, 56158, 56139], 485313),
          [13, 98, 121, 101], 485313⟩,
        ⟨1002, 0, 2005, [4010, 8020, 16040], (1002, 0, 8, [16065, 16153, 16151, 16172], 609643),
          [17, 104, 101, 121], 609643⟩ ] := by
  decide

/-- Both senders onboarded. -/
def onboarded : List Sent := [funding, onboard 0 first, onboard 2 second]

/-- Consecutive mints: the first sender attests position zero and then position
one. Each has its unit, the verifier's check passes for each, and the secret
derived for each position recovers its plaintext. -/
theorem consecutive_mints_run :
    (ran (onboarded ++ [attesting 6 first 5 firstMessage,
        attesting 8 (advanced first) 6 secondMessage])).any (fun s =>
      s.state.unitsAt 1000 0 == 1 && s.state.unitsAt 1000 1 == 1 &&
        attests 1000 0 (ciphertext first 5 firstMessage) (numbers.hash firstMessage) s &&
        attests 1000 1 (ciphertext (advanced first) 6 secondMessage)
          (numbers.hash secondMessage) s &&
        recovered 1000 0 (ciphertext first 5 firstMessage) == firstMessage &&
        recovered 1000 1 (ciphertext (advanced first) 6 secondMessage) == secondMessage) =
      true := by
  decide

/-- The last leaf: position one is the last position of the range from zero to
two, and its mint is accepted. The secret of position zero does not open it. -/
theorem the_last_leaf_is_attested :
    (advanced first).counter + 1 = (advanced first).rangeEnd ∧
      turnedDown (onboarded ++ [attesting 6 first 5 firstMessage,
        attesting 8 (advanced first) 6 secondMessage]) = false ∧
      opens 1000 0 (ciphertext (advanced first) 6 secondMessage) (numbers.hash secondMessage) =
        false := by
  decide

/-- A request for position two before the refill, with the key and the path of
the spare leaf the tree holds there. -/
def pastTheEnd : Sent :=
  { tx := attest 10 usedUp
    asked := some (askFor (1000, 2) (beside toy.leaf 4 100000 2) usedUp 7 thirdMessage) }

/-- Exhaustion: with the range used up the next mint is refused, although the
tree has a leaf at that offset and the proof verifies. Only the range check
refuses it: the policy without that check accepts the same transaction. -/
theorem a_mint_at_exhaustion_is_refused :
    usedUp.counter = usedUp.rangeEnd ∧
      turnedDown (onboarded ++ [attesting 6 first 5 firstMessage,
        attesting 8 (advanced first) 6 secondMessage, pastTheEnd]) = true ∧
      (runUnder toy id {} .sound .full (.without .positionIsInTheRange)
        (onboarded ++ [attesting 6 first 5 firstMessage,
          attesting 8 (advanced first) 6 secondMessage, pastTheEnd])).isSome = true := by
  decide

/-- The refusal at exhaustion by the general theorem, and not by running: after
the two mints of the first range the first sender's checkpoint is output 10
with its counter at the end of its range, and every transaction that spends it
to attest is refused, whatever request and proof it carries. -/
theorem every_mint_at_exhaustion_is_refused :
    ∃ s, ran (onboarded ++ [attesting 6 first 5 firstMessage,
        attesting 8 (advanced first) 6 secondMessage]) = some s ∧
      ∀ x : Submission honest, x.tx.spends 10 = true → x.tx.actionOn 10 = some .attest →
        s.accepts .sound .full .full x = false := by
  have hfact : (ran (onboarded ++ [attesting 6 first 5 firstMessage,
      attesting 8 (advanced first) 6 secondMessage])).any
      (fun s => decide ((10, locked usedUp) ∈ s.state.unspent)) = true := by
    decide
  obtain ⟨s, hs⟩ := Option.isSome_iff_exists.mp (Option.isSome_of_any hfact)
  rw [hs] at hfact
  have he : (10, locked usedUp) ∈ s.state.unspent := of_decide_eq_true hfact
  exact ⟨s, hs, fun x hspends hact =>
    a_mint_past_the_installed_end_is_refused the_sound_ledger_keeps_its_premises he
      ⟨rfl, rfl, rfl⟩ hspends hact (by decide)⟩

/-- A refill at a nonzero counter, and a later mint: the refill at counter two
installs positions two and three, the mint at position two is accepted and its
derived secret recovers the plaintext, and the two earlier mints still pass
the verifier's check. -/
theorem a_refill_at_a_nonzero_counter_and_a_later_mint_run :
    (ran (onboarded ++ [attesting 6 first 5 firstMessage,
        attesting 8 (advanced first) 6 secondMessage, refill 10 usedUp 4,
        attesting 12 again 7 thirdMessage])).any (fun s =>
      s.state.unitsAt 1000 2 == 1 &&
        attests 1000 2 (ciphertext again 7 thirdMessage) (numbers.hash thirdMessage) s &&
        recovered 1000 2 (ciphertext again 7 thirdMessage) == thirdMessage &&
        attests 1000 0 (ciphertext first 5 firstMessage) (numbers.hash firstMessage) s &&
        attests 1000 1 (ciphertext (advanced first) 6 secondMessage)
          (numbers.hash secondMessage) s) = true := by
  decide

/-- An independent sender: the second sender attests its own position zero
before or after the first sender, with the same result for each. -/
theorem an_independent_sender_attests_in_either_order :
    (ran (onboarded ++ [attesting 6 first 5 firstMessage,
        attesting 7 second 8 otherMessage])).any (fun s =>
      attests 1000 0 (ciphertext first 5 firstMessage) (numbers.hash firstMessage) s &&
        attests 1002 0 (ciphertext second 8 otherMessage) (numbers.hash otherMessage) s &&
        recovered 1002 0 (ciphertext second 8 otherMessage) == otherMessage) = true ∧
      (ran (onboarded ++ [attesting 7 second 8 otherMessage,
          attesting 6 first 5 firstMessage])).any (fun s =>
        attests 1000 0 (ciphertext first 5 firstMessage) (numbers.hash firstMessage) s &&
          attests 1002 0 (ciphertext second 8 otherMessage) (numbers.hash otherMessage) s &&
          recovered 1002 0 (ciphertext second 8 otherMessage) == otherMessage) = true := by
  decide

/-- The transaction of an honest sender, as `attestingTx` builds it, is the
attestation the stories use. -/
theorem the_honest_transaction_is_the_attestation_of_the_stories :
    attestingTx toy 6 20 first [] [] (wallet 7) = attest 6 first := by
  decide

/-- Salt 19, then the bytes of "yo". -/
def fourthMessage : List Nat := [19, 121, 111]

/-- The first sender's checkpoint after the worked example, and under its new
signing key. -/
def later : Checkpoint := advanced again
def moved : Checkpoint := { later with owner := 8 }

/-- A pure burn of the unit of position zero, which sits in output 9. -/
def burnTheFirstUnit : Tx :=
  { inputs := [{ reference := 9 }], burn := [.attestation 1000 0], signers := [7] }

/-- The worked example continued through the remaining transitions: a change of
owner, a mint under the new key, a close by the sender, a retirement of the
second sender's checkpoint by the key holder, and a pure burn of the first
unit. Together with the worked example this runs all six transitions. -/
def everything : List Sent :=
  worked ++
    ([ changeOwner 13 later 8, attesting 17 moved 9 fourthMessage, close 18 (advanced moved),
      retire 15 (advanced second), burnTheFirstUnit ] : List Sent)

/-- After a refill, a change of owner, a close, a retirement and a burn, no
checkpoint is live, the burned unit is in no output, and the verifier's check
still passes for every mint, the burned one included. -/
theorem an_earlier_mint_is_still_verified_after_every_transition :
    (ran everything).any (fun s =>
      s.state.live toy == [] &&
        !(s.state.unspent.any fun e => e.2.tokens.contains (.attestation 1000 0)) &&
        attests 1000 0 (ciphertext first 5 firstMessage) (numbers.hash firstMessage) s &&
        attests 1000 1 (ciphertext (advanced first) 6 secondMessage)
          (numbers.hash secondMessage) s &&
        attests 1000 2 (ciphertext again 7 thirdMessage) (numbers.hash thirdMessage) s &&
        attests 1000 3 (ciphertext moved 9 fourthMessage) (numbers.hash fourthMessage) s &&
        attests 1002 0 (ciphertext second 8 otherMessage) (numbers.hash otherMessage) s &&
        opens 1000 0 (ciphertext first 5 firstMessage) (numbers.hash firstMessage) &&
        opens 1000 3 (ciphertext moved 9 fourthMessage) (numbers.hash fourthMessage)) =
      true := by
  decide

/-- The pure burn comes with no request and spends no checkpoint. -/
theorem the_burn_needs_no_request :
    (burnTheFirstUnit : Sent).asked.isNone = true ∧
      burnTheFirstUnit.inputs.all (fun i => i.action.isNone) = true := by
  decide

/-! ## The theorems apply to the worked example, with all their hypotheses -/

/-- The worked example is not refused: it reaches a chain. -/
theorem the_worked_example_runs : (ran worked).isSome = true := by
  decide

/-- The full policy accepts the worked example, and none of its mints burns
an attestation unit. -/
theorem the_worked_example_mints_without_burning_attestation_units :
    (ran worked).any (fun s => s.mints.all fun m =>
      !m.1.tx.burn.any (fun asset => asset.unit?.isSome)) = true := by
  decide

/-- The chain the worked example reaches is reachable, so every theorem about
reachable chains applies to it. The run is not refused
(`the_worked_example_runs`), so this is about an actual chain. -/
theorem the_worked_example_is_reachable :
    ∀ s, ran worked = some s → Chain.Reachable .sound .full .full s :=
  fun _ h => a_chain_run_moves_by_accepted_transactions _ h

/-- Every root the key holder signed for in the worked example commits to the
derived keys: the provisioning premise holds. -/
theorem the_worked_example_is_provisioned :
    (ran worked).any (fun s => decide (Provisioned toy derive s.state.history)) = true := by
  decide

/-- The hypotheses of the theorems hold together. On the chain the worked
example reaches, by the theorems and not by running: whatever passes the
verifier's check is opened by the derived secret; every unit was minted at a
position of the installed range, where the checkpoint holds the derived key;
one public key encrypts at most one unit; and every unit has such a key. -/
theorem the_theorems_apply_to_the_worked_example :
    ∃ s, ran worked = some s ∧
      (∀ identity position ct plaintextHash, s.Attests identity position ct plaintextHash →
        numbers.hash (decrypt numbers (secret identity position) ct) = plaintextHash) ∧
      (∀ ctx ∈ s.state.history, ∀ identity position,
        .attestation identity position ∈ ctx.tx.mint →
          ∃ e ∈ ctx.spent, ∃ c, Genuine toy e.2 c ∧ c.identity = identity ∧
            c.counter = position ∧ c.rangeStart ≤ position ∧ position < c.rangeEnd ∧
            toy.keyAt c position = some (derive identity position) ∧
            honest.point (derive identity position) =
              numbers.publicKey (secret identity position)) ∧
      (∀ key identity position identity' position', s.EncryptsTo key identity position →
        s.EncryptsTo key identity' position' →
          identity = identity' ∧ position = position' ∧
            s.state.unitsAt identity position = 1) ∧
      (∀ ctx ∈ s.state.history, ∀ identity position,
        .attestation identity position ∈ ctx.tx.mint →
          ∃ key, s.EncryptsTo key identity position) := by
  obtain ⟨s, hs⟩ := Option.isSome_iff_exists.mp the_worked_example_runs
  refine ⟨s, hs, ?_⟩
  have hreach := the_worked_example_is_reachable s hs
  have hprov : Provisioned toy derive s.state.history := by
    have h := the_worked_example_is_provisioned
    rw [hs] at h
    exact of_decide_eq_true h
  exact
    ⟨fun _ _ _ _ hmatch =>
        the_derived_secret_opens_an_attested_ciphertext the_sound_ledger_keeps_its_premises
          the_toy_hash_binds the_toy_name_binds the_toy_proofs_are_sound the_toy_paths_bind
          the_toy_leaves_open the_toy_keys_derive_from_the_secrets hreach hprov hmatch,
      every_attested_position_has_a_provisioned_secret the_sound_ledger_keeps_its_premises
        the_toy_hash_binds hreach hprov the_toy_keys_derive_from_the_secrets,
      fun _ _ _ _ _ hfirst hsecond =>
        a_public_key_encrypts_at_most_one_mint_unit the_sound_ledger_keeps_its_premises
          the_toy_hash_binds the_toy_paths_bind the_toy_leaves_open hreach hprov
          the_toy_points_separate hfirst hsecond,
      every_mint_unit_has_an_encryption_key the_sound_ledger_keeps_its_premises
        the_toy_hash_binds the_toy_proofs_are_sound hreach⟩

/-- After the worked example both checkpoints are live with a key left, output 4
is an unspent ordinary output without tokens, output 5 is unspent, and some
unspent output is a genuine checkpoint with a key left. -/
theorem the_worked_example_leaves_keys_and_funding :
    (ran worked).any (fun s =>
      (s.state.live toy).map (fun c => (c.identity, c.counter, c.rangeEnd)) ==
          [(1000, 3, 4), (1002, 1, 2)] &&
        decide (∀ x ∈ s.state.unspent, x.1 ∈ ([4] : List Nat) →
          x.2.address ≠ 100 ∧ x.2.tokens = []) &&
        decide (∀ r ∈ ([4, 5] : List Nat), ∃ x ∈ s.state.unspent, x.1 = r) &&
        s.state.unspent.any (fun x => x.2.data.any fun c =>
          decide (x.2.address = 100 ∧ x.2.tokens = [.checkpoint c.identity] ∧
            c.counter < c.rangeEnd))) = true := by
  decide

/-- The construction theorem applies to the worked example with all its
hypotheses. The chain it reaches has a genuine checkpoint with a key left, and
each sender whose checkpoint is live with a key left can attest any plaintext,
funding the transaction with output 4 and naming output 5 as collateral, and
the secret derived for the position used recovers that plaintext. -/
theorem an_honest_sender_can_continue_the_worked_example :
    ∃ s, ran worked = some s ∧
      (∃ e ∈ s.state.unspent, ∃ c, Genuine toy e.2 c ∧ c.counter < c.rangeEnd) ∧
      ∀ e ∈ s.state.unspent, ∀ c, Genuine toy e.2 c → c.counter < c.rangeEnd →
        ∀ plaintext : List Nat,
          ∃ x : Submission honest,
            x.tx = attestingTx toy e.1 e.2.ada c [4] [5] (wallet c.owner) ∧
            s.accepts .sound .full .full x = true ∧
            (s.after .sound x).state.Live toy { c with counter := c.counter + 1 } ∧
            ∃ ct : Ciphertext numbers,
              (s.after .sound x).Attests c.identity c.counter ct (numbers.hash plaintext) ∧
                decrypt numbers (secret c.identity c.counter) ct = plaintext := by
  obtain ⟨s, hs⟩ := Option.isSome_iff_exists.mp the_worked_example_runs
  have hfacts := the_worked_example_leaves_keys_and_funding
  rw [hs] at hfacts
  simp only [Option.any_some, Bool.and_eq_true, decide_eq_true_eq] at hfacts
  obtain ⟨⟨⟨_, hplain⟩, hunspent⟩, hkey⟩ := hfacts
  refine ⟨s, hs, ?_, ?_⟩
  · obtain ⟨e, he, hany⟩ := List.any_eq_true.mp hkey
    cases hd : e.2.data with
    | none => rw [hd] at hany; cases hany
    | some c =>
      rw [hd] at hany
      have hc := of_decide_eq_true hany
      exact ⟨e, he, c, ⟨hc.1, hd, hc.2.1⟩, hc.2.2⟩
  intro e he c hgen hleft plaintext
  have hreach := the_worked_example_is_reachable s hs
  have hprov : Provisioned toy derive s.state.history := by
    have h := the_worked_example_is_provisioned
    rw [hs] at h
    exact of_decide_eq_true h
  exact a_provisioned_checkpoint_with_a_key_left_can_attest the_sound_ledger_keeps_its_premises
    the_toy_hash_binds the_toy_proofs_are_complete the_toy_leaves_open
    the_toy_keys_derive_from_the_secrets hreach hprov he hgen hleft (wallet c.owner)
    (fun r hr => hunspent r (List.mem_cons.mpr (Or.inl (List.mem_singleton.mp hr))))
    hplain (fun r hr => hunspent r (List.mem_cons_of_mem _ hr))
    1 plaintext

/-! ## What a weakened part lets through

Each refutation runs one story twice. With one part weakened the story is
accepted and reaches a chain where `bad` holds. With the honest scheme, the full
rule and the full policy on a sound ledger, the same story is refused or
reaches no such chain (`Refutes`). -/

/-- With the weakened setting, scheme, ledger, rule or policy the story reaches a
chain where `bad` holds. With every part honest the same story is refused or
reaches no such chain. -/
def Refutes (S : Setting) (read : S.PublicKey → Nat × Nat) (parts : Parts) (L : Ledger)
    (R : Rules) (A : Policy (scheme S read parts)) (story : List Sent)
    (bad : (S : Setting) → (read : S.PublicKey → Nat × Nat) → (parts : Parts) →
      Chain (scheme S read parts) → Bool) : Prop :=
  (runUnder S read parts L R A story).any (bad S read parts) = true ∧
    (ran story).any (bad toy id {}) = false

instance (S : Setting) (read : S.PublicKey → Nat × Nat) (parts : Parts) (L : Ledger)
    (R : Rules) (A : Policy (scheme S read parts)) (story : List Sent)
    (bad : (S : Setting) → (read : S.PublicKey → Nat × Nat) → (parts : Parts) →
      Chain (scheme S read parts) → Bool) :
    Decidable (Refutes S read parts L R A story bad) :=
  inferInstanceAs (Decidable (_ ∧ _))

/-- The same transaction under another name. -/
def renamed (x : Sent) (name : Named) : Sent :=
  { x with asked := x.asked.map fun a => { a with name := name } }

/-- A transaction that spends a checkpoint to attest, with any request. -/
def attestingWith (reference : Nat) (c : Checkpoint) (asked : Asked) : Sent :=
  { tx := attest reference c, asked := some asked }

/-- The first sender onboarded. -/
def alone : List Sent := [funding, onboard 0 first]

/-- The first sender's honest attestation of position zero, and its ciphertext. -/
def firstMint : Sent := attesting 6 first 5 firstMessage
def firstCiphertext : Ciphertext numbers := ciphertext first 5 firstMessage

/-- Mint position one while spending output 9 to burn the unit of position zero. -/
def mintAndBurnTheFirstUnit : Sent :=
  let mint := attesting 8 (advanced first) 6 secondMessage
  { mint with tx := { mint.tx with inputs := mint.tx.inputs ++ burnTheFirstUnit.inputs,
                                   burn := burnTheFirstUnit.burn } }

/-- Removing the burn check records a mint whose transaction burns an attestation
unit. With every check the same story reaches no chain. -/
theorem without_the_burn_check_a_mint_can_burn_an_earlier_unit :
    let story := onboarded ++ [firstMint, mintAndBurnTheFirstUnit]
    Refutes toy id {} .sound .full (.without .mintBurnsNoAttestationUnit) story
      (fun _ _ _ s => s.mints.any fun m => m.1.tx.burn.any (fun asset => asset.unit?.isSome)) ∧
      turnedDown story = true := by
  decide

/-- The honest worked example breaks nothing: the checks the refutations use
find no ciphertext that passes the verifier's check and stays closed. -/
theorem the_worked_example_breaks_nothing :
    (ran worked).any (fun s =>
      !attestedAndClosed 1000 0 firstCiphertext (numbers.hash firstMessage) s &&
        !attestedAndClosed 1000 1 (ciphertext (advanced first) 6 secondMessage)
          (numbers.hash secondMessage) s &&
        !attestedAndClosed 1000 2 (ciphertext again 7 thirdMessage) (numbers.hash thirdMessage) s &&
        !attestedAndClosed 1002 0 (ciphertext second 8 otherMessage)
          (numbers.hash otherMessage) s) = true := by
  decide

/-! ## The name -/

/-- Leave the checkpoint identity out of the name, and a mint of the second
sender's checkpoint passes the verifier's check for the first sender's
checkpoint, with the position, the ciphertext and the hash unchanged. The first
checkpoint minted nothing, and its derived secret does not open the
ciphertext. -/
theorem a_name_without_the_checkpoint_identity_credits_another_checkpoint :
    Refutes toy id { name := fun _ position e d h => (0, position, e, d, h) } .sound .full .full
      (onboarded ++ [renamed (attesting 7 second 8 otherMessage)
        (0, 0, (ciphertext second 8 otherMessage).ephemeral,
          (ciphertext second 8 otherMessage).body, numbers.hash otherMessage)])
      (fun _ _ _ s =>
        attestedAndClosed 1000 0 (ciphertext second 8 otherMessage) (numbers.hash otherMessage) s &&
          s.state.unitsAt 1000 0 == 0) := by
  decide

/-- Leave the position out of the name, and the mint of position zero passes
the verifier's check for position one of the same checkpoint. Position one was
never minted, and its derived secret does not open the ciphertext. -/
theorem a_name_without_the_position_credits_another_position :
    Refutes toy id { name := fun identity _ e d h => (identity, 0, e, d, h) } .sound .full .full
      (alone ++ [firstMint])
      (fun _ _ _ s =>
        attestedAndClosed 1000 1 firstCiphertext (numbers.hash firstMessage) s &&
          s.state.unitsAt 1000 1 == 0) := by
  decide

/-- Leave the ephemeral point out of the name, and a ciphertext with another
ephemeral point passes the verifier's check. -/
theorem a_name_without_the_ephemeral_point_lets_another_point_pass :
    Refutes toy id { name := fun identity position _ d h => (identity, position, 0, d, h) } .sound
      .full .full
      (alone ++ [renamed firstMint (1000, 0, 0, firstCiphertext.body, numbers.hash firstMessage)])
      (fun _ _ _ s =>
        attestedAndClosed 1000 0 ⟨9, firstCiphertext.body⟩ (numbers.hash firstMessage) s) := by
  decide

/-- Leave the body digest out of the name, and another body passes the
verifier's check. -/
theorem a_name_without_the_body_digest_lets_another_body_pass :
    Refutes toy id { name := fun identity position e _ h => (identity, position, e, [], h) } .sound
      .full .full
      (alone ++ [renamed firstMint (1000, 0, firstCiphertext.ephemeral, [],
        numbers.hash firstMessage)])
      (fun _ _ _ s =>
        attestedAndClosed 1000 0 ⟨firstCiphertext.ephemeral, [0, 0, 0]⟩
          (numbers.hash firstMessage) s) := by
  decide

/-- Leave the plaintext hash out of the name, and the ciphertext passes the
verifier's check for another hash. -/
theorem a_name_without_the_plaintext_hash_lets_another_hash_pass :
    Refutes toy id { name := fun identity position e d _ => (identity, position, e, d, 0) } .sound
      .full .full
      (alone ++ [renamed firstMint (1000, 0, firstCiphertext.ephemeral, firstCiphertext.body, 0)])
      (fun _ _ _ s => attestedAndClosed 1000 0 firstCiphertext 4242 s) := by
  decide

/-- A digest that keeps only the first element of the body. -/
def weakDigest (body : List Nat) : List Nat := body.take 1

/-- The relation with the digest constraint read through the weak digest. -/
def verifiesWithAWeakDigest (opens : Root → Nat → List Nat → Nat × Nat → Bool)
    (s : PublicStatement numbers) (π : Shown) : Bool :=
  opens s.root s.offset π.path π.key &&
    decide (s.ephemeral = numbers.smul π.scalar numbers.generator ∧
      π.body = mask numbers (numbers.coordinate (numbers.smul π.scalar (point π.key)))
        (numbers.coordinate s.ephemeral) 0 π.plaintext ∧
      weakDigest π.body = s.bodyDigest ∧ numbers.hash π.plaintext = s.plaintextHash)

/-- Weakened premise: a digest that does not bind the body. The sender attests
honestly, the proof and the name carry the weak digest, and a verifier who
recomputes the name with it accepts another body with the same digest. With the
digest that binds, that body does not pass. -/
theorem a_digest_that_does_not_bind_lets_another_body_pass :
    (runUnder toy id { verify := verifiesWithAWeakDigest } .sound .full .full
        (alone ++ [attestingWith 6 first
          { ask first 5 firstMessage with
            bodyDigest := weakDigest firstCiphertext.body
            name := (1000, 0, firstCiphertext.ephemeral, weakDigest firstCiphertext.body,
              numbers.hash firstMessage) }])).any (fun s =>
      decide ((1000, 0, firstCiphertext.ephemeral,
          weakDigest [firstCiphertext.body.headD 0, 0, 0], numbers.hash firstMessage) ∈ s.names) &&
        !opens 1000 0 ⟨firstCiphertext.ephemeral, [firstCiphertext.body.headD 0, 0, 0]⟩
          (numbers.hash firstMessage)) = true ∧
      (ran (alone ++ [firstMint])).any
        (attests 1000 0 ⟨firstCiphertext.ephemeral, [firstCiphertext.body.headD 0, 0, 0]⟩
          (numbers.hash firstMessage)) = false := by
  decide

/-! ## The checks of the attestation policy -/

/-- A ciphertext that masks nothing, under the ephemeral point of the first
mint. -/
def garbage : Ciphertext numbers := ⟨firstCiphertext.ephemeral, [0, 0, 0]⟩

/-- A request that claims the garbage, with the proof of the honest ciphertext. -/
def claimingGarbage : Asked :=
  { ask first 5 firstMessage with
    bodyDigest := garbage.body
    name := (1000, 0, garbage.ephemeral, garbage.body, numbers.hash firstMessage) }

/-- Let a unit be minted without a request, and a unit exists that no request,
no name and no proof stand behind: what `every_mint_unit_has_an_encryption_key`
excludes. No name was minted for it, so the verifier's check passes for
nothing. -/
theorem a_mint_without_a_request_has_no_proof :
    Refutes toy id {} .sound .full (.without .carriesARequest)
      (alone ++ [(attest 6 first : Sent)])
      (fun _ _ _ s => s.state.unitsAt 1000 0 == 1 && s.mints.isEmpty) := by
  decide

/-- Drop the proof check, and garbage is attested: the verifier's check passes
and the derived secret does not open it. -/
theorem a_mint_without_a_verified_proof_attests_garbage :
    Refutes toy id {} .sound .full (.without .proofVerifies)
      (alone ++ [attestingWith 6 first claimingGarbage])
      (fun _ _ _ s => attestedAndClosed 1000 0 garbage (numbers.hash firstMessage) s) := by
  decide

/-- Let the sender choose the name, and the proof of one ciphertext mints the
name of another. -/
theorem a_name_the_sender_chooses_speaks_for_another_ciphertext :
    Refutes toy id {} .sound .full (.without .nameIsDerived)
      (alone ++ [renamed firstMint
        (1000, 0, garbage.ephemeral, garbage.body, numbers.hash firstMessage)])
      (fun _ _ _ s => attestedAndClosed 1000 0 garbage (numbers.hash firstMessage) s) := by
  decide

/-- Let the sender choose the name, and a mint that consumed the first sender's
checkpoint carries the name of the second sender's: a false attribution. -/
theorem a_name_the_sender_chooses_speaks_for_another_checkpoint :
    Refutes toy id {} .sound .full (.without .nameIsDerived)
      (onboarded ++ [renamed firstMint
        (1002, 0, firstCiphertext.ephemeral, firstCiphertext.body, numbers.hash firstMessage)])
      (fun _ _ _ s =>
        attestedAndClosed 1002 0 firstCiphertext (numbers.hash firstMessage) s &&
          s.state.unitsAt 1002 0 == 0) := by
  decide

/-! ## Where the statement comes from -/

/-- A weakened proof check: the statement is built as told, from the consumed
checkpoint and whatever the sender supplies. -/
def verifiesFor (S : Setting) (read : S.PublicKey → Nat × Nat) (parts : Parts)
    (statement : Checkpoint → Request (scheme S read parts) → PublicStatement numbers)
    (ctx : Context) (request : Option (Request (scheme S read parts))) : Bool :=
  request.all fun r => (ctx.attesting S).all fun sp =>
    (scheme S read parts).verify (statement sp.data r) r.proof

/-- The first sender encrypts to position zero of the second sender's
checkpoint, an installed key that is not its own, and supplies that root. -/
def toTheOtherRoot : Asked :=
  { askFor (1002, 0) (beside toy.leaf 4 100200 0) first 5 firstMessage with
    supplied := { root := 100200 } }

/-- Feed the policy a root the sender supplies, and a sound proof for another
installed key passes: the mint is named after the first sender's checkpoint and
position zero, and the secret derived for them does not open it. The policy
that reads the root from the consumed checkpoint refuses the same
transaction. -/
theorem a_root_the_sender_supplies_lets_another_installed_key_pass :
    Refutes toy id {} .sound .full
      (.replacing .proofVerifies (verifiesFor toy id {} fun c r =>
        ⟨r.supplied.root, c.counter - c.rangeStart, r.ephemeral, r.bodyDigest, r.plaintextHash⟩))
      (onboarded ++ [attestingWith 6 first toTheOtherRoot])
      (fun _ _ _ s =>
        attestedAndClosed 1000 0 (sealed (1002, 0) 5 firstMessage)
          (numbers.hash firstMessage) s) := by
  decide

/-- At counter one the first sender encrypts again to the key of position zero. -/
def toTheUsedKey : Asked :=
  askFor (1000, 0) (beside toy.leaf 4 100000 0) (advanced first) 6 secondMessage

/-- Feed the policy a range start the sender supplies, and at counter one the
offset becomes zero: a sound proof for the key of position zero passes under
the name of position one, and the secret derived for position one does not
open it. -/
theorem a_range_start_the_sender_supplies_lets_another_installed_key_pass :
    Refutes toy id {} .sound .full
      (.replacing .proofVerifies (verifiesFor toy id {} fun c r =>
        ⟨c.root, c.counter - r.supplied.rangeStart, r.ephemeral, r.bodyDigest, r.plaintextHash⟩))
      (alone ++ [firstMint,
        attestingWith 7 (advanced first) { toTheUsedKey with supplied := { rangeStart := 1 } }])
      (fun _ _ _ s =>
        attestedAndClosed 1000 1 (sealed (1000, 0) 6 secondMessage)
          (numbers.hash secondMessage) s) := by
  decide

/-- Feed the policy a counter the sender supplies, and at counter one the
sender states counter zero: a sound proof for the key of position zero passes
under the name of position one, and the secret derived for position one does
not open it. The policy that reads the counter from the consumed checkpoint
refuses the same transaction. -/
theorem a_counter_the_sender_supplies_lets_another_installed_key_pass :
    Refutes toy id {} .sound .full
      (.replacing .proofVerifies (verifiesFor toy id {} fun c r =>
        ⟨c.root, r.supplied.counter - c.rangeStart, r.ephemeral, r.bodyDigest, r.plaintextHash⟩))
      (alone ++ [firstMint,
        attestingWith 7 (advanced first) { toTheUsedKey with supplied := { counter := 0 } }])
      (fun _ _ _ s =>
        attestedAndClosed 1000 1 (sealed (1000, 0) 6 secondMessage)
          (numbers.hash secondMessage) s) := by
  decide

/-! ## The relation -/

/-- A relation that opens whatever root the prover names. -/
def verifiesUnderAnyRoot (opens : Root → Nat → List Nat → Nat × Nat → Bool)
    (s : PublicStatement numbers) (π : Shown) : Bool :=
  opens π.root s.offset π.path π.key && encrypts π.key s π

/-- Weaken the relation to accept a different root, and a proof made under the
second sender's root passes for the first sender's checkpoint. -/
theorem a_relation_that_does_not_bind_the_root_lets_another_tree_pass :
    Refutes toy id { verify := verifiesUnderAnyRoot } .sound .full .full
      (onboarded ++ [attestingWith 6 first
        { toTheOtherRoot with proof := { toTheOtherRoot.proof with root := 100200 } }])
      (fun _ _ _ s =>
        attestedAndClosed 1000 0 (sealed (1002, 0) 5 firstMessage)
          (numbers.hash firstMessage) s) := by
  decide

/-- A relation that opens whatever offset the prover names. -/
def verifiesAtAnyOffset (opens : Root → Nat → List Nat → Nat × Nat → Bool)
    (s : PublicStatement numbers) (π : Shown) : Bool :=
  opens s.root π.offset π.path π.key && encrypts π.key s π

/-- At position zero the first sender encrypts to the adjacent key of the same
tree, the key of position one. -/
def toTheAdjacentKey : Asked :=
  askFor (1000, 1) (beside toy.leaf 4 100000 1) first 5 firstMessage

/-- Weaken the relation to accept a different position, and the adjacent key of
the same tree passes: the encryption is valid, the mint is named after position
zero, and the secret derived for position zero does not open it. -/
theorem a_relation_that_does_not_bind_the_position_lets_the_adjacent_key_pass :
    Refutes toy id { verify := verifiesAtAnyOffset } .sound .full .full
      (alone ++ [attestingWith 6 first
        { toTheAdjacentKey with proof := { toTheAdjacentKey.proof with offset := 1 } }])
      (fun _ _ _ s =>
        attestedAndClosed 1000 0 (sealed (1000, 1) 5 firstMessage)
          (numbers.hash firstMessage) s) := by
  decide

/-- A relation whose membership and encryption use two keys. -/
def verifiesWithTwoKeys (opens : Root → Nat → List Nat → Nat × Nat → Bool)
    (s : PublicStatement numbers) (π : Shown) : Bool :=
  opens s.root s.offset π.path π.key && encrypts π.encryptedTo s π

/-- The first sender encrypts to a key of its own and shows the membership of
the key at position zero. -/
def toItsOwnKey : Asked :=
  { askFor (9999, 0) [] first 5 firstMessage with
    proof :=
      { (askFor (9999, 0) [] first 5 firstMessage).proof with
        key := (1000, 0)
        path := beside toy.leaf 4 100000 0
        encryptedTo := (9999, 0) } }

/-- Weaken the relation to accept a different encryption key, and the
membership of the right key carries an encryption to a key of the sender's
own. -/
theorem a_relation_that_does_not_bind_the_encryption_key_lets_another_key_pass :
    Refutes toy id { verify := verifiesWithTwoKeys } .sound .full .full
      (alone ++ [attestingWith 6 first toItsOwnKey])
      (fun _ _ _ s =>
        attestedAndClosed 1000 0 (sealed (9999, 0) 5 firstMessage)
          (numbers.hash firstMessage) s) := by
  decide

/-- A relation that accepts everything. -/
def verifiesAnything (_ : Root → Nat → List Nat → Nat × Nat → Bool)
    (_ : PublicStatement numbers) (_ : Shown) : Bool := true

/-- Weakened premise: a proof system that is not sound. A proof with no witness
verifies, and garbage is attested. -/
theorem a_forged_proof_attests_garbage :
    ¬ (scheme toy id { verify := verifiesAnything }).Sound ∧
      Refutes toy id { verify := verifiesAnything } .sound .full .full
        (alone ++ [attestingWith 6 first claimingGarbage])
        (fun _ _ _ s => attestedAndClosed 1000 0 garbage (numbers.hash firstMessage) s) := by
  refine ⟨fun h => ?_, by decide⟩
  obtain ⟨w, body, hopens, _⟩ := h ⟨0, 0, 0, [], 0⟩ (ask first 5 firstMessage).proof rfl
  have hopens : opensHonestly (fun r o => (toy.leaf r o).map id) 4 0 0 w.path w.key = true :=
    hopens
  simp [opensHonestly] at hopens

/-! ### The encryption equations, with an honest membership

The four refutations of `Toy.lean` drop one group of the encryption equations.
They hold unchanged next to an honest membership: the path opens the root at
position zero to the key, the weakened equations hold for that key, and the
secret derived for position zero recovers a plaintext with another hash. -/

open VerifiableEncryption.Toy in
theorem with_an_honest_membership_the_ephemeral_binding_is_necessary :
    let key : Nat × Nat := (1000, 0)
    let w : Witness numbers := ⟨5, firstMessage⟩
    let fake : Nat := 2
    let body := mask numbers (numbers.coordinate (numbers.smul 5 (point key))) fake 0 firstMessage
    let s : Statement numbers := ⟨point key, fake, numbers.digest body, numbers.hash firstMessage⟩
    honest.opens 100000 0 (beside toy.leaf 4 100000 0) key = true ∧
      CircuitWithoutEphemeralBinding s w body ∧
      numbers.hash (decrypt numbers (secret 1000 0) ⟨fake, body⟩) ≠ s.plaintextHash := by
  simp only [CircuitWithoutEphemeralBinding]
  decide

open VerifiableEncryption.Toy in
theorem with_an_honest_membership_the_masking_is_necessary :
    let key : Nat × Nat := (1000, 0)
    let w : Witness numbers := ⟨5, firstMessage⟩
    let body : List Nat := [0, 0, 0]
    let s : Statement numbers :=
      ⟨point key, numbers.smul 5 1, numbers.digest body, numbers.hash firstMessage⟩
    honest.opens 100000 0 (beside toy.leaf 4 100000 0) key = true ∧
      CircuitWithoutMasking s w body ∧
      numbers.hash (decrypt numbers (secret 1000 0) ⟨s.ephemeral, body⟩) ≠ s.plaintextHash := by
  simp only [CircuitWithoutMasking]
  decide

open VerifiableEncryption.Toy in
theorem with_an_honest_membership_the_digest_binding_is_necessary :
    let key : Nat × Nat := (1000, 0)
    let w : Witness numbers := ⟨5, firstMessage⟩
    let body := (encrypt numbers (point key) 5 firstMessage).body
    let other : List Nat := [1, 2, 3]
    let s : Statement numbers :=
      ⟨point key, numbers.smul 5 1, numbers.digest other, numbers.hash firstMessage⟩
    honest.opens 100000 0 (beside toy.leaf 4 100000 0) key = true ∧
      CircuitWithoutDigest s w body ∧
      numbers.hash (decrypt numbers (secret 1000 0) ⟨s.ephemeral, other⟩) ≠ s.plaintextHash := by
  simp only [CircuitWithoutDigest]
  decide

open VerifiableEncryption.Toy in
theorem with_an_honest_membership_the_hash_binding_is_necessary :
    let key : Nat × Nat := (1000, 0)
    let w : Witness numbers := ⟨5, firstMessage⟩
    let body := (encrypt numbers (point key) 5 firstMessage).body
    let s : Statement numbers := ⟨point key, numbers.smul 5 1, numbers.digest body, 0⟩
    honest.opens 100000 0 (beside toy.leaf 4 100000 0) key = true ∧
      CircuitWithoutHash s w body ∧
      numbers.hash (decrypt numbers (secret 1000 0) ⟨s.ephemeral, body⟩) ≠ s.plaintextHash := by
  simp only [CircuitWithoutHash]
  decide

/-! ## The commitment, the provisioning and the derivation -/

/-- Weakened premise: a root the key holder signs for that does not hold the
derived keys. The full rule and the full policy accept the story, the sender
encrypts to the key the checkpoint offers, the verifier's check passes, and the
secret derived for that checkpoint and position does not open the ciphertext.
Nothing on chain can tell. -/
theorem a_wrongly_provisioned_key_is_attested_and_stays_closed :
    (ran [funding, onboard 0 misprovisioned, attesting 6 misprovisioned 5 firstMessage]).any
      (fun s =>
        !decide (Provisioned toy derive s.state.history) &&
          attestedAndClosed 1000 0 (ciphertext misprovisioned 5 firstMessage)
            (numbers.hash firstMessage) s) = true := by
  decide

/-- An opening that also accepts one more path, to one more key, at every
offset. -/
def opensAmbiguously (leaf : Root → Nat → Option (Nat × Nat)) (capacity : Nat) (root : Root)
    (offset : Nat) (path : List Nat) (key : Nat × Nat) : Bool :=
  opensHonestly leaf capacity root offset path key || (path == [0] && key == (9999, 0))

/-- Weakened premise: a root that does not bind a position. Two paths open
position zero to two keys, and a sound proof for the second key passes. -/
theorem an_ambiguous_opening_lets_another_key_pass :
    ¬ (scheme toy id { opens := opensAmbiguously }).PathsBind ∧
      Refutes toy id { opens := opensAmbiguously } .sound .full .full
        (alone ++ [attestingWith 6 first (askFor (9999, 0) [0] first 5 firstMessage)])
        (fun _ _ _ s =>
          attestedAndClosed 1000 0 (sealed (9999, 0) 5 firstMessage)
            (numbers.hash firstMessage) s) := by
  refine ⟨fun h => ?_, by decide⟩
  exact absurd
    (h 100000 0 (beside toy.leaf 4 100000 0) [0] (1000, 0) (9999, 0) (by decide) (by decide))
    (by decide)

/-- An opening that knows nothing of the leaves: one path, to one key, at every
offset of every root. -/
def opensOffTheTree (_ : Root → Nat → Option (Nat × Nat)) (_ : Nat) (_ : Root) (_ : Nat)
    (path : List Nat) (key : Nat × Nat) : Bool :=
  path == [0] && key == (9999, 0)

/-- Weakened premise: the key a root holds has no path, and a path leads to a
key the root does not hold. The root still binds each position to one key, and
a sound proof for that key passes although the key holder never installed
it. -/
theorem a_path_to_a_key_the_root_does_not_hold_lets_that_key_pass :
    ¬ (scheme toy id { opens := opensOffTheTree }).LeavesOpen ∧
      (scheme toy id { opens := opensOffTheTree }).PathsBind ∧
      Refutes toy id { opens := opensOffTheTree } .sound .full .full
        (alone ++ [attestingWith 6 first (askFor (9999, 0) [0] first 5 firstMessage)])
        (fun _ _ _ s =>
          attestedAndClosed 1000 0 (sealed (9999, 0) 5 firstMessage)
            (numbers.hash firstMessage) s) := by
  refine ⟨fun h => ?_, ?_, by decide⟩
  · obtain ⟨path, hpath⟩ := h 100000 0 (1000, 0) (by decide)
    have hpath : (path == [0] && ((1000, 0) : Nat × Nat) == (9999, 0)) = true := hpath
    simp at hpath
  · intro root offset path path' key key' h h'
    have h : (path == [0] && key == (9999, 0)) = true := h
    have h' : (path' == [0] && key' == (9999, 0)) = true := h'
    simp only [Bool.and_eq_true, beq_iff_eq] at h h'
    rw [h.2, h'.2]

/-- A secret that is not the one behind the derived public key. -/
def otherSecret (identity : Identity) (position : Nat) : Nat := secret identity position + 1

/-- Weakened premise: the derived public key is not the public key of the
secret the key holder derives. The honest mint passes the verifier's check and
that secret does not open it. -/
theorem a_secret_that_is_not_behind_the_key_does_not_open :
    ¬ honest.DerivesFrom derive otherSecret ∧
      (ran (alone ++ [firstMint])).any (fun s =>
        attests 1000 0 firstCiphertext (numbers.hash firstMessage) s &&
          numbers.hash (decrypt numbers (otherSecret 1000 0) firstCiphertext) !=
            numbers.hash firstMessage) = true := by
  refine ⟨fun h => absurd (h 1000 0) (by decide), by decide⟩

/-! ## The genuine spend, in the same transaction, under the expected policy -/

/-- Accept the data of a checkpoint without its token, and a stranger attests
under the first sender's identity with a root of its own: the verifier's check
passes for that identity, and the key holder's secret does not open the
ciphertext. -/
theorem a_lookalike_that_attests_opens_under_a_root_of_its_own :
    Refutes toy id {} .sound (.without (.recognition .holdsOneNamedUnit)) .full
      [ funding,
        ({ inputs := [{ reference := 3 }],
           outputs := [{ address := 100, ada := 5, data := some strangers }],
           signers := [66] } : Tx),
        { tx :=
            { inputs := [{ reference := 6, action := some .attest }]
              outputs := [{ address := 100, ada := 5, data := some (advanced strangers) },
                unitTo strangers]
              mint := [.attestation 1000 0]
              signers := [66] }
          asked := some (askFor (4242, 0) (beside toy.leaf 4 424200 0) strangers 5 firstMessage) } ]
      (fun _ _ _ s =>
        attestedAndClosed 1000 0 (sealed (4242, 0) 5 firstMessage)
          (numbers.hash firstMessage) s) := by
  decide

/-- The first sender's record under a root it chose itself. -/
def selfInstalled : Checkpoint := { first with root := 424200, rangeEnd := 4 }

/-- Let a refill go without the key holder's signature, and the sender installs
a root of its own and attests under it: the key holder's secret does not open
the ciphertext. -/
theorem a_root_the_sender_installs_alone_cannot_be_opened :
    Refutes toy id {} .sound (.without (.refill .keyHolderSigns)) .full
      (alone ++
        [ (({ refill 6 first 4 with outputs := [locked selfInstalled], signers := [7] } : Tx) :
            Sent),
          attestingWith 7 selfInstalled
            (askFor (4242, 0) (beside toy.leaf 4 424200 0) selfInstalled 5 firstMessage) ])
      (fun _ _ _ s =>
        attestedAndClosed 1000 0 (sealed (4242, 0) 5 firstMessage)
          (numbers.hash firstMessage) s) := by
  decide

/-- Weakened ledger premise: a script is shown another transaction's spends.
After the honest mint a stranger mints the unit again with a request for
garbage. The policy finds no checkpoint in the stranger's transaction and so
checks nothing. -/
theorem a_spend_of_another_transaction_lets_a_stranger_attest_garbage :
    Refutes toy id {} { scriptsSeeTheirOwnTransaction := false } .full .full
      (alone ++
        [ firstMint,
          { tx :=
              { inputs := [{ reference := 3 }]
                outputs := [{ address := 266, tokens := [.attestation 1000 0] }]
                mint := [.attestation 1000 0]
                signers := [66] }
            asked := some claimingGarbage } ])
      (fun _ _ _ s => attestedAndClosed 1000 0 garbage (numbers.hash firstMessage) s) := by
  decide

/-- Weakened ledger premise: a token is minted without running its policy. The
owner mints a unit named after garbage, and no proof was checked. -/
theorem a_unit_minted_without_its_policy_attests_garbage :
    Refutes toy id {} { mintingRunsThePolicy := false } .full .full
      (alone ++ [attestingWith 6 first claimingGarbage])
      (fun _ _ _ s => attestedAndClosed 1000 0 garbage (numbers.hash firstMessage) s) := by
  decide

/-- The same rules with a stranger as key holder: another deployment, and so
another policy. -/
abbrev elsewhere : Setting := { toy with keyHolder := 66 }

/-- The stranger's own checkpoint in that deployment, created from output 3. -/
def itsOwn : Checkpoint :=
  { identity := 1003, owner := 66, root := 424200, rangeStart := 0, rangeEnd := 2, counter := 0,
    payee := 266 }

/-- A mint under another key holder's policy is not a mint under the expected
one. In a deployment whose key holder is a stranger, the stranger onboards
itself and attests. A verifier that reads that policy's mint history finds the
name, and the expected key holder's secret does not open the ciphertext. Under
the expected policy the same story is refused at the onboarding. -/
theorem a_mint_under_another_policy_is_not_the_expected_mint :
    Refutes elsewhere id {} .sound .full .full
      [ funding, ({ onboard 3 itsOwn with signers := [66] } : Tx),
        attestingWith 6 itsOwn
          (askFor (4242, 0) (beside toy.leaf 4 424200 0) itsOwn 5 firstMessage) ]
      (fun _ _ _ s =>
        attestedAndClosed 1003 0 (sealed (4242, 0) 5 firstMessage)
          (numbers.hash firstMessage) s) := by
  decide

/-! ## Every attested position has a provisioned secret -/

/-- A tree with padding: under every root the first two leaves hold the derived
keys, and the two spare leaves hold keys nobody derived for them. -/
abbrev padded : Setting :=
  { toy with
    leaf := fun root offset =>
      if 100000 ≤ root ∧ offset < 2 then some (root / 100, root % 100 + offset)
      else if 100000 ≤ root ∧ offset < 4 then some (9999, offset) else none }

instance : DecidableEq padded.PublicKey := inferInstanceAs (DecidableEq (Nat × Nat))

/-- A weaker bound: the position has a leaf in the tree, whatever the installed
end. -/
def withinTheTree (S : Setting) (read : S.PublicKey → Nat × Nat) (parts : Parts)
    (ctx : Context) (_ : Option (Request (scheme S read parts))) : Bool :=
  decide (∀ sp ∈ ctx.attesting S,
    sp.data.rangeStart ≤ sp.data.counter ∧ sp.data.counter < sp.data.rangeStart + S.capacity)

/-- The first sender uses its two positions and then encrypts to the spare leaf
at offset two. -/
def intoThePadding : List Sent :=
  [ funding, onboard 0 first,
    attestingWith 6 first (askFor (1000, 0) (beside padded.leaf 4 100000 0) first 5 firstMessage),
    attestingWith 7 (advanced first)
      (askFor (1000, 1) (beside padded.leaf 4 100000 1) (advanced first) 6 secondMessage),
    attestingWith 9 usedUp
      (askFor (9999, 2) (beside padded.leaf 4 100000 2) usedUp 7 thirdMessage) ]

/-- Check the position against the tree and not against the installed end, and
a mint past the end is accepted. The provisioning premise holds, since it
covers the two positions of the range and no padding. The proof verifies for
the spare leaf, the verifier's check passes for position two, and the secret
derived for position two does not open the ciphertext. The full range check
refuses that mint and accepts the two before it. -/
theorem a_mint_past_the_end_uses_a_key_nobody_provisioned :
    (runUnder padded id {} .sound .full
        (.replacing .positionIsInTheRange (withinTheTree padded id {})) intoThePadding).any
        (fun s =>
          decide (Provisioned padded derive s.state.history) && s.state.unitsAt 1000 2 == 1 &&
            attestedAndClosed 1000 2 (sealed (9999, 2) 7 thirdMessage)
              (numbers.hash thirdMessage) s) = true ∧
      (runUnder padded id {} .sound .full .full intoThePadding).isNone = true ∧
      (runUnder padded id {} .sound .full .full (intoThePadding.take 4)).any
        (fun s => decide (Provisioned padded derive s.state.history)) = true := by
  decide

/-! ## A public key encrypts at most one mint unit -/

/-- A tree that holds one key at every position of an identity. -/
abbrev flat : Setting :=
  { toy with
    leaf := fun root offset => if 100000 ≤ root ∧ offset < 4 then some (root / 100, 0) else none }

instance : DecidableEq flat.PublicKey := inferInstanceAs (DecidableEq (Nat × Nat))

/-- A derivation that forgets the position, and its secrets. -/
def flatDerive (identity : Identity) (_ : Nat) : Nat × Nat := (identity, 0)
def flatSecret (identity : Identity) (_ : Nat) : Nat := secret identity 0

/-- The first sender attests positions zero and one, both under the one key. -/
def twiceToOneKey : List Sent :=
  [ funding, onboard 0 first,
    attestingWith 6 first (askFor (1000, 0) (beside flat.leaf 4 100000 0) first 5 firstMessage),
    attestingWith 7 (advanced first)
      (askFor (1000, 0) (beside flat.leaf 4 100000 1) (advanced first) 6 secondMessage) ]

/-- Weakened premise: a derivation that gives two positions one key. The roots
hold the derived keys, both counters are spent correctly, each position has its
one unit, and the two accepted mints use the same public key: one secret opens
both ciphertexts. -/
theorem a_key_reused_at_two_positions_encrypts_two_mints :
    ¬ Separates (fun identity position => (scheme flat id).point (flatDerive identity position)) ∧
      (runUnder flat id {} .sound .full .full twiceToOneKey).any (fun s =>
        decide (Provisioned flat flatDerive s.state.history) &&
          s.state.unitsAt 1000 0 == 1 && s.state.unitsAt 1000 1 == 1 &&
          s.mints.map (fun m => point m.2.proof.key) == [2001, 2001] &&
          numbers.hash (decrypt numbers (flatSecret 1000 0) (sealed (1000, 0) 5 firstMessage)) ==
            numbers.hash firstMessage &&
          numbers.hash (decrypt numbers (flatSecret 1000 1) (sealed (1000, 0) 6 secondMessage)) ==
            numbers.hash secondMessage) = true := by
  refine ⟨fun h => absurd (h 1000 0 1000 1 rfl).2 (by decide), by decide⟩

/-! ## An honest sender with a key left can attest -/

/-- A stricter bound that leaves out the last position of the range. -/
def beforeTheLastLeaf (ctx : Context) (_ : Option (Request (scheme toy id {}))) : Bool :=
  decide (∀ sp ∈ ctx.attesting toy,
    sp.data.rangeStart ≤ sp.data.counter ∧ sp.data.counter + 1 < sp.data.rangeEnd)

/-- Exclude the last leaf with a stricter bound, and an honest sender loses a
valid step: the mint of position zero is accepted, and the mint of position
one, the last of the range, is refused although its key was installed. -/
theorem a_stricter_bound_costs_the_last_leaf :
    turnedDown (alone ++ [firstMint, attesting 7 (advanced first) 6 secondMessage]) = false ∧
      (runUnder toy id {} .sound .full (.replacing .positionIsInTheRange beforeTheLastLeaf)
        (alone ++ [firstMint])).isSome = true ∧
      (runUnder toy id {} .sound .full (.replacing .positionIsInTheRange beforeTheLastLeaf)
        (alone ++ [firstMint, attesting 7 (advanced first) 6 secondMessage])).isNone = true := by
  decide

/-- An opening with no path. -/
def opensNothing (_ : Root → Nat → Option (Nat × Nat)) (_ : Nat) (_ : Root) (_ : Nat)
    (_ : List Nat) (_ : Nat × Nat) : Bool := false

/-- Weakened premise: a leaf without a path. The checkpoint is live with a key
left, and the honest mint is refused: no witness has a path, so no proof
verifies. -/
theorem without_a_path_an_honest_sender_cannot_attest :
    ¬ (scheme toy id { opens := opensNothing }).LeavesOpen ∧
      (runUnder toy id { opens := opensNothing } .sound .full .full alone).isSome = true ∧
      (runUnder toy id { opens := opensNothing } .sound .full .full
        (alone ++ [firstMint])).isNone = true ∧
      turnedDown (alone ++ [firstMint]) = false := by
  refine ⟨fun h => ?_, by decide⟩
  obtain ⟨path, hpath⟩ := h 100000 0 (1000, 0) (by decide)
  exact Bool.false_ne_true hpath

/-- A verifier that accepts nothing. -/
def verifiesNothing (_ : Root → Nat → List Nat → Nat × Nat → Bool)
    (_ : PublicStatement numbers) (_ : Shown) : Bool := false

/-- Weakened premise: a proof system that is not complete. The honest witness
satisfies the relation and no proof verifies, so the honest mint is refused. -/
theorem without_completeness_an_honest_sender_cannot_attest :
    ¬ (scheme toy id { verify := verifiesNothing }).Complete ∧
      (runUnder toy id { verify := verifiesNothing } .sound .full .full alone).isSome = true ∧
      (runUnder toy id { verify := verifiesNothing } .sound .full .full
        (alone ++ [firstMint])).isNone = true ∧
      turnedDown (alone ++ [firstMint]) = false := by
  refine ⟨fun h => ?_, by decide⟩
  obtain ⟨π, hπ⟩ := h
    ⟨100000, 0, firstCiphertext.ephemeral, firstCiphertext.body, numbers.hash firstMessage⟩
    ⟨(1000, 0), beside toy.leaf 4 100000 0, 5, firstMessage⟩ firstCiphertext.body
    ⟨by decide, by decide⟩
  exact Bool.false_ne_true hπ

/-- The first sender's honest mint as `attestingTx` builds it, funded with
output 4 and with output 5 as collateral. -/
def funded : Sent :=
  { tx := attestingTx toy 6 20 first [4] [5] (wallet 7), asked := some (ask first 5 firstMessage) }

/-- A transaction that spends one ordinary output. -/
def spend (reference : Nat) : Tx :=
  { inputs := [{ reference := reference }], outputs := [plain 207], signers := [7] }

/-- Missing funding: the honest mint is accepted while its funding input and
its collateral are unspent. Once another transaction has spent the funding
input, or the collateral, the same mint cannot be built: the ledger refuses
it. -/
theorem without_its_funding_or_its_collateral_an_honest_mint_cannot_be_built :
    turnedDown (alone ++ [funded]) = false ∧
      turnedDown (alone ++ [(spend 4 : Sent), funded]) = true ∧
      turnedDown (alone ++ [(spend 5 : Sent), funded]) = true := by
  decide

/-- The first sender's checkpoint under a new signing key. -/
def handedOver : Checkpoint := { first with owner := 8 }

/-- Missing consent: the honest mint without the owner's signature is refused,
and after a change of owner the same mint signed by the former key is refused
while the one signed by the current key is accepted. -/
theorem without_the_owners_signature_an_honest_mint_cannot_be_built :
    turnedDown (alone ++ [{ firstMint with tx := { firstMint.tx with signers := [] } }]) = true ∧
      turnedDown (alone ++ [(changeOwner 6 first 8 : Sent),
        { attesting 7 handedOver 5 firstMessage with
          tx := { (attest 7 handedOver) with signers := [7] } }]) = true ∧
      turnedDown (alone ++ [(changeOwner 6 first 8 : Sent),
        attesting 7 handedOver 5 firstMessage]) = false := by
  decide

/-! ## A burn keeps an earlier match -/

/-- A weakened verifier: it looks for a unit with the name that some output
still holds, and not for the mint. -/
def stillHeld {S : Setting} {K : Scheme numbers S} (identity : Identity) (position : Nat)
    (ct : Ciphertext numbers) (plaintextHash : Nat) (s : Chain K) : Bool :=
  s.mints.any fun m =>
    decide (m.2.name = K.name identity position ct.ephemeral (numbers.digest ct.body)
      plaintextHash) &&
      m.1.units.any fun u => s.state.unspent.any fun e =>
        e.2.tokens.contains (.attestation u.1 u.2)

/-- Let a burn erase its mint, and the earlier result disappears: a verifier
that looks for the token finds it before the burn and not after, while the
verifier that reads the mint history still finds the mint. -/
theorem a_verifier_that_looks_for_the_token_loses_a_burned_mint :
    (ran worked).any (stillHeld 1000 0 firstCiphertext (numbers.hash firstMessage)) = true ∧
      (ran (worked ++ [(burnTheFirstUnit : Sent)])).any (fun s =>
        !stillHeld 1000 0 firstCiphertext (numbers.hash firstMessage) s &&
          attests 1000 0 firstCiphertext (numbers.hash firstMessage) s) = true := by
  decide

end VerifiableEncryption.Checkpoints.Toy
