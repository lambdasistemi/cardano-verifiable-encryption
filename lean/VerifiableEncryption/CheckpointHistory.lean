import VerifiableEncryption.Checkpoint

/-!
# Checkpoints: what every reachable history satisfies

Every theorem here is about the full rule (`Rules.full`) on a ledger that keeps
its premises (`Ledger.Premises`). The hash that names a checkpoint is assumed
to bind the output reference (`Setting.HashBinds`) where an identity has to be
unique. The commitment and derivation premises appear only in the theorems
about keys.

The proofs go through one invariant of reachable states (`Invariant`) and one
description of an accepted transaction (`Accepted`).
-/

namespace VerifiableEncryption.Checkpoints

/-! ## Lists of outputs and tokens -/

private theorem tokensOf_append (l₁ l₂ : List (Nat × Output)) :
    tokensOf (l₁ ++ l₂) = tokensOf l₁ ++ tokensOf l₂ := by
  induction l₁ with
  | nil => rfl
  | cons e es ih => simp [tokensOf, ih, List.append_assoc]

private theorem count_tokensOf_filter (a : Asset) (p : Nat × Output → Bool)
    (l : List (Nat × Output)) :
    (tokensOf (l.filter p)).count a + (tokensOf (l.filter (fun e => !p e))).count a =
      (tokensOf l).count a := by
  induction l with
  | nil => rfl
  | cons e es ih =>
    cases hp : p e <;> simp [hp, tokensOf, List.count_append] <;> omega

private theorem tokensOf_label (os : List Output) :
    ∀ n m, tokensOf (label n os) = tokensOf (label m os) := by
  induction os with
  | nil => intro _ _; rfl
  | cons o os ih => intro n m; simp [label, tokensOf, ih (n + 1) (m + 1)]

private theorem mem_label {os : List Output} :
    ∀ {n : Nat} {e : Nat × Output}, e ∈ label n os →
      n ≤ e.1 ∧ e.1 < n + os.length ∧ e.2 ∈ os := by
  induction os with
  | nil => intro n e h; cases h
  | cons o os ih =>
    intro n e h
    simp only [label, List.mem_cons] at h
    rcases h with rfl | h
    · simp
    · obtain ⟨h1, h2, h3⟩ := ih h
      exact ⟨by omega, by simp only [List.length_cons]; omega, List.mem_cons_of_mem _ h3⟩

private theorem label_mem {os : List Output} {o : Output} (h : o ∈ os) :
    ∀ n, ∃ r, (r, o) ∈ label n os := by
  induction os with
  | nil => cases h
  | cons o' os ih =>
    intro n
    rcases List.mem_cons.mp h with rfl | h
    · exact ⟨n, by simp [label]⟩
    · obtain ⟨r, hr⟩ := ih h (n + 1)
      exact ⟨r, by simp [label, hr]⟩

private theorem count_le_tokensOf {a : Asset} {l : List (Nat × Output)}
    {e : Nat × Output} (h : e ∈ l) : e.2.tokens.count a ≤ (tokensOf l).count a := by
  induction l with
  | nil => cases h
  | cons x xs ih =>
    simp only [tokensOf, List.count_append]
    rcases List.mem_cons.mp h with rfl | h
    · omega
    · have := ih h; omega

private theorem count_two_le_tokensOf {a : Asset} {l : List (Nat × Output)}
    {e₁ e₂ : Nat × Output} (h₁ : e₁ ∈ l) (h₂ : e₂ ∈ l) (hne : e₁ ≠ e₂) :
    e₁.2.tokens.count a + e₂.2.tokens.count a ≤ (tokensOf l).count a := by
  induction l with
  | nil => cases h₁
  | cons x xs ih =>
    simp only [tokensOf, List.count_append]
    rcases List.mem_cons.mp h₁ with rfl | h₁'
    · rcases List.mem_cons.mp h₂ with rfl | h₂'
      · exact absurd rfl hne
      · have := count_le_tokensOf (a := a) h₂'; omega
    · rcases List.mem_cons.mp h₂ with rfl | h₂'
      · have := count_le_tokensOf (a := a) h₁'; omega
      · have := ih h₁' h₂'; omega

private theorem holder_of_count_pos {a : Asset} {l : List (Nat × Output)}
    (h : 0 < (tokensOf l).count a) : ∃ e ∈ l, a ∈ e.2.tokens := by
  induction l with
  | nil => simp [tokensOf] at h
  | cons x xs ih =>
    simp only [tokensOf, List.count_append] at h
    by_cases hx : a ∈ x.2.tokens
    · exact ⟨x, List.mem_cons_self, hx⟩
    · have h0 : x.2.tokens.count a = 0 := List.count_eq_zero.mpr hx
      obtain ⟨e, he, hea⟩ := ih (by omega)
      exact ⟨e, List.mem_cons_of_mem _ he, hea⟩

private theorem count_pos_of_mem {a : Asset} {l : List Asset} (h : a ∈ l) : 0 < l.count a :=
  List.count_pos_iff.mpr h

private theorem Balanced.count_eq {α : Type} [BEq α] [LawfulBEq α] {l r : List α} (h : Balanced l r)
    (x : α) : l.count x = r.count x := by
  by_cases hx : x ∈ l ++ r
  · exact h x hx
  · rw [List.mem_append, not_or] at hx
    rw [List.count_eq_zero.mpr hx.1, List.count_eq_zero.mpr hx.2]

private theorem count_units (identity : Identity) (position : Nat) (mint : List Asset) :
    (mint.filterMap Asset.unit?).count (identity, position) =
      mint.count (.attestation identity position) := by
  induction mint with
  | nil => rfl
  | cons a as ih =>
    cases a with
    | checkpoint i => simp [Asset.unit?, ih]
    | other p n => simp [Asset.unit?, ih]
    | attestation i p =>
      simp only [List.filterMap_cons, Asset.unit?, List.count_cons, ih]
      by_cases h : i = identity ∧ p = position
      · obtain ⟨rfl, rfl⟩ := h; simp
      · have h1 : ((i, p) == (identity, position)) = false := by
          simp only [beq_eq_false_iff_ne, ne_eq, Prod.mk.injEq]; exact h
        have h2 : (Asset.attestation i p == Asset.attestation identity position) = false := by
          simp only [beq_eq_false_iff_ne, ne_eq, Asset.attestation.injEq]; exact h
        simp [h1, h2]

private theorem mem_onboards {identity : Identity} {mint : List Asset} :
    identity ∈ mint.filterMap Asset.onboards? ↔ .checkpoint identity ∈ mint := by
  simp only [List.mem_filterMap]
  constructor
  · rintro ⟨a, ha, h⟩
    cases a <;> simp [Asset.onboards?] at h
    subst h; exact ha
  · intro h; exact ⟨_, h, rfl⟩

/-! ## What the validator judges -/

private theorem judge_eq_some {S : Setting} {ctx : Context} {e : Nat × Output}
    {sp : Spend} :
    ctx.judge S e = some sp ↔
      e.2.address = S.protectedAddress ∧ e.2.data = some sp.data ∧
        ctx.tx.actionOn e.1 = some sp.action ∧ sp.reference = e.1 ∧ sp.output = e.2 := by
  unfold Context.judge
  constructor
  · intro h
    split at h
    · rename_i haddr
      cases hd : e.2.data with
      | none => simp [hd] at h
      | some c =>
        cases ha : ctx.tx.actionOn e.1 with
        | none => simp [hd, ha] at h
        | some a =>
          simp [hd, ha] at h
          subst h
          exact ⟨haddr, rfl, rfl, rfl, rfl⟩
    · cases h
  · rintro ⟨haddr, hd, ha, hr, ho⟩
    cases sp
    simp only at hd ha hr ho
    subst hr ho
    simp [haddr, hd, ha]

private theorem mem_spends {S : Setting} {ctx : Context} {sp : Spend}
    (hv : ctx.validatorRuns = true) :
    sp ∈ ctx.spends S ↔
      (sp.reference, sp.output) ∈ ctx.spent ∧ sp.output.address = S.protectedAddress ∧
        sp.output.data = some sp.data ∧ ctx.tx.actionOn sp.reference = some sp.action := by
  unfold Context.spends
  rw [if_pos hv, List.mem_filterMap]
  constructor
  · rintro ⟨e, he, h⟩
    obtain ⟨h1, h2, h3, h4, h5⟩ := judge_eq_some.mp h
    rw [h4, h5]
    exact ⟨he, h1, h2, h3⟩
  · rintro ⟨he, h1, h2, h3⟩
    exact ⟨_, he, judge_eq_some.mpr ⟨h1, h2, h3, rfl, rfl⟩⟩

private theorem mem_transferring {S : Setting} {ctx : Context} {sp : Spend} {k : KeyHash} :
    (sp, k) ∈ ctx.transferring S ↔ sp ∈ ctx.spends S ∧ sp.action = .changeOwner k := by
  unfold Context.transferring
  rw [List.mem_filterMap]
  constructor
  · rintro ⟨sp', hsp', h⟩
    cases ha : sp'.action <;> simp [ha] at h
    obtain ⟨rfl, rfl⟩ := h
    exact ⟨hsp', ha⟩
  · rintro ⟨hsp, ha⟩
    exact ⟨sp, hsp, by simp [ha]⟩

/-! ## An accepted transaction and the invariant of reachable states -/

private theorem Obligation.mem_all (o : Obligation) : o ∈ Obligation.all := by
  cases o <;> first | decide | (rename_i check; cases check <;> decide)

/-- What acceptance under the full rule and the ledger premises amounts to:
the scripts saw the unspent outputs the transaction spends and nothing of other
transactions, both scripts ran, tokens are conserved, every protected spend
was judged, and every obligation holds. -/
structure Accepted (S : Setting) (s : State) (ctx : Context) : Prop where
  spent_eq : ctx.spent = s.unspent.filter (fun e => ctx.tx.spends e.1)
  elsewhere_eq : ctx.elsewhere = []
  validatorRuns : ctx.validatorRuns = true
  policyRuns : ctx.policyRuns = true
  conserved : ∀ a, (tokensOf ctx.spent).count a + ctx.tx.mint.count a =
    (tokensOf (label 0 ctx.tx.outputs)).count a + ctx.tx.burn.count a
  net : ∀ a ∈ ctx.tx.mint, a ∉ ctx.tx.burn
  holds : ∀ o : Obligation, o.holds S ctx = true

private theorem accepted_of_accepts {S : Setting} {L : Ledger} {s : State} {tx : Tx}
    (hL : L.Premises) (h : accepts S L Rules.full s tx = true) :
    Accepted S s (L.shows S s tx) := by
  unfold accepts at h
  rw [Bool.and_eq_true] at h
  obtain ⟨hadmits, haccept⟩ := h
  unfold Ledger.admits at hadmits
  simp only [Bool.and_eq_true, decide_eq_true_eq, hL.tokensAreConserved, hL.mintIsNet,
    Bool.not_true, Bool.false_or] at hadmits
  unfold Rules.accept at haccept
  simp only [Bool.and_eq_true, List.all_eq_true, Rules.full, Bool.not_true, Bool.false_or]
    at haccept
  obtain ⟨hall, _⟩ := haccept
  have hv : (L.shows S s tx).validatorRuns = true := hL.spendingRunsTheValidator
  refine
    { spent_eq := by simp [Ledger.shows, Ledger.spendable, hL.outputsAreSpentOnce]
      elsewhere_eq := by simp [Ledger.shows, hL.scriptsSeeTheirOwnTransaction]
      validatorRuns := hv
      policyRuns := hL.mintingRunsThePolicy
      conserved := ?_
      net := hadmits.2
      holds := fun o => hall o (Obligation.mem_all o) }
  · intro a
    have := hadmits.1.2.count_eq a
    simpa [List.count_append] using this

/-- Every spent output at the protected address carries data and an action. -/
private theorem Accepted.judged {S : Setting} {s : State} {ctx : Context}
    (A : Accepted S s ctx) :
    ∀ e ∈ ctx.spent, e.2.address = S.protectedAddress →
      e.2.data.isSome = true ∧ (ctx.tx.actionOn e.1).isSome = true :=
  of_decide_eq_true (A.holds (.recognition .carriesDataAndAnAction)) A.validatorRuns

/-- What every reachable state satisfies. -/
structure Invariant (S : Setting) (s : State) : Prop where
  /-- Every unspent output was numbered before now. -/
  numbered : ∀ e ∈ s.unspent, e.1 < s.created
  /-- No more checkpoint tokens are unspent than were minted. -/
  supply : ∀ identity,
    (tokensOf s.unspent).count (.checkpoint identity) ≤ s.minted.count (.checkpoint identity)
  /-- Each checkpoint token was minted at most once. -/
  once : ∀ identity, s.minted.count (.checkpoint identity) ≤ 1
  /-- The reference a started identity is named after is spent. -/
  consumed : ∀ identity, .checkpoint identity ∈ s.minted → ∀ r, S.identityOf r = identity →
    r < s.created ∧ ∀ e ∈ s.unspent, e.1 ≠ r
  /-- Every unspent output holding a checkpoint token is a genuine checkpoint. -/
  genuine : ∀ e ∈ s.unspent, ∀ identity, .checkpoint identity ∈ e.2.tokens →
    ∃ c, Genuine S e.2 c ∧ c.identity = identity
  ranged : ∀ e ∈ s.unspent, ∀ c, Genuine S e.2 c → c.WellRanged S
  installed : ∀ e ∈ s.unspent, ∀ c, Genuine S e.2 c → InstalledIn S s.history c
  counted : ∀ e ∈ s.unspent, ∀ c, Genuine S e.2 c → ∀ position,
    s.unitsAt c.identity position = if position < c.counter then 1 else 0
  unitsOnce : ∀ identity position, s.unitsAt identity position ≤ 1
  /-- A unit exists only for an identity that started. -/
  started : ∀ identity position,
    .attestation identity position ∈ s.minted → .checkpoint identity ∈ s.minted

section
variable {S : Setting} {s : State} {ctx : Context}

private theorem Accepted.spent_mem (A : Accepted S s ctx) {e : Nat × Output}
    (he : e ∈ ctx.spent) : e ∈ s.unspent ∧ ctx.tx.spends e.1 = true := by
  rw [A.spent_eq, List.mem_filter] at he; exact he

private theorem Accepted.mem_spent (A : Accepted S s ctx) {e : Nat × Output}
    (he : e ∈ s.unspent) (hs : ctx.tx.spends e.1 = true) : e ∈ ctx.spent := by
  rw [A.spent_eq, List.mem_filter]; exact ⟨he, hs⟩

/-- Every output the validator judged is a genuine checkpoint. -/
private theorem Accepted.spend_genuine (A : Accepted S s ctx) {sp : Spend}
    (hsp : sp ∈ ctx.spends S) : Genuine S sp.output sp.data := by
  obtain ⟨_, haddr, hdata, _⟩ := (mem_spends A.validatorRuns).mp hsp
  obtain ⟨hlen, hnamed⟩ :=
    of_decide_eq_true (A.holds (.recognition .holdsOneNamedUnit)) sp hsp
  have hpolicy :=
    of_decide_eq_true (A.holds (.recognition .unitIsUnderTheCheckpointPolicy)) sp hsp
  refine ⟨haddr, hdata, ?_⟩
  cases htokens : sp.output.tokens with
  | nil => simp [htokens] at hlen
  | cons a rest =>
    cases rest with
    | cons b rest => simp [htokens] at hlen
    | nil =>
      rw [htokens] at hnamed hpolicy
      rw [hpolicy a (by simp) (hnamed a (by simp))]

private theorem Accepted.spend_entry (A : Accepted S s ctx) {sp : Spend}
    (hsp : sp ∈ ctx.spends S) :
    (sp.reference, sp.output) ∈ s.unspent ∧ ctx.tx.spends sp.reference = true :=
  A.spent_mem ((mem_spends A.validatorRuns).mp hsp).1

private theorem Invariant.supply_le_one (I : Invariant S s) (identity : Identity) :
    (tokensOf s.unspent).count (.checkpoint identity) ≤ 1 :=
  Nat.le_trans (I.supply identity) (I.once identity)

/-- A spent output holding a checkpoint token was judged. -/
private theorem Accepted.spend_of_holder (I : Invariant S s) (A : Accepted S s ctx)
    {e : Nat × Output} {identity : Identity} (he : e ∈ ctx.spent)
    (hid : .checkpoint identity ∈ e.2.tokens) :
    ∃ sp ∈ ctx.spends S, sp.reference = e.1 ∧ sp.output = e.2 ∧ sp.data.identity = identity := by
  obtain ⟨heu, _⟩ := A.spent_mem he
  obtain ⟨c, hgen, hc⟩ := I.genuine e heu identity hid
  obtain ⟨_, ha⟩ := A.judged e he hgen.1
  obtain ⟨a, ha⟩ := Option.isSome_iff_exists.mp ha
  exact ⟨⟨e.1, e.2, c, a⟩, (mem_spends A.validatorRuns).mpr ⟨he, hgen.1, hgen.2.1, ha⟩,
    rfl, rfl, hc⟩

/-- A spent genuine checkpoint was judged, with its own data. -/
private theorem Accepted.spend_of_genuine (A : Accepted S s ctx)
    {e : Nat × Output} {c : Checkpoint} (he : e ∈ ctx.spent) (hgen : Genuine S e.2 c) :
    ∃ sp ∈ ctx.spends S, sp.reference = e.1 ∧ sp.output = e.2 ∧ sp.data = c ∧
      ctx.tx.actionOn e.1 = some sp.action := by
  obtain ⟨_, ha⟩ := A.judged e he hgen.1
  obtain ⟨a, ha⟩ := Option.isSome_iff_exists.mp ha
  exact ⟨⟨e.1, e.2, c, a⟩, (mem_spends A.validatorRuns).mpr ⟨he, hgen.1, hgen.2.1, ha⟩,
    rfl, rfl, rfl, ha⟩

/-- Two judged spends of one identity are the same spend. -/
private theorem Accepted.spend_unique (I : Invariant S s) (A : Accepted S s ctx)
    {sp₁ sp₂ : Spend} (h₁ : sp₁ ∈ ctx.spends S) (h₂ : sp₂ ∈ ctx.spends S)
    (hid : sp₁.data.identity = sp₂.data.identity) : sp₁ = sp₂ := by
  obtain ⟨_, _, hd₁, ha₁⟩ := (mem_spends A.validatorRuns).mp h₁
  obtain ⟨_, _, hd₂, ha₂⟩ := (mem_spends A.validatorRuns).mp h₂
  have hg₁ := A.spend_genuine h₁
  have hg₂ := A.spend_genuine h₂
  have hentry : (sp₁.reference, sp₁.output) = (sp₂.reference, sp₂.output) := by
    by_cases hne : (sp₁.reference, sp₁.output) = (sp₂.reference, sp₂.output)
    · exact hne
    · exfalso
      have h := count_two_le_tokensOf (a := Asset.checkpoint sp₁.data.identity)
        (A.spend_entry h₁).1 (A.spend_entry h₂).1 hne
      have hone := I.supply_le_one sp₁.data.identity
      have c₁ : sp₁.output.tokens.count (Asset.checkpoint sp₁.data.identity) = 1 := by
        rw [hg₁.2.2]; simp
      have c₂ : sp₂.output.tokens.count (Asset.checkpoint sp₁.data.identity) = 1 := by
        rw [hg₂.2.2, hid]; simp
      simp only at h
      omega
  simp only [Prod.mk.injEq] at hentry
  obtain ⟨hr, ho⟩ := hentry
  cases sp₁; cases sp₂
  simp only at hr ho hd₁ hd₂ ha₁ ha₂
  subst hr ho
  rw [hd₁] at hd₂
  rw [ha₁] at ha₂
  simp only [Option.some.injEq] at hd₂ ha₂
  subst hd₂ ha₂
  rfl

/-- A judged spend's identity has started. -/
private theorem Accepted.started_of_spend (I : Invariant S s) (A : Accepted S s ctx)
    {sp : Spend} (hsp : sp ∈ ctx.spends S) : .checkpoint sp.data.identity ∈ s.minted := by
  have h := count_le_tokensOf (a := Asset.checkpoint sp.data.identity) (A.spend_entry hsp).1
  have c : sp.output.tokens.count (Asset.checkpoint sp.data.identity) = 1 := by
    rw [(A.spend_genuine hsp).2.2]; simp
  have := I.supply sp.data.identity
  simp only at h
  exact List.count_pos_iff.mp (by omega)

/-- An identity whose token is minted now had not started. -/
private theorem Accepted.onboarded_is_new (I : Invariant S s) (A : Accepted S s ctx)
    {identity : Identity} (h : identity ∈ ctx.onboarded) : .checkpoint identity ∉ s.minted := by
  intro hstarted
  obtain ⟨e, he, heid⟩ :=
    of_decide_eq_true (A.holds (.onboarding .consumesTheNamedReference)) identity h
  exact (I.consumed identity hstarted e.1 heid).2 e (A.spent_mem he).1 rfl

private theorem Accepted.mem_onboarded (A : Accepted S s ctx) {identity : Identity} :
    identity ∈ ctx.onboarded ↔ .checkpoint identity ∈ ctx.tx.mint := by
  unfold Context.onboarded
  rw [if_pos A.policyRuns]
  exact mem_onboards

/-- What onboarding asks of an output that receives the new token. -/
private theorem Accepted.onboarding_locks (A : Accepted S s ctx) {identity : Identity}
    (hon : identity ∈ ctx.onboarded) {o : Output} (ho : o ∈ ctx.tx.outputs)
    (hid : .checkpoint identity ∈ o.tokens) :
    o.address = S.protectedAddress ∧ o.tokens = [.checkpoint identity] ∧
      o.data.map (·.identity) = some identity :=
  ⟨of_decide_eq_true (A.holds (.onboarding .locksItAtTheProtectedAddress)) identity hon o ho
      hid,
    of_decide_eq_true (A.holds (.onboarding .locksItAlone)) identity hon o ho hid,
    of_decide_eq_true (A.holds (.onboarding .namesItInItsData)) identity hon o ho hid⟩

private theorem Accepted.spent_supply (I : Invariant S s) (A : Accepted S s ctx)
    (identity : Identity) : (tokensOf ctx.spent).count (.checkpoint identity) ≤ 1 := by
  have h := count_tokensOf_filter (.checkpoint identity) (fun e => ctx.tx.spends e.1) s.unspent
  rw [← A.spent_eq] at h
  have := I.supply_le_one identity
  omega

/-- Where a checkpoint token in a new output comes from: onboarding, or the
continuing spend of the checkpoint that held it. -/
private theorem Accepted.token_provenance (I : Invariant S s) (A : Accepted S s ctx)
    {o : Output} {identity : Identity} (ho : o ∈ ctx.tx.outputs)
    (hid : .checkpoint identity ∈ o.tokens) :
    identity ∈ ctx.onboarded ∨
      ∃ sp ∈ ctx.continuing S, sp.data.identity = identity ∧ o ∈ ctx.successors sp := by
  have hcons := A.conserved (.checkpoint identity)
  have hout : 0 < (tokensOf (label 0 ctx.tx.outputs)).count (.checkpoint identity) := by
    obtain ⟨r, hr⟩ := label_mem ho 0
    have h1 := count_le_tokensOf (a := Asset.checkpoint identity) hr
    have h2 := count_pos_of_mem hid
    simp only at h1
    omega
  by_cases hm : Asset.checkpoint identity ∈ ctx.tx.mint
  · exact Or.inl (A.mem_onboarded.mpr hm)
  · right
    have hm0 := List.count_eq_zero.mpr hm
    obtain ⟨e, he, hea⟩ :=
      holder_of_count_pos (a := Asset.checkpoint identity) (l := ctx.spent) (by omega)
    obtain ⟨sp, hsp, _, _, hspid⟩ := A.spend_of_holder I he hea
    cases hcont : sp.action.continues with
    | true =>
      refine ⟨sp, List.mem_filter.mpr ⟨hsp, hcont⟩, hspid, List.mem_filter.mpr ⟨ho, ?_⟩⟩
      simp [Output.claims, hspid, hid]
    | false =>
      exfalso
      have hburn : Asset.checkpoint identity ∈ ctx.tx.burn := by
        cases ha : sp.action with
        | attest => simp [ha, Action.continues] at hcont
        | refill => simp [ha, Action.continues] at hcont
        | changeOwner k => simp [ha, Action.continues] at hcont
        | close =>
          have := of_decide_eq_true (A.holds (.close .burnsTheToken)) sp
            (List.mem_filter.mpr ⟨hsp, by simp [ha]⟩)
          rwa [hspid] at this
        | retire =>
          have := of_decide_eq_true (A.holds (.retirement .burnsTheToken)) sp
            (List.mem_filter.mpr ⟨hsp, by simp [ha]⟩)
          rwa [hspid] at this
      have hb := count_pos_of_mem hburn
      have := A.spent_supply I identity
      omega


private theorem mem_attesting {sp : Spend} :
    sp ∈ ctx.attesting S ↔ sp ∈ ctx.spends S ∧ sp.action = .attest := by
  unfold Context.attesting; rw [List.mem_filter, beq_iff_eq]

private theorem mem_refilling {sp : Spend} :
    sp ∈ ctx.refilling S ↔ sp ∈ ctx.spends S ∧ sp.action = .refill := by
  unfold Context.refilling; rw [List.mem_filter, beq_iff_eq]

private theorem mem_closing {sp : Spend} :
    sp ∈ ctx.closing S ↔ sp ∈ ctx.spends S ∧ sp.action = .close := by
  unfold Context.closing; rw [List.mem_filter, beq_iff_eq]

private theorem mem_retiring {sp : Spend} :
    sp ∈ ctx.retiring S ↔ sp ∈ ctx.spends S ∧ sp.action = .retire := by
  unfold Context.retiring; rw [List.mem_filter, beq_iff_eq]

private theorem mem_continuing {sp : Spend} :
    sp ∈ ctx.continuing S ↔ sp ∈ ctx.spends S ∧ sp.action.continues = true := by
  unfold Context.continuing; rw [List.mem_filter]

/-- The attesting spends of one identity and position are counted by the
checkpoint tokens spent. -/
private theorem count_attested_le (S : Setting) (ctx : Context) (identity : Identity)
    (position : Nat) :
    ∀ l : List (Nat × Output),
      (∀ e ∈ l, ∀ sp, ctx.judge S e = some sp →
        Asset.checkpoint sp.data.identity ∈ e.2.tokens) →
      ((((l.filterMap (ctx.judge S)).filter (fun sp => sp.action == .attest)).map
        (fun sp => (sp.data.identity, sp.data.counter))).count (identity, position)) ≤
        (tokensOf l).count (.checkpoint identity) := by
  intro l
  induction l with
  | nil => intro _; simp
  | cons e es ih =>
    intro h
    have ih := ih (fun e' he' => h e' (List.mem_cons_of_mem _ he'))
    simp only [tokensOf, List.count_append]
    cases hj : ctx.judge S e with
    | none => simp only [List.filterMap_cons, hj]; omega
    | some sp =>
      simp only [List.filterMap_cons, hj, List.filter_cons]
      split
      · simp only [List.map_cons, List.count_cons]
        split
        · rename_i heq
          simp only [beq_iff_eq, Prod.mk.injEq] at heq
          have hmem := h e List.mem_cons_self sp hj
          rw [heq.1] at hmem
          have := count_pos_of_mem hmem
          omega
        · omega
      · omega

private theorem Accepted.attested_count_le (I : Invariant S s) (A : Accepted S s ctx)
    (identity : Identity) (position : Nat) :
    (ctx.attestedHere S).count (identity, position) ≤ 1 := by
  have hgen : ∀ e ∈ ctx.spent, ∀ sp, ctx.judge S e = some sp →
      Asset.checkpoint sp.data.identity ∈ e.2.tokens := by
    intro e he sp hj
    have hsp : sp ∈ ctx.spends S := by
      unfold Context.spends
      rw [if_pos A.validatorRuns]
      exact List.mem_filterMap.mpr ⟨e, he, hj⟩
    have htokens := (A.spend_genuine hsp).2.2
    rw [(judge_eq_some.mp hj).2.2.2.2] at htokens
    rw [htokens]; simp
  have h := count_attested_le S ctx identity position ctx.spent hgen
  have := A.spent_supply I identity
  unfold Context.attestedHere Context.attesting Context.spends
  rw [if_pos A.validatorRuns]
  omega

/-- The one-to-one match, read for one identity and position. -/
private theorem Accepted.mint_count (A : Accepted S s ctx) (identity : Identity)
    (position : Nat) :
    ctx.tx.mint.count (.attestation identity position) =
      (ctx.attestedHere S).count (identity, position) := by
  have h := (of_decide_eq_true (A.holds .unitsMatchAttestingSpends)).1.count_eq
    (identity, position)
  rw [Context.units, count_units, Context.attested, A.elsewhere_eq, List.append_nil] at h
  exact h

private theorem Accepted.attesting_of_minted (A : Accepted S s ctx) {identity : Identity}
    {position : Nat} (h : .attestation identity position ∈ ctx.tx.mint) :
    ∃ sp ∈ ctx.attesting S, sp.data.identity = identity ∧ sp.data.counter = position := by
  have hc := count_pos_of_mem h
  rw [A.mint_count] at hc
  unfold Context.attestedHere at hc
  obtain ⟨sp, hsp, heq⟩ := List.mem_map.mp (List.count_pos_iff.mp hc)
  simp only [Prod.mk.injEq] at heq
  exact ⟨sp, hsp, heq.1, heq.2⟩

private theorem Accepted.minted_of_attesting (A : Accepted S s ctx) {sp : Spend}
    (h : sp ∈ ctx.attesting S) :
    0 < ctx.tx.mint.count (.attestation sp.data.identity sp.data.counter) := by
  rw [A.mint_count]
  unfold Context.attestedHere
  exact List.count_pos_iff.mpr (List.mem_map.mpr ⟨sp, h, rfl⟩)

/-- No unit is minted for an identity unless its checkpoint is spent to attest. -/
private theorem Accepted.no_unit_without_attesting (A : Accepted S s ctx)
    {identity : Identity} (h : ∀ sp ∈ ctx.attesting S, sp.data.identity ≠ identity)
    (position : Nat) : ctx.tx.mint.count (.attestation identity position) = 0 := by
  apply List.count_eq_zero.mpr
  intro hmem
  obtain ⟨sp, hsp, hid, _⟩ := A.attesting_of_minted hmem
  exact h sp hsp hid

/-- Where a new genuine checkpoint comes from. -/
private theorem Accepted.origin (I : Invariant S s) (A : Accepted S s ctx) {o : Output}
    {c' : Checkpoint} (ho : o ∈ ctx.tx.outputs) (hgen : Genuine S o c') :
    (c'.identity ∈ ctx.onboarded ∧ c' ∈ ctx.fresh c'.identity) ∨
      ∃ sp ∈ ctx.spends S, sp.action.continues = true ∧ sp.data.identity = c'.identity ∧
        c' ∈ ctx.successorData sp := by
  have htok : Asset.checkpoint c'.identity ∈ o.tokens := by rw [hgen.2.2]; simp
  rcases A.token_provenance I ho htok with h | ⟨sp, hsp, hid, hsucc⟩
  · refine Or.inl ⟨h, ?_⟩
    unfold Context.fresh
    exact List.mem_filterMap.mpr ⟨o, List.mem_filter.mpr ⟨ho, by simpa using htok⟩, hgen.2.1⟩
  · obtain ⟨hsp', hcont⟩ := mem_continuing.mp hsp
    exact Or.inr ⟨sp, hsp', hcont, hid, List.mem_filterMap.mpr ⟨o, hsucc, hgen.2.1⟩⟩

/-- A successor's data is what the action makes of the spent data. -/
private theorem Accepted.follows (A : Accepted S s ctx) {sp : Spend} {c' : Checkpoint}
    (hsp : sp ∈ ctx.spends S) (hcont : sp.action.continues = true)
    (hid : sp.data.identity = c'.identity) (hc' : c' ∈ ctx.successorData sp) :
    Follows sp.action sp.data c' := by
  have hpayee := of_decide_eq_true (A.holds (.successor .keepsThePayee)) sp
    (mem_continuing.mpr ⟨hsp, hcont⟩) c' hc'
  cases ha : sp.action with
  | close => simp [ha, Action.continues] at hcont
  | retire => simp [ha, Action.continues] at hcont
  | attest =>
    have hm := mem_attesting.mpr ⟨hsp, ha⟩
    have h1 := of_decide_eq_true (A.holds (.attestation .counterMovesForward)) sp hm c' hc'
    have h2 := of_decide_eq_true (A.holds (.attestation .counterMovesByOne)) sp hm c' hc'
    have h3 := of_decide_eq_true (A.holds (.attestation .keepsTheOwner)) sp hm c' hc'
    have h4 := of_decide_eq_true (A.holds (.attestation .keepsTheRoot)) sp hm c' hc'
    have h5 := of_decide_eq_true (A.holds (.attestation .keepsTheRange)) sp hm c' hc'
    show c' = { sp.data with counter := sp.data.counter + 1 }
    cases c'
    simp only [Checkpoint.mk.injEq]
    simp only at hid hpayee h1 h2 h3 h4 h5
    exact ⟨hid.symm, h3, h4, h5.1, h5.2, by omega, hpayee⟩
  | refill =>
    have hm := mem_refilling.mpr ⟨hsp, ha⟩
    have h1 := of_decide_eq_true (A.holds (.refill .keepsTheOwner)) sp hm c' hc'
    have h2 := of_decide_eq_true (A.holds (.refill .keepsTheCounter)) sp hm c' hc'
    have h3 := of_decide_eq_true (A.holds (.refill .startsAtTheCounter)) sp hm c' hc'
    exact ⟨hid.symm, h1, h2, hpayee, h3⟩
  | changeOwner k =>
    have hm := mem_transferring.mpr ⟨hsp, ha⟩
    have h1 := of_decide_eq_true (A.holds (.transfer .installsTheNewKey)) (sp, k) hm c' hc'
    have h2 := of_decide_eq_true (A.holds (.transfer .keepsTheRoot)) (sp, k) hm c' hc'
    have h3 := of_decide_eq_true (A.holds (.transfer .keepsTheRange)) (sp, k) hm c' hc'
    have h4 := of_decide_eq_true (A.holds (.transfer .keepsTheCounter)) (sp, k) hm c' hc'
    show c' = { sp.data with owner := k }
    cases c'
    simp only [Checkpoint.mk.injEq]
    simp only at hid hpayee h1 h2 h3 h4
    exact ⟨hid.symm, h1, h2, h3.1, h3.2, h4, hpayee⟩


/-- The chain after a transaction the scripts saw as `ctx`, when the ledger
keeps its premises. -/
private def State.after (s : State) (ctx : Context) (spentBefore : List (Nat × Output)) :
    State :=
  { unspent := s.unspent.filter (fun e => !ctx.tx.spends e.1) ++
      label s.created ctx.tx.outputs
    spentBefore := spentBefore
    created := s.created + ctx.tx.outputs.length
    history := ctx :: s.history }

private theorem mem_after {sb : List (Nat × Output)} {e : Nat × Output} :
    e ∈ (s.after ctx sb).unspent ↔
      (e ∈ s.unspent ∧ ctx.tx.spends e.1 = false) ∨ e ∈ label s.created ctx.tx.outputs := by
  simp [State.after, List.mem_append, List.mem_filter]

private theorem minted_after (sb : List (Nat × Output)) :
    (s.after ctx sb).minted = ctx.tx.mint ++ s.minted := rfl

private theorem unitsAt_after (sb : List (Nat × Output)) (identity : Identity)
    (position : Nat) :
    (s.after ctx sb).unitsAt identity position =
      ctx.tx.mint.count (.attestation identity position) + s.unitsAt identity position := by
  simp [State.unitsAt, minted_after, List.count_append]

private theorem created_after (sb : List (Nat × Output)) :
    (s.after ctx sb).created = s.created + ctx.tx.outputs.length := rfl

private theorem history_after (sb : List (Nat × Output)) :
    (s.after ctx sb).history = ctx :: s.history := rfl

/-- An unspent genuine checkpoint that a transaction leaves alone shares its
identity with no checkpoint the transaction spends. -/
private theorem Accepted.untouched (I : Invariant S s) (A : Accepted S s ctx)
    {e : Nat × Output} {c : Checkpoint} (he : e ∈ s.unspent)
    (hns : ctx.tx.spends e.1 = false) (hgen : Genuine S e.2 c) :
    ∀ sp ∈ ctx.spends S, sp.data.identity ≠ c.identity := by
  intro sp hsp hid
  obtain ⟨hentry, hspent⟩ := A.spend_entry hsp
  by_cases heq : (sp.reference, sp.output) = e
  · rw [← heq] at hns
    simp only at hns
    rw [hspent] at hns
    cases hns
  · have h := count_two_le_tokensOf (a := Asset.checkpoint c.identity) hentry he heq
    have c₁ : sp.output.tokens.count (Asset.checkpoint c.identity) = 1 := by
      rw [(A.spend_genuine hsp).2.2, hid]; simp
    have c₂ : e.2.tokens.count (Asset.checkpoint c.identity) = 1 := by
      rw [hgen.2.2]; simp
    have := I.supply_le_one c.identity
    simp only at h
    omega

/-- The invariant survives every accepted transaction. -/
private theorem Invariant.step (hash : S.HashBinds) (I : Invariant S s)
    (A : Accepted S s ctx) (sb : List (Nat × Output)) : Invariant S (s.after ctx sb) := by
  refine
    { numbered := ?_, supply := ?_, once := ?_, consumed := ?_, genuine := ?_, ranged := ?_,
      installed := ?_, counted := ?_, unitsOnce := ?_, started := ?_ }
  · -- numbered
    intro e' he'
    rw [created_after]
    rcases mem_after.mp he' with ⟨hu, _⟩ | hn
    · have := I.numbered e' hu; omega
    · have := mem_label hn; omega
  · -- supply
    intro identity
    have part := count_tokensOf_filter (.checkpoint identity) (fun e => ctx.tx.spends e.1)
      s.unspent
    rw [← A.spent_eq] at part
    have cons := A.conserved (.checkpoint identity)
    have lab := tokensOf_label ctx.tx.outputs s.created 0
    have := I.supply identity
    rw [minted_after]
    show (tokensOf (s.unspent.filter (fun e => !ctx.tx.spends e.1) ++
      label s.created ctx.tx.outputs)).count (.checkpoint identity) ≤ _
    rw [tokensOf_append, List.count_append, List.count_append, lab]
    omega
  · -- once
    intro identity
    rw [minted_after, List.count_append]
    by_cases h : identity ∈ ctx.onboarded
    · have h1 := of_decide_eq_true (A.holds (.onboarding .mintsOneUnit)) identity h
      have h0 := List.count_eq_zero.mpr (A.onboarded_is_new I h)
      omega
    · have h0 : ctx.tx.mint.count (Asset.checkpoint identity) = 0 :=
        List.count_eq_zero.mpr (fun hm => h (A.mem_onboarded.mpr hm))
      have := I.once identity
      omega
  · -- consumed
    intro identity hstart r hr
    rw [minted_after] at hstart
    rw [created_after]
    rcases List.mem_append.mp hstart with hm | hm
    · obtain ⟨e, he, heid⟩ :=
        of_decide_eq_true (A.holds (.onboarding .consumesTheNamedReference)) identity
          (A.mem_onboarded.mpr hm)
      have hre : r = e.1 := hash _ _ (hr.trans heid.symm)
      obtain ⟨heu, hes⟩ := A.spent_mem he
      have := I.numbered e heu
      refine ⟨by omega, ?_⟩
      intro e' he' heq
      rcases mem_after.mp he' with ⟨_, hns⟩ | hn
      · rw [heq, hre, hes] at hns; cases hns
      · have := (mem_label hn).1; omega
    · obtain ⟨hlt, hnot⟩ := I.consumed identity hm r hr
      refine ⟨by omega, ?_⟩
      intro e' he' heq
      rcases mem_after.mp he' with ⟨hu, _⟩ | hn
      · exact hnot e' hu heq
      · have := (mem_label hn).1; omega
  · -- genuine
    intro e' he' identity hid
    rcases mem_after.mp he' with ⟨hu, _⟩ | hn
    · exact I.genuine e' hu identity hid
    · have ho := (mem_label hn).2.2
      rcases A.token_provenance I ho hid with hon | ⟨sp, hsp, hspid, hsucc⟩
      · obtain ⟨haddr, htok, hdata⟩ := A.onboarding_locks hon ho hid
        cases hd : e'.2.data with
        | none => simp [hd] at hdata
        | some c =>
          simp only [hd, Option.map_some, Option.some.injEq] at hdata
          exact ⟨c, ⟨haddr, hd, by rw [htok, hdata]⟩, hdata⟩
      · have haddr :=
          of_decide_eq_true (A.holds (.successor .staysAtTheProtectedAddress)) sp hsp e'.2 hsucc
        have htok := of_decide_eq_true (A.holds (.successor .keepsTheToken)) sp hsp e'.2 hsucc
        have hdata :=
          of_decide_eq_true (A.holds (.successor .keepsTheIdentity)) sp hsp e'.2 hsucc
        have hgen := A.spend_genuine (mem_continuing.mp hsp).1
        cases hd : e'.2.data with
        | none => simp [hd] at hdata
        | some c =>
          simp only [hd, Option.map_some, Option.some.injEq] at hdata
          exact ⟨c, ⟨haddr, hd, by rw [htok, hgen.2.2, hdata]⟩, hdata.trans hspid⟩
  · -- ranged
    intro e' he' c' hgen
    rcases mem_after.mp he' with ⟨hu, _⟩ | hn
    · exact I.ranged e' hu c' hgen
    · have ho := (mem_label hn).2.2
      rcases A.origin I ho hgen with ⟨hon, hfresh⟩ | ⟨sp, hsp, hcont, hid, hc'⟩
      · have h0 := of_decide_eq_true (A.holds (.onboarding .counterStartsAtZero)) _ hon c' hfresh
        have hs :=
          of_decide_eq_true (A.holds (.onboarding .rangeStartsAtTheCounter)) _ hon c' hfresh
        have hinst : c' ∈ ctx.installed S :=
          List.mem_append_left _ (List.mem_flatMap.mpr ⟨_, hon, hfresh⟩)
        have i1 := of_decide_eq_true (A.holds (.installation .rangeIsNotEmpty)) c' hinst
        have i2 := of_decide_eq_true (A.holds (.installation .rangeFitsTheTree)) c' hinst
        have i3 := of_decide_eq_true (A.holds (.installation .rootIsInTheDomain)) c' hinst
        exact ⟨by omega, i1, i2, i3⟩
      · have hf := A.follows hsp hcont hid hc'
        obtain ⟨r1, r2, r3, r4⟩ :=
          I.ranged _ (A.spend_entry hsp).1 sp.data (A.spend_genuine hsp)
        cases ha : sp.action with
        | close => rw [ha] at hf; exact hf.elim
        | retire => rw [ha] at hf; exact hf.elim
        | attest =>
          rw [ha] at hf
          have hf : c' = { sp.data with counter := sp.data.counter + 1 } := hf
          rw [hf]
          exact ⟨Nat.le_succ_of_le r1, r2, r3, r4⟩
        | changeOwner k =>
          rw [ha] at hf
          have hf : c' = { sp.data with owner := k } := hf
          rw [hf]
          exact ⟨r1, r2, r3, r4⟩
        | refill =>
          rw [ha] at hf
          obtain ⟨_, _, hcounter, _, hstart⟩ := hf
          have hinst : c' ∈ ctx.installed S :=
            List.mem_append_right _
              (List.mem_flatMap.mpr ⟨sp, mem_refilling.mpr ⟨hsp, ha⟩, hc'⟩)
          have i1 := of_decide_eq_true (A.holds (.installation .rangeIsNotEmpty)) c' hinst
          have i2 := of_decide_eq_true (A.holds (.installation .rangeFitsTheTree)) c' hinst
          have i3 := of_decide_eq_true (A.holds (.installation .rootIsInTheDomain)) c' hinst
          exact ⟨by omega, i1, i2, i3⟩
  · -- installed
    intro e' he' c' hgen
    rw [history_after]
    rcases mem_after.mp he' with ⟨hu, _⟩ | hn
    · obtain ⟨x, hx, hinst⟩ := I.installed e' hu c' hgen
      exact ⟨x, List.mem_cons_of_mem _ hx, hinst⟩
    · have ho := (mem_label hn).2.2
      rcases A.origin I ho hgen with ⟨hon, _⟩ | ⟨sp, hsp, hcont, hid, hc'⟩
      · have hk := of_decide_eq_true (A.holds (.onboarding .keyHolderSigns)) _ hon
        exact ⟨ctx, List.mem_cons_self, hk, e'.2, ho, c', hgen, rfl, rfl, rfl, rfl⟩
      · have hf := A.follows hsp hcont hid hc'
        obtain ⟨x, hx, hk, o₀, ho₀, c₀, hg₀, e1, e2, e3, e4⟩ :=
          I.installed _ (A.spend_entry hsp).1 sp.data (A.spend_genuine hsp)
        cases ha : sp.action with
        | close => rw [ha] at hf; exact hf.elim
        | retire => rw [ha] at hf; exact hf.elim
        | attest =>
          rw [ha] at hf
          have hf : c' = { sp.data with counter := sp.data.counter + 1 } := hf
          rw [hf]
          exact ⟨x, List.mem_cons_of_mem _ hx, hk, o₀, ho₀, c₀, hg₀, e1, e2, e3, e4⟩
        | changeOwner k =>
          rw [ha] at hf
          have hf : c' = { sp.data with owner := k } := hf
          rw [hf]
          exact ⟨x, List.mem_cons_of_mem _ hx, hk, o₀, ho₀, c₀, hg₀, e1, e2, e3, e4⟩
        | refill =>
          have hk' := of_decide_eq_true (A.holds (.refill .keyHolderSigns)) sp
            (mem_refilling.mpr ⟨hsp, ha⟩)
          exact ⟨ctx, List.mem_cons_self, hk', e'.2, ho, c', hgen, rfl, rfl, rfl, rfl⟩
  · -- counted
    intro e' he' c' hgen position
    rw [unitsAt_after]
    rcases mem_after.mp he' with ⟨hu, hns⟩ | hn
    · have h0 := A.no_unit_without_attesting (identity := c'.identity)
        (fun sp hsp => A.untouched I hu hns hgen sp (mem_attesting.mp hsp).1) position
      rw [h0, Nat.zero_add]
      exact I.counted e' hu c' hgen position
    · have ho := (mem_label hn).2.2
      rcases A.origin I ho hgen with ⟨hon, hfresh⟩ | ⟨sp, hsp, hcont, hid, hc'⟩
      · have hzero :=
          of_decide_eq_true (A.holds (.onboarding .counterStartsAtZero)) _ hon c' hfresh
        have hnew := A.onboarded_is_new I hon
        have h0 := A.no_unit_without_attesting (identity := c'.identity)
          (fun sp hsp hid => hnew (hid ▸ A.started_of_spend I (mem_attesting.mp hsp).1))
          position
        have h1 : s.unitsAt c'.identity position = 0 :=
          List.count_eq_zero.mpr (fun hm => hnew (I.started _ _ hm))
        rw [h0, h1, hzero]
        simp
      · have hf := A.follows hsp hcont hid hc'
        have hIH := I.counted _ (A.spend_entry hsp).1 sp.data (A.spend_genuine hsp) position
        rw [hid] at hIH
        cases ha : sp.action with
        | close => rw [ha] at hf; exact hf.elim
        | retire => rw [ha] at hf; exact hf.elim
        | attest =>
          rw [ha] at hf
          have hf : c' = { sp.data with counter := sp.data.counter + 1 } := hf
          have hcounter : c'.counter = sp.data.counter + 1 := by rw [hf]
          have hm := mem_attesting.mpr ⟨hsp, ha⟩
          by_cases hp : position = sp.data.counter
          · have hge := A.minted_of_attesting hm
            rw [hid, ← hp] at hge
            have hle : ctx.tx.mint.count (.attestation c'.identity position) ≤ 1 := by
              rw [A.mint_count]; exact A.attested_count_le I _ _
            rw [hcounter, if_pos (by omega)]
            rw [if_neg (by omega)] at hIH
            omega
          · have h0 : ctx.tx.mint.count (.attestation c'.identity position) = 0 := by
              apply List.count_eq_zero.mpr
              intro hmem
              obtain ⟨sp₂, hsp₂, hid₂, hpos₂⟩ := A.attesting_of_minted hmem
              have := A.spend_unique I (mem_attesting.mp hsp₂).1 hsp (hid₂.trans hid.symm)
              rw [this] at hpos₂
              exact hp hpos₂.symm
            rw [h0, hcounter, hIH]
            by_cases hlt : position < sp.data.counter
            · rw [if_pos hlt, if_pos (by omega)]
            · rw [if_neg hlt, if_neg (by omega)]
        | changeOwner k =>
          rw [ha] at hf
          have hf : c' = { sp.data with owner := k } := hf
          have hcounter : c'.counter = sp.data.counter := by rw [hf]
          have h0 := A.no_unit_without_attesting (identity := c'.identity)
            (fun sp₂ hsp₂ hid₂ => by
              have := A.spend_unique I (mem_attesting.mp hsp₂).1 hsp (hid₂.trans hid.symm)
              have ha₂ := (mem_attesting.mp hsp₂).2
              rw [this, ha] at ha₂
              cases ha₂) position
          rw [h0, hcounter, hIH, Nat.zero_add]
        | refill =>
          rw [ha] at hf
          obtain ⟨_, _, hcounter, _, _⟩ := hf
          have h0 := A.no_unit_without_attesting (identity := c'.identity)
            (fun sp₂ hsp₂ hid₂ => by
              have := A.spend_unique I (mem_attesting.mp hsp₂).1 hsp (hid₂.trans hid.symm)
              have ha₂ := (mem_attesting.mp hsp₂).2
              rw [this, ha] at ha₂
              cases ha₂) position
          rw [h0, hcounter, hIH, Nat.zero_add]
  · -- unitsOnce
    intro identity position
    rw [unitsAt_after]
    by_cases hm : Asset.attestation identity position ∈ ctx.tx.mint
    · obtain ⟨sp, hsp, hid, hpos⟩ := A.attesting_of_minted hm
      have hsp' := (mem_attesting.mp hsp).1
      have h1 : ctx.tx.mint.count (.attestation identity position) ≤ 1 := by
        rw [A.mint_count]; exact A.attested_count_le I _ _
      have hIH := I.counted _ (A.spend_entry hsp').1 sp.data (A.spend_genuine hsp') position
      rw [hid, hpos, if_neg (Nat.lt_irrefl _)] at hIH
      omega
    · have := List.count_eq_zero.mpr hm
      have := I.unitsOnce identity position
      omega
  · -- started
    intro identity position h
    rw [minted_after] at h ⊢
    rcases List.mem_append.mp h with hm | hm
    · obtain ⟨sp, hsp, hid, _⟩ := A.attesting_of_minted hm
      have := A.started_of_spend I (mem_attesting.mp hsp).1
      rw [hid] at this
      exact List.mem_append_right _ this
    · exact List.mem_append_right _ (I.started identity position hm)

end

/-! ## Reachable states -/

section
variable {S : Setting} {L : Ledger}

private theorem transact_eq (hL : L.Premises) (s : State) (tx : Tx) :
    transact S L s tx =
      s.after (L.shows S s tx)
        (s.unspent.filter (fun e => L.removes tx e) ++ s.spentBefore) := by
  simp [transact, State.after, Ledger.removes, Ledger.shows, hL.referenceInputsStayUnspent,
    hL.referencesAreUnique]

private theorem mem_transact (hL : L.Premises) {s : State} {tx : Tx} {e : Nat × Output} :
    e ∈ (transact S L s tx).unspent ↔
      (e ∈ s.unspent ∧ tx.spends e.1 = false) ∨ e ∈ label s.created tx.outputs := by
  rw [transact_eq hL]
  exact mem_after

private theorem Invariant.empty : Invariant S State.empty := by
  constructor <;> simp [State.empty, State.minted, mintedIn, tokensOf, State.unitsAt]

private theorem Invariant.steps (hL : L.Premises) (hash : S.HashBinds) {s s' : State}
    (h : Steps S L Rules.full s s') (I : Invariant S s) : Invariant S s' := by
  induction h with
  | here => exact I
  | step tx _ ha ih =>
    rw [transact_eq hL]
    exact ih.step hash (accepted_of_accepts hL ha) _

private theorem invariant_of_reachable (hL : L.Premises) (hash : S.HashBinds) {s : State}
    (h : Reachable S L Rules.full s) : Invariant S s :=
  Invariant.steps hL hash h Invariant.empty

/-- Every transaction in a reachable history was accepted in a reachable state
whose own history is what came before it. -/
private theorem history_accepted (hL : L.Premises) (hash : S.HashBinds) {s : State}
    (h : Reachable S L Rules.full s) :
    ∀ ctx ∈ s.history, ∃ s₀ later, Invariant S s₀ ∧ Accepted S s₀ ctx ∧
      s.history = later ++ ctx :: s₀.history := by
  unfold Reachable at h
  induction h with
  | here => intro ctx hctx; simp [State.empty] at hctx
  | step tx hsteps ha ih =>
    rename_i s'
    intro ctx hctx
    have hctx : ctx ∈ L.shows S s' tx :: s'.history := hctx
    rcases List.mem_cons.mp hctx with rfl | hold
    · exact ⟨s', [], Invariant.steps hL hash hsteps Invariant.empty,
        accepted_of_accepts hL ha, rfl⟩
    · obtain ⟨s₀, later, I₀, A₀, hsplit⟩ := ih ctx hold
      refine ⟨s₀, L.shows S s' tx :: later, I₀, A₀, ?_⟩
      show L.shows S s' tx :: s'.history = _
      rw [hsplit]
      rfl

private theorem minted_grows {R : Rules} {s s' : State} (h : Steps S L R s s') :
    ∀ a ∈ s.minted, a ∈ s'.minted := by
  induction h with
  | here => exact fun a ha => ha
  | step tx _ _ ih => exact fun a ha => List.mem_append_right _ (ih a ha)

/-- Under the ledger premises alone, every unspent output was numbered before
now, whatever the scripts enforce. -/
private theorem numbered_of_reachable (hL : L.Premises) {R : Rules} {s : State}
    (h : Reachable S L R s) : ∀ e ∈ s.unspent, e.1 < s.created := by
  unfold Reachable at h
  induction h with
  | here => intro e he; simp [State.empty] at he
  | step tx _ _ ih =>
    intro e he
    show e.1 < _ + tx.outputs.length
    rcases (mem_transact hL).mp he with ⟨hu, _⟩ | hn
    · have := ih e hu; omega
    · have := mem_label hn; omega

private theorem live_started {s : State} (I : Invariant S s) {c : Checkpoint}
    (h : s.Live S c) : s.Started c.identity := by
  obtain ⟨e, he, hgen⟩ := h
  have h1 := count_le_tokensOf (a := Asset.checkpoint c.identity) he
  have h2 : e.2.tokens.count (Asset.checkpoint c.identity) = 1 := by rw [hgen.2.2]; simp
  have := I.supply c.identity
  exact List.count_pos_iff.mp (by omega)

private theorem le_lockedFor {a : Address} {l : List Spend} {sp : Spend} (h : sp ∈ l)
    (hp : sp.data.payee = a) : sp.output.ada ≤ lockedFor a l := by
  induction l with
  | nil => cases h
  | cons x xs ih =>
    simp only [lockedFor]
    rcases List.mem_cons.mp h with rfl | h'
    · rw [if_pos hp]; omega
    · have := ih h'; omega

/-! ## Each identity starts once, with both consents, and every root is the key holder's -/

/-- Each checkpoint token is minted at most once, so each checkpoint identity
starts at most once. Uses: onboarding mints one unit and consumes the reference
its token is named after; the hash binds the reference; a reference is unique
and spent once; a token is minted only under its policy. -/
theorem each_identity_starts_once (hL : L.Premises) (hash : S.HashBinds) {s : State}
    (h : Reachable S L Rules.full s) (identity : Identity) :
    s.minted.count (.checkpoint identity) ≤ 1 :=
  (invariant_of_reachable hL hash h).once identity

/-- Every transaction that mints a checkpoint token is signed by the key holder
and consumes the reference the token is named after. Some output receives the
token, and every output that receives it is a genuine checkpoint whose recorded
owner signed and whose counter is zero.
Uses: the onboarding obligations for both signatures, the named reference, the created
and locked checkpoint and the counter at zero; a token is minted only under its policy. -/
theorem onboarding_has_both_consents (hL : L.Premises) (hash : S.HashBinds) {s : State}
    (h : Reachable S L Rules.full s) :
    ∀ ctx ∈ s.history, ∀ identity, .checkpoint identity ∈ ctx.tx.mint →
      S.keyHolder ∈ ctx.tx.signers ∧ (∃ e ∈ ctx.spent, S.identityOf e.1 = identity) ∧
        (∃ o ∈ ctx.tx.outputs, ∃ c, Genuine S o c ∧ c.identity = identity ∧
          c.owner ∈ ctx.tx.signers ∧ c.counter = 0) ∧
        ∀ o ∈ ctx.tx.outputs, .checkpoint identity ∈ o.tokens →
          ∃ c, Genuine S o c ∧ c.identity = identity ∧ c.owner ∈ ctx.tx.signers ∧
            c.counter = 0 := by
  intro ctx hctx identity hm
  obtain ⟨s₀, _, I₀, A, _⟩ := history_accepted hL hash h ctx hctx
  have hon := A.mem_onboarded.mpr hm
  have hall : ∀ o ∈ ctx.tx.outputs, .checkpoint identity ∈ o.tokens →
      ∃ c, Genuine S o c ∧ c.identity = identity ∧ c.owner ∈ ctx.tx.signers ∧
        c.counter = 0 := by
    intro o ho hid
    obtain ⟨haddr, htok, hdata⟩ := A.onboarding_locks hon ho hid
    cases hd : o.data with
    | none => simp [hd] at hdata
    | some c =>
      simp only [hd, Option.map_some, Option.some.injEq] at hdata
      have hfresh : c ∈ ctx.fresh identity :=
        List.mem_filterMap.mpr ⟨o, List.mem_filter.mpr ⟨ho, by simpa using hid⟩, hd⟩
      exact ⟨c, ⟨haddr, hd, by rw [htok, hdata]⟩, hdata,
        of_decide_eq_true (A.holds (.onboarding .senderSigns)) identity hon c hfresh,
        of_decide_eq_true (A.holds (.onboarding .counterStartsAtZero)) identity hon c hfresh⟩
  obtain ⟨o, ho, hid⟩ :=
    of_decide_eq_true (A.holds (.onboarding .createsTheCheckpoint)) identity hon
  exact ⟨of_decide_eq_true (A.holds (.onboarding .keyHolderSigns)) identity hon,
    of_decide_eq_true (A.holds (.onboarding .consumesTheNamedReference)) identity hon,
    ⟨o, ho, hall o ho hid⟩, hall⟩

/-- Every attestation unit was minted by a transaction that spent, to attest,
the genuine checkpoint of that identity at that position, and the root and
range of that checkpoint were installed by an earlier transaction that the key
holder signed.
Uses: the one-to-one match; recognition by the token; the key holder signs onboarding and a
refill; an attestation and a change of owner keep the root and the range; the ledger premises
and the binding hash. -/
theorem every_root_used_by_a_mint_was_installed_by_the_key_holder (hL : L.Premises)
    (hash : S.HashBinds) {s : State} (h : Reachable S L Rules.full s) :
    ∀ ctx ∈ s.history, ∀ identity position,
      .attestation identity position ∈ ctx.tx.mint →
        ∃ e ∈ ctx.spent, ∃ c, Genuine S e.2 c ∧ c.identity = identity ∧
          c.counter = position ∧ ctx.tx.actionOn e.1 = some .attest ∧
          ∃ later earlier, s.history = later ++ ctx :: earlier ∧ InstalledIn S earlier c := by
  intro ctx hctx identity position hm
  obtain ⟨s₀, later, I₀, A, hsplit⟩ := history_accepted hL hash h ctx hctx
  obtain ⟨sp, hsp, hid, hpos⟩ := A.attesting_of_minted hm
  obtain ⟨hsp', ha⟩ := mem_attesting.mp hsp
  obtain ⟨hentry, _, _, hact⟩ := (mem_spends A.validatorRuns).mp hsp'
  obtain ⟨x, hx, hinst⟩ := I₀.installed _ (A.spend_entry hsp').1 sp.data (A.spend_genuine hsp')
  exact ⟨_, hentry, sp.data, A.spend_genuine hsp', hid, hpos, by rw [hact, ha],
    later, s₀.history, hsplit, x, hx, hinst⟩

/-! ## One token, one live checkpoint, until close or retirement -/

/-- Two unspent outputs holding the same checkpoint token are the same output.
Uses: onboarding mints one unit, once; tokens are conserved. -/
theorem at_most_one_output_holds_a_checkpoint_token (hL : L.Premises) (hash : S.HashBinds)
    {s : State} (h : Reachable S L Rules.full s) :
    ∀ e₁ ∈ s.unspent, ∀ e₂ ∈ s.unspent, ∀ identity,
      .checkpoint identity ∈ e₁.2.tokens → .checkpoint identity ∈ e₂.2.tokens → e₁ = e₂ := by
  intro e₁ h₁ e₂ h₂ identity t₁ t₂
  have I := invariant_of_reachable hL hash h
  by_cases hne : e₁ = e₂
  · exact hne
  · exfalso
    have hc := count_two_le_tokensOf (a := Asset.checkpoint identity) h₁ h₂ hne
    have := count_pos_of_mem t₁
    have := count_pos_of_mem t₂
    have := I.supply_le_one identity
    omega

/-- An unspent output that holds a checkpoint token is a genuine checkpoint:
at the protected address, with data naming that token, and nothing else.
Uses: onboarding locks the token; a successor stays at the
protected address and keeps the token and the identity; tokens are conserved. -/
theorem a_token_holder_is_a_genuine_checkpoint (hL : L.Premises) (hash : S.HashBinds)
    {s : State} (h : Reachable S L Rules.full s) :
    ∀ e ∈ s.unspent, ∀ identity, .checkpoint identity ∈ e.2.tokens →
      ∃ c, Genuine S e.2 c ∧ c.identity = identity :=
  (invariant_of_reachable hL hash h).genuine

/-- A live checkpoint is still live after any accepted transaction, with the
same identity, unless that transaction spends it to close or to retire it and
burns its token. Uses: recognition by the token; a continuing spend has a successor at the
protected address with the token and the identity; a close and a retirement burn the token;
spending a script output runs its validator. -/
theorem a_live_checkpoint_continues_until_close_or_retirement (hL : L.Premises)
    {s : State} {tx : Tx}
    (ha : accepts S L Rules.full s tx = true) {c : Checkpoint} (hlive : s.Live S c) :
    (∃ c', (transact S L s tx).Live S c' ∧ c'.identity = c.identity) ∨
      ∃ e ∈ s.unspent, Genuine S e.2 c ∧
        (tx.actionOn e.1 = some .close ∨ tx.actionOn e.1 = some .retire) ∧
        .checkpoint c.identity ∈ tx.burn := by
  have A := accepted_of_accepts hL ha
  obtain ⟨e, he, hgen⟩ := hlive
  cases hs : tx.spends e.1 with
  | false => exact Or.inl ⟨c, ⟨e, (mem_transact hL).mpr (Or.inl ⟨he, hs⟩), hgen⟩, rfl⟩
  | true =>
    obtain ⟨sp, hsp, hr, ho, hdata, hact⟩ := A.spend_of_genuine (A.mem_spent he hs) hgen
    have hact : tx.actionOn e.1 = some sp.action := hact
    cases hcont : sp.action.continues with
    | true =>
      left
      have hm := mem_continuing.mpr ⟨hsp, hcont⟩
      have hpresent := of_decide_eq_true (A.holds (.successor .isPresent)) sp hm
      obtain ⟨o, hsucc⟩ := List.exists_mem_of_ne_nil _ hpresent
      have haddr :=
        of_decide_eq_true (A.holds (.successor .staysAtTheProtectedAddress)) sp hm o hsucc
      have htok := of_decide_eq_true (A.holds (.successor .keepsTheToken)) sp hm o hsucc
      have hid := of_decide_eq_true (A.holds (.successor .keepsTheIdentity)) sp hm o hsucc
      have hout : o ∈ tx.outputs := (List.mem_filter.mp hsucc).1
      obtain ⟨r, hr'⟩ := label_mem hout s.created
      cases hd : o.data with
      | none => simp [hd] at hid
      | some c' =>
        simp only [hd, Option.map_some, Option.some.injEq] at hid
        refine ⟨c', ⟨(r, o), (mem_transact hL).mpr (Or.inr hr'), haddr, hd, ?_⟩,
          by rw [hid, hdata]⟩
        show o.tokens = _
        rw [htok, (A.spend_genuine hsp).2.2, hid]
    | false =>
      right
      refine ⟨e, he, hgen, ?_, ?_⟩
      · rw [hact]
        cases ha' : sp.action with
        | attest => simp [ha', Action.continues] at hcont
        | refill => simp [ha', Action.continues] at hcont
        | changeOwner k => simp [ha', Action.continues] at hcont
        | close => exact Or.inl rfl
        | retire => exact Or.inr rfl
      · rw [← hdata]
        cases ha' : sp.action with
        | attest => simp [ha', Action.continues] at hcont
        | refill => simp [ha', Action.continues] at hcont
        | changeOwner k => simp [ha', Action.continues] at hcont
        | close =>
          exact of_decide_eq_true (A.holds (.close .burnsTheToken)) sp
            (mem_closing.mpr ⟨hsp, ha'⟩)
        | retire =>
          exact of_decide_eq_true (A.holds (.retirement .burnsTheToken)) sp
            (mem_retiring.mpr ⟨hsp, ha'⟩)

private theorem spends_of_actionOn {tx : Tx} {r : Nat} {a : Action}
    (h : tx.actionOn r = some a) : tx.spends r = true := by
  unfold Tx.actionOn at h
  cases hfind : tx.inputs.find? (fun i => i.reference == r) with
  | none => simp [hfind] at h
  | some i =>
    have hi : (i.reference == r) = true :=
      List.find?_some (p := fun i : Input => i.reference == r) hfind
    exact List.any_eq_true.mpr ⟨i, List.mem_of_find?_eq_some hfind, hi⟩

/-- An accepted close or retirement of a live checkpoint makes its identity
terminal: the token is burned and no output holds it any more. Uses: a close and
a retirement burn the token; the token is unique; tokens are conserved. -/
theorem a_close_or_retirement_ends_the_identity (hL : L.Premises) (hash : S.HashBinds)
    {s : State} (h : Reachable S L Rules.full s) {tx : Tx}
    (ha : accepts S L Rules.full s tx = true) {e : Nat × Output} {c : Checkpoint}
    (he : e ∈ s.unspent) (hgen : Genuine S e.2 c)
    (hend : tx.actionOn e.1 = some .close ∨ tx.actionOn e.1 = some .retire) :
    (transact S L s tx).Terminal c.identity := by
  have I := invariant_of_reachable hL hash h
  have A := accepted_of_accepts hL ha
  have hspent : tx.spends e.1 = true := by
    rcases hend with hc | hr
    · exact spends_of_actionOn hc
    · exact spends_of_actionOn hr
  obtain ⟨sp, hsp, _, _, hdata, hact⟩ := A.spend_of_genuine (A.mem_spent he hspent) hgen
  have hact : tx.actionOn e.1 = some sp.action := hact
  have hends : sp.action.continues = false := by
    rcases hend with hc | hr
    · rw [hact, Option.some.injEq] at hc; rw [hc]; rfl
    · rw [hact, Option.some.injEq] at hr; rw [hr]; rfl
  have hstarted := live_started I ⟨e, he, hgen⟩
  refine ⟨List.mem_append_right _ hstarted, ?_⟩
  intro e' he' hid
  rcases (mem_transact hL).mp he' with ⟨hu, hns⟩ | hn
  · have hsame := at_most_one_output_holds_a_checkpoint_token hL hash h e' hu e he c.identity
      hid (by rw [hgen.2.2]; simp)
    rw [hsame, hspent] at hns
    cases hns
  · rcases A.token_provenance I (mem_label hn).2.2 hid with hon | ⟨sp₂, hsp₂, hspid, _⟩
    · exact A.onboarded_is_new I hon hstarted
    · obtain ⟨hsp₂', hcont⟩ := mem_continuing.mp hsp₂
      have hsame := A.spend_unique I hsp₂' hsp (by rw [hspid, hdata])
      rw [hsame, hends] at hcont
      cases hcont

/-- Once an identity is terminal it stays terminal, and no attestation unit is
ever minted for it again. Uses: the terminal spend burns the token; tokens are
conserved; the token cannot be minted a second time. -/
theorem a_terminal_identity_never_attests_again (hL : L.Premises) (hash : S.HashBinds)
    {s : State} (h : Reachable S L Rules.full s) {identity : Identity}
    (hterminal : s.Terminal identity) {s' : State} (hsteps : Steps S L Rules.full s s') :
    s'.Terminal identity ∧
      ∀ position, s'.unitsAt identity position = s.unitsAt identity position := by
  have I := invariant_of_reachable hL hash h
  induction hsteps with
  | here => exact ⟨hterminal, fun _ => rfl⟩
  | step tx hsteps ha ih =>
    rename_i s''
    obtain ⟨⟨hstarted, hnone⟩, hunits⟩ := ih
    have I'' := Invariant.steps hL hash hsteps I
    have A := accepted_of_accepts hL ha
    have hnospend : ∀ sp ∈ (L.shows S s'' tx).spends S, sp.data.identity ≠ identity := by
      intro sp hsp hid
      refine hnone _ (A.spend_entry hsp).1 ?_
      show Asset.checkpoint identity ∈ sp.output.tokens
      rw [(A.spend_genuine hsp).2.2, hid]; simp
    refine ⟨⟨List.mem_append_right _ hstarted, ?_⟩, ?_⟩
    · intro e' he' hid
      rcases (mem_transact hL).mp he' with ⟨hu, _⟩ | hn
      · exact hnone e' hu hid
      · rcases A.token_provenance I'' (mem_label hn).2.2 hid with hon | ⟨sp, hsp, hspid, _⟩
        · exact A.onboarded_is_new I'' hon hstarted
        · exact hnospend sp (mem_continuing.mp hsp).1 hspid
    · intro position
      rw [← hunits position, transact_eq hL, unitsAt_after]
      have h0 := A.no_unit_without_attesting (identity := identity)
        (fun sp hsp => hnospend sp (mem_attesting.mp hsp).1) position
      have h0 : tx.mint.count (.attestation identity position) = 0 := h0
      show tx.mint.count (.attestation identity position) + _ = _
      omega

/-! ## Consent, the owner, and the locked ada -/

/-- Every spend of a genuine checkpoint is signed by the owner recorded in it,
unless it is a retirement signed by the key holder. Uses: the signature obligation
of each of the five spends; spending a script output runs its validator; a script sees its own
transaction's signers. -/
theorem every_checkpoint_spend_has_consent (hL : L.Premises) (hash : S.HashBinds)
    {s : State} (h : Reachable S L Rules.full s) :
    ∀ ctx ∈ s.history, ∀ e ∈ ctx.spent, ∀ c, Genuine S e.2 c →
      c.owner ∈ ctx.tx.signers ∨
        (ctx.tx.actionOn e.1 = some .retire ∧ S.keyHolder ∈ ctx.tx.signers) := by
  intro ctx hctx e he c hgen
  obtain ⟨s₀, _, I₀, A, _⟩ := history_accepted hL hash h ctx hctx
  obtain ⟨sp, hsp, _, _, hdata, hact⟩ := A.spend_of_genuine he hgen
  rw [← hdata, hact]
  cases ha : sp.action with
  | attest =>
    exact Or.inl (of_decide_eq_true (A.holds (.attestation .senderSigns)) sp
      (mem_attesting.mpr ⟨hsp, ha⟩))
  | refill =>
    exact Or.inl (of_decide_eq_true (A.holds (.refill .senderSigns)) sp
      (mem_refilling.mpr ⟨hsp, ha⟩))
  | close =>
    exact Or.inl (of_decide_eq_true (A.holds (.close .senderSigns)) sp
      (mem_closing.mpr ⟨hsp, ha⟩))
  | changeOwner k =>
    exact Or.inl (of_decide_eq_true (A.holds (.transfer .senderSigns)) (sp, k)
      (mem_transferring.mpr ⟨hsp, ha⟩))
  | retire =>
    exact Or.inr ⟨rfl, of_decide_eq_true (A.holds (.retirement .keyHolderSigns)) sp
      (mem_retiring.mpr ⟨hsp, ha⟩)⟩

/-- A refill is also signed by the key holder. Uses: the key holder signs a refill. -/
theorem every_refill_has_the_key_holders_consent (hL : L.Premises) (hash : S.HashBinds)
    {s : State} (h : Reachable S L Rules.full s) :
    ∀ ctx ∈ s.history, ∀ e ∈ ctx.spent, ∀ c, Genuine S e.2 c →
      ctx.tx.actionOn e.1 = some .refill → S.keyHolder ∈ ctx.tx.signers := by
  intro ctx hctx e he c hgen hrefill
  obtain ⟨s₀, _, I₀, A, _⟩ := history_accepted hL hash h ctx hctx
  obtain ⟨sp, hsp, _, _, _, hact⟩ := A.spend_of_genuine he hgen
  rw [hact, Option.some.injEq] at hrefill
  exact of_decide_eq_true (A.holds (.refill .keyHolderSigns)) sp
    (mem_refilling.mpr ⟨hsp, hrefill⟩)

/-- A retirement is signed by the key holder, whoever else signs.
Uses: the key holder signs a retirement. -/
theorem every_retirement_has_the_key_holders_consent (hL : L.Premises) (hash : S.HashBinds)
    {s : State} (h : Reachable S L Rules.full s) :
    ∀ ctx ∈ s.history, ∀ e ∈ ctx.spent, ∀ c, Genuine S e.2 c →
      ctx.tx.actionOn e.1 = some .retire → S.keyHolder ∈ ctx.tx.signers := by
  intro ctx hctx e he c hgen hretire
  obtain ⟨s₀, _, I₀, A, _⟩ := history_accepted hL hash h ctx hctx
  obtain ⟨sp, hsp, _, _, _, hact⟩ := A.spend_of_genuine he hgen
  rw [hact, Option.some.injEq] at hretire
  exact of_decide_eq_true (A.holds (.retirement .keyHolderSigns)) sp
    (mem_retiring.mpr ⟨hsp, hretire⟩)

/-- When a transaction spends a genuine checkpoint and creates a genuine
checkpoint of the same identity, the new data is what the action makes of the
old: see `Follows`. In particular close and retirement create none. Uses: every obligation on the
successor of an attestation, a refill and a change of owner; the token is unique. -/
theorem a_successor_follows_its_action (hL : L.Premises) (hash : S.HashBinds) {s : State}
    (h : Reachable S L Rules.full s) :
    ∀ ctx ∈ s.history, ∀ e ∈ ctx.spent, ∀ c, Genuine S e.2 c →
      ∀ o ∈ ctx.tx.outputs, ∀ c', Genuine S o c' → c'.identity = c.identity →
        ∃ a, ctx.tx.actionOn e.1 = some a ∧ Follows a c c' := by
  intro ctx hctx e he c hgen o ho c' hgen' hid
  obtain ⟨s₀, _, I₀, A, _⟩ := history_accepted hL hash h ctx hctx
  obtain ⟨sp, hsp, _, _, hdata, hact⟩ := A.spend_of_genuine he hgen
  rcases A.origin I₀ ho hgen' with ⟨hon, _⟩ | ⟨sp₂, hsp₂, hcont, hid₂, hc'⟩
  · exfalso
    have := A.started_of_spend I₀ hsp
    rw [hdata, ← hid] at this
    exact A.onboarded_is_new I₀ hon this
  · have heq := A.spend_unique I₀ hsp₂ hsp (by rw [hid₂, hid, hdata])
    subst heq
    exact ⟨sp₂.action, hact, hdata ▸ A.follows hsp₂ hcont hid₂ hc'⟩

/-- The owner changes only through a change of owner, and then to the signing
key the action names. Uses: an attestation and a refill keep the owner; a change of owner
installs the key it names. -/
theorem the_owner_changes_only_by_a_change_of_owner (hL : L.Premises) (hash : S.HashBinds)
    {s : State} (h : Reachable S L Rules.full s) :
    ∀ ctx ∈ s.history, ∀ e ∈ ctx.spent, ∀ c, Genuine S e.2 c →
      ∀ o ∈ ctx.tx.outputs, ∀ c', Genuine S o c' → c'.identity = c.identity →
        (∀ k, ctx.tx.actionOn e.1 = some (.changeOwner k) → c'.owner = k) ∧
          ((∀ k, ctx.tx.actionOn e.1 ≠ some (.changeOwner k)) → c'.owner = c.owner) := by
  intro ctx hctx e he c hgen o ho c' hgen' hid
  obtain ⟨a, hact, hf⟩ :=
    a_successor_follows_its_action hL hash h ctx hctx e he c hgen o ho c' hgen' hid
  rw [hact]
  cases a with
  | close => exact hf.elim
  | retire => exact hf.elim
  | attest =>
    have hf : c' = { c with counter := c.counter + 1 } := hf
    exact ⟨fun k hk => (by cases hk), fun _ => by rw [hf]⟩
  | refill => exact ⟨fun k hk => (by cases hk), fun _ => hf.2.1⟩
  | changeOwner k =>
    have hf : c' = { c with owner := k } := hf
    exact ⟨fun k' hk' => (by cases hk'; rw [hf]), fun hnot => absurd rfl (hnot k)⟩

/-- A close or a retirement pays, to the payee recorded in the checkpoint, at
least the ada locked in every checkpoint the transaction ends for that payee,
and so at least the ada this checkpoint held. Uses: a close and a retirement pay the payee. -/
theorem a_terminal_spend_returns_the_locked_ada (hL : L.Premises) (hash : S.HashBinds)
    {s : State} (h : Reachable S L Rules.full s) :
    ∀ ctx ∈ s.history, ∀ e ∈ ctx.spent, ∀ c, Genuine S e.2 c →
      (ctx.tx.actionOn e.1 = some .close ∨ ctx.tx.actionOn e.1 = some .retire) →
        e.2.ada ≤ lockedFor c.payee (ctx.ending S) ∧
          lockedFor c.payee (ctx.ending S) ≤ paidTo c.payee ctx.tx.outputs := by
  intro ctx hctx e he c hgen hterminal
  obtain ⟨s₀, _, I₀, A, _⟩ := history_accepted hL hash h ctx hctx
  obtain ⟨sp, hsp, _, hout, hdata, hact⟩ := A.spend_of_genuine he hgen
  rw [hact] at hterminal
  have hends : sp ∈ ctx.ending S := by
    refine List.mem_filter.mpr ⟨hsp, ?_⟩
    rcases hterminal with hc | hr
    · rw [Option.some.injEq] at hc; simp [hc, Action.ends, Action.continues]
    · rw [Option.some.injEq] at hr; simp [hr, Action.ends, Action.continues]
  refine ⟨hout ▸ le_lockedFor hends (congrArg Checkpoint.payee hdata), ?_⟩
  rw [← hdata]
  rcases hterminal with hc | hr
  · rw [Option.some.injEq] at hc
    exact of_decide_eq_true (A.holds (.close .paysThePayee)) sp (mem_closing.mpr ⟨hsp, hc⟩)
  · rw [Option.some.injEq] at hr
    exact of_decide_eq_true (A.holds (.retirement .paysThePayee)) sp
      (mem_retiring.mpr ⟨hsp, hr⟩)


/-- A continuing spend does not take ada out of the checkpoint: the genuine
successor holds at least the ada the spent checkpoint held.
Uses: the successor keeps the locked ada; the token is unique. -/
theorem a_continuing_spend_keeps_the_locked_ada (hL : L.Premises) (hash : S.HashBinds)
    {s : State} (h : Reachable S L Rules.full s) :
    ∀ ctx ∈ s.history, ∀ e ∈ ctx.spent, ∀ c, Genuine S e.2 c →
      ∀ o ∈ ctx.tx.outputs, ∀ c', Genuine S o c' → c'.identity = c.identity →
        e.2.ada ≤ o.ada := by
  intro ctx hctx e he c hgen o ho c' hgen' hid
  obtain ⟨s₀, _, I₀, A, _⟩ := history_accepted hL hash h ctx hctx
  obtain ⟨sp, hsp, _, hout, hdata, _⟩ := A.spend_of_genuine he hgen
  have htok : Asset.checkpoint c'.identity ∈ o.tokens := by rw [hgen'.2.2]; simp
  rcases A.token_provenance I₀ ho htok with hon | ⟨sp₂, hsp₂, hid₂, hsucc⟩
  · exfalso
    have hstarted := A.started_of_spend I₀ hsp
    rw [hdata, ← hid] at hstarted
    exact A.onboarded_is_new I₀ hon hstarted
  · have heq := A.spend_unique I₀ (mem_continuing.mp hsp₂).1 hsp (by rw [hid₂, hid, hdata])
    have hada := of_decide_eq_true (A.holds (.successor .keepsTheLockedAda)) sp₂ hsp₂ o hsucc
    rw [heq, hout] at hada
    exact hada

/-! ## Positions and the counter -/

/-- For a live checkpoint, every position below its counter has exactly one
unit in the mint history, and no position at or above it has one. Uses: the
counter starts at zero; an attestation moves it by exactly one and mints exactly
its own unit; a refill and a change of owner keep it and mint nothing; the
token is unique. -/
theorem positions_below_the_counter_are_minted_once (hL : L.Premises) (hash : S.HashBinds)
    {s : State} (h : Reachable S L Rules.full s) {c : Checkpoint} (hlive : s.Live S c)
    (position : Nat) :
    s.unitsAt c.identity position = if position < c.counter then 1 else 0 := by
  obtain ⟨e, he, hgen⟩ := hlive
  exact (invariant_of_reachable hL hash h).counted e he c hgen position

/-- No identity and position ever has two units, live or terminal. Uses: the rules of
`positions_below_the_counter_are_minted_once`, and that an ended identity mints nothing. -/
theorem no_position_is_minted_twice (hL : L.Premises) (hash : S.HashBinds) {s : State}
    (h : Reachable S L Rules.full s) (identity : Identity) (position : Nat) :
    s.unitsAt identity position ≤ 1 :=
  (invariant_of_reachable hL hash h).unitsOnce identity position

/-- A checkpoint that is live now and live later has a counter at least as
large later. Uses: an attestation moves the counter forward; a refill and a change of owner keep it;
the token is unique; an identity starts once. -/
theorem the_counter_never_decreases (hL : L.Premises) (hash : S.HashBinds) {s : State}
    (h : Reachable S L Rules.full s) {s' : State} (hsteps : Steps S L Rules.full s s')
    {c c' : Checkpoint} (hlive : s.Live S c) (hlive' : s'.Live S c')
    (hid : c'.identity = c.identity) : c.counter ≤ c'.counter := by
  have I := invariant_of_reachable hL hash h
  induction hsteps generalizing c' with
  | here =>
    obtain ⟨e, he, hgen⟩ := hlive
    obtain ⟨e', he', hgen'⟩ := hlive'
    have heq : e = e' :=
      at_most_one_output_holds_a_checkpoint_token hL hash h e he e' he' c.identity
        (by rw [hgen.2.2]; simp) (by rw [hgen'.2.2, hid]; simp)
    subst heq
    have hsame := hgen.2.1.symm.trans hgen'.2.1
    rw [Option.some.injEq] at hsame
    rw [hsame]
    exact Nat.le_refl _
  | step tx hsteps ha ih =>
    rename_i s''
    have I'' := Invariant.steps hL hash hsteps I
    have A := accepted_of_accepts hL ha
    obtain ⟨e', he', hgen'⟩ := hlive'
    rcases (mem_transact hL).mp he' with ⟨hu, _⟩ | hn
    · exact ih ⟨e', hu, hgen'⟩ hid
    · rcases A.origin I'' (mem_label hn).2.2 hgen' with ⟨hon, _⟩ | ⟨sp, hsp, hcont, hspid, hc'⟩
      · exfalso
        have hstarted := minted_grows hsteps _ (live_started I hlive)
        rw [← hid] at hstarted
        exact A.onboarded_is_new I'' hon hstarted
      · have hle := ih (c' := sp.data) ⟨_, (A.spend_entry hsp).1, A.spend_genuine hsp⟩
          (hspid.trans hid)
        have hf := A.follows hsp hcont hspid hc'
        cases hact : sp.action with
        | close => rw [hact] at hf; exact hf.elim
        | retire => rw [hact] at hf; exact hf.elim
        | attest =>
          rw [hact] at hf
          have hf : c' = { sp.data with counter := sp.data.counter + 1 } := hf
          have : c'.counter = sp.data.counter + 1 := by rw [hf]
          omega
        | changeOwner k =>
          rw [hact] at hf
          have hf : c' = { sp.data with owner := k } := hf
          have : c'.counter = sp.data.counter := by rw [hf]
          omega
        | refill =>
          rw [hact] at hf
          have := hf.2.2.1
          omega

/-! ## Each advance and its own mint -/

/-- The one-to-one match, in every accepted transaction: the units minted for
an identity and a position are as many as the checkpoints of that identity and
position spent to attest, and that is at most one.
Uses: the one-to-one match; the token is unique; a
script sees its own transaction. -/
theorem units_match_attesting_spends (hL : L.Premises) (hash : S.HashBinds) {s : State}
    (h : Reachable S L Rules.full s) :
    ∀ ctx ∈ s.history, ∀ identity position,
      ctx.tx.mint.count (.attestation identity position) =
          (ctx.attestedHere S).count (identity, position) ∧
        (ctx.attestedHere S).count (identity, position) ≤ 1 := by
  intro ctx hctx identity position
  obtain ⟨s₀, _, I₀, A, _⟩ := history_accepted hL hash h ctx hctx
  exact ⟨A.mint_count identity position, A.attested_count_le I₀ identity position⟩

/-- A transaction that spends a genuine checkpoint to attest mints exactly one
unit for that checkpoint's own identity and counter.
Uses: the one-to-one match; the token is unique. -/
theorem each_advance_accounts_for_its_own_mint (hL : L.Premises) (hash : S.HashBinds)
    {s : State} (h : Reachable S L Rules.full s) :
    ∀ ctx ∈ s.history, ∀ e ∈ ctx.spent, ∀ c, Genuine S e.2 c →
      ctx.tx.actionOn e.1 = some .attest →
        ctx.tx.mint.count (.attestation c.identity c.counter) = 1 := by
  intro ctx hctx e he c hgen hattest
  obtain ⟨s₀, _, I₀, A, _⟩ := history_accepted hL hash h ctx hctx
  obtain ⟨sp, hsp, _, _, hdata, hact⟩ := A.spend_of_genuine he hgen
  rw [hact, Option.some.injEq] at hattest
  have hge := A.minted_of_attesting (mem_attesting.mpr ⟨hsp, hattest⟩)
  have hle : ctx.tx.mint.count (.attestation sp.data.identity sp.data.counter) ≤ 1 := by
    rw [A.mint_count]; exact A.attested_count_le I₀ _ _
  rw [← hdata]
  omega

private theorem eq_of_length_one {α : Type} {l : List α} (h : l.length = 1) {a b : α}
    (ha : a ∈ l) (hb : b ∈ l) : a = b := by
  match l, h with
  | [x], _ =>
    rw [List.mem_singleton] at ha hb
    rw [ha, hb]

/-- A transaction that spends a genuine checkpoint to attest spends no other
genuine checkpoint. Uses: the one-to-one match, which lets an attesting
transaction spend exactly one checkpoint. -/
theorem a_transaction_that_attests_spends_one_checkpoint (hL : L.Premises)
    (hash : S.HashBinds) {s : State} (h : Reachable S L Rules.full s) :
    ∀ ctx ∈ s.history, ∀ e₁ ∈ ctx.spent, ∀ c₁, Genuine S e₁.2 c₁ →
      ctx.tx.actionOn e₁.1 = some .attest →
        ∀ e₂ ∈ ctx.spent, ∀ c₂, Genuine S e₂.2 c₂ → e₂ = e₁ := by
  intro ctx hctx e₁ he₁ c₁ hg₁ hattest e₂ he₂ c₂ hg₂
  obtain ⟨s₀, _, I₀, A, _⟩ := history_accepted hL hash h ctx hctx
  obtain ⟨sp₁, hsp₁, hr₁, ho₁, _, hact₁⟩ := A.spend_of_genuine he₁ hg₁
  obtain ⟨sp₂, hsp₂, hr₂, ho₂, _, _⟩ := A.spend_of_genuine he₂ hg₂
  rw [hact₁, Option.some.injEq] at hattest
  have hone := (of_decide_eq_true (A.holds .unitsMatchAttestingSpends)).2
    (List.ne_nil_of_mem (mem_attesting.mpr ⟨hsp₁, hattest⟩))
  have hsame := eq_of_length_one hone hsp₂ hsp₁
  rw [hsame] at hr₂ ho₂
  exact Prod.ext (hr₂.symm.trans hr₁) (ho₂.symm.trans ho₁)

/-- A transaction that spends a genuine checkpoint with any action but attest
mints no attestation unit at all: a refill, a change of owner, a close and a
retirement mint nothing. Uses: the one-to-one match. -/
theorem only_an_attestation_mints (hL : L.Premises) (hash : S.HashBinds) {s : State}
    (h : Reachable S L Rules.full s) :
    ∀ ctx ∈ s.history, ∀ e ∈ ctx.spent, ∀ c, Genuine S e.2 c →
      ctx.tx.actionOn e.1 ≠ some .attest →
        ∀ identity position, .attestation identity position ∉ ctx.tx.mint := by
  intro ctx hctx e he c hgen hnot identity position hm
  obtain ⟨s₀, _, I₀, A, _⟩ := history_accepted hL hash h ctx hctx
  obtain ⟨sp, hsp, _, _, _, hact⟩ := A.spend_of_genuine he hgen
  obtain ⟨sp', hsp', _, _⟩ := A.attesting_of_minted hm
  have hone := (of_decide_eq_true (A.holds .unitsMatchAttestingSpends)).2
    (List.ne_nil_of_mem hsp')
  have hsame := eq_of_length_one hone hsp (mem_attesting.mp hsp').1
  rw [hsame, (mem_attesting.mp hsp').2] at hact
  exact hnot hact

/-- Every token a transaction mints is held by one of its outputs, so a unit in
the mint history is a unit the chain shows as minted. Uses: tokens are
conserved; the mint field holds one net quantity for each asset. -/
theorem every_minted_token_reaches_an_output (hL : L.Premises) (hash : S.HashBinds)
    {s : State} (h : Reachable S L Rules.full s) :
    ∀ ctx ∈ s.history, ∀ a ∈ ctx.tx.mint, ∃ o ∈ ctx.tx.outputs, a ∈ o.tokens := by
  intro ctx hctx a ha
  obtain ⟨s₀, _, _, A, _⟩ := history_accepted hL hash h ctx hctx
  have hcons := A.conserved a
  have hm := count_pos_of_mem ha
  have hb : ctx.tx.burn.count a = 0 := List.count_eq_zero.mpr (A.net a ha)
  obtain ⟨e, he, hea⟩ :=
    holder_of_count_pos (a := a) (l := label 0 ctx.tx.outputs) (by omega)
  exact ⟨e.2, (mem_label he).2.2, hea⟩

/-! ## Independent senders -/

/-- A transaction leaves every unspent output it does not spend where it was,
unchanged. Uses: a reference input stays unspent. -/
theorem an_untouched_output_stays (hL : L.Premises) (s : State) (tx : Tx)
    {e : Nat × Output} (he : e ∈ s.unspent) (hfree : tx.spends e.1 = false) :
    e ∈ (transact S L s tx).unspent :=
  (mem_transact hL).mpr (Or.inl ⟨he, hfree⟩)

private theorem filter_after (hL : L.Premises) (s : State) (tx : Tx) (p : Nat → Bool)
    (hold : ∀ e ∈ s.unspent, p e.1 = true → tx.spends e.1 = false)
    (hnew : ∀ e ∈ label s.created tx.outputs, p e.1 = false) :
    (transact S L s tx).unspent.filter (fun e => p e.1) =
      s.unspent.filter (fun e => p e.1) := by
  rw [transact_eq hL]
  show (s.unspent.filter (fun e => !tx.spends e.1) ++ label s.created tx.outputs).filter _ = _
  rw [List.filter_append, List.filter_filter]
  have h1 : (label s.created tx.outputs).filter (fun e => p e.1) = [] :=
    List.filter_eq_nil_iff.mpr (fun e he => by simp [hnew e he])
  rw [h1, List.append_nil]
  apply List.filter_congr
  intro e he
  cases hp : p e.1 with
  | false => simp
  | true => simp [hold e he hp]

/-- A transaction that is accepted stays accepted after another transaction
that spends none of its spending inputs, reference inputs or collateral. It
holds for whatever the scripts enforce. Uses: the ledger premises only. -/
theorem a_disjoint_spend_stays_enabled (hL : L.Premises) {R : Rules} {s : State}
    (h : Reachable S L R s) {tx₁ tx₂ : Tx} (h₂ : accepts S L R s tx₂ = true)
    (hdisjoint : ∀ e ∈ s.unspent, tx₁.spends e.1 = true →
      tx₂.spends e.1 = false ∧ e.1 ∉ tx₂.references ∧ e.1 ∉ tx₂.collateral) :
    accepts S L R (transact S L s tx₁) tx₂ = true := by
  have hnum := numbered_of_reachable hL h
  have hsp : ∀ s : State, L.spendable s = s.unspent := by
    intro s; simp [Ledger.spendable, hL.outputsAreSpentOnce]
  unfold accepts at h₂ ⊢
  rw [Bool.and_eq_true] at h₂ ⊢
  obtain ⟨hadm, hacc⟩ := h₂
  unfold Ledger.admits at hadm
  rw [Bool.and_eq_true, Bool.and_eq_true, Bool.and_eq_true, decide_eq_true_eq,
    decide_eq_true_eq] at hadm
  obtain ⟨⟨⟨hin, href⟩, hcons⟩, hnet⟩ := hadm
  have hin : ∀ i ∈ tx₂.inputs, ∃ e ∈ s.unspent, e.1 = i.reference := by
    intro i hi
    obtain ⟨e, he, heq⟩ := hin i hi
    rw [hsp] at he
    exact ⟨e, he, heq⟩
  have href : ∀ r ∈ tx₂.references ++ tx₂.collateral, ∃ e ∈ s.unspent, e.1 = r := href
  have hspent : (transact S L s tx₁).unspent.filter (fun e => tx₂.spends e.1) =
      s.unspent.filter (fun e => tx₂.spends e.1) := by
    apply filter_after hL s tx₁ tx₂.spends
    · intro e he hp
      cases h1 : tx₁.spends e.1 with
      | false => rfl
      | true => rw [(hdisjoint e he h1).1] at hp; cases hp
    · intro e he
      cases hp : tx₂.spends e.1 with
      | false => rfl
      | true =>
        exfalso
        obtain ⟨i, hi, hie⟩ := List.any_eq_true.mp hp
        obtain ⟨e₀, he₀, heq⟩ := hin i hi
        have := hnum e₀ he₀
        have := (mem_label he).1
        have : i.reference = e.1 := beq_iff_eq.mp hie
        omega
  have hreferenced :
      (transact S L s tx₁).unspent.filter (fun e => tx₂.references.contains e.1) =
        s.unspent.filter (fun e => tx₂.references.contains e.1) := by
    apply filter_after hL s tx₁ (fun r => tx₂.references.contains r)
    · intro e he hp
      cases h1 : tx₁.spends e.1 with
      | false => rfl
      | true => exact absurd (by simpa using hp) (hdisjoint e he h1).2.1
    · intro e he
      cases hp : tx₂.references.contains e.1 with
      | false => rfl
      | true =>
        exfalso
        obtain ⟨e₀, he₀, heq⟩ := href e.1 (List.mem_append_left _ (by simpa using hp))
        have := hnum e₀ he₀
        have := (mem_label he).1
        omega
  have hshows : L.shows S (transact S L s tx₁) tx₂ = L.shows S s tx₂ := by
    unfold Ledger.shows
    rw [hsp, hsp, hspent, hreferenced]
    simp [hL.scriptsSeeTheirOwnTransaction]
  rw [hshows]
  refine ⟨?_, hacc⟩
  unfold Ledger.admits
  rw [Bool.and_eq_true, Bool.and_eq_true, Bool.and_eq_true, decide_eq_true_eq,
    decide_eq_true_eq]
  refine ⟨⟨⟨?_, ?_⟩, hcons⟩, hnet⟩
  · intro i hi
    obtain ⟨e, he, heq⟩ := hin i hi
    refine ⟨e, ?_, heq⟩
    rw [hsp]
    apply an_untouched_output_stays hL s tx₁ he
    cases h1 : tx₁.spends e.1 with
    | false => rfl
    | true =>
      exfalso
      have hno := (hdisjoint e he h1).1
      have hyes : tx₂.spends e.1 = true :=
        List.any_eq_true.mpr ⟨i, hi, beq_iff_eq.mpr heq.symm⟩
      rw [hno] at hyes
      cases hyes
  · intro r hr
    obtain ⟨e, he, heq⟩ := href r hr
    refine ⟨e, ?_, heq⟩
    apply an_untouched_output_stays hL s tx₁ he
    cases h1 : tx₁.spends e.1 with
    | false => rfl
    | true =>
      exfalso
      obtain ⟨_, hnr, hnc⟩ := hdisjoint e he h1
      rw [heq] at hnr hnc
      rcases List.mem_append.mp hr with hr | hr
      · exact hnr hr
      · exact hnc hr

/-- Of two transactions that spend the same unspent output, the second is
refused once the first is accepted. Uses: an output is spent at most once. -/
theorem competing_spends_exclude_each_other (hL : L.Premises) {R : Rules} {s : State}
    (h : Reachable S L R s) {tx₁ tx₂ : Tx} {e : Nat × Output} (he : e ∈ s.unspent)
    (h₁ : tx₁.spends e.1 = true) (h₂ : tx₂.spends e.1 = true) :
    accepts S L R (transact S L s tx₁) tx₂ = false := by
  have hnum := numbered_of_reachable hL h
  cases hacc : accepts S L R (transact S L s tx₁) tx₂ with
  | false => rfl
  | true =>
    exfalso
    unfold accepts at hacc
    rw [Bool.and_eq_true] at hacc
    have hadm := hacc.1
    unfold Ledger.admits at hadm
    rw [Bool.and_eq_true, Bool.and_eq_true, Bool.and_eq_true, decide_eq_true_eq] at hadm
    obtain ⟨i, hi, hie⟩ := List.any_eq_true.mp h₂
    obtain ⟨e', he', heq⟩ := hadm.1.1.1 i hi
    have hsp : L.spendable (transact S L s tx₁) = (transact S L s tx₁).unspent := by
      simp [Ledger.spendable, hL.outputsAreSpentOnce]
    rw [hsp] at he'
    have hsame : e'.1 = e.1 := heq.trans (beq_iff_eq.mp hie)
    rcases (mem_transact hL).mp he' with ⟨_, hns⟩ | hn
    · rw [hsame, h₁] at hns; cases hns
    · have := (mem_label hn).1
      have := hnum e he
      omega

/-! ## Keys by position -/

/-- A live checkpoint has a range that is not empty, fits the tree, has a root
of the commitment scheme and starts at or before the counter, and that root and
range were installed by a transaction the key holder signed.
Uses: the three installation obligations; onboarding and a refill start the range
at the counter; an attestation and a change of owner keep the root and the range; the key holder
signs onboarding and a refill. -/
theorem a_live_checkpoint_has_an_installed_range (hL : L.Premises) (hash : S.HashBinds)
    {s : State} (h : Reachable S L Rules.full s) {c : Checkpoint} (hlive : s.Live S c) :
    c.WellRanged S ∧ InstalledIn S s.history c := by
  obtain ⟨e, he, hgen⟩ := hlive
  have I := invariant_of_reachable hL hash h
  exact ⟨I.ranged e he c hgen, I.installed e he c hgen⟩

/-- While a live checkpoint has a position left, that position selects a leaf
of its root. Uses also: a root of the commitment scheme opens at every offset
below the capacity. -/
theorem the_next_position_has_a_leaf (hL : L.Premises) (hash : S.HashBinds)
    (hopen : S.RootsOpen) {s : State} (h : Reachable S L Rules.full s) {c : Checkpoint}
    (hlive : s.Live S c) (hleft : c.counter < c.rangeEnd) :
    ∃ key, S.keyAt c c.counter = some key := by
  obtain ⟨⟨r1, _, r3, r4⟩, _⟩ := a_live_checkpoint_has_an_installed_range hL hash h hlive
  unfold Setting.keyAt Checkpoint.offset
  rw [if_pos ⟨r1, hleft⟩]
  exact Option.isSome_iff_exists.mp (hopen c.root (c.counter - c.rangeStart) r4 (by omega))

/-- An attestation and a change of owner leave every position with the key it
had. A refill starts its new range at the counter, which it keeps. Uses: an
attestation and a change of owner keep the root and the range; a refill keeps the counter and
starts its range there. -/
theorem a_position_keeps_its_key_until_a_refill (hL : L.Premises) (hash : S.HashBinds)
    {s : State} (h : Reachable S L Rules.full s) :
    ∀ ctx ∈ s.history, ∀ e ∈ ctx.spent, ∀ c, Genuine S e.2 c →
      ∀ o ∈ ctx.tx.outputs, ∀ c', Genuine S o c' → c'.identity = c.identity →
        (ctx.tx.actionOn e.1 ≠ some .refill →
            ∀ position, S.keyAt c' position = S.keyAt c position) ∧
          (ctx.tx.actionOn e.1 = some .refill →
            c'.rangeStart = c.counter ∧ c'.counter = c.counter) := by
  intro ctx hctx e he c hgen o ho c' hgen' hid
  obtain ⟨a, hact, hf⟩ :=
    a_successor_follows_its_action hL hash h ctx hctx e he c hgen o ho c' hgen' hid
  rw [hact]
  cases a with
  | close => exact hf.elim
  | retire => exact hf.elim
  | attest =>
    have hf : c' = { c with counter := c.counter + 1 } := hf
    exact ⟨fun _ _ => by rw [hf]; rfl, fun hr => by cases hr⟩
  | changeOwner k =>
    have hf : c' = { c with owner := k } := hf
    exact ⟨fun _ _ => by rw [hf]; rfl, fun hr => by cases hr⟩
  | refill => exact ⟨fun hnot => absurd rfl hnot, fun _ => ⟨hf.2.2.2.2, hf.2.2.1⟩⟩

/-- Under the provisioning premise, every position of a live checkpoint's
range holds the public key derived for its identity and that position, whatever
range it was installed with. Uses: the provisioning premise and
`a_live_checkpoint_has_an_installed_range`. -/
theorem every_installed_position_holds_its_derived_key (hL : L.Premises)
    (hash : S.HashBinds) {s : State} (h : Reachable S L Rules.full s)
    {derive : Identity → Nat → S.PublicKey} (hprovisioned : Provisioned S derive s.history)
    {c : Checkpoint} (hlive : s.Live S c) (position : Nat)
    (hfrom : c.rangeStart ≤ position) (hbelow : position < c.rangeEnd) :
    S.keyAt c position = some (derive c.identity position) := by
  obtain ⟨e, he, hgen⟩ := hlive
  obtain ⟨x, hx, hk, o, ho, c₀, hg₀, e1, e2, e3, e4⟩ :=
    (invariant_of_reachable hL hash h).installed e he c hgen
  have hkey := hprovisioned x hx hk o ho hg₀.1 c₀ (by rw [hg₀.2.1]; simp) hg₀.2.2 position
    (by omega) (by omega)
  have hsame : S.keyAt c position = S.keyAt c₀ position := by
    simp only [Setting.keyAt, Checkpoint.offset, e2, e3, e4]
  rw [hsame, hkey, e1]

/-- Under the provisioning premise and the premise that derivation separates
pairs, two different pairs of live identity and installed position hold
different public keys. -/
theorem distinct_positions_hold_distinct_keys (hL : L.Premises) (hash : S.HashBinds)
    {s : State} (h : Reachable S L Rules.full s) {derive : Identity → Nat → S.PublicKey}
    (hprovisioned : Provisioned S derive s.history) (hseparates : Separates derive)
    {c c' : Checkpoint} (hlive : s.Live S c) (hlive' : s.Live S c') {position position' : Nat}
    (hfrom : c.rangeStart ≤ position) (hbelow : position < c.rangeEnd)
    (hfrom' : c'.rangeStart ≤ position') (hbelow' : position' < c'.rangeEnd)
    (hdistinct : c.identity ≠ c'.identity ∨ position ≠ position') :
    S.keyAt c position ≠ S.keyAt c' position' := by
  rw [every_installed_position_holds_its_derived_key hL hash h hprovisioned hlive position
      hfrom hbelow,
    every_installed_position_holds_its_derived_key hL hash h hprovisioned hlive' position'
      hfrom' hbelow']
  intro heq
  obtain ⟨hi, hp⟩ := hseparates _ _ _ _ (Option.some.inj heq)
  rcases hdistinct with hd | hd
  · exact hd hi
  · exact hd hp

/-! ## Ordinary transactions and runs -/

/-- The scripts ask nothing of a transaction that spends no output at the
protected address and mints neither a checkpoint token nor an attestation unit.
Its outputs are free: it may place any data and any token it holds at any
address, the protected one included. -/
theorem the_scripts_accept_an_ordinary_transaction (S : Setting) (ctx : Context)
    (hspent : ∀ e ∈ ctx.spent, e.2.address ≠ S.protectedAddress)
    (hmint : ∀ a ∈ ctx.tx.mint, a.onboards? = none ∧ a.unit? = none)
    (helsewhere : ctx.elsewhere = []) : Rules.full.accept S ctx = true := by
  have hs : ctx.spends S = [] := by
    unfold Context.spends
    split
    · apply List.filterMap_eq_nil_iff.mpr
      intro e he
      simp [Context.judge, hspent e he]
    · rfl
  have ho : ctx.onboarded = [] := by
    unfold Context.onboarded
    split
    · exact List.filterMap_eq_nil_iff.mpr (fun a ha => (hmint a ha).1)
    · rfl
  have hu : ctx.units = [] :=
    List.filterMap_eq_nil_iff.mpr (fun a ha => (hmint a ha).2)
  unfold Rules.accept
  simp only [Bool.and_eq_true, List.all_eq_true, Rules.full, Bool.not_true, Bool.false_or,
    and_true]
  intro o _
  cases o with
  | unitsMatchAttestingSpends =>
    simp [Obligation.holds, Context.attested, Context.attestedHere, Context.attesting,
      Context.attestsWithOneCheckpoint, Balanced, hs, hu, helsewhere]
  | recognition check =>
    cases check
    · simp only [Obligation.holds, decide_eq_true_eq]
      exact fun _ e he haddr => absurd haddr (hspent e he)
    · simp [Obligation.holds, hs]
    · simp [Obligation.holds, hs]
  | onboarding check => cases check <;> simp [Obligation.holds, ho]
  | installation check =>
    cases check <;> simp [Obligation.holds, Context.installed, Context.refilling, hs, ho]
  | successor check => cases check <;> simp [Obligation.holds, Context.continuing, hs]
  | attestation check => cases check <;> simp [Obligation.holds, Context.attesting, hs]
  | refill check => cases check <;> simp [Obligation.holds, Context.refilling, hs]
  | transfer check => cases check <;> simp [Obligation.holds, Context.transferring, hs]
  | close check =>
    cases check <;> simp [Obligation.holds, Context.closing, Context.ending, hs]
  | retirement check =>
    cases check <;> simp [Obligation.holds, Context.retiring, Context.ending, hs]

private theorem Steps.head {R : Rules} {s s' : State} {tx : Tx}
    (ha : accepts S L R s tx = true) (h : Steps S L R (transact S L s tx) s') :
    Steps S L R s s' := by
  induction h with
  | here => exact Steps.step tx Steps.here ha
  | step tx' _ ha' ih => exact Steps.step tx' ih ha'

/-- A run that is not refused moves the chain by accepted transactions. -/
theorem a_run_moves_by_accepted_transactions {R : Rules} :
    ∀ (txs : List Tx) {s s' : State}, run S L R s txs = some s' → Steps S L R s s' := by
  intro txs
  induction txs with
  | nil =>
    intro s s' h
    simp only [run, Option.some.injEq] at h
    subst h
    exact Steps.here
  | cons tx rest ih =>
    intro s s' h
    simp only [run] at h
    split at h
    · rename_i ha
      exact Steps.head ha (ih h)
    · cases h

end

end VerifiableEncryption.Checkpoints
