import VerifiableEncryption.CheckpointAttestation

/-!
# Attestation through a checkpoint: which secret opens an attested ciphertext

Every theorem here is about the full checkpoint rule (`Rules.full`) and the full
attestation policy (`Policy.full`) on a ledger that keeps its premises
(`Ledger.Premises`), with a hash that binds the output reference
(`Setting.HashBinds`). The premises about the name, the commitment, the proof
system, the provisioning and the derivation appear as hypotheses of the theorems
that need them. None is a Lean axiom.

The ledger under a reachable chain is reachable for the checkpoint rules, so
every theorem of `CheckpointHistory.lean` applies to it. The proofs here add one
record of what the attestation policy checked (`Logged`).
-/

namespace VerifiableEncryption.Checkpoints

section
variable {C : Crypto} {S : Setting} {K : Scheme C S} {L : Ledger}

/-! ## The ledger under a chain -/

/-- The ledger under a chain moves by transactions that the checkpoint rules
accept, whatever the attestation policy enforces. -/
theorem the_ledger_under_a_chain_moves_by_accepted_transactions {R : Rules} {A : Policy K}
    {s s' : Chain K} (h : Chain.Steps L R A s s') : Steps S L R s.state s'.state := by
  induction h with
  | here => exact Steps.here
  | step x _ ha ih =>
    unfold Chain.accepts at ha
    rw [Bool.and_eq_true] at ha
    exact Steps.step x.tx ih ha.1

/-- The ledger under a reachable chain is reachable, so every theorem about
reachable histories applies to it. -/
theorem the_ledger_under_a_reachable_chain_is_reachable {R : Rules} {A : Policy K}
    {s : Chain K} (h : Chain.Reachable L R A s) : Reachable S L R s.state :=
  the_ledger_under_a_chain_moves_by_accepted_transactions h

/-- A run that is not refused moves the chain by accepted transactions. -/
theorem a_chain_run_moves_by_accepted_transactions {R : Rules} {A : Policy K} :
    ∀ (xs : List (Submission K)) {s s' : Chain K},
      Chain.run L R A s xs = some s' → Chain.Steps L R A s s' := by
  intro xs
  induction xs with
  | nil =>
    intro s s' h
    simp only [Chain.run, Option.some.injEq] at h
    subst h
    exact Chain.Steps.here
  | cons x rest ih =>
    intro s s' h
    simp only [Chain.run] at h
    split at h
    · rename_i ha
      have hrest := ih h
      clear h ih
      induction hrest with
      | here => exact Chain.Steps.step x Chain.Steps.here ha
      | step x' _ ha' ih' => exact Chain.Steps.step x' ih' ha'
    · cases h

/-! ## What the scripts saw -/

/-- On a ledger that keeps its premises both scripts ran on every accepted
transaction, and the checkpoint rules accepted what they were shown. -/
private theorem shown (hL : L.Premises) {R : Rules} {s : State} (h : Reachable S L R s) :
    ∀ ctx ∈ s.history,
      ctx.validatorRuns = true ∧ ctx.policyRuns = true ∧ R.accept S ctx = true := by
  unfold Reachable at h
  induction h with
  | here => intro ctx hctx; simp [State.empty] at hctx
  | step tx hsteps ha ih =>
    rename_i s'
    intro ctx hctx
    have hctx : ctx ∈ L.shows S s' tx :: s'.history := hctx
    rcases List.mem_cons.mp hctx with rfl | hold
    · unfold accepts at ha
      rw [Bool.and_eq_true] at ha
      exact ⟨hL.spendingRunsTheValidator, hL.mintingRunsThePolicy, ha.2⟩
    · exact ih ctx hold

private theorem mem_units {u : Identity × Nat} {mint : List Asset} :
    u ∈ mint.filterMap Asset.unit? ↔ .attestation u.1 u.2 ∈ mint := by
  simp only [List.mem_filterMap]
  constructor
  · rintro ⟨a, ha, h⟩
    cases a <;> simp [Asset.unit?] at h
    subst h
    exact ha
  · intro h
    exact ⟨_, h, rfl⟩

private theorem mem_mintedIn {a : Asset} :
    ∀ {history : List Context} {ctx : Context}, ctx ∈ history → a ∈ ctx.tx.mint →
      a ∈ mintedIn history := by
  intro history
  induction history with
  | nil => intro ctx h; cases h
  | cons x xs ih =>
    intro ctx h ha
    simp only [mintedIn, List.mem_append]
    rcases List.mem_cons.mp h with rfl | h
    · exact Or.inl ha
    · exact Or.inr (ih h ha)

/-- A spent genuine checkpoint with the attest action is among the spends the
attestation policy reads. -/
private theorem attesting_of_genuine {ctx : Context} (hv : ctx.validatorRuns = true)
    {e : Nat × Output} {c : Checkpoint} (he : e ∈ ctx.spent) (hgen : Genuine S e.2 c)
    (hact : ctx.tx.actionOn e.1 = some .attest) :
    (⟨e.1, e.2, c, .attest⟩ : Spend) ∈ ctx.attesting S := by
  unfold Context.attesting Context.spends
  rw [if_pos hv, List.mem_filter]
  refine ⟨List.mem_filterMap.mpr ⟨e, he, ?_⟩, by simp⟩
  simp [Context.judge, hgen.1, hgen.2.1, hact]

private theorem Obligation.listed (o : Obligation) : o ∈ Obligation.all := by
  cases o <;> first | decide | (rename_i check; cases check <;> decide)

/-- A transaction that the full rule accepted has at most one attesting spend. -/
private theorem one_attesting_spend {ctx : Context} (hacc : Rules.full.accept S ctx = true)
    {sp₁ sp₂ : Spend} (h₁ : sp₁ ∈ ctx.attesting S) (h₂ : sp₂ ∈ ctx.attesting S) : sp₁ = sp₂ := by
  unfold Rules.accept at hacc
  simp only [Bool.and_eq_true, List.all_eq_true, Rules.full, Bool.not_true, Bool.false_or]
    at hacc
  have hone := (of_decide_eq_true (hacc.1 .unitsMatchAttestingSpends (Obligation.listed _))).2
    (List.ne_nil_of_mem h₁)
  have m₁ : sp₁ ∈ ctx.spends S := (List.mem_filter.mp h₁).1
  have m₂ : sp₂ ∈ ctx.spends S := (List.mem_filter.mp h₂).1
  match hl : ctx.spends S, hone with
  | [x], _ =>
    rw [hl, List.mem_singleton] at m₁ m₂
    rw [m₁, m₂]

/-- What the full attestation policy checked, when the policy ran. -/
private theorem checked {ctx : Context} {request : Option (Request K)}
    (hruns : ctx.policyRuns = true) (h : Policy.full.accept ctx request = true) :
    ∀ c : Check, c.holds K ctx request = true := by
  unfold Policy.accept at h
  simp only [hruns, Bool.not_true, Bool.false_or, Bool.and_eq_true, List.all_eq_true,
    Policy.full] at h
  intro c
  exact h.1 c (by cases c <;> decide)

/-- What every reachable chain records: every accepted transaction passed the
full policy, a transaction that minted a unit is among the mints with its
request, and every mint is such a transaction. -/
private structure Logged (s : Chain K) : Prop where
  judged : ∀ ctx ∈ s.state.history, ∃ request : Option (Request K),
    Policy.full.accept ctx request = true ∧
      (ctx.units ≠ [] → ∃ r, request = some r ∧ (ctx, r) ∈ s.mints)
  recorded : ∀ ctx r, (ctx, r) ∈ s.mints →
    ctx ∈ s.state.history ∧ ctx.units ≠ [] ∧ Policy.full.accept ctx (some r) = true

private theorem logged (hL : L.Premises) {s : Chain K}
    (h : Chain.Reachable L .full .full s) : Logged s := by
  unfold Chain.Reachable at h
  induction h with
  | here => constructor <;> simp [Chain.empty]
  | step x hsteps ha ih =>
    rename_i s'
    unfold Chain.accepts at ha
    rw [Bool.and_eq_true] at ha
    have hruns : (L.shows S s'.state x.tx).policyRuns = true := hL.mintingRunsThePolicy
    have hhistory : (s'.after L x).state.history = L.shows S s'.state x.tx :: s'.state.history :=
      rfl
    have hmints : (s'.after L x).mints =
        (if (L.shows S s'.state x.tx).units.isEmpty then []
          else x.request.toList.map (fun r => (L.shows S s'.state x.tx, r))) ++ s'.mints := rfl
    constructor
    · intro ctx hctx
      rw [hhistory] at hctx
      rcases List.mem_cons.mp hctx with rfl | hold
      · refine ⟨x.request, ha.2, fun hunits => ?_⟩
        have hcarries := of_decide_eq_true (checked hruns ha.2 .carriesARequest) hunits
        obtain ⟨r, hr⟩ := Option.isSome_iff_exists.mp hcarries
        refine ⟨r, hr, ?_⟩
        rw [hmints, if_neg (by simpa using hunits), hr]
        simp
      · obtain ⟨request, hacc, hrec⟩ := ih.judged ctx hold
        refine ⟨request, hacc, fun hunits => ?_⟩
        obtain ⟨r, hr, hm⟩ := hrec hunits
        exact ⟨r, hr, by rw [hmints]; exact List.mem_append_right _ hm⟩
    · intro ctx r hm
      rw [hmints] at hm
      rw [hhistory]
      rcases List.mem_append.mp hm with hnew | hold
      · split at hnew
        · cases hnew
        · rename_i hunits
          obtain ⟨r', hr', heq⟩ := List.mem_map.mp hnew
          simp only [Prod.mk.injEq] at heq
          obtain ⟨rfl, rfl⟩ := heq
          have hreq : x.request = some r' := by simpa using hr'
          exact ⟨List.mem_cons_self, by simpa using hunits, hreq ▸ ha.2⟩
      · obtain ⟨h1, h2, h3⟩ := ih.recorded ctx r hold
        exact ⟨List.mem_cons_of_mem _ h1, h2, h3⟩

/-- Under the provisioning premise the root of an installed checkpoint holds,
at the offset of each position of its range, the public key derived for its
identity and that position. -/
private theorem installed_leaf {derive : Identity → Nat → S.PublicKey} {history : List Context}
    (hprov : Provisioned S derive history) {c : Checkpoint} (hinst : InstalledIn S history c)
    {position : Nat} (hfrom : c.rangeStart ≤ position) (hbelow : position < c.rangeEnd) :
    S.leaf c.root (position - c.rangeStart) = some (derive c.identity position) := by
  obtain ⟨x, hx, hk, o, ho, c₀, hg₀, e1, e2, e3, e4⟩ := hinst
  have hkey := hprov x hx hk o ho hg₀.1 c₀ (by rw [hg₀.2.1]; simp) hg₀.2.2 position
    (by omega) (by omega)
  unfold Setting.keyAt Checkpoint.offset at hkey
  rw [if_pos ⟨by omega, by omega⟩] at hkey
  simpa [e1, e2, e3] using hkey

/-- What the chain shows about a recorded mint. -/
private theorem mint_facts (hL : L.Premises) (hash : S.HashBinds) {s : Chain K}
    (h : Chain.Reachable L .full .full s) {ctx : Context} {r : Request K}
    (hm : (ctx, r) ∈ s.mints) :
    ctx ∈ s.state.history ∧ ∃ e ∈ ctx.spent, ∃ c, Genuine S e.2 c ∧
      ctx.tx.actionOn e.1 = some .attest ∧ (⟨e.1, e.2, c, .attest⟩ : Spend) ∈ ctx.attesting S ∧
      .attestation c.identity c.counter ∈ ctx.tx.mint ∧
      c.rangeStart ≤ c.counter ∧ c.counter < c.rangeEnd ∧
      K.verify (K.statement c r) r.proof = true ∧ r.name = K.nameFor c r ∧
      InstalledIn S s.state.history c := by
  have hbase := the_ledger_under_a_reachable_chain_is_reachable h
  obtain ⟨hctx, hunits, hacc⟩ := (logged hL h).recorded ctx r hm
  obtain ⟨hv, hruns, _⟩ := shown hL hbase ctx hctx
  obtain ⟨u, hu⟩ := List.exists_mem_of_ne_nil _ hunits
  have hmint : Asset.attestation u.1 u.2 ∈ ctx.tx.mint := mem_units.mp hu
  obtain ⟨e, he, c, hgen, hid, hpos, hact, later, earlier, hsplit, x, hx, hinst⟩ :=
    every_root_used_by_a_mint_was_installed_by_the_key_holder hL hash hbase ctx hctx u.1 u.2
      hmint
  have hsp := attesting_of_genuine hv he hgen hact
  have hrange := of_decide_eq_true (checked hruns hacc .positionIsInTheRange) _ hsp
  have hproof := checked hruns hacc .proofVerifies
  have hnamed := checked hruns hacc .nameIsDerived
  simp only [Check.holds, Option.all_some, List.all_eq_true, decide_eq_true_eq] at hproof hnamed
  refine ⟨hctx, e, he, c, hgen, hact, hsp, by rw [hid, hpos]; exact hmint, hrange.1, hrange.2,
    hproof _ hsp, hnamed _ hsp, x, ?_, hinst⟩
  rw [hsplit]
  exact List.mem_append_right _ (List.mem_cons_of_mem _ hx)

/-! ## A matching mint identifies its checkpoint and binds the ciphertext -/

/-- A matching mint identifies the consumed checkpoint and binds the request.
When the verifier's check passes for a checkpoint identity, a position, a
ciphertext and a plaintext hash, some accepted transaction spent, to attest, the
genuine checkpoint with that identity and with its counter at that position,
and minted the unit of that identity and position. The request of that
transaction carried the ephemeral point of the ciphertext, the digest of its
body and that plaintext hash. The position lay in the installed range of the
checkpoint, the proof verified for the statement built from the root and the
range of that checkpoint, and that root and range were installed by a
transaction the key holder signed.
Uses: the name binds the full tuple; the policy derives the name from the
consumed checkpoint, checks the range and verifies the proof; the genuine spend
is in the same transaction; a unit is minted only under the attestation policy;
`every_root_used_by_a_mint_was_installed_by_the_key_holder`; the ledger premises
and the binding hash. -/
theorem a_matching_mint_identifies_its_checkpoint (hL : L.Premises) (hash : S.HashBinds)
    (hname : K.NameBinds) {s : Chain K} (h : Chain.Reachable L .full .full s)
    {identity : Identity} {position : Nat} {ct : Ciphertext C} {plaintextHash : C.Field}
    (hmatch : s.Attests identity position ct plaintextHash) :
    ∃ ctx ∈ s.state.history, ∃ e ∈ ctx.spent, ∃ c, Genuine S e.2 c ∧
      ctx.tx.actionOn e.1 = some .attest ∧ c.identity = identity ∧ c.counter = position ∧
      .attestation identity position ∈ ctx.tx.mint ∧
      ∃ r, (ctx, r) ∈ s.mints ∧ r.ephemeral = ct.ephemeral ∧
        r.bodyDigest = C.digest ct.body ∧ r.plaintextHash = plaintextHash ∧
        c.rangeStart ≤ position ∧ position < c.rangeEnd ∧
        K.verify ⟨c.root, position - c.rangeStart, ct.ephemeral, C.digest ct.body,
          plaintextHash⟩ r.proof = true ∧
        InstalledIn S s.state.history c := by
  unfold Chain.Attests Chain.names at hmatch
  obtain ⟨⟨ctx, r⟩, hm, hr⟩ := List.mem_map.mp hmatch
  obtain ⟨hctx, e, he, c, hgen, hact, _, hmint, hfrom, hbelow, hproof, hnamed, hinst⟩ :=
    mint_facts hL hash h hm
  have hr : r.name = K.name identity position ct.ephemeral (C.digest ct.body) plaintextHash := hr
  rw [hnamed] at hr
  obtain ⟨hid, hpos, hE, hd, hh⟩ := hname _ _ _ _ _ _ _ _ _ _ hr
  subst hid hpos
  refine ⟨ctx, hctx, e, he, c, hgen, hact, rfl, rfl, hmint, r, hm, hE, hd, hh, hfrom, hbelow,
    ?_, hinst⟩
  rw [← hE, ← hd, ← hh]
  exact hproof

/-- One name stands for one checkpoint identity, one position, one ciphertext
and one plaintext hash: two tuples that the verifier turns into the same name
are the same tuple, bodies included.
Uses: the name binds the full tuple; the digest binds the body. -/
theorem a_name_binds_the_checkpoint_the_ciphertext_and_the_hash (hname : K.NameBinds)
    {identity identity' : Identity} {position position' : Nat} {ct ct' : Ciphertext C}
    {plaintextHash plaintextHash' : C.Field}
    (h : K.name identity position ct.ephemeral (C.digest ct.body) plaintextHash =
      K.name identity' position' ct'.ephemeral (C.digest ct'.body) plaintextHash') :
    identity = identity' ∧ position = position' ∧ ct = ct' ∧ plaintextHash = plaintextHash' := by
  obtain ⟨hid, hpos, hE, hd, hh⟩ := hname _ _ _ _ _ _ _ _ _ _ h
  have hbody := C.digest_injective _ _ hd
  refine ⟨hid, hpos, ?_, hh⟩
  cases ct
  cases ct'
  simp only at hE hbody
  rw [hE, hbody]

/-! ## The derived secret opens an attested ciphertext -/

/-- When the verifier's check passes for a checkpoint identity, a position, a
ciphertext and a plaintext hash, the secret the key holder derives for that
identity and position decrypts the ciphertext to a plaintext with that hash.
Uses: `a_matching_mint_identifies_its_checkpoint`; the policy takes the root,
the range and the counter from the consumed checkpoint and checks the range;
knowledge soundness; the root binds the position; the leaf has a path; the key
holder installed that root with the derived keys; the derived public key is the
public key of the derived secret; `key_holder_recovers_preimage`. -/
theorem the_derived_secret_opens_an_attested_ciphertext (hL : L.Premises) (hash : S.HashBinds)
    (hname : K.NameBinds) (hsound : K.Sound) (hbind : K.PathsBind) (hopen : K.LeavesOpen)
    {derive : Identity → Nat → S.PublicKey} {secret : Identity → Nat → C.Scalar}
    (hderive : K.DerivesFrom derive secret) {s : Chain K}
    (h : Chain.Reachable L .full .full s) (hprov : Provisioned S derive s.state.history)
    {identity : Identity} {position : Nat} {ct : Ciphertext C} {plaintextHash : C.Field}
    (hmatch : s.Attests identity position ct plaintextHash) :
    C.hash (decrypt C (secret identity position) ct) = plaintextHash := by
  obtain ⟨ctx, _, e, _, c, _, _, hid, hpos, _, r, _, _, _, _, hfrom, hbelow, hproof, hinst⟩ :=
    a_matching_mint_identifies_its_checkpoint hL hash hname h hmatch
  have hleaf := installed_leaf hprov hinst hfrom hbelow
  obtain ⟨path, hpath⟩ := hopen _ _ _ hleaf
  obtain ⟨w, body, hmember, hcircuit⟩ := hsound _ _ hproof
  have hkey : w.key = derive c.identity position := hbind _ _ _ _ _ _ hmember hpath
  have hpoint : K.point w.key = C.publicKey (secret identity position) := by
    rw [hkey, hid]; exact hderive identity position
  exact (key_holder_recovers_preimage C
    (s := ⟨K.point w.key, ct.ephemeral, C.digest ct.body, plaintextHash⟩) hpoint hcircuit rfl
    rfl).2

/-! ## Every attested position has a provisioned secret -/

/-- Every unit was minted by a transaction that spent, to attest, the genuine
checkpoint of that identity with its counter at that position, and that
position lay in the installed range of the checkpoint: at or after its start
and before its end. The checkpoint therefore holds at that position the public
key derived for its identity and that position, which is the public key of the
derived secret.
Uses: the policy checks the half-open installed range; the one-to-one match;
the key holder installed the root; the provisioning premise, which covers the
positions of the range and nothing beyond its end; the derivation premise. -/
theorem every_attested_position_has_a_provisioned_secret (hL : L.Premises)
    (hash : S.HashBinds) {s : Chain K} (h : Chain.Reachable L .full .full s)
    {derive : Identity → Nat → S.PublicKey} {secret : Identity → Nat → C.Scalar}
    (hprov : Provisioned S derive s.state.history) (hderive : K.DerivesFrom derive secret) :
    ∀ ctx ∈ s.state.history, ∀ identity position,
      .attestation identity position ∈ ctx.tx.mint →
        ∃ e ∈ ctx.spent, ∃ c, Genuine S e.2 c ∧ c.identity = identity ∧
          c.counter = position ∧ c.rangeStart ≤ position ∧ position < c.rangeEnd ∧
          S.keyAt c position = some (derive identity position) ∧
          K.point (derive identity position) = C.publicKey (secret identity position) := by
  intro ctx hctx identity position hmint
  have hbase := the_ledger_under_a_reachable_chain_is_reachable h
  obtain ⟨hv, hruns, _⟩ := shown hL hbase ctx hctx
  obtain ⟨e, he, c, hgen, hid, hpos, hact, later, earlier, hsplit, x, hx, hinst⟩ :=
    every_root_used_by_a_mint_was_installed_by_the_key_holder hL hash hbase ctx hctx identity
      position hmint
  obtain ⟨request, hacc, _⟩ := (logged hL h).judged ctx hctx
  have hrange := of_decide_eq_true (checked hruns hacc .positionIsInTheRange) _
    (attesting_of_genuine hv he hgen hact)
  have hrange : c.rangeStart ≤ c.counter ∧ c.counter < c.rangeEnd := hrange
  have hinstalled : InstalledIn S s.state.history c :=
    ⟨x, by rw [hsplit]; exact List.mem_append_right _ (List.mem_cons_of_mem _ hx), hinst⟩
  have hleaf := installed_leaf hprov hinstalled hrange.1 hrange.2
  subst hid hpos
  refine ⟨e, he, c, hgen, rfl, rfl, hrange.1, hrange.2, ?_, hderive _ _⟩
  unfold Setting.keyAt Checkpoint.offset
  rw [if_pos hrange]
  exact hleaf

/-- A mint past the installed end is refused. From any chain, a transaction
that spends, to attest, an unspent genuine checkpoint whose counter is at or
beyond the end of its range is not accepted, under any script rule, whatever request and proof it
carries and whatever leaf the tree may hold at that offset.
Uses: the policy checks the position against the installed end; the ledger
shows the scripts the outputs the transaction spends; spending a script output
runs its validator; a token is minted only under its policy. -/
theorem a_mint_past_the_installed_end_is_refused {R : Rules} (hL : L.Premises) {s : Chain K}
    {x : Submission K} {e : Nat × Output} {c : Checkpoint} (he : e ∈ s.state.unspent)
    (hgen : Genuine S e.2 c) (hspends : x.tx.spends e.1 = true)
    (hact : x.tx.actionOn e.1 = some .attest) (hend : c.rangeEnd ≤ c.counter) :
    s.accepts L R .full x = false := by
  cases hacc : s.accepts L R .full x with
  | false => rfl
  | true =>
    exfalso
    unfold Chain.accepts at hacc
    rw [Bool.and_eq_true] at hacc
    have hspent : e ∈ (L.shows S s.state x.tx).spent := by
      simp [Ledger.shows, Ledger.spendable, hL.outputsAreSpentOnce, he, hspends]
    have hsp := attesting_of_genuine (ctx := L.shows S s.state x.tx)
      hL.spendingRunsTheValidator hspent hgen hact
    have hruns : (L.shows S s.state x.tx).policyRuns = true := hL.mintingRunsThePolicy
    have hrange := of_decide_eq_true (checked hruns hacc.2 .positionIsInTheRange) _ hsp
    have hbelow : c.counter < c.rangeEnd := hrange.2
    omega

/-! ## A public key encrypts at most one mint unit -/

/-- The public key that encrypts a mint unit is the key derived for the
checkpoint identity and the position of that unit, and that unit was minted
exactly once.
Uses: the root binds the position; the leaf has a path; the provisioning
premise; the policy builds the statement from the consumed checkpoint and checks
the range; a transaction that attests spends one checkpoint;
`no_position_is_minted_twice`. -/
theorem the_key_that_encrypts_a_mint_is_the_derived_key (hL : L.Premises) (hash : S.HashBinds)
    (hbind : K.PathsBind) (hopen : K.LeavesOpen) {s : Chain K}
    (h : Chain.Reachable L .full .full s) {derive : Identity → Nat → S.PublicKey}
    (hprov : Provisioned S derive s.state.history) {key : C.Point} {identity : Identity}
    {position : Nat} (hkey : s.EncryptsTo key identity position) :
    key = K.point (derive identity position) ∧ s.state.unitsAt identity position = 1 := by
  obtain ⟨ctx, r, hm, sp, hsp, hid, hpos, w, body, ⟨hmember, _⟩, hpoint⟩ := hkey
  have hbase := the_ledger_under_a_reachable_chain_is_reachable h
  obtain ⟨hctx, e, _, c, _, _, hsp', hmint, hfrom, hbelow, _, _, hinst⟩ :=
    mint_facts hL hash h hm
  obtain ⟨_, _, hacc⟩ := shown hL hbase ctx hctx
  have hsame : sp = ⟨e.1, e.2, c, .attest⟩ := one_attesting_spend hacc hsp hsp'
  subst hsame
  have hid : c.identity = identity := hid
  have hpos : c.counter = position := hpos
  subst hid hpos
  have hleaf := installed_leaf hprov hinst hfrom hbelow
  obtain ⟨path, hpath⟩ := hopen _ _ _ hleaf
  have hwkey : w.key = derive c.identity c.counter := hbind _ _ _ _ _ _ hmember hpath
  refine ⟨by rw [← hpoint, hwkey], ?_⟩
  have hle := no_position_is_minted_twice hL hash hbase c.identity c.counter
  have hge : 0 < s.state.unitsAt c.identity c.counter :=
    List.count_pos_iff.mpr (mem_mintedIn hctx hmint)
  omega

/-- A public key encrypts at most one accepted mint unit: when one key encrypts
the unit of a checkpoint identity and a position and also the unit of another
identity and position, the two are the same identity and position, and that
unit was minted exactly once.
Uses: `the_key_that_encrypts_a_mint_is_the_derived_key` and the premise that
derivation gives distinct keys to distinct pairs. -/
theorem a_public_key_encrypts_at_most_one_mint_unit (hL : L.Premises) (hash : S.HashBinds)
    (hbind : K.PathsBind) (hopen : K.LeavesOpen) {s : Chain K}
    (h : Chain.Reachable L .full .full s) {derive : Identity → Nat → S.PublicKey}
    (hprov : Provisioned S derive s.state.history)
    (hseparates : Separates (fun identity position => K.point (derive identity position)))
    {key : C.Point} {identity identity' : Identity} {position position' : Nat}
    (hfirst : s.EncryptsTo key identity position)
    (hsecond : s.EncryptsTo key identity' position') :
    identity = identity' ∧ position = position' ∧ s.state.unitsAt identity position = 1 := by
  obtain ⟨h₁, hone⟩ := the_key_that_encrypts_a_mint_is_the_derived_key hL hash hbind hopen h
    hprov hfirst
  obtain ⟨h₂, _⟩ := the_key_that_encrypts_a_mint_is_the_derived_key hL hash hbind hopen h
    hprov hsecond
  obtain ⟨hid, hpos⟩ := hseparates _ _ _ _ (h₁.symm.trans h₂)
  exact ⟨hid, hpos, hone⟩

/-- Every unit in the mint history has a public key that encrypts it.
Uses: a transaction that mints a unit carries a request; the policy verifies
the proof; knowledge soundness. -/
theorem every_mint_unit_has_an_encryption_key (hL : L.Premises) (hash : S.HashBinds)
    (hsound : K.Sound) {s : Chain K} (h : Chain.Reachable L .full .full s) :
    ∀ ctx ∈ s.state.history, ∀ identity position,
      .attestation identity position ∈ ctx.tx.mint →
        ∃ key, s.EncryptsTo key identity position := by
  intro ctx hctx identity position hmint
  have hbase := the_ledger_under_a_reachable_chain_is_reachable h
  obtain ⟨hv, hruns, hacc⟩ := shown hL hbase ctx hctx
  obtain ⟨_, _, hrec⟩ := (logged hL h).judged ctx hctx
  obtain ⟨r, _, hm⟩ := hrec (List.ne_nil_of_mem ((mem_units (u := (identity, position))).mpr hmint))
  obtain ⟨_, e, _, c, _, _, hsp, _, _, _, hproof, _, _⟩ := mint_facts hL hash h hm
  obtain ⟨e', he', c', hgen', hid', hpos', hact', _⟩ :=
    every_root_used_by_a_mint_was_installed_by_the_key_holder hL hash hbase ctx hctx identity
      position hmint
  have hsame := one_attesting_spend hacc (attesting_of_genuine hv he' hgen' hact') hsp
  have hc : c' = c := congrArg Spend.data hsame
  subst hc
  obtain ⟨w, body, hrel⟩ := hsound _ _ hproof
  exact ⟨K.point w.key, ctx, r, hm, _, hsp, hid', hpos', w, body, hrel, rfl⟩

/-! ## An honest sender with a key left can attest -/

private theorem mem_label {os : List Output} :
    ∀ {n : Nat} {e : Nat × Output}, e ∈ label n os → n ≤ e.1 ∧ e.1 < n + os.length := by
  induction os with
  | nil => intro n e h; cases h
  | cons o os ih =>
    intro n e h
    simp only [label, List.mem_cons] at h
    rcases h with rfl | h
    · simp
    · have := ih h
      simp only [List.length_cons]
      omega

private theorem label_distinct (os : List Output) :
    ∀ n, (label n os).Pairwise (fun a b => a.1 ≠ b.1) := by
  induction os with
  | nil => intro n; exact List.Pairwise.nil
  | cons o os ih =>
    intro n
    simp only [label, List.pairwise_cons]
    refine ⟨fun b hb => ?_, ih (n + 1)⟩
    have := (mem_label hb).1
    omega

/-- On a ledger that keeps its premises no two unspent outputs share a
reference, whatever the scripts enforce. -/
private theorem references_distinct (hL : L.Premises) {R : Rules} {s : State}
    (h : Reachable S L R s) :
    s.unspent.Pairwise (fun a b => a.1 ≠ b.1) ∧ ∀ x ∈ s.unspent, x.1 < s.created := by
  unfold Reachable at h
  induction h with
  | here => simp [State.empty]
  | step tx hsteps ha ih =>
    rename_i s'
    have hunspent : (transact S L s' tx).unspent =
        s'.unspent.filter (fun e => !L.removes tx e) ++ label s'.created tx.outputs := by
      simp [transact, hL.referencesAreUnique]
    have hcreated : (transact S L s' tx).created = s'.created + tx.outputs.length := rfl
    rw [hunspent, hcreated]
    refine ⟨List.pairwise_append.mpr ⟨ih.1.filter _, label_distinct _ _, ?_⟩, ?_⟩
    · intro a ha b hb
      have := ih.2 a (List.mem_filter.mp ha).1
      have := (mem_label hb).1
      omega
    · intro x hx
      rcases List.mem_append.mp hx with hx | hx
      · have := ih.2 x (List.mem_filter.mp hx).1
        omega
      · have := (mem_label hx).2
        omega

private theorem tokensOf_append (l₁ l₂ : List (Nat × Output)) :
    tokensOf (l₁ ++ l₂) = tokensOf l₁ ++ tokensOf l₂ := by
  induction l₁ with
  | nil => rfl
  | cons e es ih => simp [tokensOf, ih, List.append_assoc]

private theorem tokensOf_plain {l : List (Nat × Output)} (h : ∀ x ∈ l, x.2.tokens = []) :
    tokensOf l = [] := by
  induction l with
  | nil => rfl
  | cons e es ih =>
    simp only [tokensOf, h e List.mem_cons_self, List.nil_append]
    exact ih (fun x hx => h x (List.mem_cons_of_mem _ hx))

/-- Among outputs with distinct references, the selected ones are one chosen
output and others with other references. -/
private theorem selected {l : List (Nat × Output)} (hd : l.Pairwise (fun a b => a.1 ≠ b.1))
    {e : Nat × Output} (he : e ∈ l) (p : Nat × Output → Bool) (hp : p e = true) :
    ∃ pre post, l.filter p = pre ++ e :: post ∧
      ∀ x ∈ pre ++ post, x ∈ l ∧ p x = true ∧ x.1 ≠ e.1 := by
  obtain ⟨pre, post, hsplit⟩ := List.append_of_mem (List.mem_filter.mpr ⟨he, hp⟩)
  have hd' := hd.filter p
  rw [hsplit, List.pairwise_append, List.pairwise_cons] at hd'
  obtain ⟨_, ⟨hpost, _⟩, hpre⟩ := hd'
  refine ⟨pre, post, hsplit, fun x hx => ?_⟩
  have hin : x ∈ l.filter p := by
    rw [hsplit]
    rcases List.mem_append.mp hx with h | h
    · exact List.mem_append_left _ h
    · exact List.mem_append_right _ (List.mem_cons_of_mem _ h)
  obtain ⟨hl, hpx⟩ := List.mem_filter.mp hin
  refine ⟨hl, hpx, ?_⟩
  rcases List.mem_append.mp hx with h | h
  · exact hpre x h e List.mem_cons_self
  · exact fun heq => hpost x h heq.symm

/-- The checkpoint rules and the ledger accept the transaction of an honest
sender: it spends a genuine unspent checkpoint, funding inputs that are ordinary
outputs without tokens, and collateral that is unspent. -/
private theorem attestingTx_accepted (hL : L.Premises) {s : State}
    (hdistinct : s.unspent.Pairwise (fun a b => a.1 ≠ b.1)) {e : Nat × Output} {c : Checkpoint}
    (he : e ∈ s.unspent) (hgen : Genuine S e.2 c) {funding collateral : List Nat}
    (receiver : Address) (hfunded : ∀ r ∈ funding, ∃ x ∈ s.unspent, x.1 = r)
    (hplain : ∀ x ∈ s.unspent, x.1 ∈ funding →
      x.2.address ≠ S.protectedAddress ∧ x.2.tokens = [])
    (hcollateral : ∀ r ∈ collateral, ∃ x ∈ s.unspent, x.1 = r) :
    accepts S L Rules.full s (attestingTx S e.1 e.2.ada c funding collateral receiver) = true ∧
      (L.shows S s (attestingTx S e.1 e.2.ada c funding collateral receiver)).attesting S =
        [⟨e.1, e.2, c, .attest⟩] ∧
      (L.shows S s (attestingTx S e.1 e.2.ada c funding collateral receiver)).units =
        [(c.identity, c.counter)] := by
  obtain ⟨haddr, hdata, htokens⟩ := hgen
  generalize htx : attestingTx S e.1 e.2.ada c funding collateral receiver = tx
  have hinputs : tx.inputs = { reference := e.1, action := some .attest } ::
      funding.map (fun r => { reference := r }) := by rw [← htx]; rfl
  have houtputs : tx.outputs =
      [ { address := S.protectedAddress, ada := e.2.ada, tokens := [.checkpoint c.identity],
          data := some { c with counter := c.counter + 1 } },
        { address := receiver, tokens := [.attestation c.identity c.counter] } ] := by
    rw [← htx]; rfl
  have hmint : tx.mint = [.attestation c.identity c.counter] := by rw [← htx]; rfl
  have hburn : tx.burn = [] := by rw [← htx]; rfl
  have hreferences : tx.references = [] := by rw [← htx]; rfl
  have hcoll : tx.collateral = collateral := by rw [← htx]; rfl
  have hsigners : tx.signers = [c.owner] := by rw [← htx]; rfl
  have hspends : ∀ r, tx.spends r = true ↔ r = e.1 ∨ r ∈ funding := by
    intro r
    simp only [Tx.spends, hinputs, List.any_cons, List.any_map, Bool.or_eq_true, beq_iff_eq,
      List.any_eq_true, Function.comp]
    constructor
    · rintro (h | ⟨x, hx, h⟩)
      · exact Or.inl h.symm
      · exact Or.inr (h ▸ hx)
    · rintro (h | h)
      · exact Or.inl h.symm
      · exact Or.inr ⟨r, h, rfl⟩
  have haction : tx.actionOn e.1 = some .attest := by
    simp [Tx.actionOn, hinputs]
  have hspent : (L.shows S s tx).spent = s.unspent.filter (fun x => tx.spends x.1) := by
    simp [Ledger.shows, Ledger.spendable, hL.outputsAreSpentOnce]
  obtain ⟨pre, post, hsplit, hothers⟩ :=
    selected hdistinct he (fun x => tx.spends x.1) ((hspends e.1).mpr (Or.inl rfl))
  have hother : ∀ x ∈ pre ++ post, x.2.address ≠ S.protectedAddress ∧ x.2.tokens = [] := by
    intro x hx
    obtain ⟨hl, hpx, hne⟩ := hothers x hx
    rcases (hspends x.1).mp hpx with h | h
    · exact absurd h hne
    · exact hplain x hl h
  have hjudge : (L.shows S s tx).judge S e = some ⟨e.1, e.2, c, .attest⟩ := by
    simp [Context.judge, haddr, hdata, Ledger.shows, haction]
  have hjudgeOther : ∀ x ∈ pre ++ post, (L.shows S s tx).judge S x = none := by
    intro x hx
    simp [Context.judge, (hother x hx).1]
  have hs : (L.shows S s tx).spends S = [⟨e.1, e.2, c, .attest⟩] := by
    unfold Context.spends
    rw [if_pos (show (L.shows S s tx).validatorRuns = true from hL.spendingRunsTheValidator),
      hspent, hsplit, List.filterMap_append, List.filterMap_cons, hjudge,
      List.filterMap_eq_nil_iff.mpr (fun x hx => hjudgeOther x (List.mem_append_left _ hx)),
      List.filterMap_eq_nil_iff.mpr (fun x hx => hjudgeOther x (List.mem_append_right _ hx))]
    rfl
  have htok : tokensOf (L.shows S s tx).spent = [.checkpoint c.identity] := by
    rw [hspent, hsplit, tokensOf_append,
      tokensOf_plain (fun x hx => (hother x (List.mem_append_left _ hx)).2)]
    simp only [tokensOf, htokens, List.nil_append]
    rw [tokensOf_plain (fun x hx => (hother x (List.mem_append_right _ hx)).2)]
    rfl
  have hctx : (L.shows S s tx).tx = tx := rfl
  have hatt : (L.shows S s tx).attesting S = [⟨e.1, e.2, c, .attest⟩] := by
    simp [Context.attesting, hs]
  have hcont : (L.shows S s tx).continuing S = [⟨e.1, e.2, c, .attest⟩] := by
    simp [Context.continuing, hs, Action.continues]
  have href : (L.shows S s tx).refilling S = [] := by simp [Context.refilling, hs]
  have hclo : (L.shows S s tx).closing S = [] := by simp [Context.closing, hs]
  have hret : (L.shows S s tx).retiring S = [] := by simp [Context.retiring, hs]
  have htra : (L.shows S s tx).transferring S = [] := by simp [Context.transferring, hs]
  have hend : (L.shows S s tx).ending S = [] := by
    simp [Context.ending, hs, Action.ends, Action.continues]
  have hon : (L.shows S s tx).onboarded = [] := by
    simp [Context.onboarded, hctx, hmint, Asset.onboards?]
  have hunits : (L.shows S s tx).units = [(c.identity, c.counter)] := by
    simp [Context.units, hctx, hmint, Asset.unit?]
  have hels : (L.shows S s tx).elsewhere = [] := by
    simp [Ledger.shows, hL.scriptsSeeTheirOwnTransaction]
  have hsucc : (L.shows S s tx).successors ⟨e.1, e.2, c, .attest⟩ =
      [ { address := S.protectedAddress, ada := e.2.ada, tokens := [.checkpoint c.identity],
          data := some { c with counter := c.counter + 1 } } ] := by
    simp [Context.successors, hctx, houtputs, Output.claims]
  have hsd : (L.shows S s tx).successorData ⟨e.1, e.2, c, .attest⟩ =
      [{ c with counter := c.counter + 1 }] := by
    simp [Context.successorData, hsucc]
  refine ⟨?_, hatt, hunits⟩
  unfold accepts
  rw [Bool.and_eq_true]
  constructor
  · unfold Ledger.admits
    simp only [Bool.and_eq_true, decide_eq_true_eq, hL.tokensAreConserved, hL.mintIsNet,
      Bool.not_true, Bool.false_or, hctx]
    refine ⟨⟨⟨?_, ?_⟩, ?_⟩, ?_⟩
    · intro i hi
      have hsp : L.spendable s = s.unspent := by simp [Ledger.spendable, hL.outputsAreSpentOnce]
      rw [hsp]
      rw [hinputs] at hi
      rcases List.mem_cons.mp hi with rfl | hi
      · exact ⟨e, he, rfl⟩
      · obtain ⟨r, hr, rfl⟩ := List.mem_map.mp hi
        exact hfunded r hr
    · intro r hr
      rw [hreferences, hcoll, List.nil_append] at hr
      exact hcollateral r hr
    · rw [htok, hmint, houtputs, hburn]
      intro x _
      rfl
    · rw [hburn]
      intro a _ hin
      cases hin
  · unfold Rules.accept
    simp only [Bool.and_eq_true, List.all_eq_true, Rules.full, Bool.not_true, Bool.false_or,
      and_true]
    intro o _
    cases o with
    | recognition check =>
      cases check
      · simp only [Obligation.holds, decide_eq_true_eq]
        intro _ x hx hxaddr
        rw [hspent, hsplit] at hx
        rcases List.mem_append.mp hx with hx | hx
        · exact absurd hxaddr (hother x (List.mem_append_left _ hx)).1
        · rcases List.mem_cons.mp hx with rfl | hx
          · simp [hdata, hctx, haction]
          · exact absurd hxaddr (hother x (List.mem_append_right _ hx)).1
      · simp [Obligation.holds, hs, htokens, Asset.named]
      · simp [Obligation.holds, hs, htokens]
    | onboarding check => cases check <;> simp [Obligation.holds, hon]
    | installation check =>
      cases check <;> simp [Obligation.holds, Context.installed, hon, href]
    | successor check =>
      cases check <;> simp [Obligation.holds, hcont, hsucc, hsd, htokens]
    | attestation check =>
      cases check <;> simp [Obligation.holds, hatt, hsd, hctx, hsigners]
    | refill check => cases check <;> simp [Obligation.holds, href]
    | transfer check => cases check <;> simp [Obligation.holds, htra]
    | close check => cases check <;> simp [Obligation.holds, hclo]
    | retirement check => cases check <;> simp [Obligation.holds, hret]
    | unitsMatchAttestingSpends =>
      simp [Obligation.holds, Context.attested, Context.attestedHere, hatt, hunits, hels,
        Context.attestsWithOneCheckpoint, hs, Balanced]

/-- An honest sender with a key left can attest. From a reachable chain, take a
live checkpoint whose counter is before the end of its range, funding inputs
that are unspent ordinary outputs without tokens, collateral that is unspent,
a path that opens the root at the counter's offset to a public key, and a
secret whose public key is that key. For any ephemeral scalar and any plaintext
the transaction that spends the checkpoint and the funding, recreates the
checkpoint with the counter one higher, mints the unit and is signed by the
owner is accepted with a request the sender can build. Afterwards the successor
is live, the verifier's check passes for the checkpoint identity, the position
used, the ciphertext and the hash of the plaintext, and the secret decrypts the
ciphertext to the plaintext.
Uses: the checkpoint rules for an attestation; the range check, which admits
the last position of the range; proof completeness; the ledger premises. -/
theorem an_honest_sender_with_a_key_left_can_attest (hL : L.Premises) (hash : S.HashBinds)
    (hcomplete : K.Complete) {s : Chain K} (h : Chain.Reachable L .full .full s)
    {e : Nat × Output} {c : Checkpoint} (he : e ∈ s.state.unspent) (hgen : Genuine S e.2 c)
    (hleft : c.counter < c.rangeEnd) {funding collateral : List Nat} (receiver : Address)
    (hfunded : ∀ r ∈ funding, ∃ x ∈ s.state.unspent, x.1 = r)
    (hplain : ∀ x ∈ s.state.unspent, x.1 ∈ funding →
      x.2.address ≠ S.protectedAddress ∧ x.2.tokens = [])
    (hcollateral : ∀ r ∈ collateral, ∃ x ∈ s.state.unspent, x.1 = r)
    {key : S.PublicKey} {path : K.Path}
    (hpath : K.opens c.root (c.counter - c.rangeStart) path key = true)
    {secret : C.Scalar} (hsecret : K.point key = C.publicKey secret)
    (scalar : C.Scalar) (plaintext : List C.Field) :
    ∃ x : Submission K,
      x.tx = attestingTx S e.1 e.2.ada c funding collateral receiver ∧
      s.accepts L .full .full x = true ∧
      (s.after L x).state.Live S { c with counter := c.counter + 1 } ∧
      (s.after L x).Attests c.identity c.counter (encrypt C (K.point key) scalar plaintext)
        (C.hash plaintext) ∧
      decrypt C secret (encrypt C (K.point key) scalar plaintext) = plaintext := by
  have hbase := the_ledger_under_a_reachable_chain_is_reachable h
  obtain ⟨hacc, hatt, hunits⟩ :=
    attestingTx_accepted hL (references_distinct hL hbase).1 he hgen receiver hfunded hplain
      hcollateral
  have hfrom : c.rangeStart ≤ c.counter :=
    (a_live_checkpoint_has_an_installed_range hL hash hbase ⟨e, he, hgen⟩).1.1
  obtain ⟨π, hπ⟩ := hcomplete
    ⟨c.root, c.counter - c.rangeStart, (encrypt C (K.point key) scalar plaintext).ephemeral,
      C.digest (encrypt C (K.point key) scalar plaintext).body, C.hash plaintext⟩
    ⟨key, path, scalar, plaintext⟩ (encrypt C (K.point key) scalar plaintext).body
    ⟨hpath, encrypt_satisfies_circuit C (K.point key) scalar plaintext⟩
  let r : Request K :=
    { ephemeral := (encrypt C (K.point key) scalar plaintext).ephemeral
      bodyDigest := C.digest (encrypt C (K.point key) scalar plaintext).body
      plaintextHash := C.hash plaintext
      proof := π
      name := K.name c.identity c.counter (encrypt C (K.point key) scalar plaintext).ephemeral
        (C.digest (encrypt C (K.point key) scalar plaintext).body) (C.hash plaintext) }
  refine ⟨⟨attestingTx S e.1 e.2.ada c funding collateral receiver, some r⟩, rfl, ?_, ?_, ?_, ?_⟩
  · unfold Chain.accepts
    rw [Bool.and_eq_true]
    refine ⟨hacc, ?_⟩
    unfold Policy.accept
    simp only [Policy.full, Check.all, List.all_cons, List.all_nil, Bool.not_true, Bool.false_or,
      Bool.and_true, Bool.or_eq_true, Bool.and_eq_true]
    refine Or.inr ⟨?_, ?_, ?_, ?_, rfl⟩
    · simp [Check.holds]
    · simpa [Check.holds, hatt] using And.intro hfrom hleft
    · simpa [Check.holds, hatt] using hπ
    · simp [Check.holds, hatt, Scheme.nameFor, r]
  · refine ⟨(s.state.created,
      { address := S.protectedAddress, ada := e.2.ada, tokens := [.checkpoint c.identity],
        data := some { c with counter := c.counter + 1 } }), ?_, rfl, rfl, rfl⟩
    show _ ∈ (transact S L s.state _).unspent
    simp [transact, attestingTx, label, hL.referencesAreUnique]
  · unfold Chain.Attests Chain.names Chain.after
    simp [hunits, r]
  · rw [hsecret]
    exact decrypt_encrypt C secret scalar plaintext

/-- The same, with the key, the path and the secret taken from the premises:
when every root the key holder signed for holds the derived keys, every leaf
has a path and the derived public key is the public key of the derived secret,
a live checkpoint with a key left lets its owner attest any plaintext, and the
secret derived for the checkpoint identity and the position used decrypts the
attested ciphertext to that plaintext.
Uses: `an_honest_sender_with_a_key_left_can_attest`;
`every_installed_position_holds_its_derived_key`; the leaf has a path; the
derivation premise. -/
theorem a_provisioned_checkpoint_with_a_key_left_can_attest (hL : L.Premises)
    (hash : S.HashBinds) (hcomplete : K.Complete) (hopen : K.LeavesOpen)
    {derive : Identity → Nat → S.PublicKey} {secret : Identity → Nat → C.Scalar}
    (hderive : K.DerivesFrom derive secret) {s : Chain K}
    (h : Chain.Reachable L .full .full s) (hprov : Provisioned S derive s.state.history)
    {e : Nat × Output} {c : Checkpoint} (he : e ∈ s.state.unspent) (hgen : Genuine S e.2 c)
    (hleft : c.counter < c.rangeEnd) {funding collateral : List Nat} (receiver : Address)
    (hfunded : ∀ r ∈ funding, ∃ x ∈ s.state.unspent, x.1 = r)
    (hplain : ∀ x ∈ s.state.unspent, x.1 ∈ funding →
      x.2.address ≠ S.protectedAddress ∧ x.2.tokens = [])
    (hcollateral : ∀ r ∈ collateral, ∃ x ∈ s.state.unspent, x.1 = r)
    (scalar : C.Scalar) (plaintext : List C.Field) :
    ∃ x : Submission K,
      x.tx = attestingTx S e.1 e.2.ada c funding collateral receiver ∧
      s.accepts L .full .full x = true ∧
      (s.after L x).state.Live S { c with counter := c.counter + 1 } ∧
      ∃ ct : Ciphertext C,
        (s.after L x).Attests c.identity c.counter ct (C.hash plaintext) ∧
          decrypt C (secret c.identity c.counter) ct = plaintext := by
  have hbase := the_ledger_under_a_reachable_chain_is_reachable h
  have hlive : s.state.Live S c := ⟨e, he, hgen⟩
  have hfrom : c.rangeStart ≤ c.counter :=
    (a_live_checkpoint_has_an_installed_range hL hash hbase hlive).1.1
  have hkey := every_installed_position_holds_its_derived_key hL hash hbase hprov hlive
    c.counter hfrom hleft
  unfold Setting.keyAt Checkpoint.offset at hkey
  rw [if_pos ⟨hfrom, hleft⟩] at hkey
  obtain ⟨path, hpath⟩ := hopen _ _ _ hkey
  obtain ⟨x, htx, hacc, hlive', hmatch, hdecrypt⟩ :=
    an_honest_sender_with_a_key_left_can_attest hL hash hcomplete h he hgen hleft receiver
      hfunded hplain hcollateral hpath (hderive c.identity c.counter) scalar plaintext
  exact ⟨x, htx, hacc, hlive', _, hmatch, hdecrypt⟩

/-! ## A burn, and every later transaction, keep an earlier match -/

/-- A match survives every later transaction, whatever the transaction does
and whatever the scripts enforce: once the verifier's check passes for a
checkpoint identity, a position, a ciphertext and a plaintext hash, it passes in
every chain reached afterwards. A refill, a change of owner, a close, a
retirement and a burn are among those transactions.
Uses: the mint history only grows. -/
theorem an_earlier_match_survives_every_later_transaction {R : Rules} {A : Policy K}
    {s s' : Chain K} (h : Chain.Steps L R A s s') {identity : Identity} {position : Nat}
    {ct : Ciphertext C} {plaintextHash : C.Field}
    (hmatch : s.Attests identity position ct plaintextHash) :
    s'.Attests identity position ct plaintextHash := by
  induction h with
  | here => exact hmatch
  | step x _ _ ih =>
    unfold Chain.Attests Chain.names at ih ⊢
    simp only [Chain.after, List.map_append, List.mem_append]
    exact Or.inr ih

/-- A transaction that mints no unit adds nothing to the mint history and
removes nothing from it, whatever it burns. -/
theorem a_transaction_that_mints_no_unit_keeps_the_mint_history (s : Chain K)
    (x : Submission K) (hmint : x.tx.mint.filterMap Asset.unit? = []) :
    (s.after L x).mints = s.mints := by
  have hunits : (L.shows S s.state x.tx).units = [] := hmint
  simp [Chain.after, hunits]

/-- A pure burn needs no proof and no checkpoint. The checkpoint rules and the
attestation policy ask nothing of a transaction that spends no output at the
protected address and mints nothing: it may burn any unit it holds, and it
comes with no request. -/
theorem a_pure_burn_needs_no_proof_and_no_checkpoint (ctx : Context)
    (hspent : ∀ e ∈ ctx.spent, e.2.address ≠ S.protectedAddress) (hmint : ctx.tx.mint = [])
    (helsewhere : ctx.elsewhere = []) :
    Rules.full.accept S ctx = true ∧ (Policy.full (K := K)).accept ctx none = true := by
  refine ⟨the_scripts_accept_an_ordinary_transaction S ctx hspent
    (fun a ha => by rw [hmint] at ha; cases ha) helsewhere, ?_⟩
  have hs : ctx.spends S = [] := by
    unfold Context.spends
    split
    · apply List.filterMap_eq_nil_iff.mpr
      intro e he
      simp [Context.judge, hspent e he]
    · rfl
  have hunits : ctx.units = [] := by simp [Context.units, hmint]
  simp [Policy.accept, Policy.full, Check.all, Check.holds, Context.attesting, hs, hunits]

/-- A ciphertext that was attested stays open to the derived secret after every
later transaction: in every chain reached afterwards the verifier's check still
passes and the derived secret still decrypts the ciphertext to a plaintext with
the attested hash.
Uses: `an_earlier_match_survives_every_later_transaction` and
`the_derived_secret_opens_an_attested_ciphertext`. -/
theorem an_attested_ciphertext_stays_open (hL : L.Premises) (hash : S.HashBinds)
    (hname : K.NameBinds) (hsound : K.Sound) (hbind : K.PathsBind) (hopen : K.LeavesOpen)
    {derive : Identity → Nat → S.PublicKey} {secret : Identity → Nat → C.Scalar}
    (hderive : K.DerivesFrom derive secret) {s s' : Chain K}
    (h : Chain.Reachable L .full .full s) (hlater : Chain.Steps L .full .full s s')
    (hprov : Provisioned S derive s.state.history) {identity : Identity} {position : Nat}
    {ct : Ciphertext C} {plaintextHash : C.Field}
    (hmatch : s.Attests identity position ct plaintextHash) :
    s'.Attests identity position ct plaintextHash ∧
      C.hash (decrypt C (secret identity position) ct) = plaintextHash :=
  ⟨an_earlier_match_survives_every_later_transaction hlater hmatch,
    the_derived_secret_opens_an_attested_ciphertext hL hash hname hsound hbind hopen hderive h
      hprov hmatch⟩

end

end VerifiableEncryption.Checkpoints
