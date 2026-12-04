import VerifiableEncryption.Circuit

/-!
# The attestation minting policy and the ledger it writes

The policy is parameterised by one encryption key. Cardano runs it on every
transaction that mints or burns under its policy id, and hands it that
transaction's entries for the policy: a list of names with signed quantities.
It accepts exactly two shapes:

* an attestation: the redeemer's proof verifies for the key, and the entries
  are exactly one token, quantity one, named after the ephemeral point, the
  body's digest and the plaintext hash;
* a pure burn: the entries are not empty and every quantity is negative.

The ledger is the sequence of names ever minted. A burn appends nothing and
removes nothing, so the evidence of a mint survives every later burn.

A verifier holding a ciphertext and a hash accepts when the corresponding
name was minted. `verifier_soundness` says what that acceptance means.
-/

namespace VerifiableEncryption

variable (C : Crypto) (P : ProofSystem C)

/-- The data of an attestation mint. -/
structure MintRequest where
  ephemeral : C.Point
  bodyDigest : C.Digest
  plaintextHash : C.Field
  proof : P.Proof

/-- The statement a request claims about the policy's key. -/
def MintRequest.statement (key : C.Point) (r : MintRequest C P) : Statement C :=
  ⟨key, r.ephemeral, r.bodyDigest, r.plaintextHash⟩

/-- The name a request mints. -/
def MintRequest.name (r : MintRequest C P) : C.Name :=
  C.name r.ephemeral r.bodyDigest r.plaintextHash

/-- The redeemer: an attestation with its request, or a pure burn. -/
inductive Redeemer
  | attest (r : MintRequest C P)
  | burn

/-- A transaction's entries under the policy: names with signed quantities. -/
abbrev Entries := List (C.Name × Int)

/-- The minting policy. -/
def policy (key : C.Point) : Redeemer C P → Entries C → Bool
  | .attest r, entries =>
      P.verify (r.statement C P key) r.proof && decide (entries = [(r.name C P, 1)])
  | .burn, entries =>
      !entries.isEmpty && entries.all (fun entry => decide (entry.2 < 0))

/-- The names an accepted transaction adds to the ledger: those with a
positive quantity. -/
def mintedNames (entries : Entries C) : List C.Name :=
  entries.filterMap (fun entry => if 0 < entry.2 then some entry.1 else none)

/-- Every name minted under the policy, in order. -/
abbrev Ledger := List C.Name

/-- One transaction under the policy, accepted by it. -/
inductive Step (key : C.Point) : Ledger C → Ledger C → Prop
  | transact (l : Ledger C) (redeemer : Redeemer C P) (entries : Entries C) :
      policy C P key redeemer entries = true → Step key l (l ++ mintedNames C entries)

/-- The ledgers the chain can reach from an empty one. -/
inductive Reachable (key : C.Point) : Ledger C → Prop
  | empty : Reachable key []
  | step {l l' : Ledger C} : Reachable key l → Step C P key l l' → Reachable key l'

/-- The verifier's check: the name of this ciphertext and hash was minted. -/
def Attested (l : Ledger C) (ct : Ciphertext C) (h : C.Field) : Prop :=
  C.name ct.ephemeral (C.digest ct.body) h ∈ l

/-- Entries whose quantities are all negative mint nothing. -/
theorem mintedNames_of_all_negative :
    ∀ entries : Entries C, entries.all (fun entry => decide (entry.2 < 0)) = true →
      mintedNames C entries = []
  | [], _ => rfl
  | entry :: rest, h => by
    simp only [List.all_cons, Bool.and_eq_true, decide_eq_true_eq] at h
    have hnot : ¬ (0 < entry.2) := by omega
    simp only [mintedNames, List.filterMap_cons, hnot, ↓reduceIte]
    exact mintedNames_of_all_negative rest h.2

/-- An accepted burn leaves the ledger as it was: no mint event is erased. -/
theorem burn_keeps_the_ledger {key : C.Point} {l : Ledger C} {entries : Entries C}
    (h : policy C P key .burn entries = true) :
    l ++ mintedNames C entries = l := by
  simp only [policy, Bool.and_eq_true] at h
  rw [mintedNames_of_all_negative C entries h.2, List.append_nil]

/-- Every name on a reachable ledger came from a request whose proof verified
for the policy's key. -/
theorem every_name_has_a_proof {key : C.Point} {l : Ledger C}
    (hreach : Reachable C P key l) :
    ∀ n ∈ l, ∃ r : MintRequest C P,
      P.verify (r.statement C P key) r.proof = true ∧ n = r.name C P := by
  induction hreach with
  | empty => intro n hn; cases hn
  | step _ hstep ih =>
    cases hstep with
    | transact redeemer entries hpolicy =>
      intro n hn
      cases redeemer with
      | attest r =>
        simp only [policy, Bool.and_eq_true, decide_eq_true_eq] at hpolicy
        obtain ⟨hverify, hentries⟩ := hpolicy
        subst hentries
        rcases List.mem_append.mp hn with hold | hnew
        · exact ih n hold
        · simp only [mintedNames, List.filterMap_cons, List.filterMap_nil,
            Int.zero_lt_one, ↓reduceIte, List.mem_singleton] at hnew
          exact ⟨r, hverify, hnew⟩
      | burn =>
        rw [burn_keeps_the_ledger C P hpolicy] at hn
        exact ih n hn

/-- What an attestation guarantees. If the policy's key belongs to `sk` and a
ciphertext and hash are attested on a reachable ledger, then decrypting the
ciphertext under `sk` yields a plaintext with that hash. -/
theorem verifier_soundness {sk : C.Scalar} {l : Ledger C} {ct : Ciphertext C}
    {h : C.Field}
    (hreach : Reachable C P (C.publicKey sk) l)
    (hattested : Attested C l ct h) :
    C.hash (decrypt C sk ct) = h := by
  obtain ⟨r, hverify, hname⟩ := every_name_has_a_proof C P hreach _ hattested
  obtain ⟨hE, hd, hh⟩ := C.name_injective _ _ _ _ _ _ hname
  obtain ⟨w, body, hcircuit⟩ := P.knowledge_sound _ _ hverify
  have := key_holder_recovers_preimage C (s := r.statement C P (C.publicKey sk))
    rfl hcircuit hE hd
  exact this.2.trans hh.symm

/-- An honest sender can always get an attestation: from any reachable ledger,
encrypting any plaintext to the policy's key leads to a reachable ledger on
which that ciphertext and the plaintext's hash are attested. The bounded byte
format uses only the five-field encodings of messages of at most 93 bytes. -/
theorem honest_encryption_can_be_attested {key : C.Point} {l : Ledger C}
    (hreach : Reachable C P key l) (e : C.Scalar) (p : List C.Field) :
    ∃ l', Reachable C P key l' ∧ Attested C l' (encrypt C key e p) (C.hash p) := by
  let ct := encrypt C key e p
  obtain ⟨π, hverify⟩ := P.complete _ _ _ (encrypt_satisfies_circuit C key e p)
  let r : MintRequest C P := ⟨ct.ephemeral, C.digest ct.body, C.hash p, π⟩
  have hpolicy : policy C P key (.attest r) [(r.name C P, 1)] = true := by
    simp only [policy, Bool.and_eq_true, decide_eq_true_eq, and_true]
    exact hverify
  refine ⟨l ++ mintedNames C [(r.name C P, 1)],
    Reachable.step hreach (Step.transact l _ _ hpolicy), ?_⟩
  simp only [mintedNames, List.filterMap_cons, List.filterMap_nil, Int.zero_lt_one,
    ↓reduceIte]
  exact List.mem_append_right _ (List.mem_singleton_self _)

end VerifiableEncryption
