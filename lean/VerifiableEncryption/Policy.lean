import VerifiableEncryption.Circuit

/-!
# The attestation minting policy and the ledger it writes

The policy is parameterised by one encryption key. A transaction may mint
under it only when the redeemer's proof verifies for that key, and then it
mints exactly one token, named after the ephemeral point, the body's digest
and the plaintext hash. The ledger is the sequence of names ever minted: a
burn does not erase the mint event, so the model does not need burns.

A verifier holding a ciphertext and a hash accepts when the corresponding
name was minted. `verifier_soundness` says what that acceptance means.
-/

namespace VerifiableEncryption

variable (C : Crypto) (P : ProofSystem C)

/-- The redeemer of an attestation mint. -/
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

/-- The minting policy: the proof verifies for the policy's key, and the
transaction mints exactly one token, the request's name. -/
def policy (key : C.Point) (r : MintRequest C P) (minted : List C.Name) : Bool :=
  P.verify (r.statement C P key) r.proof && decide (minted = [r.name C P])

/-- Every name minted under the policy, in order. -/
abbrev Ledger := List C.Name

/-- One attestation mint, accepted by the policy. -/
inductive Step (key : C.Point) : Ledger C → Ledger C → Prop
  | mint (l : Ledger C) (r : MintRequest C P) (minted : List C.Name) :
      policy C P key r minted = true → Step key l (l ++ minted)

/-- The ledgers the chain can reach from an empty one. -/
inductive Reachable (key : C.Point) : Ledger C → Prop
  | empty : Reachable key []
  | step {l l' : Ledger C} : Reachable key l → Step C P key l l' → Reachable key l'

/-- The verifier's check: the name of this ciphertext and hash was minted. -/
def Attested (l : Ledger C) (ct : Ciphertext C) (h : C.Field) : Prop :=
  C.name ct.ephemeral (C.digest ct.body) h ∈ l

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
    | mint r minted hpolicy =>
      intro n hn
      simp only [policy, Bool.and_eq_true, decide_eq_true_eq] at hpolicy
      obtain ⟨hverify, hminted⟩ := hpolicy
      rcases List.mem_append.mp hn with hold | hnew
      · exact ih n hold
      · subst hminted
        exact ⟨r, hverify, List.mem_singleton.mp hnew⟩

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
which that ciphertext and the plaintext's hash are attested. -/
theorem honest_encryption_can_be_attested {key : C.Point} {l : Ledger C}
    (hreach : Reachable C P key l) (e : C.Scalar) (p : List C.Field) :
    ∃ l', Reachable C P key l' ∧ Attested C l' (encrypt C key e p) (C.hash p) := by
  let ct := encrypt C key e p
  obtain ⟨π, hverify⟩ := P.complete _ _ _ (encrypt_satisfies_circuit C key e p)
  let r : MintRequest C P := ⟨ct.ephemeral, C.digest ct.body, C.hash p, π⟩
  have hpolicy : policy C P key r [r.name C P] = true := by
    simp only [policy, Bool.and_eq_true, decide_eq_true_eq, and_true]
    exact hverify
  refine ⟨l ++ [r.name C P], Reachable.step hreach (Step.mint l r _ hpolicy), ?_⟩
  exact List.mem_append_right _ (List.mem_singleton_self _)

end VerifiableEncryption
