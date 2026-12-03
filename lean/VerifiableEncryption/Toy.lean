import VerifiableEncryption.Policy

/-!
# A toy instance: the premises can hold, and every constraint is needed

`toy` implements every primitive with natural numbers, so all premises are
satisfiable and the main theorems are not vacuous. It is not secure: the
"curve" is multiplication, and anyone can divide.

The second half drops one circuit constraint at a time and exhibits, in the
toy instance, a statement that the weakened circuit accepts and whose
ciphertext the key holder cannot read back to a preimage of the hash. Each
constraint of `Circuit` is therefore load-bearing.
-/

namespace VerifiableEncryption.Toy

open VerifiableEncryption

/-- Every primitive on natural numbers. -/
abbrev toy : Crypto where
  Scalar := Nat
  Point := Nat
  Field := Nat
  Digest := List Nat
  Name := Nat × List Nat × Nat
  generator := 1
  smul a P := a * P
  mul a b := a * b
  smul_smul a b P := (Nat.mul_assoc a b P).symm
  mul_comm := Nat.mul_comm
  coordinate P := P
  add a b := a + b
  sub a b := a - b
  add_sub_cancel := Nat.add_sub_cancel
  pad k t i := k + t + i
  hash p := p.foldl (fun acc x => 31 * acc + x) 0
  digest b := b
  digest_injective _ _ h := h
  name E d h := (E, d, h)
  name_injective E E' d d' h h' heq := by
    simp only [Prod.mk.injEq] at heq
    exact heq

instance (s : Statement toy) (w : Witness toy) (b : List Nat) :
    Decidable (Circuit toy s w b) := by
  unfold Circuit; exact inferInstance

/-- The toy proof is the witness itself, checked in the clear. -/
def toyProofs : ProofSystem toy where
  Proof := Witness toy × List Nat
  verify s π := decide (Circuit toy s π.1 π.2)
  knowledge_sound _ π h := ⟨π.1, π.2, of_decide_eq_true h⟩
  complete _ w b h := ⟨(w, b), decide_eq_true h⟩

/-- The key holder's secret, its key, a sender's ephemeral scalar, and a
plaintext whose first element is the salt. -/
def sk : Nat := 3
def key : Nat := toy.publicKey sk
def e : Nat := 5
def plaintext : List Nat := [7, 11, 13]
def ct : Ciphertext toy := encrypt toy key e plaintext

def request : MintRequest toy toyProofs :=
  ⟨ct.ephemeral, toy.digest ct.body, toy.hash plaintext, (⟨e, plaintext⟩, ct.body)⟩

/-- A concrete run: one attestation mint from the empty ledger. -/
theorem one_mint_is_reachable :
    Reachable toy toyProofs key [request.name toy toyProofs] :=
  Reachable.step Reachable.empty
    (Step.transact [] (.attest request) [(request.name toy toyProofs, 1)] (by decide))

theorem the_run_attests_the_ciphertext :
    Attested toy [request.name toy toyProofs] ct (toy.hash plaintext) := by
  unfold Attested; decide

/-- The policy refuses a request whose hash is not the plaintext's. -/
theorem wrong_hash_is_refused :
    let bad : MintRequest toy toyProofs := { request with plaintextHash := 0 }
    policy toy toyProofs key (.attest bad) [(bad.name toy toyProofs, 1)] = false := by
  decide

/-- The policy refuses a request for another key. -/
theorem other_key_is_refused :
    policy toy toyProofs (toy.publicKey 4) (.attest request)
      [(request.name toy toyProofs, 1)] = false := by
  decide

/-- The policy refuses an attestation that mints two tokens. -/
theorem two_tokens_are_refused :
    policy toy toyProofs key (.attest request)
      [(request.name toy toyProofs, 2)] = false := by
  decide

/-- A pure burn of the attested token is accepted, and the ledger keeps the
mint event. -/
theorem burn_after_mint_keeps_the_attestation :
    Reachable toy toyProofs key [request.name toy toyProofs] ∧
      Attested toy ([request.name toy toyProofs] ++
        mintedNames toy [(request.name toy toyProofs, -1)]) ct (toy.hash plaintext) := by
  refine ⟨one_mint_is_reachable, ?_⟩
  unfold Attested; decide

/-- The burn step is reachable: mint, then burn. -/
theorem mint_then_burn_is_reachable :
    Reachable toy toyProofs key
      ([request.name toy toyProofs] ++ mintedNames toy [(request.name toy toyProofs, -1)]) :=
  Reachable.step one_mint_is_reachable
    (Step.transact _ .burn [(request.name toy toyProofs, -1)] (by decide))

/-- A burn that also mints is refused: the burn branch cannot carry a forged
name. -/
theorem burn_with_a_mint_is_refused :
    policy toy toyProofs key .burn
      [(request.name toy toyProofs, -1), ((0, [], 0), 1)] = false := by
  decide

/-- An empty burn is refused. -/
theorem empty_burn_is_refused :
    policy toy toyProofs key .burn [] = false := by
  decide

/-- The circuit without the binding of the ephemeral point to `e·G`. -/
def CircuitWithoutEphemeralBinding (s : Statement toy) (w : Witness toy)
    (body : List Nat) : Prop :=
  body = mask toy (toy.coordinate (toy.smul w.scalar s.key)) (toy.coordinate s.ephemeral) 0
    w.plaintext ∧
  toy.digest body = s.bodyDigest ∧
  toy.hash w.plaintext = s.plaintextHash

/-- Without it, a sender can publish an ephemeral point unrelated to the pads:
the weakened circuit holds, yet the key holder decrypts to something else. -/
theorem ephemeral_binding_is_necessary :
    let w : Witness toy := ⟨e, plaintext⟩
    let fake : Nat := 2
    let body := mask toy (toy.coordinate (toy.smul e key)) fake 0 plaintext
    let s : Statement toy := ⟨key, fake, toy.digest body, toy.hash plaintext⟩
    CircuitWithoutEphemeralBinding s w body ∧
      toy.hash (decrypt toy sk ⟨fake, body⟩) ≠ s.plaintextHash := by
  simp only [CircuitWithoutEphemeralBinding]
  decide

/-- The circuit without the masking constraint. -/
def CircuitWithoutMasking (s : Statement toy) (w : Witness toy)
    (body : List Nat) : Prop :=
  s.ephemeral = toy.smul w.scalar toy.generator ∧
  toy.digest body = s.bodyDigest ∧
  toy.hash w.plaintext = s.plaintextHash

/-- Without it, the body can be anything. -/
theorem masking_is_necessary :
    let w : Witness toy := ⟨e, plaintext⟩
    let body : List Nat := [0, 0, 0]
    let s : Statement toy := ⟨key, toy.smul e 1, toy.digest body, toy.hash plaintext⟩
    CircuitWithoutMasking s w body ∧
      toy.hash (decrypt toy sk ⟨s.ephemeral, body⟩) ≠ s.plaintextHash := by
  simp only [CircuitWithoutMasking]
  decide

/-- The circuit without the digest constraint. -/
def CircuitWithoutDigest (s : Statement toy) (w : Witness toy)
    (body : List Nat) : Prop :=
  s.ephemeral = toy.smul w.scalar toy.generator ∧
  body = mask toy (toy.coordinate (toy.smul w.scalar s.key)) (toy.coordinate s.ephemeral) 0
    w.plaintext ∧
  toy.hash w.plaintext = s.plaintextHash

/-- Without it, the proof says nothing about the body the verifier holds. -/
theorem digest_binding_is_necessary :
    let w : Witness toy := ⟨e, plaintext⟩
    let body := (encrypt toy key e plaintext).body
    let other : List Nat := [1, 2, 3]
    let s : Statement toy := ⟨key, toy.smul e 1, toy.digest other, toy.hash plaintext⟩
    CircuitWithoutDigest s w body ∧
      toy.hash (decrypt toy sk ⟨s.ephemeral, other⟩) ≠ s.plaintextHash := by
  simp only [CircuitWithoutDigest]
  decide

/-- The circuit without the hash constraint. -/
def CircuitWithoutHash (s : Statement toy) (w : Witness toy)
    (body : List Nat) : Prop :=
  s.ephemeral = toy.smul w.scalar toy.generator ∧
  body = mask toy (toy.coordinate (toy.smul w.scalar s.key)) (toy.coordinate s.ephemeral) 0
    w.plaintext ∧
  toy.digest body = s.bodyDigest

/-- Without it, the attested hash is unrelated to the plaintext. -/
theorem hash_binding_is_necessary :
    let w : Witness toy := ⟨e, plaintext⟩
    let body := (encrypt toy key e plaintext).body
    let s : Statement toy := ⟨key, toy.smul e 1, toy.digest body, 0⟩
    CircuitWithoutHash s w body ∧
      toy.hash (decrypt toy sk ⟨s.ephemeral, body⟩) ≠ s.plaintextHash := by
  simp only [CircuitWithoutHash]
  decide

end VerifiableEncryption.Toy
