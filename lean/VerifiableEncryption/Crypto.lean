/-!
# The cryptographic building blocks

The model keeps every primitive abstract. A `Crypto` value names the types and
operations the circuit and the chain use, and each field after the operations
is a premise the implementation has to honour. `docs/project/premises.md` names the
concrete primitive behind each one and says where the idealisation lies.
-/

namespace VerifiableEncryption

/-- The primitives, with the premises the proofs rely on. -/
structure Crypto where
  /-- Scalars of the embedded curve (Jubjub's prime-order subgroup). -/
  Scalar : Type
  /-- Points of the embedded curve. -/
  Point : Type
  /-- The circuit's field (the BLS12-381 scalar field). -/
  Field : Type
  /-- The digest of a ciphertext body (Poseidon, inside the circuit). -/
  Digest : Type
  /-- An attestation's asset name (Blake2b-256, computed on chain). -/
  Name : Type
  [nameDecEq : DecidableEq Name]
  /-- The curve's fixed generator. -/
  generator : Point
  /-- Scalar multiplication. -/
  smul : Scalar → Point → Point
  /-- Scalar multiplication of scalars. -/
  mul : Scalar → Scalar → Scalar
  /-- Premise: multiplying twice is multiplying by the product. -/
  smul_smul : ∀ a b P, smul a (smul b P) = smul (mul a b) P
  /-- Premise: scalars commute. -/
  mul_comm : ∀ a b, mul a b = mul b a
  /-- The coordinate of a point that enters the pad (its `y`). -/
  coordinate : Point → Field
  /-- Field addition, which masks a plaintext element. -/
  add : Field → Field → Field
  /-- Field subtraction, which removes the mask. -/
  sub : Field → Field → Field
  /-- Premise: removing a mask restores the element. -/
  add_sub_cancel : ∀ a b, sub (add a b) b = a
  /-- The pad for position `i`: Poseidon(shared secret, ephemeral, i). -/
  pad : Field → Field → Nat → Field
  /-- The plaintext hash the verifier knows (Poseidon over length, salt, data). -/
  hash : List Field → Field
  /-- The ciphertext body's digest. -/
  digest : List Field → Digest
  /-- Premise (idealised collision resistance): one digest, one body. -/
  digest_injective : ∀ a b, digest a = digest b → a = b
  /-- The attestation's asset name: Blake2b-256(ephemeral ‖ digest ‖ hash). -/
  name : Point → Digest → Field → Name
  /-- Premise (idealised collision resistance): one name, one triple. -/
  name_injective :
    ∀ E E' d d' h h', name E d h = name E' d' h' → E = E' ∧ d = d' ∧ h = h'

attribute [instance] Crypto.nameDecEq

variable (C : Crypto)

/-- The public key of a secret scalar. -/
def Crypto.publicKey (sk : C.Scalar) : C.Point := C.smul sk C.generator

/-- Both sides of a Diffie–Hellman exchange reach the same point: the key
holder computes `sk·E` and the sender computes `e·pk`. -/
theorem shared_secret (sk e : C.Scalar) :
    C.smul sk (C.smul e C.generator) = C.smul e (C.publicKey sk) := by
  unfold Crypto.publicKey
  rw [C.smul_smul, C.smul_smul, C.mul_comm]

end VerifiableEncryption
