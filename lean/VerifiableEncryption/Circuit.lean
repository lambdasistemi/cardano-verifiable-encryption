import VerifiableEncryption.Crypto

/-!
# Encryption, decryption and the circuit's relation

A plaintext is a list of field elements whose first element is a salt. The
sender picks an ephemeral scalar `e`, publishes `E = e·G`, and adds to the
element at position `i` the pad `Poseidon(y(e·pk), y(E), i)`.

The circuit relates a public statement (the key, the ephemeral point, the
body's digest and the plaintext hash) to a private witness (the scalar and the
plaintext) and the body. `key_holder_recovers_preimage` is the reason it is
built this way: whoever holds the secret key decrypts a body with that digest
to a plaintext with that hash.
-/

namespace VerifiableEncryption

variable (C : Crypto)

/-- Add the pads, starting at position `i`. -/
def mask (key tag : C.Field) : Nat → List C.Field → List C.Field
  | _, [] => []
  | i, x :: xs => C.add x (C.pad key tag i) :: mask key tag (i + 1) xs

/-- Remove the pads, starting at position `i`. -/
def unmask (key tag : C.Field) : Nat → List C.Field → List C.Field
  | _, [] => []
  | i, x :: xs => C.sub x (C.pad key tag i) :: unmask key tag (i + 1) xs

theorem unmask_mask (key tag : C.Field) :
    ∀ (i : Nat) (p : List C.Field), unmask C key tag i (mask C key tag i p) = p
  | _, [] => rfl
  | i, x :: xs => by
    simp only [mask, unmask, C.add_sub_cancel, unmask_mask key tag (i + 1) xs]

/-- A ciphertext: the ephemeral point and the masked body. -/
structure Ciphertext where
  ephemeral : C.Point
  body : List C.Field

/-- Encrypt plaintext `p` to key `pk` with ephemeral scalar `e`. -/
def encrypt (pk : C.Point) (e : C.Scalar) (p : List C.Field) : Ciphertext C :=
  let E := C.smul e C.generator
  ⟨E, mask C (C.coordinate (C.smul e pk)) (C.coordinate E) 0 p⟩

/-- Decrypt with secret scalar `sk`. -/
def decrypt (sk : C.Scalar) (ct : Ciphertext C) : List C.Field :=
  unmask C (C.coordinate (C.smul sk ct.ephemeral)) (C.coordinate ct.ephemeral) 0
    ct.body

/-- The key holder reads back what was encrypted to its key. -/
theorem decrypt_encrypt (sk e : C.Scalar) (p : List C.Field) :
    decrypt C sk (encrypt C (C.publicKey sk) e p) = p := by
  simp only [decrypt, encrypt, shared_secret, unmask_mask]

/-- What the circuit makes public. -/
structure Statement where
  key : C.Point
  ephemeral : C.Point
  bodyDigest : C.Digest
  plaintextHash : C.Field

/-- What the prover keeps private. -/
structure Witness where
  scalar : C.Scalar
  plaintext : List C.Field

/-- The circuit's relation, one conjunct per constraint group:
the ephemeral point is `e·G`; the body is the plaintext masked with the pads
of `e·pk`; the body has the public digest; the plaintext has the public hash. -/
def Circuit (s : Statement C) (w : Witness C) (body : List C.Field) : Prop :=
  s.ephemeral = C.smul w.scalar C.generator ∧
  body = mask C (C.coordinate (C.smul w.scalar s.key)) (C.coordinate s.ephemeral) 0
    w.plaintext ∧
  C.digest body = s.bodyDigest ∧
  C.hash w.plaintext = s.plaintextHash

/-- An honest encryption satisfies the circuit. -/
theorem encrypt_satisfies_circuit (pk : C.Point) (e : C.Scalar) (p : List C.Field) :
    let ct := encrypt C pk e p
    Circuit C ⟨pk, ct.ephemeral, C.digest ct.body, C.hash p⟩ ⟨e, p⟩ ct.body := by
  simp only [Circuit, encrypt, and_self]

/-- The main property of the relation. If the statement's key belongs to `sk`,
and some witness and body satisfy the circuit, then any ciphertext carrying
the statement's ephemeral point and a body with the statement's digest
decrypts under `sk` to the witness's plaintext, whose hash is the statement's. -/
theorem key_holder_recovers_preimage
    {sk : C.Scalar} {s : Statement C} {w : Witness C} {body : List C.Field}
    {ct : Ciphertext C}
    (hkey : s.key = C.publicKey sk)
    (hcircuit : Circuit C s w body)
    (hephemeral : ct.ephemeral = s.ephemeral)
    (hdigest : C.digest ct.body = s.bodyDigest) :
    decrypt C sk ct = w.plaintext ∧ C.hash (decrypt C sk ct) = s.plaintextHash := by
  obtain ⟨hE, hbody, hd, hh⟩ := hcircuit
  have hsame : ct.body = body := C.digest_injective _ _ (hdigest.trans hd.symm)
  have hplain : decrypt C sk ct = w.plaintext := by
    simp only [decrypt, hsame, hephemeral, hbody, hE, shared_secret, ← hkey,
      unmask_mask]
  exact ⟨hplain, hplain ▸ hh⟩

/-- A proof system for the circuit, with the two premises taken from Groth16. -/
structure ProofSystem where
  Proof : Type
  verify : Statement C → Proof → Bool
  /-- Premise (knowledge soundness): a verifying proof has a witness. -/
  knowledge_sound :
    ∀ s π, verify s π = true → ∃ (w : Witness C) (body : List C.Field), Circuit C s w body
  /-- Premise (completeness): a witness yields a verifying proof. -/
  complete :
    ∀ s (w : Witness C) body, Circuit C s w body → ∃ π, verify s π = true

end VerifiableEncryption
