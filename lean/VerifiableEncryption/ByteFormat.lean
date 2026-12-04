import VerifiableEncryption.Circuit

/-! A sender packs up to 93 bytes with a salt. The key holder checks all five
unmasked fields before releasing any bytes. Integers at the wire boundary
are natural numbers so that an out-of-range value survives until the check. -/

namespace VerifiableEncryption.ByteFormat

abbrev Byte := Fin 256

abbrev modulus : Nat :=
  52435875175126190479447740508185965837690552500527637822603658699938581184513

def readLittle : List Byte → Nat
  | [] => 0
  | b :: rest => b.val + 256 * readLittle rest

def writeLittle : Nat → Nat → List Byte
  | 0, _ => []
  | width + 1, n => ⟨n % 256, Nat.mod_lt _ (by decide)⟩ :: writeLittle width (n / 256)

def unsigned (bytes : List Byte) : Nat := readLittle bytes.reverse

def bigEndian (width n : Nat) : List Byte := (writeLittle width n).reverse

theorem readLittle_lt (bytes : List Byte) : readLittle bytes < 256 ^ bytes.length := by
  induction bytes with
  | nil => decide
  | cons b rest ih =>
    simp only [readLittle, List.length_cons, Nat.pow_succ]
    have := b.isLt
    omega

theorem writeLittle_readLittle (bytes : List Byte) :
    writeLittle bytes.length (readLittle bytes) = bytes := by
  induction bytes with
  | nil => rfl
  | cons b rest ih =>
    simp only [List.length_cons, readLittle, writeLittle, List.cons.injEq]
    have := b.isLt
    constructor
    · apply Fin.ext
      change (_ + 256 * _) % 256 = _
      omega
    · have h : (b.val + 256 * readLittle rest) / 256 = readLittle rest := by omega
      rw [h, ih]

theorem bigEndian_unsigned (bytes : List Byte) :
    bigEndian bytes.length (unsigned bytes) = bytes := by
  unfold unsigned bigEndian
  rw [← List.length_reverse (as := bytes), writeLittle_readLittle, List.reverse_reverse]

/-- Fixed width and canonical field range are checked before any field arithmetic. -/
def decodeField (bytes : List Byte) : Option (Fin modulus) := do
  guard (bytes.length = 32)
  let n := unsigned bytes
  if h : n < modulus then some ⟨n, h⟩ else none

def encodeField (n : Nat) : Option (List Byte) :=
  if n < modulus then some (bigEndian 32 n) else none

/-- Form the five fields. The sender checks the bounds in `encode`. -/
def pack (salt : Nat) (bytes : List Byte) : List Nat :=
  let padded := bytes ++ List.replicate (93 - bytes.length) 0
  [salt, bytes.length, unsigned (padded.take 31),
    unsigned ((padded.drop 31).take 31), unsigned (padded.drop 62)]

def encode (salt : Nat) (bytes : List Byte) : Option (List Nat) :=
  if salt < modulus ∧ bytes.length ≤ 93 then some (pack salt bytes) else none

def decode : List Nat → Option (Nat × List Byte)
  | [salt, len, a, b, c] => do
    guard (salt < modulus ∧ len ≤ 93 ∧ a < 256^31 ∧ b < 256^31 ∧ c < 256^31)
    let padded := bigEndian 31 a ++ bigEndian 31 b ++ bigEndian 31 c
    guard ((padded.drop len).all (· == 0))
    return (salt, padded.take len)
  | _ => none

theorem slot_round_trip (bytes : List Byte) (width : bytes.length = 31) :
    unsigned bytes < 256^31 ∧ bigEndian 31 (unsigned bytes) = bytes := by
  exact ⟨by simpa [unsigned, width] using readLittle_lt bytes.reverse,
    width ▸ bigEndian_unsigned bytes⟩

theorem decode_pack (salt : Nat) (bytes : List Byte)
    (hs : salt < modulus) (hl : bytes.length ≤ 93) :
    decode (pack salt bytes) = some (salt, bytes) := by
  let padded := bytes ++ List.replicate (93 - bytes.length) (0 : Byte)
  have size : padded.length = 93 := by simp [padded]; omega
  obtain ⟨ha, ea⟩ := slot_round_trip (padded.take 31) (by simp [size])
  obtain ⟨hb, eb⟩ := slot_round_trip ((padded.drop 31).take 31) (by simp [size])
  obtain ⟨hc, ec⟩ := slot_round_trip (padded.drop 62) (by simp [size])
  have join : padded.take 31 ++ (padded.drop 31).take 31 ++ padded.drop 62 = padded := by
    rw [List.append_assoc]
    change _ ++ (_ ++ padded.drop (31 + 31)) = _
    rw [← List.drop_drop, List.take_append_drop, List.take_append_drop]
  change decode [salt, bytes.length, unsigned (padded.take 31),
    unsigned ((padded.drop 31).take 31), unsigned (padded.drop 62)] = _
  simp [decode, hs, hl, ha, hb, hc, ea, eb, ec, join, padded, guard]

theorem round_trip (salt : Nat) (bytes : List Byte)
    (hs : salt < modulus) (hl : bytes.length ≤ 93) :
    (encode salt bytes).bind decode = some (salt, bytes) := by
  simp [encode, hs, hl, decode_pack salt bytes hs hl]

theorem bigEndian_length (width n : Nat) : (bigEndian width n).length = width := by
  simp only [bigEndian, List.length_reverse]
  induction width generalizing n with
  | zero => rfl
  | succ w ih => simp [writeLittle, ih]

theorem unsigned_bigEndian (width n : Nat) (fits : n < 256^width) :
    unsigned (bigEndian width n) = n := by
  simp only [unsigned, bigEndian, List.reverse_reverse]
  induction width generalizing n with
  | zero => simp_all [writeLittle, readLittle]
  | succ w ih =>
    have h : n / 256 < 256^w :=
      (Nat.div_lt_iff_lt_mul (by decide : 0 < 256)).mpr (by simpa [Nat.pow_succ] using fits)
    simp only [writeLittle, readLittle, ih _ h]
    omega

/-- Two accepted representations of the same salt and bytes must coincide:
packing a successful decode gives the input fields back. -/
theorem pack_of_decode {fields : List Nat} {salt : Nat} {bytes : List Byte}
    (ok : decode fields = some (salt, bytes)) : pack salt bytes = fields := by
  fun_cases decode fields with
  | case1 s n a b c =>
    let x := bigEndian 31 a
    let y := bigEndian 31 b
    let z := bigEndian 31 c
    let padded := x ++ y ++ z
    have size : padded.length = 93 := by simp [padded, x, y, z, bigEndian_length]
    change (do
      guard (s < modulus ∧ n ≤ 93 ∧ a < 256^31 ∧ b < 256^31 ∧ c < 256^31)
      guard ((padded.drop n).all (· == 0))
      pure (s, padded.take n)) = some (salt, bytes) at ok
    simp only [guard] at ok
    split at ok
    next bounds =>
      simp only [pure] at ok
      split at ok
      next zeros =>
        change some (s, padded.take n) = some (salt, bytes) at ok
        simp only [Option.some.injEq, Prod.mk.injEq] at ok
        obtain ⟨rfl, rfl⟩ := ok
        have len : (padded.take n).length = n := by simp [size, Nat.min_eq_left bounds.2.1]
        have tailZeros : padded.drop n = List.replicate (93 - n) 0 :=
          List.eq_replicate_iff.mpr ⟨by simp [size], by simpa using zeros⟩
        unfold pack
        rw [len, ← tailZeros, List.take_append_drop]
        have hx : x.length = 31 := bigEndian_length ..
        have hy : y.length = 31 := bigEndian_length ..
        have xy : (x ++ y).length = 62 := by simp [hx, hy]
        have first : padded.take 31 = x := by
          change ((x ++ y) ++ z).take 31 = x
          rw [List.append_assoc, ← hx, List.take_left]
        have second : (padded.drop 31).take 31 = y := by
          change (((x ++ y) ++ z).drop 31).take 31 = y
          rw [List.append_assoc, ← hx, List.drop_left, hx, ← hy, List.take_left]
        have third : padded.drop 62 = z := by
          change ((x ++ y) ++ z).drop 62 = z
          rw [← xy, List.drop_left]
        dsimp only
        rw [first, second, third, unsigned_bigEndian 31 a bounds.2.2.1,
          unsigned_bigEndian 31 b bounds.2.2.2.1, unsigned_bigEndian 31 c bounds.2.2.2.2]
      next => contradiction
    next => contradiction
  | case2 => simp [decode, *] at ok

/-- The three domains have fixed arities. Each pair is absorbed together. -/
def padFrame (sharedY ephemeralY : Fin modulus) (i : Fin 5) : List Nat :=
  [1, sharedY.val, ephemeralY.val, i.val]

def bodyFrame : List Nat → Option (List Nat)
  | fields@([_, _, _, _, _]) =>
    if fields.all (· < modulus) then some (2 :: fields) else none
  | _ => none

/-- The circuit hashes five witness fields without inspecting their byte layout. -/
def witnessFrame : List Nat → Option (List Nat)
  | fields@([salt, length, a, b, c]) =>
    if fields.all (· < modulus) then some [3, length, salt, a, b, c] else none
  | _ => none

/-- At the byte boundary, hash only a valid encoding, in the same order. -/
def hashFrame (fields : List Nat) : Option (List Nat) := do
  let _ ← decode fields
  witnessFrame fields

/-- A sequence of canonical 32-byte field words. -/
def encodeWords (fields : List (Fin modulus)) : List Byte :=
  fields.flatMap fun n => bigEndian 32 n.val

def decodeWords : Nat → List Byte → Option (List (Fin modulus))
  | 0, bytes => if bytes.isEmpty then some [] else none
  | count + 1, bytes => do
    let field ← decodeField (bytes.take 32)
    let rest ← decodeWords count (bytes.drop 32)
    return field :: rest

/-- At the byte boundary, each of the five masked fields occupies 32 bytes. -/
def decodeBody := decodeWords 5

/-- Affine coordinates in x, y order. -/
abbrev Coordinates := Fin modulus × Fin modulus

abbrev subgroupOrder : Nat :=
  6554484396890773809930967563523245729705921265872317281365359162392183254199

def generator : Coordinates :=
  (8076246640662884909881801758704306714034609987455869804520522091855516602923,
   13262374693698910701929044844600465831413122818447359594527400194675274060458)

def validScalar (n : Nat) : Bool := 0 < n && n < subgroupOrder

/-- Clear the denominator in the Edwards equation, with d = -10240/10241. -/
def onCurve (p : Coordinates) : Bool :=
  let xx := p.1 * p.1
  let yy := p.2 * p.2
  10241 * yy + 10240 * xx * yy == 10241 * (1 + xx)

/-- Projective coordinates represent (X/Z, Y/Z) for nonzero Z. -/
structure Projective where
  x : Fin modulus
  y : Fin modulus
  z : Fin modulus

def Projective.ofAffine (p : Coordinates) : Projective := ⟨p.1, p.2, 1⟩

def Projective.isIdentity (p : Projective) : Bool :=
  p.z != 0 && p.x == 0 && p.y == p.z

/-- Homogenize the twisted Edwards denominators 1 ± d·x₁x₂y₁y₂ and
multiply both by 10241 to clear d's denominator. The y numerator uses a = -1. -/
def Projective.add (p q : Projective) : Projective :=
  let zz := p.z * q.z
  let xx := p.x * q.x
  let yy := p.y * q.y
  let base := 10241 * zz * zz
  let term := 10240 * xx * yy
  let plus := base - term
  let minus := base + term
  let scale := 10241 * zz
  ⟨scale * minus * (p.x * q.y + p.y * q.x),
   scale * plus * (yy + xx), plus * minus⟩

/-- Double the half multiple and add the point when the low bit is set. The
integer scalar is never reduced modulo the subgroup order. -/
def scalarMul (n : Nat) (p : Projective) : Projective :=
  if n = 0 then ⟨0, 1, 1⟩ else
    let half := scalarMul (n / 2) p
    let twice := half.add half
    if n % 2 = 1 then twice.add p else twice
termination_by n
decreasing_by omega

def inSubgroup (p : Coordinates) : Bool :=
  (scalarMul subgroupOrder (.ofAffine p)).isIdentity

/-- Reject noncanonical coordinates before applying the curve and subgroup checks. -/
def decodePoint (bytes : List Byte) : Option Coordinates := do
  let x ← decodeField (bytes.take 32)
  let y ← decodeField (bytes.drop 32)
  let p := (x, y)
  guard (onCurve p && p != (0, 1) && inSubgroup p)
  return p

def publicInputs (key ephemeral : Coordinates) (digest hash : Fin modulus) : List (Fin modulus) :=
  [key.1, key.2, ephemeral.1, ephemeral.2, digest, hash]

def namePreimage (ephemeral : Coordinates) (digest hash : Fin modulus) : List Byte :=
  encodeWords [ephemeral.1, ephemeral.2, digest, hash]

theorem fields_of_encode_lt {salt bytes fields} (ok : encode salt bytes = some fields) :
    ∀ n ∈ fields, n < modulus := by
  unfold encode at ok
  split at ok
  next h =>
    obtain ⟨hs, hl⟩ := h
    cases ok
    let padded := bytes ++ List.replicate (93 - bytes.length) (0 : Byte)
    have size : padded.length = 93 := by simp [padded]; omega
    have ha := (slot_round_trip (padded.take 31) (by simp [size])).1
    have hb := (slot_round_trip ((padded.drop 31).take 31) (by simp [size])).1
    have hc := (slot_round_trip (padded.drop 62) (by simp [size])).1
    change ∀ n ∈ [salt, bytes.length, unsigned (padded.take 31),
      unsigned ((padded.drop 31).take 31), unsigned (padded.drop 62)], n < modulus
    simp only [List.mem_cons, List.not_mem_nil, or_false]
    intro n hn
    have : 256^31 < modulus := by decide
    rcases hn with rfl | rfl | rfl | rfl | rfl <;> omega
  next => contradiction

/-- Field equality is an explicit hypothesis so the bridge applies to any
implementation of Crypto on this field. The checked bound supplies each Fin
value directly, without reduction modulo the field characteristic. -/
theorem decrypt_encoded (C : Crypto) (field : C.Field = Fin modulus) (sk e : C.Scalar)
    {salt bytes fields} (ok : encode salt bytes = some fields) :
    let plain := fields.attach.map fun n =>
      cast field.symm (⟨n.val, fields_of_encode_lt ok n.val n.property⟩ : Fin modulus)
    decode ((decrypt C sk (encrypt C (C.publicKey sk) e plain)).map fun n =>
      (cast field n).val) = some (salt, bytes) := by
  simp only [decrypt_encrypt, List.map_map, Function.comp_def, cast_cast, cast_eq]
  have bounds : salt < modulus ∧ bytes.length ≤ 93 := by
    unfold encode at ok
    split at ok <;> simp_all
  simpa [ok] using round_trip salt bytes bounds.1 bounds.2

theorem decodeField_encodeField (n : Fin modulus) :
    (encodeField n.val).bind decodeField = some n := by
  have fits : n.val < 256^32 := Nat.lt_trans n.isLt (by decide : modulus < 256^32)
  simp [encodeField, decodeField, bigEndian_length, unsigned_bigEndian 32 n.val fits, guard]

theorem encodeField_decodeField {bytes n} (ok : decodeField bytes = some n) :
    encodeField n.val = some bytes := by
  by_cases width : bytes.length = 32
  · by_cases fits : unsigned bytes < modulus
    · simp [decodeField, guard, width, fits] at ok
      subst n
      simp [encodeField, fits, ← width, bigEndian_unsigned]
    · simp [decodeField, guard, width, fits] at ok
  · simp [decodeField, guard, width, failure, bind, Option.bind] at ok

theorem decodeWords_encodeWords (fields : List (Fin modulus)) :
    decodeWords fields.length (encodeWords fields) = some fields := by
  induction fields with
  | nil => rfl
  | cons n rest ih =>
    have word := decodeField_encodeField n
    simp [encodeField] at word
    change (do
      let f ← decodeField ((bigEndian 32 n.val ++ encodeWords rest).take 32)
      let fs ← decodeWords rest.length ((bigEndian 32 n.val ++ encodeWords rest).drop 32)
      pure (f :: fs)) = _
    have width := bigEndian_length 32 n.val
    rw [List.take_left' width, List.drop_left' width, word, ih]
    rfl

theorem encodeWords_decodeWords {count bytes fields}
    (ok : decodeWords count bytes = some fields) :
    fields.length = count ∧ encodeWords fields = bytes := by
  induction count generalizing bytes fields with
  | zero =>
    cases bytes <;> simp_all [decodeWords, encodeWords]
  | succ count ih =>
    cases head : decodeField (bytes.take 32) with
    | none => simp [decodeWords, head] at ok
    | some n =>
      cases tail : decodeWords count (bytes.drop 32) with
      | none => simp [decodeWords, head, tail] at ok
      | some rest =>
        simp [decodeWords, head, tail] at ok
        subst fields
        obtain ⟨len, back⟩ := ih tail
        have first := encodeField_decodeField head
        simp [encodeField] at first
        exact ⟨by simp [len], by
          change bigEndian 32 n.val ++ encodeWords rest = bytes
          rw [first, back, List.take_append_drop]⟩

theorem decodeBody_encodeWords (fields : List (Fin modulus)) (five : fields.length = 5) :
    decodeBody (encodeWords fields) = some fields := by
  simpa only [decodeBody, five] using decodeWords_encodeWords fields

theorem decodeBody_injective {a b fields}
    (ha : decodeBody a = some fields) (hb : decodeBody b = some fields) : a = b :=
  (encodeWords_decodeWords ha).2.symm.trans (encodeWords_decodeWords hb).2

/-- Recover the two canonical words and the validity checks from a successful read. -/
theorem decodePoint_spec {bytes p} (ok : decodePoint bytes = some p) :
    bigEndian 32 p.1.val ++ bigEndian 32 p.2.val = bytes ∧
    onCurve p ∧ p ≠ (0, 1) ∧ inSubgroup p := by
  obtain ⟨x, hx, rest⟩ := Option.bind_eq_some_iff.mp ok
  obtain ⟨y, hy, accepted⟩ := Option.bind_eq_some_iff.mp rest
  simp only [guard] at accepted
  split at accepted
  next valid =>
    change some (x, y) = some p at accepted
    cases accepted
    have first := encodeField_decodeField hx
    have second := encodeField_decodeField hy
    simp [encodeField] at first second
    exact ⟨by rw [first, second, List.take_append_drop], by simpa [and_assoc] using valid⟩
  next => contradiction

theorem decodePoint_injective {a b p}
    (ha : decodePoint a = some p) (hb : decodePoint b = some p) : a = b :=
  (decodePoint_spec ha).1.symm.trans (decodePoint_spec hb).1

theorem padFrame_injective {shared shared' ephemeral ephemeral' i j}
    (same : padFrame shared ephemeral i = padFrame shared' ephemeral' j) :
    shared = shared' ∧ ephemeral = ephemeral' ∧ i = j := by
  simpa [padFrame, Fin.ext_iff] using same

theorem bodyFrame_payload {fields frame} (ok : bodyFrame fields = some frame) :
    frame = 2 :: fields := by
  fun_cases bodyFrame fields <;> simp_all [bodyFrame] <;> split at ok <;> simp_all

theorem bodyFrame_injective {a b frame}
    (ha : bodyFrame a = some frame) (hb : bodyFrame b = some frame) : a = b :=
  (List.cons.inj ((bodyFrame_payload ha).symm.trans (bodyFrame_payload hb))).2

/-- Swap the salt and length back after removing the domain tag. -/
def hashPayload : List Nat → List Nat
  | 3 :: len :: salt :: slots => salt :: len :: slots
  | _ => []

theorem witnessFrame_spec {fields frame} (ok : witnessFrame fields = some frame) :
    frame.head? = some 3 ∧ hashPayload frame = fields ∧ (∀ n ∈ fields, n < modulus) := by
  unfold witnessFrame at ok
  split at ok <;> try contradiction
  split at ok
  next fits =>
    cases ok
    exact ⟨rfl, rfl, by simpa only [List.all_eq_true, decide_eq_true_eq] using fits⟩
  next => contradiction

theorem witnessFrame_payload {fields frame} (ok : witnessFrame fields = some frame) :
    hashPayload frame = fields := (witnessFrame_spec ok).2.1

theorem padFrame_ne_bodyFrame (shared ephemeral i) {fields frame}
    (ok : bodyFrame fields = some frame) : padFrame shared ephemeral i ≠ frame := by
  simp [bodyFrame_payload ok, padFrame]

theorem padFrame_ne_witnessFrame (shared ephemeral i) {fields frame}
    (ok : witnessFrame fields = some frame) : padFrame shared ephemeral i ≠ frame := by
  intro same
  simpa [← same, padFrame] using (witnessFrame_spec ok).1

theorem bodyFrame_ne_witnessFrame {body plain bodyWords plainWords}
    (hb : bodyFrame body = some bodyWords) (hp : witnessFrame plain = some plainWords) :
    bodyWords ≠ plainWords := by
  intro same
  simpa [← same, bodyFrame_payload hb] using (witnessFrame_spec hp).1

theorem witnessFrame_injective {a b frame}
    (ha : witnessFrame a = some frame) (hb : witnessFrame b = some frame) : a = b :=
  (witnessFrame_payload ha).symm.trans (witnessFrame_payload hb)

theorem witnessFrame_of_hashFrame {fields frame} (ok : hashFrame fields = some frame) :
    witnessFrame fields = some frame := by
  cases valid : decode fields <;> simp_all [hashFrame]

theorem hashFrame_injective {a b frame}
    (ha : hashFrame a = some frame) (hb : hashFrame b = some frame) : a = b :=
  witnessFrame_injective (witnessFrame_of_hashFrame ha) (witnessFrame_of_hashFrame hb)

theorem publicInputs_injective {key key' e e' d d' h h'}
    (same : publicInputs key e d h = publicInputs key' e' d' h') :
    key = key' ∧ e = e' ∧ d = d' ∧ h = h' := by
  simp only [publicInputs, List.cons.injEq] at same
  obtain ⟨kx, ky, ex, ey, hd, hh, _⟩ := same
  exact ⟨Prod.ext kx ky, Prod.ext ex ey, hd, hh⟩

theorem namePreimage_length (e : Coordinates) (d h : Fin modulus) :
    (namePreimage e d h).length = 128 := by
  simp [namePreimage, encodeWords, bigEndian_length]

theorem namePreimage_injective {e e' : Coordinates} {d d' h h' : Fin modulus}
    (same : namePreimage e d h = namePreimage e' d' h') :
    e = e' ∧ d = d' ∧ h = h' := by
  have words := congrArg (decodeWords 4) same
  have back (x y z w : Fin modulus) :
      decodeWords 4 (encodeWords [x, y, z, w]) = some [x, y, z, w] := decodeWords_encodeWords [x, y, z, w]
  simp only [namePreimage, back, Option.some.injEq, List.cons.injEq] at words
  exact ⟨Prod.ext words.1 words.2.1, words.2.2.1, words.2.2.2.1⟩

/-- The abstract digest premise identifies field lists. Canonical body decoding
lifts that conclusion to the bytes the verifier actually received. -/
theorem body_bytes_of_digest_eq (C : Crypto) (field : C.Field = Fin modulus)
    {a b xs ys} (ha : decodeBody a = some xs) (hb : decodeBody b = some ys)
    (same : C.digest (xs.map (cast field.symm)) = C.digest (ys.map (cast field.symm))) :
    a = b := by
  have lists := congrArg (List.map (cast field)) (C.digest_injective _ _ same)
  simp [List.map_map, Function.comp_def] at lists
  exact decodeBody_injective ha (lists ▸ hb)

/-- The three byte strings a verifier receives for the token name. -/
structure NameInputBytes where
  ephemeral : List Byte
  digest : List Byte
  hash : List Byte

def NameInputBytes.Decodes (bytes : NameInputBytes) (e : Coordinates) (d h : Fin modulus) : Prop :=
  decodePoint bytes.ephemeral = some e ∧
  decodeField bytes.digest = some d ∧ decodeField bytes.hash = some h

theorem namePreimage_of_decode {bytes : NameInputBytes} {e d h} (ok : bytes.Decodes e d h) :
    namePreimage e d h = bytes.ephemeral ++ bytes.digest ++ bytes.hash := by
  have point := (decodePoint_spec ok.1).1
  have digest := encodeField_decodeField ok.2.1
  have hash := encodeField_decodeField ok.2.2
  simp [encodeField] at digest hash
  simp [namePreimage, encodeWords, ← point, ← digest, ← hash, List.append_assoc]

theorem name_inputs_unique {a b : NameInputBytes} {e d h}
    (ha : a.Decodes e d h) (hb : b.Decodes e d h) : a = b := by
  have word {xs ys n} (hx : decodeField xs = some n) (hy : decodeField ys = some n) :
      xs = ys := Option.some.inj ((encodeField_decodeField hx).symm.trans (encodeField_decodeField hy))
  cases a; cases b
  congr 1
  · exact decodePoint_injective ha.1 hb.1
  · exact word ha.2.1 hb.2.1
  · exact word ha.2.2 hb.2.2

/-- The collision premise applies to the two byte strings actually hashed. The
fixed-width encoder and the independent decoders account for all remaining steps. -/
theorem name_bytes_of_name_eq {Name : Type} (hashBytes : List Byte → Name)
    {a b : NameInputBytes} {e e' d d' h h'} (ha : a.Decodes e d h) (hb : b.Decodes e' d' h')
    (noCollision : ∀ x y, hashBytes x = hashBytes y → x = y)
    (same : hashBytes (namePreimage e d h) = hashBytes (namePreimage e' d' h')) : a = b := by
  obtain ⟨rfl, rfl, rfl⟩ := namePreimage_injective (noCollision _ _ same)
  exact name_inputs_unique ha hb

/-- On represented points and digests, the abstract name premise gives the
same wire guarantee. Only the maps from wire values into Crypto need be injective. -/
theorem name_bytes_of_crypto_name_eq (C : Crypto) (field : C.Field = Fin modulus)
    (point : Coordinates → C.Point) (digest : Fin modulus → C.Digest)
    (pointInj : ∀ x y, point x = point y → x = y)
    (digestInj : ∀ x y, digest x = digest y → x = y)
    {a b : NameInputBytes} {e e' d d' h h'} (ha : a.Decodes e d h) (hb : b.Decodes e' d' h')
    (same : C.name (point e) (digest d) (cast field.symm h) =
      C.name (point e') (digest d') (cast field.symm h')) :
    a = b ∧ namePreimage e d h = b.ephemeral ++ b.digest ++ b.hash := by
  obtain ⟨pe, pd, ph⟩ := C.name_injective _ _ _ _ _ _ same
  obtain rfl := pointInj _ _ pe
  obtain rfl := digestInj _ _ pd
  have hh : h = h' := by simpa using congrArg (cast field) ph
  cases hh
  exact ⟨name_inputs_unique ha hb, namePreimage_of_decode hb⟩

theorem trailing_zero_round_trip :
    (encode 7 [0x41, 0]).bind decode = some (7, [0x41, 0]) := by decide

-- Exercise both sides of each slot boundary with distinguishable bytes.
#guard [0, 1, 30, 31, 32, 62, 63, 92, 93].all fun n =>
  let bytes := (List.range n).map (fun i => Fin.ofNat 256 (i + 1))
  (encode 7 bytes).bind decode == some (7, bytes)
#guard (encode 7 (List.replicate 94 0)).isNone
#guard (encode modulus []).isNone
#guard encode 7 [0x41, 0] == some [7, 2, 0x41 * 256^30, 0, 0]
#guard encode 7 (List.replicate 31 0xff ++ [0x42]) ==
  some [7, 32, 256^31 - 1, 0x42 * 256^30, 0]
#guard (decode [0, 94, 0, 0, 0]).isNone
#guard (decode [modulus, 0, 0, 0, 0]).isNone
#guard (decode [0, 93, 256^31, 0, 0]).isNone
#guard (decode [0, 93, 0, 256^31, 0]).isNone
#guard (decode [0, 93, 0, 0, 256^31]).isNone
#guard (decode [0, 1, 1, 0, 0]).isNone
#guard (decode [0, 31, 0, 1, 0]).isNone
#guard (decode [0, 92, 0, 0, 1]).isNone
#guard (decodeField (bigEndian 32 (modulus - 1))).map Fin.val == some (modulus - 1)
#guard (decodeField (bigEndian 32 modulus)).isNone
#guard (decodeField (bigEndian 32 (modulus + 1))).isNone
#guard (decodeField (bigEndian 31 0)).isNone
#guard (decodeField (bigEndian 33 0)).isNone
#guard decodeBody (List.replicate 160 0) == some [0, 0, 0, 0, 0]
#guard (decodeBody (List.replicate 128 0)).isNone
#guard (decodeBody (List.replicate 192 0)).isNone
#guard (decodeBody (List.replicate 128 0 ++ bigEndian 32 modulus)).isNone
#guard bodyFrame [1, 2, 3, 4, 5] == some [2, 1, 2, 3, 4, 5]
#guard (bodyFrame [1, 2, 3, 4]).isNone
#guard (bodyFrame [1, 2, 3, 4, 5, 0]).isNone
#guard hashFrame [7, 2, 0x41 * 256^30, 0, 0] == some [3, 2, 7, 0x41 * 256^30, 0, 0]
#guard (bodyFrame [1, 2, 3, 4, modulus]).isNone
-- The circuit can hash these five words. A holder refuses their hidden padding.
#guard witnessFrame [7, 1, 1, 0, 0] == some [3, 1, 7, 1, 0, 0]
#guard (witnessFrame [modulus, 0, 0, 0, 0]).isNone
#guard (witnessFrame [0, 0, 0, 0, modulus + 1]).isNone
#guard (hashFrame [7, 1, 1, 0, 0]).isNone
#guard (hashFrame [7, 94, 0, 0, 0]).isNone
#guard (hashFrame [7, 0, 0]).isNone
#guard padFrame 6 7 4 == [1, 6, 7, 4]
#guard publicInputs (1, 2) (3, 4) 5 6 == [1, 2, 3, 4, 5, 6]
#guard namePreimage (1, 2) 3 4 ==
  [1, 2, 3, 4].flatMap (fun b => List.replicate 31 0 ++ [b])
-- Isolate the byte, curve, identity and subgroup refusals at the point boundary.
section
private def pointBytes (x y : Nat) := bigEndian 32 x ++ bigEndian 32 y
#guard decodePoint (pointBytes generator.1.val generator.2.val) == some generator
#guard (decodePoint (pointBytes (modulus + generator.1.val) generator.2.val)).isNone
#guard (decodePoint (pointBytes generator.1.val (modulus + generator.2.val))).isNone
#guard (decodePoint (pointBytes 0 1)).isNone
#guard (decodePoint (pointBytes 0 0)).isNone
#guard (decodePoint (pointBytes 0 (modulus - 1))).isNone
-- At 193 times the generator, y fits in 31 bytes. All three widths read
-- the same unsigned integer before the canonical width check.
private def shortYPoint : Coordinates :=
  (40367940032146490564362198463757982535035320874536575311373796790779121966043,
   349898477920547269209796712995432597088255099703365418665961750407363211321)
private def pointWithYWidth (width : Nat) :=
  bigEndian 32 shortYPoint.1.val ++ bigEndian width shortYPoint.2.val
#guard decodePoint (pointWithYWidth 32) == some shortYPoint
#guard (decodePoint (pointWithYWidth 31)).isNone
#guard (decodePoint (pointWithYWidth 33)).isNone
end
#guard !onCurve (0, 0)
#guard onCurve generator && inSubgroup generator
#guard onCurve (0, 0 - 1) && !inSubgroup (0, 0 - 1)
#guard !validScalar 0 && validScalar 1 && validScalar (subgroupOrder - 1) && !validScalar subgroupOrder

end VerifiableEncryption.ByteFormat
