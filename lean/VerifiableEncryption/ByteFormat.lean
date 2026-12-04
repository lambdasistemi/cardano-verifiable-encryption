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

def hashFrame (fields : List Nat) : Option (List Nat) := do
  let _ ← decode fields
  match fields with
  | [salt, length, a, b, c] => some [3, length, salt, a, b, c]
  | _ => none

/-- At the byte boundary, each of the five masked fields occupies 32 bytes. -/
def decodeBody (bytes : List Byte) : Option (List (Fin modulus)) := do
  guard (bytes.length = 160)
  (List.range 5).mapM fun i => decodeField ((bytes.drop (i * 32)).take 32)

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

/-- Scalar multiplication is supplied by the Jubjub group implementation.
Neither coordinate is reduced when reading a point from the wire. -/
def decodePoint (smul : Nat → Coordinates → Coordinates) (bytes : List Byte) :
    Option Coordinates := do
  let x ← decodeField (bytes.take 32)
  let y ← decodeField (bytes.drop 32)
  let p := (x, y)
  guard (onCurve p && p != (0, 1) && smul subgroupOrder p == (0, 1))
  return p

def publicInputs (key ephemeral : Coordinates) (digest hash : Fin modulus) : List (Fin modulus) :=
  [key.1, key.2, ephemeral.1, ephemeral.2, digest, hash]

def namePreimage (ephemeral : Coordinates) (digest hash : Fin modulus) : List Byte :=
  [ephemeral.1, ephemeral.2, digest, hash].flatMap (fun n => bigEndian 32 n.val)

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
#guard padFrame 6 7 4 == [1, 6, 7, 4]
#guard publicInputs (1, 2) (3, 4) 5 6 == [1, 2, 3, 4, 5, 6]
#guard namePreimage (1, 2) 3 4 ==
  [1, 2, 3, 4].flatMap (fun b => List.replicate 31 0 ++ [b])
-- Isolate the byte, curve, identity and subgroup refusals at the point boundary.
-- Group arithmetic itself is supplied to the specification.
section
private def pointBytes (x y : Nat) := bigEndian 32 x ++ bigEndian 32 y
#guard decodePoint (fun _ _ => (0, 1)) (pointBytes generator.1.val generator.2.val) == some generator
#guard (decodePoint (fun _ _ => (0, 1)) (pointBytes (modulus + generator.1.val) generator.2.val)).isNone
#guard (decodePoint (fun _ _ => (0, 1)) (pointBytes generator.1.val (modulus + generator.2.val))).isNone
#guard (decodePoint (fun _ _ => (0, 1)) (pointBytes 0 1)).isNone
#guard (decodePoint (fun _ _ => (0, 1)) (pointBytes 0 0)).isNone
#guard (decodePoint (fun _ p => p) (pointBytes 0 (modulus - 1))).isNone
end
#guard onCurve generator
#guard !validScalar 0 && validScalar 1 && validScalar (subgroupOrder - 1) && !validScalar subgroupOrder

end VerifiableEncryption.ByteFormat
