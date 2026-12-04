# Data

- **Field value.** An integer below the modulus of `ByteFormat.modulus`; encoded as 32 bytes,
  big-endian. A word at or above the modulus is refused, never reduced.
- **Point.** Affine `(x, y)`, 64 bytes, x first. Accepted only when both words are canonical, the
  point is on the curve, is not the identity and is in the subgroup (`decodePoint`).
- **Scalar.** An integer with `0 < n < subgroupOrder` (`validScalar`).
- **Packed fields.** `[salt, byte length, d1, d2, d3]` as `ByteFormat.pack`; at most 93 bytes.
- **Body.** Five field words, 160 bytes (`decodeBody`); a different length is refused.
- **Ciphertext file and key files.** Layouts the model leaves open; stated in the specification
  page as choices, each built from the point, scalar and body encodings above.
- **Independent answer.** Source, version or revision, exact inputs, expected output, and how it
  was obtained; written by hand once, read by the check, never by the generator.
- **Corpus.** A format version; the Lean revision, the hashes of the Lean files implemented and the
  parameter table; the honest example with every intermediate value; the byte-format cases with
  expected acceptance or refusal; the four refutations; and Lean's small-number examples, if any,
  under their own identifying key. Serialised deterministically, so regeneration is byte-identical.
