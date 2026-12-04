# Encrypt and open a short message with the reference implementation

Issue: https://github.com/lambdasistemi/cardano-verifiable-encryption/issues/11

Position relative to the Lean model: inside. The work implements, with real Jubjub, Poseidon and
Blake2b-256, definitions the model already states at revision `0adf620`:
`ByteFormat.encode`, `decode`, `encodeField`, `decodeField`, `decodeWords`, `decodeBody`,
`decodePoint`, `generator`, `subgroupOrder`, `validScalar`, `padFrame`, `bodyFrame`, `hashFrame`,
`namePreimage`, `publicInputs`; `Poseidon.permute`, `Poseidon.sponge`; `mask`, `unmask`,
`encrypt`, `decrypt`, `Circuit`; the theorems `encrypt_satisfies_circuit`, `decrypt_encrypt`,
`ByteFormat.trailing_zero_round_trip`, `ByteFormat.round_trip`; and the four refutations
`Toy.ephemeral_binding_is_necessary`, `masking_is_necessary`, `digest_binding_is_necessary`,
`hash_binding_is_necessary`. No definition or theorem of the model changes.

## The reader's story

A reader downloads the archive, encrypts a short file that ends in a zero byte to a recipient key
and opens it again with the recipient's secret: the bytes that come out equal the bytes that went
in, final zero included. Someone writing a compatible tool takes the published test vectors, runs
their own code on the same inputs and finds the first intermediate value that differs. A malformed
field, point or body is refused with a message naming what is wrong.

## What the reader observes

- **Encrypt and open.** `verifiable-encryption reference encrypt` takes a recipient public key and
  a file of at most 93 bytes, draws a fresh salt and ephemeral scalar, and writes a ciphertext.
  `verifiable-encryption reference decrypt` takes the secret and the ciphertext and writes the
  recovered bytes. Two encryptions of one file differ; both open to the file.
- **The format.** `verifiable-encryption format` prints the byte layout and the trailing-zero
  example of the byte-format specification, which the archive also ships.
- **Test vectors.** A versioned JSON corpus, in the repository and in the archive, gives for an
  honest example every intermediate value: salt, recipient secret and public key, ephemeral scalar
  and point, source and recovered bytes, length, packed fields, shared point, the five pads, body,
  body digest, plaintext hash, encoded name inputs and the Blake2b-256 name. It also gives the
  byte-format cases, refusals, and the four refutations with real primitives.
- **Refusals.** A body with an extra field, a field equal to the modulus, a field encoded as a valid
  value plus the modulus, a point off the curve, outside the subgroup or not canonical, and unmasked
  fields whose padding is not zero are each refused.

## Requirements

- **Independent arithmetic.** The reference implements the field, Poseidon, Jubjub, Blake2b-256 and
  the byte format itself. It uses no zero-knowledge library and no code of a future production
  encryption or circuit (arkworks and its curve crates, zkcrypto, any Poseidon or Jubjub crate).
- **Independent answers first.** Before regenerating anything, `just check-vectors` compares the
  reference with a published Poseidon calculation over this field with these constants and with a
  published Jubjub calculation with the chosen generator. Each is copied into the repository with
  its source, version, exact inputs and expected output. Nothing generated writes those files.
- **The comparison can fail.** A retained leg changes one expected Poseidon value and requires the
  comparison with the independent answer to fail, naming the value and both sides.
- **The corpus is reproducible.** A generator that runs only from a checkout rebuilds the corpus
  from fixed test inputs that live in the test harness only; the check compares the regenerated
  corpus with the committed one byte for byte. The corpus names the Lean files it implements with
  their hashes and the parameter table; the check fails when they differ from the checkout.
- **The same cases as Lean.** Every accepted and refused case of `ByteFormat.lean` and the
  Poseidon frame values of `Poseidon.lean` run against the Rust reference.
- **Recovered bytes are compared with the input**, never with a decoded copy of itself.
- **The four refutations, real.** For each, the private witness, the claimed public inputs and the
  ciphertext the verifier holds; the three remaining circuit equations evaluated and holding; the
  holder's unmasked fields, their hash, the mismatch with the claimed hash, and the result of checked
  decoding. Lean's small-number examples stay separately identified.
- **The honest example** names `encrypt_satisfies_circuit` and `decrypt_encrypt` and shows all four
  circuit equations hold and decryption returns the plaintext.
- **The release.** The archive holds the corpus and the byte-format specification. `just
  check-release` unpacks it in the clean root, encrypts a file ending in zero twice with fresh
  randomness, decrypts both, compares each output with the input, refuses one malformed ciphertext,
  and compares `format` with the shipped specification.
- **Documentation in the same diff.** The tools row in `README.md` and `docs/index.md`, the
  comparison in `docs/project/lean-model.md`, the real values in `docs/project/worked-example.md`,
  and the byte-format specification page.

## Not in this ticket

Producing a proof, the circuit, minting a token, a key-generation command for real use, and any
change to the Lean model.
