# Encrypt and prove a message, then recover its original bytes

Issue: https://github.com/lambdasistemi/cardano-verifiable-encryption/issues/14

Position relative to the Lean model: inside. The work implements, at Lean revision `b3b1bbd`
(unchanged on `main` at `20da9d9`), `encrypt`, `decrypt`, `mask`, `unmask` and `Circuit` of
`lean/VerifiableEncryption/Circuit.lean` with the theorems `decrypt_encrypt`,
`encrypt_satisfies_circuit` and `key_holder_recovers_preimage`, and the encodings `pack`, `encode`,
`decode`, `hashFrame`, `witnessFrame`, `bodyFrame`, `padFrame`, `decodeField`, `encodeWords`,
`decodeBody`, `validScalar`, `decodePoint` and `publicInputs` of
`lean/VerifiableEncryption/ByteFormat.lean`, with `decrypt_encoded` and `round_trip`. No definition
or theorem of the model changes.

## The reader's story

A recipient runs `keygen` once and hands out the public key. A sender with a file of up to 93 bytes
runs `prepare-hash`, publishes the plaintext hash and keeps the salt record private. Later the
sender runs `encrypt-prove` with the recipient's key, the original file, the salt record and the
published hash, and gets a ciphertext, a proof and its public inputs. Anyone runs `verify-proof` on
the proof and the public inputs. The recipient runs `decrypt` with the secret key, the ciphertext
and the published hash, and gets back the exact bytes of the file, final zero bytes included. With
another secret key, or another hash, `decrypt` fails and writes nothing.

## The commands

The argument order is part of the contract: the documentation and the release check use it.

```text
verifiable-encryption keygen SECRET-KEY-FILE PUBLIC-KEY-FILE
verifiable-encryption prepare-hash MESSAGE-FILE SALT-RECORD-FILE PLAINTEXT-HASH-FILE
verifiable-encryption encrypt-prove RECIPIENT-KEY-FILE MESSAGE-FILE SALT-RECORD-FILE PLAINTEXT-HASH-FILE CIPHERTEXT-FILE PROOF-FILE PUBLIC-INPUTS-FILE
verifiable-encryption decrypt SECRET-KEY-FILE CIPHERTEXT-FILE PLAINTEXT-HASH-FILE MESSAGE-FILE
```

Files: a secret key is a scalar as 32 big-endian bytes, `1 ≤ sk < s` (`validScalar`); a public key
is the 64 bytes of a point (`decodePoint`); a plaintext hash is one canonical 32-byte word
(`decodeField`); a ciphertext is the 64 bytes of E followed by the 160 bytes of the body
(`encodeWords`, `decodeBody`); a proof and a public inputs file are those `verify-proof` reads. The
salt record is private; its layout is the implementer's, documented in `docs/project/byte-format.md`.

## Requirements

- **fresh-system-randomness.** The secret key, the salt, the nonzero ephemeral scalar and the proof
  randomness come from the operating system, each drawn by the sampling rule of its field or scalar
  range. A root without a random source gives an error and no output file.
- **no-raw-salt-or-scalar.** No released command accepts an option or argument supplying a salt, an
  ephemeral scalar or proof randomness; such an option is refused with a usage error and no output
  file. Fixed values exist only behind a test entry point excluded from the archive.
- **keygen-pair.** `keygen` writes a valid secret key and its public key `sk·G`, both or neither.
- **prepare-hash-record.** `prepare-hash` draws a salt, writes the public hash
  `Poseidon(hashFrame(encode(salt, bytes)))` and a private record holding the salt, both or neither.
  A file over 93 bytes is refused.
- **prove-against-known-hash.** `encrypt-prove` validates the recipient key, the bounded encoding and
  the development setup manifest (the proving key's checksum), reads the salt record, recomputes the
  hash over the original bytes with that salt, and compares it with the hash file before writing
  anything. A mismatch is an error and leaves none of the three files. Salt reuse: two runs with one
  record give the same plaintext hash and different ciphertexts.
- **proof-verifies.** The ciphertext is E and the body of `encrypt` (`encrypt_satisfies_circuit`);
  the public inputs are `publicInputs(key, E, Poseidon(bodyFrame(body)), hash)`; `verify-proof`
  accepts the proof. Randomized proofs are judged by their verification result, never their bytes.
  Where the existing policy evaluation tooling can take another proof, the compiled policy accepts
  the mint for those public inputs too; otherwise the pull request names this as a limit.
- **outputs-all-or-none.** `encrypt-prove` writes the ciphertext, proof and public inputs together or
  not at all; each command writes no output file on any refusal. No command replaces an existing
  file: a destination that exists is refused and left untouched, and every output is placed with a
  step that cannot overwrite a directory entry, however its path is spelled.
- **checked-decryption.** `decrypt` validates the secret key, checks E with `decodePoint` before
  multiplying by the secret, refuses a non-canonical body word, unmasks with the pads of `sk·E`
  (`decrypt`), checks the caller's plaintext hash over the unmasked fields and validates length and
  padding (`decode`) before writing any byte (`key_holder_recovers_preimage`, `decrypt_encoded`).
- **exact-bytes.** The recovered file equals the input, final zero bytes included (`round_trip`).
- **wrong-key-and-wrong-hash-refused.** A secret key whose public key is neither the recipient's key
  nor its negation, or a different plaintext hash, gives a nonzero exit status and no output file. The
  negated secret `s − sk` opens the ciphertext: the pads take only the y coordinate of the shared
  point, and negation keeps y. It is computed from the recipient's own secret and gives nobody else
  access; a test checks that it opens.
- **secrets-stay-private.** The secret key, plaintext, salt record and witness appear in no public
  file (public key, hash, ciphertext, proof, public inputs) and in no output or log line of any
  command. Secret key and salt record files are created readable by their owner only.
- **production-path-independent.** The released encryption path does not import the reference crate;
  the dependency graph and isolation checks show it.
- **check-encryption.** `just check-encryption` compares the production path's intermediate values
  and encodings with the shared vectors (packed fields, plaintext hash, ephemeral point, shared point,
  pads, body, body digest, ciphertext bytes, public inputs, recovered bytes, the two messages that
  differ by a final zero), through the test entry point. It is a flake check, an app, a `just` recipe
  and its own hosted job, and runs in no other job.
- **release-runs-the-flow.** `just check-release` runs `keygen`, `prepare-hash`, `encrypt-prove`,
  `verify-proof` and `decrypt` from the archive with fresh randomness, compares the recovered file
  with the input, and checks the wrong-key, wrong-hash, raw-salt and raw-scalar refusals by exit
  status and absence of an output file.
- **documentation-in-the-same-diff.** The tools row of `README.md` and `docs/index.md`; the
  downloadable walkthrough in `docs/project/construction.md`; links from `docs/tutorial/encryption.md`
  to the commands for fresh randomness, salt reuse for the same commitment and checked opening.

## Every check seen failing

Each new check is seen failing for its own reason before it is trusted. The pull request quotes,
under "How to verify", the first observed hash mismatch and the restored pass, and the observed
failure of each other deliberate change.

## Not in this ticket

Building a mint transaction; looking up evidence on chain; removing the `reference encrypt` and
`reference decrypt` commands.
