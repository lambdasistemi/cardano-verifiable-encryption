# Data

| Value | Fields | Validation | Invariant |
|---|---|---|---|
| secret key file | scalar, 32 bytes big-endian | exactly 32 bytes, `validScalar` | owner-only file mode; never printed |
| public key file | x, y, 32 bytes each | `decodePoint` | equals `sk·G` of its secret key |
| salt record | the salt, below the modulus | the implementer's documented layout, refused if malformed | owner-only; never in a public file or log |
| plaintext hash file | one word | `decodeField` | `Poseidon(hashFrame(encode(salt, bytes)))` |
| ciphertext file | E (64 bytes), body (5 words) | `decodePoint` on E before any multiplication; `decodeBody` | body = `mask` of `encode(salt, bytes)` with pads of `e·pk`, E |
| proof file, public inputs file | as `verify-proof` reads them | as `verify-proof` checks them | public inputs = `publicInputs(key, E, body digest, hash)` |
| recovered message | bytes | `decode` of the unmasked fields; hash equal to the caller's | equals the sender's bytes |
