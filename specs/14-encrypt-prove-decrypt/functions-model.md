# Functions

Only new or changed signatures; names are descriptive, final names are the implementer's.

| Function | Arguments | Result | Constraint or effect |
|---|---|---|---|
| draw secret key | randomness source | scalar `1 ≤ sk < s` | rejection sampling |
| draw salt | randomness source | word below the modulus | rejection sampling |
| draw ephemeral scalar | randomness source | scalar `1 ≤ e < s` | rejection sampling |
| public key | secret key | point | `sk·G` |
| plaintext hash | salt, message bytes | word or refusal | `encode` then `hashFrame`; refuses over 93 bytes |
| encrypt and prove | recipient key, message bytes, salt record, plaintext hash, proving key, randomness source | ciphertext, proof, public inputs, or refusal | hash compared before any result |
| decrypt checked | secret key, ciphertext bytes, plaintext hash | message bytes or refusal | E checked first; hash, length, padding checked before returning bytes |
| encrypt with supplied values (test entry point) | recipient key, message bytes, salt, ephemeral scalar, proof seed | every intermediate value of the vectors | absent from the archive |
| write all or none | list of destinations and bytes, file modes | written or refusal | no destination left on failure |
