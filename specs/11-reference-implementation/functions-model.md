# Functions

New public operations, named as the Lean model names them. Signatures are indicative of argument
names and results; refusals are typed errors, never panics.

| Operation | Arguments | Result |
|---|---|---|
| `encode` | `salt`, `bytes` | packed fields, or a refusal for a salt at or above the modulus or more than 93 bytes |
| `decode` | `fields` | `(salt, bytes)`, or a refusal naming the failed bound or the nonzero padding |
| `decode_field` / `encode_field` | `bytes` / `value` | field value / 32 bytes, or a refusal |
| `decode_body` | `bytes` | five field values, or a refusal |
| `decode_point` | `bytes` | point, or a refusal naming the failed check |
| `permute`, `sponge` | `state` / `frame` | state / field value, or a refusal for an odd or out-of-range frame |
| `scalar_mul` | `scalar`, `point` | point |
| `encrypt` | `recipient_key`, `ephemeral_scalar`, `salt`, `bytes` | ciphertext and its intermediate values |
| `decrypt` | `secret`, `ciphertext` | recovered bytes, or a refusal |
| `name` | `ephemeral`, `digest`, `hash` | 32 bytes |
| `generate_corpus` | fixed test inputs | corpus bytes |
