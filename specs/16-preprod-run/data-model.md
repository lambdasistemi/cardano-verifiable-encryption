# Data

| Value | Fields | Rules |
|---|---|---|
| run record | date, tag, revision, archive checksum, setup manifest, key holder's public key, policy id, reference output, script size, network, transaction id, inclusion block, confirmation blocks, token name, quantity, public inputs, ciphertext, plaintext hash, ledger evidence, transaction size, fee, execution units, command results | dated and never rewritten after a preprod reset; holds no signing key, key holder secret, salt record or witness |
| ledger evidence | the mint transaction's bytes as Koios served them; the Koios answers the positive and changed-body lookups read, each with its request and date | the bytes hash to the recorded transaction id; the answers replay to the recorded results |
| changed ciphertext | the recorded ciphertext with one body byte changed | every 32-byte field stays below the modulus, so the change reaches the lookup and not a format refusal |
| recheck result | confirmed, or unconfirmed with its reason (missing transaction, incomplete query, insufficient depth, bytes differ, lookup unavailable) | only confirmed exits zero |
