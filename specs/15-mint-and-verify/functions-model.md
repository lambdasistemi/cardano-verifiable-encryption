# Functions

Only the decisions that cross a module boundary. Names are indicative; the implementer may rename
within the vocabulary of the model.

| Function | Arguments | Result | Constraints |
|---|---|---|---|
| `token_name` | ephemeral point, body digest, plaintext hash | 32 bytes | equal to `MintRequest.name`; equal to the vectors' name |
| `confirmation` | count of blocks after the inclusion block | confirmed or pending | pure; the one rule both sources use |
| `lookup_mint` | history source, policy id, token name, optional transaction id | lookup result | not found only on a complete search; any failure of the source is unavailable |
| `build_mint` | applied policy, reference output, request (E, digest, hash, proof), funding, protocol parameters, network | unsigned transaction and its summary | execution units from `uplc`; entries under the policy are exactly `[(name, 1)]` |
| `build_publication` | applied policy, funding, protocol parameters, network | unsigned transaction | the output holds the applied policy as reference script and is locked by the always-refusing script |
| `sign` | unsigned transaction, key file, network | signed transaction or refusal | refused on mainnet |
