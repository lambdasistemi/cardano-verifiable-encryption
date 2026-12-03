# Cardano verifiable encryption

Prove on Cardano that a ciphertext encrypts, to a given public key, the preimage of a hash
someone already knows, without revealing the plaintext.

## The story

**A sender** holds some private data and the public key of a recipient (an issuer, an auditor,
a regulator). The sender encrypts the data to that key, publishes the hash of the data, and wants
anyone to be able to check that the ciphertext really carries that data, not garbage and not
something else.

**The sender submits one transaction** that mints a single token under the attestation minting
policy. The policy verifies a zero-knowledge proof and names the token after the ciphertext and the
hash. When the proof is wrong (another key, another hash, a body that does not match) the policy
refuses the mint and nothing is recorded.

**A verifier** who later holds the ciphertext and the hash recomputes the token name and finds it
minted under the policy. That mint alone means: whoever holds the secret key decrypts this
ciphertext to data with this hash. The verifier needs neither the secret key nor the plaintext.

```mermaid
flowchart LR
  sender["Sender<br/>(data, salt)"]
  prover["Prover<br/>(in the sender's machine)"]
  chain["Attestation minting policy<br/>(on chain, fixed public key)"]
  verifier["Verifier<br/>(ciphertext, hash)"]
  holder["Key holder<br/>(secret key)"]

  sender -- "plaintext, ephemeral scalar" --> prover
  prover -- "proof, ephemeral point,<br/>body digest, hash" --> chain
  chain -- "one token named after<br/>ephemeral point, digest, hash" --> verifier
  sender -- "ciphertext" --> verifier
  sender -- "ciphertext" --> holder
  holder -- "decrypts to data<br/>with that hash" --> verifier
```

## What exists today

| Part | State |
|---|---|
| Lean model of the relation, the policy and the verifier's guarantee | in `lean/`, proved, no `sorry` |
| Circuit (circom, Jubjub and Poseidon over the BLS12-381 scalar field) | not started |
| Minting policy (Aiken, Plutus V3, Groth16 check) | not started |
| Off-chain tools: encrypt and prove, decrypt, verify | not started |

The key is fixed per policy in this first version. A key that rolls over time, held in a token
whose name carries the key's index, is a later layer on top.

## Read further

- [Design](docs/design.md): the circuit's relation, the policy, the decisions and what they rejected.
- [Premises](docs/premises.md): what the model assumes of each primitive, and what it does not claim.

## Build and check

```sh
nix build .#checks.x86_64-linux.lean   # elaborates every proof, rejects sorry
nix build .#checks.x86_64-linux.docs   # presentation gate over this README and docs/
```

Inside `nix develop`, `just ci` runs both.
