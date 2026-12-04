# Glossary

This page is for a reader who meets a term on this site and wants its meaning in one or two
sentences, with a link to the place that explains it. Terms are in alphabetical order. Names in
`code` are the names used in the [Lean model](project/lean-model.md).

## Terms

| Term | Meaning | Explained in |
|---|---|---|
| **Aiken** | A language for writing Cardano scripts, compiled to Plutus. Planned for the minting policy. | [Cardano for this project](tutorial/cardano.md#the-built-in-functions-for-bls12-381) |
| **arkworks** | A set of Rust libraries for zero-knowledge proofs. The circuit and the prover are planned with it. | [What comes next](project/roadmap.md#what-comes-next) |
| **Asset name** | The free part of a token's identity, at most 32 bytes. Here, for a fixed key: the Blake2b-256 hash of ephemeral point, body digest and plaintext hash. For a checkpoint the name also binds the checkpoint identity and the position, which come first. | [Tokens and their names](tutorial/cardano.md#tokens-and-their-names) |
| **Attestation** | The mint of a token under the attestation minting policy. It records that a proof was verified for a ciphertext and a hash. `Attested` | [The construction](project/construction.md) |
| **Attestation minting policy** | The script that verifies the proof and allows the mint. `policy` | [The minting policy](project/construction.md#the-minting-policy) |
| **Blake2b-256** | A hash function with a 32-byte output, built into Cardano scripts. Used for the token's name. | [Which hash is used where](tutorial/hashes.md#which-hash-is-used-where) |
| **BLS12-381** | The elliptic curve of the proof system and of Cardano's built-in functions. It has a pairing. | [Two moduli, and two curves](tutorial/elliptic-curves.md#two-moduli-and-two-curves) |
| **BLS12-381 scalar field** | The numbers modulo the 255-bit prime `r`. Every value inside a proof is one. `Field` | [The field this project uses](tutorial/fields.md#the-field-this-project-uses) |
| **Body** | The masked plaintext: each element plus its pad. Second half of the ciphertext. | [From the secret point to pads](tutorial/encryption.md#from-the-secret-point-to-pads) |
| **Body digest** | The Poseidon hash of the body. A public input of the proof; the only thing the chain learns about the body. `digest` | [The third constraint group](project/circuit.md#third-group-the-digest-of-the-body-is-the-public-digest) |
| **Burn** | Destroying tokens: an entry with a negative quantity in a transaction's mint field. The attestation policy for a fixed key accepts a burn only in a transaction that mints nothing under it. Whether the attestation policy for checkpoints also refuses a burn next to a mint is not decided. Under either policy a burn needs no proof, records nothing and removes no mint event. | [The minting policy](project/construction.md#the-minting-policy) |
| **Checkpoint** | An output that the key holder creates with one sender, at a protected address. It holds one token named after the checkpoint identity, a commitment to an ordered list of one-time public keys, and a counter of the positions already used. `Checkpoint`, `Genuine` | [Checkpoints: who spends and who signs](project/construction.md#checkpoints-who-spends-and-who-signs) |
| **Checkpoint identity** | The hash of the output reference that onboarding consumed. It is the name of the checkpoint's token and the first input of the name of every attestation made through that checkpoint. It never changes, not even when the sender changes signing key. `Identity` | [A checkpoint and its life](project/lean-model.md#a-checkpoint-and-its-life) |
| **Ciphertext** | The ephemeral point together with the body. `Ciphertext` | [Encrypting to a public key](tutorial/encryption.md) |
| **Circuit** | The fixed list of constraints a proof is about. `Circuit` | [From a computation to constraints](tutorial/zero-knowledge.md#from-a-computation-to-constraints) |
| **Cofactor** | The number of points of a curve divided by the size of its prime-order subgroup. For Jubjub: 8. | [Not every point is a good key](tutorial/elliptic-curves.md#not-every-point-is-a-good-key) |
| **Collision resistance** | Nobody can find two inputs with the same hash. Modelled as injectivity. | [What a hash function promises](tutorial/hashes.md#what-a-hash-function-promises) |
| **Completeness** | An honest prover can always make a proof that verifies. `complete` | [Completeness](tutorial/zero-knowledge.md#completeness) |
| **Constraint** | One equation of the form sum times sum equals sum over the circuit's variables; one per multiplication. | [One constraint, one multiplication](tutorial/zero-knowledge.md#one-constraint-one-multiplication) |
| **Datum** | Data attached to a transaction output. | [Datums and reference inputs](tutorial/cardano.md#datums-and-reference-inputs) |
| **Development keys** | A proving key and a verification key from a setup run on a single machine. Whoever ran it could forge attestations; they are for test networks only. | [Development keys, before the ceremony](tutorial/zero-knowledge.md#development-keys-before-the-ceremony) |
| **Diffie–Hellman key agreement** | Two parties each combine their own secret with the other's public point and reach the same secret point. `shared_secret` | [A shared secret without a meeting](tutorial/encryption.md#a-shared-secret-without-a-meeting) |
| **Discrete logarithm problem** | Finding `k` from `G` and `k·G`. Infeasible on a good curve. | [The one-way street](tutorial/elliptic-curves.md#the-one-way-street) |
| **Ephemeral scalar, ephemeral point** | The sender's one-time secret number `e` and the point `E = e·G` published with the ciphertext. | [A shared secret without a meeting](tutorial/encryption.md#a-shared-secret-without-a-meeting) |
| **Field element** | A number modulo a prime; here, modulo `r`. | [Numbers that wrap around](tutorial/fields.md) |
| **Generator** | The fixed public point `G` that every key and every ephemeral point is a multiple of. `generator` | [The one-way street](tutorial/elliptic-curves.md#the-one-way-street) |
| **Groth16** | The proof system used: three points per proof, one pairing equation to verify, a setup per circuit. | [Groth16](tutorial/zero-knowledge.md#groth16) |
| **Identity** | The point that changes nothing when added: `(0, 1)` on Jubjub. Never a valid key and never a valid ephemeral point. | [Not every point is a good key](tutorial/elliptic-curves.md#not-every-point-is-a-good-key) |
| **Jubjub** | The elliptic curve of the keys and of the encryption. Its coordinates are numbers modulo `r`. | [Elliptic curves](tutorial/elliptic-curves.md) |
| **Key holder** | The party with the secret key, able to decrypt. | [The story](index.md#the-story) |
| **Knowledge soundness** | A proof that verifies means its maker knew a witness. `knowledge_sound` | [Knowledge soundness](tutorial/zero-knowledge.md#knowledge-soundness) |
| **Koios** | A public query service for the Cardano chain. The project's tools read the chain through it. | [A script sees one transaction, not the history](tutorial/cardano.md#a-script-sees-one-transaction-not-the-history) |
| **Ledger** (in the model) | The list of every name minted under the policy; a burn changes nothing in it. `Ledger` | [The chain is a list of names](project/lean-model.md#the-chain-is-a-list-of-names) |
| **Membership path** | What shows that a root holds a given public key at a given offset. A private input of the proof for a checkpoint. `Scheme.opens` | [The circuit for a checkpoint](project/circuit.md#the-circuit-for-a-checkpoint) |
| **Minting policy** | A script that decides whether a transaction may create or destroy tokens of its kind. | [Minting policies](tutorial/cardano.md#minting-policies) |
| **Onboarding** | The transaction, signed by the key holder and the sender, that creates a checkpoint: it consumes an output, mints the checkpoint's token and locks it with the sender's key hash, a root, its range and a counter at zero. | [Checkpoints: who spends and who signs](project/construction.md#checkpoints-who-spends-and-who-signs) |
| **One-time key** | A public key that a checkpoint holds at one position and that encrypts at most one attested ciphertext. The key holder derives it, with its secret, from its seed, the checkpoint identity and the position. | [A public key encrypts at most one mint unit](project/lean-model.md#a-public-key-encrypts-at-most-one-mint-unit) |
| **Pad** | The secret field element added to one plaintext element: `Poseidon(1, y(e·pk), y(E), i)`. `pad` | [From the secret point to pads](tutorial/encryption.md#from-the-secret-point-to-pads) |
| **Pairing** | An operation of BLS12-381 that lets a verifier check products of hidden numbers. | [Verification: one equation](tutorial/zero-knowledge.md#verification-one-equation) |
| **Pallas** | A set of Rust libraries for Cardano. The project's tool builds its transactions with it. | [Test networks and tools](tutorial/cardano.md#test-networks-and-tools) |
| **Plaintext** | What is encrypted: five field elements, `[salt, byte length, d1, d2, d3]`. The three data elements hold up to 31 bytes each, 93 bytes in all. | [Why 31 bytes per element](tutorial/fields.md#why-31-bytes-per-element) |
| **Plaintext hash** | The Poseidon hash `h` over the plaintext tag, byte length, salt and three complete data slots, in that order. What the verifier knows in advance. `hash` | [The fourth constraint group](project/circuit.md#fourth-group-the-hash-of-the-plaintext-is-h) |
| **Plutus V3** | The version of Cardano's script language that has built-in functions for BLS12-381. | [The built-in functions for BLS12-381](tutorial/cardano.md#the-built-in-functions-for-bls12-381) |
| **Policy id** | The hash of a minting policy's code, 28 bytes; first part of a token's identity. | [Tokens and their names](tutorial/cardano.md#tokens-and-their-names) |
| **Poseidon** | A hash function made of field additions and multiplications, cheap inside a proof. | [Two families of hash functions](tutorial/hashes.md#two-families-of-hash-functions) |
| **Position** | The place of a one-time key in the sequence of one checkpoint, counted from zero and never restarted. The checkpoint's counter is the next unused position, and the name of an attestation carries the position it used. | [The name and the verifier's check](project/lean-model.md#the-name-and-the-verifiers-check) |
| **Preimage** | An input that hashes to a given output. | [What a hash function promises](tutorial/hashes.md#what-a-hash-function-promises) |
| **Premise** | A property the model requires of a primitive without proving it. | [Premises and limits](project/premises.md) |
| **Preprod** | One of Cardano's public test networks, with the rules of the main network and coins of no value. The first milestone runs on it. | [Test networks and tools](tutorial/cardano.md#test-networks-and-tools) |
| **Prime-order subgroup** | The identity together with the points of a curve whose order is the large prime `s`. Valid keys are its points other than the identity. | [Not every point is a good key](tutorial/elliptic-curves.md#not-every-point-is-a-good-key) |
| **Private input** | A value only the prover knows. Here: `e` and the plaintext, and for a checkpoint the one-time key and its membership path as well. | [Public and private inputs](tutorial/zero-knowledge.md#public-and-private-inputs) |
| **Proof** | Three points that convince a verifier that the prover knew a witness. | [Zero-knowledge proofs](tutorial/zero-knowledge.md) |
| **Prover** | The party that makes a proof. Here: a program on the sender's machine. | [Statement and witness](tutorial/zero-knowledge.md#statement-and-witness) |
| **Proving key, verification key** | The two outputs of the setup: one for making proofs, one for checking them. | [The trusted setup, in two phases](tutorial/zero-knowledge.md#the-trusted-setup-in-two-phases) |
| **Provisioning** | What the key holder does when it installs a root: it commits, at each position of the range, to the key it derived for that checkpoint identity and position. Nothing on chain checks it. `Provisioned` | [Provisioning is trust in the key holder](project/premises.md#provisioning-is-trust-in-the-key-holder) |
| **Public input** | A value of the statement, seen by everyone and put in by the verifier. Here the verifier is the policy. For a fixed key: the key, which the policy takes from its parameter, and the ephemeral point, the body digest and the plaintext hash, which the sender hands in. For a checkpoint: the root and the leaf offset, which the policy takes from the checkpoint the transaction spends, and the same three values from the sender. | [Public and private inputs](tutorial/zero-knowledge.md#public-and-private-inputs) |
| **Public key, secret key** | The point `pk = sk·G` and the scalar `sk`. A public key is valid when it is on the curve, is not the identity `(0, 1)`, and gives the identity when multiplied by `s`. `publicKey` | [The one-way street](tutorial/elliptic-curves.md#the-one-way-street) |
| **Rank-1 constraint system** | The list of constraints of a circuit, each of the form sum times sum equals sum. | [One constraint, one multiplication](tutorial/zero-knowledge.md#one-constraint-one-multiplication) |
| **Reachable ledger** | A ledger obtained from the empty one by mints the policy accepted. `Reachable` | [The chain is a list of names](project/lean-model.md#the-chain-is-a-list-of-names) |
| **Redeemer** | The argument a transaction passes to a script. Here: for an attestation, the ephemeral point, the body digest, the plaintext hash and the proof (`MintRequest`); for a burn, only the word "burn". `Redeemer` | [Redeemers](tutorial/cardano.md#redeemers) |
| **Reference input** | An output a transaction reads without spending it. | [Datums and reference inputs](tutorial/cardano.md#datums-and-reference-inputs) |
| **Reference script** | A script stored in an output, which transactions point to instead of carrying the script themselves. The policy is published once in this way. | [Datums and reference inputs](tutorial/cardano.md#datums-and-reference-inputs) |
| **Refill** | The transaction, signed by the key holder and the current sender, that installs a root for a new range of positions in a checkpoint. The new range starts at the counter, and the counter continues. | [Checkpoints: who spends and who signs](project/construction.md#checkpoints-who-spends-and-who-signs) |
| **Salt** | A random field element placed first in the plaintext, so that the public hash cannot be guessed. | [Guessing when there are few possibilities](tutorial/hashes.md#guessing-when-there-are-few-possibilities) |
| **Scalar** | A number that multiplies a point. Jubjub's scalars are numbers modulo the 252-bit prime `s`. `Scalar` | [Multiplying a point by a number](tutorial/elliptic-curves.md#multiplying-a-point-by-a-number) |
| **Sender** | The party that encrypts, proves and mints. | [The story](index.md#the-story) |
| **Small-order point** | A point whose order divides the cofactor; the identity is one of them. Never a valid key. | [Not every point is a good key](tutorial/elliptic-curves.md#not-every-point-is-a-good-key) |
| **Statement** | The public values a proof is about. `Statement` | [Statement and witness](tutorial/zero-knowledge.md#statement-and-witness) |
| **Trusted setup** | The one-time generation of the keys of a circuit, whose random numbers must be forgotten. Its two phases are the universal phase (phase 1) and the circuit phase (phase 2). | [The trusted setup, in two phases](tutorial/zero-knowledge.md#the-trusted-setup-in-two-phases) |
| **UTxO** | An unspent transaction output: a box holding value and data on Cardano's ledger. | [Outputs and transactions](tutorial/cardano.md#outputs-and-transactions) |
| **Verifier** | Whoever checks. For a proof: the minting policy. For an attestation: anyone holding the ciphertext and the hash. | [What the verifier does](project/construction.md#what-the-verifier-does) |
| **Witness** | The private values that make a statement true. `Witness` | [Statement and witness](tutorial/zero-knowledge.md#statement-and-witness) |
| **Zero knowledge** | The proof reveals nothing about the private inputs. | [Zero knowledge](tutorial/zero-knowledge.md#zero-knowledge) |
