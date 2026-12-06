# Cardano verifiable encryption

Prove on Cardano that a ciphertext encrypts, to a given public key, the preimage of a hash
someone already knows, without revealing the plaintext.

**Documentation site:** <https://lambdasistemi.github.io/cardano-verifiable-encryption/>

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
flowchart TB
  sender["Sender<br/>holds the data and a random salt"]
  prover["Prover<br/>a program on the sender's machine"]
  policy["Attestation minting policy<br/>on chain, bound to one public key"]
  verifier["Verifier<br/>holds the ciphertext and the hash"]
  holder["Key holder<br/>holds the secret key, can decrypt"]

  sender -- "plaintext,<br/>one-time secret number" --> prover
  prover -- "proof and<br/>four public values" --> policy
  policy -- "mint of one token,<br/>named after ciphertext and hash" --> verifier
  sender -- "ciphertext<br/>and hash" --> verifier
  sender -- "ciphertext" --> holder
```

## What exists today

Two things must not be confused: a result checked in Lean, and a command someone can run to
encrypt, attest, verify or decrypt. Today the first exists. Of the second, the download holds the encryption and
decryption of a file with the reference arithmetic, and the commands that make a key pair, hash a file
under a fresh salt, encrypt it with a proof, check the proof and open it again; nothing attests on a
chain or touches Cardano.

**Checked in Lean** (in `lean/`, no `sorry`, standard axioms only):

| Result | What is proved |
|---|---|
| The guarantee for a fixed key | a mint under the policy of a key means that the holder of that key decrypts the ciphertext to data with the hash |
| The checkpoint rules, the layer of one-time keys that follows the fixed key | who can spend a checkpoint, and that a position is used once |
| Attestation through a checkpoint | a mint found for a checkpoint identity and a position means that the secret derived for them decrypts the ciphertext to data with the hash, also after a refill, a change of owner, a close, a retirement or a burn. This rests on more premises than the fixed key, among them that the key holder committed to keys it can open |
| [Bounded byte format](docs/project/construction.md#encryption) | Lean proves recovery of the salt and all 0–93 bytes through encryption and decryption, including final zeros. It checks the Jubjub point decoder and all three Poseidon frames. |

**Commands:** one program, `verifiable-encryption`, with three commands. `verifiable-encryption example`
runs the small-number example of
[the worked example](docs/project/worked-example.md#run-the-example-from-a-download): the numbers a
key holder recovers, the name of the minted token, and two requests the policy refuses, all
computed with whole numbers in place of real cryptography. `verifiable-encryption example burn` mints
the teaching token, burns it, and presents a burn of nothing and a burn that also mints: it prints the
entries, the policy's verdict and the mint history of each, and the history still holds the minted
name after the burn ([run it from the download](docs/project/worked-example.md#run-the-burn-example-from-the-download)).
`verifiable-encryption reference encrypt`
and `verifiable-encryption reference decrypt` encrypt a file of at most 93 bytes to a recipient's
key and open it again with real arithmetic, final zero bytes included
([run them from the download](docs/project/worked-example.md#encrypt-a-file-and-open-it-with-the-reference-commands)).
`verifiable-encryption keygen`, `prepare-hash`, `encrypt-prove` and `decrypt` make a key pair, hash a file under a
fresh salt, encrypt it with a proof and open it again
([run them from the download](docs/project/construction.md#run-the-whole-flow-from-the-download)).
`verifiable-encryption format` prints the [byte-format specification](docs/project/byte-format.md),
which the archive also holds beside the test vectors. `verifiable-encryption prove-example` proves the
honest example of the test vectors with the fixed-key circuit, and `verifiable-encryption verify-proof`
checks a proof against its public inputs and refuses it when any of the four public values is
replaced ([run them from the download](docs/project/circuit.md#prove-and-verify-from-the-download)).
They use development keys that the archive carries, and every command that loads them says so:
*development keys, test networks only, whoever ran the setup could forge attestations.* `publish-policy` and `mint` write a transaction, unsigned unless a key file is named on a test network, and `verify` reports from the history of the stated network whether the mint stands ([publish, mint and verify](docs/project/construction.md#the-commands-that-publish-and-mint)). The archive carries the pinned `cardano-cli` they call. The release test runs all three on a local network, and one run of [the walkthrough](docs/walkthrough.md) on the preprod test network is recorded ([the record](release-runs/2026-12-06-v0.1.0-pre.7/record.json)): the prerelease `v0.1.0-pre.7` was downloaded, the policy published once, an attestation minted, the verifier reported it confirmed with three blocks after it, and the recovered file equalled the original. `verifiable-encryption check-run` replays that record with no network, and `just recheck-release-run` asks the public service again. The program is
downloaded from the
[releases page](https://github.com/lambdasistemi/cardano-verifiable-encryption/releases) as a
prerelease whose tag looks like `v0.1.0-pre.N`. The prerelease `v0.1.0-pre.1` holds only `example`;
the reference commands, the specification and the test vectors are in the archive of a prerelease
published after they were merged, and the proof commands, the keys and the published example proof
are in the archive of a prerelease published after this circuit was merged. `nix build .#release`
builds that archive from a checkout. The minting policy is built and its cost measured locally, and the release test publishes it, mints under it and verifies the mint on a local network. One attestation has been made on preprod with development keys, and the walkthrough lets a first-time user repeat it from the download; an attestation made with development keys proves nothing against whoever ran the setup.

| Part | State |
|---|---|
| Circuit (Rust with arkworks; Jubjub and Poseidon over the BLS12-381 scalar field) | built: 8,764 constraints, a proof of the example in about 7 seconds; development keys from a public seed ([measured](docs/project/circuit.md#what-the-circuit-costs-measured)) |
| Minting policy (Aiken, Plutus V3, Groth16 check), published once as a reference script | built: the policy and its Groth16 verifier run in complete transactions under the committed preprod cost models; published once as a reference script on preprod and minted under, by the recorded run ([how](docs/project/construction.md#where-the-script-lives)) |
| Checkpoint scripts and the attestation policy for checkpoints | not started |
| Off-chain tools (Rust, built with Nix): encrypt and prove, build the publication and mint transactions, decrypt, verify | released in the download, with development keys and the pinned `cardano-cli` they call: `keygen` makes a key pair, `prepare-hash` hashes a file under a fresh salt, `encrypt-prove` encrypts it with a proof, `verify-proof` checks the proof and `decrypt` recovers the file; `publish-policy` and `mint` write a transaction (unsigned unless a key file is named on a test network) and `verify` reports attested, pending, not found, unavailable or refused from the history of the stated network ([the walkthrough](docs/project/construction.md#run-the-whole-flow-from-the-download), [publish, mint and verify](docs/project/construction.md#the-commands-that-publish-and-mint)); run end to end on a local network by the release test, and once on preprod by the recorded run |
| On-chain cost of the proof check | measured by local evaluation under the protocol parameters of preprod epoch 329: 2,718,466,821 CPU steps and 209,454 memory units for a mint, not submitted to a network ([figures](docs/project/construction.md#what-publishing-and-minting-cost)) |
| The recorded run on preprod | the reference script was published for a deposit of 8,947,560 lovelace and a fee of 248,661; the mint declared 2,718,466,821 CPU steps and 209,454 memory units, had 857 bytes and cost 429,122 lovelace ([the run](docs/project/roadmap.md#the-run-on-preprod)) |

The first milestone runs on the preprod test network, with one fixed key and with development
keys for the proof system. A plaintext carries up to 93 bytes of data. The order of the later
milestones is on [Open questions and roadmap](docs/project/roadmap.md).

## Read further

The site explains the cryptography from scratch and then the design. Its sources are in
[`docs/`](docs/index.md):

- Tutorial, skippable: [fields](docs/tutorial/fields.md),
  [elliptic curves](docs/tutorial/elliptic-curves.md),
  [encryption](docs/tutorial/encryption.md), [hash functions](docs/tutorial/hashes.md),
  [zero-knowledge proofs](docs/tutorial/zero-knowledge.md),
  [Cardano](docs/tutorial/cardano.md).
- [The construction, end to end](docs/project/construction.md): the encryption, the policy, the
  decisions and what they rejected.
- [The circuit, constraint by constraint](docs/project/circuit.md): the four constraints and the
  attack each one stops.
- [Checkpoints: one-time keys for each sender](docs/project/key-checkpoints.md): the layer after
  the fixed key, with the life of a checkpoint, one attestation through it, and the decisions
  the circuit and the scripts depend on.
- [A worked example with small numbers](docs/project/worked-example.md).
- [The Lean model](docs/project/lean-model.md): each theorem in plain words, and how to check it.
- [Premises and limits](docs/project/premises.md): what the model assumes of each primitive, and
  what it does not claim.
- [Open questions and roadmap](docs/project/roadmap.md).

## Build and check

```sh
nix flake check -L          # every check: the Lean proofs (no sorry, axioms allow-listed, the worked example printed), the worked example on the pages compared with what Lean prints, the documentation checks, the workflow census
nix build -L .#docs         # the documentation site, built in strict mode
nix build -L .#checks.x86_64-linux.check-release   # the example, run from its archive in an empty root and compared with what Lean evaluates
```

Inside `nix develop`, `just ci` runs all checks and builds the site, and `just docs-serve` serves
the site locally.

## Licence

Apache-2.0. See [`LICENSE`](LICENSE).
