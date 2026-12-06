# Cardano verifiable encryption

This site is for anyone who has to rely on, build or audit a simple promise: *this ciphertext
really contains the data whose hash you already know*. It explains the promise, the cryptography
behind it from scratch, and the design that makes Cardano enforce it.

The project proves on Cardano that a ciphertext encrypts, to a given public key, the preimage of a
hash the verifier already knows, without revealing the plaintext.

!!! note "The tutorial can be skipped"
    The six tutorial pages teach the background: fields, elliptic curves, encryption, hashes,
    zero-knowledge proofs and Cardano. Every tutorial page says at its top what a reader must
    already know to skip it. Pick a route:

    - **New to all of it:** start at [Numbers that wrap around](tutorial/fields.md) and follow
      the "next" links. The tutorial ends where the design begins.
    - **Know the cryptography, not Cardano:** read
      [Cardano for this project](tutorial/cardano.md), then
      [The construction, end to end](project/construction.md).
    - **Know Cardano, not the cryptography:** read the tutorial from
      [Numbers that wrap around](tutorial/fields.md) to
      [Zero-knowledge proofs](tutorial/zero-knowledge.md), then
      [The construction, end to end](project/construction.md).
    - **Know both:** jump to [The construction, end to end](project/construction.md).

    On every route, read [The circuit, constraint by constraint](project/circuit.md). It is part
    of the design, not of the tutorial: the whole guarantee rests on four constraints, and that
    page says what each one prevents.

## The story

**A sender** holds some private data and the public key of a recipient: an issuer, an auditor, a
regulator. The sender encrypts the data to that key and publishes the hash of the data. Anyone
should be able to check that the ciphertext really carries that data, not garbage and not
something else, and nobody but the recipient should be able to read it.

**The sender submits one transaction.** It mints a single token under the *attestation minting
policy*. The policy verifies a zero-knowledge proof and names the token after the ciphertext and
the hash. When the proof is wrong (another key, another hash, a body that does not match) the
policy refuses the mint and nothing is recorded.

**A verifier** who later holds the ciphertext and the hash recomputes the token's name and finds
it minted under the policy. That mint alone means: whoever holds the secret key decrypts this
ciphertext to data with this hash. The verifier needs neither the secret key nor the plaintext.

**The key holder** decrypts with the secret key whenever it wants to, and gets data with exactly
that hash.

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

The diagram shows who hands what to whom. The plaintext and the sender's one-time secret number
never leave the sender's machine. The chain receives a short proof and four public values. The
ciphertext travels outside the chain, to the verifier and to the key holder. The verifier's
only question to the chain is whether a token with the expected name was ever minted.

## What exists today

Two things must not be confused: a result checked in Lean, and a command someone can run to
encrypt, attest, verify or decrypt. Today the first exists. Of the second, the download holds the encryption and
decryption of a file with the reference arithmetic, and the commands that make a key pair, hash a file
under a fresh salt, encrypt it with a proof, check the proof and open it again; nothing attests on a
chain or touches Cardano.

**Checked in Lean** (in [`lean/`](https://github.com/lambdasistemi/cardano-verifiable-encryption/tree/main/lean),
no `sorry`, standard axioms only; see [The Lean model](project/lean-model.md)):

| Result | What is proved |
|---|---|
| The guarantee for a fixed key | a mint under the policy of a key means that the holder of that key decrypts the ciphertext to data with the hash: [The theorems in plain words](project/lean-model.md#the-theorems-in-plain-words) |
| The checkpoint rules | who can spend a checkpoint, and that a position is used once: [The checkpoint model](project/lean-model.md#the-checkpoint-model) |
| Attestation through a checkpoint | a mint found for a checkpoint identity and a position means that the secret derived for them decrypts the ciphertext to data with the hash, also after a refill, a change of owner, a close, a retirement or a burn. This rests on [more premises](project/premises.md#premises-of-attestation-through-a-checkpoint) than the fixed key, among them that the key holder committed to keys it can open: [Attestation through a checkpoint](project/lean-model.md#attestation-through-a-checkpoint) |
| [Bounded byte format](project/construction.md#encryption) | Lean proves recovery of the salt and all 0–93 bytes through encryption and decryption, including final zeros. It checks the Jubjub point decoder and all three Poseidon frames. |

**Commands:** one program with three commands. `verifiable-encryption example` prints the
small-number example: the numbers a key holder recovers, the name of the minted token, and two
requests the policy refuses. It computes them with whole numbers in place of real cryptography, and
each value equals what Lean evaluates from the toy instance of the model.
`verifiable-encryption example burn` mints the teaching token, burns it, and presents a burn of
nothing and a burn that also mints. For each of the four transactions it prints the entries, the
policy's verdict and the mint history, which still holds the minted name after the burn; each value
equals what Lean evaluates too. See
[Run the burn example from the download](project/worked-example.md#run-the-burn-example-from-the-download).
`verifiable-encryption reference encrypt` and `reference decrypt` encrypt a file of at most 93
bytes to a recipient's key with real arithmetic and open it again, final zero bytes included: see
[Encrypt a file and open it with the reference commands](project/worked-example.md#encrypt-a-file-and-open-it-with-the-reference-commands).
`verifiable-encryption keygen`, `prepare-hash`, `encrypt-prove` and `decrypt` make a key pair, hash a file under a
fresh salt, encrypt it with a proof and open it again
([run them from the download](project/construction.md#run-the-whole-flow-from-the-download)).
`verifiable-encryption format` prints the [byte-format specification](project/byte-format.md).
The archive also holds that specification and the test vectors. A reader on x86-64 Linux downloads
the archive from the [releases page](https://github.com/lambdasistemi/cardano-verifiable-encryption/releases)
(a prerelease whose tag looks like `v0.1.0-pre.N`), checks it against its checksum file and runs it
without Lean, Rust or Nix. The prerelease `v0.1.0-pre.1` holds only `example`; the reference
commands, the specification and the test vectors are in the archive of a prerelease published
after they were merged, and `nix build .#release` builds that archive from a checkout. See
[Run the example from a download](project/worked-example.md#run-the-example-from-a-download).
`verifiable-encryption prove-example` and `verifiable-encryption verify-proof` make and check a
proof of the fixed-key circuit with the development keys of the archive
([run them from the download](project/circuit.md#prove-and-verify-from-the-download)); they are in
the archive of a prerelease published after this circuit was merged, and each says *development keys,
test networks only, whoever ran the setup could forge attestations*. `publish-policy` and `mint` write a transaction, unsigned unless a key file is named on a test network, and `verify` reports from the history of the stated network whether the mint stands ([publish, mint and verify](project/construction.md#the-commands-that-publish-and-mint)). The archive carries the pinned `cardano-cli` they call. Nothing in the small-number example is secure; the keys of the test vectors are published. The release test runs the three commands on a local network, publishing the policy, minting under it and verifying the mint. One run of [the walkthrough](walkthrough.md) on the preprod test network is recorded: the prerelease `v0.1.0-pre.7` was downloaded, the policy published once, an attestation minted, the verifier reported it confirmed with three blocks after it, and the recovered file equalled the original. `verifiable-encryption check-run` replays the record with no network, and `just recheck-release-run` asks the public service again. The keys are development keys, so the attestation proves nothing against whoever ran the setup.

| Part | State |
|---|---|
| Circuit (Rust with arkworks; Jubjub and Poseidon over the BLS12-381 scalar field) | built: 8,764 constraints, a proof of the example in about 7 seconds; development keys from a public seed ([measured](project/circuit.md#what-the-circuit-costs-measured)) |
| Minting policy (Aiken, Plutus V3, Groth16 check), published once as a reference script | built: the policy and its Groth16 verifier run in complete transactions under the committed preprod cost models; published once as a reference script on preprod and minted under, by the recorded run ([how](project/construction.md#where-the-script-lives)) |
| Checkpoint scripts and the attestation policy for checkpoints | not started |
| Off-chain tools (Rust, built with Nix): encrypt and prove, build the publication and mint transactions, decrypt, verify | released in the download, with development keys and the pinned `cardano-cli` they call: `keygen` makes a key pair, `prepare-hash` hashes a file under a fresh salt, `encrypt-prove` encrypts it with a proof, `verify-proof` checks the proof and `decrypt` recovers the file; `publish-policy` and `mint` write a transaction (unsigned unless a key file is named on a test network) and `verify` reports attested, pending, not found, unavailable or refused from the history of the stated network ([the walkthrough](project/construction.md#run-the-whole-flow-from-the-download), [publish, mint and verify](project/construction.md#the-commands-that-publish-and-mint)); run end to end on a local network by the release test, and once on preprod by the recorded run |
| On-chain cost of the proof check | measured by local evaluation under the protocol parameters of preprod epoch 329: 2,718,466,821 CPU steps and 209,454 memory units for a mint, not submitted to a network ([figures](project/construction.md#what-publishing-and-minting-cost)) |
| The recorded run on preprod | the reference script was published for a deposit of 8,947,560 lovelace and a fee of 248,661; the mint declared 2,718,466,821 CPU steps and 209,454 memory units, had 857 bytes and cost 429,122 lovelace ([the run](project/roadmap.md#the-run-on-preprod)) |

Three things are fixed in the first version:

- **One key per policy.** This is the guarantee the first version gives, and it stands on its
  own. One-time keys, committed for each sender in a checkpoint that the sender spends at every
  attestation, are the next layer. Its rules and its guarantee are decided and proved in Lean,
  its scripts, bytes and tree of keys are designed on
  [Checkpoints: one-time keys for each sender](project/key-checkpoints.md), and nothing of it is
  built.
- **Up to 93 bytes of data per plaintext.** Larger content is a later layer too.
- **The preprod test network, with development keys.** The keys of the proof system come from a
  setup run on a single machine from a published seed, so whoever ran it could forge attestations. They
  are for test networks only, and packaging puts them into test prereleases and no other release.
  The setup ceremony comes before the first release for the main network.

[Open questions and roadmap](project/roadmap.md) gives the order of the milestones.

## What each page gives

| Page | Read it to |
|---|---|
| [Numbers that wrap around](tutorial/fields.md) | understand the numbers every value in the system is made of |
| [Elliptic curves](tutorial/elliptic-curves.md) | understand keys: a secret number and a public point |
| [Encrypting to a public key](tutorial/encryption.md) | see how two parties who never met share a secret, and how it masks data |
| [Hash functions](tutorial/hashes.md) | know what a public hash commits to, and why two different hashes are used |
| [Zero-knowledge proofs](tutorial/zero-knowledge.md) | understand what a proof guarantees, what it does not, and what the trusted setup is |
| [Cardano for this project](tutorial/cardano.md) | understand tokens, minting policies and what a script can check |
| [The construction, end to end](project/construction.md) | follow the design and the decisions it took |
| [The circuit, constraint by constraint](project/circuit.md) | see the four constraints and the attack each one stops |
| [Checkpoints: one-time keys for each sender](project/key-checkpoints.md) | follow the layer after the fixed key: the life of a checkpoint, one attestation through it, and the decisions the circuit and the scripts depend on |
| [A worked example with small numbers](project/worked-example.md) | run the whole thing by hand, including a forgery that fails and two attestations of one sender through a checkpoint, or download and run the first part |
| [The Lean model](project/lean-model.md) | check the claims against machine-checked proofs |
| [Premises and limits](project/premises.md) | know what is assumed and what is not claimed |
| [Open questions and roadmap](project/roadmap.md) | see what is undecided and what comes next |
| [Glossary](glossary.md) | look up a term |

## Build and check

```sh
nix flake check -L          # every check: the Lean proofs (no sorry, axioms allow-listed, the worked example printed), the worked example on the pages compared with what Lean prints, the documentation checks, the workflow census
nix build -L .#docs         # the documentation site, built in strict mode
nix build -L .#checks.x86_64-linux.check-vectors   # the reference arithmetic against published answers, and the committed test vectors regenerated byte for byte
nix build -L .#checks.x86_64-linux.check-release   # the example, run from its archive in an empty root and compared with what Lean evaluates
```

Inside `nix develop`, `just ci` runs all checks and builds the site, `just check-vectors` runs the
check of the test vectors alone, and `just check-release` runs the release check alone, which also
encrypts a file twice from the archive, opens both ciphertexts and compares each with the file. After a prerelease is published, `just check-published v0.1.0-pre.N`
downloads it, checks it against its checksum file, builds the same revision, compares the two
archives byte for byte and builds that revision's release check, which runs the example in an
empty root. Every run in an empty root happens inside a Nix build, so no command needs user
namespaces on the machine that starts it; `nix run .#check-release` shows what the built release
check printed.
