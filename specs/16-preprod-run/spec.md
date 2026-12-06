# Complete and recheck a fixed-key attestation on preprod

Issue: https://github.com/lambdasistemi/cardano-verifiable-encryption/issues/16

Position relative to the Lean model: inside. The work runs, on the preprod network and from a
published download, the behaviour that Lean revision `d2caa8a` (unchanged on `main` at `ffc114c`)
defines in `lean/VerifiableEncryption/Policy.lean` and `lean/VerifiableEncryption/Circuit.lean`:
`honest_encryption_can_be_attested`, `Attested`, `verifier_soundness` and `decrypt_encrypt`. No
definition or theorem of the model changes.

## The reader's story

A first-time user on a Linux machine with no checkout of this repository downloads the tagged
archive, checks its checksum, reads the development-keys notice and follows the walkthrough. The
user makes a key pair for the key holder, prepares the plaintext hash of a small public file before
proving, encrypts and proves it, publishes the key holder's policy once as a reference script (or
checks and reuses the output that already holds it), mints the attestation on preprod, waits until
the verifier reports the mint confirmed, and decrypts the ciphertext. The recovered bytes equal the
original file.

Another reader, holding only the key holder's public key, the ciphertext file and the plaintext
hash, finds the same mint. With one byte of the ciphertext body changed, the reader finds no
matching attestation.

Anyone with a checkout replays the recorded run offline, and anyone with network access rechecks it
against preprod through public Koios, with no wallet and no key.

## What the model says and what the run shows

| Lean | What the recorded run must show |
|---|---|
| `honest_encryption_can_be_attested`, on the supported domain (a message of at most 93 bytes, the bounded byte format) | the walkthrough's message is in that domain; the mint transaction is accepted on preprod and its entries under the policy are exactly the computed name, quantity one |
| `Attested l ct h = name E (digest body) h ∈ l` | the verifier recomputes the digest from the ciphertext body and the name from E, the digest and the plaintext hash, and finds that name minted under the policy id derived from the key holder's public key |
| `verifier_soundness`, under its premise that the proof system is knowledge-sound for a trusted setup | the record names the setup manifest and the development-keys notice; the report states that with development keys the premise does not hold against whoever ran the setup |
| `decrypt_encrypt` | the key holder's decryption of the recorded ciphertext equals the original file, byte for byte |
| `Attested` for a different body | the same lookup with one body byte changed, the field encoding kept valid, finds no match |

### Observability boundary

The model's ledger is the canonical chain's mint history. The run observes preprod through public,
keyless Koios, whose network is checked against its genesis; the verifier's three-block
confirmation convention and ancestry check apply unchanged. Not established by this work: that
Koios tells the truth, anything about preprod after a reset, secrecy of the development keys, or
any mainnet behaviour.

## Requirements

- **walkthrough-without-checkout.** A walkthrough ships in the archive and on the site, from one
  source. It needs no checkout and no `just`. It names preprod, the funding needed (the deposit of
  the reference script, fees, collateral and the token output, from the measured cost report), how
  to obtain test funds, every program it uses beyond the archive, and the development-keys notice.
  It prepares the plaintext hash before proving and gives the ciphertext file itself to the
  verifier and to the key holder.
- **publish-once-or-reuse.** The walkthrough publishes the applied policy at its unspendable output
  once; when an output holding it exists, it checks that output and reuses it.
- **live-runner.** `just run-test-network-release TAG` downloads the archive of TAG with its
  checksum, unpacks it in a clean Linux environment holding the archive, the walkthrough's listed
  programs and network access, and runs the walkthrough's own commands there, not a second copy of
  them. The funded signing key's path comes from outside the repository and the worktree.
- **public-record.** The run writes a record committed under the repository, dated, holding: tag,
  revision, archive checksum, setup manifest, key holder's public key, policy id, reference-script
  output and script size, network, transaction id, inclusion block and confirmation blocks, token
  name, quantity, public inputs, ciphertext, plaintext hash, the ledger evidence read from preprod
  (the transaction bytes and the block answers the confirmation used), transaction size, fee,
  execution units, and each command's result.
- **record-holds-no-secret.** The record holds no signing key, no key holder secret key, no salt
  record and no witness; the payment address may appear. A check fails the record if it contains
  any of those bytes.
- **offline-replay.** `verifiable-encryption check-run` replays a record with no network: it
  recomputes the body digest, the token name and the policy id, checks that the recorded
  transaction bytes hash to the recorded transaction id and carry exactly that mint, re-applies the
  confirmation convention to the recorded block answers, and repeats the positive lookup and the
  changed-body lookup against the recorded answers. `just check-release-run` runs it on the
  committed record in a hosted job.
- **changed-body-no-match.** The negative case changes one body byte while keeping every field
  below the modulus, and gets the not-found result; restored, it gets attested. The pull request
  quotes both outputs under "How to verify".
- **release-carries-the-record.** The archive carries the record; `just check-release` runs the
  unpacked archive's `check-run` against it.
- **live-recheck.** `just recheck-release-run` reads the recorded mint and its confirming blocks from
  keyless preprod Koios, compares the transaction bytes with the record, and repeats the positive and
  changed-body lookups. A missing transaction, an incomplete query or insufficient depth gives an
  unconfirmed result with a non-zero exit, never a pass.
- **reset-handling.** If preprod resets, the dated record stays, the recheck reports its lookup
  unavailable, and live confirmation is claimed again only after a fresh run. The documentation says
  so.
- **documentation.** The README and `docs/index.md` name the release and the confirmed example;
  `docs/project/roadmap.md` records the completed fixed-key workflow with the measured fees;
  `docs/project/premises.md` states the scope of the preprod evidence.

## Not in this work

Mainnet, a production setup ceremony, ongoing funding of a service.
