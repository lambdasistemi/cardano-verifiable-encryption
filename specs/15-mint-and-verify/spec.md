# Mint with a reference script and verify the mint from chain history

Issue: https://github.com/lambdasistemi/cardano-verifiable-encryption/issues/15

Position relative to the Lean model: inside. The work implements, at Lean revision `b3b1bbd`
(unchanged on `main` at `6281d60`), `MintRequest.statement`, `MintRequest.name`, `policy` and
`Attested` of `lean/VerifiableEncryption/Policy.lean`, whose meaning `verifier_soundness` states,
with `burn_keeps_the_ledger` for the record that survives a burn. No definition or theorem of the
model changes.

## The reader's story

A sender with a funded wallet on a test network publishes the key holder's policy once, as a
reference script in an output nobody can spend. For each attestation the sender runs
`encrypt-prove`, then `mint`, which builds a transaction that names the published output, shows
what it will mint and writes it unsigned. The sender reviews it, signs it and submits it.

A verifier holds the key holder's public key, a ciphertext and a plaintext hash. `verify` derives
the policy id and the token name, searches the chain's history for the mint, and answers one of:
attested for key, with the transaction and its inclusion block; pending, when the mint has fewer
than three blocks after it; not found, when a complete search finds no such mint; unavailable,
when the history source fails or answers incompletely. A spent output or a burned token does not
remove the mint from the history, so the answer stays attested.

## What the model says and what it leaves to the implementation

| Lean | Implementation obligation |
|---|---|
| `MintRequest.statement key r = ⟨key, E, digest, h⟩` | the redeemer of a mint carries the proof made by `encrypt-prove` for that statement, with the key of the applied policy |
| `MintRequest.name r = name E digest h` | the token name is Blake2b-256 of the encoded E, digest and hash, equal to the shared vectors' name bytes |
| `policy key (.attest r) entries` accepts only `[(name, 1)]` | the mint transaction's entries under the policy are exactly that one token, quantity one; the node accepts it under the released policy |
| `policy key .burn entries`, `burn_keeps_the_ledger` | a later pure burn is accepted and the verifier still finds the mint |
| `Attested l ct h = name E (digest body) h ∈ l` | the verifier recomputes the digest from the supplied body and the name from E, that digest and the independently supplied hash, then looks for a mint of that name under the policy id derived from the key |
| `Ledger` is every name ever minted, with no notion of time | left to the implementation: which chain is canonical, when a mint counts as confirmed, and what happens when the history source cannot answer. These are the observability boundary below |

### Observability boundary

The model's ledger is the canonical chain's mint history. The verifier observes it through a
history source and relies on that source to report the canonical chain truthfully; this premise
goes into `docs/project/premises.md`. The verifier reports the source, network, inclusion block and
tip it used. Not established by this work: that a public source tells the truth, and anything about
a chain the source has not shown.

### Confirmation convention

A mint is **confirmed** when three blocks follow its inclusion block on the same chain: the blocks
at the inclusion height plus one, two and three each name the block before them as parent, starting
from the inclusion block, and the inclusion block read again by its hash is still at its height.
With fewer linked successors it is **pending**; a missing, inconsistent or forked read gives pending,
and a failed query gives unavailable. The reported tip is information for the reader, not part of the
decision. The check reads a fixed number of blocks however deep the mint is. The convention is the
same on the local network and on preprod, published with the verifier, and printed by it. A mint
whose block left the chain is not reported.

Rejected: walking back from the tip to the inclusion block. A mint buried deep would need as many
reads as blocks above it.

Rejected: reporting inclusion and depth and letting the reader decide. A release check needs a
yes-or-no answer that two runs on the same chain give alike.

## The commands

The argument shape of each command is the implementer's choice, written in
`docs/project/construction.md` and used verbatim by the release test.

- `publish-policy`: validates the key holder's public key, applies the released policy to it,
  derives the policy id locally, and builds the publication transaction whose output holds the
  applied policy as its reference script, locked by the always-refusing script.
- `mint`: validates the key, derives the policy id (an optional caller-supplied id must match),
  checks the reference output on the stated network (it exists, and the hash of the script it
  holds is the policy id), and builds the singleton mint with redeemer, evaluated execution units,
  collateral, fee, change and the token output. It prints the key, policy id, reference output,
  network, token name and quantity before writing the transaction.
- `verify`: validates the key, derives the policy id (an optional caller-supplied id must match),
  computes the name, queries the history source, inspects the found transaction and prints one
  result. An optional transaction id narrows the search.

## Requirements

- **pallas-builds-uplc-evaluates.** Transactions are built with Pallas inside Rust and execution
  units computed with Aiken's `uplc`. If the pinned Pallas cannot build a Plutus V3 mint, the
  failing capability check is recorded in the repository and a pinned `cardano-cli`, called from
  the Rust command and packaged in the download, builds instead. The chosen path runs in the live
  test.
- **node-accepts-evaluated-mint.** The submitted mint's execution units are the ones the evaluator
  computed, and the local node accepts the transaction under the released policy with a proof made
  by `encrypt-prove`.
- **unsigned-by-default.** `publish-policy` and `mint` write unsigned transactions by default.
  Signing with a local key file is accepted only for a test network; asked on mainnet it is refused
  and nothing is written.
- **reference-output-checked.** `mint` refuses a reference output that is absent, on another
  network, or holds a script whose hash is not the policy id, before writing anything.
- **verify-results-distinct.** `verify` prints exactly one of: attested for key (exit 0), pending,
  not found, unavailable, or a refusal of its inputs. Each non-attested result has its own non-zero
  exit status and its own first word. The attested and pending results name the transaction, the
  inclusion block, the count of blocks after it, the tip, the source and the network.
- **inspect-found-mint.** Before reporting attested or pending, `verify` checks the found
  transaction's mint under the policy: exactly the computed name, quantity one.
- **refusals.** A malformed or invalid public key, or a caller-supplied policy id that differs from
  the derived one, is refused before any query. A different key, a changed body or an incorrect
  plaintext hash yields not found against a chain that holds the original mint.
- **name-bytes-match-vectors.** The name the commands compute equals the shared vectors' name for
  the vectors' inputs.
- **complete-versus-failed-search.** A search that completed and matched nothing is not found; a
  failed, truncated or malformed answer, or a source that cannot be reached, is unavailable.
- **rollback-aware-lookup.** The local history index follows the node from genesis and applies
  roll-backward events, so mints in blocks that left the chain disappear from it.
- **chain-read-from-the-stated-network.** `publish-policy`, `mint` and `verify` read chain data
  from a source of the stated network, never from files the caller made: on the local network the
  node, through the pinned `cardano-cli` with the network's magic; on preprod public, keyless
  Koios, whose network is checked against its genesis before any other answer is used. A source of
  another network is refused and nothing is written.
- **koios-mapping.** The Koios response mapping (mint history, funding, protocol parameters, the
  reference output, the tip) is tested against pinned Koios response examples recorded from the
  real service, each with its URL and date.
- **forgery-warning.** Every attested result carries the development-keys warning: whoever ran the
  setup could forge attestations, even for a confirmed mint.
- **download-carries-its-tools.** Every command or pinned dependency the documented flow needs is in
  the download.

## The live test, `just check-mint-tools`

Starts a fresh local Cardano network in its own short temporary directory, with block production
under the test's control, and a history index that follows it from genesis. With the commands from
the unpacked release archive it reads funding and protocol parameters, publishes the policy, builds,
signs and submits a mint, and waits for confirmation. In separate confirmed transactions it spends
the token output and burns the token. It requires, in order:

1. pending, observed at exactly two blocks after the inclusion block;
2. attested for key, observed at exactly three, naming the actual inclusion block;
3. not found for the original ciphertext with one changed byte in its body;
4. attested for key again after the spend and after the burn;
5. after a rollback that removes the inclusion block, the mint is no longer reported;
6. unavailable after the history source is stopped.

Before the rollback it also checks that the original token output was spent and that the token's
supply returned to zero. No chain read is satisfied by a canned response. The test runs in a hosted job outside the
Nix sandbox, and `just check-release` runs it as its live leg.

## Documentation

The tools row in `README.md` and `docs/index.md`; mint and lookup instructions in
`docs/project/construction.md`; the chain-source premise in `docs/project/premises.md`; the history
and fee examples in `docs/tutorial/cardano.md`. The local-network result is described separately
from the later public preprod run, which this ticket does not make.

## Not in this ticket

A public preprod mint record. A ciphertext hosting service.
