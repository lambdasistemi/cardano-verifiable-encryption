# The construction, end to end

This page is for whoever implements the circuit, the policy or the off-chain tools, and for
whoever audits them. It states what each part does and must enforce, which decisions were taken
and what they rejected, and the Lean theorem that pins each claim.

Each section names the background it relies on and links to the tutorial page that explains it.

## The story this design serves

A sender proves that a ciphertext encrypts, to the policy's public key, a plaintext whose hash the
verifier already knows. The proof is checked once, on chain, when the attestation token is minted.
From then on the mint is the evidence: a verifier holding the ciphertext and the hash needs only
to find the token's name among the policy's mints.

Three parties take part, and the chain stands between them:

| Party | Holds | Does | Never learns |
|---|---|---|---|
| **Sender** | the data, a salt, a one-time scalar `e` | encrypts, proves, submits one minting transaction | the secret key |
| **Verifier** | the ciphertext and the hash `h` | recomputes the token's name and looks for its mint | the plaintext, the secret key |
| **Key holder** | the secret key `sk` | decrypts, whenever it wants | the ephemeral scalar `e` |

## The whole exchange

```mermaid
sequenceDiagram
  participant S as Sender
  participant P as Attestation policy
  participant V as Verifier
  participant K as Key holder
  S->>S: pick e, compute E = e·G<br/>and the pads from e·pk
  S->>S: body = plaintext + pads
  S->>S: digest = Poseidon(2, b1, b2, b3, b4, b5)<br/>h = Poseidon(3, length, salt, d1, d2, d3)
  S->>P: mint one token<br/>redeemer: E, digest, h, proof
  P->>P: verify the proof for<br/>(policy key, E, digest, h)
  P-->>S: token named<br/>Blake2b(E ‖ digest ‖ h)
  S->>V: ciphertext (E, body) and h
  V->>V: recompute the name,<br/>find it minted under the policy
  S->>K: ciphertext (E, body)
  K->>K: sk·E = e·pk,<br/>remove the pads, hash is h
```

The sections below take the steps in order.

## Encryption

*Background: [Encrypting to a public key](../tutorial/encryption.md).*

A plaintext is a list of five elements of the BLS12-381 scalar field,
`[salt, byte length, d1, d2, d3]`:

| Element | Content |
|---|---|
| salt | a random field element |
| byte length | the number of bytes of data, at most 93 |
| `d1`, `d2`, `d3` | the data, up to 31 bytes in each element |

The sender appends zeros on the right to reach 93 bytes, splits the result into three
31-byte slots and reads each slot as an unsigned big-endian integer. All five fields enter
`encrypt`, including the length. The plaintext hash takes the byte length **first**, then
the salt and the three complete slots. The three Poseidon uses have distinct
[frames and parameters](../tutorial/hashes.md#poseidon-inputs-and-parameters).

With salt 7, these messages give the following plaintext fields. Hexadecimal pairs are bytes.

| Sender's bytes | Five fields before masking |
|---|---|
| empty | `[7, 0, 0, 0, 0]` |
| `00` | `[7, 1, 0, 0, 0]` |
| `41` | `[7, 1, 65 × 256³⁰, 0, 0]` |
| `41 00` | `[7, 2, 65 × 256³⁰, 0, 0]` |
| 31 copies of `ff`, followed by `42` | `[7, 32, 2²⁴⁸ − 1, 66 × 256³⁰, 0]` |

A 32-byte key leaves 61 bytes for a label. The sender refuses a 94th byte. After unmasking,
the key holder requires exactly five fields, a canonical salt, length 0 through 93 and each
slot below `2^248`. The holder expands every slot to exactly 31 bytes and checks that every
byte past the length is zero. Only then does it return the salt and the indicated prefix.
For example, length 1 with first slot `65 × 256³⁰ + 1` is refused because the last byte
of that slot is hidden beyond the declared length.

The sender picks an ephemeral scalar `e`, never `0`, publishes the ephemeral point `E = e·G` on
Jubjub, and masks element `i` by adding the pad `Poseidon(1, y(e·pk), y(E), i)` to it. The key
holder computes `sk·E = e·pk` and subtracts the same pads (`decrypt_encrypt`). Why `e` is never
`0` is explained with [the first constraint group](circuit.md#first-group-the-ephemeral-point-is-eg).

```mermaid
flowchart TB
  plaintext["Plaintext<br/>salt, byte length,<br/>three data elements"]
  scalar["Ephemeral scalar e"]
  key["Public key pk"]
  ephemeral["Ephemeral point<br/>E = e·G"]
  pads["Pads<br/>Poseidon(1, y(e·pk), y(E), i)"]
  body["Body<br/>plaintext + pads"]
  digest["Body digest<br/>Poseidon(2, b1, b2, b3, b4, b5)"]
  hash["Plaintext hash h<br/>Poseidon(3, length, salt, d1, d2, d3)"]

  scalar -- "times the generator" --> ephemeral
  scalar -- "times the key" --> pads
  key -- "times e" --> pads
  ephemeral -- "its y coordinate" --> pads
  plaintext -- "plus" --> body
  pads -- "plus" --> body
  body -- "hashed" --> digest
  plaintext -- "hashed" --> hash
```

The ciphertext is the pair `(E, body)`. Of everything in this picture, four values become public
inputs of the proof: the key, `E`, the body digest and `h`.

## The circuit's relation

*Background: [Zero-knowledge proofs](../tutorial/zero-knowledge.md), in particular
[statement and witness](../tutorial/zero-knowledge.md#statement-and-witness) and
[a missing constraint is a hole](../tutorial/zero-knowledge.md#a-missing-constraint-is-a-hole).*

Public: the key, the ephemeral point, the body's digest, the plaintext hash. Private: the scalar
`e` and the plaintext. The circuit holds four constraint groups (`Circuit` in
`lean/VerifiableEncryption/Circuit.lean`):

| Constraint | Without it (`Toy.lean` exhibits each case) |
|---|---|
| The ephemeral point is `e·G` | the pads can come from a secret unrelated to the published point, and the key holder decrypts to something else |
| The body is the plaintext masked with the pads of `e·pk` | the body can be anything |
| The body's digest is the public digest | the proof says nothing about the ciphertext the verifier holds |
| The plaintext's hash is the public hash | the attested hash is unrelated to the plaintext |

The main property (`key_holder_recovers_preimage`): when the key belongs to `sk`, any ciphertext
carrying the statement's ephemeral point and a body with the statement's digest decrypts under
`sk` to the witness's plaintext, whose hash is the statement's.

[The circuit, constraint by constraint](circuit.md) walks through each group: what it computes,
what kind of cost it has, and the attack that works without it.

## The minting policy

*Background: [Minting policies](../tutorial/cardano.md#minting-policies) and
[the verifier supplies the public inputs](../tutorial/zero-knowledge.md#public-and-private-inputs).*

The policy is parameterised by the key. Cardano runs it on every transaction that mints or burns
under its policy id, and hands it that transaction's entries for the policy: token names with
signed quantities. The policy accepts exactly two kinds of transaction (`policy` in
`lean/VerifiableEncryption/Policy.lean`):

| Kind | Redeemer | What the policy requires |
|---|---|---|
| **Attestation** | the ephemeral point, the digest, the hash and the proof | the proof verifies for the policy's key, and the policy's entries are exactly one token, quantity +1, named after the ephemeral point, the digest and the hash |
| **Pure burn** | the word "burn", nothing else | the policy's entries are not empty and every quantity is negative |

Nothing else is accepted.

```mermaid
stateDiagram-v2
  direction LR
  [*] --> Requested: transaction mints or burns under the policy
  Requested --> Attested: valid attestation
  Requested --> Burned: pure burn
  Requested --> Refused: anything else
  Attested --> [*]: the mint event stays in the chain's history
  Burned --> [*]: the history is unchanged
  Refused --> [*]: nothing happens
```

### An attestation

The policy checks three things, and each closes a door:

| Check | What it prevents |
|---|---|
| The proof verifies, with the **policy's own key** as a public input | an attestation made for another key: the sender does not get to say which key the proof is about |
| The token's name is `Blake2b-256(E ‖ digest ‖ h)` for the `E`, digest and `h` the proof was checked against | a name that speaks about a different ciphertext or hash than the one proved |
| The policy's entries in the transaction are exactly that one token, with quantity +1 | further tokens, with names no proof was checked for, minted in the same transaction (`Toy.two_tokens_are_refused`); a burn slipped in next to the mint |

### A burn

Whoever holds a token may burn it, alone or with other tokens of the policy. A pure burn needs no
proof, because it creates nothing: the policy checks only that every one of its entries in the
transaction is negative.

A burn records nothing and removes no mint event. The evidence is the mint in the chain's
history, and it survives every later burn (`burn_keeps_the_ledger`,
`Toy.burn_after_mint_keeps_the_attestation`).

A burn mixed with any mint is refused (`Toy.burn_with_a_mint_is_refused`). Without that rule a
transaction could burn one token and mint, next to it, a token with a name of its own choosing,
with no proof checked.

### What the policy leaves to the proof

The policy reads the two words of the ephemeral point `E` and refuses a word that is not a
canonical 32-byte number below the field modulus. It does not check that `E` lies on the curve or
in the prime-order subgroup. The circuit constrains `E` to be the sender's scalar times the
generator, so a proof that verifies for a point is a proof that the point is in the subgroup, and
the check on chain would add nothing the proof does not already give. The recipient's key is a
different case: nothing proves it, so `verifiable-encryption policy-id` refuses a key that is not a
canonical, on-curve, non-identity point of the subgroup before it applies the key to the policy.

| Decision | Chosen | Rejected, and why |
|---|---|---|
| Membership of the ephemeral point `E` | left to the proof, which constrains `E = e·G` | a check of the curve equation and of the subgroup in the policy: Jubjub arithmetic written in a script that has only field builtins, with a cost in steps on every mint and no case the proof lets through |
| Membership of the recipient's key | checked once, when the key is installed | trusting the key the policy is given: no proof speaks about it, and an identity or small-order key would make every attestation vacuous |

### Where the script lives

*For the sender who pays for a mint, and for the verifier who looks for one.* A script that is
carried in every minting transaction makes each of them as large as the script and charges for
it. The recipient's policy is therefore published once, as a
[reference script](../tutorial/cardano.md#datums-and-reference-inputs), in an output that nobody
can spend, and a mint names that output as a reference input instead of carrying the script.

```mermaid
flowchart LR
  funding["Synthetic funding<br/>of the publisher"] -->|"pays the deposit and the fee"| publication["Publication transaction"]
  publication -->|"output holds the applied policy as its reference script"| locked["Output locked by<br/>the always-refusing script"]
  locked -.->|"named as a reference input"| mint["Mint transaction<br/>carries no script"]
  mint -->|"one token, quantity one,<br/>named after the statement"| token["Attestation token"]
  spend["Any transaction that<br/>tries to spend the output"] -->|"the locking script refuses"| locked
```

The rules, each with the way it is checked:

| Rule | Why | Checked by |
|---|---|---|
| The output is locked by a script that refuses every spend (`onchain/validators/always_refusing.ak`) | whoever could spend the output could take the script away, and every mint that names the output as a reference input would stop working | the cost report evaluates a spend of the published output in a complete transaction and requires the refusal; a locking script that accepts makes the report fail |
| The script in the output is the packaged applied policy, byte for byte | the figures measure the policy that is released, not a variant | the report is built from the compiled policy, the example key and the verification key, and refuses to proceed unless the result equals `example/applied-policy.txt`; `just check-release` finds the same bytes in the publication transaction and none in the mint |
| The deposit is the least ada the ledger allows for that output | an output below the minimum is refused by the ledger | the report computes `(160 + bytes of the output) × ada per byte` from the committed parameters and an independent test recomputes it |
| The fee is the least for the transaction, and the deposit is a separate amount | the fee is spent, the deposit stays in the output | the fee is the size charge, the price of the execution units the evaluation reports and the price of the reference script, from the committed parameters |
| A mint names the output as a reference input, carries no script, and writes the units its own evaluation reports | the mint is measured in the form in which it is sent | the report evaluates the signed mint and fails unless the units written in its redeemer are the units the evaluation reports |
| Every size and every execution figure is within its limit | a figure above a limit is a transaction that cannot be sent | the build of the report fails and names the limit; a build under a transaction size limit of 1,000 bytes is shown failing |

### The commands that publish and mint

*For the key holder who publishes the policy once, and for the sender who mints under it.* The
program has two commands for the two transactions, and a third, `verify`, that reads the history. Neither of the first two signs unless it is told to. Each of the first two asks a
node of the stated network for what it needs, through the pinned `cardano-cli`, and the sender
submits what the command writes.

```mermaid
sequenceDiagram
  participant S as Sender
  participant P as verifiable-encryption
  participant C as cardano-cli
  participant N as Node of the stated network
  S->>P: publish-policy or mint, naming the network and the node's socket
  P->>C: query the outputs and the protocol parameters, with the network's magic
  C->>N: connect with that magic
  N-->>C: the outputs and the parameters, or a refusal of the magic
  C-->>P: the answer
  P-->>S: a transaction file, unsigned unless a key file is named on a test network
  S->>C: transaction submit
  C->>N: the signed transaction
  N-->>S: accepted, or refused with its reason
```

| Command | What it does | Arguments |
|---|---|---|
| `publish-policy` | applies the policy to the key, and builds the transaction whose output holds it as a reference script, locked by the script that refuses every spend | `--network` (`local`, `preprod` or `mainnet`), `--recipient-key` file, one source of the chain (`--node-socket` with optional `--cardano-cli`, or `--koios-url`), `--funding` as `transaction-id#index`, optional `--signing-key` file, and the file the transaction is written to |
| `mint` | checks the output that holds the policy, then builds the mint of one token named after the statement, with the proof `encrypt-prove` made | `--network`, `--recipient-key`, `--public-inputs` and `--proof` (the two files `encrypt-prove` wrote), `--reference-output` as `transaction-id#index`, one source of the chain (`--node-socket` with optional `--cardano-cli`, or `--koios-url`), `--funding`, optional `--collateral` (the funding output when absent), optional `--policy-id`, optional `--signing-key`, and the file the transaction is written to |
| `verify` | derives the policy id from the key and the token name from the ciphertext and the plaintext hash, asks the history of the stated network and prints one result: `attested`, `pending`, `not found`, `unavailable` or `refused` | `--network`, `--recipient-key`, `--ciphertext` and `--plaintext-hash` (the files `encrypt-prove` and `prepare-hash` wrote), one history source (`--history-socket` of the index that follows a node, or `--koios-url`), optional `--policy-id`, optional `--transaction` to narrow the search |

The commands need a source of the stated network: a node, reached over its socket by the pinned
`cardano-cli`. The download carries that program, version 10.15.1.0 from the cardano-node 10.7.0 flake, as
`tools/cardano-cli` beside the commands, with the libraries it needs, so it runs in a directory that holds
nothing else. The commands find it there without a flag and never look for one on the search path; an archive
unpacked without its `tools` directory is refused, and the refusal names the file it expected. `--cardano-cli`
names another program in its place. The connection names the magic of the stated network (42 for
the local network of the live test, 1 for preprod, 764824073 for mainnet) and a node of another magic
refuses it, so a reference output, a funding output or a parameter never comes from a network other than
the one stated, and a file the caller made, which carries no network, is not read. On preprod a public Koios
service can be the source instead: `--koios-url` names it, no key is sent, and its genesis is read first. A
service whose genesis names another network is refused before anything else it says is used.

`verify` ends with one of five results, each with its own first word and exit status:

| Result | First word | Status | When |
|---|---|---|---|
| attested | `attested` | 0 | a mint of the token stands with at least three blocks after its block |
| refused | `refused` | 1 | an input is not valid, or the source is of another network than the one stated |
| pending | `pending` | 2 | a mint stands with fewer than three blocks after its block |
| not found | `not` | 3 | a search that completed matched no mint of the token |
| unavailable | `unavailable` | 4 | the source did not give a complete answer |

An attested or pending result names the transaction, the inclusion block, the blocks after it, the tip, the
source and the network, and says that the development keys could let whoever ran the setup forge attestations,
even for a confirmed mint. A spent output or a burned token does not remove a mint from the history, so the
result stays attested. A transaction counts only when everything it mints under the policy is the token once.

From a Koios service the verifier does not trust the tip. It follows the block that holds the mint and the three blocks that
follow it, each naming the one before it as its parent at the next height, and reads the block that holds the mint again at
the end. When all four link the mint is attested, and the count of blocks after it is three, the number the verifier followed;
a block that does not link or is not known yet leaves the mint pending; a block that holds the mint and is no longer known,
and an answer that is cut, an error, or a page that is not whole, are unavailable and never an absence.

What each command refuses, before it writes anything:

- A key that is not a point of the prime-order subgroup.
- A signing key on mainnet. A transaction for mainnet is written unsigned, to be signed elsewhere.
- A node that is not of the stated network, or that does not answer.
- A funding or collateral output that is missing, on the other kind of network, or holds more than lovelace.
- For `mint`: a reference output that is missing, is on the other kind of network, holds no script, or holds
  a script whose hash is not the policy id of the key; a `--policy-id` that is not that policy id; public
  inputs that name another key; and a proof the policy refuses when it is run.

`mint` prints the key, the policy id, the reference output, the network, the token name and the quantity
before it loads a signing key and before it writes the file. The fee is the least one for the transaction
with its signature, and the execution units written in the redeemer are the units Aiken's `uplc` computes
for those exact bytes. A complete walk through the flow, with the commands run from the download, comes
with the documentation of the release.

### The steps, from a key to a verified mint

*For the person who follows the whole flow once, with the exact words.* The key holder makes the key and
publishes the policy once. For each attestation the sender makes the ciphertext and its proof, writes
the mint, signs it and submits it. A verifier then asks the history. Every file name below is a file in
the working directory; `NODE` is the socket of a node, `INDEX` the socket of the history index that
follows that node, `TOOL` is `tools/cardano-cli` of the unpacked archive, and the network is `local`,
`preprod` or `mainnet`.

```mermaid
sequenceDiagram
  participant K as Key holder
  participant S as Sender
  participant N as Node
  participant V as Verifier
  K->>K: keygen, then policy-id
  S->>N: publish-policy, sign, submit (once)
  S->>S: prepare-hash, encrypt-prove
  S->>N: mint, sign, submit
  N-->>N: three more blocks follow the block of the mint
  V->>N: verify, through the history of the network
  N-->>V: attested, or pending until the three blocks link
```

1. The key holder makes the key pair and prints the policy id:
   `verifiable-encryption keygen secret.key public.key`, then
   `verifiable-encryption policy-id public.key applied-policy`.
2. The key holder publishes the policy once:
   `verifiable-encryption publish-policy --network local --recipient-key public.key --node-socket NODE --funding TRANSACTION-ID#INDEX publication.tx`.
   The file holds an unsigned transaction and the command prints its identifier, its fee and the deposit.
3. The funds' owner signs it, with the archive's own tool:
   `TOOL conway transaction sign --tx-file publication.tx --signing-key-file funds.skey --out-file publication-signed.tx`,
   and submits it:
   `TOOL conway transaction submit --tx-file publication-signed.tx --testnet-magic 42 --socket-path NODE`.
   On a test network the command can sign itself with `--signing-key funds.skey` when the file belongs to
   the funding address; on mainnet it refuses the flag and writes nothing, so the signing happens elsewhere.
4. The publication has two outputs: the first, `PUBLICATION-ID#0`, holds the policy; the second,
   `PUBLICATION-ID#1`, is the change, and the mint is funded from it. Before minting, the sender waits until the
   publication is in a block, that is until
   `TOOL query utxo --tx-in PUBLICATION-ID#0 --testnet-magic 42 --socket-path NODE` lists the output. The sender hashes
   the file and encrypts it with the proof:
   `verifiable-encryption prepare-hash message record hash`, then
   `verifiable-encryption encrypt-prove public.key message record hash ciphertext proof public-inputs`.
5. The sender writes the mint:
   `verifiable-encryption mint --network local --recipient-key public.key --public-inputs public-inputs --proof proof --reference-output PUBLICATION-ID#0 --node-socket NODE --funding PUBLICATION-ID#1 mint.tx`.
   The funding is another output than the one that holds the policy.
   It prints the key, the policy id, the reference output, the network, the token name and the quantity
   before it writes the file, and refuses before writing when the published output is not the policy of
   the key. The sender reviews that summary, signs the file as in step 3 and submits it.
6. Anyone holding the key, the ciphertext and the plaintext hash asks:
   `verifiable-encryption verify --network local --recipient-key public.key --ciphertext ciphertext --plaintext-hash hash --history-socket INDEX`.
   On preprod `--koios-url` of a public Koios service takes the place of `--history-socket`.

The development keys of the archive could let whoever ran the setup forge an attestation, so every
attested or pending result says *development keys, test networks only, whoever ran the setup could forge attestations*,
even when the mint is confirmed. An attestation made under these keys can be forged by that person, so it protects nothing.

#### When a mint counts as confirmed

A mint is confirmed when three blocks follow the block that holds it and are linked to it: the blocks
at the inclusion height plus one, two and three each name the block before them as their parent,
starting from the inclusion block, and the inclusion block read again by its hash is still at its
height. With fewer linked successors the mint is pending; a missing, inconsistent or forked read gives
pending, and a failed query gives unavailable. The tip is printed for the reader and takes no part in
the decision. The check reads a fixed number of blocks however deep the mint lies, and a mint whose
block left the chain is not reported. The rule is the same on a local network and on preprod, and the
verifier prints it.

#### What has been run, and what has not

The release test starts a local network of one node, follows it with the history index and runs these
steps with the commands of the unpacked archive and the tool they call, which the archive carries. Every
command of the flow and every call of the tool runs with an empty environment and is given no path to a tool;
the node and the history index that the test starts are not run that way. The release check shows that the
launcher names no absolute path but the one where the system tells a program its own place, and that the tool
and its libraries name their loader without an absolute path, search only directories that stay inside the
archive and need other files by name, and it runs the tool in a root that holds only the archive. The built-in
default directories of the carried loader are not changed, and on the host of the test other copies of the tool
exist on disk, which the test never names. The test writes each transaction unsigned, signs it with the tool of
the archive as in step 3 and submits it, and shows that the command signing for a test network writes the same
transaction with the same key and the same signature. It publishes the policy, mints under it, observes
`pending` at exactly two blocks after the block of the mint and `attested` at exactly three, finds no mint for a
ciphertext with one changed body byte, for another key and for another plaintext hash, spends the token output
and burns the token, and sees the mint dropped from the history after a roll-backward and `unavailable` once the
index is stopped. It also shows the three commands refusing a key that is not a point and a policy id that is not
the derived one, each with its own reason, against a source that is not there: a command that asked its source
first would have reported the source and not refused. The same refusals are shown with the chain that holds the
original mint as the source. That is a result on a local network. The run on preprod, with public Koios as the
source, is [recorded](roadmap.md#the-run-on-preprod).

### What publishing and minting cost

*For whoever decides whether the policy fits a transaction, and what it costs to use it.* The
figures below were measured by local evaluation: the compiled policy, applied to the example
recipient's key, was evaluated in complete signed transactions with the phase-two evaluation of the
Aiken toolchain's library, under the cost models, size limits and fee parameters of the committed
protocol parameters of preprod epoch 329. Nothing was submitted to any network, the inputs are
synthetic and the signatures are made with a fixed test key that protects nothing. Another epoch has
other parameters and other figures. `nix build .#cost-report` makes the report again, and the
archive carries it in `example/cost-report/`.

| What | Figure |
|---|---|
| Serialized size of the applied policy | 1,866 bytes |
| Serialized size of the always-refusing script | 94 bytes |
| Deposit of the reference script output | 8,947,560 lovelace |
| Size of the publication transaction | 2,116 bytes |
| Fee of the publication transaction | 248,485 lovelace |
| CPU steps of the publication transaction | 0 CPU steps |
| Memory of the publication transaction | 0 memory units |
| Size of a mint that references the script | 853 bytes |
| CPU steps of a mint | 2,718,466,821 CPU steps |
| Memory of a mint | 209,454 memory units |
| Fee of a mint | 428,990 lovelace |
| Reference script part of the fee of a mint | 27,990 lovelace |
| Collateral of a mint | 5,000,000 lovelace |

The publication runs no script, so it spends no execution units. The deposit is not a cost: it stays in the output, which nobody can spend, so it is locked for as
long as the policy is published. The fee of a mint includes the price of the reference script, which
is paid for the bytes of the script that the transaction uses and not for carrying them. Every
figure is within its limit in the parameters: the report lists the limits beside the figures.
The limit on reference scripts, 200 KiB per transaction, is a rule of the ledger that the file of
parameters does not list.

## What the verifier does

*Background: [Which hash is used where](../tutorial/hashes.md#which-hash-is-used-where) and
[A script sees one transaction, not the history](../tutorial/cardano.md#a-script-sees-one-transaction-not-the-history).*

The verifier holds a ciphertext `(E, body)` and a hash `h`, and knows the policy id, which is
determined by the policy's code and the key. It:

1. computes the body's digest, `Poseidon(2, b1, b2, b3, b4, b5)`;
2. computes the name, `Blake2b-256(E ‖ digest ‖ h)`;
3. looks in the chain's history for a mint of that name under the policy id.

```mermaid
flowchart TB
  ct["Ciphertext<br/>E and body"]
  h["Hash h"]
  digest["Body digest"]
  name["Expected token name"]
  lookup{"Minted under<br/>the policy id?"}
  yes["Attested: the key holder<br/>decrypts it to data with hash h"]
  no["Not attested:<br/>nothing is known"]

  ct -- "Poseidon of the body" --> digest
  ct -- "E" --> name
  digest -- "digest" --> name
  h -- "h" --> name
  name -- "search the chain's history" --> lookup
  lookup -- "yes" --> yes
  lookup -- "no" --> no
```

Changing a single element of the body changes the digest and therefore the name: an altered
ciphertext has no attestation. A missing attestation proves nothing in either direction; it only
means that nobody has minted one.

A field word is exactly 32 unsigned big-endian bytes. Read the integer and refuse values
at or above the [field modulus](../tutorial/fields.md#the-field-this-project-uses) before
performing arithmetic. This applies to every coordinate, masked field, digest and hash.
An affine Jubjub point occupies two words, first `x` then `y`. The verifier checks the
[curve and subgroup](circuit.md#public-points-and-scalars) and reads exactly five masked
words (160 bytes) for the body. Removing a word or appending a zero word fails before hashing.

The token name is Blake2b-256 of exactly 128 bytes. The four words at byte offsets
0, 32, 64 and 96 are `E.x`, `E.y`, the body digest and `h`, respectively. Fixed widths
preserve leading zeros and give the verifier a unique split without separators.

```mermaid
flowchart LR
  point["E.x and E.y<br/>64 bytes"] --> preimage["Four words in order<br/>128 bytes"]
  digest["Body digest<br/>32 bytes"] --> preimage
  hash["Plaintext hash<br/>32 bytes"] --> preimage
  preimage --> blake["Blake2b-256<br/>32-byte token name"]
```

## Run the whole flow from the download

*Background: [Encrypting to a public key](../tutorial/encryption.md), whose two rules these commands
carry out: a fresh secret number for every ciphertext and a random salt in front of the data.*

A recipient wants a stranger to send it a file nobody else can open. Anyone who holds the ciphertext, the
published plaintext hash and the recipient's public key wants to check that the ciphertext holds a file
with that hash. A sender has such a file of at most
93 bytes. Neither is willing to trust a program they cannot run on a machine with nothing else
installed. The archive of a prerelease holds the program, the keys and the instructions, and
`just check-release` runs the flow below from that archive, unpacked into an otherwise empty root.
The flow does not touch Cardano and makes no token. It uses the development keys of the archive,
which are for test networks only.

```mermaid
sequenceDiagram
  participant R as Recipient
  participant S as Sender
  participant V as Anyone checking
  R->>R: keygen secret-key public-key
  R-->>S: public-key
  S->>S: prepare-hash message salt-record plaintext-hash
  S-->>V: plaintext-hash
  S->>S: encrypt-prove public-key message salt-record plaintext-hash<br/>ciphertext proof public-inputs
  S-->>V: ciphertext, proof, public-inputs
  V->>V: verify-proof proof public-inputs<br/>then compare the public inputs with<br/>the hash, the ciphertext and the key held
  S-->>R: ciphertext
  R->>R: decrypt secret-key ciphertext plaintext-hash recovered
```

After unpacking the archive, in its directory, the commands are:

    ./verifiable-encryption keygen secret-key public-key
    printf 'hello\0' > message
    ./verifiable-encryption prepare-hash message salt-record plaintext-hash
    ./verifiable-encryption encrypt-prove public-key message salt-record plaintext-hash ciphertext proof public-inputs
    ./verifiable-encryption verify-proof proof public-inputs
    ./verifiable-encryption decrypt secret-key ciphertext plaintext-hash recovered
    cmp message recovered

The check runs these steps twice: for a file of six bytes that ends in a zero byte, and for a file of
93 bytes, the longest allowed, that also ends in a zero byte. The recovered file equals the input,
final zero byte included.

### What the person checking must compare

`verify-proof` answers one question: does this proof verify for the public inputs file it is given. It
reads nothing else, so a proof that verifies says nothing about a ciphertext or a hash until the public
inputs are compared with what the checker holds. Before concluding that a ciphertext holds a file with the
published hash, the checker compares four things:

| Words of the public inputs | Must equal |
|---|---|
| the first two, the key | the recipient's public key |
| the third and fourth, the ephemeral point | the first 64 bytes of the ciphertext |
| the fifth, the body digest | the digest of the last 160 bytes of the ciphertext, the body |
| the sixth, the plaintext hash | the published plaintext hash file |

The minting policy does not make these comparisons. It verifies the proof against its fixed key and the four
words of the redeemer, and requires the token to be named after the ephemeral point, the body digest and
the plaintext hash. A reader who computes that name from their own ciphertext and the published hash, and
finds the token under the policy's id, has made the comparisons. Without the token, they are the checker's
to make. The check described below makes the first, second and fourth comparisons for every ciphertext it
makes. It does not compute a body digest, and this download has no command that does, so the third
comparison is not made by any command here.

### What is fresh, and what stays the same

Every secret comes from the operating system, and the check observes that each run is new instead of
assuming it:

| Run twice | What differs | What the check compares |
|---|---|---|
| `keygen` | the secret key and the public key | the two secret keys and the two public keys |
| `prepare-hash` on one file | the salt record and the plaintext hash | the two salts and the two hashes |
| `encrypt-prove` on one file | the ciphertext, the proof and the public inputs | the three files of each run |

Two encryptions that use one salt record and one plaintext hash file make one commitment: the plaintext
hash in the public inputs is the same in both. The ciphertexts and the proofs still differ, because
each run draws a new one-time scalar and new proof randomness. The check verifies and opens both.

### What is refused, and what is left behind

Every refusal in this table exits with a nonzero status, says why, and leaves no output file. For each
of them the check lists the scratch directory before and after, and the two listings must be equal.

| What the check does | What the command says |
|---|---|
| `decrypt` with the secret key of another key pair | the plaintext hash of the opened fields is not the given plaintext hash: wrong secret key, wrong plaintext hash or a damaged ciphertext |
| `decrypt` with the plaintext hash of another preparation of the file | the same message |
| `encrypt-prove` with a plaintext hash that is not the hash of this message under this salt record | plaintext hash file: the hash does not match the message file and the salt record file; none of the ciphertext, the proof and the public inputs is written |
| any of the three commands that draw secrets, given `--salt`, `--ephemeral-scalar` or `--randomness-file` with a value | the usage text; no option supplies a salt, a one-time scalar or proof randomness |
| any of the three commands run where `/dev/urandom` is missing | could not obtain randomness; nothing stands in for the missing source |

Each option is tried before the files, after the files and in the place of an output file. The same
list of files without the option is then accepted, so the option was the reason for the refusal.

### What stays out of every public file

The check keeps every byte the commands print, on standard output and standard error, in files, so
that a zero byte is not lost. It searches those bytes, and the public key, hash, ciphertext, proof and
public inputs files, for every secret key, every salt, the negated secret key and both messages, each as
raw bytes and as hexadecimal text, and for the messages as text too. Each search first finds a copy
planted on purpose: a command run through the same capture prints each value, one planted value holds
zero bytes so that a capture that drops them fails, and a copy of a public file ends with each value. A
file that cannot be read fails the check; it is never counted as a file without the value. The secret key
file and the salt record are readable by their owner only: mode 600.

### The negated secret key also opens the ciphertext

A secret key that does not belong to the recipient is refused. One other secret is not: the negated
secret key, which is the order of the key group minus the recipient's secret key. Each pad uses only the
y coordinate of the secret point, and a point and its negation share that coordinate, so the negated
secret derives the same pads and recovers the same file. Only the recipient can compute it, because it
needs the recipient's own secret key, so it gives nobody else access. The check computes it from the
recipient's secret key and opens the ciphertext with it. The byte-format page
[states the property](byte-format.md#the-body-and-the-three-frames) with the rest of the file formats.

## The guarantees

*Background: [What a proof guarantees](../tutorial/zero-knowledge.md#what-a-proof-guarantees).*

- **Soundness for the verifier** (`verifier_soundness`): on any ledger the chain can reach, an
  attested ciphertext and hash decrypt, under the key's secret, to a plaintext with that hash.
  This rests on the proof system's
  [knowledge soundness](../tutorial/zero-knowledge.md#knowledge-soundness).
- **Liveness for an honest sender** (`honest_encryption_can_be_attested`): from any reachable
  ledger, any plaintext encrypted to the key can be attested. This rests on the proof system's
  [completeness](../tutorial/zero-knowledge.md#completeness).
- **Non-vacuity** (`Toy.one_mint_is_reachable`, `Toy.the_run_attests_the_ciphertext`): a concrete
  instance runs one attestation end to end; another key or another hash is refused
  (`Toy.other_key_is_refused`, `Toy.wrong_hash_is_refused`).
  [A worked example with small numbers](worked-example.md) follows that instance by hand.

What these guarantees assume, and what they leave out (secrecy among other things), is on
[Premises and limits](premises.md).

## Decisions

| Decision | Chosen | Rejected, and why |
|---|---|---|
| Where the proof is checked | once, in the minting policy | a spending validator: it runs only when something is spent, and the evidence would depend on keeping a UTxO alive |
| What the evidence is | the mint event of a token named after the statement | the token's continued existence: a token can be burned, and the evidence would go with it |
| Burns | allowed as a pure burn: every entry of the policy negative, no proof | a burn in a transaction that also mints under the policy: a token no proof was checked for could be minted next to it |
| Where the policy's script lives | on chain, published once as a reference script | inside every minting transaction: each one would grow by the size of the script |
| Who can spend the output that holds the script | no one: it is locked by a script that refuses every spend | an output at the publisher's key: the publisher could spend it, and every mint that names the output would stop working; a script locked by a time or a signature: the same loss, later |
| How the cost is stated | measured by local evaluation of complete signed transactions under named preprod parameters, in a report the build makes and the pages are checked against | an estimate from the builtins' cost models, or a figure measured once and typed into a page: either can drift from the released policy without anyone noticing |
| Proof system | Groth16 over BLS12-381 | systems with a universal setup or with none: see [Alternatives to Groth16](../tutorial/zero-knowledge.md#alternatives-to-groth16) |
| Hash inside the circuit | Poseidon over the BLS12-381 scalar field | SHA-256 or Blake2b: tens of thousands of constraints per 64 bytes |
| Hash of the token name | Blake2b-256, a Plutus builtin | Poseidon: expensive in Plutus, and the circuit never needs the name |
| What reaches the chain about the ciphertext | its digest | the body itself: it would grow every transaction with the data and is not needed to check the proof |
| Salt in the plaintext | required, first element | none: a low-entropy plaintext (an amount, a date) falls to brute force over the public hash |
| Curve | Jubjub, whose base field is the circuit's field | BLS12-381's first group: every point operation in the circuit would be non-native arithmetic |
| Data slots | append zeros on the right, preserve byte order and read each slot big-endian | stripping zeros on read would lose a final data zero. Left padding would move the first byte as the message grows. |
| Byte length | encrypt the exact length alongside the salt and slots | a public length would reveal where the data ends. Inferring length from padding would confuse `41` and `41 00`. |
| Plaintext hash input | absorb the tag, then length, salt and all three slots | hashing only the padded slots would give both messages above the same input. Length first lets the sponge absorb the tag and byte count as its first pair. |
| Byte validity | the holder checks length, slot size and zero padding after decryption | enforcing these checks inside the circuit would add byte decomposition and padding constraints. The verifier starts with the hash of a valid encoding, so a different encoding with that hash would require a Poseidon collision. |
| Field and point words | write each field as 32 unsigned big-endian bytes and each point as `x ‖ y` | variable widths would need delimiters. Compressed points would require coordinate recovery before passing both coordinates to the proof. Big-endian uses the same byte order for slots and words. |
| Poseidon parameters | use the published width-three, fifth-power permutation with two input lanes and a distinct tag for each use | two lanes would leave room for only one input alongside the capacity lane. Cubing would map distinct field elements to the same value because 3 divides the field modulus minus one. An untagged sponge could absorb identical inputs for different uses. |

## Checkpoints: who spends and who signs

*Background: [Outputs and transactions](../tutorial/cardano.md#outputs-and-transactions),
[Datums and reference inputs](../tutorial/cardano.md#datums-and-reference-inputs) and
[Spending scripts and required signatures](../tutorial/cardano.md#spending-scripts-and-required-signatures).*

Everything above encrypts to one key, fixed in the policy. The next layer gives each sender its
own one-time keys. Its rules are decided and are in the
[Lean model](lean-model.md#the-checkpoint-model), and so is the proof that the key holder
decrypts an attestation made this way:
[Checkpoints: the name and the verifier](#checkpoints-the-name-and-the-verifier). Nothing of it
is built.

This section and the next give the rules and the guarantees.
[Checkpoints: one-time keys for each sender](key-checkpoints.md) is the design in full: every
transition drawn, the scripts, the bytes, the tree of keys, what a verifier is handed, and the
alternatives each choice rejected.

A sender and the key holder create a **checkpoint** together: an output at a protected address
that holds one token, a commitment to an ordered list of one-time public keys that the key
holder derived for this sender, and a counter. To attest, the sender spends the checkpoint and
encrypts to the key at the counter. The checkpoint comes back with the counter one higher. No
other sender touches that output, so two senders never wait for each other. Two spends of the
same checkpoint compete, and only one is accepted.

```mermaid
stateDiagram-v2
  state "Ended identity" as Over
  [*] --> Live: onboarding
  state "Live checkpoint" as Live {
    state "Positions left" as HasKeys
    state "Range used up" as UsedUp
    [*] --> HasKeys
    HasKeys --> UsedUp: last attestation
    UsedUp --> HasKeys: refill
  }
  Live --> Over: close or retirement
```

The diagram follows the positions of one checkpoint. Every attestation uses one position. A
refill is also valid while positions are left, and a change of owner leaves the checkpoint in
the state it was in. A close or a retirement ends it from either state. With the range used up
the attestation policy refuses a further attestation until a refill
(`a_mint_past_the_installed_end_is_refused`, and in the toy instance
`Toy.a_mint_at_exhaustion_is_refused`).

| Spend | Who signs | What happens |
|---|---|---|
| **Onboarding** | the key holder and the sender | an output is consumed and its reference, hashed, becomes the checkpoint identity; one token of that name is minted and locked at the protected address with the sender's key hash, a root, its range and a counter at zero |
| **Attestation** | the current sender | the checkpoint, and no other, is spent and recreated with the counter one higher; one unit is minted for this identity and this position |
| **Refill** | the key holder and the current sender | a root for a new range is installed, starting at the counter; the counter continues |
| **Change of owner** | the current sender | the owner becomes a new signing key; later spends need that key's signature |
| **Close** | the current sender | the token is burned and the locked ada goes to the payee recorded in the checkpoint |
| **Retirement** | the key holder alone | the same as a close: this is how the key holder revokes a sender |

The rules that go with the table, each with its theorem:

- **Genuine means the token.** A checkpoint is the output that carries the single token named
  after its identity. The same data without the token is not a checkpoint
  (`a_token_holder_is_a_genuine_checkpoint`, `at_most_one_output_holds_a_checkpoint_token`).
- **No spend without the owner.** Every spend of a checkpoint is signed by its current owner.
  Only a retirement, signed by the key holder, does without (`every_checkpoint_spend_has_consent`).
- **No root without the key holder.** Every root a mint uses was installed by a transaction the
  key holder signed (`every_root_used_by_a_mint_was_installed_by_the_key_holder`).
- **A position is used once.** Every position below the counter has exactly one mint, and no
  position at or above it has one (`positions_below_the_counter_are_minted_once`).
- **A transaction that attests spends one checkpoint.** It spends no other checkpoint, and a
  refill, a change of owner, a close and a retirement mint nothing
  (`a_transaction_that_attests_spends_one_checkpoint`, `only_an_attestation_mints`).
- **A continuing spend changes only what it is for.** An attestation moves the counter, a refill
  replaces the root and the range, a change of owner replaces the owner
  (`a_successor_follows_its_action`).
- **The locked ada stays.** A continuing spend leaves at least the ada it found, and a close or
  a retirement pays what the checkpoint holds to the payee recorded in it
  (`a_continuing_spend_keeps_the_locked_ada`, `a_terminal_spend_returns_the_locked_ada`). The
  sender provides that ada at onboarding: [The locked ada](key-checkpoints.md#the-locked-ada).
- **An ended identity stays ended.** After a close or a retirement no mint is ever made for that
  identity again (`a_terminal_identity_never_attests_again`). A sender who lost its signing key
  is onboarded again with a fresh key, under a fresh identity.

Each rule comes with a checked counterexample of what its absence allows:
[What every reachable history satisfies](lean-model.md#what-every-reachable-history-satisfies).

| Decision | Chosen | Rejected, and why |
|---|---|---|
| How the key changes over time | one-time keys for each sender, committed in a checkpoint that the sender spends at every attestation | one key for all senders, replaced from time to time: a key would serve a whole period, and one leaked secret would open every message of that period |
| Who shares a counter | each sender has its own checkpoint and its own counter | one counter or one pool of keys for all senders: unrelated senders would compete for the same output |
| What makes a checkpoint genuine | a token minted once and named after the hash of an output that onboarding consumes | the data alone: anyone can write the same data at the protected address |
| Who agrees to a checkpoint | the key holder and the sender both sign the onboarding | the key holder alone: the recorded owner would never have agreed |
| The counter after a refill | it continues | a restart at zero: a position would stand for more than one key |
| When a refill is allowed | at any time, with both signatures | only when the range is used up: no refill could be made while keys are left |
| A lost sender key | the key holder retires the checkpoint and onboards the sender again | a power for the key holder to move a checkpoint to another key: the key holder could then take over any sender's positions |
| Where a one-time key comes from | it is derived from the key holder's seed, the checkpoint identity and the position | a private record of the keys handed out: no record is needed, and a refill that is tried again commits to the same keys |

## Checkpoints: the name and the verifier

*Background: [Public and private inputs](../tutorial/zero-knowledge.md#public-and-private-inputs),
[Which hash is used where](../tutorial/hashes.md#which-hash-is-used-where) and
[Committing to many values with one hash](../tutorial/hashes.md#committing-to-many-values-with-one-hash).*

A sender with a checkpoint encrypts to the one-time key at the counter. The proof now has to
show two things: that the ciphertext is encrypted to some key, as for a fixed key, and that this
key is the one the checkpoint holds at its counter.

```mermaid
sequenceDiagram
  participant S as Sender
  participant C as Chain
  participant V as Verifier
  participant K as Key holder
  S->>S: read the checkpoint: identity, root, range, counter
  S->>S: take the key and the path at the counter, encrypt, prove
  S->>C: spend the checkpoint, mint one token, sign
  C->>C: checkpoint rules: genuine, signed by the owner, counter one higher
  C->>C: attestation policy: request present, counter in range, proof verifies, name matches, no burn under this policy
  C-->>S: checkpoint back, token named after identity, position, E, digest and h
  S->>V: ciphertext, h, checkpoint identity and position
  V->>V: recompute the name, find it minted under the policy
  S->>K: ciphertext, checkpoint identity and position
  K->>K: derive the secret for that identity and position, decrypt, hash is h
```

### What the attestation policy checks

The policy reads the checkpoint identity, the root, the range and the counter from the genuine
checkpoint that the transaction consumes, never from the sender (`Check` in
`lean/VerifiableEncryption/CheckpointAttestation.lean`):

| Check | What it prevents |
|---|---|
| A mint comes with a request: the ephemeral point, the digest, the hash and the proof | a token no proof stands behind |
| The counter lies in the installed range, `start ≤ counter < end`, compared as integers | a mint past the end of the range, to a leaf the tree may still have and for which the key holder derived no key |
| The proof verifies for the root of the checkpoint, the offset `counter − start`, and the ephemeral point, digest and hash of the request | a proof about another tree, another position or another ciphertext |
| The token is named after the checkpoint identity, the counter, and the ephemeral point, digest and hash of the request | a name that speaks about another checkpoint, another position or another ciphertext than the one proved |
| A transaction that mints an attestation unit burns none under the same policy (`mintBurnsNoAttestationUnit`) | a sender burning an earlier unit while minting the next one |

A sender can still burn an attestation unit in a separate transaction. A pure burn needs
neither a proof nor a checkpoint.

The proof has five public values, in this order: the root, the offset, the ephemeral point, the
body digest and the plaintext hash. The one-time public key and its membership path are
private, next to the ephemeral scalar and the plaintext.
[The circuit page](circuit.md#the-circuit-for-a-checkpoint) says what the proof forces.

### The name

The name of the token binds five inputs, in this order:

```mermaid
flowchart LR
  identity["Checkpoint identity"] -- "first" --> name["Name of the token"]
  position["Position"] -- "second" --> name
  point["Ephemeral point"] -- "third" --> name
  digest["Body digest"] -- "fourth" --> name
  hash["Plaintext hash"] -- "fifth" --> name
```

The first two come from the consumed checkpoint and the other three from the request. The name
is Blake2b-256 of 168 bytes, with every input at a fixed width:
[The bytes](key-checkpoints.md#the-bytes). The Lean model does not fix that layout: it is a
design choice. The [128-byte layout](#what-the-verifier-does) above is the one for a fixed key.

### What the verifier does with a checkpoint

The verifier holds a ciphertext `(E, body)` and a hash `h`, knows the policy, and is told a
checkpoint identity and a position. It:

1. computes the body's digest;
2. computes the name from the checkpoint identity, the position, `E`, the digest and `h`;
3. looks in the chain's history for a mint of that name under the attestation policy.

The checkpoint identity and the position come from the sender, in a
[public mint record](key-checkpoints.md#the-public-mint-record), or from the minting transaction
itself. A copied value is only a claim until the name matches: a wrong identity or a wrong
position gives another name, and no mint is found.

The verifier reads the history of mints and never an output. The checkpoint that was consumed
is gone, and that does not matter.

### The guarantees for a checkpoint

- **A match identifies the checkpoint** (`a_matching_mint_identifies_its_checkpoint`): when the
  check passes, a transaction spent the genuine checkpoint of that identity at that position,
  with a proof for its root and for this ciphertext and hash.
- **The derived secret opens it** (`the_derived_secret_opens_an_attested_ciphertext`): the
  secret the key holder derives for that identity and position decrypts the ciphertext to a
  plaintext with that hash.
- **Every mint has a key the key holder can open** (`every_attested_position_has_a_provisioned_secret`):
  a mint is always at a position of the installed range, and a mint past its end is refused
  (`a_mint_past_the_installed_end_is_refused`).
- **One key, one mint** (`a_public_key_encrypts_at_most_one_mint_unit`): a one-time public key
  encrypts at most one accepted mint.
- **An honest sender with a key left can attest** (`an_honest_sender_with_a_key_left_can_attest`).
- **Nothing later undoes a match** (`an_earlier_match_survives_every_later_transaction`): not a
  refill, a change of owner, a close, a retirement or a burn of the token.

These rest on more premises than the guarantees for a fixed key: on the ledger, on the
commitment, and on the key holder having committed to the keys it derives. They are on
[Premises and limits](premises.md#premises-of-attestation-through-a-checkpoint). The statements
in full, and a checked counterexample for each rule and each premise, are on
[The Lean model](lean-model.md#attestation-through-a-checkpoint).

| Decision | Chosen | Rejected, and why |
|---|---|---|
| Where the policy finds the root, the range and the counter | in the genuine checkpoint that the transaction consumes | in the request: a sender could prove an encryption to another installed key, and the key holder would derive a secret that does not open the ciphertext (`Toy.a_counter_the_sender_supplies_lets_another_installed_key_pass`) |
| Who computes the offset | the policy, after checking `start ≤ counter < end` over integers | the circuit, with the range start and the counter as public values: one more public value, more constraints, and the policy would still check the installed end |
| Where the one-time public key is | private, and used for both the membership and the encryption | public: two more field elements for the check on chain, and nothing gained |
| What the upper bound is | the installed end of the range | the capacity of the tree: a mint could use a spare leaf that holds a key nobody derived (`Toy.a_mint_past_the_end_uses_a_key_nobody_provisioned`) |
| What the name binds | the checkpoint identity, the position, the ephemeral point, the body digest and the plaintext hash | the three inputs of the name for a fixed key: a mint of one checkpoint or position would pass for another (`Toy.a_name_without_the_checkpoint_identity_credits_another_checkpoint`, `Toy.a_name_without_the_position_credits_another_position`) |
| How the verifier learns the identity and the position | they are arguments of its check, authenticated by the name | reading them from the checkpoint that the mint consumed: the verifier would have to find and read a spent output |

## Open questions

Three parts of the design are not decided: where the ciphertext is kept, how to handle content
larger than one circuit, and how the key holder's secret can be shared among several custodians.
How the key changes over time is decided:
[Checkpoints: who spends and who signs](#checkpoints-who-spends-and-who-signs).
[Open questions and roadmap](roadmap.md) discusses each open question with its candidates, says
what is still to do for checkpoints, and gives the order in which the work is taken up.
