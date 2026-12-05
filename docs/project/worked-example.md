# A worked example with small numbers

This page is for a reader who wants to see the whole construction happen with numbers small
enough to check by hand: one honest attestation, two refused requests, what a burn changes, and
the four forgeries that the [four constraint groups](circuit.md#the-four-constraint-groups) exist
to stop. A second part does the same for [checkpoints](key-checkpoints.md): one sender attests
twice in a row, is refilled and attests again, a second sender attests beside it, and a verifier
and the key holder come back to the first mint afterwards.

Every number on this page, except those of
[Real values from the reference](#real-values-from-the-reference), comes from the toy instances of
the Lean model,
[`Toy.lean`](https://github.com/lambdasistemi/cardano-verifiable-encryption/blob/main/lean/VerifiableEncryption/Toy.lean)
for a fixed key and
[`CheckpointAttestationToy.lean`](https://github.com/lambdasistemi/cardano-verifiable-encryption/blob/main/lean/VerifiableEncryption/CheckpointAttestationToy.lean)
for checkpoints, and was evaluated with Lean; [the last section](#checking-the-numbers-with-lean)
shows how to repeat that. A check compares the table of mints on this page with what Lean prints.

!!! warning "The toy instance is not secure"
    The toy replaces every primitive by arithmetic on ordinary whole numbers. Its "curve" is
    multiplication: the generator is `1` and `k·P` is the product of two numbers, so anyone can
    recover a secret scalar by dividing. Its "proof" is the witness itself, shown in the clear.
    Its hash is easy to fool: the one-element list `7081` has the same hash as `7, 11, 13`.

    It exists for two purposes only: to show that the model's premises can all hold at once, so
    the theorems are not empty, and to show that each constraint of the circuit is needed.

## The story

A sender encrypts the three numbers `7, 11, 13` to a key holder whose secret is `3`, obtains an
attestation, and a verifier checks it. Then a dishonest sender tries four shortcuts, one for each
constraint group, and each time the key holder ends up with something other than what was
attested.

The second story starts at
[Two senders, each with a checkpoint](#two-senders-each-with-a-checkpoint): the key holder no
longer has one key for everybody. It gives each sender one-time keys through a checkpoint, and
the question becomes which key, and so which secret, belongs to which mint.

## The toy primitives

| Primitive | In the real design | In the toy |
|---|---|---|
| scalars, points, field elements | Jubjub scalars and points, numbers modulo `r` | whole numbers `0, 1, 2, …` |
| generator `G` | a fixed Jubjub point | `1` |
| scalar multiplication `k·P` | on Jubjub | the product `k × P` |
| coordinate `y(P)` | the `y` coordinate | the number itself |
| masking and unmasking | addition and subtraction modulo `r` | addition, and subtraction that stops at `0` |
| `pad(secret, tag, i)` | Poseidon | `secret + tag + i` |
| plaintext | five elements: salt, byte length, three data elements | a salt and two data elements; no byte length |
| plaintext hash | Poseidon over the whole plaintext | start from `0`; for each element, multiply by `31` and add the element |
| body digest | Poseidon | the body itself |
| token's name | Blake2b-256 of the three parts | the three parts as they are |
| proof | a Groth16 proof | the witness and the body, checked in the clear |

Positions are counted from `0`.

## An honest attestation

| Step | Who | Computation | Result |
|---|---|---|---|
| secret key | key holder | chosen | `sk = 3` |
| public key | key holder | `sk·G = 3 × 1` | `3` |
| plaintext | sender | salt `7`, then data `11, 13` | `7, 11, 13` |
| ephemeral scalar | sender | chosen | `e = 5` |
| ephemeral point | sender | `e·G = 5 × 1` | `E = 5` |
| secret point | sender | `e·pk = 5 × 3` | `15` |
| pads | sender | `15 + 5 + i` for `i = 0, 1, 2` | `20, 21, 22` |
| body | sender | plaintext plus pads | `27, 32, 35` |
| body digest | sender | the body itself | `27, 32, 35` |
| plaintext hash | sender | `(7 × 31 + 11) × 31 + 13` | `h = 7081` |
| token's name | policy | the three parts | `(5, [27, 32, 35], 7081)` |

```mermaid
flowchart TB
  e["e = 5"]
  key["key = 3"]
  point["E = 5"]
  secret["secret point = 15"]
  pads["pads = 20, 21, 22"]
  plain["plaintext = 7, 11, 13"]
  body["body = 27, 32, 35"]
  hash["h = 7081"]

  e -- "× 1" --> point
  e -- "× key" --> secret
  key -- "× e" --> secret
  secret -- "15 + 5 + i" --> pads
  point -- "the 5 in each pad" --> pads
  pads -- "+" --> body
  plain -- "+" --> body
  plain -- "× 31, +, repeated" --> hash
```

**The policy** receives `E = 5`, the digest `27, 32, 35`, `h = 7081` and the proof, and holds the
key `3`. It checks the four groups:

| Group | Check | Holds |
|---|---|---|
| the ephemeral point is `e·G` | `5 = 5 × 1` | yes |
| the body is the masked plaintext | `7 + 20, 11 + 21, 13 + 22 = 27, 32, 35` | yes |
| the digest is the body's | `27, 32, 35` both times | yes |
| the hash is the plaintext's | `7081` both times | yes |

Exactly one token is minted, with the expected name. The policy accepts
(`Toy.one_mint_is_reachable`).

**The verifier** holds the ciphertext `(5, [27, 32, 35])` and the hash `7081`. It forms the name
`(5, [27, 32, 35], 7081)` and finds it minted (`Toy.the_run_attests_the_ciphertext`).

**The key holder** computes `sk·E = 3 × 5 = 15`, the same secret point as the sender, hence the
same pads `20, 21, 22`. Subtracting them from the body gives `7, 11, 13`, whose hash is `7081`.
This is what the attestation promised. To see the same numbers printed by a program, see
[Run the example from a download](#run-the-example-from-a-download).

## Two requests the policy refuses

**A wrong hash.** The sender submits the same request but claims the hash `0`. The fourth group
fails, `7081` is not `0`, and the policy refuses the mint (`Toy.wrong_hash_is_refused`).

**Another key.** The same request is submitted to the policy of another key holder, whose secret
is `4` and whose key is `4`. That policy checks the proof against *its* key: the secret point
would be `5 × 4 = 20`, the pads `25, 26, 27`, the body `32, 37, 40`. The submitted body is
`27, 32, 35`. The second group fails and the policy refuses (`Toy.other_key_is_refused`). This is
[the verifier supplying the public inputs](../tutorial/zero-knowledge.md#public-and-private-inputs):
the sender does not choose the key.

The program of [the section on the download](#run-the-example-from-a-download) submits these two
requests, and the honest one, to the same policy code, and prints a verdict for each.

## Two tokens, and burns

The policy looks at its entries in the transaction: names with quantities, `+1` for a mint and
negative numbers for burns. Write `N` for the name `(5, [27, 32, 35], 7081)` of the honest
attestation.

| Transaction | The policy's entries | Outcome | Theorem |
|---|---|---|---|
| the honest attestation | `N: +1` | accepted, `N` is on the ledger | `Toy.one_mint_is_reachable` |
| the same proof, two tokens | `N: +2` | refused | `Toy.two_tokens_are_refused` |
| a pure burn of the token | `N: −1` | accepted, and `N` is still on the ledger | `Toy.mint_then_burn_is_reachable`, `Toy.burn_after_mint_keeps_the_attestation` |
| a burn that also mints | `N: −1` and another name `+1` | refused | `Toy.burn_with_a_mint_is_refused` |
| a burn of nothing | none | refused | `Toy.empty_burn_is_refused` |

After the burn the verifier's lookup gives the same answer as before: the ledger is the list of
names ever minted, and a burn adds nothing to it and removes nothing from it.

### Run the burn example from the download

This part is for a reader who wants to see these transactions run: a mint, the burn of its token, a
burn of nothing and a burn that also mints, with the mint history after each. The program is the one
of [the section on the download](#run-the-example-from-a-download), and the command is the same one
with the word `burn` after it. A prerelease published before the burn example was merged does not
know the word; the archive of a later prerelease, or the one that `nix build .#release` builds from
a checkout, does.

```sh
# in the directory where the archive was checked and unpacked, as in the section on the download
./verifiable-encryption-*-x86_64-linux/verifiable-encryption example burn
```

The program runs four transactions, in this order, from an empty mint history, with the policy of the
key of this page: `mint`, `burn`, `empty burn` and `burn with a mint`. They are four of the five rows
of the table of [Two tokens, and burns](#two-tokens-and-burns), in another order: the program does not
run the attestation of two tokens. For each transaction it prints three lines: the entries the
policy sees, its verdict, and the mint history after the transaction.

```text
mint, entries: [((5, [27, 32, 35], 7081), 1)]
mint, verdict: accepted
mint, mint history: [(5, [27, 32, 35], 7081)]
burn, entries: [((5, [27, 32, 35], 7081), -1)]
burn, verdict: accepted
burn, mint history: [(5, [27, 32, 35], 7081)]
empty burn, entries: []
empty burn, verdict: refused
empty burn, mint history: [(5, [27, 32, 35], 7081)]
burn with a mint, entries: [((5, [27, 32, 35], 7081), -1), ((0, [], 0), 1)]
burn with a mint, verdict: refused
burn with a mint, mint history: [(5, [27, 32, 35], 7081)]
```

The mint is accepted and the history holds `N`. The burn is accepted, and the history after it holds
`N` still: a burn adds nothing to the history and removes nothing from it. The burn of nothing and
the burn that also mints are refused, and each leaves the history as it was. Each verdict and each
history is computed by the program's copy of the policy and of the ledger step, not written in
advance. The release check runs this command from the archive in the same empty root and compares
every line with what Lean evaluates from `VerifiableEncryption.Toy` at build time, and it refuses an
output whose `burn, mint history` no longer holds `N`, naming that line with both sides. `example`
followed by any other word prints the usage and fails.

## Four forgeries, one per missing constraint

Each case below removes one group from the circuit, shows a request that the weakened circuit
accepts, and shows what the key holder then finds. In all four the full circuit refuses the
request.

### The forged ephemeral point

*Removed: the ephemeral point is `e·G`.*

The sender keeps `e = 5` and the honest secret point `15`, but publishes the point `2` in place
of `E = 5`.

| | Sender, inside the proof | Key holder, from what is published |
|---|---|---|
| ephemeral point used | `2` (forged) | `2` |
| secret point | `e·pk = 5 × 3 = 15` | `sk·E = 3 × 2 = 6` |
| pads | `15 + 2 + i`: `17, 18, 19` | `6 + 2 + i`: `8, 9, 10` |
| body | `7 + 17, 11 + 18, 13 + 19 = 24, 29, 32` | receives `24, 29, 32` |
| plaintext | `7, 11, 13` | `24 − 8, 29 − 9, 32 − 10 = 16, 20, 22` |
| hash | `7081` | `(16 × 31 + 20) × 31 + 22 = 16018` |

```mermaid
flowchart TB
  forged["Published point: 2<br/>the real e·G is 5"]
  senderSecret["Sender's secret point<br/>5 × 3 = 15"]
  holderSecret["Key holder's secret point<br/>3 × 2 = 6"]
  body["Body<br/>24, 29, 32"]
  out["Key holder reads<br/>16, 20, 22<br/>hash 16018, not 7081"]

  senderSecret -- "pads 17, 18, 19<br/>mask 7, 11, 13" --> body
  forged -- "times sk" --> holderSecret
  holderSecret -- "pads 8, 9, 10" --> out
  body -- "minus the<br/>key holder's pads" --> out
```

The three remaining groups all hold: the body is the plaintext masked with pads the proof knows,
the digest is the body's, the hash is the plaintext's. An attestation for
`(2, [24, 29, 32], 7081)` would be minted, and it would be false: the key holder reads
`16, 20, 22`, whose hash is `16018` (`Toy.ephemeral_binding_is_necessary`).

With the first group in place this witness fails, because `2` is not `5 × 1`. No other witness
can take its place: by `key_holder_recovers_preimage`, a satisfied circuit would mean that the
key holder reads data with hash `7081`, and it reads data with hash `16018`.

### A body that masks nothing

*Removed: the body is the plaintext masked with the pads.*

The sender publishes the honest `E = 5` and the honest hash `7081`, and as body the three zeros
`0, 0, 0`, with their digest.

The remaining groups hold: `E` is `e·G`, the digest is that of `0, 0, 0`, and the hash is that of
the plaintext the sender knows. The key holder computes the pads `20, 21, 22` and subtracts them
from `0, 0, 0`. In the toy, subtraction stops at `0`, so it reads `0, 0, 0`, whose hash is `0`,
not `7081` (`Toy.masking_is_necessary`).

### A digest of something else

*Removed: the digest of the body is the public digest.*

The sender encrypts honestly inside the proof (body `27, 32, 35`) but declares as public digest
that of another body, `1, 2, 3`.

The remaining groups hold, since they speak only about the honest body. The token is named
`(5, [1, 2, 3], 7081)`. A verifier who was handed the ciphertext `(5, [1, 2, 3])` finds that name
minted. The key holder decrypts `1, 2, 3` with the pads `20, 21, 22` and reads `0, 0, 0`, whose
hash is `0`, not `7081` (`Toy.digest_binding_is_necessary`).

### A hash of something else

*Removed: the hash of the plaintext is the public hash.*

The sender encrypts honestly and publishes the honest ciphertext `(5, [27, 32, 35])`, but
declares the hash `0`.

The remaining groups hold. The token is named `(5, [27, 32, 35], 0)`. The key holder decrypts to
`7, 11, 13`, whose hash is `7081`, not the attested `0` (`Toy.hash_binding_is_necessary`).

### The four side by side

| Removed group | Published | Key holder reads | Its hash | Attested hash |
|---|---|---|---|---|
| ephemeral point is `e·G` | `E = 2`, body `24, 29, 32` | `16, 20, 22` | `16018` | `7081` |
| body is the masked plaintext | `E = 5`, body `0, 0, 0` | `0, 0, 0` | `0` | `7081` |
| digest is the body's | `E = 5`, body `1, 2, 3` | `0, 0, 0` | `0` | `7081` |
| hash is the plaintext's | `E = 5`, body `27, 32, 35` | `7, 11, 13` | `7081` | `0` |

In every row the attested hash and the hash of what the key holder reads differ. That is the
content of the sentence
[a missing constraint is a hole](../tutorial/zero-knowledge.md#a-missing-constraint-is-a-hole).

## Two senders, each with a checkpoint

A sender follows its own earlier ciphertext through a refill, and a verifier checks the first
mint without reading the output it consumed. This part gives every value needed to repeat both
checks. The design it illustrates is on
[Checkpoints: one-time keys for each sender](key-checkpoints.md).

### The toy checkpoint

The primitives of [the table above](#the-toy-primitives) stay. The checkpoint adds these:

| Part | In the real design | In the toy |
|---|---|---|
| output reference | a transaction and an index in it | a number: outputs are numbered `0, 1, 2, …` as they are created |
| checkpoint identity | Blake2b-256 of the output reference that onboarding consumed | `1000 +` the number of that output |
| derived secret | hardened derivation from the seed, the checkpoint identity and the position | `2^position × (2 × identity + 1)` |
| one-time public key | the secret times `G` | the secret times `1`: the same number |
| root | the top of a hash tree over the keys | `100 × identity +` the first position: it stands for four keys, those of that identity at four consecutive positions |
| membership path | the hashes beside the way from the leaf to the root | the keys at the other three offsets |
| name | Blake2b-256 of 168 bytes | the five inputs as they are |
| plaintext | five field elements | a salt, then one number for each byte |

The key holder signs with the key `1`. The first sender signs with `7` and has its wallet at
address `207`. The second sender signs with `9` and has its wallet at `209`. The protected
address is `100`. Six plain outputs exist at the start, numbered `0` to `5`.

### The transactions, in order

| Transaction | Signed by | Spends | Creates | Mints |
|---|---|---|---|---|
| onboarding of the first sender | `1` and `7` | output `0` | checkpoint in output `6`: identity `1000`, root `100000`, range `0` to `2`, counter `0`, 20 ada | the checkpoint token `1000` |
| onboarding of the second sender | `1` and `9` | output `2` | checkpoint in output `7`: identity `1002`, root `100200`, range `0` to `2`, counter `0`, 20 ada | the checkpoint token `1002` |
| the first sender attests "hi" | `7` | output `6` | checkpoint in output `8`, counter `1`; the attestation token in output `9` | one token for identity `1000`, position `0` |
| the first sender attests "ok" | `7` | output `8` | checkpoint in output `10`, counter `2`; the token in output `11` | one token for identity `1000`, position `1` |
| refill of the first sender | `1` and `7` | output `10` | checkpoint in output `12`: root `100002`, range `2` to `4`, counter `2` | nothing |
| the first sender attests "bye" | `7` | output `12` | checkpoint in output `13`, counter `3`; the token in output `14` | one token for identity `1000`, position `2` |
| the second sender attests "hey" | `9` | output `7` | checkpoint in output `15`, counter `1`; the token in output `16` | one token for identity `1002`, position `0` |

A range `0` to `2` holds the positions `0` and `1`: the end is excluded. The identity `1000` is
`1000 + 0`, from the output `0` that the first onboarding consumed, and `1002` is `1000 + 2`.

```mermaid
flowchart TB
  o6["Output 6<br/>root 100000<br/>range 0 to 2<br/>counter 0"]
  o8["Output 8<br/>same root and range<br/>counter 1"]
  o10["Output 10<br/>same root and range<br/>counter 2<br/>range used up"]
  o12["Output 12<br/>root 100002<br/>range 2 to 4<br/>counter 2"]
  o13["Output 13<br/>same root and range<br/>counter 3"]

  o6 -- "attests position 0<br/>signed by 7" --> o8
  o8 -- "attests position 1<br/>signed by 7" --> o10
  o10 -- "refill<br/>signed by 1 and 7" --> o12
  o12 -- "attests position 2<br/>signed by 7" --> o13
```

The diagram follows the first sender's checkpoint from output to output. The identity `1000`, the
owner `7`, the return address `207` and the 20 ada are the same in all five. Each attestation
moves the counter by one and changes nothing else. The refill replaces the root and the range,
starts the new range at the counter and keeps the counter.

Between the second attestation and the refill the counter is `2` and the range ends at `2`. A
third attestation is refused there, because `0 ≤ 2 < 2` is false
(`Toy.a_mint_at_exhaustion_is_refused`, `Toy.every_mint_at_exhaustion_is_refused`).

### Each mint: outputs, counter, range and offset

The policy takes these values from the checkpoint that the transaction spends, never from the
sender.

| Mint | Original output | Successor | Counter | Range | Root | Leaf offset |
|---|---|---|---|---|---|---|
| identity `1000`, position `0` | `6` | `8` | `0`, then `1` | `0` to `2` | `100000` | `0 − 0 = 0` |
| identity `1000`, position `1` | `8` | `10` | `1`, then `2` | `0` to `2` | `100000` | `1 − 0 = 1` |
| identity `1000`, position `2` | `12` | `13` | `2`, then `3` | `2` to `4` | `100002` | `2 − 2 = 0` |
| identity `1002`, position `0` | `7` | `15` | `0`, then `1` | `0` to `2` | `100200` | `0 − 0 = 0` |

The position of a mint is the counter of the output it spends. The leaf offset is the position
minus the start of the range, so position `2` of the first sender is at offset `0` of the root
installed by the refill.

### Each mint: the key and the encryption

Each sender encrypts to the key its checkpoint holds at the counter, with the steps of
[an honest attestation](#an-honest-attestation). The pad for element `i` is the secret point plus
the ephemeral point plus `i`.

| Mint | One-time key | Path | `e` and `E` | Secret point | Pads | Plaintext | Body |
|---|---|---|---|---|---|---|---|
| identity `1000`, position `0` | `2⁰ × 2001 = 2001` | `4002, 8004, 16008` | `5` | `5 × 2001 = 10005` | `10010, 10011, 10012` | `7, 104, 105` | `10017, 10115, 10117` |
| identity `1000`, position `1` | `2¹ × 2001 = 4002` | `2001, 8004, 16008` | `6` | `6 × 4002 = 24012` | `24018, 24019, 24020` | `11, 111, 107` | `24029, 24130, 24127` |
| identity `1000`, position `2` | `2² × 2001 = 8004` | `16008, 32016, 64032` | `7` | `7 × 8004 = 56028` | `56035, 56036, 56037, 56038` | `13, 98, 121, 101` | `56048, 56134, 56158, 56139` |
| identity `1002`, position `0` | `2⁰ × 2005 = 2005` | `4010, 8020, 16040` | `8` | `8 × 2005 = 16040` | `16048, 16049, 16050, 16051` | `17, 104, 101, 121` | `16065, 16153, 16151, 16172` |

`2001` is `2 × 1000 + 1` and `2005` is `2 × 1002 + 1`. In the toy the ephemeral point equals the
ephemeral scalar. The plaintexts are the salts `7`, `11`, `13` and `17` followed by the bytes of
"hi", "ok", "bye" and "hey". Their hashes are `(7 × 31 + 104) × 31 + 105 = 10056`, then `14119`,
`485313` and `609643` by the same rule.

The two paths of the first range differ only in the key they leave out: at offset `0` the path
lists the keys at offsets `1`, `2` and `3`, and at offset `1` it lists those at `0`, `2` and
`3`. The keys `8004` and `16008` are spare leaves: the tree has four leaves and the range has
two positions.

### What the policy checks for each mint

The policy checks that the counter lies in the range, builds the statement of the proof from
the root and the offset of the checkpoint and from the three values of the request, and names
the token after the identity and the counter of the checkpoint and the same three values.

| Mint | Counter in the range | Root and offset, from the checkpoint | Membership the proof shows | Name inputs from the checkpoint | Request: `E`, digest, hash | Name the policy checks |
|---|---|---|---|---|---|---|
| identity `1000`, position `0`, spending output `6` | `0 ≤ 0 < 2` | `100000`, `0` | the root holds `2001` at offset `0` | identity `1000`, position `0` | `5`, `10017, 10115, 10117`, `10056` | `(1000, 0, 5, [10017, 10115, 10117], 10056)` |
| identity `1000`, position `1`, spending output `8` | `0 ≤ 1 < 2` | `100000`, `1` | the root holds `4002` at offset `1` | identity `1000`, position `1` | `6`, `24029, 24130, 24127`, `14119` | `(1000, 1, 6, [24029, 24130, 24127], 14119)` |
| identity `1000`, position `2`, spending output `12` | `2 ≤ 2 < 4` | `100002`, `0` | the root holds `8004` at offset `0` | identity `1000`, position `2` | `7`, `56048, 56134, 56158, 56139`, `485313` | `(1000, 2, 7, [56048, 56134, 56158, 56139], 485313)` |
| identity `1002`, position `0`, spending output `7` | `0 ≤ 0 < 2` | `100200`, `0` | the root holds `2005` at offset `0` | identity `1002`, position `0` | `8`, `16065, 16153, 16151, 16172`, `609643` | `(1002, 0, 8, [16065, 16153, 16151, 16172], 609643)` |

The statement of each proof is the root, the offset and the three values of the request, in
this order. In every row the four constraint groups hold with the key the membership shows,
as in [the table above](#each-mint-the-key-and-the-encryption). The name is the two inputs from
the checkpoint followed by the three of the request.

The first two rows are consecutive mints of one sender. Position `1` is the last of its first
range, and its mint is accepted (`Toy.consecutive_mints_run`, `Toy.the_last_leaf_is_attested`).
The third row is the same sender after the refill: the counter went on to `2`, and the offset
started again at `0` under the new root.

### The four mints, as Lean prints them

| Checkpoint identity | Position | Public key | Path | Name | Recovered | Plaintext hash |
|---|---|---|---|---|---|---|
| `1000` | `0` | `2001` | `[4002, 8004, 16008]` | `(1000, 0, 5, [10017, 10115, 10117], 10056)` | `[7, 104, 105]` | `10056` |
| `1000` | `1` | `4002` | `[2001, 8004, 16008]` | `(1000, 1, 6, [24029, 24130, 24127], 14119)` | `[11, 111, 107]` | `14119` |
| `1000` | `2` | `8004` | `[16008, 32016, 64032]` | `(1000, 2, 7, [56048, 56134, 56158, 56139], 485313)` | `[13, 98, 121, 101]` | `485313` |
| `1002` | `0` | `2005` | `[4010, 8020, 16040]` | `(1002, 0, 8, [16065, 16153, 16151, 16172], 609643)` | `[17, 104, 101, 121]` | `609643` |

The column "Recovered" is what the secret derived for that row's identity and position returns
from the ciphertext. These rows are a theorem checked by the kernel
(`Toy.the_worked_example_prints`). They are also printed by
[`CheckpointMints.lean`](https://github.com/lambdasistemi/cardano-verifiable-encryption/blob/main/lean/CheckpointMints.lean),
and the check `worked-example` fails unless this table has exactly one row for each printed
mint, with every value equal:
[How to verify](key-checkpoints.md#how-to-verify).

### The verifier checks the first mint after the refill

The verifier holds the ciphertext `(5, [10017, 10115, 10117])` and the hash `10056`, and is
handed a [public mint record](key-checkpoints.md#the-public-mint-record) that says: checkpoint
identity `1000`, position `0`. By now output `6` is spent, and so are outputs `8` and `10`. The
live checkpoint is output `13`, with another root and a range that no longer contains position
`0`. The verifier reads none of them.

| Step | Computation | Result |
|---|---|---|
| digest of the body it holds | the body itself, in the toy | `10017, 10115, 10117` |
| name from the claimed identity and position | the five inputs in order | `(1000, 0, 5, [10017, 10115, 10117], 10056)` |
| lookup among the names minted under the policy | the first row of the table above | found |

The same ciphertext and hash with a wrong claim find nothing: position `1` gives the name
`(1000, 1, 5, [10017, 10115, 10117], 10056)` and identity `1002` gives
`(1002, 0, 5, [10017, 10115, 10117], 10056)`. Neither was minted. The identity and the position
are only a claim until the name matches.

### The key holder opens the first ciphertext after the refill

The key holder is told the same identity and position. It keeps no list of the keys it gave
out: it derives the secret again.

| Step | Computation | Result |
|---|---|---|
| secret for identity `1000`, position `0` | `2⁰ × (2 × 1000 + 1)` | `2001` |
| secret point | `2001 × 5` | `10005` |
| pads | `10005 + 5 + i` for `i = 0, 1, 2` | `10010, 10011, 10012` |
| plaintext | `10017 − 10010, 10115 − 10011, 10117 − 10012` | `7, 104, 105` |
| plaintext hash | `(7 × 31 + 104) × 31 + 105` | `10056`, the attested hash |

The secret of the neighbouring position does not open it. For position `1` the secret is
`4002`, the secret point `4002 × 5 = 20010` and the pads `20015, 20016, 20017`. They are larger
than the body, the toy subtraction stops at `0`, and the key holder reads `0, 0, 0`, whose hash
is `0`, not `10056`.

After the refill both earlier mints still pass the verifier's check
(`Toy.a_refill_at_a_nonzero_counter_and_a_later_mint_run`). They still pass after a change of
owner, a close, a retirement and a burn of the first token
(`Toy.an_earlier_mint_is_still_verified_after_every_transition`). The second sender attests
before or after the first with the same result for each
(`Toy.an_independent_sender_attests_in_either_order`).

## Why the toy cannot be used for anything real

Anyone who sees the key `3` and the generator `1` gets the secret by dividing: `3 ÷ 1 = 3`.
Anyone who sees `E = 5` gets `e = 5` the same way, and the secret point `15` is just the product
of the two public numbers `5` and `3`. On a real curve these steps are the
[discrete logarithm problem](../tutorial/elliptic-curves.md#the-one-way-street) and are
infeasible. The toy shows the *logic* of the construction, which is all the Lean theorems are
about; its secrecy is nil.

The toy checkpoint is no better. Anyone computes the secret `2001` from the public identity
`1000`, the toy root is not a hash, and its path shows the neighbouring keys in the clear.

## Real values from the reference

This section is for a reader who wants numbers from the real primitives, to compare with the
numbers of a tool of their own. It is the only section of this page whose values are not toy
values: they come from the reference implementation of this repository, which does the arithmetic of
the Jubjub curve, of Poseidon and of Blake2b-256 itself, and not from Lean's toy instance. The
file `vectors/corpus.json` holds them, and holds many more: the byte-format cases and each
refusal with its reason. A check compares every line of the blocks below with that file, refuses a
block that does not say it is compared, and refuses a long hexadecimal value anywhere else in this
section. The sentences around the blocks repeat no value of the file; a number in them is not
compared.

```mermaid
flowchart LR
  inputs["Test inputs<br/>secret, scalar, salt, file"]
  reference["Reference<br/>field, Poseidon, Jubjub, Blake2b-256"]
  corpus["vectors/corpus.json<br/>every intermediate value"]
  published["Published answers<br/>Poseidon permutation, Jubjub public keys"]
  yours["Your tool<br/>same inputs, same values"]

  inputs -- "fixed in the test harness" --> reference
  reference -- "generator writes" --> corpus
  published -- "compared first, never written" --> reference
  corpus -- "compare value by value" --> yours
```

The diagram shows where the values come from. The published answers are compared with the reference
before anything is generated, and the generator never writes them.

All the secrets on this page are public test values. They protect nothing.

### The inputs

The recipient's secret scalar and public key, the sender's ephemeral scalar, the salt and the file.
The file ends in a zero byte; its length is the last line of the block.

<!-- corpus-values -->
```text
honest_example.recipient_secret: 00123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde
honest_example.recipient_public_key.x: 1f2467ca24df8e74f39444fd4397634ff5208f77c4119aff74b797f7cbf1f9cd
honest_example.recipient_public_key.y: 1ba0a22ce52d0a7207ec6c382a76f230630b7dd34a4fac2246d05cc51f510321
honest_example.ephemeral_scalar: 00a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f
honest_example.salt: 1f2e3d4c5b6a79880f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a6978
honest_example.source: 76657269666961626c65206461746100
honest_example.length: 16
```

### The five fields

The salt, the length, and the three slots. The first slot holds the file followed by zero bytes. The
file's own last byte, a zero, looks like the padding after it; the length is what tells the key
holder where the file ends.

<!-- corpus-values -->
```text
honest_example.packed_fields.0: 1f2e3d4c5b6a79880f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a6978
honest_example.packed_fields.1: 0000000000000000000000000000000000000000000000000000000000000010
honest_example.packed_fields.2: 0076657269666961626c65206461746100000000000000000000000000000000
honest_example.packed_fields.3: 0000000000000000000000000000000000000000000000000000000000000000
honest_example.packed_fields.4: 0000000000000000000000000000000000000000000000000000000000000000
```

### The points

The ephemeral point is the generator times the ephemeral scalar. The shared point is the recipient's
key times the ephemeral scalar, and the key holder reaches it as the ephemeral point times the secret.
Only the y coordinates of the two points enter the pads.

<!-- corpus-values -->
```text
honest_example.ephemeral_point.x: 5058a9a814e482850aa4f5f120e6882f9e2d5ede1df7545f346108dfe28d95cf
honest_example.ephemeral_point.y: 6473ff5e17a570b3c2d076953eb8f335469dfa0c536a564668b754c2c2811845
honest_example.shared_point.x: 041139349406b0fc4d229c244bf54638d51058eeaa0ad168af30861447206e27
honest_example.shared_point.y: 0089d6919798aa081598e58b55f9b8e9cdb2f9f1bf6c66a00cf37949dcf53074
```

### The pads and the body

Each pad is the Poseidon hash of `[1, y(shared), y(ephemeral), i]`. The body is the five fields with
the pads added: the second body word is the second pad plus the length, and the last two are the pads
themselves, because the last two fields are zero.

<!-- corpus-values -->
```text
honest_example.pads.0: 201bce029a05a9ae0e0dcd74039cba1d01ed0a2fc2c6f65f1b55f1e485bd014c
honest_example.pads.1: 5dcb5c6e26a32b9b67ea3063f44593afe94e9ab7cf297b969eb5e55e8b86da69
honest_example.pads.2: 47193ecd14a4b72a3f06ee5b5cfdeb220e4f3bb75d9f9b1d13831f756c5511e2
honest_example.pads.3: 32ffb1c7aa7210fd3af95a072f94a4087f17748feaecba86e83d6afbc8692b91
honest_example.pads.4: 44e60e0f967dcb5c424a2c90ed1f71aac89b6eaa690a22d8231e13fd7265bc1b
```

<!-- corpus-values -->
```text
honest_example.body.0: 3f4a0b4ef57023361d2bfab04ef723958983afe48699d84f2a741f20d1176ac4
honest_example.body.1: 5dcb5c6e26a32b9b67ea3063f44593afe94e9ab7cf297b969eb5e55e8b86da79
honest_example.body.2: 478fa43f7e0b208ba173537bc15f5f830e4f3bb75d9f9b1d13831f756c5511e2
honest_example.body.3: 32ffb1c7aa7210fd3af95a072f94a4087f17748feaecba86e83d6afbc8692b91
honest_example.body.4: 44e60e0f967dcb5c424a2c90ed1f71aac89b6eaa690a22d8231e13fd7265bc1b
```

### The digest, the hash and the name

The digest is the Poseidon hash of `[2, ...body]`, the hash is the Poseidon hash of
`[3, length, salt, ...slots]`, and the name is Blake2b-256 of the 128 bytes of the ephemeral point, the
digest and the hash. The last line is what the key holder recovers: the file, with its final zero.

<!-- corpus-values -->
```text
honest_example.body_digest: 06280ffd33320922e808624eb26dae7a7a460ef03df1d94135b4f32a30855a19
honest_example.plaintext_hash: 42bde6718a95d03c1b27c2820730016aac0c90f048c883c2605644e178edaa6a
honest_example.name_preimage: 5058a9a814e482850aa4f5f120e6882f9e2d5ede1df7545f346108dfe28d95cf6473ff5e17a570b3c2d076953eb8f335469dfa0c536a564668b754c2c281184506280ffd33320922e808624eb26dae7a7a460ef03df1d94135b4f32a30855a1942bde6718a95d03c1b27c2820730016aac0c90f048c883c2605644e178edaa6a
honest_example.name: e251f68767fc186899cfce1688a6535375f60dc75f6fef010937e39273bbb3c9
honest_example.recovered.source: 76657269666961626c65206461746100
```

### The four forgeries with the real curve

[The four forgeries above](#four-forgeries-one-per-missing-constraint) use whole numbers. The
corpus also holds each of them with the real curve and hash: a statement that the circuit without
one equation accepts, with that equation false and the other three true, and a key holder who
unmasks something other than what was attested. For each, the four equations of the circuit
and the hash the key holder obtains next to the hash that was claimed:

**The ephemeral point is not tied to the scalar.** The equation is false, the other three are true.

<!-- corpus-values -->
```text
refutations.0.equations.ephemeral_binding: false
refutations.0.equations.masking: true
refutations.0.equations.digest_binding: true
refutations.0.equations.hash_binding: true
refutations.0.claimed_public_inputs.plaintext_hash: 42bde6718a95d03c1b27c2820730016aac0c90f048c883c2605644e178edaa6a
refutations.0.key_holder.hash_of_unmasked_fields: 29671d204ca0075ec416315f2742f010734be7b8b5b2d00a1cd7a02187405939
refutations.0.key_holder.hash_differs_from_claim: true
refutations.0.key_holder.checked_decoding.result: refused
refutations.0.key_holder.checked_decoding.reason: length_above_93
```

**The body is not tied to the plaintext.**

<!-- corpus-values -->
```text
refutations.1.equations.ephemeral_binding: true
refutations.1.equations.masking: false
refutations.1.equations.digest_binding: true
refutations.1.equations.hash_binding: true
refutations.1.claimed_public_inputs.plaintext_hash: 42bde6718a95d03c1b27c2820730016aac0c90f048c883c2605644e178edaa6a
refutations.1.key_holder.hash_of_unmasked_fields: 6ac9de02e555f35e3eda3505f603645646a1f03b676126de3405da66b5eceb8c
refutations.1.key_holder.hash_differs_from_claim: true
refutations.1.key_holder.checked_decoding.result: refused
refutations.1.key_holder.checked_decoding.reason: length_above_93
```

**The digest is of another body.**

<!-- corpus-values -->
```text
refutations.2.equations.ephemeral_binding: true
refutations.2.equations.masking: true
refutations.2.equations.digest_binding: false
refutations.2.equations.hash_binding: true
refutations.2.claimed_public_inputs.plaintext_hash: 42bde6718a95d03c1b27c2820730016aac0c90f048c883c2605644e178edaa6a
refutations.2.key_holder.hash_of_unmasked_fields: 68f6d84830ad232f8ba58f5815b0b1acfb145a5c80b4cbceef1e1d0f87248243
refutations.2.key_holder.hash_differs_from_claim: true
refutations.2.key_holder.checked_decoding.result: refused
refutations.2.key_holder.checked_decoding.reason: length_above_93
```

**The hash is of nothing in particular.**

<!-- corpus-values -->
```text
refutations.3.equations.ephemeral_binding: true
refutations.3.equations.masking: true
refutations.3.equations.digest_binding: true
refutations.3.equations.hash_binding: false
refutations.3.claimed_public_inputs.plaintext_hash: 0000000000000000000000000000000000000000000000000000000000000000
refutations.3.key_holder.hash_of_unmasked_fields: 42bde6718a95d03c1b27c2820730016aac0c90f048c883c2605644e178edaa6a
refutations.3.key_holder.hash_differs_from_claim: true
refutations.3.key_holder.checked_decoding.result: accepted
refutations.3.key_holder.checked_decoding.source: 76657269666961626c65206461746100
```

In the first three cases the key holder's checked decoding refuses what it unmasks, because the
length field is not a length: the blocks give the result and the reason. In the last case the key
holder gets the file back, and its hash differs from the one that was claimed.

## Run the example from a download

This section is for a reader who wants a program to print the numbers of the first part, the honest
attestation and the two refused requests, without installing Lean, Rust or Nix. The program is for
teaching: it uses whole numbers in place of real cryptography, as the warning at the top of this
page says, and it is not the planned preprod commands. The same program also holds the reference
commands, which encrypt a file with the real arithmetic and open it again; they make no proof and no
transaction. [Real values from the reference](#real-values-from-the-reference) shows the values of
the reference, and
[the second part of this section](#encrypt-a-file-and-open-it-with-the-reference-commands)
runs the commands.

```mermaid
flowchart LR
  release["Releases page<br/>archive and checksum file"]
  check["sha256sum -c<br/>the checksum check"]
  unpack["tar -xzf<br/>the unpacked program"]
  run["verifiable-encryption example<br/>prints one line for each value"]
  lean["Lean evaluates Toy.lean<br/>the same values, at build time"]

  release -- "download both files" --> check
  check -- "OK" --> unpack
  unpack -- "run, no other tool" --> run
  lean -. "equal, value by value,<br/>in the release check" .- run
```

The diagram shows the route of a download. The checksum check stands before the unpacking, so a
damaged or altered archive stops there. The dotted line is not something the reader runs: the
project's release check runs the program in an empty root and compares each printed value with what
Lean evaluates from the toy instance.

The files are on the
[releases page](https://github.com/lambdasistemi/cardano-verifiable-encryption/releases). A
prerelease has a tag like `v0.1.0-pre.N`, and holds the archive
`verifiable-encryption-x86_64-linux.tar.gz` and its checksum file
`verifiable-encryption-x86_64-linux.tar.gz.sha256`. They are for x86-64 Linux only.

```sh
# in one directory, with both downloaded files; each command runs only if the one before succeeded
sha256sum -c verifiable-encryption-x86_64-linux.tar.gz.sha256 \
  && tar -xzf verifiable-encryption-x86_64-linux.tar.gz \
  && ./verifiable-encryption-*-x86_64-linux/verifiable-encryption example
```

The first command prints `verifiable-encryption-x86_64-linux.tar.gz: OK`. Anything else means the
download is damaged: the commands are joined with `&&`, so the archive is then neither unpacked nor run. The program prints one line for each
value, as `label: value`. The first three lines are the numbers the key holder recovers, `7`, `11`
and `13`, and the next is the token's name, `(5, [27, 32, 35], 7081)`, both as in
[An honest attestation](#an-honest-attestation). The remaining lines show three requests and the
verdict of the policy on each: the honest request is accepted, and the request to the policy of
another key and the request that claims the wrong hash are refused, as in
[Two requests the policy refuses](#two-requests-the-policy-refuses). Each verdict is the result of
the policy code, which also accepts the honest request. It is not a text written in advance.

The same program also runs `example burn`, which runs a mint, a burn, an empty burn and a burn that
also mints, as [Run the burn example from the download](#run-the-burn-example-from-the-download)
describes.

The archive also holds installation instructions, the licence, a file that names the version and
the revision it was built from, the [byte-format specification](byte-format.md) and the test vectors
(`vectors/corpus.json` and the answers published by others), so that a reader who writes a
compatible tool has the layouts and the values to compare with.

### Encrypt a file and open it with the reference commands

This part is for a reader who wants to see a real encryption of a short file, and the same bytes
come back, with the unpacked archive and nothing else. The prerelease `v0.1.0-pre.1` holds only the
`example` command; the commands below are in the archive of a prerelease published after they were
merged, or in the archive that `nix build .#release` builds from a checkout, which unpacks the same
way. The commands use the real arithmetic: the
Jubjub curve, Poseidon and Blake2b-256. They make no proof and no token, and the keys below are the
test keys of the vectors, which everyone can read, so they protect nothing.

```mermaid
flowchart LR
  message["Message file<br/>up to 93 bytes, may end in zero"]
  key["Recipient key file<br/>64 bytes"]
  encrypt["reference encrypt<br/>fresh salt and scalar"]
  ciphertext["Ciphertext file<br/>224 bytes"]
  secret["Secret key file<br/>32 bytes"]
  decrypt["reference decrypt"]
  recovered["Recovered file<br/>equal to the message"]

  message --> encrypt
  key --> encrypt
  encrypt -- "writes" --> ciphertext
  ciphertext --> decrypt
  secret --> decrypt
  decrypt -- "writes" --> recovered
```

The diagram shows the two commands and their files. Each encryption draws its own salt and scalar,
so two encryptions of one message differ, and both open to the message. From the unpacked directory
(the commands write the test keys from the values of `honest_example` in `vectors/corpus.json`, and
`xxd` comes with most Linux systems):

```sh
printf '%s' 00123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde \
  | xxd -r -p > test-secret-key
printf '%s' 1f2467ca24df8e74f39444fd4397634ff5208f77c4119aff74b797f7cbf1f9cd1ba0a22ce52d0a7207ec6c382a76f230630b7dd34a4fac2246d05cc51f510321 \
  | xxd -r -p > test-recipient-key
printf 'hello\0' > message
./verifiable-encryption reference encrypt test-recipient-key message first.ciphertext
./verifiable-encryption reference encrypt test-recipient-key message second.ciphertext
cmp first.ciphertext second.ciphertext   # reports a difference
./verifiable-encryption reference decrypt test-secret-key first.ciphertext first.message
cmp message first.message                # prints nothing: the same six bytes, final zero included
```

A message of more than 93 bytes, a key that is not an accepted point and a ciphertext that is
malformed are each refused, with the reason in the message, a nonzero exit status and no output
file. For a ciphertext with its last field cut off:

```sh
head -c 192 first.ciphertext > cut.ciphertext
./verifiable-encryption reference decrypt test-secret-key cut.ciphertext out
# verifiable-encryption: ciphertext body: wrong length, 128 bytes where a body has 160
```

`./verifiable-encryption format` prints the [byte-format specification](byte-format.md), and the
project's release check runs these commands from the archive in an empty root, compares each
recovered file with the message, and compares the printed specification with the shipped one.

## Checking the numbers with Lean

Put the following in a file `Scratch.lean` inside `lean/`:

```lean
import VerifiableEncryption
open VerifiableEncryption VerifiableEncryption.Toy

#eval key                                    -- 3
#eval ct.ephemeral                           -- 5
#eval ct.body                                -- [27, 32, 35]
#eval toy.hash plaintext                     -- 7081
#eval decrypt toy sk ct                      -- [7, 11, 13]
#eval request.name toy toyProofs             -- (5, [27, 32, 35], 7081)

-- the forged ephemeral point
#eval mask toy (toy.smul e key) 2 0 plaintext            -- [24, 29, 32]
#eval decrypt toy sk ⟨2, [24, 29, 32]⟩                    -- [16, 20, 22]
#eval toy.hash (decrypt toy sk ⟨2, [24, 29, 32]⟩)         -- 16018
```

and run, from `lean/` inside `nix develop`:

```sh
lake build
lake env lean Scratch.lean
```

For the checkpoint part, put this in the file:

```lean
import VerifiableEncryption
open VerifiableEncryption VerifiableEncryption.Checkpoints VerifiableEncryption.Checkpoints.Toy

-- for every mint: the output spent, the checkpoint it held, the root and the offset of the statement
#eval (ran worked).map fun s => s.mints.reverse.map fun m =>
  (m.1.attesting toy).map fun sp =>
    (sp.reference, sp.data, (honest.statement sp.data m.2).root, (honest.statement sp.data m.2).offset)
-- the live checkpoints at the end, with the outputs that hold them: 13 and 15
#eval (ran worked).map fun s =>
  s.state.unspent.filterMap fun e => (toy.genuine? e.2).map fun c => (e.1, c)

#eval secret 1000 0                                                       -- 2001
#eval (ciphertext first 5 firstMessage).body                              -- [10017, 10115, 10117]
#eval recovered 1000 0 (ciphertext first 5 firstMessage)                  -- [7, 104, 105]
#eval numbers.hash (recovered 1000 0 (ciphertext first 5 firstMessage))   -- 10056
#eval recovered 1000 1 (ciphertext first 5 firstMessage)                  -- [0, 0, 0]

-- the verifier's check after the refill: the right claim, a wrong position, a wrong identity
#eval (ran worked).map fun s =>
  (attests 1000 0 (ciphertext first 5 firstMessage) 10056 s,
   attests 1000 1 (ciphertext first 5 firstMessage) 10056 s,
   attests 1002 0 (ciphertext first 5 firstMessage) 10056 s)             -- some (true, false, false)
```

The four mints themselves need no file. `just lean` prints them, and so does the check of the
Lean model: [How to verify](lean-model.md#how-to-verify).

Next: [The Lean model](lean-model.md).
