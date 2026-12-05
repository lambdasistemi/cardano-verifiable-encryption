# The byte format

This page is for someone who writes a tool that has to agree with this project byte for byte: a
sender that packs a file, a key holder that opens a ciphertext, a verifier that rebuilds a token's
name. After it you can lay out a message, a body and a point, you know which input every tool must
refuse and for what reason, and you know which layouts the model leaves open. The rules are those of
[`ByteFormat.lean`](https://github.com/lambdasistemi/cardano-verifiable-encryption/blob/main/lean/VerifiableEncryption/ByteFormat.lean),
and a committed file of [test vectors](#the-test-vectors) lets you compare your own values with
the reference, one value at a time.

## The story

A sender holds a file of at most 93 bytes, which may end in zero bytes. The sender turns it into
five numbers, hides them under five pads, and publishes the ephemeral point and the five masked
numbers. The key holder removes the pads and must get the file back, with its final zeros, or
refuse. A verifier never sees the file: it rebuilds the name of the token from the ephemeral point,
the digest of the masked body and the hash of the five numbers.

```mermaid
flowchart LR
  file["File<br/>up to 93 bytes"]
  fields["Five fields<br/>salt, length, three slots"]
  body["Body<br/>five masked words, 160 bytes"]
  digest["Body digest<br/>Poseidon"]
  hash["Plaintext hash<br/>Poseidon"]
  point["Ephemeral point<br/>64 bytes"]
  name["Token's name<br/>Blake2b-256 of 128 bytes"]

  file -- "pack with a salt" --> fields
  fields -- "add one pad to each field" --> body
  body -- "hash the five words" --> digest
  fields -- "hash the five fields" --> hash
  point -- "first 64 bytes" --> name
  digest -- "next 32 bytes" --> name
  hash -- "last 32 bytes" --> name
```

The diagram shows what is hashed and in which order. The ephemeral point, the digest and the hash
make the 128 bytes that Blake2b-256 turns into the token's name; the Poseidon hashes are described
under [Poseidon inputs and parameters](../tutorial/hashes.md#poseidon-inputs-and-parameters).

## Field words

A field element is written as 32 bytes, most significant byte first, and the number must be below the
modulus of the field, `73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001`.
A word at or above the modulus is refused. It is never reduced: two different byte strings must not
stand for one number, or one name would stand for two byte strings of the ciphertext.

| Input | Refused with the reason |
|---|---|
| 31 or 33 bytes instead of 32 | wrong width |
| the modulus, or any larger number | at or above the modulus |
| a valid value plus the modulus, for example 5 plus the modulus | at or above the modulus |

## A message becomes five fields

The five fields, in the order the sender and the key holder use, are:

| Position | Content | Rule |
|---|---|---|
| 1 | salt | a field element, below the modulus |
| 2 | length | the number of bytes of the file, at most 93 |
| 3 | first slot | bytes 1 to 31 of the file, padded on the right with zero bytes |
| 4 | second slot | bytes 32 to 62, padded in the same way |
| 5 | third slot | bytes 63 to 93, padded in the same way |

A slot is the 31 bytes read as one number, most significant byte first, so it is always below
256 to the power 31 and fits the field. The file `41 00`, which is the byte `41` followed by a
zero byte, with the salt 7, gives the fields

```text
[7, 2, 0x41 · 256^30, 0, 0]
```

The first slot holds `41` in its top byte and zeros after it. The slot alone cannot tell `41`
from `41 00`: the second field can. The two files have different lengths, so different fields, and
the hash of the fields differs. The key holder gets the zero byte back because the length says that
two bytes belong to the file.

The key holder accepts five fields only if every check holds, and reports the first check that
fails, in this order:

| Order | Check | Reason named when it fails |
|---|---|---|
| 1 | there are exactly five fields | wrong field count |
| 2 | the salt is below the modulus | salt at or above the modulus |
| 3 | the length is at most 93 | length above 93 |
| 4 | each of the three slots is below 256 to the power 31 | slot above 248 bits, with the slot |
| 5 | every byte after the file, up to 93, is zero | nonzero padding |

The sender refuses a salt at or above the modulus and a file of more than 93 bytes; a file of 94
bytes is refused with the reason length above 93.

## Points

A point is 64 bytes: the x coordinate as a field word, then the y coordinate as a field word. The
curve is the twisted Edwards curve `-x² + y² = 1 - (10240/10241)·x²·y²` over the same field
(Jubjub), and the generator of the subgroup is

```text
x = 11dafe5d23e1218086a365b99fbf3d3be72f6afd7d1f72623e6b071492d1122b
y = 1d523cf1ddab1a1793132e78c866c0c33e26ba5cc220fed7cc3f870e59d292aa
```

The subgroup has the prime order
`0e7db4ea6533afa906673b0101343b00a6682093ccc81082d0970e5ed6f72cb7`. A scalar is an integer
`n` with `0 < n < ` that order; a scalar multiplication uses the integer as it is and never reduces it.
A point is accepted only if all of these hold, and the first that fails is named:

| Order | Check | Reason named when it fails |
|---|---|---|
| 1 | there are 64 bytes | wrong length |
| 2 | x is a field word below the modulus | x at or above the modulus |
| 3 | y is a field word below the modulus | y at or above the modulus |
| 4 | the point is on the curve | not on the curve |
| 5 | the point is not the identity `(0, 1)` | identity |
| 6 | the point multiplied by the subgroup order is the identity | not in the subgroup |

The last check refuses points of order two, such as `(0, -1)`, and the points of the larger group of the
curve that lie outside the subgroup. The reference applies these
checks to a recipient key and to an ephemeral point wherever it takes one, not only when it reads
bytes.

## The body and the three frames

A body is five field words, 160 bytes. A body of 128 or 192 bytes is refused with the reason wrong
length, and a body with a word at or above the modulus is refused with the index of the word.

Poseidon absorbs a list of whole field elements; the first element names the use, so that the
three inputs can never be taken for one another.

| Use | Input, in order |
|---|---|
| pad of position `i`, from 0 to 4 | `[1, y(shared point), y(ephemeral point), i]` |
| body digest | `[2, body word 1, …, body word 5]` |
| plaintext hash | `[3, length, salt, slot 1, slot 2, slot 3]` |

The pad is added to the field at the same position, in the field. The key holder subtracts it. The
plaintext hash puts the length before the salt, as the table shows. The circuit hashes five words
whatever the padding holds; a tool that reads bytes hashes only fields that pass the five checks
above, so a refused file has no hash.

A pad takes only the y coordinate of the shared point, and a point and its negation have the same y
coordinate. So the secret `s − sk`, the secret of the negated public key, opens a ciphertext made for
`sk·G` to the same bytes, and a ciphertext made for the negated public key is the same as one made
for the key. The negated secret is computed from the recipient's own secret and gives nobody else
access: `decrypt` refuses every secret key whose public key is neither the recipient's key nor its
negation.

## The token's name

The name is Blake2b-256 of 128 bytes: the x and y of the ephemeral point, the body digest and the
plaintext hash, each a field word. A name has 32 bytes, as a Cardano token name may.

## What the model leaves open

The model states the encodings above. It does not state the layout of a key file or a ciphertext
file, how a scalar is written as bytes, where randomness comes from or how a refusal is worded. The
reference commands choose as the table says; these are choices of the commands, not of the model,
and a tool that must read their files follows them.

| Left open by the model | What the reference commands choose |
|---|---|
| the file of a recipient key | the 64 bytes of the point: x, then y, each a field word |
| the file of a secret key | the scalar as 32 bytes, most significant byte first; zero and any value at or above the subgroup order are refused; created readable by its owner only |
| the file of a ciphertext | 224 bytes: the 64 bytes of the ephemeral point, then the 160 bytes of the body; no framing, no length prefix, and no salt, which is inside the body |
| the file of a message | the bytes of the file, at most 93 |
| the file of a plaintext hash | one field word: `Poseidon` of the witness frame of the five packed fields, 32 bytes, below the modulus; it holds nothing of the salt |
| the file of a salt record | 40 bytes, kept private: the eight ASCII bytes `VESALT01`, then the salt as one field word. A file of another length, with another tag or with a salt at or above the modulus is not a salt record and is refused wherever a command reads one. It is created readable by its owner only |
| where the key holder's and the sender's randomness comes from | `/dev/urandom`: `keygen` draws a secret key, `prepare-hash` a salt, and every reference encryption a fresh salt and a fresh ephemeral scalar, each cut to the bit length of its bound and drawn again while not below it; a source that cannot be read, or 64 draws that are all out of range, is a refusal, and no fixed value stands in |
| the text form of a refusal | one line on standard error, `verifiable-encryption: ` followed by what is refused and the reason in the words of the tables above, exit status 1 and no output file |

## The commands

A sender encrypts a file to a recipient key, and the key holder opens it again:

```sh
verifiable-encryption reference encrypt RECIPIENT-KEY-FILE MESSAGE-FILE CIPHERTEXT-FILE
verifiable-encryption reference decrypt SECRET-KEY-FILE CIPHERTEXT-FILE MESSAGE-FILE
verifiable-encryption format
```

The key holder and the sender prepare their files with two more commands. No option or argument gives a
secret key or a salt: an argument that starts with two dashes is refused, and a file of that name is
written as `./--name`.

```sh
verifiable-encryption keygen SECRET-KEY-FILE PUBLIC-KEY-FILE
verifiable-encryption prepare-hash MESSAGE-FILE SALT-RECORD-FILE PLAINTEXT-HASH-FILE
```

The sender then encrypts and proves, and the key holder opens the result with the published plaintext hash. The ephemeral scalar and the proof randomness come from the operating system, and no option supplies them:

```sh
verifiable-encryption encrypt-prove RECIPIENT-KEY-FILE MESSAGE-FILE SALT-RECORD-FILE PLAINTEXT-HASH-FILE CIPHERTEXT-FILE PROOF-FILE PUBLIC-INPUTS-FILE
verifiable-encryption decrypt SECRET-KEY-FILE CIPHERTEXT-FILE PLAINTEXT-HASH-FILE MESSAGE-FILE
```

`encrypt-prove` checks the recipient key, the message, the salt record and the plaintext hash file, recomputes the hash of the message under the salt of the record and refuses when it is not the hash file, all before it reads the proving key; it uses the proving key only when its checksum is the one `manifest.txt` names, and writes the ciphertext, the proof and the public inputs all three or none. `decrypt` refuses a secret key that is not a scalar, a ciphertext whose ephemeral point is not a point of the subgroup or that has a body word at or above the modulus, and any ciphertext whose opened fields do not have the given plaintext hash, a valid length and zero padding; it writes the file only after every check has passed.

`keygen` writes a secret key and its public key, both or neither. `prepare-hash` refuses a message of more than 93 bytes, draws a salt and writes the plaintext hash to publish and the salt record to keep, both or neither. Two outputs that name one file, an output that names the message, or a source of randomness that cannot be read is a refusal, an output file that exists is refused and left as it is, and a command that refuses leaves no output file behind.

Opening a ciphertext gives back the file, final zero bytes included. A recipient key, a secret key,
a ciphertext or a message that this page refuses is refused with its reason, and the output file is
not written. `format` prints this page, so a reader of the downloaded archive has the layouts at
hand; the archive ships the same file. The commands make no proof and no token, and the keys of the
test vectors are published and protect nothing.
[Run the commands from a download](worked-example.md#encrypt-a-file-and-open-it-with-the-reference-commands)
shows them step by step.

## Decisions

| Decision | What it rejects | Why |
|---|---|---|
| each encryption draws its salt and scalar from the operating system's source, and refuses when it cannot | a counter, the time or a fixed value as a fallback; a library for random numbers | a fallback would give two encryptions one ephemeral point, and the shared point of one key would then repeat; the source is read with the standard library only, so the crate keeps no dependency |
| key and ciphertext files are the raw bytes of the layouts above | hexadecimal text | one byte string for each value, as the checks on this page assume; the test keys are written from the vectors with `xxd -r -p` |
| a word at or above the modulus is refused | reducing it modulo the field | a reduced word gives two byte strings for one value, so one name would stand for two byte strings of the ciphertext |
| the length is a field of its own | reading the length from trailing zero bytes | a file that ends in a zero byte would lose it |
| the subgroup check multiplies by the subgroup order | accepting every point on the curve | multiplying by a point with a small-order component leaks the secret scalar modulo that small order, through the small-order part of the shared point; the check that the point is in the prime-order subgroup refuses such points |
| a recipient key is checked wherever it is taken | trusting the caller | the identity as a key makes the shared point the identity whatever the scalar, so anyone can compute every pad from the public ephemeral point |

## The test vectors

The file `vectors/corpus.json` of the repository holds every value of one honest example (the
ephemeral point, the five fields, the pads, the body, the digest, the hash and the name), every
accepted and refused case of this page with its reason, and the four cases of
[the four refutations](lean-model.md#the-four-refutations) with the real curve and hash. It records the Lean
revision, the hash of each Lean file the reference implements and the parameter table. A tool
that reads the same file and compares its own values, field by field, finds the first value that
differs.

```sh
just check-vectors
```

The command compares the reference with a published Poseidon calculation and published Jubjub
public keys first, shows that a changed Poseidon value is refused, compares Blake2b-256 with the
`b2sum` tool, refuses a changed pin of a Lean file, and then regenerates the whole corpus from fixed
test inputs and compares it with the committed file byte for byte. [The worked example](worked-example.md#real-values-from-the-reference)
shows the numbers of the honest example.
