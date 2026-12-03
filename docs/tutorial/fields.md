# Numbers that wrap around

This page is for a reader who programs but has never met finite-field arithmetic. After it, the
phrase "an element of the BLS12-381 scalar field" reads as "a number of a particular kind", and
it is clear why this project cuts data into pieces of 31 bytes.

!!! note "Skip this page if you already know…"
    …what a prime field is, that it has exact addition, subtraction, multiplication and
    division, and that an element of the BLS12-381 scalar field safely holds 31 bytes but not 32.
    Next: [Elliptic curves](elliptic-curves.md).

## The story

A sender wants to encrypt a document and prove something about it. Every tool used later (the
encryption, the hash, the proof) computes with one kind of number only. Before anything else, the
document has to become a list of such numbers. This page explains what those numbers are.

## Arithmetic on a clock

Take the numbers `0, 1, 2, 3, 4, 5, 6` and decide that counting past `6` starts again at `0`, as
hours do on a clock. Every result is replaced by its remainder after division by `7`. This is
arithmetic *modulo 7*.

| Operation | Ordinary result | Modulo 7 |
|---|---|---|
| `5 + 4` | `9` | `2` |
| `5 · 4` | `20` | `6` |
| `2 − 5` | `−3` | `4` |

Subtraction never leaves the set: `−3` is the same place on the clock as `4`, because
`4 + 3 = 7`, which is `0`.

Three properties make this useful for cryptography:

- **Results have a fixed size.** A number never grows, whatever the computation.
- **Nothing is rounded.** Every result is exact.
- **Addition can always be undone.** `(a + b) − b` is `a` again, always. This project hides each
  piece of data by adding a secret number to it, and the key holder recovers it by subtracting
  the same number. The whole of decryption rests on this one fact; the Lean model names it
  `add_sub_cancel`.

## Why the modulus must be prime

With a *prime* modulus, division also works: every number except `0` has an inverse, a number
that multiplies with it to give `1`.

Modulo 7, the multiples of `3` are:

| `k` | 0 | 1 | 2 | 3 | 4 | 5 | 6 |
|---|---|---|---|---|---|---|---|
| `3 · k` modulo 7 | 0 | 3 | 6 | 2 | 5 | 1 | 4 |

Every value appears exactly once. In particular `3 · 5 = 1`, so `5` is the inverse of `3`, and
"dividing by 3" means "multiplying by 5".

Modulo `6`, which is not prime, this breaks: `2 · 3 = 0`, so `2` cannot have an inverse.

A set of numbers with exact addition, subtraction, multiplication and division is called a
**field**. The numbers modulo a prime form a **prime field**. Elliptic curves and zero-knowledge
proofs both need a field to work in, which is why the modulus is always a prime.

## The field this project uses

Everything in this project is a number modulo one particular prime, written `r` on this site:

```text
r = 52435875175126190479447740508185965837690552500527637822603658699938581184513
```

It has 77 decimal digits, or 255 bits. A number modulo `r` is called an element of the
**BLS12-381 scalar field**. The name comes from BLS12-381, a family of elliptic-curve groups
that Cardano's scripts can compute with: those groups have exactly `r` elements.

The prime is not a free choice. The proof system verified on chain forces every value inside a
proof to be a number modulo `r`. The page on
[zero-knowledge proofs](zero-knowledge.md#why-the-numbers-must-be-the-curves-scalar-field)
explains why. For now it is enough to know: **a field element is a number between `0` and
`r − 1`, and all arithmetic wraps around at `r`.**

## Why 31 bytes per element

A document is bytes; the system computes with field elements. The document is therefore cut into
chunks, and each chunk is read as one number.

A chunk of 31 bytes is 248 bits, so as a number it is below `2^248`, which is below `r`. Every
31-byte chunk is its own distinct field element.

A chunk of 32 bytes is 256 bits. Some 256-bit numbers are larger than `r`; they would wrap
around and land on the same element as a smaller number. Two different chunks could then become
the same element, and whoever decrypts could not tell which one was meant.

So a chunk holds at most 31 bytes.

This project's plaintext has room for three such chunks: **up to 93 bytes of data**. Two more
field elements go in front of them, so a plaintext is always five elements:

| Position | Element | Content |
|---|---|---|
| first | salt | a random field element |
| second | byte length | how many bytes of data follow, at most 93 |
| third to fifth | `d1`, `d2`, `d3` | the data, up to 31 bytes in each |

```mermaid
flowchart TB
  bytes["Data<br/>up to 93 bytes"]
  chunks["Three chunks<br/>at most 31 bytes each"]
  elements["Data elements<br/>d1, d2, d3<br/>one number below r<br/>per chunk"]
  salt["Salt<br/>one random<br/>field element"]
  length["Byte length<br/>the number of<br/>bytes of data"]
  plaintext["Plaintext<br/>salt, byte length,<br/>d1, d2, d3"]

  bytes -- "cut" --> chunks
  bytes -- "counted" --> length
  chunks -- "read each chunk<br/>as a number" --> elements
  salt -- "first" --> plaintext
  length -- "second" --> plaintext
  elements -- "last" --> plaintext
```

The result is the **plaintext** as this project understands it: the list
`[salt, byte length, d1, d2, d3]`.

- The **salt** is a random number. The pages on
  [encryption](encryption.md#the-salt-and-what-it-is-for) and
  [hash functions](hashes.md#guessing-when-there-are-few-possibilities) explain what it is for.
- The **byte length** is there for the key holder. Data shorter than 93 bytes does not fill the
  three data elements; after decrypting, the key holder uses the byte length to tell data from
  padding. It is an element of the plaintext like the others: it is encrypted with them, and the
  plaintext's hash covers it, so two pieces of data of different lengths never have the same
  plaintext.

As an illustration, the five bytes of the word `hello` (`68 65 6c 6c 6f` in hexadecimal), read
as one number with the first byte as the most significant, are the field element
`448378203247`.

Two limits to keep in mind:

- The exact packing (byte order within a chunk, how short data is padded) is not fixed yet. It
  is settled by the byte-format work of the
  [first milestone](../project/roadmap.md#what-comes-next).
- Data longer than 93 bytes does not fit one plaintext; see
  [Content larger than one circuit](../project/roadmap.md#content-larger-than-one-circuit).
- The [Lean model](../project/lean-model.md) starts from lists of field elements. It does not
  model bytes or their packing; see [Premises and limits](../project/premises.md).

## What to keep

- A field element is a number modulo the 255-bit prime `r`.
- Adding and then subtracting the same number returns the original: this is how masking and
  unmasking work.
- Data enters the system as three chunks of at most 31 bytes, one field element each, behind a
  random salt and the data's byte length: five field elements, up to 93 bytes of data.

Next: [Elliptic curves](elliptic-curves.md), where a secret key becomes a public one.
