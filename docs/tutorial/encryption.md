# Encrypting to a public key

This page is for a reader who knows what a [key pair on an elliptic curve](elliptic-curves.md)
is and wants to see how data is encrypted to a public key. After it, the ciphertext of this
project, an *ephemeral point* and a *body*, has no mystery left, and neither have the two rules a
sender must follow: a fresh secret number for every ciphertext, and a random salt in front of the
data.

!!! note "Skip this page if you already know…"
    …Diffie–Hellman key agreement, encryption with an ephemeral key in the style of ElGamal, and
    why a one-time pad must never be used twice. Read only
    [The salt, and what it is for](#the-salt-and-what-it-is-for), then go on to
    [Hash functions](hashes.md).

## The story

A sender has data for a key holder it has never met. All it has is the key holder's public key
`pk`. It wants to produce something that only the key holder can open, and it cannot ask the key
holder anything first.

The idea has two steps: the two parties arrive at the same secret point without ever exchanging
it, and that point is turned into a stream of secret numbers that hide the data.

## A shared secret without a meeting

The sender picks a random scalar `e`, used for this one ciphertext only, and computes the point
`E = e·G`. The scalar is the **ephemeral scalar**; the point is the **ephemeral point**.
"Ephemeral" means "for one use".

Now each side can compute one and the same point:

- the sender computes `e·pk`;
- the key holder, given `E`, computes `sk·E`.

They are equal because scalar multiplication composes:

```text
e·pk = e·(sk·G) = (e·sk)·G = (sk·e)·G = sk·(e·G) = sk·E
```

This exchange is called **Diffie–Hellman key agreement**, after its inventors. The Lean model
proves the equality from its two premises about scalar multiplication, under the name
`shared_secret`.

```mermaid
sequenceDiagram
  participant S as Sender
  participant K as Key holder
  Note over K: has sk, published pk = sk·G
  S->>S: pick a fresh random e
  S->>S: compute E = e·G and the secret point e·pk
  S->>K: the ephemeral point E (public)
  K->>K: compute sk·E, the same secret point
  Note over S,K: both hold e·pk = sk·E, nobody else does
```

On the [small curve of the previous page](elliptic-curves.md#multiplying-a-point-by-a-number),
with `sk = 3` and `e = 5`: the public key is `3·G = (13, 12)`, the ephemeral point is
`5·G = (6, 49)`, and both sides reach `15·G`, which is `G = (4, 43)` because scalars wrap around
at `7`.

An eavesdropper sees `G`, `pk` and `E`. To get the secret point it would have to extract `sk`
from `pk` or `e` from `E`, which is the
[discrete logarithm problem](elliptic-curves.md#the-one-way-street), or find some other way to
combine the two public points, and none is known.

## From the secret point to pads

The plaintext is a [list of five field elements](fields.md#why-31-bytes-per-element): the salt,
the byte length and three data elements. To hide element
number `i`, the sender adds to it a secret field element, the **pad** for position `i`:

```text
pad(i)  = Poseidon( 1, y(e·pk), y(E), i )
body(i) = plaintext(i) + pad(i)
```

`y(P)` is the `y` coordinate of the point `P`, and Poseidon is a
[hash function](hashes.md#two-families-of-hash-functions). The four inputs serve distinct purposes.

| Input of the pad | Why it is there |
|---|---|
| `1`, the pad tag | distinguishes the pad from the body digest and plaintext hash |
| `y(e·pk)`, the secret point's coordinate | only the sender and the key holder can compute it, so only they can compute the pads |
| `y(E)`, the ephemeral point's coordinate | ties the pads to this one ciphertext |
| `i`, the position | gives every element its own pad; with one pad for all, equal pieces of data would give equal pieces of ciphertext |

The masked elements together are the **body**. The **ciphertext** is the pair of the ephemeral
point and the body: `(E, body)`.

A point and its negative share the same `y` coordinate. That loses nothing here: both sides
compute the very same point, so they read the same `y`.

```mermaid
flowchart TB
  e["Ephemeral scalar e<br/>secret, used once"]
  pk["Public key pk"]
  point["Ephemeral point E = e·G<br/>first half of the ciphertext"]
  secret["Secret point e·pk"]
  pads["Pads<br/>one per position"]
  plain["Plaintext<br/>salt, byte length, data"]
  body["Body = plaintext + pads<br/>second half of the ciphertext"]

  e -- "times G" --> point
  e -- "times pk" --> secret
  pk -- "times e" --> secret
  secret -- "y(e·pk)" --> pads
  point -- "y(E)" --> pads
  pads -- "added" --> body
  plain -- "added" --> body
```

## Decrypting

The key holder receives `(E, body)`. It computes `sk·E`, which is the secret point, derives the
same pads, and subtracts:

```text
plaintext(i) = body(i) − pad(i)
```

Adding a number and subtracting it again
[returns the original](fields.md#arithmetic-on-a-clock), so the key holder reads exactly what the
sender encrypted. The Lean model proves this as `decrypt_encrypt`.

This way of encrypting is ElGamal's, in the variant that hashes the Diffie–Hellman secret into a
stream that masks the data. Only the hash and the curve are specific to this project.

## Never use the same `e` twice

The pads depend on `e`, on the key and on the position, and on nothing else. Two ciphertexts made
with the same `e` for the same key have the same ephemeral point and **the same pads**.
Subtracting one body from the other then cancels the pads:

```text
body(i) − body'(i) = (plaintext(i) + pad(i)) − (plaintext'(i) + pad(i))
                   = plaintext(i) − plaintext'(i)
```

Anyone who sees both ciphertexts learns the difference of the two plaintexts, element by element,
without any key. If one plaintext is known or guessed, the other falls out entirely.

With small numbers: suppose the pads are `20, 21, 22`, and two plaintexts `7, 11, 13` and
`9, 50, 3` are masked with them. The bodies are `27, 32, 35` and `29, 71, 25`. The second body
minus the first is `2, 39, −10`: exactly the second plaintext minus the first.

The rule is absolute: **a fresh random `e` for every ciphertext.** The secrecy of the scheme is
the secrecy of pads that are used once.

## The salt, and what it is for

The first element of every plaintext is a random field element, the **salt**. It answers a
different threat from the one above.

The sender publishes the hash `h` of the plaintext; that is the whole point of the project.
Without a salt, anyone could hash every plausible plaintext and compare with `h`: when the data
is a date, an amount or a yes-or-no answer, there are few candidates and the search succeeds at
once. With a random salt hashed together with the data, the candidates are too many to try. The
[next page](hashes.md#guessing-when-there-are-few-possibilities) shows this in detail.

The salt is part of the plaintext, so the key holder gets it by decrypting, and can recompute `h`.

The salt does not repair a reused `e`; the two rules protect against different things.

## Doing it with the commands

A reader who has followed the page can run each rule on the downloadable program, with real numbers
in place of small ones. [Run the whole flow from the download](../project/construction.md#run-the-whole-flow-from-the-download)
shows all the commands together; this is what each one stands for here.

- **A fresh secret every time.** `keygen` draws the key holder's secret key from the operating
  system, and `prepare-hash` draws a new salt for the data it hashes; neither accepts a value
  from the person running it. `encrypt-prove` draws the ephemeral scalar `e` the same way, so two
  runs on one file give two ciphertexts with two ephemeral points, and nobody can make it reuse
  an `e`. The [byte format](../project/byte-format.md#the-commands) lists the commands and their files.
- **One salt for one commitment.** `prepare-hash` writes the plaintext hash to publish and a private
  salt record. Running `encrypt-prove` twice with the same salt record and the same hash file
  commits to the same data twice: the plaintext hash in the public inputs is the same, and the
  ciphertexts and proofs differ because each run draws its own `e`. A hash that is not the hash of
  this data under this salt is refused before anything is written.
- **A checked opening.** `decrypt` does what [Decrypting](#decrypting) describes, then hashes what it
  recovered and compares the result with the published plaintext hash before it writes a byte.
  With another key holder's secret key, or with another hash, the check fails, the command says so
  and writes nothing. One other secret key opens the ciphertext: the negated one, because
  the pads use only the y coordinate of the secret point, which a point and its negation share.

## What this encryption does not give

- **No proof of secrecy in the model.** The Lean model proves that decryption returns what was
  encrypted. It does not prove that a ciphertext hides its plaintext. That rests on two standard
  assumptions that are not modelled: that the secret point cannot be computed from the public
  ones on Jubjub, and that Poseidon's outputs look random to anyone who lacks the secret point.
  See [Premises and limits](../project/premises.md#what-the-model-does-not-claim).
- **No protection against tampering by itself.** Adding `1` to a body element adds `1` to what
  the key holder decrypts. In this project the attestation closes that gap: the token's name
  commits to the body through its digest, so an altered body has no attestation. See
  [The construction, end to end](../project/construction.md#what-the-verifier-does).

## What to keep

- Sender and key holder both compute `e·pk = sk·E`; nobody else can.
- `pad(i) = Poseidon(1, y(e·pk), y(E), i)`, and the body is the plaintext plus the pads.
- A fresh `e` for every ciphertext, always.
- A random salt first, so that the public hash cannot be guessed.

Next: [Hash functions](hashes.md).
