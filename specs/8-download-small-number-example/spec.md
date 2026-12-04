# Download and run the small-number example

Issue: https://github.com/lambdasistemi/cardano-verifiable-encryption/issues/8

Position relative to the Lean model: below it. The example evaluates definitions that already
exist in `VerifiableEncryption.Toy`; no definition or theorem of the model changes.

## The reader's story

A reader with an x86-64 Linux machine and none of Lean, Rust or Nix downloads one archive and its
checksum file from the project's prerelease page, checks the archive against the checksum, unpacks
it and runs `verifiable-encryption example`. The program prints the numbers the key holder recovers,
the name the honest attestation mints and two requests the policy refuses. Each value is the one
Lean evaluates for the toy instance. A damaged download fails the checksum check before anything
runs.

## What the reader observes

- **Recovered numbers.** `7, 11, 13`: what the key holder with secret `3` recovers from the
  ciphertext `(5, [27, 32, 35])` (`decrypt toy sk ct`).
- **Minted name.** `(5, [27, 32, 35], 7081)`: the name of the honest request, which the policy for
  key `3` accepts (`request.name toy toyProofs`, `Toy.one_mint_is_reachable`).
- **Two refused requests.** The honest request presented to the policy of key `4`
  (`Toy.other_key_is_refused`), and the same request claiming the hash `0` under key `3`
  (`Toy.wrong_hash_is_refused`). For each, the policy's key, the request's ephemeral point, body
  digest and claimed hash, and the verdict: refused.
- **A damaged download is refused.** A changed byte in the archive makes the checksum check fail.
- **The archive carries** the executable, installation instructions, the Apache-2.0 licence, the
  version and the revision it was built from.

## Requirements

- **The program computes, it does not recite.** The executable evaluates the toy primitives (pad,
  mask, unmask, hash, name, the circuit relation with the witness checked in the clear, and the
  policy) from the inputs secret `3`, ephemeral scalar `5`, plaintext `[7, 11, 13]`. No printed
  value is a literal copied from Lean. Arithmetic follows the toy's whole numbers: subtraction
  stops at zero, and an overflow is an error, never a wrapped value.
- **The expected values come from Lean.** The comparison reads values that Lean evaluates at build
  time from `VerifiableEncryption.Toy`, never values typed by hand.
- **The comparison is per value.** It compares recovered numbers, name, and for each refused
  request its key, ephemeral point, body digest, claimed hash and verdict. A difference is reported
  by naming the value and both sides.
- **A clean root.** The release check unpacks the archive into a root holding only the archive's
  contents, with no Nix store, no checkout and no build tools, and runs the executable there with an
  empty environment.
- **Negative cases stay in the check.** Changing one expected recovered number makes the comparison
  fail on that number; a damaged archive fails the checksum check; a program that needs the Nix
  store fails to run in the clean root.
- **One command for each check.** `just check-release` builds the flake check `check-release` under
  `checks.x86_64-linux`; `just ci` includes it; a hosted job runs it.
- **Prerelease.** Pushing a tag `v0.1.0-pre.N` builds the archive and checksum file with Nix,
  publishes them as a prerelease, and then checks the published download. `just check-published TAG`
  downloads the published archive and checksum file, checks the archive against them, compares its
  checksum with the archive built at the tag's revision, and runs it in the same clean root.
- **Reproducible archive.** Two builds of the archive at one revision are byte-identical, so a
  checksum computed by the maintainer matches the published one.
- **Documentation in the same diff.** "What exists today" in `README.md` and `docs/index.md`, the
  download instructions in `docs/project/worked-example.md`, the comparison in
  `docs/project/lean-model.md`, a link to the download from the fixed-key part of the worked
  example, and a plain statement that this example is for teaching and is not the planned preprod
  commands.

## Not in this ticket

Real cryptography, setup keys, chain access, other platforms than x86-64 Linux, the mint-and-burn
example (issue 10).
