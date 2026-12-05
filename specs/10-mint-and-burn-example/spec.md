# Run the mint-and-burn example from the download

Issue: https://github.com/lambdasistemi/cardano-verifiable-encryption/issues/10

Position relative to the Lean model: inside it, at revision `d0c371b`. The example evaluates
`VerifiableEncryption.policy`, `VerifiableEncryption.mintedNames` and the ledger step
`VerifiableEncryption.Step.transact`, and shows the examples `Toy.mint_then_burn_is_reachable`,
`Toy.burn_after_mint_keeps_the_attestation`, `Toy.burn_with_a_mint_is_refused` and
`Toy.empty_burn_is_refused`, whose general statement is `VerifiableEncryption.burn_keeps_the_ledger`.
No definition or theorem of the model changes.

## The reader's story

A reader who has downloaded and unpacked the archive of the small-number example runs
`verifiable-encryption example burn`. The program mints the teaching token, burns it, and then
presents two transactions the policy refuses: a burn of nothing, and a burn that also mints another
name. For each transaction it prints the entries the policy sees, the policy's verdict and the mint
history after the transaction. After the accepted burn the mint history still holds the name of the
earlier mint. Every value is the one Lean evaluates for the toy instance.

## What the reader observes

Write `N` for the name `(5, [27, 32, 35], 7081)` of the honest request. The four transactions run in
order from an empty mint history. A transaction the policy refuses leaves the history as it was.

| Transaction | Entries | Verdict | Mint history after it |
|---|---|---|---|
| `mint` | `N: +1`, the honest request | accepted | `[N]` |
| `burn` | `N: -1` | accepted | `[N]` |
| `empty burn` | none | refused | `[N]` |
| `burn with a mint` | `N: -1` and `(0, [], 0): +1` | refused | `[N]` |

Each transaction prints three lines, `<transaction>, entries: …`, `<transaction>, verdict: …` and
`<transaction>, mint history: …`, with the four transaction names of the table as written. The
`mint` lines and the `burn` lines are separate, so the accepted burn and the earlier mint are shown
apart. Names, entries and histories are written as Lean's `repr` writes them.

## Requirements

- **The program computes, it does not recite.** The toy policy gains its burn branch: a burn is
  accepted when its entries are not empty and every quantity is strictly negative, with no proof.
  The mint history grows by the names of the positive entries of an accepted transaction, and only
  by them. No printed value is a literal copied from Lean.
- **The expected values come from Lean.** Lean evaluates the four transactions from
  `VerifiableEncryption.Toy` at build time, with the model's `policy` and `mintedNames`, never with
  values typed by hand.
- **The comparison is per value**, by the comparison the small-number example already uses: a
  missing, extra or different value is named with both sides.
- **In the archive, in a clean root.** `check-release` runs `example burn` from the unpacked archive
  in the same clean root and empty environment as `example`, and compares it with Lean. `example`
  prints what it printed before.
- **Negative case kept in the check.** A copy of the program's `example burn` output whose
  `burn, mint history` no longer holds `N` is refused, the comparison naming `burn, mint history`
  with both sides.
- **The deliberate break, recorded.** In a disposable copy of the source, the program's burn erases
  the burned name from the mint history. Run from that executable, the comparison fails on the
  missing mint; after restoring the executable it passes. The pull request quotes both runs under
  "How to verify".
- **Documentation in the same diff.** The README and `docs/index.md` name `example burn` beside
  `example` where they describe the program, and link to the burn walkthrough; the burn
  walkthrough "Two tokens, and burns" in `docs/project/worked-example.md` says how to run it from
  the download and what it prints.

## Refusals

- `example` followed by anything other than nothing or `burn` prints the usage on standard error
  and exits non-zero.

## Not in this ticket

Lean changes, an Aiken policy, a transaction on Cardano, other burn shapes than the four above.
