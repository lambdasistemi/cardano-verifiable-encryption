# Tasks

## The mint-and-burn example from a download

- [ ] toy-policy-burns: the toy policy accepts a nonempty all-negative burn without a proof, and the mint history grows only by minted names of accepted transactions
- [ ] executable-runs-the-burn-example: `example burn` prints the four transactions with entries, verdict and mint history
- [ ] lean-evaluates-the-burn-example: Lean prints the same values from `VerifiableEncryption.Toy`
- [ ] release-check-compares-the-burn-example: `check-release` runs `example burn` from the archive in the clean root, compares it with Lean, and refuses an output that lost the mint
- [ ] erased-mint-recorded: the disposable executable that erases the mint on burn fails the comparison on the missing mint, and the restored one passes
- [ ] documentation-of-the-burn-example: README, `docs/index.md` and the burn walkthrough of the worked example
