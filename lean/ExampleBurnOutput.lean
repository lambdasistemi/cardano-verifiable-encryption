import VerifiableEncryption

/-! Prints the values of the mint-and-burn example as `VerifiableEncryption/Toy.lean` evaluates
them, one `label: value` line each. Four transactions run in order from an empty mint history
under the policy of the toy key: the honest mint, the burn of that token, a burn of nothing and a
burn that also mints (`Toy.mint_then_burn_is_reachable`, `Toy.empty_burn_is_refused`,
`Toy.burn_with_a_mint_is_refused`). For each, the entries the policy sees, its verdict, and the
mint history after the transaction: the history grows by `mintedNames` when the policy accepts
(`Step.transact`) and stays as it was when it refuses. The released program prints the same
labels, and a check compares the two value by value. -/

open VerifiableEncryption VerifiableEncryption.Toy

def verdict (accepted : Bool) : String :=
  if accepted then "accepted" else "refused"

/-- The history after one transaction: extended by the minted names when the policy accepts it,
unchanged when it refuses. -/
def after (history : Ledger toy) (redeemer : Redeemer toy toyProofs) (entries : Entries toy) :
    Ledger toy :=
  if policy toy toyProofs key redeemer entries then history ++ mintedNames toy entries
  else history

def transact (label : String) (history : Ledger toy) (redeemer : Redeemer toy toyProofs)
    (entries : Entries toy) : IO (Ledger toy) := do
  let next := after history redeemer entries
  IO.println s!"{label}, entries: {repr entries}"
  IO.println s!"{label}, verdict: {verdict (policy toy toyProofs key redeemer entries)}"
  IO.println s!"{label}, mint history: {repr next}"
  pure next

#eval show IO Unit from do
  let n := request.name toy toyProofs
  let history ← transact "mint" [] (.attest request) [(n, 1)]
  let history ← transact "burn" history .burn [(n, -1)]
  let history ← transact "empty burn" history .burn []
  let _ ← transact "burn with a mint" history .burn [(n, -1), ((0, [], 0), 1)]
