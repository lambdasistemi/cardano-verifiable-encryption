import VerifiableEncryption

/-! Prints the values of the small-number example as `VerifiableEncryption/Toy.lean`
evaluates them, one `label: value` line each: what the key holder recovers, the name the honest
request mints, and the policy's verdict on the honest request and on the requests of
`Toy.other_key_is_refused` and `Toy.wrong_hash_is_refused`. The released program prints the same
labels, and a check compares the two value by value. -/

open VerifiableEncryption VerifiableEncryption.Toy

def verdict (accepted : Bool) : String :=
  if accepted then "accepted" else "refused"

def printRequest (label : String) (policyKey : Nat) (r : MintRequest toy toyProofs)
    (accepted : Bool) : IO Unit := do
  IO.println s!"{label}, policy key: {policyKey}"
  IO.println s!"{label}, ephemeral point: {r.ephemeral}"
  IO.println s!"{label}, body digest: {r.bodyDigest}"
  IO.println s!"{label}, claimed hash: {r.plaintextHash}"
  IO.println s!"{label}, verdict: {verdict accepted}"

#eval show IO Unit from do
  let recovered := decrypt toy sk ct
  for (n, i) in recovered.zip (List.range recovered.length) do
    IO.println s!"recovered number {i + 1}: {n}"
  IO.println s!"minted name: {repr (request.name toy toyProofs)}"
  let honestEntries : Entries toy := [(request.name toy toyProofs, 1)]
  printRequest "honest request" key request
    (policy toy toyProofs key (.attest request) honestEntries)
  let otherKey := toy.publicKey 4
  printRequest "request to the policy of another key" otherKey request
    (policy toy toyProofs otherKey (.attest request) honestEntries)
  let bad : MintRequest toy toyProofs := { request with plaintextHash := 0 }
  printRequest "request claiming the wrong hash" key bad
    (policy toy toyProofs key (.attest bad) [(bad.name toy toyProofs, 1)])
