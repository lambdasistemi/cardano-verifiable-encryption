import VerifiableEncryption

/-! Prints every mint of the worked example of
`VerifiableEncryption/CheckpointAttestationToy.lean`, one line for each mint,
oldest first: the checkpoint identity, the position, the one-time public key,
its path, the name, what the derived secret recovers and the plaintext hash.
The same rows are checked by the kernel in `Toy.the_worked_example_prints`. -/

open VerifiableEncryption.Checkpoints.Toy

#eval show IO Unit from do
  match ran worked with
  | none => throw (IO.userError "the worked example was refused")
  | some s =>
    for row in rows s do
      IO.println s!"checkpoint identity {row.identity}, position {row.position}, \
        public key {row.key}, path {row.path}, name {repr row.name}, \
        recovered {row.recovered}, plaintext hash {row.plaintextHash}"
