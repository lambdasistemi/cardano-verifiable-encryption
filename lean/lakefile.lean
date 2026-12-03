import Lake
open Lake DSL

package «verifiable-encryption»

@[default_target]
lean_lib VerifiableEncryption

/-- Prints the axioms of every main theorem; the check rejects `sorryAx`. -/
lean_lib Axioms where
  roots := #[`Axioms]
