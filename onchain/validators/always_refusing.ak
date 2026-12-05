use cardano/transaction.{OutputReference, Transaction}

/// The script that locks the output the recipient's policy is published in. It refuses every
/// spend, so the reference script stays available to every transaction that names it, and no one
/// can spend the output to take the script away. It has no parameter and reads nothing.
validator always_refusing {
  spend(
    _datum: Option<Data>,
    _redeemer: Data,
    _output_reference: OutputReference,
    _transaction: Transaction,
  ) {
    False
  }

  else(_) {
    fail
  }
}
