//! The transactions that publish the recipient's policy once and mint under it.
//!
//! A publication puts the applied policy in an output that nobody can spend, as the reference
//! script of that output. A mint names that output as a reference input, carries no script, and
//! writes the redeemer the policy reads together with the execution units that Aiken's `uplc`
//! computed for the very bytes of the transaction. Both are built with Pallas, and both leave the
//! witnesses to whoever signs: a transaction is written unsigned unless a key file is named for a test
//! network.
//!
//! The crate reads documents and returns bytes. Files, the archive and what is said to the sender are
//! the command line's.

pub mod build;
pub mod documents;
pub mod inspect;
pub mod mint;
pub mod network;
pub mod publication;
pub mod signing;
pub mod source;
