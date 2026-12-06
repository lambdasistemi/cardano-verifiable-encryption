//! The small-number instance of the verifiable encryption model, evaluated with whole numbers, and
//! the reference arithmetic of the model.
//!
//! The toy modules are not secure: the "curve" is multiplication and the "proof" is the witness
//! itself. The reference modules share no code with them.

pub mod burn_example;
pub mod chain_commands;
pub mod check_run;
pub mod command;
pub mod example;
pub mod files;
pub mod json;
pub mod policy;
pub mod proving;
pub mod recheck_run;
pub use verifiable_encryption_reference as reference;
pub mod toy;
pub mod verify_command;
