//! The history of a Cardano chain as a verifier needs it: the blocks of the followed chain, the
//! mints in them, the rule that says when a mint is confirmed, and the query that asks them of an
//! index running as a separate process.

pub mod confirmation;
pub mod follow;
pub mod index;
pub mod lookup;
pub mod protocol;
pub mod serve;

pub use confirmation::{confirmation, Confirmation, CONFIRMATION_BLOCKS};
