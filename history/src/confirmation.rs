//! When a mint counts as confirmed.

/// How many blocks must follow the inclusion block, on the chain that ends at the tip, before a
/// mint is confirmed.
pub const CONFIRMATION_BLOCKS: u64 = 3;

/// The answer of the confirmation rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confirmation {
    /// Fewer than [`CONFIRMATION_BLOCKS`] blocks follow the inclusion block.
    Pending,
    /// At least [`CONFIRMATION_BLOCKS`] blocks follow the inclusion block.
    Confirmed,
}

/// The one rule both history sources use: `blocks_after` is the count of blocks after the
/// inclusion block on the chain that ends at the tip.
pub fn confirmation(blocks_after: u64) -> Confirmation {
    if blocks_after >= CONFIRMATION_BLOCKS {
        Confirmation::Confirmed
    } else {
        Confirmation::Pending
    }
}
