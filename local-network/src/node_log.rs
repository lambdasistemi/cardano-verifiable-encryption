//! What the log of the node says about the blocks it forged and about its forging switch.

/// A block the node forged and adopted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdoptedBlock {
    pub slot: u64,
    pub hash: String,
}

const ADOPTED: &str = "Adopted block forged in slot ";
const ENABLED: &str = "block forging reconfiguration: Enabling block forging";
const DISABLED: &str = "block forging reconfiguration: Disabling block forging";

/// Every block the log says the node adopted after forging it, in the order of the log.
pub fn adopted_blocks(log: &str) -> Vec<AdoptedBlock> {
    log.lines()
        .filter_map(|line| {
            let rest = &line[line.find(ADOPTED)? + ADOPTED.len()..];
            let (slot, hash) = rest.split_once(": ")?;
            Some(AdoptedBlock {
                slot: slot.parse().ok()?,
                hash: hash.trim().to_string(),
            })
        })
        .collect()
}

/// How many times the log says the node enabled and disabled forging, in that order.
pub fn forging_switches(log: &str) -> (usize, usize) {
    let count = |mark: &str| log.lines().filter(|line| line.contains(mark)).count();
    (count(ENABLED), count(DISABLED))
}
