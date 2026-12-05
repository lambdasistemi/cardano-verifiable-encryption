//! Slot arithmetic: which slot a moment falls in and how long until a given point of a slot.

/// The slots of a network that started at `start_ms` (milliseconds since the Unix epoch), each
/// `slot_ms` long.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotClock {
    pub start_ms: u64,
    pub slot_ms: u64,
}

impl SlotClock {
    /// The slot that holds `now_ms`, or nothing before the network started.
    pub fn slot_at(&self, now_ms: u64) -> Option<u64> {
        now_ms
            .checked_sub(self.start_ms)
            .map(|elapsed| elapsed / self.slot_ms)
    }

    /// How far into its slot `now_ms` is, or nothing before the network started.
    pub fn offset_ms(&self, now_ms: u64) -> Option<u64> {
        now_ms
            .checked_sub(self.start_ms)
            .map(|elapsed| elapsed % self.slot_ms)
    }

    /// Milliseconds from `now_ms` to the next moment that is `phase_ms` into a slot (zero when it
    /// is that moment now). Before the network started, the wait is to `phase_ms` into slot zero.
    pub fn wait_until_phase(&self, now_ms: u64, phase_ms: u64) -> u64 {
        match self.offset_ms(now_ms) {
            None => self.start_ms + phase_ms - now_ms,
            Some(offset) => (phase_ms + self.slot_ms - offset) % self.slot_ms,
        }
    }
}
