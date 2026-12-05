//! Which slot a moment falls in, and how long until a point of a slot.

use verifiable_encryption_local_network::clock::SlotClock;

const CLOCK: SlotClock = SlotClock {
    start_ms: 10_000,
    slot_ms: 2_000,
};

#[test]
fn a_moment_before_the_start_is_in_no_slot() {
    // The same clock places the first moment of the network in slot zero.
    assert_eq!(CLOCK.slot_at(10_000), Some(0));
    assert_eq!(CLOCK.slot_at(9_999), None);
    assert_eq!(CLOCK.offset_ms(9_999), None);
}

#[test]
fn the_slot_and_the_offset_into_it_follow_from_the_start() {
    let table = [
        (10_000, 0, 0),
        (11_999, 0, 1_999),
        (12_000, 1, 0),
        (13_500, 1, 1_500),
        (13_999, 1, 1_999),
        (110_000, 50, 0),
    ];
    for (now, slot, offset) in table {
        assert_eq!(CLOCK.slot_at(now), Some(slot), "slot at {now}");
        assert_eq!(CLOCK.offset_ms(now), Some(offset), "offset at {now}");
    }
}

#[test]
fn the_wait_is_to_the_next_moment_at_the_phase_of_a_slot() {
    let table = [
        // (now, phase, wait)
        (13_500, 300, 800), // the slot ends at 14_000, the phase is 300 into the next
        (13_100, 300, 1_200), // already past the phase of this slot: the next slot's
        (12_300, 300, 0),   // exactly there
        (12_100, 300, 200), // before the phase of this slot
        (9_000, 300, 1_300), // before the start: the phase of slot zero
    ];
    for (now, phase, wait) in table {
        assert_eq!(
            CLOCK.wait_until_phase(now, phase),
            wait,
            "now {now}, phase {phase}"
        );
    }
}
