//! A mint is confirmed when at least three blocks follow its inclusion block.

use verifiable_encryption_history::{confirmation, Confirmation};

#[test]
fn zero_one_and_two_blocks_after_are_pending_and_three_and_four_are_confirmed() {
    let table = [
        (0, Confirmation::Pending),
        (1, Confirmation::Pending),
        (2, Confirmation::Pending),
        (3, Confirmation::Confirmed),
        (4, Confirmation::Confirmed),
        (1_000, Confirmation::Confirmed),
        (u64::MAX, Confirmation::Confirmed),
    ];
    for (blocks_after, expected) in table {
        assert_eq!(
            confirmation(blocks_after),
            expected,
            "{blocks_after} blocks after"
        );
    }
}
