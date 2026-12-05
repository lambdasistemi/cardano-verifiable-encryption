//! The start time written into the two genesis files.

use verifiable_encryption_local_network::genesis::{byron_with_start, shelley_with_start};

const SHELLEY: &str = "{\n    \"slotLength\": 2,\n    \"systemStart\": \"PLACEHOLDER\",\n    \"networkMagic\": 42\n}\n";
const BYRON: &str = "{ \"bootStakeholders\": {}\n, \"startTime\": 0\n, \"protocolConsts\": { \"k\": 300 , \"protocolMagic\": 42 }\n}\n";

#[test]
fn the_shelley_start_time_is_the_date_of_the_second_and_nothing_else_changes() {
    // The expected dates are those of `date -u -d @SECONDS +%Y-%m-%dT%H:%M:%SZ`.
    let table = [
        (0, "1970-01-01T00:00:00Z"),
        (86_399, "1970-01-01T23:59:59Z"),
        (951_782_400, "2000-02-29T00:00:00Z"),
        (1_767_225_600, "2026-01-01T00:00:00Z"),
        (1_800_000_000, "2027-01-15T08:00:00Z"),
        (4_107_542_400, "2100-03-01T00:00:00Z"),
    ];
    for (seconds, date) in table {
        let patched = shelley_with_start(SHELLEY, seconds);
        assert_eq!(
            patched,
            SHELLEY.replace("PLACEHOLDER", date),
            "at {seconds}"
        );
    }
}

#[test]
fn the_byron_start_time_is_the_second_and_nothing_else_changes() {
    let patched = byron_with_start(BYRON, 1_800_000_000);
    assert_eq!(
        patched,
        BYRON.replace("\"startTime\": 0", "\"startTime\": 1800000000")
    );
}

#[test]
fn a_genesis_without_the_value_to_replace_is_not_patched_silently() {
    assert_ne!(shelley_with_start(SHELLEY, 5), SHELLEY);
    let already_set = SHELLEY.replace("PLACEHOLDER", "2027-01-15T08:00:00Z");
    assert!(std::panic::catch_unwind(|| shelley_with_start(&already_set, 5)).is_err());
    assert!(std::panic::catch_unwind(|| byron_with_start("{}", 5)).is_err());
}
