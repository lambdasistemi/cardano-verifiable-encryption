//! The two files of the genesis that hold the start time.

const SHELLEY_MARK: &str = "PLACEHOLDER";
const BYRON_MARK: &str = "\"startTime\": 0";

/// The Shelley genesis with its start time set to `start_s` (seconds since the Unix epoch).
///
/// # Panics
///
/// When the source holds no placeholder to replace: a genesis that already has a start time is
/// not one this run may start.
pub fn shelley_with_start(source: &str, start_s: u64) -> String {
    assert!(
        source.contains(SHELLEY_MARK),
        "the Shelley genesis holds no {SHELLEY_MARK}"
    );
    source.replacen(SHELLEY_MARK, &iso_8601(start_s), 1)
}

/// The Byron genesis with its start time set to `start_s` (seconds since the Unix epoch).
///
/// # Panics
///
/// When the source holds no start time of zero to replace.
pub fn byron_with_start(source: &str, start_s: u64) -> String {
    assert!(
        source.contains(BYRON_MARK),
        "the Byron genesis holds no {BYRON_MARK}"
    );
    source.replacen(BYRON_MARK, &format!("\"startTime\": {start_s}"), 1)
}

/// `1970-01-01T00:00:00Z` for second zero, in UTC.
fn iso_8601(seconds: u64) -> String {
    let days = seconds / 86_400;
    let rest = seconds % 86_400;
    let (year, month, day) = civil_from_days(days as i64);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}

/// The proleptic Gregorian date of a day count from 1970-01-01.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * month_index + 2) / 5 + 1) as u32;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    } as u32;
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}
