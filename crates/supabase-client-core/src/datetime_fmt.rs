//! Text forms of date/time values sent to PostgREST and returned from
//! direct-SQL rows.
//!
//! Not part of the stable API (`#[doc(hidden)]`): shared by the query crate
//! and the direct-SQL row conversion. The functions take plain components so
//! this crate needs no date/time dependency of its own.
//!
//! The output matches what the crate produced when it used `chrono`, so the
//! bytes on the wire did not change in the move to `time`:
//!
//! - date: `YYYY-MM-DD`; years outside `0..=9999` get an explicit sign
//!   and at least four digits (`-0001-01-01`, `+10000-01-01`).
//! - time: `HH:MM:SS`, then the fraction with the fewest SI digits that hold
//!   it exactly: none when zero, else 3 (millis), 6 (micros) or 9 (nanos).
//! - timestamp: `<date> <time>` (space separator).
//! - timestamptz: `<date>T<time><offset>` with offset `+HH:MM` (`+00:00`
//!   for UTC, never `Z`), the same as chrono's `DateTime::to_rfc3339()`.

use std::fmt::Write;

/// Format a calendar date as `YYYY-MM-DD`.
pub fn date(year: i32, month: u8, day: u8) -> String {
    let mut out = String::with_capacity(10);
    write_date(&mut out, year, month, day);
    out
}

/// Format a time of day as `HH:MM:SS[.fff|.ffffff|.fffffffff]`.
pub fn time(hour: u8, minute: u8, second: u8, nanosecond: u32) -> String {
    let mut out = String::with_capacity(18);
    write_time(&mut out, hour, minute, second, nanosecond);
    out
}

/// Append `YYYY-MM-DD` to `out`.
pub fn write_date(out: &mut String, year: i32, month: u8, day: u8) {
    if (0..=9999).contains(&year) {
        let _ = write!(out, "{year:04}");
    } else {
        // ISO 8601 requires the explicit sign for out-of-range years.
        let _ = write!(out, "{year:+05}");
    }
    let _ = write!(out, "-{month:02}-{day:02}");
}

/// Append `HH:MM:SS` plus the shortest exact SI fraction to `out`.
pub fn write_time(out: &mut String, hour: u8, minute: u8, second: u8, nanosecond: u32) {
    let _ = write!(out, "{hour:02}:{minute:02}:{second:02}");
    if nanosecond == 0 {
        // No fraction.
    } else if nanosecond.is_multiple_of(1_000_000) {
        let _ = write!(out, ".{:03}", nanosecond / 1_000_000);
    } else if nanosecond.is_multiple_of(1_000) {
        let _ = write!(out, ".{:06}", nanosecond / 1_000);
    } else {
        let _ = write!(out, ".{nanosecond:09}");
    }
}

/// Append a UTC offset as `+HH:MM` / `-HH:MM` to `out` (seconds dropped).
pub fn write_offset(out: &mut String, offset_seconds: i32) {
    let sign = if offset_seconds < 0 { '-' } else { '+' };
    let abs = offset_seconds.unsigned_abs();
    let _ = write!(out, "{sign}{:02}:{:02}", abs / 3600, (abs / 60) % 60);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn date_matches_chrono_display() {
        assert_eq!(date(2024, 1, 15), "2024-01-15");
        assert_eq!(date(5, 3, 9), "0005-03-09");
        assert_eq!(date(-1, 1, 1), "-0001-01-01");
        assert_eq!(date(10000, 1, 1), "+10000-01-01");
    }

    #[test]
    fn time_uses_shortest_si_fraction() {
        assert_eq!(time(10, 30, 0, 0), "10:30:00");
        assert_eq!(time(10, 30, 0, 100_000_000), "10:30:00.100");
        assert_eq!(time(10, 30, 0, 123_000_000), "10:30:00.123");
        assert_eq!(time(10, 30, 0, 123_456_000), "10:30:00.123456");
        assert_eq!(time(10, 30, 0, 1_000), "10:30:00.000001");
        assert_eq!(time(10, 30, 0, 123_456_789), "10:30:00.123456789");
        assert_eq!(time(23, 59, 59, 1), "23:59:59.000000001");
    }

    #[test]
    fn offset_is_colon_separated() {
        let mut s = String::new();
        write_offset(&mut s, 0);
        assert_eq!(s, "+00:00");
        s.clear();
        write_offset(&mut s, -(5 * 3600 + 30 * 60));
        assert_eq!(s, "-05:30");
        s.clear();
        write_offset(&mut s, 9 * 3600);
        assert_eq!(s, "+09:00");
    }
}
