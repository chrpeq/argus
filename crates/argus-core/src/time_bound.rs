//! Calendar time bounds for the `events` read adapters. The core `EventQuery` stays in epoch
//! seconds; the CLI and MCP adapters turn a typed bound into one with [`parse_bound`], so both
//! accept the same forms with the same meaning.
//!
//! Accepted forms — each is one instant, and both bounds stay inclusive:
//!
//! | form | example | meaning |
//! |---|---|---|
//! | epoch seconds | `1794209400` | that second |
//! | date | `2026-11-09` | midnight starting that day, at the configured offset |
//! | date and time | `2026-11-09 17:30`, `2026-11-09 17:30:15` | that minute or second, at the configured offset |
//! | with an offset | `2026-11-09T17:30:00+10:00`, `2026-11-09T07:30:00Z` | RFC 3339 instant |
//!
//! The separator is a space or `T`; seconds are optional; an offset is `Z` or `±HH:MM`. A form
//! without an offset uses the configuration's fixed `utc_offset` (default `+00:00`); a fixed offset
//! rather than a time-zone database keeps the parser dependency-free, so a zone with daylight
//! saving should pass explicit offsets. A date alone is never widened to the end of its day:
//! `--until 2026-11-09` ends at midnight starting 9 November, so a whole day is `--since D
//! --until 'D 23:59:59'`. Fractional and leap seconds are refused because the ledger stores whole
//! seconds.

use crate::error::{Error, Result};

/// The accepted forms, for help text and error messages.
pub const FORMS: &str = "epoch seconds, YYYY-MM-DD[ HH:MM[:SS]] (at the configured utc_offset), \
or RFC 3339 with an offset such as 2026-11-09T17:30:00+10:00";

fn invalid(s: &str, why: &str) -> Error {
    let shown: String = s.chars().take(64).collect();
    Error::Invalid(format!("time bound {shown:?}: {why}; accepted: {FORMS}"))
}

/// Days from 1970-01-01 to a proleptic Gregorian date (H. Hinnant's `days_from_civil`).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Exactly `n` ASCII digits at `b[at..]`, as a number.
fn digits(b: &[u8], at: usize, n: usize) -> Option<i64> {
    let part = b.get(at..at + n)?;
    part.iter()
        .all(u8::is_ascii_digit)
        .then(|| part.iter().fold(0, |acc, d| acc * 10 + i64::from(d - b'0')))
}

/// Proleptic Gregorian date and time of day for an instant shifted by `offset_secs`
/// (H. Hinnant's `civil_from_days`): `(year, month, day, hour, minute, second)`.
pub fn civil(epoch: i64, offset_secs: i64) -> (i64, i64, i64, i64, i64, i64) {
    let local = epoch + offset_secs;
    let days = local.div_euclid(86_400);
    let secs = local.rem_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d, secs / 3600, (secs % 3600) / 60, secs % 60)
}

/// `YYYY-MM-DD HH:MM:SSZ`, the UTC form the CLI prints in listings.
pub fn format_utc(epoch: i64) -> String {
    let (y, mo, d, h, mi, s) = civil(epoch, 0);
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}Z")
}

/// `yyyymmdd-hhmmss` at the configured `utc_offset`, for file names that sort by time.
pub fn format_stamp(epoch: i64) -> String {
    let (y, mo, d, h, mi, s) = civil(epoch, crate::config::get().utc_offset_secs);
    format!("{y:04}{mo:02}{d:02}-{h:02}{mi:02}{s:02}")
}

/// RFC 3339 at the configured `utc_offset`, such as `2026-11-09T17:30:00+10:00`.
pub fn format_rfc3339(epoch: i64) -> String {
    let offset = crate::config::get().utc_offset_secs;
    let (y, mo, d, h, mi, s) = civil(epoch, offset);
    let sign = if offset < 0 { '-' } else { '+' };
    let (oh, om) = (offset.abs() / 3600, (offset.abs() % 3600) / 60);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}{sign}{oh:02}:{om:02}")
}

/// One `events` bound as epoch seconds, from any accepted form (module docs).
pub fn parse_bound(s: &str) -> Result<i64> {
    let t = s.trim();
    if t.is_empty() {
        return Err(invalid(s, "empty"));
    }
    // a leading sign, as `i64::from_str` and so the earlier integer-only flags accepted (`+5`, `-5`)
    let numeric = t.strip_prefix(['-', '+']).unwrap_or(t);
    if !numeric.is_empty() && numeric.bytes().all(|c| c.is_ascii_digit()) {
        return t
            .parse::<i64>()
            .map_err(|_| invalid(s, "epoch seconds out of range"));
    }
    let b = t.as_bytes();
    let (y, m, d) = match (
        digits(b, 0, 4),
        b.get(4),
        digits(b, 5, 2),
        b.get(7),
        digits(b, 8, 2),
    ) {
        (Some(y), Some(b'-'), Some(m), Some(b'-'), Some(d)) => (y, m, d),
        _ => return Err(invalid(s, "expected YYYY-MM-DD")),
    };
    if !(1..=12).contains(&m) {
        return Err(invalid(s, "month must be 01-12"));
    }
    if d < 1 || d > days_in_month(y, m) {
        return Err(invalid(s, "no such day in that month"));
    }
    let (mut hh, mut mm, mut ss) = (0, 0, 0);
    let mut i = 10;
    if b.len() > i {
        if !matches!(b[i], b' ' | b'T' | b't') {
            return Err(invalid(s, "expected a space or T after the date"));
        }
        match (digits(b, i + 1, 2), b.get(i + 3), digits(b, i + 4, 2)) {
            (Some(h), Some(b':'), Some(mi)) => (hh, mm) = (h, mi),
            _ => return Err(invalid(s, "expected HH:MM after the date")),
        }
        i += 6;
        if b.get(i) == Some(&b':') {
            ss = digits(b, i + 1, 2).ok_or_else(|| invalid(s, "expected two-digit seconds"))?;
            i += 3;
        }
        if b.get(i) == Some(&b'.') {
            return Err(invalid(s, "fractional seconds are not accepted"));
        }
    }
    if hh > 23 || mm > 59 || ss > 59 {
        return Err(invalid(s, "time out of range (00:00:00-23:59:59)"));
    }
    let offset = match b.get(i..) {
        None | Some([]) => crate::config::get().utc_offset_secs,
        Some([b'Z' | b'z']) => 0,
        Some([sign @ (b'+' | b'-'), ..]) if b.len() == i + 6 && b[i + 3] == b':' => {
            match (digits(b, i + 1, 2), digits(b, i + 4, 2)) {
                (Some(oh), Some(om)) if oh <= 23 && om <= 59 => {
                    let o = oh * 3600 + om * 60;
                    if *sign == b'-' {
                        -o
                    } else {
                        o
                    }
                }
                _ => return Err(invalid(s, "offset out of range")),
            }
        }
        Some(_) => return Err(invalid(s, "unexpected text after the time")),
    };
    Ok(days_from_civil(y, m, d) * 86_400 + hh * 3600 + mm * 60 + ss - offset)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2026-11-09 17:30:00 at +10:00 (the unit-test configuration's offset) = 07:30:00 UTC.
    const T: i64 = 1_794_209_400;

    #[test]
    fn every_form_matches_its_epoch() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(parse_bound("1970-01-01T00:00:00Z").unwrap(), 0);
        for s in [
            "1794209400",
            " 1794209400 ",
            "2026-11-09 17:30",
            "2026-11-09 17:30:00",
            "2026-11-09T17:30",
            "2026-11-09T17:30:00+10:00",
            "2026-11-09t17:30:00+10:00",
            "2026-11-09T07:30:00Z",
            "2026-11-09T07:30:00z",
            "2026-11-09 07:30:00Z",
            "2026-11-09T09:30:00+02:00",
            "2026-11-08T23:00:00-08:30",
        ] {
            assert_eq!(parse_bound(s).unwrap(), T, "{s}");
        }
        assert_eq!(parse_bound("2026-11-09 17:30:15").unwrap(), T + 15);
        // a date alone is local midnight, never widened to the end of the day
        assert_eq!(
            parse_bound("2026-11-09").unwrap(),
            T - (17 * 3600 + 30 * 60)
        );
        assert_eq!(
            parse_bound("2026-11-09").unwrap(),
            parse_bound("2026-11-08T14:00:00Z").unwrap()
        );
        assert_eq!(
            parse_bound("2028-02-29").unwrap() + 86_400,
            parse_bound("2028-03-01").unwrap()
        );
        assert_eq!(parse_bound("2000-02-29 00:00").unwrap(), 951_746_400);
        assert_eq!(parse_bound("-5").unwrap(), -5);
        assert_eq!(parse_bound("+5").unwrap(), 5);
        assert_eq!(parse_bound("0").unwrap(), 0);
        assert_eq!(parse_bound("9999-12-31 23:59:59").unwrap(), 253_402_264_799);
    }

    #[test]
    fn formatting_inverts_parsing_at_the_configured_offset() {
        // the unit-test configuration fixes utc_offset at +10:00
        assert_eq!(format_utc(T), "2026-11-09 07:30:00Z");
        assert_eq!(format_rfc3339(T), "2026-11-09T17:30:00+10:00");
        assert_eq!(format_stamp(T), "20261109-173000");
        assert_eq!(parse_bound(&format_rfc3339(T)).unwrap(), T);
        assert_eq!(format_utc(0), "1970-01-01 00:00:00Z");
        assert_eq!(format_utc(-1), "1969-12-31 23:59:59Z");
        assert_eq!(format_utc(951_782_400), "2000-02-29 00:00:00Z");
        assert_eq!(format_utc(253_402_300_799), "9999-12-31 23:59:59Z");
    }

    #[test]
    fn malformed_or_impossible_bounds_are_errors() {
        for s in [
            "",
            "  ",
            "-",
            "+",
            "+-5",
            "1.5",
            "1e9",
            "99999999999999999999",
            "-99999999999999999999",
            "2026-11-9",
            "26-11-09",
            "2026/11/09",
            "2026-13-01",
            "2026-00-10",
            "2026-02-29",
            "1900-02-29",
            "2026-04-31",
            "2026-11-00",
            "2026-11-09 24:00",
            "2026-11-09 23:60",
            "2026-11-09 23:59:60",
            "2026-11-09 7:30",
            "2026-11-09 17",
            "2026-11-09 17:30:0",
            "2026-11-09T17:30:00.5Z",
            "2026-11-09T17:30:00+1000",
            "2026-11-09T17:30:00+10",
            "2026-11-09T17:30:00+24:00",
            "2026-11-09T17:30:00+10:60",
            "2026-11-09T17:30:00 +10:00",
            "2026-11-09T17:30:00Zjunk",
            "2026-11-09x",
            "２０２６-11-09",
            "yesterday",
        ] {
            let e = parse_bound(s).unwrap_err().to_string();
            assert!(e.contains("accepted:"), "{s:?}: {e}");
        }
    }
}
