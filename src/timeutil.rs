//! Time helpers: RFC 3339 parsing and the clamps applied to server-supplied
//! durations.
//!
//! The date arithmetic is Howard Hinnant's `days_from_civil` algorithm, which
//! is exact for the whole proleptic Gregorian calendar - including the
//! century rules. The previous approximation (`(y - 1969) / 4`) added the
//! current year's leap day unconditionally, so every date from 1 March to 31
//! December of a leap year came out one day early.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Lower bound for a session lifetime, in seconds.
///
/// A non-positive or very small `expires_in` would place `expires_at` inside
/// the pre-emptive refresh window, so every request would re-exchange (a
/// refresh storm). The floor is comfortably above `SESSION_REFRESH_WINDOW`.
const MIN_EXPIRES_IN: i64 = 600;

/// Upper bound for a session lifetime, in seconds (24 h).
const MAX_EXPIRES_IN: i64 = 24 * 60 * 60;

/// Upper bound for a quarantine period (24 h). Without it, one absurd
/// `expires_at` from the backend parks the background refresh effectively
/// forever.
pub(crate) const MAX_QUARANTINE: Duration = Duration::from_secs(24 * 60 * 60);

/// Fallback quarantine period when `expires_at` is missing or unparseable.
pub(crate) const DEFAULT_QUARANTINE: Duration = Duration::from_secs(600);

/// Clamp the backend's `expires_in` (seconds) to a sane window.
pub(crate) fn clamp_expires_in(expires_in: i64) -> u64 {
    expires_in.clamp(MIN_EXPIRES_IN, MAX_EXPIRES_IN) as u64
}

/// Bounds accepted years so `days_from_civil` and second multiplication can
/// never overflow `i64`.
const MIN_YEAR: i64 = 0;
const MAX_YEAR: i64 = 999_999;

/// Days from the Unix epoch for a proleptic Gregorian calendar date.
///
/// Exact for all years, including the 100/400 century rules.
fn days_from_civil(y: i64, m: i64, d: i64) -> Option<i64> {
    if !(MIN_YEAR..=MAX_YEAR).contains(&y) {
        return None;
    }
    let y = y.checked_sub(i64::from(m <= 2))?;
    let era = if y >= 0 { y } else { y.checked_sub(399)? } / 400;
    let yoe = y.checked_sub(era.checked_mul(400)?)?; // [0, 399]
    let mp = (m + if m > 2 { -3 } else { 9 }) % 12; // Mar = 0 ... Feb = 11
    let doy = (153 * mp + 2) / 5 + d - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era.checked_mul(146_097)?
        .checked_add(doe)?
        .checked_sub(719_468)
}

fn is_leap_year(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

fn days_in_month(y: i64, mo: i64) -> Option<i64> {
    Some(match mo {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(y) {
                29
            } else {
                28
            }
        }
        _ => return None,
    })
}

fn parse_ascii_u64(s: &str) -> Option<i64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<i64>().ok()
}

/// Parse an RFC 3339 timestamp into seconds since the Unix epoch.
///
/// Requires an explicit timezone designator: `Z`/`z` or a numeric offset in
/// `+HH:MM` / `+HHMM` form. Fractional seconds are validated as ASCII digits
/// and truncated to whole seconds. Returns `None` if the input is not a
/// well-formed timestamp.
pub(crate) fn parse_rfc3339_epoch_secs(s: &str) -> Option<i64> {
    let s = s.trim();
    if !s.is_ascii() {
        return None;
    }
    let (s, offset_secs) = split_offset(s)?;
    let (date, time) = s.split_once('T').or_else(|| s.split_once('t'))?;
    let time = match time.split_once('.') {
        Some((whole, frac)) => {
            if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            whole
        }
        None => time,
    };

    let mut dp = date.split('-');
    let y = parse_ascii_u64(dp.next()?)?;
    let mo = parse_ascii_u64(dp.next()?)?;
    let d = parse_ascii_u64(dp.next()?)?;
    if dp.next().is_some() || !(MIN_YEAR..=MAX_YEAR).contains(&y) {
        return None;
    }
    let max_day = days_in_month(y, mo)?;
    if !(1..=max_day).contains(&d) {
        return None;
    }

    let mut tp = time.split(':');
    let h = parse_ascii_u64(tp.next()?)?;
    let min = parse_ascii_u64(tp.next()?)?;
    let sec = parse_ascii_u64(tp.next()?)?;
    if tp.next().is_some()
        || !(0..24).contains(&h)
        || !(0..60).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return None;
    }

    let days = days_from_civil(y, mo, d)?;
    days.checked_mul(86_400)?
        .checked_add(h * 3_600 + min * 60 + sec)?
        .checked_sub(offset_secs)
}

/// Split a trailing UTC designator or numeric offset off an RFC 3339 string.
///
/// Requires an explicit timezone suffix (`Z`/`z` or `+/-HH:MM` / `+/-HHMM`).
/// Returns the remaining local date-time and the offset in seconds east of UTC,
/// which the caller subtracts.
fn split_offset(s: &str) -> Option<(&str, i64)> {
    if !s.is_ascii() {
        return None;
    }
    if let Some(rest) = s.strip_suffix('Z').or_else(|| s.strip_suffix('z')) {
        return Some((rest, 0));
    }
    // Search from the right, but not past the 'T': a '-' in the date is not a
    // sign. RFC 3339 offsets are at most 6 characters (`+HH:MM`).
    let i = s
        .rfind(['+', '-'])
        .filter(|&i| i + 1 < s.len() && s[..i].contains(['T', 't']) && s.len() - i <= 6)?;
    let east = s.as_bytes()[i] == b'+';
    let digits = &s[i + 1..];
    let (hh, mm) = match digits.len() {
        5 if digits.as_bytes()[2] == b':' => (&digits[..2], &digits[3..]),
        4 => (&digits[..2], &digits[2..]),
        _ => return None,
    };
    let h = parse_ascii_u64(hh)?;
    let m = parse_ascii_u64(mm)?;
    if !(0..24).contains(&h) || !(0..60).contains(&m) {
        return None;
    }
    let secs = h * 3_600 + m * 60;
    Some((&s[..i], if east { secs } else { -secs }))
}

/// Convert an RFC 3339 UTC timestamp into a future `Instant`, clamped to
/// `max`.
///
/// Returns `None` when the timestamp cannot be parsed or is already in the
/// past. The clamp is what keeps a far-future value from parking the
/// background refresh for the process's lifetime.
pub(crate) fn future_instant_from_rfc3339(s: &str, max: Duration) -> Option<Instant> {
    let epoch_secs = parse_rfc3339_epoch_secs(s)?;
    let now_secs = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs() as i64;
    let remaining = epoch_secs.checked_sub(now_secs)?;
    if remaining <= 0 {
        return None;
    }
    let remaining = Duration::from_secs(remaining as u64).min(max);
    Instant::now().checked_add(remaining)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn days_from_civil_matches_known_dates() {
        assert_eq!(days_from_civil(1970, 1, 1), Some(0));
        assert_eq!(days_from_civil(1969, 12, 31), Some(-1));
        assert_eq!(days_from_civil(2000, 3, 1), Some(11017));
        assert_eq!(days_from_civil(2026, 1, 1), Some(20454));
        assert_eq!(days_from_civil(2026, 7, 29), Some(20663));
    }

    #[test]
    fn leap_year_after_february_is_not_a_day_early() {
        assert_eq!(days_from_civil(2024, 3, 1), Some(19783));
        assert_eq!(days_from_civil(2024, 2, 29), Some(19782));
        assert_eq!(days_from_civil(2024, 12, 31), Some(20088));
    }

    #[test]
    fn century_rules_are_applied() {
        // 2100 is NOT a leap year; 2000 is.
        assert_eq!(
            days_from_civil(2100, 3, 1).unwrap() - days_from_civil(2100, 2, 28).unwrap(),
            1
        );
        assert_eq!(
            days_from_civil(2000, 3, 1).unwrap() - days_from_civil(2000, 2, 28).unwrap(),
            2
        );
    }

    #[test]
    fn parses_the_timestamp_shapes_the_backend_emits() {
        assert_eq!(parse_rfc3339_epoch_secs("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_rfc3339_epoch_secs("2026-06-01T10:00:00Z"),
            Some(1780308000)
        );
        assert_eq!(
            parse_rfc3339_epoch_secs("2026-06-01T10:00:00.123456Z"),
            Some(1780308000)
        );
        assert_eq!(
            parse_rfc3339_epoch_secs("2026-06-01T10:00:00+00:00"),
            Some(1780308000)
        );
    }

    #[test]
    fn parses_non_utc_offsets() {
        // 2026-06-01T12:00:00+02:00 is 2026-06-01T10:00:00Z
        assert_eq!(
            parse_rfc3339_epoch_secs("2026-06-01T12:00:00+02:00"),
            Some(1780308000)
        );
        assert_eq!(
            parse_rfc3339_epoch_secs("2026-06-01T12:00:00+0200"),
            Some(1780308000)
        );
        assert_eq!(
            parse_rfc3339_epoch_secs("2026-06-01T08:00:00-02:00"),
            Some(1780308000)
        );
        // Fractional seconds alongside an offset, as Go's RFC 3339 Nano emits.
        assert_eq!(
            parse_rfc3339_epoch_secs("2026-06-01T12:00:00.123456789+02:00"),
            Some(1780308000)
        );
    }

    #[test]
    fn rejects_a_malformed_offset() {
        for bad in [
            "2026-06-01T10:00:00+2:00",
            "2026-06-01T10:00:00+99:00",
            "2026-06-01T10:00:00+00:99",
            "2026-06-01T10:00:00+",
        ] {
            assert_eq!(parse_rfc3339_epoch_secs(bad), None, "input: {bad:?}");
        }
    }

    #[test]
    fn rejects_malformed_timestamps() {
        for bad in [
            "",
            "not-a-date",
            "2026-06-01",
            "2026-13-01T00:00:00Z",
            "2026-06-32T00:00:00Z",
            "2026-06-01T25:00:00Z",
            "2026-06-01T10:61:00Z",
            "2026-06-01T10:00Z",
        ] {
            assert_eq!(parse_rfc3339_epoch_secs(bad), None, "input: {bad:?}");
        }
    }

    #[test]
    fn past_timestamps_yield_no_instant() {
        assert!(future_instant_from_rfc3339("2000-01-01T00:00:00Z", MAX_QUARANTINE).is_none());
    }

    #[test]
    fn far_future_quarantine_is_clamped() {
        let until = future_instant_from_rfc3339("999999-01-01T00:00:00Z", MAX_QUARANTINE)
            .expect("a far-future timestamp still yields an instant");
        let remaining = until.saturating_duration_since(Instant::now());
        assert!(
            remaining <= MAX_QUARANTINE,
            "quarantine must be clamped, got {remaining:?}"
        );
    }

    #[test]
    fn rejects_multibyte_utf8_overflow_naive_and_invalid_calendar_dates() {
        for bad in [
            "2026-06-01T10:00:00+aéa",
            "2026-06-01T10:00:00-éé",
            "999999999999999999-01-01T00:00:00Z",
            "2026-06-01T10:00:00",
            "2026-02-29T00:00:00Z",
            "2026-02-31T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "2026-06-01T10:00:00.Z",
            "2026-06-01T10:00:00.abcZ",
        ] {
            assert_eq!(parse_rfc3339_epoch_secs(bad), None, "input: {bad:?}");
        }
        // Leap year Feb 29 is valid.
        assert!(parse_rfc3339_epoch_secs("2024-02-29T00:00:00Z").is_some());
    }

    #[test]
    fn clamp_expires_in_floors_and_caps() {
        assert_eq!(clamp_expires_in(0), 600);
        assert_eq!(clamp_expires_in(-1), 600);
        assert_eq!(clamp_expires_in(30), 600);
        assert_eq!(clamp_expires_in(3600), 3600);
        assert_eq!(clamp_expires_in(i64::MAX), 24 * 60 * 60);
    }
}
