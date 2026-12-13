//! Flexible ISO-8601 timestamp parse/format.
//!
//! shed-server renders timestamps in more than one shape —
//! `2026-05-31T13:33:00.884935839-05:00` (nanosecond fraction + local offset),
//! plain `...Z` UTC, and occasionally a trailing ` (UTC)` annotation — so a
//! single fixed parser would silently fail on one of them. The pure crates carry
//! timestamps as strings; this is the one place they become instants.
//!
//! **Fail-closed contract:** an unparseable timestamp returns `None`, never a
//! default instant; the caller decides what `None` means.
//!
//! **Since the move from chrono to `time` (plan 050 R4).** Every form shed is
//! sent (Go's `time.RFC3339` and `time.RFC3339Nano`: `T`, `Z` or `±hh:mm`, up to
//! nine fraction digits) parses as before, and every output for years 0000-9999
//! is byte-identical. What chrono also took and is now refused (`None`), never
//! read differently: a space or a lowercase `t` between date and time, a leap
//! second (`:60`) and a U+2212 minus in the offset. An instant outside years
//! 0000-9999 (UTC) formats as the epoch (chrono wrote `-0001-…` and `+10000-…` up to
//! year ±262142, the epoch beyond), and [`format_rfc3339_millis`] falls back the same
//! way where chrono panicked. Parsing is not held to that range: an offset can put a
//! written 0000 or 9999 date a day outside it in UTC, and that instant is returned.

use std::time::{SystemTime, UNIX_EPOCH};

use time::format_description::well_known::Rfc3339;
use time::macros::format_description;
use time::OffsetDateTime;

/// Parse a shed-server timestamp string into **unix seconds**, trying RFC-3339
/// (which covers both the fractional-seconds+offset and the plain `Z` forms),
/// then a form with a trailing ` (UTC)` annotation stripped. Returns `None` on
/// empty or unparseable input — the fail-closed primitive.
pub fn parse_unix(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(dt) = parse_rfc3339(trimmed) {
        return Some(dt.unix_timestamp());
    }
    if let Some(stripped) = trimmed.strip_suffix(" (UTC)") {
        return parse_unix(stripped);
    }
    None
}

/// An RFC 3339 instant as `(unix seconds, nanoseconds)`, so two renderings of one
/// instant (an offset or a fraction written differently) compare equal and two instants
/// in the same second do not. `None` for empty, unparseable input and for Go's zero time
/// (`0001-01-01T00:00:00Z`, "no instant").
pub fn parse_instant(raw: &str) -> Option<(i64, u32)> {
    const GO_ZERO: i64 = -62_135_596_800;
    let dt = parse_rfc3339(raw.trim())?;
    let at = (dt.unix_timestamp(), dt.nanosecond());
    (at != (GO_ZERO, 0)).then_some(at)
}

/// Format unix seconds as a plain ISO-8601 UTC string with a `Z` suffix and no
/// fractional seconds — the wire `ts` format.
pub fn format_iso8601(unix: i64) -> String {
    let t = utc_from_unix(unix).unwrap_or(OffsetDateTime::UNIX_EPOCH);
    t.format(format_description!(
        "[year]-[month]-[day]T[hour]:[minute]:[second]Z"
    ))
    .unwrap_or_default()
}

/// Format an instant as RFC 3339 UTC with millisecond precision
/// (`2026-10-14T09:30:00.123Z`) — the desktop app's log-line stamp.
pub fn format_rfc3339_millis(t: SystemTime) -> String {
    let nanos = match t.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_nanos() as i128,
        Err(e) => -(e.duration().as_nanos() as i128),
    };
    let t = OffsetDateTime::from_unix_timestamp_nanos(nanos)
        .ok()
        .and_then(in_years_0000_9999)
        .unwrap_or(OffsetDateTime::UNIX_EPOCH);
    t.format(format_description!(
        "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]Z"
    ))
    .unwrap_or_default()
}

/// The UTC instant `unix` seconds after the epoch, or `None` outside years
/// 0000-9999: the one range every formatter here writes (`time` itself takes
/// years -9999 to 9999).
pub(crate) fn utc_from_unix(unix: i64) -> Option<OffsetDateTime> {
    OffsetDateTime::from_unix_timestamp(unix)
        .ok()
        .and_then(in_years_0000_9999)
}

fn in_years_0000_9999(t: OffsetDateTime) -> Option<OffsetDateTime> {
    (0..=9999).contains(&t.year()).then_some(t)
}

/// `time`'s RFC 3339 parser, held to the `T` separator and no leap second (it
/// takes any separator byte, and a `:60` at a month's end as `:59.999999999`).
fn parse_rfc3339(s: &str) -> Option<OffsetDateTime> {
    let b = s.as_bytes();
    if b.get(10) != Some(&b'T') || b.get(17..19) == Some(b"60") {
        return None;
    }
    OffsetDateTime::parse(s, &Rfc3339).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_fractional_seconds_with_offset() {
        // created_at shape: nanosecond fraction + local offset.
        let u = parse_unix("2026-05-31T13:33:00.884935839-05:00").unwrap();
        // 13:33:00 at -05:00 == 18:33:00 UTC.
        assert_eq!(format_iso8601(u), "2026-05-31T18:33:00Z");
    }

    #[test]
    fn parses_plain_utc_z() {
        let u = parse_unix("2026-07-03T00:00:00Z").unwrap();
        assert_eq!(format_iso8601(u), "2026-07-03T00:00:00Z");
    }

    #[test]
    fn parses_trailing_utc_annotation() {
        let u = parse_unix("2026-07-03T00:00:00Z (UTC)").unwrap();
        assert_eq!(format_iso8601(u), "2026-07-03T00:00:00Z");
    }

    #[test]
    fn empty_and_whitespace_are_none() {
        assert_eq!(parse_unix(""), None);
        assert_eq!(parse_unix("   "), None);
    }

    #[test]
    fn an_instant_compares_across_renderings_and_keeps_its_nanoseconds() {
        let a = parse_instant("2026-11-01T10:00:00.123456789Z").unwrap();
        let b = parse_instant("2026-11-01T05:00:00.123456789-05:00").unwrap();
        assert_eq!(a, b);
        assert_ne!(a, parse_instant("2026-11-01T10:00:00.123456788Z").unwrap());
        assert_eq!(parse_instant("0001-01-01T00:00:00Z"), None);
        assert_eq!(parse_instant(""), None);
        assert_eq!(parse_instant("yesterday"), None);
    }

    #[test]
    fn garbage_is_none_fail_closed() {
        // The fail-closed primitive: unparseable -> None (never far-future).
        assert_eq!(parse_unix("garbage"), None);
        assert_eq!(parse_unix("2026-07-03"), None); // date only, no time/offset
        assert_eq!(parse_unix("not a timestamp"), None);
    }

    #[test]
    fn format_epoch() {
        assert_eq!(format_iso8601(0), "1970-01-01T00:00:00Z");
    }

    #[test]
    fn round_trips_seconds() {
        let s = "2026-07-03T12:34:56Z";
        let u = parse_unix(s).unwrap();
        assert_eq!(format_iso8601(u), s);
    }

    // Characterisation (plan 050 R4): every output below was recorded from the
    // chrono implementation this module had before it moved to `time`, and must
    // stay byte-identical: Go's RFC 3339 forms, the repository's fixtures, and
    // instants in years 0000-9999.

    /// `(input, parse_unix, parse_instant)`.
    type ParseCase = (&'static str, Option<i64>, Option<(i64, u32)>);

    #[rustfmt::skip]
    const PARSE_CASES: &[ParseCase] = &[
        ("2026-05-31T13:33:00.884935839-05:00", Some(1_780_252_380), Some((1_780_252_380, 884_935_839))),
        ("2026-07-03T00:00:00Z", Some(1_783_036_800), Some((1_783_036_800, 0))),
        ("2026-07-03T00:00:00z", Some(1_783_036_800), Some((1_783_036_800, 0))),
        ("2026-07-03X00:00:00Z", None, None),
        ("2026-07-03T00:00:00+00:00", Some(1_783_036_800), Some((1_783_036_800, 0))),
        ("2026-07-03T00:00:00-00:00", Some(1_783_036_800), Some((1_783_036_800, 0))),
        ("2026-07-03T05:30:00+05:30", Some(1_783_036_800), Some((1_783_036_800, 0))),
        ("2026-07-03T00:00:00+23:59", Some(1_782_950_460), Some((1_782_950_460, 0))),
        ("2026-07-03T00:00:00-23:59", Some(1_783_123_140), Some((1_783_123_140, 0))),
        ("2026-07-03T00:00:00+24:00", None, None),
        ("2026-07-03T00:00:00+05:60", None, None),
        ("2026-07-03T00:00:00+0500", None, None),
        ("2026-07-03T00:00:00+05", None, None),
        ("2026-07-03T00:00:00+5:00", None, None),
        ("2026-07-03T00:00:00", None, None),
        ("2026-07-03T00:00:00.1Z", Some(1_783_036_800), Some((1_783_036_800, 100_000_000))),
        ("2026-07-03T00:00:00.000000001Z", Some(1_783_036_800), Some((1_783_036_800, 1))),
        ("2026-07-03T00:00:00.1234567891234Z", Some(1_783_036_800), Some((1_783_036_800, 123_456_789))),
        ("2026-07-03T00:00:00.Z", None, None),
        ("2026-07-03T00:00:00.", None, None),
        ("2026-07-03T00:00:00,5Z", None, None),
        ("2026-07-03T12:00:61Z", None, None),
        ("2026-07-03T24:00:00Z", None, None),
        ("2026-07-03T23:60:00Z", None, None),
        ("2026-01-31T23:59:59.999999999Z", Some(1_769_903_999), Some((1_769_903_999, 999_999_999))),
        ("2026-02-01T00:00:00Z", Some(1_769_904_000), Some((1_769_904_000, 0))),
        ("2024-02-29T12:00:00Z", Some(1_709_208_000), Some((1_709_208_000, 0))),
        ("2026-02-29T12:00:00Z", None, None),
        ("2026-04-31T00:00:00Z", None, None),
        ("2026-00-10T00:00:00Z", None, None),
        ("2026-13-10T00:00:00Z", None, None),
        ("2026-07-00T00:00:00Z", None, None),
        ("0000-01-01T00:00:00Z", Some(-62_167_219_200), Some((-62_167_219_200, 0))),
        ("0000-01-01T00:00:00+23:59", Some(-62_167_305_540), Some((-62_167_305_540, 0))),
        ("0999-06-01T12:00:00Z", Some(-30_628_670_400), Some((-30_628_670_400, 0))),
        ("9999-12-31T23:59:59Z", Some(253_402_300_799), Some((253_402_300_799, 0))),
        ("9999-12-31T23:59:59-23:59", Some(253_402_387_139), Some((253_402_387_139, 0))),
        // Go's zero time: an instant for parse_unix, "no instant" for parse_instant.
        ("0001-01-01T00:00:00Z", Some(-62_135_596_800), None),
        ("0001-01-01T05:00:00+05:00", Some(-62_135_596_800), None),
        ("0001-01-01T00:00:00.000000001Z", Some(-62_135_596_800), Some((-62_135_596_800, 1))),
        ("1969-12-31T23:59:59.5Z", Some(-1), Some((-1, 500_000_000))),
        (" 2026-07-03T00:00:00Z\n", Some(1_783_036_800), Some((1_783_036_800, 0))),
        ("2026-07-03T00:00:00Z (UTC)", Some(1_783_036_800), None),
        ("2026-07-03T00:00:00Z (UTC) (UTC)", Some(1_783_036_800), None),
        ("2026-07-03T00:00:00Z(UTC)", None, None),
        ("2026-07-03T00:00:00Zx", None, None),
        ("2026-07-03T00:00:00Z\u{e9}", None, None),
        ("\u{ff12}\u{ff10}\u{ff12}\u{ff16}-07-03T00:00:00Z", None, None),
        ("+2026-07-03T00:00:00Z", None, None),
        ("26-07-03T00:00:00Z", None, None),
        ("2026-7-3T00:00:00Z", None, None),
        ("2026-07-03T00:00Z", None, None),
        ("", None, None),
        ("   ", None, None),
        ("garbage", None, None),
        ("2026-07-03", None, None),
    ];

    #[test]
    fn characterise_parse_unix_and_parse_instant() {
        for &(raw, unix, instant) in PARSE_CASES {
            assert_eq!(parse_unix(raw), unix, "parse_unix({raw:?})");
            assert_eq!(parse_instant(raw), instant, "parse_instant({raw:?})");
        }
    }

    /// What chrono also took and `time` does not: refused, never read differently.
    #[test]
    fn exotic_forms_chrono_took_are_refused() {
        for raw in [
            "2026-07-03t00:00:00Z",
            "2026-07-03 00:00:00Z",
            "2026-07-03T00:00:00\u{2212}05:00",
            "2016-12-31T23:59:60Z",
            "2016-12-31T23:59:60.5Z",
            "2026-07-03T12:00:60+02:00",
        ] {
            assert_eq!(parse_unix(raw), None, "parse_unix({raw:?})");
            assert_eq!(parse_instant(raw), None, "parse_instant({raw:?})");
        }
    }

    #[test]
    fn characterise_format_iso8601() {
        for (unix, want) in [
            (0, "1970-01-01T00:00:00Z"),
            (-1, "1969-12-31T23:59:59Z"),
            (951_782_400, "2000-02-29T00:00:00Z"),
            (951_868_799, "2000-02-29T23:59:59Z"),
            (1_798_761_599, "2026-12-31T23:59:59Z"),
            (-62_167_219_200, "0000-01-01T00:00:00Z"),
            (-30_628_670_400, "0999-06-01T12:00:00Z"),
            (253_402_300_799, "9999-12-31T23:59:59Z"),
            (i64::MAX, "1970-01-01T00:00:00Z"),
            (i64::MIN, "1970-01-01T00:00:00Z"),
            // Past year 9999: the epoch (chrono wrote `+10000-01-01T00:00:00Z`).
            (253_402_300_800, "1970-01-01T00:00:00Z"),
        ] {
            assert_eq!(format_iso8601(unix), want, "{unix}");
        }
    }

    #[test]
    fn characterise_format_rfc3339_millis() {
        use std::time::{Duration, UNIX_EPOCH};
        for (t, want) in [
            (UNIX_EPOCH, "1970-01-01T00:00:00.000Z"),
            (
                UNIX_EPOCH + Duration::from_nanos(999_999),
                "1970-01-01T00:00:00.000Z",
            ),
            (
                UNIX_EPOCH + Duration::from_secs(1),
                "1970-01-01T00:00:01.000Z",
            ),
            (
                UNIX_EPOCH - Duration::from_nanos(1),
                "1969-12-31T23:59:59.999Z",
            ),
            (
                UNIX_EPOCH - Duration::from_millis(1),
                "1969-12-31T23:59:59.999Z",
            ),
            (
                UNIX_EPOCH - Duration::from_nanos(1_000_001),
                "1969-12-31T23:59:59.998Z",
            ),
            // Past year 9999: the epoch (chrono wrote `+10000-01-01T00:00:00.000Z`).
            (
                UNIX_EPOCH + Duration::from_secs(253_402_300_800),
                "1970-01-01T00:00:00.000Z",
            ),
        ] {
            assert_eq!(format_rfc3339_millis(t), want, "{t:?}");
        }
    }

    /// The year range's edges: 0000-01-01T00:00:00Z and 9999-12-31T23:59:59Z format,
    /// one second outside either takes the epoch (`time` itself would write `-0001`).
    #[test]
    fn the_year_range_edges() {
        use std::time::{Duration, UNIX_EPOCH};
        const FIRST: i64 = -62_167_219_200;
        const LAST: i64 = 253_402_300_799;
        for (unix, want) in [
            (FIRST, "0000-01-01T00:00:00Z"),
            (LAST, "9999-12-31T23:59:59Z"),
            (FIRST - 1, "1970-01-01T00:00:00Z"),
            (LAST + 1, "1970-01-01T00:00:00Z"),
        ] {
            assert_eq!(format_iso8601(unix), want, "{unix}");
        }
        let first = UNIX_EPOCH - Duration::from_secs(FIRST.unsigned_abs());
        let last = UNIX_EPOCH + Duration::from_secs(LAST as u64);
        for (t, want) in [
            (first, "0000-01-01T00:00:00.000Z"),
            (last, "9999-12-31T23:59:59.000Z"),
            (
                last + Duration::from_nanos(999_999_999),
                "9999-12-31T23:59:59.999Z",
            ),
            (first - Duration::from_nanos(1), "1970-01-01T00:00:00.000Z"),
            (first - Duration::from_secs(1), "1970-01-01T00:00:00.000Z"),
            (last + Duration::from_secs(1), "1970-01-01T00:00:00.000Z"),
        ] {
            assert_eq!(format_rfc3339_millis(t), want, "{t:?}");
        }
    }

    /// Parsing keeps an instant an offset puts a day outside years 0000-9999; only
    /// formatting it falls back.
    #[test]
    fn a_parsed_instant_outside_the_range_formats_as_the_epoch() {
        let u = parse_unix("0000-01-01T00:00:00+23:59").unwrap();
        assert_eq!(format_iso8601(u), "1970-01-01T00:00:00Z");
        let u = parse_unix("9999-12-31T23:59:59-23:59").unwrap();
        assert_eq!(format_iso8601(u), "1970-01-01T00:00:00Z");
    }

    #[test]
    fn formats_millis() {
        use std::time::{Duration, UNIX_EPOCH};
        for (ms, want) in [
            (7, "1970-01-01T00:00:00.007Z"),
            (951_782_400_123, "2000-02-29T00:00:00.123Z"),
            (4_102_444_799_999, "2099-12-31T23:59:59.999Z"),
        ] {
            let t = UNIX_EPOCH + Duration::from_millis(ms);
            assert_eq!(format_rfc3339_millis(t), want, "{ms}");
        }
    }
}
