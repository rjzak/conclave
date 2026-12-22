// SPDX-License-Identifier: Apache-2.0

#![no_std]
#![deny(clippy::all)]
#![forbid(unsafe_code)]

/// Swatch internet time
///
/// See <https://en.wikipedia.org/wiki/Swatch_Internet_Time>
#[derive(Debug, Copy, Clone, Hash, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(try_from = "u16", into = "u16"))]
pub struct Beat(u16);

/// Error returned when a value is outside the valid beat range of 0 to 999.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct OutOfRange(pub u16);

impl core::fmt::Display for OutOfRange {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} is not a valid beat (expected 0 to 999)", self.0)
    }
}

impl core::error::Error for OutOfRange {}

impl Beat {
    const SECONDS_PER_DAY: u32 = 24 * 60 * 60;

    /// Maximum beat value
    pub const MAX: u16 = 999;

    /// Convert seconds since midnight in Biel Mean Time (UTC+1) to a beat.
    /// One beat is 86.4 seconds; integer math keeps beat boundaries exact.
    #[inline]
    const fn from_biel_seconds(seconds: u32) -> Beat {
        let seconds = seconds % Self::SECONDS_PER_DAY;
        Beat((seconds * 10 / 864) as u16)
    }

    /// Generate a Beat from a time expressed as UTC+1.
    ///
    /// Times past the end of the day wrap around, so the result is always
    /// in the range 0 to 999.
    ///
    /// ```
    /// use conclave_beat::Beat;
    ///
    /// assert_eq!(Beat::from_minutes_seconds(0, 0, 0).inner(), 0);
    /// assert_eq!(Beat::from_minutes_seconds(2, 24, 0).inner(), 100);
    /// assert_eq!(Beat::from_minutes_seconds(23, 59, 59).inner(), 999);
    /// assert_eq!(Beat::from_minutes_seconds(24, 0, 0).inner(), 0);
    /// ```
    #[inline]
    #[must_use]
    pub const fn from_minutes_seconds(h: u8, m: u8, s: u8) -> Beat {
        Self::from_biel_seconds(3600 * h as u32 + 60 * m as u32 + s as u32)
    }

    /// Generate a Beat from Unix time.
    ///
    /// ```
    /// use conclave_beat::Beat;
    ///
    /// const UTC_11PM: i64 = 946767600; // 2000-01-01T23:00:00Z
    /// const UTC_MIDNIGHT: i64 = 970358400; // 2000-10-01T00:00:00Z
    /// assert_eq!(Beat::from_unix_seconds(UTC_11PM).inner(), 0);
    /// assert_eq!(Beat::from_unix_seconds(UTC_11PM - 1).inner(), 999);
    /// assert_eq!(Beat::from_unix_seconds(UTC_MIDNIGHT).inner(), 41);
    /// assert_eq!(Beat::from_unix_seconds(1732500000).inner(), 125);
    ///
    /// // Before 1970: 1969-12-31T23:00:00Z
    /// assert_eq!(Beat::from_unix_seconds(-3600).inner(), 0);
    /// ```
    #[inline]
    #[must_use]
    pub const fn from_unix_seconds(seconds: i64) -> Beat {
        let utc = seconds.rem_euclid(Self::SECONDS_PER_DAY as i64) as u32;
        Self::from_biel_seconds(utc + 3600)
    }

    /// Get the raw integer value
    #[inline]
    #[must_use]
    pub const fn inner(&self) -> u16 {
        self.0
    }
}

impl TryFrom<u16> for Beat {
    type Error = OutOfRange;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        if value <= Self::MAX {
            Ok(Beat(value))
        } else {
            Err(OutOfRange(value))
        }
    }
}

impl From<Beat> for u16 {
    fn from(beat: Beat) -> Self {
        beat.0
    }
}

/// Formats as `@` followed by three digits, e.g. `@042`.
///
/// ```
/// use conclave_beat::Beat;
///
/// assert_eq!(Beat::from_minutes_seconds(1, 0, 0).to_string(), "@041");
/// assert_eq!(Beat::from_minutes_seconds(12, 0, 0).to_string(), "@500");
/// ```
impl core::fmt::Display for Beat {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "@{:03}", self.0)
    }
}

/// Uses the absolute moment, so the result is the same whatever the
/// time zone.
///
/// ```
/// use conclave_beat::Beat;
/// use jiff::{Timestamp, tz::TimeZone};
///
/// let ts: Timestamp = "2026-12-22T12:00:00Z".parse().unwrap();
/// let utc = ts.to_zoned_datetime(TimeZone::UTC);
/// let fixed = ts.to_zoned_datetime(TimeZone::fixed(jiff::tz::offset(-5)));
/// assert_eq!(Beat::from(&utc).inner(), 541);
/// assert_eq!(Beat::from(fixed).inner(), 541);
/// ```
#[cfg(feature = "jiff")]
impl From<jiff::ZonedDateTime> for Beat {
    fn from(zoned: jiff::ZonedDateTime) -> Self {
        Self::from(zoned.timestamp())
    }
}

#[cfg(feature = "jiff")]
impl From<&jiff::ZonedDateTime> for Beat {
    fn from(zoned: &jiff::ZonedDateTime) -> Self {
        Self::from(zoned.timestamp())
    }
}

#[cfg(feature = "jiff")]
impl From<jiff::Timestamp> for Beat {
    fn from(timestamp: jiff::Timestamp) -> Self {
        Self::from_unix_seconds(timestamp.as_second())
    }
}

#[cfg(feature = "jiff")]
impl From<&jiff::Timestamp> for Beat {
    fn from(timestamp: &jiff::Timestamp) -> Self {
        Self::from_unix_seconds(timestamp.as_second())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_second_is_in_range() {
        let mut prev = 0;
        for s in 0..Beat::SECONDS_PER_DAY {
            let b = Beat::from_biel_seconds(s).inner();
            assert!(b <= Beat::MAX);
            assert!(b >= prev);
            prev = b;
        }
    }

    #[test]
    fn beat_boundaries_are_exact() {
        for beat in 0..u32::from(Beat::MAX) {
            // 86.4 s per beat, so beat n starts at n * 864 / 10 seconds (rounded up)
            let start = (beat * 864).div_ceil(10);
            assert_eq!(u32::from(Beat::from_biel_seconds(start).inner()), beat);
        }
    }

    #[test]
    fn try_from_range() {
        assert_eq!(Beat::try_from(999).map(u16::from), Ok(999));
        assert_eq!(Beat::try_from(1000), Err(OutOfRange(1000)));
    }

    #[cfg(feature = "serde")]
    #[test]
    fn serde_rejects_out_of_range() {
        use serde::Deserialize;
        use serde::de::IntoDeserializer;
        use serde::de::value::{Error, U16Deserializer};

        let ok: U16Deserializer<Error> = 999u16.into_deserializer();
        assert_eq!(Beat::deserialize(ok).map(u16::from), Ok(999));
        let bad: U16Deserializer<Error> = 1000u16.into_deserializer();
        assert!(Beat::deserialize(bad).is_err());
    }

    #[cfg(feature = "jiff")]
    #[test]
    fn jiff_timestamp_before_1970() {
        let ts = jiff::Timestamp::from_second(-3600).unwrap();
        assert_eq!(Beat::from(ts).inner(), 0);
    }
}
