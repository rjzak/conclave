// SPDX-License-Identifier: Apache-2.0

/// Send a [`jiff::SignedDuration`] as whole seconds, for use with
/// `#[serde(with = "crate::serde::duration_secs")]`. jiff's own impl writes an
/// ISO 8601 string such as `"PT3H25M7.123456789S"`, and `jiff::fmt::serde` only
/// offers string ("friendly") formats for it. Timestamps don't need a helper
/// here: use `jiff::fmt::serde::timestamp::second::required` directly.
pub mod duration_secs {
    use jiff::SignedDuration;
    use serde::{Deserialize, Deserializer, Serializer};

    /// Serialize as whole seconds (fraction truncated toward zero).
    ///
    /// # Errors
    ///
    /// Returns an error if serialization fails
    #[inline]
    pub fn serialize<S: Serializer>(d: &SignedDuration, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_i64(d.as_secs())
    }

    /// Deserialize from whole seconds.
    ///
    /// # Errors
    ///
    /// Returns an error if the value isn't an integer
    #[inline]
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<SignedDuration, D::Error> {
        i64::deserialize(d).map(SignedDuration::from_secs)
    }
}

#[cfg(test)]
mod time_tests {
    use jiff::{SignedDuration, Timestamp};
    use serde::{Deserialize, Serialize};

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Wire {
        #[serde(with = "jiff::fmt::serde::timestamp::second::required")]
        at: Timestamp,
        #[serde(with = "super::duration_secs")]
        took: SignedDuration,
    }

    #[test]
    fn times_are_integer_seconds() {
        // Given in a non-UTC offset, with a fraction: both go away on the wire.
        let at: Timestamp = "2024-03-05T01:07:08.75-05:00".parse().unwrap();
        let took = SignedDuration::new(3 * 3600 + 25 * 60 + 7, 999_999_999);
        let bytes = postcard::to_allocvec(&Wire { at, took }).unwrap();

        // Exactly the bytes of two plain integers: UTC epoch seconds, then seconds.
        let expected = postcard::to_allocvec(&(1_709_618_828_i64, 12_307_i64)).unwrap();
        assert_eq!(bytes, expected);
        assert_eq!(bytes.len(), 8);

        let back: Wire = postcard::from_bytes(&bytes).unwrap();
        assert_eq!(back.at, "2024-03-05T06:07:08Z".parse().unwrap());
        assert_eq!(back.took, SignedDuration::from_secs(12_307));
    }

    #[test]
    fn negative_values_round_trip() {
        let wire = Wire {
            at: "1969-12-31T23:59:00Z".parse().unwrap(),
            took: SignedDuration::from_secs(-90),
        };
        let bytes = postcard::to_allocvec(&wire).unwrap();
        assert_eq!(postcard::from_bytes::<Wire>(&bytes).unwrap(), wire);
    }
}
