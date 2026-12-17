//! Server-evaluated timestamp/date sentinel ([`ServerTime`]) and PostgREST-compatible
//! `serde` helpers ([`serde_time`]) for generated and hand-written typed models.

use serde::{Serialize, Serializer};
use time::{Date, OffsetDateTime, PrimitiveDateTime, Time};

use crate::sql::{
    format_date, format_time, format_timestamp, format_timestamptz, IntoSqlParam, SqlParam,
};

/// Sentinel wrapper for date/time fields in typed `INSERT` and `UPDATE` structs.
///
/// Use [`ServerTime::Now`] to ask PostgreSQL to evaluate the transaction timestamp
/// (`now()`) on the server instead of trusting the client clock, or
/// [`ServerTime::Value`] to send an explicit timestamp/date value.
///
/// Over PostgREST, [`ServerTime::Now`] serializes as the PostgreSQL special
/// datetime literal `"now"`, which PostgreSQL's `timestamptz`, `timestamp`,
/// `date`, and `time` input functions parse as the current transaction time.
///
/// # Example
/// ```
/// use supabase_client_query::ServerTime;
/// use time::macros::datetime;
///
/// let server_now: ServerTime<time::OffsetDateTime> = ServerTime::Now;
/// assert_eq!(serde_json::to_string(&server_now).unwrap(), "\"now\"");
///
/// let explicit: ServerTime<time::OffsetDateTime> = datetime!(2026-12-16 12:00:00 UTC).into();
/// assert_eq!(
///     serde_json::to_string(&explicit).unwrap(),
///     "\"2026-12-16T12:00:00+00:00\""
/// );
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerTime<T> {
    /// Evaluate `now()` on the PostgreSQL server.
    Now,
    /// Send an explicit client-provided value.
    Value(T),
}

impl<T> From<T> for ServerTime<T> {
    fn from(value: T) -> Self {
        Self::Value(value)
    }
}

/// Formatting helper for values carried inside [`ServerTime`].
pub trait ServerTimeFormat {
    /// Render the explicit value into the ISO-8601 / RFC-3339 string PostgREST expects.
    fn format_for_postgrest(&self) -> String;
}

impl ServerTimeFormat for OffsetDateTime {
    fn format_for_postgrest(&self) -> String {
        format_timestamptz(*self)
    }
}

impl ServerTimeFormat for PrimitiveDateTime {
    fn format_for_postgrest(&self) -> String {
        format_timestamp(*self)
    }
}

impl ServerTimeFormat for Date {
    fn format_for_postgrest(&self) -> String {
        format_date(*self)
    }
}

impl ServerTimeFormat for Time {
    fn format_for_postgrest(&self) -> String {
        format_time(*self)
    }
}

impl ServerTimeFormat for String {
    fn format_for_postgrest(&self) -> String {
        self.clone()
    }
}

impl<T: ServerTimeFormat> Serialize for ServerTime<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            ServerTime::Now => serializer.serialize_str("now"),
            ServerTime::Value(v) => serializer.serialize_str(&v.format_for_postgrest()),
        }
    }
}

impl<T: IntoSqlParam> IntoSqlParam for ServerTime<T> {
    fn into_sql_param(self) -> SqlParam {
        match self {
            ServerTime::Now => SqlParam::ServerNow,
            ServerTime::Value(v) => v.into_sql_param(),
        }
    }
}

/// PostgREST-compatible `serde` modules for `time` types (`OffsetDateTime`,
/// `PrimitiveDateTime`, `Date`, `Time`) and their `Option<T>` forms.
///
/// PostgREST returns PostgreSQL timestamps as RFC 3339 or space-separated ISO
/// strings (sometimes with short `+00` offsets rather than `+00:00`). These
/// helpers normalize and parse all of those forms cleanly.
pub mod serde_time {
    use serde::{Deserialize, Deserializer, Serializer};
    use time::format_description::well_known::Rfc3339;
    use time::{Date, Month, OffsetDateTime, PrimitiveDateTime, Time};

    use crate::sql::{format_date, format_time, format_timestamp, format_timestamptz};

    /// Parse a PostgreSQL / PostgREST `timestamptz` string into [`OffsetDateTime`].
    pub fn parse_timestamptz(raw: &str) -> Result<OffsetDateTime, String> {
        let s = raw.trim();
        if let Ok(dt) = OffsetDateTime::parse(s, &Rfc3339) {
            return Ok(dt);
        }
        // Normalize space separator and short `+00` / `-05` offsets (Postgres text format).
        let mut norm = s.replace(' ', "T");
        let bytes = norm.as_bytes();
        if bytes.len() >= 3 {
            let sign_pos = bytes.len() - 3;
            if (bytes[sign_pos] == b'+' || bytes[sign_pos] == b'-')
                && bytes[sign_pos + 1].is_ascii_digit()
                && bytes[sign_pos + 2].is_ascii_digit()
            {
                norm.push_str(":00");
            }
        }
        OffsetDateTime::parse(&norm, &Rfc3339)
            .map_err(|e| format!("invalid timestamptz {raw:?}: {e}"))
    }

    /// Parse a PostgreSQL `date` string (`YYYY-MM-DD`).
    pub fn parse_date(raw: &str) -> Result<Date, String> {
        let s = raw.trim();
        let parts: Vec<&str> = s.split('-').collect();
        if parts.len() != 3 {
            return Err(format!("invalid date {raw:?}: expected YYYY-MM-DD"));
        }
        let year: i32 = parts[0]
            .parse()
            .map_err(|e| format!("invalid year in date {raw:?}: {e}"))?;
        let month_num: u8 = parts[1]
            .parse()
            .map_err(|e| format!("invalid month in date {raw:?}: {e}"))?;
        let day: u8 = parts[2]
            .parse()
            .map_err(|e| format!("invalid day in date {raw:?}: {e}"))?;
        let month = Month::try_from(month_num)
            .map_err(|e| format!("invalid month {month_num} in date {raw:?}: {e}"))?;
        Date::from_calendar_date(year, month, day)
            .map_err(|e| format!("invalid calendar date {raw:?}: {e}"))
    }

    /// Parse a PostgreSQL `time` string (`HH:MM:SS[.fraction]`).
    pub fn parse_time(raw: &str) -> Result<Time, String> {
        let s = raw.trim();
        let (hms, frac) = match s.split_once('.') {
            Some((l, r)) => (l, Some(r)),
            None => (s, None),
        };
        let parts: Vec<&str> = hms.split(':').collect();
        if parts.len() < 2 || parts.len() > 3 {
            return Err(format!("invalid time {raw:?}: expected HH:MM[:SS]"));
        }
        let hour: u8 = parts[0]
            .parse()
            .map_err(|e| format!("invalid hour in time {raw:?}: {e}"))?;
        let minute: u8 = parts[1]
            .parse()
            .map_err(|e| format!("invalid minute in time {raw:?}: {e}"))?;
        let second: u8 = if parts.len() == 3 {
            parts[2]
                .parse()
                .map_err(|e| format!("invalid second in time {raw:?}: {e}"))?
        } else {
            0
        };
        let nanos: u32 = match frac {
            None => 0,
            Some(f) => {
                let digits: String = f.chars().take(9).collect();
                if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(format!("invalid fractional seconds in time {raw:?}"));
                }
                let mut padded = digits;
                while padded.len() < 9 {
                    padded.push('0');
                }
                padded
                    .parse()
                    .map_err(|e| format!("invalid nanos in time {raw:?}: {e}"))?
            }
        };
        Time::from_hms_nano(hour, minute, second, nanos)
            .map_err(|e| format!("invalid time {raw:?}: {e}"))
    }

    /// Parse a PostgreSQL `timestamp` (without time zone) string.
    pub fn parse_timestamp(raw: &str) -> Result<PrimitiveDateTime, String> {
        let s = raw.trim();
        let (date_part, time_part) = s
            .split_once('T')
            .or_else(|| s.split_once(' '))
            .ok_or_else(|| format!("invalid timestamp {raw:?}: missing date/time separator"))?;
        let d = parse_date(date_part)?;
        let t = parse_time(time_part)?;
        Ok(PrimitiveDateTime::new(d, t))
    }

    /// Serde helpers for `timestamptz` (`time::OffsetDateTime`).
    pub mod timestamptz {
        use super::*;

        /// Serialize an [`OffsetDateTime`] in PostgREST RFC 3339 format.
        pub fn serialize<S: Serializer>(
            dt: &OffsetDateTime,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            serializer.serialize_str(&format_timestamptz(*dt))
        }

        /// Deserialize an [`OffsetDateTime`] from PostgREST JSON.
        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<OffsetDateTime, D::Error> {
            let s = String::deserialize(deserializer)?;
            parse_timestamptz(&s).map_err(serde::de::Error::custom)
        }

        /// Serde helpers for `Option<time::OffsetDateTime>`.
        pub mod option {
            use super::*;

            /// Serialize an `Option<OffsetDateTime>`.
            pub fn serialize<S: Serializer>(
                dt: &Option<OffsetDateTime>,
                serializer: S,
            ) -> Result<S::Ok, S::Error> {
                match dt {
                    Some(v) => serializer.serialize_str(&format_timestamptz(*v)),
                    None => serializer.serialize_none(),
                }
            }

            /// Deserialize an `Option<OffsetDateTime>`.
            pub fn deserialize<'de, D: Deserializer<'de>>(
                deserializer: D,
            ) -> Result<Option<OffsetDateTime>, D::Error> {
                let opt = Option::<String>::deserialize(deserializer)?;
                match opt {
                    Some(s) => parse_timestamptz(&s)
                        .map(Some)
                        .map_err(serde::de::Error::custom),
                    None => Ok(None),
                }
            }
        }
    }

    /// Serde helpers for `timestamp` (`time::PrimitiveDateTime`).
    pub mod timestamp {
        use super::*;

        /// Serialize a [`PrimitiveDateTime`] in PostgREST format.
        pub fn serialize<S: Serializer>(
            dt: &PrimitiveDateTime,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            serializer.serialize_str(&format_timestamp(*dt))
        }

        /// Deserialize a [`PrimitiveDateTime`] from PostgREST JSON.
        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<PrimitiveDateTime, D::Error> {
            let s = String::deserialize(deserializer)?;
            parse_timestamp(&s).map_err(serde::de::Error::custom)
        }

        /// Serde helpers for `Option<time::PrimitiveDateTime>`.
        pub mod option {
            use super::*;

            /// Serialize an `Option<PrimitiveDateTime>`.
            pub fn serialize<S: Serializer>(
                dt: &Option<PrimitiveDateTime>,
                serializer: S,
            ) -> Result<S::Ok, S::Error> {
                match dt {
                    Some(v) => serializer.serialize_str(&format_timestamp(*v)),
                    None => serializer.serialize_none(),
                }
            }

            /// Deserialize an `Option<PrimitiveDateTime>`.
            pub fn deserialize<'de, D: Deserializer<'de>>(
                deserializer: D,
            ) -> Result<Option<PrimitiveDateTime>, D::Error> {
                let opt = Option::<String>::deserialize(deserializer)?;
                match opt {
                    Some(s) => parse_timestamp(&s)
                        .map(Some)
                        .map_err(serde::de::Error::custom),
                    None => Ok(None),
                }
            }
        }
    }

    /// Serde helpers for `date` (`time::Date`).
    pub mod date {
        use super::*;

        /// Serialize a [`Date`] as `YYYY-MM-DD`.
        pub fn serialize<S: Serializer>(d: &Date, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.serialize_str(&format_date(*d))
        }

        /// Deserialize a [`Date`] from `YYYY-MM-DD`.
        pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Date, D::Error> {
            let s = String::deserialize(deserializer)?;
            parse_date(&s).map_err(serde::de::Error::custom)
        }

        /// Serde helpers for `Option<time::Date>`.
        pub mod option {
            use super::*;

            /// Serialize an `Option<Date>`.
            pub fn serialize<S: Serializer>(
                d: &Option<Date>,
                serializer: S,
            ) -> Result<S::Ok, S::Error> {
                match d {
                    Some(v) => serializer.serialize_str(&format_date(*v)),
                    None => serializer.serialize_none(),
                }
            }

            /// Deserialize an `Option<Date>`.
            pub fn deserialize<'de, D: Deserializer<'de>>(
                deserializer: D,
            ) -> Result<Option<Date>, D::Error> {
                let opt = Option::<String>::deserialize(deserializer)?;
                match opt {
                    Some(s) => parse_date(&s).map(Some).map_err(serde::de::Error::custom),
                    None => Ok(None),
                }
            }
        }
    }

    /// Serde helpers for `time` (`time::Time`).
    pub mod time_only {
        use super::*;

        /// Serialize a [`Time`] as `HH:MM:SS[.fraction]`.
        pub fn serialize<S: Serializer>(t: &Time, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.serialize_str(&format_time(*t))
        }

        /// Deserialize a [`Time`] from `HH:MM:SS[.fraction]`.
        pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Time, D::Error> {
            let s = String::deserialize(deserializer)?;
            parse_time(&s).map_err(serde::de::Error::custom)
        }

        /// Serde helpers for `Option<time::Time>`.
        pub mod option {
            use super::*;

            /// Serialize an `Option<Time>`.
            pub fn serialize<S: Serializer>(
                t: &Option<Time>,
                serializer: S,
            ) -> Result<S::Ok, S::Error> {
                match t {
                    Some(v) => serializer.serialize_str(&format_time(*v)),
                    None => serializer.serialize_none(),
                }
            }

            /// Deserialize an `Option<Time>`.
            pub fn deserialize<'de, D: Deserializer<'de>>(
                deserializer: D,
            ) -> Result<Option<Time>, D::Error> {
                let opt = Option::<String>::deserialize(deserializer)?;
                match opt {
                    Some(s) => parse_time(&s).map(Some).map_err(serde::de::Error::custom),
                    None => Ok(None),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};
    use time::macros::{date, datetime, time};

    #[test]
    fn server_time_serializes_now_and_values() {
        let now: ServerTime<OffsetDateTime> = ServerTime::Now;
        assert_eq!(serde_json::to_string(&now).unwrap(), "\"now\"");
        assert!(matches!(now.into_sql_param(), SqlParam::ServerNow));

        let dt = datetime!(2026-12-16 14:30:00 UTC);
        let explicit: ServerTime<OffsetDateTime> = dt.into();
        assert_eq!(
            serde_json::to_string(&explicit).unwrap(),
            "\"2026-12-16T14:30:00+00:00\""
        );
        assert!(matches!(
            explicit.into_sql_param(),
            SqlParam::TimestampTz(_)
        ));

        let d: ServerTime<Date> = date!(2026 - 12 - 16).into();
        assert_eq!(serde_json::to_string(&d).unwrap(), "\"2026-12-16\"");

        let t: ServerTime<Time> = time!(14:30:05).into();
        assert_eq!(serde_json::to_string(&t).unwrap(), "\"14:30:05\"");

        let pdt: ServerTime<PrimitiveDateTime> =
            PrimitiveDateTime::new(date!(2026 - 12 - 16), time!(14:30:05)).into();
        assert_eq!(
            serde_json::to_string(&pdt).unwrap(),
            "\"2026-12-16 14:30:05\""
        );

        let raw: ServerTime<String> = ServerTime::Value("2026-12-16".to_string());
        assert_eq!(serde_json::to_string(&raw).unwrap(), "\"2026-12-16\"");
    }

    #[test]
    fn serde_time_round_trips_and_handles_pg_formats() {
        #[derive(Debug, Serialize, Deserialize, PartialEq)]
        struct TemporalRow {
            #[serde(with = "serde_time::timestamptz")]
            ts_tz: OffsetDateTime,
            #[serde(with = "serde_time::timestamptz::option")]
            ts_tz_opt: Option<OffsetDateTime>,
            #[serde(with = "serde_time::timestamp")]
            ts: PrimitiveDateTime,
            #[serde(with = "serde_time::timestamp::option")]
            ts_opt: Option<PrimitiveDateTime>,
            #[serde(with = "serde_time::date")]
            d: Date,
            #[serde(with = "serde_time::date::option")]
            d_opt: Option<Date>,
            #[serde(with = "serde_time::time_only")]
            t: Time,
            #[serde(with = "serde_time::time_only::option")]
            t_opt: Option<Time>,
        }

        // Test Postgres-style space + short `+00` offset and fractional seconds
        let json = r#"{
            "ts_tz": "2026-12-16 14:30:00+00",
            "ts_tz_opt": "2026-12-16T14:30:00Z",
            "ts": "2026-12-16 14:30:00.5",
            "ts_opt": null,
            "d": "2026-12-16",
            "d_opt": "2026-01-02",
            "t": "09:15:30.123456",
            "t_opt": null
        }"#;
        let row: TemporalRow = serde_json::from_str(json).unwrap();
        assert_eq!(row.ts_tz, datetime!(2026-12-16 14:30:00 UTC));
        assert_eq!(row.ts_tz_opt, Some(datetime!(2026-12-16 14:30:00 UTC)));
        assert_eq!(row.d, date!(2026 - 12 - 16));
        assert_eq!(row.d_opt, Some(date!(2026 - 01 - 02)));
        assert_eq!(row.t, time!(09:15:30.123456));
        assert!(row.ts_opt.is_none());
        assert!(row.t_opt.is_none());

        let re_encoded = serde_json::to_string(&row).unwrap();
        let decoded: TemporalRow = serde_json::from_str(&re_encoded).unwrap();
        assert_eq!(decoded, row);
    }

    #[test]
    fn serde_time_rejects_malformed_inputs() {
        assert!(serde_time::parse_timestamptz("not-a-date").is_err());
        assert!(serde_time::parse_date("2026-13-45").is_err());
        assert!(serde_time::parse_date("2026-12").is_err());
        assert!(serde_time::parse_time("25:00:00").is_err());
        assert!(serde_time::parse_time("12:00:00.abc").is_err());
        assert!(serde_time::parse_timestamp("2026-12-16").is_err());
    }
}
