//! Automatic retry for read-only Storage requests (`storage.configuration.auto_retry`).
//!
//! Implements the fixed Supabase Storage retry policy:
//! - Only read-only requests (`GET`, `HEAD`, `POST /object/list/{bucket}`,
//!   `POST /object/list-v2/{bucket}`) retry, and only when enabled on the client.
//! - At most 3 attempts total (2 retries); retry `n` carries `X-Retry-Count: n`.
//! - Retryable statuses: `408, 429, 500, 502, 503, 504, 520, 521, 522, 523, 524, 530`.
//! - `429` retries only with a usable `Retry-After` in `1..=20 s`.
//! - `Retry-After` > 20 s is never retried (returned as-is).
//! - Otherwise waits a uniformly random duration in `[0, min(20 s, 500 ms * 2^(n - 1))]`.

use std::time::Duration;

use reqwest::header::{HeaderName, HeaderValue, RETRY_AFTER};
use reqwest::StatusCode;
use supabase_client_core::http::RequestBuilder;
use supabase_client_core::platform;
use supabase_client_core::retry::jitter_fraction;

const MAX_RETRIES: u32 = 2;
const BASE_DELAY_MS: u64 = 500;
const MAX_DELAY: Duration = Duration::from_secs(20);
const X_RETRY_COUNT: &str = "x-retry-count";

/// Whether an HTTP status is transiently retryable under the Storage retry spec.
pub(crate) fn is_retryable_status(status: StatusCode) -> bool {
    matches!(
        status.as_u16(),
        408 | 429 | 500 | 502 | 503 | 504 | 520 | 521 | 522 | 523 | 524 | 530
    )
}

/// Whether a transport error occurred before a response arrived (network error or
/// single-attempt timeout).
pub(crate) fn is_retryable_error(err: &reqwest::Error) -> bool {
    #[cfg(not(target_arch = "wasm32"))]
    let connect = err.is_connect();
    #[cfg(target_arch = "wasm32")]
    let connect = false;
    connect || err.is_timeout() || err.is_request()
}

/// Outcome of inspecting a `Retry-After` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RetryAfter {
    /// Usable delay in `1..=20 s`: wait exactly this long (no jitter).
    Wait(Duration),
    /// Server asked to wait more than 20 s: do not retry at all.
    TooLong,
    /// Absent, `0`, in the past, or unparseable.
    Unusable,
}

/// Parse `Retry-After` (delta-seconds or IMF-fixdate HTTP-date) relative to `now_unix_secs`.
pub(crate) fn parse_retry_after(value: &str, now_unix_secs: i64) -> RetryAfter {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return RetryAfter::Unusable;
    }
    // 1. Delta-seconds (non-negative integer)
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return match trimmed.parse::<u64>() {
            Ok(0) => RetryAfter::Unusable,
            Ok(secs) if secs <= MAX_DELAY.as_secs() => RetryAfter::Wait(Duration::from_secs(secs)),
            Ok(_) => RetryAfter::TooLong,
            Err(_) => RetryAfter::TooLong, // overflow > u64::MAX > 20s
        };
    }
    // 2. HTTP-date (RFC 9110 IMF-fixdate: "Wed, 21 Oct 2015 07:28:00 GMT")
    if let Some(target_secs) = parse_imf_fixdate(trimmed) {
        let delta = target_secs - now_unix_secs;
        if delta <= 0 {
            return RetryAfter::Unusable;
        }
        if (delta as u64) <= MAX_DELAY.as_secs() {
            return RetryAfter::Wait(Duration::from_secs(delta as u64));
        }
        return RetryAfter::TooLong;
    }
    RetryAfter::Unusable
}

/// Parse an RFC 9110 IMF-fixdate (`"Sun, 06 Nov 1994 08:49:37 GMT"`) into Unix seconds.
fn parse_imf_fixdate(s: &str) -> Option<i64> {
    // Expected tokens: ["Sun,", "06", "Nov", "1994", "08:49:37", "GMT"]
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.len() != 6 || !parts[0].ends_with(',') || parts[5] != "GMT" {
        return None;
    }
    let day: u32 = parts[1].parse().ok()?;
    let month: u32 = match parts[2] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i32 = parts[3].parse().ok()?;
    if year < 1970 {
        return None;
    }
    let hms: Vec<&str> = parts[4].split(':').collect();
    if hms.len() != 3 {
        return None;
    }
    let hour: u32 = hms[0].parse().ok()?;
    let min: u32 = hms[1].parse().ok()?;
    let sec: u32 = hms[2].parse().ok()?;
    if hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let max_day = days_in_month(year, month)?;
    if day == 0 || day > max_day {
        return None;
    }
    let days = days_from_civil(year, month, day);
    Some(days * 86_400 + i64::from(hour) * 3_600 + i64::from(min) * 60 + i64::from(sec))
}

fn days_in_month(year: i32, month: u32) -> Option<u32> {
    let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    Some(match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        _ => return None,
    })
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let y = i64::from(year) - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = i64::from(month);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Full-jitter backoff for 1-based retry `retry_num`: random in
/// `[0, min(20 s, 500 ms * 2^(retry_num - 1))]`.
fn jittered_delay(retry_num: u32) -> Duration {
    let shift = retry_num.saturating_sub(1).min(16);
    let cap_ms = (BASE_DELAY_MS << shift).min(MAX_DELAY.as_millis() as u64);
    Duration::from_millis((cap_ms as f64 * jitter_fraction()).round() as u64)
}

/// Decide the delay before retry `retry_num` (1-based) for `response`, or `None`
/// if the response must not be retried.
fn retry_delay_for_response(
    response: &reqwest::Response,
    retry_num: u32,
    now_unix_secs: i64,
) -> Option<Duration> {
    let status = response.status();
    if !is_retryable_status(status) {
        return None;
    }
    let ra = response
        .headers()
        .get(RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .map(|s| parse_retry_after(s, now_unix_secs))
        .unwrap_or(RetryAfter::Unusable);

    match ra {
        RetryAfter::Wait(d) => Some(d),
        RetryAfter::TooLong => None,
        RetryAfter::Unusable => {
            if status == StatusCode::TOO_MANY_REQUESTS {
                // 429 retries only with a usable Retry-After (1..=20s).
                None
            } else {
                Some(jittered_delay(retry_num))
            }
        }
    }
}

/// Send a read-only Storage request, retrying up to 2 times when `enabled` is true.
pub(crate) async fn send_read_only(
    mut request: RequestBuilder,
    enabled: bool,
) -> reqwest::Result<reqwest::Response> {
    if !enabled {
        return request.send().await;
    }

    let mut attempt: u32 = 0;
    loop {
        let next = if attempt < MAX_RETRIES {
            request.try_clone()
        } else {
            None
        };

        let result = request.send().await;
        let Some(next_req) = next else {
            return result;
        };

        attempt += 1;
        let delay = match result {
            Ok(resp) => match retry_delay_for_response(&resp, attempt, platform::now_unix_secs()) {
                Some(d) => {
                    tracing::debug!(
                        status = resp.status().as_u16(),
                        retry = attempt,
                        delay_ms = d.as_millis() as u64,
                        "Retrying read-only storage request"
                    );
                    drop(resp);
                    d
                }
                None => return Ok(resp),
            },
            Err(err) if is_retryable_error(&err) => {
                let d = jittered_delay(attempt);
                tracing::debug!(
                    retry = attempt,
                    delay_ms = d.as_millis() as u64,
                    "Retrying read-only storage request after transport error"
                );
                d
            }
            Err(err) => return Err(err),
        };

        platform::sleep(delay).await;
        let mut retry_headers = reqwest::header::HeaderMap::new();
        retry_headers.insert(
            HeaderName::from_static(X_RETRY_COUNT),
            HeaderValue::from(attempt),
        );
        request = next_req.headers(retry_headers);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retryable_statuses_match_spec() {
        for code in [408, 429, 500, 502, 503, 504, 520, 521, 522, 523, 524, 530] {
            assert!(
                is_retryable_status(StatusCode::from_u16(code).unwrap()),
                "{code} should be retryable"
            );
        }
        for code in [200, 204, 400, 401, 403, 404, 409, 422, 501] {
            assert!(
                !is_retryable_status(StatusCode::from_u16(code).unwrap()),
                "{code} should not be retryable"
            );
        }
    }

    #[test]
    fn parse_retry_after_delta_and_http_date() {
        let now = 1_700_000_000;
        assert_eq!(parse_retry_after("0", now), RetryAfter::Unusable);
        assert_eq!(
            parse_retry_after("1", now),
            RetryAfter::Wait(Duration::from_secs(1))
        );
        assert_eq!(
            parse_retry_after("20", now),
            RetryAfter::Wait(Duration::from_secs(20))
        );
        assert_eq!(parse_retry_after("21", now), RetryAfter::TooLong);
        assert_eq!(parse_retry_after("garbage", now), RetryAfter::Unusable);

        // 2023-11-14T22:13:20Z == 1700000000
        assert_eq!(
            parse_imf_fixdate("Tue, 14 Nov 2023 22:13:20 GMT"),
            Some(1_700_000_000)
        );
        // 5 seconds in the future -> Wait(5s)
        assert_eq!(
            parse_retry_after("Tue, 14 Nov 2023 22:13:25 GMT", now),
            RetryAfter::Wait(Duration::from_secs(5))
        );
        // 30 seconds in the future -> TooLong
        assert_eq!(
            parse_retry_after("Tue, 14 Nov 2023 22:13:50 GMT", now),
            RetryAfter::TooLong
        );
        // Past date -> Unusable
        assert_eq!(
            parse_retry_after("Tue, 14 Nov 2023 22:13:10 GMT", now),
            RetryAfter::Unusable
        );
    }

    #[test]
    fn jittered_delay_bounds() {
        for _ in 0..50 {
            let d1 = jittered_delay(1);
            assert!(d1 <= Duration::from_millis(500), "{d1:?}");
            let d2 = jittered_delay(2);
            assert!(d2 <= Duration::from_millis(1000), "{d2:?}");
        }
    }

    #[test]
    fn imf_fixdate_covers_all_months_leap_years_and_invalid_inputs() {
        // Every month & leap-year boundaries
        for (date, expected) in [
            ("Thu, 01 Jan 1970 00:00:00 GMT", Some(0)),
            ("Thu, 29 Feb 2024 12:30:00 GMT", Some(1_709_209_800)),
            ("Tue, 29 Feb 2000 00:00:00 GMT", Some(951_782_400)),
            ("Sun, 31 Mar 2024 23:59:59 GMT", Some(1_711_929_599)),
            ("Tue, 30 Apr 2024 00:00:00 GMT", Some(1_714_435_200)),
            ("Fri, 31 May 2024 00:00:00 GMT", Some(1_717_113_600)),
            ("Sun, 30 Jun 2024 00:00:00 GMT", Some(1_719_705_600)),
            ("Wed, 31 Jul 2024 00:00:00 GMT", Some(1_722_384_000)),
            ("Sat, 31 Aug 2024 00:00:00 GMT", Some(1_725_062_400)),
            ("Mon, 30 Sep 2024 00:00:00 GMT", Some(1_727_654_400)),
            ("Thu, 31 Oct 2024 00:00:00 GMT", Some(1_730_332_800)),
            ("Tue, 31 Dec 2024 00:00:00 GMT", Some(1_735_603_200)),
        ] {
            assert_eq!(parse_imf_fixdate(date), expected, "date={date}");
        }

        // Invalid dates rejected cleanly
        for bad in [
            "",
            "2024-02-29",
            "Wed, 29 Feb 2023 00:00:00 GMT", // non-leap year
            "Sun, 29 Feb 2100 00:00:00 GMT", // century non-leap year
            "Tue, 31 Apr 2024 00:00:00 GMT", // April has 30 days
            "Tue, 00 Jan 2024 00:00:00 GMT", // day 0
            "Tue, 14 Foo 2024 00:00:00 GMT", // invalid month
            "Tue, 14 Jan 1969 00:00:00 GMT", // pre-epoch
            "Tue, 14 Jan 2024 24:00:00 GMT", // hour 24
            "Tue, 14 Jan 2024 00:60:00 GMT", // min 60
            "Tue, 14 Jan 2024 00:00:61 GMT", // sec 61
            "Tue, 14 Jan 2024 00:00:00 UTC", // non-GMT
            "Tue, 14 Jan 2024 00:00 GMT",    // missing seconds
        ] {
            assert_eq!(parse_imf_fixdate(bad), None, "expected None for {bad:?}");
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    mod prop_tests {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #[test]
            fn parse_retry_after_never_panics_and_respects_max_delay(
                raw in "\\PC{0,64}",
                now in 0i64..4_000_000_000i64,
            ) {
                match parse_retry_after(&raw, now) {
                    RetryAfter::Wait(d) => {
                        prop_assert!(d >= Duration::from_secs(1));
                        prop_assert!(d <= MAX_DELAY);
                    }
                    RetryAfter::TooLong | RetryAfter::Unusable => {}
                }
            }
        }

        fn with_oracle<R>(
            f: impl FnOnce(
                &mut std::process::ChildStdin,
                &mut std::io::BufReader<std::process::ChildStdout>,
            ) -> R,
        ) -> Option<R> {
            use std::io::{BufReader, Write};
            use std::path::PathBuf;
            use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
            use std::sync::{Mutex, OnceLock};

            struct Oracle(Child, ChildStdin, BufReader<ChildStdout>);
            impl Drop for Oracle {
                fn drop(&mut self) {
                    let _ = self.0.kill();
                    let _ = self.0.wait();
                }
            }
            static ORACLE: OnceLock<Mutex<Option<Oracle>>> = OnceLock::new();
            let mutex = ORACLE.get_or_init(|| {
                let bin = std::env::var_os("SUPABASE_LEAN_ORACLE")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| {
                        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                            .join("../../formal/lean/.lake/build/bin/supabase-oracle")
                    });
                if !bin.exists() {
                    if std::env::var_os("SUPABASE_LEAN_ORACLE").is_some() {
                        panic!("SUPABASE_LEAN_ORACLE set to {:?}, but file not found", bin);
                    }
                    return Mutex::new(None);
                }
                let mut child = Command::new(&bin)
                    .arg("batch")
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .spawn()
                    .expect("spawn supabase-oracle");
                let stdin = child.stdin.take().unwrap();
                let stdout = BufReader::new(child.stdout.take().unwrap());
                let _ = Write::flush(&mut std::io::sink());
                Mutex::new(Some(Oracle(child, stdin, stdout)))
            });
            let mut guard = mutex.lock().unwrap_or_else(|e| e.into_inner());
            guard.as_mut().map(|o| f(&mut o.1, &mut o.2))
        }

        fn query_oracle(cmd: &str) -> Option<String> {
            use std::io::{BufRead, Write};
            with_oracle(|stdin, stdout| {
                writeln!(stdin, "{cmd}").unwrap();
                stdin.flush().unwrap();
                let mut line = String::new();
                stdout.read_line(&mut line).unwrap();
                line.trim_end_matches(['\r', '\n']).to_string()
            })
        }

        fn hex_encode_str(s: &str) -> String {
            if s.is_empty() {
                return "-".to_string();
            }
            const HEX: &[u8; 16] = b"0123456789abcdef";
            let mut out = String::with_capacity(s.len() * 2);
            for &b in s.as_bytes() {
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0x0f) as usize] as char);
            }
            out
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(256))]

            /// Fuzz `parse_retry_after` (delta-seconds & malformed headers) against Lean `StorageRetry`.
            #[test]
            fn lean_oracle_proptest_storage_retry_after_delta(
                raw in prop_oneof![
                    "[0-9]{0,6}",
                    " {0,3}[0-9]{1,3} {0,3}",
                    "[a-zA-Z\\-]{0,16}",
                ]
            ) {
                let Some(lean) = query_oracle(&format!(
                    "storage-retry-after-hex {}",
                    hex_encode_str(&raw)
                )) else {
                    return Ok(());
                };
                let rust = match parse_retry_after(&raw, 1_700_000_000) {
                    RetryAfter::Wait(d) => format!("wait {}", d.as_secs()),
                    RetryAfter::TooLong => "too_long".to_string(),
                    RetryAfter::Unusable => "unusable".to_string(),
                };
                prop_assert_eq!(rust, lean);
            }

            /// Fuzz `is_retryable_status` and `jittered_delay` cap bounds against Lean `StorageRetry`.
            #[test]
            fn lean_oracle_proptest_storage_status_and_jitter_bounds(
                status_code in prop_oneof![
                    200u16..206, 400u16..435, 500u16..535
                ],
                attempt in 0u32..4,
            ) {
                let Some(lean) = query_oracle(&format!(
                    "storage-retry 1 GET {attempt} {status_code} -"
                )) else {
                    return Ok(());
                };
                let status = StatusCode::from_u16(status_code).unwrap();
                let rust_retryable = attempt < MAX_RETRIES
                    && is_retryable_status(status)
                    && status != StatusCode::TOO_MANY_REQUESTS;
                if rust_retryable {
                    let parts: Vec<&str> = lean.split(' ').collect();
                    prop_assert_eq!(parts[0], "retry");
                    let lean_cap_ms: u128 = parts[1].parse().unwrap();
                    let lean_hdr: u32 = parts[2].parse().unwrap();
                    prop_assert_eq!(lean_hdr, attempt + 1);
                    let d = jittered_delay(attempt + 1).as_millis();
                    prop_assert!(d <= lean_cap_ms, "jittered delay {}ms exceeded Lean cap {}ms", d, lean_cap_ms);
                } else {
                    prop_assert_eq!(lean, "no");
                }
            }
        }
    }
}
