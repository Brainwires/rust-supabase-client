//! Retry policy for idempotent requests.
//!
//! [`RetryConfig`] is set on a [`SupabaseClient`](crate::SupabaseClient)
//! through [`ClientBuilder::retry`](crate::ClientBuilder::retry) and applied by
//! [`send_with_retry`], which the PostgREST query builder uses for `GET`,
//! `HEAD` and `OPTIONS` requests. Other services send each request once.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use reqwest::StatusCode;

use crate::http::RequestBuilder;
use crate::platform;

/// How transient failures of idempotent requests are retried.
///
/// The policy follows supabase-js (`postgrest-js` `fetchWithRetry`):
///
/// - only `GET`, `HEAD` and `OPTIONS` requests are retried;
/// - only on a `503` (service unavailable) or `520` (origin error) response,
///   or on a transport error raised while sending the request (connection
///   refused or reset, DNS failure, ...);
/// - up to 3 retries by default, the delay before retry `n` (0-based) being
///   `base_delay * 2^n` capped at `max_delay` (defaults 1 s and 30 s, i.e.
///   1 s, 2 s, 4 s, ...);
/// - a `Retry-After` header given in whole seconds replaces the computed
///   delay (an HTTP-date value is ignored and the backoff is used);
/// - every retried attempt carries an `X-Retry-Count: <n>` header, `n`
///   being 1 on the first retry; the first attempt has no such header.
///
/// Known differences from supabase-js, all deliberate:
///
/// - **Jitter.** The computed backoff uses "equal jitter": the delay is
///   drawn uniformly from the upper half of `[0, base_delay * 2^n]`, so
///   clients that failed together do not retry in lock-step. supabase-js
///   waits exactly `base_delay * 2^n`.
/// - **`Retry-After` cap.** A `Retry-After` delay is capped at `max_delay`
///   as a safety bound against a server asking for a very long wait;
///   supabase-js honours it uncapped.
/// - **Timeouts are not retried.** A request that hits the client's
///   configured timeout (or connect timeout) is returned as is: the timeout
///   is the analogue of an aborted signal, which supabase-js does not retry
///   either, and retrying it would multiply the caller's wait.
///
/// Build a config with [`RetryConfig::new`] / [`Default`] and the setters
/// ([`max_retries`](Self::max_retries), [`base_delay`](Self::base_delay),
/// [`max_delay`](Self::max_delay), [`enabled`](Self::enabled)); the fields
/// stay readable. The struct is `#[non_exhaustive]`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RetryConfig {
    /// Retries after the first attempt (default 3). `0` disables retrying.
    pub max_retries: u32,
    /// Delay before the first retry; doubles on each further retry
    /// (default 1 s, as in supabase-js).
    pub base_delay: Duration,
    /// Upper bound for a single delay, including one from `Retry-After`
    /// (default 30 s, as in supabase-js).
    pub max_delay: Duration,
    /// Master switch (default `true`). `false` sends every request once.
    pub enabled: bool,
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            max_retries: 3,
            base_delay: Duration::from_secs(1),
            max_delay: Duration::from_secs(30),
            enabled: true,
        }
    }
}

impl RetryConfig {
    /// The default policy.
    pub fn new() -> Self {
        Self::default()
    }

    /// A policy that never retries.
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            ..Self::default()
        }
    }

    /// Set the number of retries after the first attempt.
    pub fn max_retries(mut self, n: u32) -> Self {
        self.max_retries = n;
        self
    }

    /// Set the delay before the first retry.
    pub fn base_delay(mut self, delay: Duration) -> Self {
        self.base_delay = delay;
        self
    }

    /// Set the upper bound for a single delay.
    pub fn max_delay(mut self, delay: Duration) -> Self {
        self.max_delay = delay;
        self
    }

    /// Turn retrying on or off.
    pub fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Whether this policy ever retries.
    pub fn is_active(&self) -> bool {
        self.enabled && self.max_retries > 0
    }

    /// The delay before retry number `attempt` (0-based) when the server did
    /// not say: `base_delay * 2^attempt`, capped at `max_delay`, with jitter
    /// in the upper half of that range.
    pub fn backoff(&self, attempt: u32) -> Duration {
        let exp = self
            .base_delay
            .checked_mul(1u32.checked_shl(attempt.min(31)).unwrap_or(u32::MAX))
            .unwrap_or(self.max_delay)
            .min(self.max_delay);
        // Equal jitter: exp/2 + random in [0, exp/2].
        let half = exp / 2;
        half + half.mul_f64(jitter_fraction())
    }

    /// The delay to wait before retrying `response`: its `Retry-After` header
    /// (whole seconds) when present and valid, otherwise [`backoff`](Self::backoff).
    /// Either way the result is capped at `max_delay`.
    pub fn delay_for(&self, response: &reqwest::Response, attempt: u32) -> Duration {
        retry_after(response)
            .map(|d| d.min(self.max_delay))
            .unwrap_or_else(|| self.backoff(attempt))
    }
}

/// Whether a response status is one the policy retries.
pub fn is_retryable_status(status: StatusCode) -> bool {
    status == StatusCode::SERVICE_UNAVAILABLE || status.as_u16() == 520
}

/// Whether a transport error is one the policy retries: a failure to
/// connect or another error raised while sending the request, but not a
/// timeout (see [`RetryConfig`]), nor a body, decode, redirect or builder
/// error.
pub fn is_retryable_error(err: &reqwest::Error) -> bool {
    // reqwest reports a timeout as a request error too: exclude it first.
    if err.is_timeout() {
        return false;
    }
    #[cfg(not(target_arch = "wasm32"))]
    let connect = err.is_connect();
    #[cfg(target_arch = "wasm32")]
    let connect = false;
    connect || err.is_request()
}

/// Whether `method` is one the policy retries (`GET`, `HEAD` and `OPTIONS`).
pub fn is_retryable_method(method: &reqwest::Method) -> bool {
    *method == reqwest::Method::GET
        || *method == reqwest::Method::HEAD
        || *method == reqwest::Method::OPTIONS
}

/// Header sent on every retried attempt with the retry number (1 for the
/// first retry), as supabase-js does.
const X_RETRY_COUNT: &str = "x-retry-count";

/// `Retry-After` in whole seconds, if the response carries one. An HTTP-date
/// value is not parsed (the backoff schedule is used instead). The caller
/// caps the value at [`RetryConfig::max_delay`].
pub fn retry_after(response: &reqwest::Response) -> Option<Duration> {
    response
        .headers()
        .get(reqwest::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()
        .map(Duration::from_secs)
}

/// Send `request`, retrying it according to `config` when it is a `GET`,
/// `HEAD` or `OPTIONS` request that fails with a retryable status or
/// transport error. Each retried attempt carries an
/// `X-Retry-Count` header.
///
/// Requests with another method, or whose body cannot be cloned, are sent
/// once. Delays use [`platform::sleep`], so this works on wasm32 too.
pub async fn send_with_retry(
    request: RequestBuilder,
    config: &RetryConfig,
) -> reqwest::Result<reqwest::Response> {
    let client = request.client().clone();
    let request = request.build()?;
    if !config.is_active() || !is_retryable_method(request.method()) {
        return client.execute(request).await;
    }

    let method = request.method().clone();
    let mut attempt: u32 = 0;
    let mut request = request;
    loop {
        // The copy must be taken before the send consumes the request. A
        // request whose body cannot be cloned (a stream) is sent once.
        let next = if attempt < config.max_retries {
            request.try_clone()
        } else {
            None
        };
        let result = client.execute(request).await;
        let Some(next) = next else {
            return result;
        };
        let (delay, status) = match &result {
            Ok(resp) if is_retryable_status(resp.status()) => {
                (config.delay_for(resp, attempt), resp.status().as_u16())
            }
            Err(err) if is_retryable_error(err) => (config.backoff(attempt), 0),
            _ => return result,
        };
        attempt += 1;
        tracing::debug!(
            method = %method,
            attempt,
            max_retries = config.max_retries,
            status,
            delay_ms = delay.as_millis() as u64,
            "retrying request"
        );
        // Release the failed response (or error) before sleeping.
        drop(result);
        platform::sleep(delay).await;
        request = next;
        request.headers_mut().insert(
            reqwest::header::HeaderName::from_static(X_RETRY_COUNT),
            reqwest::header::HeaderValue::from(attempt),
        );
    }
}

/// A pseudo-random fraction in `[0, 1)`. Not cryptographic: it only spreads
/// retry times out. Seeded once from the std hasher's per-process randomness
/// and advanced atomically, so concurrent callers never draw the same step.
pub fn jitter_fraction() -> f64 {
    use std::hash::{BuildHasher, Hasher};
    use std::sync::OnceLock;
    static STATE: OnceLock<AtomicU64> = OnceLock::new();
    let state = STATE.get_or_init(|| {
        let seed = std::collections::hash_map::RandomState::new()
            .build_hasher()
            .finish();
        AtomicU64::new(seed | 1)
    });
    // splitmix64 step (atomic fetch_add prevents concurrent identical draws).
    let x = state
        .fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed)
        .wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = x;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    (z >> 11) as f64 / (1u64 << 53) as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy() {
        let c = RetryConfig::default();
        assert_eq!(c.max_retries, 3);
        assert_eq!(c.base_delay, Duration::from_secs(1));
        assert_eq!(c.max_delay, Duration::from_secs(30));
        assert!(c.enabled);
        assert!(c.is_active());
        assert!(!RetryConfig::disabled().is_active());
        assert!(!RetryConfig::new().max_retries(0).is_active());
    }

    #[test]
    fn backoff_grows_and_is_capped_with_jitter() {
        let c = RetryConfig::new()
            .base_delay(Duration::from_millis(100))
            .max_delay(Duration::from_millis(350));
        for _ in 0..50 {
            let d0 = c.backoff(0);
            assert!(
                d0 >= Duration::from_millis(50) && d0 <= Duration::from_millis(100),
                "{d0:?}"
            );
            let d1 = c.backoff(1);
            assert!(
                d1 >= Duration::from_millis(100) && d1 <= Duration::from_millis(200),
                "{d1:?}"
            );
            // 400 ms would exceed the cap: capped at 350 ms.
            let d2 = c.backoff(2);
            assert!(
                d2 >= Duration::from_millis(175) && d2 <= Duration::from_millis(350),
                "{d2:?}"
            );
            // Huge attempt numbers do not overflow.
            let big = c.backoff(200);
            assert!(big <= Duration::from_millis(350));
        }
    }

    #[test]
    fn backoff_never_panics_for_any_attempt_or_extreme_delays() {
        let c = RetryConfig::new()
            .base_delay(Duration::from_millis(1))
            .max_delay(Duration::from_secs(30));
        for attempt in [30, 31, 32, 33, 63, 64, 65, 1000, u32::MAX] {
            assert!(c.backoff(attempt) <= Duration::from_secs(30), "{attempt}");
        }
        // base_delay * 2^31 overflows Duration: capped, not a panic.
        let huge = RetryConfig::new()
            .base_delay(Duration::MAX)
            .max_delay(Duration::MAX);
        for attempt in [0, 1, 31, 32, u32::MAX] {
            let _ = huge.backoff(attempt);
        }
        let zero = RetryConfig::new()
            .base_delay(Duration::ZERO)
            .max_delay(Duration::ZERO);
        assert_eq!(zero.backoff(u32::MAX), Duration::ZERO);
    }

    #[test]
    fn jitter_is_a_fraction() {
        for _ in 0..1000 {
            let j = jitter_fraction();
            assert!((0.0..1.0).contains(&j), "{j}");
        }
    }

    #[test]
    fn retryable_statuses_and_methods() {
        assert!(is_retryable_status(StatusCode::SERVICE_UNAVAILABLE));
        assert!(is_retryable_status(StatusCode::from_u16(520).unwrap()));
        assert!(!is_retryable_status(StatusCode::INTERNAL_SERVER_ERROR));
        assert!(!is_retryable_status(StatusCode::BAD_GATEWAY));
        assert!(!is_retryable_status(StatusCode::TOO_MANY_REQUESTS));
        assert!(!is_retryable_status(StatusCode::OK));
        assert!(is_retryable_method(&reqwest::Method::GET));
        assert!(is_retryable_method(&reqwest::Method::HEAD));
        assert!(is_retryable_method(&reqwest::Method::OPTIONS));
        assert!(!is_retryable_method(&reqwest::Method::PUT));
        assert!(!is_retryable_method(&reqwest::Method::POST));
        assert!(!is_retryable_method(&reqwest::Method::PATCH));
        assert!(!is_retryable_method(&reqwest::Method::DELETE));
    }

    #[cfg(not(target_arch = "wasm32"))]
    mod with_server {
        use super::super::*;
        use crate::http::HttpClient;
        use wiremock::matchers::any;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        #[tokio::test]
        async fn retry_after_header_is_parsed_in_seconds() {
            let server = MockServer::start().await;
            Mock::given(any())
                .respond_with(ResponseTemplate::new(503).insert_header("retry-after", "2"))
                .mount(&server)
                .await;
            let http = HttpClient::new(reqwest::Client::new());
            let resp = http.get(server.uri()).send().await.unwrap();
            assert_eq!(retry_after(&resp), Some(Duration::from_secs(2)));
            let c = RetryConfig::new().max_delay(Duration::from_secs(1));
            // Capped at max_delay.
            assert_eq!(c.delay_for(&resp, 0), Duration::from_secs(1));
        }

        #[tokio::test]
        async fn retry_after_date_falls_back_to_backoff() {
            let server = MockServer::start().await;
            Mock::given(any())
                .respond_with(
                    ResponseTemplate::new(503)
                        .insert_header("retry-after", "Wed, 21 Oct 2015 07:28:00 GMT"),
                )
                .mount(&server)
                .await;
            let http = HttpClient::new(reqwest::Client::new());
            let resp = http.get(server.uri()).send().await.unwrap();
            assert_eq!(retry_after(&resp), None);
            let c = RetryConfig::new().base_delay(Duration::from_millis(10));
            assert!(c.delay_for(&resp, 0) <= Duration::from_millis(10));
        }

        #[tokio::test]
        async fn disabled_policy_sends_once() {
            let server = MockServer::start().await;
            Mock::given(any())
                .respond_with(ResponseTemplate::new(503))
                .mount(&server)
                .await;
            let http = HttpClient::new(reqwest::Client::new());
            let resp = send_with_retry(http.get(server.uri()), &RetryConfig::disabled())
                .await
                .unwrap();
            assert_eq!(resp.status().as_u16(), 503);
            assert_eq!(server.received_requests().await.unwrap().len(), 1);
        }

        fn fast() -> RetryConfig {
            RetryConfig::new()
                .base_delay(Duration::from_millis(2))
                .max_delay(Duration::from_millis(10))
        }

        async fn always_503() -> MockServer {
            let server = MockServer::start().await;
            Mock::given(any())
                .respond_with(ResponseTemplate::new(503))
                .mount(&server)
                .await;
            server
        }

        #[tokio::test]
        async fn client_errors_are_not_retried_but_503_is() {
            let http = HttpClient::new(reqwest::Client::new());
            for status in [400u16, 401, 403, 404, 409, 422, 429] {
                let server = MockServer::start().await;
                Mock::given(any())
                    .respond_with(ResponseTemplate::new(status))
                    .mount(&server)
                    .await;
                let resp = send_with_retry(http.get(server.uri()), &fast())
                    .await
                    .unwrap();
                assert_eq!(resp.status().as_u16(), status);
                assert_eq!(
                    server.received_requests().await.unwrap().len(),
                    1,
                    "GET {status} was retried"
                );
            }
            let server = always_503().await;
            let resp = send_with_retry(http.get(server.uri()), &fast())
                .await
                .unwrap();
            assert_eq!(resp.status().as_u16(), 503);
            // 1 attempt + 3 retries.
            assert_eq!(server.received_requests().await.unwrap().len(), 4);
        }

        #[tokio::test]
        async fn options_is_retried() {
            let server = always_503().await;
            let http = HttpClient::new(reqwest::Client::new());
            let resp = send_with_retry(
                http.request(reqwest::Method::OPTIONS, server.uri()),
                &fast(),
            )
            .await
            .unwrap();
            assert_eq!(resp.status().as_u16(), 503);
            // 1 attempt + 3 retries.
            assert_eq!(server.received_requests().await.unwrap().len(), 4);
        }

        #[tokio::test]
        async fn post_is_never_retried() {
            let server = always_503().await;
            let http = HttpClient::new(reqwest::Client::new());
            let resp = send_with_retry(http.post(server.uri()).body("x"), &fast())
                .await
                .unwrap();
            assert_eq!(resp.status().as_u16(), 503);
            assert_eq!(server.received_requests().await.unwrap().len(), 1);
        }

        #[tokio::test]
        async fn put_patch_delete_are_never_retried() {
            for m in [
                reqwest::Method::PUT,
                reqwest::Method::PATCH,
                reqwest::Method::DELETE,
            ] {
                let server = always_503().await;
                let http = HttpClient::new(reqwest::Client::new());
                let resp =
                    send_with_retry(http.request(m.clone(), server.uri()).body("x"), &fast())
                        .await
                        .unwrap();
                assert_eq!(resp.status().as_u16(), 503, "{m}");
                let reqs = server.received_requests().await.unwrap();
                assert_eq!(reqs.len(), 1, "{m}");
                assert!(reqs[0].headers.get("x-retry-count").is_none(), "{m}");
            }
        }

        #[tokio::test]
        async fn retries_carry_x_retry_count() {
            let server = always_503().await;
            let http = HttpClient::new(reqwest::Client::new());
            send_with_retry(http.get(server.uri()), &fast())
                .await
                .unwrap();
            let counts: Vec<Option<String>> = server
                .received_requests()
                .await
                .unwrap()
                .iter()
                .map(|r| {
                    r.headers
                        .get("x-retry-count")
                        .map(|v| v.to_str().unwrap().to_owned())
                })
                .collect();
            assert_eq!(
                counts,
                vec![
                    None,
                    Some("1".to_owned()),
                    Some("2".to_owned()),
                    Some("3".to_owned()),
                ]
            );
        }

        #[tokio::test]
        async fn timeout_is_not_retried() {
            let server = MockServer::start().await;
            Mock::given(any())
                .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_millis(2000)))
                .mount(&server)
                .await;
            let http = HttpClient::new(
                reqwest::Client::builder()
                    .timeout(Duration::from_millis(200))
                    .build()
                    .unwrap(),
            );
            let err = send_with_retry(http.get(server.uri()), &fast())
                .await
                .unwrap_err();
            assert!(err.is_timeout(), "{err}");
            assert!(!is_retryable_error(&err));
            assert_eq!(server.received_requests().await.unwrap().len(), 1);
        }

        #[tokio::test]
        async fn connect_refused_is_retried() {
            // Bind then drop a listener: its port now refuses connections.
            let port = {
                let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                l.local_addr().unwrap().port()
            };
            let url = format!("http://127.0.0.1:{port}/");
            let http = HttpClient::new(reqwest::Client::new());
            let config = RetryConfig::new()
                .max_retries(2)
                .base_delay(Duration::from_millis(40))
                .max_delay(Duration::from_millis(200));
            let started = std::time::Instant::now();
            let err = send_with_retry(http.get(&url), &config).await.unwrap_err();
            let elapsed = started.elapsed();
            assert!(err.is_connect(), "{err}");
            assert!(is_retryable_error(&err), "{err}");
            // Two retries slept at least 20 ms + 40 ms (equal jitter keeps at
            // least half of 40 ms and 80 ms); without retrying the refusal
            // comes back at once.
            assert!(elapsed >= Duration::from_millis(60), "{elapsed:?}");
        }

        #[tokio::test]
        async fn dropped_connection_is_retried_and_counted() {
            // A server that accepts and closes every connection without
            // answering: a request error that is neither connect nor timeout.
            use std::sync::atomic::AtomicUsize;
            use std::sync::Arc;
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let accepted = Arc::new(AtomicUsize::new(0));
            let counter = accepted.clone();
            // Detached: it ends with the test process.
            std::thread::spawn(move || {
                for sock in listener.incoming() {
                    counter.fetch_add(1, Ordering::SeqCst);
                    drop(sock);
                }
            });
            let http = HttpClient::new(reqwest::Client::new());
            let err = send_with_retry(http.get(format!("http://{addr}/")), &fast())
                .await
                .unwrap_err();
            assert!(err.is_request() && !err.is_timeout(), "{err}");
            assert_eq!(accepted.load(Ordering::SeqCst), 4);
        }

        /// A 503 carrying the given raw `Retry-After` header value.
        async fn resp_with_retry_after(value: &str) -> (MockServer, reqwest::Response) {
            let server = MockServer::start().await;
            Mock::given(any())
                .respond_with(ResponseTemplate::new(503).insert_header("retry-after", value))
                .mount(&server)
                .await;
            let http = HttpClient::new(reqwest::Client::new());
            let resp = http.get(server.uri()).send().await.unwrap();
            (server, resp)
        }

        #[tokio::test]
        async fn malformed_retry_after_falls_back_to_backoff() {
            let c = RetryConfig::new()
                .base_delay(Duration::from_millis(10))
                .max_delay(Duration::from_secs(5));
            // Negative, fractional, empty, blank, exponent, overflowing u64:
            // none is a valid delta-seconds value.
            for raw in ["-1", "1.5", "", "   ", "1e3", "18446744073709551616"] {
                let (_server, resp) = resp_with_retry_after(raw).await;
                assert_eq!(retry_after(&resp), None, "Retry-After {raw:?}");
                let d = c.delay_for(&resp, 0);
                assert!(d <= Duration::from_millis(10), "Retry-After {raw:?}: {d:?}");
            }
            // Surrounding whitespace is tolerated, and so (leniently, via
            // u64::from_str) is a leading `+`.
            let (_server, resp) = resp_with_retry_after(" 3 ").await;
            assert_eq!(retry_after(&resp), Some(Duration::from_secs(3)));
            let (_server, resp) = resp_with_retry_after("+2").await;
            assert_eq!(retry_after(&resp), Some(Duration::from_secs(2)));
        }

        #[tokio::test]
        async fn huge_retry_after_is_capped_without_overflow() {
            let (_server, resp) = resp_with_retry_after("18446744073709551615").await;
            assert_eq!(retry_after(&resp), Some(Duration::from_secs(u64::MAX)));
            let c = RetryConfig::new().max_delay(Duration::from_millis(250));
            assert_eq!(c.delay_for(&resp, 0), Duration::from_millis(250));
            assert_eq!(c.delay_for(&resp, u32::MAX), Duration::from_millis(250));
        }

        #[tokio::test]
        async fn retry_after_zero_retries_immediately_but_is_bounded() {
            let server = MockServer::start().await;
            Mock::given(any())
                .respond_with(ResponseTemplate::new(503).insert_header("retry-after", "0"))
                .mount(&server)
                .await;
            let http = HttpClient::new(reqwest::Client::new());
            // A large base delay proves Retry-After: 0 is honoured (no
            // backoff sleep) while max_retries still bounds the attempts.
            let config = RetryConfig::new()
                .max_retries(5)
                .base_delay(Duration::from_secs(10))
                .max_delay(Duration::from_secs(30));
            let started = std::time::Instant::now();
            let resp = send_with_retry(http.get(server.uri()), &config)
                .await
                .unwrap();
            assert_eq!(resp.status().as_u16(), 503);
            assert_eq!(server.received_requests().await.unwrap().len(), 6);
            assert!(started.elapsed() < Duration::from_secs(5));
        }
    }
}
