//! Retry policy for idempotent requests.
//!
//! [`RetryConfig`] is set on a [`SupabaseClient`](crate::SupabaseClient)
//! through [`ClientBuilder::retry`](crate::ClientBuilder::retry) and applied by
//! [`send_with_retry`], which the PostgREST query builder uses for `GET` and
//! `HEAD` requests. Other services send each request once.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use reqwest::StatusCode;

use crate::http::RequestBuilder;
use crate::platform;

/// How transient failures of idempotent requests are retried.
///
/// Only `GET` and `HEAD` requests are retried, and only on a `503`
/// (service unavailable) or `520` (origin error) response or on a connect /
/// timeout error. A `Retry-After` header given in seconds is honoured (capped
/// at `max_delay`); otherwise the delay grows exponentially from `base_delay`
/// with jitter, up to `max_delay`.
///
/// The default is 3 retries from a 500 ms base delay, capped at 10 s. Build
/// a config with `..RetryConfig::default()` or the setters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetryConfig {
    /// Retries after the first attempt (default 3). `0` disables retrying.
    pub max_retries: u32,
    /// Delay before the first retry; doubles on each further retry
    /// (default 500 ms).
    pub base_delay: Duration,
    /// Upper bound for a single delay, including one from `Retry-After`
    /// (default 10 s).
    pub max_delay: Duration,
    /// Master switch (default `true`). `false` sends every request once.
    pub enabled: bool,
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            max_retries: 3,
            base_delay: Duration::from_millis(500),
            max_delay: Duration::from_secs(10),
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

/// Whether a transport error is one the policy retries: a timeout, or (on
/// native targets) a failure to connect.
pub fn is_retryable_error(err: &reqwest::Error) -> bool {
    #[cfg(not(target_arch = "wasm32"))]
    let connect = err.is_connect();
    #[cfg(target_arch = "wasm32")]
    let connect = false;
    err.is_timeout() || connect
}

/// Whether `method` is one the policy retries (`GET` and `HEAD` only).
pub fn is_retryable_method(method: &reqwest::Method) -> bool {
    *method == reqwest::Method::GET || *method == reqwest::Method::HEAD
}

/// `Retry-After` in whole seconds, if the response carries one. An HTTP-date
/// value is not parsed (the backoff schedule is used instead).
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

/// Send `request`, retrying it according to `config` when it is a `GET` or
/// `HEAD` request that fails with a retryable status or transport error.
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
    }
}

/// A pseudo-random fraction in `[0, 1)`. Not cryptographic: it only spreads
/// retry times out. Seeded from the std hasher's per-process randomness and
/// a counter, so it needs no extra dependency and works on wasm32.
fn jitter_fraction() -> f64 {
    use std::hash::{BuildHasher, Hasher};
    static STATE: AtomicU64 = AtomicU64::new(0);
    let mut x = STATE.load(Ordering::Relaxed);
    if x == 0 {
        let seed = std::collections::hash_map::RandomState::new()
            .build_hasher()
            .finish();
        x = seed | 1;
    }
    // splitmix64 step.
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    STATE.store(x, Ordering::Relaxed);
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
        assert_eq!(c.base_delay, Duration::from_millis(500));
        assert_eq!(c.max_delay, Duration::from_secs(10));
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
    }
}
