//! HTTP helpers shared by the service clients: body limits, the redirect
//! policy, header helpers and the configured transport ([`HttpClient`]).

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use reqwest::header::{HeaderMap, HeaderValue};

pub use crate::retry::RetryConfig;

/// Largest error body read from a failed response. Anything past this is
/// discarded, so a misbehaving or hostile server cannot make the client buffer
/// an unbounded error message.
pub const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;

/// Error from [`read_body_limited`]. `#[non_exhaustive]`.
#[derive(Debug)]
#[non_exhaustive]
pub enum BodyReadError {
    /// The transport failed while reading the body.
    Http(reqwest::Error),
    /// The body is larger than the allowed limit.
    TooLarge {
        /// The configured limit in bytes.
        limit: u64,
    },
}

impl fmt::Display for BodyReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BodyReadError::Http(e) => write!(f, "{}", e),
            BodyReadError::TooLarge { limit } => {
                write!(f, "response body exceeds the {} byte limit", limit)
            }
        }
    }
}

impl std::error::Error for BodyReadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            BodyReadError::Http(e) => Some(e),
            BodyReadError::TooLarge { .. } => None,
        }
    }
}

impl From<reqwest::Error> for BodyReadError {
    fn from(e: reqwest::Error) -> Self {
        BodyReadError::Http(e.without_url())
    }
}

/// Read a response body, failing with [`BodyReadError::TooLarge`] once more
/// than `limit` bytes arrive. `None` reads the whole body.
///
/// On native targets the body is streamed and reading stops at the limit. On
/// wasm32 the `Content-Length` header is checked first and the length of the
/// buffered body afterwards.
pub async fn read_body_limited(
    resp: reqwest::Response,
    limit: Option<u64>,
) -> Result<Vec<u8>, BodyReadError> {
    let Some(limit) = limit else {
        return Ok(resp.bytes().await?.to_vec());
    };
    if let Some(len) = resp.content_length() {
        if len > limit {
            return Err(BodyReadError::TooLarge { limit });
        }
    }
    read_capped(resp, limit).await
}

#[cfg(not(target_arch = "wasm32"))]
async fn read_capped(mut resp: reqwest::Response, limit: u64) -> Result<Vec<u8>, BodyReadError> {
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if buf.len() as u64 + chunk.len() as u64 > limit {
            return Err(BodyReadError::TooLarge { limit });
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

#[cfg(target_arch = "wasm32")]
async fn read_capped(resp: reqwest::Response, limit: u64) -> Result<Vec<u8>, BodyReadError> {
    let bytes = resp.bytes().await?;
    if bytes.len() as u64 > limit {
        return Err(BodyReadError::TooLarge { limit });
    }
    Ok(bytes.to_vec())
}

/// Read at most [`MAX_ERROR_BODY_BYTES`] of an error response body.
///
/// Bodies over the limit are truncated rather than rejected, since the caller
/// only wants a message out of them. Transport errors yield an empty body.
pub async fn read_error_body(resp: reqwest::Response) -> Vec<u8> {
    read_truncated(resp, MAX_ERROR_BODY_BYTES).await
}

#[cfg(not(target_arch = "wasm32"))]
async fn read_truncated(mut resp: reqwest::Response, limit: usize) -> Vec<u8> {
    let mut buf = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        let room = limit - buf.len();
        if chunk.len() >= room {
            buf.extend_from_slice(&chunk[..room]);
            break;
        }
        buf.extend_from_slice(&chunk);
    }
    buf
}

#[cfg(target_arch = "wasm32")]
async fn read_truncated(resp: reqwest::Response, limit: usize) -> Vec<u8> {
    match resp.bytes().await {
        Ok(b) => b[..b.len().min(limit)].to_vec(),
        Err(_) => Vec::new(),
    }
}

/// Most redirect hops [`redirect_policy`] follows before failing the request.
#[cfg(not(target_arch = "wasm32"))]
pub const MAX_REDIRECTS: usize = 10;

/// The redirect policy every `reqwest::Client` in this crate family uses.
///
/// reqwest's default policy drops `Authorization` and cookies on a
/// cross-origin redirect but forwards every other header, including the
/// project's `apikey`. This policy follows a redirect only when the target
/// has the same origin (scheme, host and port) as the original request, up
/// to [`MAX_REDIRECTS`] hops (more is an error). A redirect to another origin
/// is not followed: the 3xx response is returned to the caller as is.
///
/// Native targets only. reqwest's wasm32 backend uses the browser's `fetch`,
/// which follows redirects itself and has no redirect policy hook; the
/// browser does not forward custom headers such as `apikey` to another origin
/// unless that origin allows them through CORS.
#[cfg(not(target_arch = "wasm32"))]
pub fn redirect_policy() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() > MAX_REDIRECTS {
            return attempt.error("too many redirects");
        }
        let same_origin = attempt
            .previous()
            .first()
            .is_some_and(|first| same_origin(first, attempt.url()));
        if same_origin {
            attempt.follow()
        } else {
            tracing::debug!(
                target_scheme = attempt.url().scheme(),
                target_host = attempt.url().host_str().unwrap_or(""),
                "stopped cross-origin redirect to protect credentials"
            );
            attempt.stop()
        }
    })
}

#[cfg(not(target_arch = "wasm32"))]
fn same_origin(a: &url::Url, b: &url::Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str() == b.host_str()
        && a.port_or_known_default() == b.port_or_known_default()
}

/// A `reqwest::ClientBuilder` with the crate family's defaults: the
/// same-origin [`redirect_policy`] and a 10 second connect timeout (native
/// only; reqwest's wasm32 backend has neither). Start from this when passing
/// your own client to [`ClientBuilder::http_client`](crate::ClientBuilder::http_client),
/// or those protections are lost.
pub fn client_builder() -> reqwest::ClientBuilder {
    let builder = reqwest::Client::builder();
    #[cfg(not(target_arch = "wasm32"))]
    let builder = builder
        .redirect(redirect_policy())
        .connect_timeout(CONNECT_TIMEOUT);
    builder
}

/// Time allowed to establish a TCP connection. Native targets only: reqwest's
/// wasm backend has no connect timeout. No total request timeout is set, since
/// long-running requests (edge functions, large transfers) are legitimate.
#[cfg(not(target_arch = "wasm32"))]
pub const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Mark a header value as sensitive so it is omitted from `Debug` output.
pub fn sensitive_header(
    value: &str,
) -> Result<reqwest::header::HeaderValue, reqwest::header::InvalidHeaderValue> {
    let mut v = reqwest::header::HeaderValue::from_str(value)?;
    v.set_sensitive(true);
    Ok(v)
}

/// Build a sensitive `Authorization: Bearer <token>` header value.
pub fn bearer_header(
    token: &str,
) -> Result<reqwest::header::HeaderValue, reqwest::header::InvalidHeaderValue> {
    sensitive_header(&format!("Bearer {}", token))
}

/// Name of the header that identifies this client library to Supabase.
pub const X_CLIENT_INFO: &str = "X-Client-Info";

/// Product token prefix of the [`X_CLIENT_INFO`] header:
/// `supabase-rust/<crate version>`.
///
/// The full default header value includes platform and architecture parameters
/// from [`crate::client_info::default_client_info`].
pub const CLIENT_INFO: &str = concat!("supabase-rust/", env!("CARGO_PKG_VERSION"));

/// Headers every client in the crate family sends by default: just
/// [`X_CLIENT_INFO`] with structured platform and architecture metadata. User
/// headers set on the builder override it.
pub fn default_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    let value = HeaderValue::from_str(&crate::client_info::default_client_info())
        .unwrap_or_else(|_| HeaderValue::from_static(CLIENT_INFO));
    headers.insert(X_CLIENT_INFO, value);
    headers
}

/// Merge `overrides` into `base`: every header in `overrides` replaces the
/// values of the same name in `base`.
pub fn merge_headers(base: &HeaderMap, overrides: &HeaderMap) -> HeaderMap {
    let mut merged = base.clone();
    for name in overrides.keys() {
        merged.remove(name);
        for value in overrides.get_all(name) {
            merged.append(name.clone(), value.clone());
        }
    }
    merged
}

/// The configured HTTP transport of a [`SupabaseClient`](crate::SupabaseClient).
///
/// Wraps a `reqwest::Client` with the headers every request sends by default
/// (the user's global headers, [`X_CLIENT_INFO`], and a service's own headers
/// such as `apikey`), a total per-request timeout and the [`RetryConfig`]. The
/// defaults are applied when a request is sent, and only for headers the
/// request does not set itself, exactly like `reqwest`'s default headers.
/// They therefore work with a user-supplied `reqwest::Client` too.
///
/// Service clients derive their own `HttpClient` with
/// [`with_default_headers`](Self::with_default_headers); they share the
/// underlying connection pool.
#[derive(Clone)]
pub struct HttpClient {
    inner: reqwest::Client,
    defaults: Arc<HeaderMap>,
    timeout: Option<Duration>,
    retry: RetryConfig,
    access_token_provider: Option<crate::auth_token::AccessTokenProvider>,
    trace_config: crate::trace::TracePropagationConfig,
    project_host: Option<Arc<str>>,
}

impl HttpClient {
    /// Wrap `client` with no default headers, no timeout and the default
    /// retry policy.
    pub fn new(client: reqwest::Client) -> Self {
        Self {
            inner: client,
            defaults: Arc::new(HeaderMap::new()),
            timeout: None,
            retry: RetryConfig::default(),
            access_token_provider: None,
            trace_config: crate::trace::TracePropagationConfig::default(),
            project_host: None,
        }
    }

    /// Wrap `client` with explicit defaults.
    pub fn with_options(
        client: reqwest::Client,
        default_headers: HeaderMap,
        timeout: Option<Duration>,
        retry: RetryConfig,
    ) -> Self {
        Self {
            inner: client,
            defaults: Arc::new(default_headers),
            timeout,
            retry,
            access_token_provider: None,
            trace_config: crate::trace::TracePropagationConfig::default(),
            project_host: None,
        }
    }

    /// A transport for a standalone service client: [`client_builder`]'s
    /// defaults plus [`default_headers`] and `headers`.
    pub fn standalone(headers: HeaderMap) -> reqwest::Result<Self> {
        let client = client_builder().build()?;
        Ok(Self::with_options(
            client,
            merge_headers(&default_headers(), &headers),
            None,
            RetryConfig::default(),
        ))
    }

    /// A transport that shares this one's connection pool, timeout and retry
    /// policy, with `headers` added to (and overriding) the default headers.
    pub fn with_default_headers(&self, headers: HeaderMap) -> Self {
        Self {
            inner: self.inner.clone(),
            defaults: Arc::new(merge_headers(&self.defaults, &headers)),
            timeout: self.timeout,
            retry: self.retry.clone(),
            access_token_provider: self.access_token_provider.clone(),
            trace_config: self.trace_config,
            project_host: self.project_host.clone(),
        }
    }

    /// Configure W3C Trace Context propagation and origination on this transport.
    pub fn with_trace_config(&self, trace_config: crate::trace::TracePropagationConfig) -> Self {
        Self {
            trace_config,
            ..self.clone()
        }
    }

    /// Associate the Supabase project host with this transport so unsampled W3C
    /// trace origination applies to self-hosted or local project URLs as well as
    /// `*.supabase.co`.
    pub fn with_project_host(&self, host: Option<String>) -> Self {
        Self {
            project_host: host.map(Arc::from),
            ..self.clone()
        }
    }

    /// Current W3C Trace Context propagation configuration.
    pub fn trace_config(&self) -> crate::trace::TracePropagationConfig {
        self.trace_config
    }

    /// Configured Supabase project host used for unsampled trace origination.
    pub fn project_host(&self) -> Option<&str> {
        self.project_host.as_deref()
    }

    /// Inject or originate W3C `traceparent` / `tracestate` headers for `url`
    /// into `headers`, returning the effective 32-hex `trace_id` if present.
    pub fn apply_trace_headers(&self, headers: &mut HeaderMap, url: &url::Url) -> Option<String> {
        crate::trace::inject_trace_headers(headers, url, self.trace_config, self.project_host())
    }

    /// Like [`apply_trace_headers`](Self::apply_trace_headers), parsing `url`
    /// from a string slice.
    pub fn apply_trace_headers_str(&self, headers: &mut HeaderMap, url: &str) -> Option<String> {
        url::Url::parse(url)
            .ok()
            .and_then(|parsed| self.apply_trace_headers(headers, &parsed))
    }

    /// This transport with an optional third-party [`crate::AccessTokenProvider`].
    pub fn with_access_token_provider(
        &self,
        provider: Option<crate::auth_token::AccessTokenProvider>,
    ) -> Self {
        Self {
            access_token_provider: provider,
            ..self.clone()
        }
    }

    /// The third-party [`crate::AccessTokenProvider`] attached to this transport, if any.
    pub fn access_token_provider(&self) -> Option<&crate::auth_token::AccessTokenProvider> {
        self.access_token_provider.as_ref()
    }

    /// This transport with another total per-request timeout (`None`: no
    /// timeout beyond the connect timeout).
    pub fn with_timeout(&self, timeout: Option<Duration>) -> Self {
        Self {
            timeout,
            ..self.clone()
        }
    }

    /// This transport with another retry policy.
    pub fn with_retry(&self, retry: RetryConfig) -> Self {
        Self {
            retry,
            ..self.clone()
        }
    }

    /// The underlying `reqwest::Client`. Requests made directly on it get
    /// none of the default headers or the timeout.
    pub fn inner(&self) -> &reqwest::Client {
        &self.inner
    }

    /// The headers added to every request that does not set them itself.
    pub fn default_headers(&self) -> &HeaderMap {
        &self.defaults
    }

    /// The total per-request timeout, if any.
    pub fn timeout(&self) -> Option<Duration> {
        self.timeout
    }

    /// The retry policy ([`crate::retry::send_with_retry`] applies it).
    pub fn retry(&self) -> &RetryConfig {
        &self.retry
    }

    /// Start a request. The default headers and the timeout are applied when
    /// it is built or sent.
    pub fn request(&self, method: reqwest::Method, url: impl reqwest::IntoUrl) -> RequestBuilder {
        RequestBuilder {
            inner: self.inner.request(method, url),
            client: self.clone(),
        }
    }

    /// Start a `GET` request.
    pub fn get(&self, url: impl reqwest::IntoUrl) -> RequestBuilder {
        self.request(reqwest::Method::GET, url)
    }

    /// Start a `POST` request.
    pub fn post(&self, url: impl reqwest::IntoUrl) -> RequestBuilder {
        self.request(reqwest::Method::POST, url)
    }

    /// Start a `PUT` request.
    pub fn put(&self, url: impl reqwest::IntoUrl) -> RequestBuilder {
        self.request(reqwest::Method::PUT, url)
    }

    /// Start a `PATCH` request.
    pub fn patch(&self, url: impl reqwest::IntoUrl) -> RequestBuilder {
        self.request(reqwest::Method::PATCH, url)
    }

    /// Start a `DELETE` request.
    pub fn delete(&self, url: impl reqwest::IntoUrl) -> RequestBuilder {
        self.request(reqwest::Method::DELETE, url)
    }

    /// Start a `HEAD` request.
    pub fn head(&self, url: impl reqwest::IntoUrl) -> RequestBuilder {
        self.request(reqwest::Method::HEAD, url)
    }

    /// Add the default headers (for names the request does not set), W3C
    /// `traceparent` / `tracestate` headers, and the timeout (when the request
    /// has none) to a built request.
    pub fn prepare(&self, request: &mut reqwest::Request) {
        let url = request.url().clone();
        let headers = request.headers_mut();
        for name in self.defaults.keys() {
            if !headers.contains_key(name) {
                for value in self.defaults.get_all(name) {
                    headers.append(name.clone(), value.clone());
                }
            }
        }
        let _ = crate::trace::inject_trace_headers(
            headers,
            &url,
            self.trace_config,
            self.project_host(),
        );
        if request.timeout().is_none() {
            if let Some(timeout) = self.timeout {
                *request.timeout_mut() = Some(timeout);
            }
        }
    }

    /// [`prepare`](Self::prepare) `request` and send it (recording OpenTelemetry
    /// client spans and `http.client.request.duration` histograms when the
    /// `otel` feature is enabled).
    pub async fn execute(
        &self,
        mut request: reqwest::Request,
    ) -> reqwest::Result<reqwest::Response> {
        self.prepare(&mut request);
        self.execute_prepared(request).await
    }

    async fn execute_prepared(
        &self,
        request: reqwest::Request,
    ) -> reqwest::Result<reqwest::Response> {
        #[cfg(feature = "otel")]
        {
            let method = request.method().as_str().to_string();
            let url = request.url().clone();
            let trace_id = crate::trace::extract_trace_id(request.headers());
            #[cfg(not(target_arch = "wasm32"))]
            let started = std::time::Instant::now();
            #[cfg(target_arch = "wasm32")]
            let started_ms = js_sys::Date::now();
            let result = self.inner.execute(request).await;
            #[cfg(not(target_arch = "wasm32"))]
            let elapsed = started.elapsed();
            #[cfg(target_arch = "wasm32")]
            let elapsed =
                Duration::from_secs_f64(((js_sys::Date::now() - started_ms).max(0.0)) / 1000.0);
            match &result {
                Ok(resp) => crate::trace::otel_impl::record_http_telemetry(
                    &method,
                    &url,
                    Some(resp.status().as_u16()),
                    None,
                    trace_id.as_deref(),
                    elapsed,
                ),
                Err(err) => {
                    let msg = err.to_string();
                    crate::trace::otel_impl::record_http_telemetry(
                        &method,
                        &url,
                        err.status().map(|s| s.as_u16()),
                        Some(&msg),
                        trace_id.as_deref(),
                        elapsed,
                    );
                }
            }
            result
        }
        #[cfg(not(feature = "otel"))]
        {
            self.inner.execute(request).await
        }
    }
}

impl fmt::Debug for HttpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Sensitive header values print as `Sensitive`.
        f.debug_struct("HttpClient")
            .field("default_headers", &self.defaults)
            .field("timeout", &self.timeout)
            .field("retry", &self.retry)
            .finish_non_exhaustive()
    }
}

/// A request being built on an [`HttpClient`].
///
/// Mirrors the `reqwest::RequestBuilder` methods the crate family uses;
/// [`map`](Self::map) reaches the rest. [`build`](Self::build) and
/// [`send`](Self::send) apply the client's default headers and timeout.
#[must_use = "a request is not sent until `.send()` is awaited"]
pub struct RequestBuilder {
    inner: reqwest::RequestBuilder,
    client: HttpClient,
}

impl RequestBuilder {
    /// Add a header. Like `reqwest`, this appends; use
    /// [`headers`](Self::headers) to replace.
    pub fn header<K, V>(self, key: K, value: V) -> Self
    where
        reqwest::header::HeaderName: TryFrom<K>,
        <reqwest::header::HeaderName as TryFrom<K>>::Error: Into<http::Error>,
        HeaderValue: TryFrom<V>,
        <HeaderValue as TryFrom<V>>::Error: Into<http::Error>,
    {
        self.map(|r| r.header(key, value))
    }

    /// Add headers, replacing any already set with the same names.
    pub fn headers(self, headers: HeaderMap) -> Self {
        self.map(|r| r.headers(headers))
    }

    /// Set `Authorization: Bearer <token>` (marked sensitive).
    pub fn bearer_auth<T: fmt::Display>(self, token: T) -> Self {
        self.map(|r| r.bearer_auth(token))
    }

    /// Set the body.
    pub fn body<T: Into<reqwest::Body>>(self, body: T) -> Self {
        self.map(|r| r.body(body))
    }

    /// Set a JSON body (and `Content-Type: application/json` if unset).
    pub fn json<T: serde::Serialize + ?Sized>(self, json: &T) -> Self {
        self.map(|r| r.json(json))
    }

    /// Set a form-encoded body.
    pub fn form<T: serde::Serialize + ?Sized>(self, form: &T) -> Self {
        self.map(|r| r.form(form))
    }

    /// Set a total timeout for this request, overriding the client's.
    pub fn timeout(self, timeout: Duration) -> Self {
        self.map(|r| r.timeout(timeout))
    }

    /// Apply `f` to the underlying `reqwest::RequestBuilder` (for methods not
    /// mirrored here, such as `multipart`).
    pub fn map(
        mut self,
        f: impl FnOnce(reqwest::RequestBuilder) -> reqwest::RequestBuilder,
    ) -> Self {
        self.inner = f(self.inner);
        self
    }

    /// The transport this request will be sent on.
    pub fn client(&self) -> &HttpClient {
        &self.client
    }

    /// A copy of this builder, or `None` when the body is a stream.
    pub fn try_clone(&self) -> Option<Self> {
        Some(Self {
            inner: self.inner.try_clone()?,
            client: self.client.clone(),
        })
    }

    /// Build the request with the default headers and timeout applied.
    pub fn build(self) -> reqwest::Result<reqwest::Request> {
        let mut request = self.inner.build()?;
        self.client.prepare(&mut request);
        Ok(request)
    }

    /// Build and send the request.
    pub async fn send(self) -> reqwest::Result<reqwest::Response> {
        let client = self.client.clone();
        let request = self.build()?;
        client.execute_prepared(request).await
    }
}

impl fmt::Debug for RequestBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestBuilder")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensitive_header_is_redacted_in_debug() {
        let v = bearer_header("secret").unwrap();
        assert!(v.is_sensitive());
        assert!(!format!("{:?}", v).contains("secret"));
    }

    #[cfg(not(target_arch = "wasm32"))]
    mod redirects {
        use super::super::client_builder;
        use wiremock::matchers::{any, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        fn client() -> reqwest::Client {
            let mut headers = reqwest::header::HeaderMap::new();
            headers.insert("apikey", super::sensitive_header("secret-key").unwrap());
            client_builder().default_headers(headers).build().unwrap()
        }

        #[tokio::test]
        async fn cross_origin_redirect_is_not_followed() {
            let origin = MockServer::start().await;
            let other = MockServer::start().await;
            Mock::given(path("/start"))
                .respond_with(
                    ResponseTemplate::new(302)
                        .insert_header("location", format!("{}/steal", other.uri())),
                )
                .mount(&origin)
                .await;
            Mock::given(any())
                .respond_with(ResponseTemplate::new(200))
                .mount(&other)
                .await;

            let resp = client()
                .get(format!("{}/start", origin.uri()))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status().as_u16(), 302);
            // Nothing (and so no apikey) reached the other origin.
            assert!(other.received_requests().await.unwrap().is_empty());
        }

        #[tokio::test]
        async fn same_origin_redirect_is_followed() {
            let origin = MockServer::start().await;
            Mock::given(path("/start"))
                .respond_with(
                    ResponseTemplate::new(302)
                        .insert_header("location", format!("{}/next", origin.uri())),
                )
                .mount(&origin)
                .await;
            Mock::given(path("/next"))
                .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
                .mount(&origin)
                .await;

            let resp = client()
                .get(format!("{}/start", origin.uri()))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status().as_u16(), 200);
            assert_eq!(resp.text().await.unwrap(), "ok");
            let requests = origin.received_requests().await.unwrap();
            assert_eq!(requests.len(), 2);
            assert_eq!(requests[1].headers.get("apikey").unwrap(), "secret-key");
        }

        #[tokio::test]
        async fn redirect_loops_stop_after_the_hop_limit() {
            let origin = MockServer::start().await;
            Mock::given(path("/loop"))
                .respond_with(
                    ResponseTemplate::new(302)
                        .insert_header("location", format!("{}/loop", origin.uri())),
                )
                .mount(&origin)
                .await;
            let err = client()
                .get(format!("{}/loop", origin.uri()))
                .send()
                .await
                .unwrap_err();
            assert!(err.is_redirect(), "{err}");
            assert_eq!(
                origin.received_requests().await.unwrap().len(),
                super::super::MAX_REDIRECTS + 1
            );
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    mod body_limits {
        use super::super::*;
        use std::io::{Read, Write};
        use wiremock::matchers::any;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        /// A response with a `Content-Length` header and `len` bytes of body.
        /// The server is returned too: it must outlive the body read.
        async fn sized(len: usize) -> (MockServer, reqwest::Response) {
            let server = MockServer::start().await;
            Mock::given(any())
                .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b'x'; len]))
                .mount(&server)
                .await;
            let resp = reqwest::get(server.uri()).await.unwrap();
            assert_eq!(resp.content_length(), Some(len as u64));
            (server, resp)
        }

        /// A chunked response (no `Content-Length`) sent from a plain thread,
        /// so the streaming limit is checked, not the header.
        async fn chunked(chunks: Vec<usize>) -> reqwest::Response {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            std::thread::spawn(move || {
                let (mut sock, _) = listener.accept().unwrap();
                let mut buf = [0u8; 4096];
                let mut req = Vec::new();
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = sock.read(&mut buf).unwrap();
                    if n == 0 {
                        return;
                    }
                    req.extend_from_slice(&buf[..n]);
                }
                let mut out =
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                        .to_vec();
                for len in chunks {
                    out.extend_from_slice(format!("{len:x}\r\n").as_bytes());
                    out.extend(std::iter::repeat_n(b'y', len));
                    out.extend_from_slice(b"\r\n");
                    // Separate writes so the client sees separate chunks.
                    let _ = sock.write_all(&out);
                    let _ = sock.flush();
                    out.clear();
                }
                let _ = sock.write_all(b"0\r\n\r\n");
            });
            let resp = reqwest::get(format!("http://{addr}/")).await.unwrap();
            assert_eq!(resp.content_length(), None);
            resp
        }

        #[tokio::test]
        async fn content_length_exactly_at_the_limit_is_read() {
            let body = read_body_limited(sized(100).await.1, Some(100))
                .await
                .unwrap();
            assert_eq!(body.len(), 100);
        }

        #[tokio::test]
        async fn content_length_one_over_the_limit_is_rejected() {
            let err = read_body_limited(sized(101).await.1, Some(100))
                .await
                .unwrap_err();
            assert!(
                matches!(err, BodyReadError::TooLarge { limit: 100 }),
                "{err:?}"
            );
        }

        #[tokio::test]
        async fn streamed_body_exactly_at_the_limit_is_read() {
            let body = read_body_limited(chunked(vec![40, 40, 20]).await, Some(100))
                .await
                .unwrap();
            assert_eq!(body, vec![b'y'; 100]);
        }

        #[tokio::test]
        async fn streamed_body_one_over_the_limit_is_rejected() {
            let err = read_body_limited(chunked(vec![40, 40, 21]).await, Some(100))
                .await
                .unwrap_err();
            assert!(
                matches!(err, BodyReadError::TooLarge { limit: 100 }),
                "{err:?}"
            );
        }

        #[tokio::test]
        async fn no_limit_reads_everything() {
            let body = read_body_limited(sized(5000).await.1, None).await.unwrap();
            assert_eq!(body.len(), 5000);
            let body = read_body_limited(chunked(vec![3000, 3000]).await, None)
                .await
                .unwrap();
            assert_eq!(body.len(), 6000);
        }

        #[tokio::test]
        async fn error_body_at_the_cap_is_kept_whole() {
            let body = read_error_body(sized(MAX_ERROR_BODY_BYTES).await.1).await;
            assert_eq!(body.len(), MAX_ERROR_BODY_BYTES);
            let body = read_error_body(sized(10).await.1).await;
            assert_eq!(body, b"xxxxxxxxxx");
            assert!(read_error_body(sized(0).await.1).await.is_empty());
        }

        #[tokio::test]
        async fn error_body_over_the_cap_is_truncated() {
            let body = read_error_body(sized(MAX_ERROR_BODY_BYTES + 1).await.1).await;
            assert_eq!(body.len(), MAX_ERROR_BODY_BYTES);
            // Across chunk boundaries, cut inside the chunk that crosses it.
            let half = MAX_ERROR_BODY_BYTES / 2;
            let body = read_error_body(chunked(vec![half, half - 1, 2, 500]).await).await;
            assert_eq!(body.len(), MAX_ERROR_BODY_BYTES);
            assert!(body.iter().all(|&b| b == b'y'));
            // Chunks that end exactly on the cap.
            let body = read_error_body(chunked(vec![half, half, 1]).await).await;
            assert_eq!(body.len(), MAX_ERROR_BODY_BYTES);
        }
    }

    #[test]
    fn too_large_display() {
        let e = BodyReadError::TooLarge { limit: 10 };
        assert_eq!(e.to_string(), "response body exceeds the 10 byte limit");
    }

    #[test]
    fn client_info_header() {
        assert!(CLIENT_INFO.starts_with("supabase-rust/"));
        let h = default_headers();
        assert_eq!(
            h.get(X_CLIENT_INFO).unwrap(),
            crate::client_info::default_client_info().as_str()
        );
    }

    #[test]
    fn merge_headers_overrides_by_name() {
        let mut base = HeaderMap::new();
        base.insert("a", HeaderValue::from_static("1"));
        base.append("b", HeaderValue::from_static("2"));
        base.append("b", HeaderValue::from_static("3"));
        let mut over = HeaderMap::new();
        over.insert("b", HeaderValue::from_static("9"));
        over.insert("c", HeaderValue::from_static("4"));
        let m = merge_headers(&base, &over);
        assert_eq!(m.get("a").unwrap(), "1");
        assert_eq!(m.get_all("b").iter().count(), 1);
        assert_eq!(m.get("b").unwrap(), "9");
        assert_eq!(m.get("c").unwrap(), "4");
    }

    #[test]
    fn prepare_fills_only_missing_headers_and_timeout() {
        let mut defaults = HeaderMap::new();
        defaults.insert("apikey", HeaderValue::from_static("k"));
        defaults.insert("content-type", HeaderValue::from_static("application/json"));
        let http = HttpClient::with_options(
            reqwest::Client::new(),
            defaults,
            Some(Duration::from_secs(7)),
            RetryConfig::default(),
        );
        let req = http
            .post("http://localhost/x")
            .header("content-type", "text/plain")
            .build()
            .unwrap();
        assert_eq!(req.headers().get("apikey").unwrap(), "k");
        assert_eq!(req.headers().get_all("content-type").iter().count(), 1);
        assert_eq!(req.headers().get("content-type").unwrap(), "text/plain");
        assert_eq!(req.timeout(), Some(&Duration::from_secs(7)));

        // A per-request timeout wins.
        let req = http
            .get("http://localhost/x")
            .timeout(Duration::from_secs(1))
            .build()
            .unwrap();
        assert_eq!(req.timeout(), Some(&Duration::from_secs(1)));

        // Derived transports layer their headers over the shared ones.
        let mut service = HeaderMap::new();
        service.insert("content-type", HeaderValue::from_static("text/csv"));
        service.insert("x-s", HeaderValue::from_static("1"));
        let derived = http.with_default_headers(service);
        assert_eq!(derived.default_headers().get("apikey").unwrap(), "k");
        assert_eq!(
            derived.default_headers().get("content-type").unwrap(),
            "text/csv"
        );
        assert_eq!(derived.timeout(), Some(Duration::from_secs(7)));
        assert!(std::ptr::eq(derived.inner(), derived.inner()));
        assert_eq!(derived.with_timeout(None).timeout(), None);
    }

    #[test]
    fn standalone_sends_client_info() {
        let http = HttpClient::standalone(HeaderMap::new()).unwrap();
        assert_eq!(
            http.default_headers().get(X_CLIENT_INFO).unwrap(),
            crate::client_info::default_client_info().as_str()
        );
        let dbg = format!("{:?}", http);
        assert!(dbg.contains("HttpClient"));
    }

    #[test]
    fn debug_hides_sensitive_defaults() {
        let mut defaults = HeaderMap::new();
        defaults.insert("apikey", sensitive_header("top-secret").unwrap());
        let http = HttpClient::with_options(
            reqwest::Client::new(),
            defaults,
            None,
            RetryConfig::default(),
        );
        assert!(!format!("{:?}", http).contains("top-secret"));
    }
}
