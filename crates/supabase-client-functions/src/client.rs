use std::fmt;
use std::time::Duration;

use reqwest::header::{HeaderMap, HeaderName, HeaderValue, AUTHORIZATION};
use supabase_client_core::http::{
    bearer_header, read_body_limited, read_error_body, sensitive_header, BodyReadError, HttpClient,
};
use supabase_client_core::{AccessToken, AccessTokenProvider};
use tracing::debug;
use url::Url;

use crate::error::{FunctionsApiErrorResponse, FunctionsError, FunctionsErrorContext};
use crate::stream::{FunctionStream, SseStream};
use crate::types::*;

/// HTTP client for Supabase Edge Functions.
///
/// Communicates with Edge Functions at `/functions/v1/{function_name}`.
///
/// Requests are authorized with, in order of preference: the per-request
/// [`InvokeOptions::authorization`], the token passed to
/// [`set_auth`](FunctionsClient::set_auth), the signed-in user's JWT (when the
/// client was created from a `SupabaseClient` whose auth client has a
/// session), or the API key.
///
/// `Debug` output never includes the API key or tokens.
///
/// # Example
/// ```ignore
/// use supabase_client_functions::{FunctionsClient, InvokeOptions};
/// use serde_json::json;
///
/// let client = FunctionsClient::new("https://your-project.supabase.co", "your-anon-key")?;
/// let response = client.invoke("hello", InvokeOptions::new()
///     .body(json!({"name": "World"}))
/// ).await?;
/// let data: serde_json::Value = response.json()?;
/// ```
#[derive(Clone)]
pub struct FunctionsClient {
    http: HttpClient,
    base_url: Url,
    api_key: String,
    /// Overridden auth token (if set via `set_auth`). Shared by clones.
    auth_override: AccessToken,
    /// Session token shared with a `SupabaseClient`, if wired up.
    session_token: Option<AccessToken>,
    /// The shared transport carries a global `Authorization` header, which
    /// then wins over the session token (supabase-js parity).
    global_authorization: bool,
    max_response_bytes: Option<u64>,
    timeout: Option<Duration>,
    /// Client-wide default region (see [`FunctionsClient::with_region`]).
    region: Option<FunctionRegion>,
}

impl fmt::Debug for FunctionsClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FunctionsClient")
            .field("base_url", &self.base_url.as_str())
            .field("api_key", &"[redacted]")
            .field("auth_override", &self.auth_override)
            .field("session_token", &self.session_token)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("timeout", &self.timeout)
            .field("region", &self.region)
            .finish()
    }
}

impl FunctionsClient {
    /// Create a new Edge Functions client.
    ///
    /// `supabase_url` is the project URL (e.g., `https://your-project.supabase.co`).
    /// `api_key` is the Supabase anon or service_role key.
    pub fn new(supabase_url: &str, api_key: &str) -> Result<Self, FunctionsError> {
        Self::build(supabase_url, api_key, None)
    }

    /// Create a functions client that sends its requests through `http`, the
    /// configured transport of a `SupabaseClient` (connection pool, global
    /// headers, timeout). `SupabaseClient::functions()` uses this.
    pub fn with_http_client(
        supabase_url: &str,
        api_key: &str,
        http: HttpClient,
    ) -> Result<Self, FunctionsError> {
        Self::build(supabase_url, api_key, Some(http))
    }

    fn build(
        supabase_url: &str,
        api_key: &str,
        http: Option<HttpClient>,
    ) -> Result<Self, FunctionsError> {
        let parsed_input = Url::parse(supabase_url)?;
        if !matches!(parsed_input.scheme(), "http" | "https") || parsed_input.cannot_be_a_base() {
            return Err(FunctionsError::InvalidConfig(format!(
                "supabase_url must use http or https with a host: {}",
                supabase_url
            )));
        }
        if parsed_input.query().is_some() || parsed_input.fragment().is_some() {
            return Err(FunctionsError::InvalidConfig(
                "supabase_url must not contain a query string or fragment".to_string(),
            ));
        }
        let base = supabase_url.trim_end_matches('/');
        let base_url = Url::parse(&format!("{}/functions/v1", base))?;
        supabase_client_core::keys::warn_if_privileged_on_wasm(api_key, "functions");

        // supabase-js parity (`fetchWithAuth`): a global `apikey` or
        // `Authorization` header of the shared transport is sent instead of
        // the API-key defaults (and a global `Authorization` also wins over
        // the session token, see `invoke`).
        let (global_apikey, global_authorization) = http.as_ref().map_or((false, false), |h| {
            let globals = h.default_headers();
            (
                globals.contains_key("apikey"),
                globals.contains_key(AUTHORIZATION),
            )
        });
        let mut default_headers = HeaderMap::new();
        if !global_apikey {
            default_headers.insert(
                "apikey",
                sensitive_header(api_key).map_err(|e| {
                    FunctionsError::InvalidConfig(format!("Invalid API key header: {}", e))
                })?,
            );
        }
        if !global_authorization {
            default_headers.insert(
                AUTHORIZATION,
                bearer_header(api_key).map_err(|e| {
                    FunctionsError::InvalidConfig(format!("Invalid auth header: {}", e))
                })?,
            );
        }

        // Standalone: the crate family's defaults (same-origin redirects only,
        // so the `apikey` header is never sent to another origin, and a
        // connect timeout on native targets). Shared: the SupabaseClient's
        // transport with these headers layered over its global ones.
        let http = match http {
            Some(shared) => shared.with_default_headers(default_headers),
            None => HttpClient::standalone(default_headers).map_err(FunctionsError::Http)?,
        };

        Ok(Self {
            http,
            base_url,
            api_key: api_key.to_string(),
            auth_override: AccessToken::new(),
            session_token: None,
            global_authorization,
            max_response_bytes: None,
            timeout: None,
            region: None,
        })
    }

    /// Follow a shared session token (see `SupabaseClient::access_token_handle`).
    ///
    /// While the slot holds a user JWT, invocations use it as the bearer
    /// token, unless [`set_auth`](Self::set_auth) or a per-invocation
    /// authorization overrides it, or the shared transport carries a global
    /// `Authorization` header, which wins as in supabase-js.
    pub fn with_session_token(mut self, token: AccessToken) -> Self {
        self.session_token = Some(token);
        self
    }

    /// Fail invocations whose response body is larger than `max_bytes` with
    /// [`FunctionsError::ResponseTooLarge`]. `None` (the default) means no
    /// limit. Error bodies are always truncated to 64 KiB.
    pub fn with_max_response_size(mut self, max_bytes: Option<u64>) -> Self {
        self.max_response_bytes = max_bytes;
        self
    }

    /// Set a total timeout for each invocation, overriding the
    /// `SupabaseClient`'s (`ClientBuilder::timeout`); [`InvokeOptions::timeout`]
    /// overrides both per call. Without any there is no total timeout, only a
    /// 10 s connect timeout (native targets). On wasm32 the request is
    /// aborted through an `AbortController`.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Set a default deployment region for every invocation made by this
    /// client (supabase-js `new FunctionsClient(url, { region })`).
    ///
    /// A region set per call with [`InvokeOptions::region`] takes precedence
    /// over this default. [`FunctionRegion::Any`] (whether set here or per
    /// call) sends neither the `x-region` header nor the
    /// `forceFunctionRegion` query parameter. A global `x-region` header of
    /// the shared transport replaces the computed `x-region` header (not the
    /// query parameter), as in functions-js.
    pub fn with_region(mut self, region: FunctionRegion) -> Self {
        self.region = Some(region);
        self
    }

    /// Get the base URL for the functions endpoint.
    pub fn base_url(&self) -> &Url {
        &self.base_url
    }

    /// Get the API key used by this client.
    pub fn api_key(&self) -> &str {
        &self.api_key
    }

    /// Set a third-party async JWT callback (e.g. Clerk, Auth0, Firebase).
    ///
    /// Called before each request unless overridden by
    /// [`InvokeOptions::authorization`], [`set_auth`](Self::set_auth), or a
    /// global `Authorization` header. Returning `Ok(None)` falls back to the
    /// API key; returning `Err(e)` fails the invocation without falling back.
    pub fn with_access_token_provider(mut self, provider: AccessTokenProvider) -> Self {
        self.http = self.http.with_access_token_provider(Some(provider));
        self
    }

    /// Update the default auth token for function invocations.
    ///
    /// Subsequent invocations will use `Bearer <token>` unless overridden per-request.
    ///
    /// Mirrors `supabase.functions.setAuth(token)`.
    pub fn set_auth(&self, token: &str) {
        self.auth_override.set(token);
    }

    /// Remove a token set with [`set_auth`](Self::set_auth).
    pub fn clear_auth(&self) {
        self.auth_override.clear();
    }

    /// Build `base_url/<name segments>`.
    ///
    /// The name may contain `/` (nested routes); each piece is pushed as its
    /// own percent-encoded segment so `?` and `#` cannot start a query or
    /// fragment, and empty, `.` and `..` segments are rejected.
    ///
    /// Reject empty, `.` / `..`, or control-character segments (including
    /// `\t`, `\n`, `\r`, which `Url` would otherwise silently delete after
    /// path-segment checks, and which could enable allowlist bypasses or log
    /// injection).
    fn function_url(&self, function_name: &str) -> Result<Url, FunctionsError> {
        if function_name.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(FunctionsError::InvalidFunctionName(
                function_name.to_string(),
            ));
        }
        let segments: Vec<&str> = function_name.split('/').collect();
        if segments
            .iter()
            .any(|s| s.is_empty() || *s == "." || *s == "..")
        {
            return Err(FunctionsError::InvalidFunctionName(
                function_name.to_string(),
            ));
        }
        let mut url = self.base_url.clone();
        {
            let mut path = url
                .path_segments_mut()
                .expect("base_url is checked to be a base in new()");
            path.pop_if_empty();
            for seg in segments {
                path.push(seg);
            }
        }
        Ok(url)
    }

    /// Invoke an Edge Function.
    ///
    /// # Arguments
    /// * `function_name` - The name of the deployed function. May contain `/`
    ///   for sub-paths; `.`, `..` and empty segments are rejected.
    /// * `options` - Invocation options (body, method, headers, region, etc.).
    ///
    /// # Errors
    /// * [`FunctionsError::InvalidFunctionName`] if the name cannot be used in a URL.
    /// * [`FunctionsError::RelayError`] if Supabase infrastructure returned an error (x-relay-error: true).
    /// * [`FunctionsError::HttpError`] if the function returned a non-2xx status.
    /// * [`FunctionsError::ResponseTooLarge`] if a size limit is set and exceeded.
    /// * [`FunctionsError::Http`] on network failure or timeout.
    pub async fn invoke(
        &self,
        function_name: &str,
        options: InvokeOptions,
    ) -> Result<FunctionResponse, FunctionsError> {
        let response = self.send(function_name, options).await?;
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let body = read_body_limited(response, self.max_response_bytes)
            .await
            .map_err(|e| match e {
                BodyReadError::Http(e) => FunctionsError::Http(e),
                BodyReadError::TooLarge { limit } => FunctionsError::ResponseTooLarge { limit },
                // `BodyReadError` is `#[non_exhaustive]`.
                other => {
                    FunctionsError::InvalidConfig(format!("unexpected body read error: {other}"))
                }
            })?;

        Ok(FunctionResponse::new(status, headers, body))
    }

    /// Invoke an Edge Function and stream the response body.
    ///
    /// Errors are the same as [`invoke`](Self::invoke): a relay error or
    /// non-2xx status fails before any of the body is streamed. The client's
    /// response size limit does not apply to the stream; a timeout (from
    /// [`InvokeOptions::timeout`] or [`with_timeout`](Self::with_timeout))
    /// covers the whole stream.
    pub async fn invoke_stream(
        &self,
        function_name: &str,
        options: InvokeOptions,
    ) -> Result<FunctionStream, FunctionsError> {
        let response = self.send(function_name, options).await?;
        Ok(FunctionStream::new(response))
    }

    /// Invoke an Edge Function that responds with Server-Sent Events
    /// (`text/event-stream`) and parse the body into [`SseEvent`](crate::SseEvent)s.
    ///
    /// Sends `Accept: text/event-stream` unless the options set an `Accept`
    /// header. See [`invoke_stream`](Self::invoke_stream) for errors and limits.
    pub async fn invoke_sse(
        &self,
        function_name: &str,
        mut options: InvokeOptions,
    ) -> Result<SseStream, FunctionsError> {
        if !options
            .headers
            .keys()
            .any(|k| k.eq_ignore_ascii_case("accept"))
        {
            options
                .headers
                .insert("accept".to_string(), "text/event-stream".to_string());
        }
        Ok(self.invoke_stream(function_name, options).await?.into_sse())
    }

    /// Build and send the request; turn relay and HTTP errors into
    /// [`FunctionsError`]s carrying the response context.
    #[tracing::instrument(name = "functions.invoke", skip_all, fields(function = %function_name, method = %options.method, status = tracing::field::Empty))]
    async fn send(
        &self,
        function_name: &str,
        options: InvokeOptions,
    ) -> Result<reqwest::Response, FunctionsError> {
        let mut url = self.function_url(function_name)?;
        debug!(function = function_name, method = %options.method, "Invoking edge function");

        // Collect the per-request headers in one map so each name has exactly
        // one value: defaults first, then user headers replace them
        // (functions-js semantics). reqwest only adds the client's default
        // headers (apikey, Authorization) for names not set here.
        let mut headers = HeaderMap::new();

        // Region: per-call first, then the client default. `any` sends
        // neither the header nor the query parameter (functions-js). As in
        // functions-js (`{ ...computed, ...client headers, ...invoke headers }`)
        // a global `x-region` header of the shared transport wins over the
        // computed header (the query parameter is still sent), and a per-call
        // `x-region` header (applied below) wins over both.
        if let Some(region) = options.region.as_ref().or(self.region.as_ref()) {
            let region = region.to_string();
            if region != "any" {
                if !self.http.default_headers().contains_key("x-region") {
                    headers.insert(
                        "x-region",
                        HeaderValue::from_str(&region).map_err(|e| {
                            FunctionsError::InvalidConfig(format!("Invalid region header: {}", e))
                        })?,
                    );
                }
                url.query_pairs_mut()
                    .append_pair("forceFunctionRegion", &region);
            }
        }

        // Build the request with the correct HTTP method
        let method = match options.method {
            HttpMethod::Get => reqwest::Method::GET,
            HttpMethod::Post => reqwest::Method::POST,
            HttpMethod::Put => reqwest::Method::PUT,
            HttpMethod::Patch => reqwest::Method::PATCH,
            HttpMethod::Delete => reqwest::Method::DELETE,
            HttpMethod::Options => reqwest::Method::OPTIONS,
            HttpMethod::Head => reqwest::Method::HEAD,
        };
        let mut request = self.http.request(method, url);
        if let Some(t) = options.timeout.or(self.timeout) {
            request = request.timeout(t);
        }

        // Authorization: per-request first, then client-level set_auth,
        // then a global `Authorization` header, then a third-party
        // AccessTokenProvider (propagating errors without falling back to the
        // API key), then the shared session token, then the API key (default).
        if let Some(ref auth) = options.authorization {
            headers.insert(
                AUTHORIZATION,
                sensitive_header(auth).map_err(|e| {
                    FunctionsError::InvalidConfig(format!("Invalid authorization header: {}", e))
                })?,
            );
        } else {
            let token = if let Some(tok) = self.auth_override.get() {
                Some(tok)
            } else if self.global_authorization {
                None
            } else if let Some(provider) = self.http.access_token_provider() {
                provider.get_token().await.map_err(|e| {
                    FunctionsError::InvalidConfig(format!(
                        "Failed to resolve third-party access token: {}",
                        e
                    ))
                })?
            } else {
                self.session_token.as_ref().and_then(|t| t.get())
            };
            if let Some(token) = token {
                headers.insert(
                    AUTHORIZATION,
                    bearer_header(&token).map_err(|e| {
                        FunctionsError::InvalidConfig(format!(
                            "Invalid auth override header: {}",
                            e
                        ))
                    })?,
                );
            }
        }

        // Content-Type and body. Precedence matches functions-js
        // (`{ ...computed, ...client headers, ...invoke headers }`): a
        // per-call Content-Type (`InvokeOptions::content_type` or a custom
        // header) wins, then a global `Content-Type` of the shared transport,
        // then the type computed from the body. A multipart body sets its own
        // Content-Type (with the boundary) on the request; only a per-call
        // override replaces it.
        let global_content_type = self
            .http
            .default_headers()
            .contains_key(reqwest::header::CONTENT_TYPE);
        let explicit_content_type = options.content_type;
        let computed = |default: &str| -> Option<String> {
            explicit_content_type.clone().or_else(|| {
                if global_content_type {
                    None
                } else {
                    Some(default.to_string())
                }
            })
        };
        let (content_type, body): (Option<String>, Option<reqwest::Body>) = match options.body {
            InvokeBody::Json(value) => (
                computed("application/json"),
                Some(serde_json::to_vec(&value)?.into()),
            ),
            InvokeBody::Bytes(bytes) => (computed("application/octet-stream"), Some(bytes.into())),
            InvokeBody::Text(text) => (computed("text/plain"), Some(text.into())),
            InvokeBody::Multipart(form) => {
                let form = form.into_reqwest()?;
                request = request.map(|r| r.multipart(form));
                (explicit_content_type, None)
            }
            #[cfg(not(target_arch = "wasm32"))]
            InvokeBody::Stream(stream) => (
                computed("application/octet-stream"),
                Some(stream.take().ok_or_else(|| {
                    FunctionsError::InvalidConfig(
                        "Streaming request body was already sent".to_string(),
                    )
                })?),
            ),
            InvokeBody::None => (explicit_content_type, None),
        };
        if let Some(ct) = content_type {
            headers.insert(
                reqwest::header::CONTENT_TYPE,
                HeaderValue::from_str(&ct).map_err(|e| {
                    FunctionsError::InvalidConfig(format!("Invalid content type: {}", e))
                })?,
            );
        }

        // Custom headers override the defaults above
        for (key, value) in &options.headers {
            let header_name = HeaderName::from_bytes(key.as_bytes()).map_err(|e| {
                FunctionsError::InvalidConfig(format!("Invalid header name '{}': {}", key, e))
            })?;
            let mut header_value = HeaderValue::from_str(value).map_err(|e| {
                FunctionsError::InvalidConfig(format!("Invalid header value for '{}': {}", key, e))
            })?;
            if header_name == AUTHORIZATION || header_name == "apikey" {
                header_value.set_sensitive(true);
            }
            headers.insert(header_name, header_value);
        }

        // `headers` replaces same-named headers already on the request
        // (e.g. a multipart Content-Type).
        request = request.headers(headers);
        if let Some(body) = body {
            request = request.body(body);
        }

        // Send the request
        let response = request.send().await?;

        let status = response.status().as_u16();
        let is_relay_error = response
            .headers()
            .get("x-relay-error")
            .and_then(|v| v.to_str().ok())
            .map(|v| v == "true")
            .unwrap_or(false);

        // Check for errors (error bodies are truncated to 64 KiB)
        if is_relay_error || status >= 400 {
            let resp_headers = response.headers().clone();
            let body = read_error_body(response).await;
            let message = parse_error_message(&body);
            let context = Box::new(FunctionsErrorContext::new(status, resp_headers, body));
            if is_relay_error {
                debug!(status, "Relay error from edge function");
                return Err(FunctionsError::RelayError {
                    status,
                    message,
                    context,
                });
            }
            debug!(status, "HTTP error from edge function");
            return Err(FunctionsError::HttpError {
                status,
                message,
                context,
            });
        }

        Ok(response)
    }
}

/// Try to parse an error message from the response body (JSON first, then a
/// bounded plain-text summary; the raw body up to 64 KiB stays available on
/// [`FunctionsError::context`]).
const MAX_PLAIN_ERROR_MESSAGE_BYTES: usize = 512;

fn parse_error_message(body: &[u8]) -> String {
    if let Ok(api_err) = serde_json::from_slice::<FunctionsApiErrorResponse>(body) {
        return api_err.error_message();
    }
    let text = String::from_utf8_lossy(body);
    if text.len() <= MAX_PLAIN_ERROR_MESSAGE_BYTES {
        return text.into_owned();
    }
    let mut end = MAX_PLAIN_ERROR_MESSAGE_BYTES;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}... ({} bytes total)", &text[..end], text.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_new_ok() {
        let client = FunctionsClient::new("https://example.supabase.co", "test-key");
        assert!(client.is_ok());
    }

    #[test]
    fn client_base_url() {
        let client = FunctionsClient::new("https://example.supabase.co", "test-key").unwrap();
        assert_eq!(client.base_url().path(), "/functions/v1");
    }

    #[test]
    fn client_base_url_trailing_slash() {
        let client = FunctionsClient::new("https://example.supabase.co/", "test-key").unwrap();
        assert_eq!(client.base_url().path(), "/functions/v1");
    }

    #[test]
    fn client_api_key() {
        let client = FunctionsClient::new("https://example.supabase.co", "my-key").unwrap();
        assert_eq!(client.api_key(), "my-key");
    }

    #[test]
    fn parse_error_message_json() {
        let body = br#"{"message":"Function not found"}"#;
        assert_eq!(parse_error_message(body), "Function not found");
    }

    #[test]
    fn parse_error_message_plain_text() {
        let body = b"Something went wrong";
        assert_eq!(parse_error_message(body), "Something went wrong");
    }

    #[test]
    fn set_auth_updates_override() {
        let client = FunctionsClient::new("https://example.supabase.co", "test-key").unwrap();
        assert!(client.auth_override.get().is_none());
        client.set_auth("new-token");
        assert_eq!(client.auth_override.get().as_deref(), Some("new-token"));
        client.clear_auth();
        assert!(client.auth_override.get().is_none());
    }

    #[test]
    fn set_auth_clone_shares_state() {
        let client = FunctionsClient::new("https://example.supabase.co", "test-key").unwrap();
        let clone = client.clone();
        client.set_auth("shared-token");
        assert_eq!(clone.auth_override.get().as_deref(), Some("shared-token"));
    }

    // ─── Wiremock Tests ──────────────────────────────────────

    use wiremock::matchers::{body_string_contains, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// Helper: create a FunctionsClient pointing at the given mock server.
    fn mock_client(server: &MockServer) -> FunctionsClient {
        FunctionsClient::new(&server.uri(), "test-anon-key").unwrap()
    }

    #[tokio::test]
    async fn wiremock_invoke_json_body_success() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/functions/v1/hello"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"message": "ok"})),
            )
            .mount(&server)
            .await;

        let client = mock_client(&server);
        let opts = InvokeOptions::new().body(serde_json::json!({"name": "World"}));
        let resp = client.invoke("hello", opts).await.unwrap();
        assert_eq!(resp.status(), 200);
        let val: serde_json::Value = resp.json().unwrap();
        assert_eq!(val["message"], "ok");
    }

    #[tokio::test]
    async fn wiremock_invoke_relay_error() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/functions/v1/broken"))
            .respond_with(
                ResponseTemplate::new(500)
                    .insert_header("x-relay-error", "true")
                    .set_body_json(serde_json::json!({"message": "Function not found"})),
            )
            .mount(&server)
            .await;

        let client = mock_client(&server);
        let err = client
            .invoke("broken", InvokeOptions::new())
            .await
            .unwrap_err();
        match err {
            FunctionsError::RelayError {
                status, message, ..
            } => {
                assert_eq!(status, 500);
                assert_eq!(message, "Function not found");
            }
            other => panic!("Expected RelayError, got: {:?}", other),
        }
    }

    #[tokio::test]
    async fn wiremock_invoke_http_4xx_error() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/functions/v1/missing"))
            .respond_with(
                ResponseTemplate::new(404)
                    .set_body_json(serde_json::json!({"message": "Not Found"})),
            )
            .mount(&server)
            .await;

        let client = mock_client(&server);
        let err = client
            .invoke("missing", InvokeOptions::new())
            .await
            .unwrap_err();
        match err {
            FunctionsError::HttpError {
                status, message, ..
            } => {
                assert_eq!(status, 404);
                assert_eq!(message, "Not Found");
            }
            other => panic!("Expected HttpError, got: {:?}", other),
        }
    }

    #[tokio::test]
    async fn wiremock_invoke_auth_override_header() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/functions/v1/secure"))
            .and(header("authorization", "Bearer user-jwt-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"ok": true})))
            .mount(&server)
            .await;

        let client = mock_client(&server);
        let opts = InvokeOptions::new().authorization("Bearer user-jwt-token");
        let resp = client.invoke("secure", opts).await.unwrap();
        assert_eq!(resp.status(), 200);
    }

    #[tokio::test]
    async fn wiremock_invoke_region_header() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/functions/v1/regional"))
            .and(header("x-region", "us-east-1"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let client = mock_client(&server);
        let opts = InvokeOptions::new().region(FunctionRegion::UsEast1);
        let resp = client.invoke("regional", opts).await.unwrap();
        assert_eq!(resp.status(), 200);
    }

    #[tokio::test]
    async fn wiremock_invoke_custom_headers() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/functions/v1/custom"))
            .and(header("x-custom-one", "alpha"))
            .and(header("x-custom-two", "beta"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let client = mock_client(&server);
        let opts = InvokeOptions::new()
            .header("x-custom-one", "alpha")
            .header("x-custom-two", "beta");
        let resp = client.invoke("custom", opts).await.unwrap();
        assert_eq!(resp.status(), 200);
    }

    #[tokio::test]
    async fn wiremock_custom_headers_override_defaults_once() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/functions/v1/custom"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let client = mock_client(&server);
        // set_auth and the JSON body both set defaults the user overrides.
        client.set_auth("override-token");
        let opts = InvokeOptions::new()
            .body(serde_json::json!({"a": 1}))
            .header("Content-Type", "application/vnd.custom+json")
            .header("Authorization", "Bearer user-token")
            .header("apikey", "user-key");
        client.invoke("custom", opts).await.unwrap();

        let reqs = server.received_requests().await.unwrap();
        let values = |name: &str| -> Vec<String> {
            reqs[0]
                .headers
                .get_all(name)
                .iter()
                .map(|v| v.to_str().unwrap().to_string())
                .collect()
        };
        assert_eq!(values("content-type"), ["application/vnd.custom+json"]);
        assert_eq!(values("authorization"), ["Bearer user-token"]);
        assert_eq!(values("apikey"), ["user-key"]);
    }

    #[tokio::test]
    async fn wiremock_per_request_authorization_sent_once() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/functions/v1/custom"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let client = mock_client(&server);
        client.set_auth("override-token");
        let opts = InvokeOptions::new()
            .authorization("Bearer per-request")
            .body(serde_json::json!({"a": 1}));
        client.invoke("custom", opts).await.unwrap();

        let reqs = server.received_requests().await.unwrap();
        let auth: Vec<_> = reqs[0].headers.get_all("authorization").iter().collect();
        assert_eq!(auth, ["Bearer per-request"]);
        let ct: Vec<_> = reqs[0].headers.get_all("content-type").iter().collect();
        assert_eq!(ct, ["application/json"]);
    }

    #[tokio::test]
    async fn wiremock_invoke_body_json() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/functions/v1/echo"))
            .and(header("content-type", "application/json"))
            .and(body_string_contains("\"key\""))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let client = mock_client(&server);
        let opts = InvokeOptions::new().body(serde_json::json!({"key": "value"}));
        let resp = client.invoke("echo", opts).await.unwrap();
        assert_eq!(resp.status(), 200);
    }

    #[tokio::test]
    async fn wiremock_invoke_body_bytes() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/functions/v1/upload"))
            .and(header("content-type", "application/octet-stream"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let client = mock_client(&server);
        let opts = InvokeOptions::new().body_bytes(vec![0xDE, 0xAD, 0xBE, 0xEF]);
        let resp = client.invoke("upload", opts).await.unwrap();
        assert_eq!(resp.status(), 200);
    }

    #[tokio::test]
    async fn wiremock_invoke_body_text() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/functions/v1/text"))
            .and(header("content-type", "text/plain"))
            .and(body_string_contains("hello world"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let client = mock_client(&server);
        let opts = InvokeOptions::new().body_text("hello world");
        let resp = client.invoke("text", opts).await.unwrap();
        assert_eq!(resp.status(), 200);
    }

    #[tokio::test]
    async fn wiremock_invoke_body_none() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/functions/v1/empty"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;

        let client = mock_client(&server);
        let opts = InvokeOptions::new(); // body is None by default
        let resp = client.invoke("empty", opts).await.unwrap();
        assert_eq!(resp.status(), 204);
    }

    #[tokio::test]
    async fn wiremock_invoke_method_get() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/functions/v1/data"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"items": []})),
            )
            .mount(&server)
            .await;

        let client = mock_client(&server);
        let opts = InvokeOptions::new().method(HttpMethod::Get);
        let resp = client.invoke("data", opts).await.unwrap();
        assert_eq!(resp.status(), 200);
    }

    #[tokio::test]
    async fn wiremock_invoke_method_put() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path("/functions/v1/update"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let client = mock_client(&server);
        let opts = InvokeOptions::new().method(HttpMethod::Put);
        let resp = client.invoke("update", opts).await.unwrap();
        assert_eq!(resp.status(), 200);
    }

    #[tokio::test]
    async fn wiremock_invoke_method_delete() {
        let server = MockServer::start().await;
        Mock::given(method("DELETE"))
            .and(path("/functions/v1/remove"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let client = mock_client(&server);
        let opts = InvokeOptions::new().method(HttpMethod::Delete);
        let resp = client.invoke("remove", opts).await.unwrap();
        assert_eq!(resp.status(), 200);
    }

    #[tokio::test]
    async fn wiremock_invoke_method_patch() {
        let server = MockServer::start().await;
        Mock::given(method("PATCH"))
            .and(path("/functions/v1/patch"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let client = mock_client(&server);
        let opts = InvokeOptions::new().method(HttpMethod::Patch);
        let resp = client.invoke("patch", opts).await.unwrap();
        assert_eq!(resp.status(), 200);
    }

    // ─── Regression tests (security audit) ───────────────────

    use wiremock::matchers::any;

    async fn catch_all() -> MockServer {
        let s = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .mount(&s)
            .await;
        s
    }

    #[tokio::test]
    async fn regression_function_name_traversal_is_rejected() {
        let s = catch_all().await;
        let f = FunctionsClient::new(&s.uri(), "SERVICE_ROLE_KEY").unwrap();
        for bad in [
            "../../rest/v1/profiles?id=not.is.null",
            "a/../b",
            "./a",
            "",
            "a//b",
            "a/",
        ] {
            let err = f
                .invoke(bad, InvokeOptions::new().method(HttpMethod::Delete))
                .await
                .unwrap_err();
            assert!(
                matches!(err, FunctionsError::InvalidFunctionName(_)),
                "{bad}: {err:?}"
            );
        }
        assert!(s.received_requests().await.unwrap().is_empty());
    }

    /// `Url` deletes tabs and newlines after `push` has checked for dot
    /// segments, so `".\t."` used to become `..` and climb out of
    /// `/functions/v1`.
    #[tokio::test]
    async fn regression_tab_and_newline_cannot_form_dot_segments() {
        let s = catch_all().await;
        let f = FunctionsClient::new(&s.uri(), "SERVICE_ROLE_KEY").unwrap();
        for bad in [
            ".\t.",
            "a/.\n./b",
            "\t",
            ".\t./.\t./rest/v1/profiles",
            "a/\r\n/b",
            "a/.\r",
        ] {
            let err = f
                .invoke(bad, InvokeOptions::new().method(HttpMethod::Delete))
                .await
                .unwrap_err();
            assert!(
                matches!(&err, FunctionsError::InvalidFunctionName(n) if n == bad),
                "{bad:?}: {err:?}"
            );
        }
        assert!(s.received_requests().await.unwrap().is_empty());

        // Control characters inside an otherwise ordinary segment are rejected too.
        for bad in ["hel\tlo/wor\nld", "hello\0world", "hello\x1bworld"] {
            let err = f.invoke(bad, InvokeOptions::new()).await.unwrap_err();
            assert!(
                matches!(&err, FunctionsError::InvalidFunctionName(n) if n == bad),
                "{bad:?}: {err:?}"
            );
        }
        assert!(s.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn regression_function_name_query_and_fragment_are_encoded() {
        let s = catch_all().await;
        let f = FunctionsClient::new(&s.uri(), "k").unwrap();
        f.invoke("hello/world?x=1#frag", InvokeOptions::new())
            .await
            .unwrap();
        let reqs = s.received_requests().await.unwrap();
        let r = reqs.last().unwrap();
        assert_eq!(r.url.path(), "/functions/v1/hello/world%3Fx=1%23frag");
        assert!(r.url.query().is_none());
    }

    #[test]
    fn regression_debug_does_not_leak_keys() {
        let f = FunctionsClient::new("https://x.supabase.co", "SECRET-SERVICE-KEY").unwrap();
        f.set_auth("USER-JWT-SECRET");
        let df = format!("{:?}", f);
        assert!(!df.contains("SECRET-SERVICE-KEY"), "{}", df);
        assert!(!df.contains("USER-JWT-SECRET"), "{}", df);
        let opts = InvokeOptions::new()
            .authorization("Bearer PER-REQUEST-SECRET")
            .header("x-api-secret", "HEADER-SECRET");
        let dopts = format!("{:?}", opts);
        assert!(!dopts.contains("PER-REQUEST-SECRET"), "{}", dopts);
        assert!(!dopts.contains("HEADER-SECRET"), "{}", dopts);
        assert!(dopts.contains("x-api-secret"), "{}", dopts);
    }

    #[tokio::test]
    async fn session_token_is_followed_and_overridable() {
        let s = catch_all().await;
        let slot = supabase_client_core::AccessToken::new();
        let f = FunctionsClient::new(&s.uri(), "anon")
            .unwrap()
            .with_session_token(slot.clone());
        f.invoke("a", InvokeOptions::new()).await.unwrap();
        slot.set("session-jwt");
        f.invoke("a", InvokeOptions::new()).await.unwrap();
        f.set_auth("explicit");
        f.invoke("a", InvokeOptions::new()).await.unwrap();
        f.invoke(
            "a",
            InvokeOptions::new().authorization("Bearer per-request"),
        )
        .await
        .unwrap();
        let reqs = s.received_requests().await.unwrap();
        let auth: Vec<&str> = reqs
            .iter()
            .map(|r| r.headers.get("authorization").unwrap().to_str().unwrap())
            .collect();
        assert_eq!(
            auth,
            vec![
                "Bearer anon",
                "Bearer session-jwt",
                "Bearer explicit",
                "Bearer per-request"
            ]
        );
    }

    /// supabase-js parity: a global `Authorization` / `apikey` header on the
    /// shared transport wins over the API-key defaults and the session
    /// token; `set_auth` and a per-invocation authorization still win.
    #[tokio::test]
    async fn global_authorization_wins_over_session_token() {
        let s = catch_all().await;
        let shared = supabase_client_core::SupabaseClient::builder(s.uri(), "anon")
            .header("Authorization", "Bearer third-party-jwt")
            .header("apikey", "global-key")
            .build()
            .unwrap();
        let slot = supabase_client_core::AccessToken::new();
        let f = FunctionsClient::with_http_client(&s.uri(), "anon", shared.http().clone())
            .unwrap()
            .with_session_token(slot.clone());
        f.invoke("a", InvokeOptions::new()).await.unwrap();
        slot.set("session-jwt");
        f.invoke("a", InvokeOptions::new()).await.unwrap();
        f.invoke(
            "a",
            InvokeOptions::new().authorization("Bearer per-request"),
        )
        .await
        .unwrap();
        f.set_auth("explicit");
        f.invoke("a", InvokeOptions::new()).await.unwrap();
        let reqs = s.received_requests().await.unwrap();
        let all = |r: &wiremock::Request, name: &str| -> Vec<String> {
            r.headers
                .get_all(name)
                .iter()
                .map(|v| v.to_str().unwrap().to_owned())
                .collect()
        };
        let auth: Vec<Vec<String>> = reqs.iter().map(|r| all(r, "authorization")).collect();
        assert_eq!(
            auth,
            vec![
                vec!["Bearer third-party-jwt"],
                vec!["Bearer third-party-jwt"],
                vec!["Bearer per-request"],
                vec!["Bearer explicit"],
            ]
        );
        for r in &reqs {
            assert_eq!(all(r, "apikey"), ["global-key"]);
        }
    }

    /// functions-js parity: `{ ...computed, ...client headers, ...invoke
    /// headers }`. A global `Content-Type` beats the type computed from the
    /// body; a per-call Content-Type (option or header) beats both.
    #[tokio::test]
    async fn content_type_precedence_matches_functions_js() {
        let s = catch_all().await;
        let shared = supabase_client_core::SupabaseClient::builder(s.uri(), "anon")
            .header("Content-Type", "application/vnd.global+json")
            .build()
            .unwrap();
        let f = FunctionsClient::with_http_client(&s.uri(), "anon", shared.http().clone()).unwrap();
        let body = || serde_json::json!({"a": 1});
        // 1. Computed type loses to the global header.
        f.invoke("a", InvokeOptions::new().body(body()))
            .await
            .unwrap();
        f.invoke("a", InvokeOptions::new().body_text("hi"))
            .await
            .unwrap();
        // 2. Per-call content_type / header win over the global header.
        f.invoke(
            "a",
            InvokeOptions::new()
                .body(body())
                .content_type("text/x-call"),
        )
        .await
        .unwrap();
        f.invoke(
            "a",
            InvokeOptions::new()
                .body(body())
                .header("content-type", "text/x-header"),
        )
        .await
        .unwrap();
        // 3. Without a global header the computed type is sent.
        let plain = FunctionsClient::new(&s.uri(), "anon").unwrap();
        plain
            .invoke("a", InvokeOptions::new().body(body()))
            .await
            .unwrap();
        let reqs = s.received_requests().await.unwrap();
        let ct: Vec<Vec<String>> = reqs
            .iter()
            .map(|r| {
                r.headers
                    .get_all("content-type")
                    .iter()
                    .map(|v| v.to_str().unwrap().to_owned())
                    .collect()
            })
            .collect();
        assert_eq!(
            ct,
            vec![
                vec!["application/vnd.global+json"],
                vec!["application/vnd.global+json"],
                vec!["text/x-call"],
                vec!["text/x-header"],
                vec!["application/json"],
            ]
        );
    }

    /// functions-js parity for `x-region`: a global `x-region` header beats
    /// the region computed from `InvokeOptions::region` / `with_region` (the
    /// `forceFunctionRegion` query parameter still follows the computed
    /// region); a per-call `x-region` header beats both.
    #[tokio::test]
    async fn x_region_precedence_matches_functions_js() {
        let s = catch_all().await;
        let shared = supabase_client_core::SupabaseClient::builder(s.uri(), "anon")
            .header("x-region", "global-region")
            .build()
            .unwrap();
        let f = FunctionsClient::with_http_client(&s.uri(), "anon", shared.http().clone())
            .unwrap()
            .with_region(FunctionRegion::UsEast1);
        // 1. Client default region: global header wins, query param computed.
        f.invoke("a", InvokeOptions::new()).await.unwrap();
        // 2. Per-call region option: same.
        f.invoke("a", InvokeOptions::new().region(FunctionRegion::EuWest2))
            .await
            .unwrap();
        // 3. Per-call header wins over the global header.
        f.invoke(
            "a",
            InvokeOptions::new()
                .region(FunctionRegion::EuWest2)
                .header("x-region", "call-region"),
        )
        .await
        .unwrap();
        // 4. No region: only the global header, no query param.
        let no_default =
            FunctionsClient::with_http_client(&s.uri(), "anon", shared.http().clone()).unwrap();
        no_default.invoke("a", InvokeOptions::new()).await.unwrap();

        let reqs = s.received_requests().await.unwrap();
        let rows: Vec<(Vec<String>, Option<String>)> = reqs
            .iter()
            .map(|r| {
                let hdr = r
                    .headers
                    .get_all("x-region")
                    .iter()
                    .map(|v| v.to_str().unwrap().to_owned())
                    .collect();
                let q = r
                    .url
                    .query_pairs()
                    .find(|(k, _)| k == "forceFunctionRegion")
                    .map(|(_, v)| v.into_owned());
                (hdr, q)
            })
            .collect();
        let row = |h: &str, q: Option<&str>| (vec![h.to_owned()], q.map(str::to_owned));
        assert_eq!(
            rows,
            vec![
                row("global-region", Some("us-east-1")),
                row("global-region", Some("eu-west-2")),
                row("call-region", Some("eu-west-2")),
                row("global-region", None),
            ]
        );
    }

    #[tokio::test]
    async fn response_size_cap() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/functions/v1/big"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![1u8; 2048]))
            .mount(&server)
            .await;
        let f = mock_client(&server).with_max_response_size(Some(100));
        let err = f.invoke("big", InvokeOptions::new()).await.unwrap_err();
        assert!(
            matches!(err, FunctionsError::ResponseTooLarge { limit: 100 }),
            "{:?}",
            err
        );
    }

    #[tokio::test]
    async fn error_body_is_truncated() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/functions/v1/huge-error"))
            .respond_with(ResponseTemplate::new(500).set_body_string("e".repeat(1 << 20)))
            .mount(&server)
            .await;
        let err = mock_client(&server)
            .invoke("huge-error", InvokeOptions::new())
            .await
            .unwrap_err();
        match err {
            FunctionsError::HttpError {
                status,
                message,
                context,
            } => {
                assert_eq!(status, 500);
                assert_eq!(
                    context.body().len(),
                    supabase_client_core::http::MAX_ERROR_BODY_BYTES
                );
                assert!(message.len() < 600, "{}", message.len());
                assert!(message.contains("65536 bytes total"), "{message}");
            }
            other => panic!("{:?}", other),
        }
    }

    // ─── Malformed bodies and error-body mapping ─────────────

    #[tokio::test]
    async fn malformed_json_success_body_is_a_serialization_error() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/functions/v1/bad-json"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/json")
                    .set_body_string("{\"message\": \"ok\""),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/functions/v1/wrong-shape"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([1, 2])))
            .mount(&server)
            .await;
        let f = mock_client(&server);

        // The invoke itself succeeds; decoding the body reports the error.
        let resp = f.invoke("bad-json", InvokeOptions::new()).await.unwrap();
        assert_eq!(resp.status(), 200);
        let err = resp.json::<serde_json::Value>().unwrap_err();
        assert!(matches!(err, FunctionsError::Serialization(_)), "{err:?}");
        // The raw body is still available.
        assert_eq!(resp.text().unwrap(), "{\"message\": \"ok\"");

        #[derive(Debug, serde::Deserialize)]
        #[allow(dead_code)]
        struct Greeting {
            message: String,
        }
        let resp = f.invoke("wrong-shape", InvokeOptions::new()).await.unwrap();
        let err = resp.json::<Greeting>().unwrap_err();
        assert!(matches!(err, FunctionsError::Serialization(_)), "{err:?}");
        let err = resp.json::<serde_json::Value>();
        assert_eq!(err.unwrap(), serde_json::json!([1, 2]));
    }

    #[tokio::test]
    async fn non_2xx_json_error_body_maps_to_http_error() {
        let server = MockServer::start().await;
        // Only `error` set: it is the message.
        Mock::given(method("POST"))
            .and(path("/functions/v1/bad-request"))
            .respond_with(
                ResponseTemplate::new(400)
                    .set_body_json(serde_json::json!({"error": "name is required"})),
            )
            .mount(&server)
            .await;
        // Both set: `message` wins.
        Mock::given(method("POST"))
            .and(path("/functions/v1/crash"))
            .respond_with(ResponseTemplate::new(500).set_body_json(
                serde_json::json!({"error": "internal", "message": "boom", "trace": "t-1"}),
            ))
            .mount(&server)
            .await;
        // JSON without either field.
        Mock::given(method("POST"))
            .and(path("/functions/v1/odd"))
            .respond_with(
                ResponseTemplate::new(418).set_body_json(serde_json::json!({"detail": "x"})),
            )
            .mount(&server)
            .await;
        // Malformed JSON error body: the raw text is the message.
        Mock::given(method("POST"))
            .and(path("/functions/v1/garbled"))
            .respond_with(
                ResponseTemplate::new(503)
                    .insert_header("content-type", "application/json")
                    .set_body_string("{\"error\": "),
            )
            .mount(&server)
            .await;
        let f = mock_client(&server);

        let cases = [
            ("bad-request", 400, "name is required"),
            ("crash", 500, "boom"),
            ("odd", 418, "Unknown error"),
            ("garbled", 503, "{\"error\": "),
        ];
        for (name, want_status, want_message) in cases {
            let err = f.invoke(name, InvokeOptions::new()).await.unwrap_err();
            assert!(!err.is_fetch_error(), "{name}: {err:?}");
            assert_eq!(err.status(), Some(want_status), "{name}");
            match &err {
                FunctionsError::HttpError {
                    status, message, ..
                } => {
                    assert_eq!(*status, want_status, "{name}");
                    assert_eq!(message, want_message, "{name}");
                }
                other => panic!("{name}: expected HttpError, got {other:?}"),
            }
        }

        // The JSON error body is readable from the context.
        let err = f.invoke("crash", InvokeOptions::new()).await.unwrap_err();
        let body: serde_json::Value = err.context().unwrap().json().unwrap();
        assert_eq!(body["trace"], "t-1");
        // A malformed one is a serialization error there, not a panic.
        let err = f.invoke("garbled", InvokeOptions::new()).await.unwrap_err();
        let parsed = err.context().unwrap().json::<serde_json::Value>();
        assert!(
            matches!(parsed, Err(FunctionsError::Serialization(_))),
            "{parsed:?}"
        );
    }

    // ─── Error context, regions, bodies, streaming, timeouts ─

    #[tokio::test]
    async fn http_error_keeps_context() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/functions/v1/fail"))
            .respond_with(
                ResponseTemplate::new(422)
                    .append_header("set-cookie", "a=1")
                    .append_header("set-cookie", "b=2")
                    .append_header("x-request-id", "req-1")
                    .set_body_json(serde_json::json!({"message": "Invalid", "code": "E42"})),
            )
            .mount(&server)
            .await;
        let err = mock_client(&server)
            .invoke("fail", InvokeOptions::new())
            .await
            .unwrap_err();
        assert_eq!(err.status(), Some(422));
        assert!(!err.is_fetch_error());
        let FunctionsError::HttpError {
            message, context, ..
        } = &err
        else {
            panic!("{:?}", err)
        };
        assert_eq!(message, "Invalid");
        assert_eq!(context.status(), 422);
        assert_eq!(context.header("X-Request-Id"), Some("req-1"));
        assert_eq!(context.header_all("set-cookie"), ["a=1", "b=2"]);
        let body: serde_json::Value = context.json().unwrap();
        assert_eq!(body["code"], "E42");
        assert!(context.text().contains("E42"));
    }

    #[tokio::test]
    async fn relay_error_keeps_context() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/functions/v1/relay"))
            .respond_with(
                ResponseTemplate::new(502)
                    .insert_header("x-relay-error", "true")
                    .set_body_string("upstream down"),
            )
            .mount(&server)
            .await;
        let err = mock_client(&server)
            .invoke("relay", InvokeOptions::new())
            .await
            .unwrap_err();
        assert!(
            matches!(err, FunctionsError::RelayError { .. }),
            "{:?}",
            err
        );
        let ctx = err.context().unwrap();
        assert_eq!(ctx.header("x-relay-error"), Some("true"));
        assert_eq!(ctx.text(), "upstream down");
    }

    #[tokio::test]
    async fn error_context_body_is_truncated() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(500).set_body_string("e".repeat(1 << 20)))
            .mount(&server)
            .await;
        let err = mock_client(&server)
            .invoke("big-error", InvokeOptions::new())
            .await
            .unwrap_err();
        assert_eq!(
            err.context().unwrap().body().len(),
            supabase_client_core::http::MAX_ERROR_BODY_BYTES
        );
    }

    #[tokio::test]
    async fn transport_failure_is_fetch_error() {
        // Bind then drop a listener so the port is (very likely) closed.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let f = FunctionsClient::new(&format!("http://127.0.0.1:{}", port), "k").unwrap();
        let err = f.invoke("x", InvokeOptions::new()).await.unwrap_err();
        assert!(err.is_fetch_error(), "{:?}", err);
        assert!(err.context().is_none());
        assert_eq!(err.status(), None);
    }

    #[tokio::test]
    async fn region_sets_header_and_query_param() {
        let s = catch_all().await;
        let f = mock_client(&s);
        f.invoke("r", InvokeOptions::new().region(FunctionRegion::EuWest2))
            .await
            .unwrap();
        f.invoke("r", InvokeOptions::new().region(FunctionRegion::Any))
            .await
            .unwrap();
        f.invoke("r", InvokeOptions::new()).await.unwrap();
        let reqs = s.received_requests().await.unwrap();
        assert_eq!(reqs[0].headers.get("x-region").unwrap(), "eu-west-2");
        assert_eq!(reqs[0].url.query(), Some("forceFunctionRegion=eu-west-2"));
        assert_eq!(reqs[0].url.path(), "/functions/v1/r");
        for r in &reqs[1..] {
            assert!(r.headers.get("x-region").is_none());
            assert!(r.url.query().is_none());
        }
    }

    #[tokio::test]
    async fn client_default_region_is_applied() {
        let s = catch_all().await;
        let f = mock_client(&s).with_region(FunctionRegion::ApSoutheast1);
        f.invoke("r", InvokeOptions::new()).await.unwrap();
        let reqs = s.received_requests().await.unwrap();
        assert_eq!(reqs[0].headers.get("x-region").unwrap(), "ap-southeast-1");
        assert_eq!(
            reqs[0].url.query(),
            Some("forceFunctionRegion=ap-southeast-1")
        );
    }

    #[tokio::test]
    async fn per_call_region_overrides_client_default() {
        let s = catch_all().await;
        let f = mock_client(&s).with_region(FunctionRegion::UsEast1);
        f.invoke("r", InvokeOptions::new().region(FunctionRegion::EuWest2))
            .await
            .unwrap();
        // A per-call `Any` also overrides the default: nothing is sent.
        f.invoke("r", InvokeOptions::new().region(FunctionRegion::Any))
            .await
            .unwrap();
        let reqs = s.received_requests().await.unwrap();
        assert_eq!(reqs[0].headers.get("x-region").unwrap(), "eu-west-2");
        assert_eq!(reqs[0].url.query(), Some("forceFunctionRegion=eu-west-2"));
        assert!(reqs[1].headers.get("x-region").is_none());
        assert!(reqs[1].url.query().is_none());
    }

    #[tokio::test]
    async fn client_default_region_any_sends_nothing() {
        let s = catch_all().await;
        let f = mock_client(&s).with_region(FunctionRegion::Any);
        f.invoke("r", InvokeOptions::new()).await.unwrap();
        let reqs = s.received_requests().await.unwrap();
        assert!(reqs[0].headers.get("x-region").is_none());
        assert!(reqs[0].url.query().is_none());
    }

    #[tokio::test]
    async fn no_region_sends_nothing() {
        let s = catch_all().await;
        mock_client(&s)
            .invoke("r", InvokeOptions::new())
            .await
            .unwrap();
        let reqs = s.received_requests().await.unwrap();
        assert!(reqs[0].headers.get("x-region").is_none());
        assert!(reqs[0].url.query().is_none());
    }

    #[tokio::test]
    async fn response_keeps_repeated_headers() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(200)
                    .append_header("set-cookie", "a=1")
                    .append_header("set-cookie", "b=2"),
            )
            .mount(&server)
            .await;
        let resp = mock_client(&server)
            .invoke("cookies", InvokeOptions::new())
            .await
            .unwrap();
        assert_eq!(resp.header_all("set-cookie"), ["a=1", "b=2"]);
        assert_eq!(resp.header_map().get_all("set-cookie").iter().count(), 2);
        assert!(resp.headers().contains_key("set-cookie"));
    }

    #[tokio::test]
    async fn multipart_body() {
        let s = catch_all().await;
        let f = mock_client(&s);
        let form = MultipartForm::new().text("name", "avatar").part(
            "file",
            MultipartPart::bytes(b"PNGDATA".to_vec())
                .file_name("a.png")
                .mime("image/png"),
        );
        f.invoke("up", InvokeOptions::new().body_multipart(form.clone()))
            .await
            .unwrap();
        f.invoke(
            "up",
            InvokeOptions::new()
                .body_multipart(form)
                .header("Content-Type", "multipart/form-data; boundary=custom"),
        )
        .await
        .unwrap();
        let reqs = s.received_requests().await.unwrap();
        let ct: Vec<_> = reqs[0].headers.get_all("content-type").iter().collect();
        assert_eq!(ct.len(), 1);
        let ct = ct[0].to_str().unwrap();
        let boundary = ct
            .strip_prefix("multipart/form-data; boundary=")
            .unwrap_or_else(|| panic!("{}", ct));
        let body = String::from_utf8_lossy(&reqs[0].body);
        assert!(body.contains(boundary));
        assert!(body.contains("name=\"name\""), "{}", body);
        assert!(body.contains("avatar"));
        assert!(body.contains("filename=\"a.png\""), "{}", body);
        assert!(body.contains("Content-Type: image/png"), "{}", body);
        assert!(body.contains("PNGDATA"));
        let ct: Vec<_> = reqs[1].headers.get_all("content-type").iter().collect();
        assert_eq!(ct, ["multipart/form-data; boundary=custom"]);
    }

    #[tokio::test]
    async fn streaming_request_body() {
        let s = catch_all().await;
        let f = mock_client(&s);
        let chunks: Vec<Result<Vec<u8>, std::io::Error>> = vec![
            Ok(b"hello ".to_vec()),
            Ok(b"streamed ".to_vec()),
            Ok(b"world".to_vec()),
        ];
        let opts =
            InvokeOptions::new().body_stream(StreamBody::new(futures_util::stream::iter(chunks)));
        let clone = opts.clone();
        f.invoke("s", opts).await.unwrap();
        let reqs = s.received_requests().await.unwrap();
        assert_eq!(reqs[0].body, b"hello streamed world");
        assert_eq!(
            reqs[0].headers.get("content-type").unwrap(),
            "application/octet-stream"
        );
        // The stream is one-shot; a clone cannot send it again.
        let err = f.invoke("s", clone).await.unwrap_err();
        assert!(matches!(err, FunctionsError::InvalidConfig(_)), "{:?}", err);
    }

    #[tokio::test]
    async fn invoke_stream_yields_body() {
        use futures_util::StreamExt;
        let server = MockServer::start().await;
        let payload = vec![7u8; 200_000];
        Mock::given(method("POST"))
            .and(path("/functions/v1/dl"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("x-a", "1")
                    .set_body_bytes(payload.clone()),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/functions/v1/nope"))
            .respond_with(ResponseTemplate::new(404).set_body_string("missing"))
            .mount(&server)
            .await;
        // The size cap does not apply to streams.
        let f = mock_client(&server).with_max_response_size(Some(10));
        let mut stream = f.invoke_stream("dl", InvokeOptions::new()).await.unwrap();
        assert_eq!(stream.status(), 200);
        assert_eq!(stream.header("X-A"), Some("1"));
        let mut got = Vec::new();
        while let Some(chunk) = stream.next().await {
            got.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(got, payload);

        let err = f
            .invoke_stream("nope", InvokeOptions::new())
            .await
            .unwrap_err();
        assert_eq!(err.status(), Some(404));
        assert_eq!(err.context().unwrap().text(), "missing");
    }

    #[tokio::test]
    async fn invoke_sse_parses_events() {
        use futures_util::StreamExt;
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/functions/v1/events"))
            .and(header("accept", "text/event-stream"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "text/event-stream")
                    .set_body_string(
                        ": hi\n\ndata: {\"n\":1}\n\nevent: done\nid: 2\ndata: bye\ndata: now\n\n",
                    ),
            )
            .mount(&server)
            .await;
        let events: Vec<crate::SseEvent> = mock_client(&server)
            .invoke_sse("events", InvokeOptions::new())
            .await
            .unwrap()
            .map(|e| e.unwrap())
            .collect()
            .await;
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].event, "message");
        let v: serde_json::Value = events[0].json().unwrap();
        assert_eq!(v["n"], 1);
        assert_eq!(events[1].event, "done");
        assert_eq!(events[1].data, "bye\nnow");
        assert_eq!(events[1].id.as_deref(), Some("2"));
    }

    #[tokio::test]
    async fn per_invoke_timeout() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_millis(400)))
            .mount(&server)
            .await;
        let f = mock_client(&server).with_timeout(Duration::from_millis(50));
        let err = f.invoke("slow", InvokeOptions::new()).await.unwrap_err();
        assert!(err.is_timeout() && err.is_fetch_error(), "{:?}", err);
        let err = mock_client(&server)
            .invoke(
                "slow",
                InvokeOptions::new().timeout(Duration::from_millis(50)),
            )
            .await
            .unwrap_err();
        assert!(err.is_timeout(), "{:?}", err);
        // The per-invoke timeout overrides the client's.
        let resp = f
            .invoke("slow", InvokeOptions::new().timeout(Duration::from_secs(5)))
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
    }

    // ─── Streams that break mid-way ──────────────────────────

    /// One-shot HTTP/1.1 server: reads the request, writes `response` and
    /// closes the connection, whatever the response promised.
    async fn raw_server(response: Vec<u8>) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            // Read the head and the body it announces, so closing the socket
            // is a clean FIN (unread data would turn it into a reset).
            let mut req = Vec::new();
            let mut buf = [0u8; 4096];
            let head_end = loop {
                let n = sock.read(&mut buf).await.unwrap();
                assert!(n > 0, "client hung up before sending a request");
                req.extend_from_slice(&buf[..n]);
                if let Some(i) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                    break i + 4;
                }
            };
            let head = String::from_utf8_lossy(&req[..head_end]).to_ascii_lowercase();
            let body_len = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .map(|v| v.trim().parse::<usize>().unwrap())
                .unwrap_or(0);
            while req.len() < head_end + body_len {
                let n = sock.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                req.extend_from_slice(&buf[..n]);
            }
            sock.write_all(&response).await.unwrap();
            sock.flush().await.unwrap();
            let _ = sock.shutdown().await;
        });
        format!("http://{addr}")
    }

    /// A chunked `text/event-stream` response whose body is cut off after
    /// `chunks` (no terminating zero-length chunk).
    fn truncated_chunked_sse(chunks: &[&str]) -> Vec<u8> {
        let mut out = b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\
                        transfer-encoding: chunked\r\nconnection: close\r\n\r\n"
            .to_vec();
        for c in chunks {
            out.extend_from_slice(format!("{:x}\r\n{}\r\n", c.len(), c).as_bytes());
        }
        out
    }

    #[tokio::test]
    async fn sse_stream_that_breaks_after_an_event_yields_it_then_the_error_then_ends() {
        use futures_util::StreamExt;
        let url = raw_server(truncated_chunked_sse(&["data: one\n\n"])).await;
        let mut events = FunctionsClient::new(&url, "k")
            .unwrap()
            .invoke_sse("events", InvokeOptions::new())
            .await
            .unwrap();
        assert_eq!(events.next().await.unwrap().unwrap().data, "one");
        let err = events.next().await.unwrap().unwrap_err();
        assert!(matches!(err, FunctionsError::Http(_)), "{err:?}");
        assert!(events.next().await.is_none());
        assert!(events.next().await.is_none());
    }

    #[tokio::test]
    async fn sse_disconnect_mid_event_drops_the_partial_event() {
        use futures_util::StreamExt;
        // Cut off in the middle of the second event's data line.
        let url = raw_server(truncated_chunked_sse(&[
            "data: one\n\nid: 2\nda",
            "ta: par",
        ]))
        .await;
        let mut events = FunctionsClient::new(&url, "k")
            .unwrap()
            .invoke_sse("events", InvokeOptions::new())
            .await
            .unwrap();
        let first = events.next().await.unwrap().unwrap();
        assert_eq!((first.data.as_str(), first.id.as_deref()), ("one", None));
        assert!(matches!(
            events.next().await,
            Some(Err(FunctionsError::Http(_)))
        ));
        assert!(events.next().await.is_none());

        // A clean end of body mid-event: the partial event is dropped
        // (WHATWG), without an error.
        let body = "data: one\n\ndata: partial";
        let url = raw_server(
            format!(
                "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\
                 content-length: {}\r\nconnection: close\r\n\r\n{}",
                body.len(),
                body
            )
            .into_bytes(),
        )
        .await;
        let events: Vec<_> = FunctionsClient::new(&url, "k")
            .unwrap()
            .invoke_sse("events", InvokeOptions::new())
            .await
            .unwrap()
            .collect()
            .await;
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0].as_ref().unwrap().data, "one");
    }

    #[tokio::test]
    async fn byte_stream_that_breaks_yields_the_data_then_one_error_then_ends() {
        use futures_util::StreamExt;
        let url = raw_server(truncated_chunked_sse(&["hello ", "world"])).await;
        let mut stream = FunctionsClient::new(&url, "k")
            .unwrap()
            .invoke_stream("dl", InvokeOptions::new())
            .await
            .unwrap();
        let mut got = Vec::new();
        let err = loop {
            match stream.next().await {
                Some(Ok(chunk)) => got.extend_from_slice(&chunk),
                Some(Err(e)) => break e,
                None => panic!("stream ended without an error"),
            }
        };
        assert_eq!(got, b"hello world");
        assert!(matches!(err, FunctionsError::Http(_)), "{err:?}");
        assert!(stream.next().await.is_none());
    }

    #[tokio::test]
    async fn relay_error_header_wins_over_a_success_status() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/functions/v1/relayed"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("x-relay-error", "true")
                    .insert_header("content-type", "text/event-stream")
                    .set_body_json(serde_json::json!({"message": "worker failed"})),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/functions/v1/not-relayed"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("x-relay-error", "false")
                    .set_body_string("ok"),
            )
            .mount(&server)
            .await;
        let f = mock_client(&server);
        let check = |err: FunctionsError| match err {
            FunctionsError::RelayError {
                status,
                message,
                context,
            } => {
                assert_eq!(status, 200);
                assert_eq!(message, "worker failed");
                assert_eq!(context.header("x-relay-error"), Some("true"));
            }
            other => panic!("expected RelayError, got {other:?}"),
        };
        check(f.invoke("relayed", InvokeOptions::new()).await.unwrap_err());
        check(
            f.invoke_stream("relayed", InvokeOptions::new())
                .await
                .unwrap_err(),
        );
        check(
            f.invoke_sse("relayed", InvokeOptions::new())
                .await
                .unwrap_err(),
        );
        // Anything but "true" is not a relay error.
        let resp = f.invoke("not-relayed", InvokeOptions::new()).await.unwrap();
        assert_eq!(resp.status(), 200);
    }
}
