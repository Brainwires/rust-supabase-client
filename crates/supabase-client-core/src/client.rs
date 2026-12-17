use std::sync::Arc;
use std::time::Duration;

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
#[cfg(feature = "direct-sql")]
use sqlx::postgres::PgPoolOptions;
#[cfg(feature = "direct-sql")]
use sqlx::PgPool;

use crate::auth_token::{AccessToken, AccessTokenProvider};
use crate::client_info::{append_client_info_params, default_client_info};
use crate::config::SupabaseConfig;
use crate::error::SupabaseResult;
use crate::extensions::{Extension, Extensions};
use crate::http::HttpClient;
use crate::retry::RetryConfig;
use crate::SupabaseError;

/// The main client for interacting with Supabase.
///
/// Create one with [`SupabaseClient::new`] (defaults) or
/// [`SupabaseClient::builder`] (timeouts, headers, retries, a custom
/// `reqwest::Client`). Queries go through PostgREST; with the `direct-sql`
/// feature and a database URL, [`ClientBuilder::connect`] (or
/// [`with_database`](Self::with_database)) adds a PostgreSQL pool.
///
/// Clones share everything: the HTTP connection pool, the access-token slot
/// and the per-client [`Extensions`] (where `client.auth()` keeps its one
/// shared auth client).
#[derive(Debug, Clone)]
pub struct SupabaseClient {
    config: Arc<SupabaseConfig>,
    http: HttpClient,
    connect_timeout: Option<Duration>,
    read_timeout: Option<Duration>,
    /// The signed-in user's access token, shared by every clone and by the
    /// service clients created from this client.
    access_token: AccessToken,
    /// Optional third-party auth token callback. When set, Supabase Auth is
    /// disabled and downstream sub-clients resolve JWTs from this callback.
    access_token_provider: Option<AccessTokenProvider>,
    extensions: Arc<Extensions>,
    #[cfg(feature = "direct-sql")]
    pool: Option<Arc<PgPool>>,
}

impl SupabaseClient {
    /// Create a new REST-only client with the default HTTP options.
    ///
    /// Same as `SupabaseClient::builder(url, key).build()` for a config
    /// built with [`SupabaseConfig::new`]; see [`ClientBuilder`] for the
    /// options.
    ///
    /// On wasm32 this refuses a privileged key (a `service_role` JWT or an
    /// `sb_secret_...` key), because code shipped to a browser is readable by
    /// anyone; see [`new_allowing_privileged_key`](Self::new_allowing_privileged_key).
    pub fn new(config: SupabaseConfig) -> SupabaseResult<Self> {
        ClientBuilder::from_config(config).build()
    }

    /// Like [`new`](Self::new), but accepts a privileged key on wasm32.
    ///
    /// Only use this for wasm32 builds that never run in a browser (for
    /// example a server-side wasm runtime). On native targets it is the same
    /// as `new`.
    pub fn new_allowing_privileged_key(config: SupabaseConfig) -> SupabaseResult<Self> {
        ClientBuilder::from_config(config)
            .allow_privileged_key()
            .build()
    }

    /// Start building a client for the project at `url` with the API key
    /// `key`. See [`ClientBuilder`].
    pub fn builder(url: impl Into<String>, key: impl Into<String>) -> ClientBuilder {
        ClientBuilder::from_config(SupabaseConfig::new(url, key))
    }

    /// Create a client with a direct database connection pool.
    ///
    /// Requires the `direct-sql` feature and a `database_url` in config.
    /// Same as `ClientBuilder::from_config(config).connect().await`.
    #[cfg(feature = "direct-sql")]
    #[cfg_attr(docsrs, doc(cfg(feature = "direct-sql")))]
    pub async fn with_database(config: SupabaseConfig) -> SupabaseResult<Self> {
        ClientBuilder::from_config(config).connect().await
    }

    /// Create a client from an existing pool (direct-sql mode).
    ///
    /// Panics if `config` fails validation (invalid URL, key or schema) or if
    /// the TLS backend cannot be initialized; use
    /// [`ClientBuilder::build_with_pool`] for a fallible version with HTTP
    /// options.
    #[cfg(feature = "direct-sql")]
    #[cfg_attr(docsrs, doc(cfg(feature = "direct-sql")))]
    pub fn from_pool(pool: PgPool, config: SupabaseConfig) -> Self {
        ClientBuilder::from_config(config)
            .build_with_pool(pool)
            .expect("failed to build SupabaseClient from pool")
    }

    /// The configured HTTP transport: the `reqwest::Client` plus the global
    /// headers, the request timeout and the retry policy. Service clients
    /// created from this client send their requests through it.
    pub fn http(&self) -> &HttpClient {
        &self.http
    }

    /// The headers every request sends (the `X-Client-Info` header and the
    /// ones set with [`ClientBuilder::header`]); a request's own headers take
    /// precedence, except that services do not set `apikey` or
    /// `Authorization` themselves when a global one is present (see
    /// [`ClientBuilder::header`]).
    pub fn global_headers(&self) -> &HeaderMap {
        self.http.default_headers()
    }

    /// The total per-request timeout, if one was set.
    pub fn timeout(&self) -> Option<Duration> {
        self.http.timeout()
    }

    /// The connect timeout the HTTP client (and the realtime WebSocket) was
    /// configured with; `None` on wasm32 or with a custom `http_client`.
    pub fn connect_timeout(&self) -> Option<Duration> {
        self.connect_timeout
    }

    /// The per-read HTTP timeout the HTTP client was configured with, if any;
    /// `None` on wasm32 or with a custom `http_client`.
    pub fn read_timeout(&self) -> Option<Duration> {
        self.read_timeout
    }

    /// The retry policy for idempotent PostgREST requests.
    pub fn retry(&self) -> &RetryConfig {
        self.http.retry()
    }

    /// Per-client state cached by service crates (see [`Extensions`]).
    pub fn extensions(&self) -> &Extensions {
        &self.extensions
    }

    /// Get the Supabase project URL.
    pub fn supabase_url(&self) -> &str {
        self.config.url()
    }

    /// Get the Supabase API key.
    pub fn api_key(&self) -> &str {
        self.config.api_key()
    }

    /// Use `token` (a user JWT) as the bearer token for requests made through
    /// this client and the service clients created from it.
    ///
    /// The `apikey` header still carries the project API key. The auth client
    /// created by `client.auth()` calls this on sign-in and token refresh, so
    /// you only need it when the session comes from somewhere else.
    pub fn set_access_token(&self, token: impl Into<String>) {
        self.access_token.set(token);
    }

    /// Stop sending a user JWT; requests fall back to the API key.
    pub fn clear_access_token(&self) {
        self.access_token.clear();
    }

    /// The user JWT currently in use, if any.
    pub fn access_token(&self) -> Option<String> {
        self.access_token.get()
    }

    /// The shared token slot, for service clients that need to follow
    /// sign-in, refresh and sign-out.
    pub fn access_token_handle(&self) -> AccessToken {
        self.access_token.clone()
    }

    /// The token to send as `Authorization: Bearer ...`: the user JWT when
    /// one is set, otherwise the API key.
    pub fn bearer_token(&self) -> String {
        self.access_token
            .get()
            .unwrap_or_else(|| self.config.api_key().to_string())
    }

    /// The third-party auth token callback configured on this client, if any.
    pub fn access_token_provider(&self) -> Option<&AccessTokenProvider> {
        self.access_token_provider.as_ref()
    }

    /// Whether this client uses a third-party auth token provider (which
    /// disables the built-in Supabase Auth client).
    pub fn has_third_party_auth(&self) -> bool {
        self.access_token_provider.is_some()
    }

    /// Resolve the current access token for an outgoing request.
    ///
    /// When a third-party [`AccessTokenProvider`] is configured, invokes it
    /// and propagates any error without falling back to the API key. Otherwise
    /// returns the current session token from the shared [`AccessToken`] slot.
    pub async fn resolve_access_token(&self) -> SupabaseResult<Option<String>> {
        if let Some(provider) = &self.access_token_provider {
            provider.get_token().await
        } else {
            Ok(self.access_token.get())
        }
    }

    /// Get the default schema.
    pub fn schema(&self) -> &str {
        self.config.default_schema()
    }

    /// Get the full config.
    pub fn config(&self) -> &SupabaseConfig {
        &self.config
    }

    /// Get a reference to the underlying connection pool (if available).
    #[cfg(feature = "direct-sql")]
    #[cfg_attr(docsrs, doc(cfg(feature = "direct-sql")))]
    pub fn pool(&self) -> Option<&PgPool> {
        self.pool.as_deref()
    }

    /// Get an Arc to the pool (for passing to builders).
    #[cfg(feature = "direct-sql")]
    #[cfg_attr(docsrs, doc(cfg(feature = "direct-sql")))]
    pub fn pool_arc(&self) -> Option<Arc<PgPool>> {
        self.pool.clone()
    }

    /// Check if direct-sql pool is available.
    #[cfg(feature = "direct-sql")]
    #[cfg_attr(docsrs, doc(cfg(feature = "direct-sql")))]
    pub fn has_pool(&self) -> bool {
        self.pool.is_some()
    }

    /// Close the connection pool gracefully (if available).
    #[cfg(feature = "direct-sql")]
    #[cfg_attr(docsrs, doc(cfg(feature = "direct-sql")))]
    pub async fn close(&self) {
        if let Some(pool) = &self.pool {
            pool.close().await;
        }
    }

    /// Check if the pool is closed (if available).
    #[cfg(feature = "direct-sql")]
    #[cfg_attr(docsrs, doc(cfg(feature = "direct-sql")))]
    pub fn is_closed(&self) -> bool {
        self.pool.as_ref().is_none_or(|p| p.is_closed())
    }
}

/// Builder for a [`SupabaseClient`], from [`SupabaseClient::builder`].
///
/// ```rust,no_run
/// use std::time::Duration;
/// use supabase_client_core::{RetryConfig, SupabaseClient};
///
/// # fn main() -> supabase_client_core::SupabaseResult<()> {
/// let client = SupabaseClient::builder("https://your-project.supabase.co", "anon-key")
///     .schema("public")
///     .timeout(Duration::from_secs(30))
///     .connect_timeout(Duration::from_secs(5))
///     .header("x-my-app", "1.0")
///     .retry(RetryConfig::new().max_retries(2))
///     .build()?;
/// # Ok(()) }
/// ```
#[derive(Debug)]
#[must_use = "call `.build()` to create the client"]
pub struct ClientBuilder {
    config: SupabaseConfig,
    timeout: Option<Duration>,
    connect_timeout: Option<Duration>,
    read_timeout: Option<Duration>,
    headers: HeaderMap,
    invalid_header: Option<String>,
    client_info_params: Vec<(String, String)>,
    http_client: Option<reqwest::Client>,
    retry: RetryConfig,
    allow_privileged_key: bool,
    access_token_provider: Option<AccessTokenProvider>,
    trace_config: crate::trace::TracePropagationConfig,
    extensions: Extensions,
}

impl ClientBuilder {
    /// A builder with the default HTTP options for `config`.
    pub fn from_config(config: SupabaseConfig) -> Self {
        Self {
            config,
            timeout: None,
            #[cfg(not(target_arch = "wasm32"))]
            connect_timeout: Some(crate::http::CONNECT_TIMEOUT),
            #[cfg(target_arch = "wasm32")]
            connect_timeout: None,
            read_timeout: None,
            headers: HeaderMap::new(),
            invalid_header: None,
            client_info_params: Vec::new(),
            http_client: None,
            retry: RetryConfig::default(),
            allow_privileged_key: false,
            access_token_provider: None,
            trace_config: crate::trace::TracePropagationConfig::default(),
            extensions: Extensions::new(),
        }
    }

    /// The default PostgREST schema (`public` unless set).
    pub fn schema(mut self, schema: impl Into<String>) -> Self {
        self.config = self.config.schema(schema);
        self
    }

    /// Total time allowed for each request (connect, send, read). Applies to
    /// every service and on both native and wasm32 targets. There is no total
    /// timeout by default; a request-level timeout (e.g. an edge function
    /// invocation's `InvokeOptions::timeout`) overrides it.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Time allowed to establish a TCP connection (default 10 s). Native
    /// targets only: the browser's `fetch` has no connect timeout. Ignored
    /// when a custom [`http_client`](Self::http_client) is used.
    #[cfg_attr(target_arch = "wasm32", allow(unused_mut))]
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.connect_timeout = Some(timeout);
        }
        #[cfg(target_arch = "wasm32")]
        let _ = timeout;
        self
    }

    /// Maximum idle time allowed between reads on a response body. Native
    /// targets only: the browser's `fetch` has no read timeout. Ignored when a
    /// custom [`http_client`](Self::http_client) is used.
    ///
    /// Unlike [`timeout`](Self::timeout) (which bounds the whole request
    /// including streaming bodies), a read timeout fails stalled connections
    /// without killing long-lived active streams.
    #[cfg_attr(target_arch = "wasm32", allow(unused_mut))]
    pub fn read_timeout(mut self, timeout: Duration) -> Self {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.read_timeout = Some(timeout);
        }
        #[cfg(target_arch = "wasm32")]
        let _ = timeout;
        self
    }

    /// Add a header to every request made by this client and the service
    /// clients created from it. A header a request sets itself (such as a
    /// service's `Content-Type`) takes precedence. Invalid names or values
    /// make [`build`](Self::build) fail with [`SupabaseError::Config`].
    ///
    /// `apikey` and `Authorization` follow supabase-js (`fetchWithAuth`):
    /// PostgREST queries (including RPC, CSV and GeoJSON), Storage and Edge
    /// Functions add their own `apikey` and `Authorization: Bearer <user
    /// access token, else API key>` only when no global header of that name
    /// is set. A global `Authorization` (for example a Clerk, Auth0 or
    /// Firebase JWT with third-party auth) therefore reaches those services
    /// as is and wins over a signed-in user's access token too. An explicit
    /// per-client or per-request override (Storage/Functions `set_auth`,
    /// `InvokeOptions::authorization`) still wins over it.
    ///
    /// ```
    /// # use supabase_client_core::SupabaseClient;
    /// let client = SupabaseClient::builder("https://example.supabase.co", "anon-key")
    ///     .header("Authorization", "Bearer <third-party JWT>")
    ///     .build()?;
    /// # Ok::<(), supabase_client_core::SupabaseError>(())
    /// ```
    pub fn header(mut self, name: impl AsRef<str>, value: impl AsRef<str>) -> Self {
        let name = name.as_ref();
        let value = value.as_ref();
        match (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            (Ok(n), Ok(mut v)) => {
                mark_if_secret(&n, &mut v);
                self.headers.insert(n, v);
            }
            // Recorded as an invalid header so `build()` reports it without
            // ever leaking potentially secret header values.
            (name_res, _) => {
                let shown = match name_res {
                    Ok(n) if !is_secret_header(&n) => {
                        if value.chars().all(|c| !c.is_control()) {
                            value
                        } else {
                            "(unprintable)"
                        }
                    }
                    // Invalid header name (e.g. `"Authorization "` with a
                    // trailing space) or a known secret header: redact value.
                    _ => "(redacted)",
                };
                if self.invalid_header.is_none() {
                    let safe_name: String = name
                        .chars()
                        .map(|c| if c.is_control() { '?' } else { c })
                        .collect();
                    self.invalid_header = Some(format!("{safe_name}: {shown}"));
                }
            }
        }
        self
    }

    /// Add `headers` to every request (see [`header`](Self::header)).
    ///
    /// Preserves multi-valued headers; any header name present in `headers`
    /// replaces previous values of the same name.
    pub fn global_headers(mut self, headers: HeaderMap) -> Self {
        for name in headers.keys() {
            self.headers.remove(name);
            for value in headers.get_all(name) {
                let mut value = value.clone();
                mark_if_secret(name, &mut value);
                self.headers.append(name.clone(), value);
            }
        }
        self
    }

    /// Use `client` instead of one built from
    /// [`http::client_builder`](crate::http::client_builder).
    ///
    /// An escape hatch for proxies, custom TLS roots or connection-pool
    /// settings. A custom client bypasses the crate's same-origin redirect
    /// policy and connect timeout unless you build it from
    /// `supabase_client_core::http::client_builder()`. The global headers,
    /// the request [`timeout`](Self::timeout) and the retry policy still
    /// apply, since they are added per request.
    pub fn http_client(mut self, client: reqwest::Client) -> Self {
        self.http_client = Some(client);
        self
    }

    /// The retry policy for idempotent PostgREST requests (see
    /// [`RetryConfig`]).
    pub fn retry(mut self, retry: RetryConfig) -> Self {
        self.retry = retry;
        self
    }

    /// Accept a privileged (`service_role` / secret) key on wasm32. See
    /// [`SupabaseClient::new_allowing_privileged_key`].
    pub fn allow_privileged_key(mut self) -> Self {
        self.allow_privileged_key = true;
        self
    }

    /// Append a custom `key=value` parameter to the `X-Client-Info` header
    /// (for libraries built on top of this SDK, e.g. `via` or `middleware`).
    ///
    /// Keys must match `^[A-Za-z0-9_-]+$`, must not collide with SDK-reserved
    /// keys (`platform`, `platform-version`, `platform-architecture`,
    /// `runtime`, `runtime-version`, `framework`, `framework-version`,
    /// `features`) or existing keys (case-insensitively), and values must be
    /// non-empty after trimming. Invalid parameters fail [`build`](Self::build)
    /// with [`SupabaseError::Config`].
    pub fn client_info_param(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.client_info_params.push((key.into(), value.into()));
        self
    }

    /// Append multiple custom `key=value` parameters to the `X-Client-Info`
    /// header (see [`client_info_param`](Self::client_info_param)).
    pub fn client_info_params<I, K, V>(mut self, params: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        for (k, v) in params {
            self.client_info_params.push((k.into(), v.into()));
        }
        self
    }

    /// Configure a third-party authentication provider callback (e.g. Clerk,
    /// Auth0, Firebase) that resolves a JWT before each outgoing request.
    ///
    /// When set, `client.auth()` is disabled and returns an error, and
    /// downstream sub-clients (query, storage, functions, GraphQL, realtime)
    /// call this provider for every request. Returning `Ok(None)` uses the
    /// project API key; returning `Err(e)` fails the request without falling
    /// back to the API key.
    pub fn access_token_provider(mut self, provider: AccessTokenProvider) -> Self {
        self.access_token_provider = Some(provider);
        self
    }

    /// Convenience wrapper around [`access_token_provider`](Self::access_token_provider)
    /// accepting an async closure directly.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn access_token_callback<F, Fut>(self, callback: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = SupabaseResult<Option<String>>> + Send + 'static,
    {
        self.access_token_provider(AccessTokenProvider::new(callback))
    }

    /// Convenience wrapper around [`access_token_provider`](Self::access_token_provider)
    /// accepting an async closure directly.
    #[cfg(target_arch = "wasm32")]
    pub fn access_token_callback<F, Fut>(self, callback: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = SupabaseResult<Option<String>>> + 'static,
    {
        self.access_token_provider(AccessTokenProvider::new(callback))
    }

    /// Pre-seed the client's [`Extensions`] with `value`. Service crates use
    /// this for their options (for example `.auth_options(...)` from the
    /// auth crate stores the options the shared auth client is built with).
    pub fn extension<T: Extension>(self, value: T) -> Self {
        self.extensions.insert(value);
        self
    }

    /// Configure W3C Trace Context (`traceparent` / `tracestate`) propagation
    /// and unsampled trace origination for outgoing requests.
    pub fn trace_propagation(mut self, config: crate::trace::TracePropagationConfig) -> Self {
        self.trace_config = config;
        self
    }

    /// Disable automatic W3C `traceparent` propagation and origination.
    pub fn disable_trace_propagation(mut self) -> Self {
        self.trace_config = crate::trace::TracePropagationConfig::disabled();
        self
    }

    /// Set the PostgreSQL connection string for [`connect`](Self::connect).
    #[cfg(feature = "direct-sql")]
    #[cfg_attr(docsrs, doc(cfg(feature = "direct-sql")))]
    pub fn database_url(mut self, url: impl Into<String>) -> Self {
        self.config = self.config.database_url(url);
        self
    }

    /// Pool settings for [`connect`](Self::connect).
    #[cfg(feature = "direct-sql")]
    #[cfg_attr(docsrs, doc(cfg(feature = "direct-sql")))]
    pub fn pool_config(mut self, pool: crate::config::PoolConfig) -> Self {
        self.config = self.config.pool(pool);
        self
    }

    /// The config as set so far.
    pub fn config(&self) -> &SupabaseConfig {
        &self.config
    }

    /// Build the REST-only client.
    pub fn build(self) -> SupabaseResult<SupabaseClient> {
        #[cfg(feature = "direct-sql")]
        {
            self.finish(None)
        }
        #[cfg(not(feature = "direct-sql"))]
        {
            self.finish()
        }
    }

    /// Build the client and connect a PostgreSQL pool to the configured
    /// [`database_url`](Self::database_url).
    #[cfg(feature = "direct-sql")]
    #[cfg_attr(docsrs, doc(cfg(feature = "direct-sql")))]
    pub async fn connect(self) -> SupabaseResult<SupabaseClient> {
        // Validate client configuration and headers before opening a live DB pool.
        self.validate_before_build()?;
        let db_url = self.config.db_url().ok_or_else(|| {
            SupabaseError::Config("database_url is required for direct-sql mode".into())
        })?;
        let pool_cfg = self.config.pool_config();
        let mut opts: sqlx::postgres::PgConnectOptions = db_url
            .parse()
            .map_err(|e| SupabaseError::Database(Box::new(e)))?;
        if let Some(cap) = pool_cfg.statement_cache_capacity {
            opts = opts.statement_cache_capacity(cap);
        }
        let pool = PgPoolOptions::new()
            .max_connections(pool_cfg.max_connections)
            .min_connections(pool_cfg.min_connections)
            .acquire_timeout(pool_cfg.acquire_timeout)
            .idle_timeout(pool_cfg.idle_timeout)
            .max_lifetime(pool_cfg.max_lifetime)
            .connect_with(opts)
            .await?;
        self.finish(Some(pool))
    }

    /// Build the client around an existing pool.
    #[cfg(feature = "direct-sql")]
    #[cfg_attr(docsrs, doc(cfg(feature = "direct-sql")))]
    pub fn build_with_pool(self, pool: PgPool) -> SupabaseResult<SupabaseClient> {
        self.finish(Some(pool))
    }

    fn validate_before_build(&self) -> SupabaseResult<()> {
        validate_config(&self.config)?;
        if !self.allow_privileged_key {
            check_privileged_key(&self.config, cfg!(target_arch = "wasm32"))?;
        }
        if let Some(bad) = &self.invalid_header {
            return Err(SupabaseError::Config(format!(
                "invalid global header {bad}"
            )));
        }
        if !self.client_info_params.is_empty() {
            let base = self
                .headers
                .get(crate::http::X_CLIENT_INFO)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
                .unwrap_or_else(default_client_info);
            let combined = append_client_info_params(&base, &self.client_info_params)?;
            HeaderValue::from_str(&combined).map_err(|e| {
                SupabaseError::Config(format!("invalid X-Client-Info header value: {e}"))
            })?;
        }
        Ok(())
    }

    fn finish(
        self,
        #[cfg(feature = "direct-sql")] pool: Option<PgPool>,
    ) -> SupabaseResult<SupabaseClient> {
        self.validate_before_build()?;

        let (connect_timeout, read_timeout) = if self.http_client.is_some() {
            (None, None)
        } else {
            (self.connect_timeout, self.read_timeout)
        };
        let client = match self.http_client {
            Some(client) => client,
            None => {
                let builder = crate::http::client_builder();
                #[cfg(not(target_arch = "wasm32"))]
                let builder = match self.connect_timeout {
                    Some(t) => builder.connect_timeout(t),
                    None => builder,
                };
                #[cfg(not(target_arch = "wasm32"))]
                let builder = match self.read_timeout {
                    Some(t) => builder.read_timeout(t),
                    None => builder,
                };
                builder.build().map_err(|err| SupabaseError::Http {
                    status: None,
                    message: format!("failed to build the HTTP client: {err}"),
                    source: Some(Box::new(err)),
                    trace_id: None,
                })?
            }
        };
        let mut defaults =
            crate::http::merge_headers(&crate::http::default_headers(), &self.headers);
        if !self.client_info_params.is_empty() {
            let base = defaults
                .get(crate::http::X_CLIENT_INFO)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
                .unwrap_or_else(default_client_info);
            let combined = append_client_info_params(&base, &self.client_info_params)?;
            let value = HeaderValue::from_str(&combined).map_err(|e| {
                SupabaseError::Config(format!("invalid X-Client-Info header value: {e}"))
            })?;
            defaults.insert(crate::http::X_CLIENT_INFO, value);
        }
        let project_host = url::Url::parse(self.config.url())
            .ok()
            .and_then(|u| u.host_str().map(str::to_string));
        let http = HttpClient::with_options(client, defaults, self.timeout, self.retry)
            .with_access_token_provider(self.access_token_provider.clone())
            .with_trace_config(self.trace_config)
            .with_project_host(project_host);

        // wasm32 is single-threaded and extension values need not be Send/Sync
        // there (see `Extensions`); on native targets they are.
        #[cfg_attr(target_arch = "wasm32", allow(clippy::arc_with_non_send_sync))]
        Ok(SupabaseClient {
            config: Arc::new(self.config),
            http,
            connect_timeout,
            read_timeout,
            access_token: AccessToken::new(),
            access_token_provider: self.access_token_provider,
            extensions: Arc::new(self.extensions),
            #[cfg(feature = "direct-sql")]
            pool: pool.map(Arc::new),
        })
    }
}

/// Reject invalid URLs, empty/invalid keys, or invalid schemas so problems
/// surface here as `SupabaseError::Config` instead of failing lazily.
fn validate_config(config: &SupabaseConfig) -> SupabaseResult<()> {
    let parsed = url::Url::parse(config.url())
        .map_err(|err| SupabaseError::Config(format!("supabase_url is not a valid URL: {err}")))?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.cannot_be_a_base() {
        return Err(SupabaseError::Config(
            "supabase_url must use http or https with a host".into(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(SupabaseError::Config(
            "supabase_url must not contain a query string or fragment".into(),
        ));
    }
    if config.api_key().trim().is_empty() {
        return Err(SupabaseError::Config(
            "supabase_key must not be empty".into(),
        ));
    }
    HeaderValue::from_str(config.api_key()).map_err(|err| {
        SupabaseError::Config(format!(
            "supabase_key is not a valid HTTP header value: {}",
            err
        ))
    })?;
    if config.default_schema().trim().is_empty() {
        return Err(SupabaseError::Config("schema must not be empty".into()));
    }
    HeaderValue::from_str(config.default_schema()).map_err(|err| {
        SupabaseError::Config(format!("schema is not a valid HTTP header value: {}", err))
    })?;
    Ok(())
}

/// Refuse a service_role/secret key on wasm32.
fn check_privileged_key(config: &SupabaseConfig, is_wasm: bool) -> SupabaseResult<()> {
    use crate::keys::{classify_key, KeyKind, PRIVILEGED_KEY_ON_WASM};
    if is_wasm && classify_key(config.api_key()) == KeyKind::Privileged {
        return Err(SupabaseError::Config(PRIVILEGED_KEY_ON_WASM.into()));
    }
    Ok(())
}

/// Whether a global header carries a credential: its value is then marked
/// sensitive so `Debug` output of the builder and client redacts it.
fn is_secret_header(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "apikey" | "authorization" | "proxy-authorization" | "cookie"
    )
}

fn mark_if_secret(name: &HeaderName, value: &mut HeaderValue) {
    if is_secret_header(name) {
        value.set_sensitive(true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SupabaseConfig;
    use crate::http::X_CLIENT_INFO;

    fn test_config() -> SupabaseConfig {
        SupabaseConfig::new("http://localhost:54321", "test-anon-key")
    }

    #[test]
    fn test_new_succeeds_with_valid_config() {
        let client = SupabaseClient::new(test_config());
        assert!(client.is_ok());
    }

    #[test]
    fn test_new_rejects_key_that_is_not_a_valid_header_value() {
        let config = SupabaseConfig::new("http://localhost:54321", "test-anon-key\n");
        match SupabaseClient::new(config) {
            Err(SupabaseError::Config(msg)) => assert!(msg.contains("supabase_key"), "{}", msg),
            other => panic!("expected Config error, got {:?}", other),
        }
    }

    #[test]
    fn test_supabase_url_returns_correct_url() {
        let client = SupabaseClient::new(test_config()).unwrap();
        assert_eq!(client.supabase_url(), "http://localhost:54321");
    }

    #[test]
    fn test_api_key_returns_correct_key() {
        let client = SupabaseClient::new(test_config()).unwrap();
        assert_eq!(client.api_key(), "test-anon-key");
    }

    #[test]
    fn test_schema_returns_public_by_default() {
        let client = SupabaseClient::new(test_config()).unwrap();
        assert_eq!(client.schema(), "public");
    }

    #[test]
    fn test_schema_returns_custom_schema() {
        let config = SupabaseConfig::new("http://localhost:54321", "key").schema("custom");
        let client = SupabaseClient::new(config).unwrap();
        assert_eq!(client.schema(), "custom");
        let client = SupabaseClient::builder("http://localhost:54321", "key")
            .schema("other")
            .build()
            .unwrap();
        assert_eq!(client.schema(), "other");
    }

    #[test]
    fn test_http_defaults() {
        let client = SupabaseClient::new(test_config()).unwrap();
        let _inner: &reqwest::Client = client.http().inner();
        assert_eq!(
            client.global_headers().get(X_CLIENT_INFO).unwrap(),
            default_client_info().as_str()
        );
        assert_eq!(client.global_headers().len(), 1);
        assert_eq!(client.timeout(), None);
        assert_eq!(*client.retry(), RetryConfig::default());
        assert!(client.extensions().is_empty());
    }

    #[test]
    fn test_builder_options_reach_the_transport() {
        let mut extra = HeaderMap::new();
        extra.insert("x-two", HeaderValue::from_static("2"));
        let client = SupabaseClient::builder("http://localhost:54321", "key")
            .timeout(Duration::from_secs(3))
            .connect_timeout(Duration::from_secs(1))
            .header("x-one", "1")
            .global_headers(extra)
            .header(X_CLIENT_INFO, "my-app/1")
            .retry(RetryConfig::disabled())
            .extension(42u8)
            .build()
            .unwrap();
        assert_eq!(client.timeout(), Some(Duration::from_secs(3)));
        assert_eq!(client.http().timeout(), Some(Duration::from_secs(3)));
        assert_eq!(client.connect_timeout(), Some(Duration::from_secs(1)));
        assert_eq!(client.global_headers().get("x-one").unwrap(), "1");
        assert_eq!(client.global_headers().get("x-two").unwrap(), "2");
        // A user header overrides the default X-Client-Info.
        assert_eq!(
            client.global_headers().get(X_CLIENT_INFO).unwrap(),
            "my-app/1"
        );
        assert!(!client.retry().is_active());
        assert_eq!(*client.extensions().get::<u8>().unwrap(), 42);
        // The request carries the globals and the timeout.
        let req = client.http().get("http://localhost/x").build().unwrap();
        assert_eq!(req.headers().get("x-one").unwrap(), "1");
        assert_eq!(req.timeout(), Some(&Duration::from_secs(3)));
    }

    #[test]
    fn test_builder_rejects_invalid_header() {
        let err = SupabaseClient::builder("http://localhost:54321", "key")
            .header("bad name", "v")
            .build()
            .unwrap_err();
        assert!(
            matches!(err, SupabaseError::Config(ref m) if m.contains("bad name")),
            "{err}"
        );
        let err = SupabaseClient::builder("http://localhost:54321", "key")
            .header("x-ok", "bad\nvalue")
            .build()
            .unwrap_err();
        assert!(matches!(err, SupabaseError::Config(_)), "{err}");
    }

    #[test]
    fn test_builder_custom_http_client_is_used() {
        let custom = reqwest::Client::builder()
            .user_agent("custom-ua")
            .build()
            .unwrap();
        let client = SupabaseClient::builder("http://localhost:54321", "key")
            .http_client(custom)
            .header("x-one", "1")
            .build()
            .unwrap();
        // Globals are still applied per request on a custom client.
        let req = client.http().get("http://localhost/x").build().unwrap();
        assert_eq!(req.headers().get("x-one").unwrap(), "1");
        assert_eq!(
            req.headers().get(X_CLIENT_INFO).unwrap(),
            default_client_info().as_str()
        );
    }

    #[test]
    fn test_global_secret_headers_are_redacted_in_debug() {
        let mut extra = HeaderMap::new();
        extra.insert("cookie", HeaderValue::from_static("sid=cookie-secret"));
        let builder = SupabaseClient::builder("http://localhost:54321", "key")
            .header("apikey", "global-apikey-secret")
            .header("Authorization", "Bearer global-bearer-secret")
            .header("x-plain", "visible")
            .global_headers(extra);
        let builder_dbg = format!("{builder:?}");
        let client = builder.build().unwrap();
        let client_dbg = format!("{client:?}");
        for dbg in [&builder_dbg, &client_dbg] {
            for secret in [
                "global-apikey-secret",
                "global-bearer-secret",
                "cookie-secret",
            ] {
                assert!(!dbg.contains(secret), "{secret} leaked: {dbg}");
            }
        }
        assert!(client_dbg.contains("visible"), "{client_dbg}");
        // Still sent as configured.
        let req = client.http().get("http://localhost/x").build().unwrap();
        assert_eq!(req.headers().get("apikey").unwrap(), "global-apikey-secret");
        assert_eq!(
            req.headers().get("authorization").unwrap(),
            "Bearer global-bearer-secret"
        );
    }

    #[test]
    fn test_invalid_secret_header_value_is_not_echoed_in_the_error() {
        let err = SupabaseClient::builder("http://localhost:54321", "key")
            .header("Authorization", "Bearer leaked-token\n")
            .build()
            .unwrap_err();
        let msg = err.to_string();
        assert!(matches!(err, SupabaseError::Config(_)), "{msg}");
        assert!(!msg.contains("leaked-token"), "{msg}");
        assert!(msg.contains("Authorization"), "{msg}");
    }

    /// The transport itself lets a header a request sets replace a global
    /// one of the same name (a service's `Content-Type`, a per-request
    /// override). The supabase-js `apikey` / `Authorization` precedence (a
    /// global one wins over the API-key / session-token defaults) is applied
    /// by the service crates, which do not set those headers when a global
    /// one exists; this checks that such a request carries the global values
    /// exactly once.
    #[test]
    fn test_request_headers_replace_global_ones_of_the_same_name() {
        let client = SupabaseClient::builder("http://localhost:54321", "key")
            .header("apikey", "global-key")
            .header("Authorization", "Bearer global")
            .build()
            .unwrap();
        let req = client
            .http()
            .get("http://localhost/x")
            .header("apikey", "request-key")
            .bearer_auth("request-token")
            .build()
            .unwrap();
        let all = |name: &str| -> Vec<String> {
            req.headers()
                .get_all(name)
                .iter()
                .map(|v| v.to_str().unwrap().to_owned())
                .collect()
        };
        assert_eq!(all("apikey"), ["request-key"]);
        assert_eq!(all("authorization"), ["Bearer request-token"]);
        // A request that sets neither (what services send when a global
        // `apikey` / `Authorization` is configured) gets the global values,
        // once each.
        let req = client.http().get("http://localhost/x").build().unwrap();
        let all = |name: &str| -> Vec<String> {
            req.headers()
                .get_all(name)
                .iter()
                .map(|v| v.to_str().unwrap().to_owned())
                .collect()
        };
        assert_eq!(all("apikey"), ["global-key"]);
        assert_eq!(all("authorization"), ["Bearer global"]);
    }

    #[cfg(all(feature = "direct-sql", not(target_arch = "wasm32")))]
    #[tokio::test]
    async fn test_connect_without_database_url_is_a_config_error() {
        let err = SupabaseClient::builder("http://localhost:54321", "key")
            .connect()
            .await
            .unwrap_err();
        assert!(
            matches!(err, SupabaseError::Config(ref m) if m.contains("database_url")),
            "{err}"
        );
    }

    #[cfg(all(feature = "direct-sql", not(target_arch = "wasm32")))]
    #[tokio::test]
    async fn test_connect_to_unreachable_database_fails_fast() {
        // Bind then drop a listener: its port now refuses connections.
        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let started = std::time::Instant::now();
        let err = SupabaseClient::builder("http://localhost:54321", "key")
            .database_url(format!("postgres://u:p@127.0.0.1:{port}/db"))
            .pool_config(crate::config::PoolConfig {
                acquire_timeout: Duration::from_millis(500),
                ..Default::default()
            })
            .connect()
            .await
            .unwrap_err();
        assert!(matches!(err, SupabaseError::Database(_)), "{err:?}");
        assert!(started.elapsed() < Duration::from_secs(10));
        // The password is not echoed in the error.
        assert!(!err.to_string().contains("u:p@"), "{err}");
    }

    #[test]
    fn test_config_returns_config_reference() {
        let client = SupabaseClient::new(test_config()).unwrap();
        let config = client.config();
        assert_eq!(config.url(), "http://localhost:54321");
        assert_eq!(config.api_key(), "test-anon-key");
        assert_eq!(config.default_schema(), "public");
    }

    #[test]
    fn test_access_token_is_shared_by_clones() {
        let client = SupabaseClient::new(test_config()).unwrap();
        let cloned = client.clone();
        assert_eq!(client.bearer_token(), "test-anon-key");
        client.set_access_token("user-jwt");
        assert_eq!(cloned.access_token().as_deref(), Some("user-jwt"));
        assert_eq!(cloned.bearer_token(), "user-jwt");
        assert!(client
            .access_token_handle()
            .ptr_eq(&cloned.access_token_handle()));
        cloned.clear_access_token();
        assert_eq!(client.bearer_token(), "test-anon-key");
    }

    #[test]
    fn test_extensions_are_shared_by_clones() {
        let client = SupabaseClient::new(test_config()).unwrap();
        let cloned = client.clone();
        let a = client.extensions().get_or_insert_with(|| String::from("x"));
        let b = cloned.extensions().get_or_insert_with(|| String::from("y"));
        assert!(Arc::ptr_eq(&a, &b));
        assert_eq!(*b, "x");
        let other = SupabaseClient::new(test_config()).unwrap();
        assert!(other.extensions().get::<String>().is_none());
    }

    fn service_role_jwt() -> String {
        use base64::Engine;
        let p =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(r#"{"role":"service_role"}"#);
        format!("eyJhbGciOiJIUzI1NiJ9.{}.sig", p)
    }

    #[test]
    fn test_privileged_key_refused_on_wasm_unless_allowed() {
        let config = SupabaseConfig::new("http://localhost:54321", service_role_jwt());
        assert!(matches!(
            check_privileged_key(&config, true),
            Err(SupabaseError::Config(_))
        ));
        assert!(check_privileged_key(&config, false).is_ok());
        // Native: both constructors accept it.
        assert!(SupabaseClient::new(config.clone()).is_ok());
        assert!(SupabaseClient::new_allowing_privileged_key(config).is_ok());
        let secret = SupabaseConfig::new("http://localhost:54321", "sb_secret_x");
        assert!(check_privileged_key(&secret, true).is_err());
        let anon = SupabaseConfig::new("http://localhost:54321", "sb_publishable_x");
        assert!(check_privileged_key(&anon, true).is_ok());
    }

    #[test]
    fn test_debug_does_not_leak_access_token() {
        let client = SupabaseClient::new(test_config()).unwrap();
        client.set_access_token("user-jwt-secret");
        let dbg = format!("{:?}", client);
        assert!(!dbg.contains("user-jwt-secret"), "{}", dbg);
        assert!(!dbg.contains("test-anon-key"), "{}", dbg);
    }

    #[test]
    fn test_client_is_clone() {
        let client = SupabaseClient::new(test_config()).unwrap();
        let cloned = client.clone();
        assert_eq!(cloned.supabase_url(), client.supabase_url());
        assert_eq!(cloned.api_key(), client.api_key());
        assert_eq!(cloned.schema(), client.schema());
    }

    #[test]
    fn test_validate_config_rejects_bad_url_key_and_schema() {
        for bad_url in [
            "",
            "not-a-url",
            "ftp://example.com",
            "https://example.supabase.co?foo=bar",
            "https://example.supabase.co#frag",
        ] {
            let err = SupabaseClient::new(SupabaseConfig::new(bad_url, "key")).unwrap_err();
            assert!(matches!(err, SupabaseError::Config(_)), "{bad_url}: {err}");
        }
        assert!(matches!(
            SupabaseClient::new(SupabaseConfig::new("https://example.supabase.co", "")),
            Err(SupabaseError::Config(_))
        ));
        assert!(matches!(
            SupabaseClient::new(
                SupabaseConfig::new("https://example.supabase.co", "key").schema("")
            ),
            Err(SupabaseError::Config(_))
        ));
        assert!(matches!(
            SupabaseClient::new(
                SupabaseConfig::new("https://example.supabase.co", "key").schema("public\r\n")
            ),
            Err(SupabaseError::Config(_))
        ));
    }

    #[test]
    fn test_invalid_header_name_redacts_secret_value() {
        let builder = SupabaseClient::builder("https://example.supabase.co", "key")
            .header("Authorization ", "Bearer top-secret-token");
        let dbg = format!("{:?}", builder);
        assert!(!dbg.contains("top-secret-token"), "{dbg}");
        let err = builder.build().unwrap_err();
        assert!(!err.to_string().contains("top-secret-token"), "{err}");
    }

    #[test]
    fn test_global_headers_preserves_multi_valued_headers() {
        let mut extra = HeaderMap::new();
        extra.append("x-tag", HeaderValue::from_static("a"));
        extra.append("x-tag", HeaderValue::from_static("b"));
        let client = SupabaseClient::builder("https://example.supabase.co", "key")
            .global_headers(extra)
            .build()
            .unwrap();
        let vals: Vec<&str> = client
            .global_headers()
            .get_all("x-tag")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(vals, vec!["a", "b"]);
    }

    #[test]
    fn test_read_timeout_setter() {
        let client = SupabaseClient::builder("https://example.supabase.co", "key")
            .read_timeout(Duration::from_secs(15))
            .build()
            .unwrap();
        #[cfg(not(target_arch = "wasm32"))]
        assert_eq!(client.read_timeout(), Some(Duration::from_secs(15)));
        #[cfg(target_arch = "wasm32")]
        assert_eq!(client.read_timeout(), None);
    }

    #[test]
    fn test_client_info_params_append_and_validate() {
        let client = SupabaseClient::builder("https://example.supabase.co", "key")
            .client_info_param("via", "my-lib/1.2.0")
            .client_info_param("middleware", "oauth-protected-resource")
            .build()
            .unwrap();
        let hdr = client
            .global_headers()
            .get(X_CLIENT_INFO)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(hdr.starts_with(&default_client_info()), "{hdr}");
        assert!(
            hdr.ends_with("; via=my-lib/1.2.0; middleware=oauth-protected-resource"),
            "{hdr}"
        );

        // Appends onto an application-supplied X-Client-Info header too.
        let custom = SupabaseClient::builder("https://example.supabase.co", "key")
            .header(X_CLIENT_INFO, "custom-app/2.0")
            .client_info_param("via", "wrapper/0.1")
            .build()
            .unwrap();
        assert_eq!(
            custom.global_headers().get(X_CLIENT_INFO).unwrap(),
            "custom-app/2.0; via=wrapper/0.1"
        );

        // Reserved key rejected at build time.
        assert!(matches!(
            SupabaseClient::builder("https://example.supabase.co", "key")
                .client_info_param("platform", "FakeOS")
                .build(),
            Err(SupabaseError::Config(_))
        ));
        // Duplicate key rejected at build time.
        assert!(matches!(
            SupabaseClient::builder("https://example.supabase.co", "key")
                .client_info_param("via", "a/1")
                .client_info_param("VIA", "b/2")
                .build(),
            Err(SupabaseError::Config(_))
        ));
    }

    #[tokio::test]
    async fn test_access_token_provider_resolve_and_propagate_errors() {
        let client = SupabaseClient::builder("https://example.supabase.co", "key")
            .access_token_callback(|| async { Ok(Some("clerk-jwt".to_string())) })
            .build()
            .unwrap();
        assert!(client.has_third_party_auth());
        assert_eq!(
            client.resolve_access_token().await.unwrap().as_deref(),
            Some("clerk-jwt")
        );

        let unauth = SupabaseClient::builder("https://example.supabase.co", "key")
            .access_token_callback(|| async { Ok(None) })
            .build()
            .unwrap();
        assert_eq!(unauth.resolve_access_token().await.unwrap(), None);

        let failing = SupabaseClient::builder("https://example.supabase.co", "key")
            .access_token_callback(|| async { Err(SupabaseError::Config("token expired".into())) })
            .build()
            .unwrap();
        assert!(failing.resolve_access_token().await.is_err());
    }
}
