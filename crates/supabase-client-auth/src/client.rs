use std::sync::Arc;

use base64::Engine;
use reqwest::header::{HeaderMap, HeaderValue, CONTENT_TYPE};
use serde_json::{json, Value as JsonValue};
use sha2::{Digest, Sha256};
use supabase_client_core::http::{read_error_body, sensitive_header, HttpClient};
use supabase_client_core::{AccessToken, SupabaseClient};
use tokio::sync::broadcast;
use url::Url;

use crate::admin::AdminClient;
use crate::error::{AuthError, AuthErrorCode, GoTrueErrorResponse};
use crate::jwt::{self, VerifiedClaims};
use crate::oauth_grant::{token_request, OAuthSpentGuard};
use crate::params::{
    MfaChallengeParams, MfaEnrollParams, MfaVerifyParams, OAuthAuthorizeUrlParams,
    OAuthTokenExchangeParams, ResendParams, ResetPasswordOptions, SignInAnonymouslyParams,
    SignInWithIdTokenParams, SignInWithOtpParams, SignInWithPasswordParams, SignUpParams,
    SsoSignInParams, UpdateUserOptions, UpdateUserParams, VerifyOtpOptions, VerifyOtpParams,
};
use crate::store::{MemoryStore, SessionStore};
use crate::token_driver::{self, IoFuture, TokenDriver, TokenIo};
use crate::token_machine::{Change, ClearReason, Command, MachineConfig, OpOk, TokenSet};
use crate::types::*;

/// Broadcast channel capacity for auth state change events.
const EVENT_CHANNEL_CAPACITY: usize = 64;

/// How long a fetched JWKS is trusted before `get_claims` re-fetches it
/// (`supabase-js` `JWKS_TTL`).
#[cfg(feature = "jwt-verify")]
const JWKS_TTL_SECS: i64 = 10 * 60;

/// Least time between two JWKS fetches made by `get_claims`. A token whose
/// `kid` is not in the cached JWKS triggers a re-fetch at most this often;
/// in between such tokens go straight to `GET /user`, so a flood of tokens
/// with made-up `kid`s cannot turn into a flood of JWKS requests.
#[cfg(feature = "jwt-verify")]
const JWKS_REFETCH_INTERVAL_SECS: i64 = 30;

/// Request timeout for the JWKS fetch.
const JWKS_FETCH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Total time one refresh request (`/token`, a grant's `/oauth/token`) may
/// take when the transport has no total timeout of its own (the default:
/// only a connect timeout, since long requests are legitimate elsewhere).
/// A refresh is single-flight, so a stalled one would hold every
/// `get_session()` / `access_token()` for as long as the server keeps the
/// connection open. A timeout is a transient failure: the tokens are kept
/// and the next call (or the auto-refresh loop) retries. A transport with
/// its own timeout (`ClientBuilder::timeout`) is left alone.
pub(crate) const REFRESH_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// `code_challenge_method` sent with PKCE requests (GoTrue accepts `s256`
/// and `plain`; `supabase-js` sends lowercase).
const PKCE_CHALLENGE_METHOD: &str = "s256";

/// Suffix appended to the stored PKCE verifier by `reset_password_for_email`,
/// so the code exchange knows to emit `PasswordRecovery` (same convention as
/// `supabase-js`).
const PKCE_RECOVERY_SUFFIX: &str = "recovery";

/// A JWKS fetched from `/.well-known/jwks.json`, trusted for [`JWKS_TTL_SECS`].
#[cfg(feature = "jwt-verify")]
struct JwksCache {
    keys: Vec<Jwk>,
    fetched_at: i64,
}

/// JWKS cache state used by `get_claims`. Guarded by a std mutex that is
/// never held across an `.await`.
#[cfg(feature = "jwt-verify")]
#[derive(Default)]
struct JwksState {
    cache: Option<JwksCache>,
    /// When the last fetch was started (successful or not).
    last_attempt: Option<i64>,
    /// Number of fetches started so far; lets a caller that waited for the
    /// fetch lock see that someone else fetched in the meantime.
    attempts: u64,
}

pub(crate) struct AuthClientInner {
    http: HttpClient,
    base_url: Url,
    api_key: String,
    event_tx: broadcast::Sender<AuthStateChange>,
    /// The session subsystem: the token state machine (stored session,
    /// single-flight refresh, spent refresh tokens, lazy storage load,
    /// auto-refresh loop) and the queue of its driver task. See
    /// `crate::token_driver`.
    tokens: TokenDriver,
    /// Shared slot that mirrors the stored session's access token, so other
    /// clients built from the same `SupabaseClient` use the user's JWT.
    token_sink: Option<AccessToken>,
    /// Where the session (and PKCE verifier) is persisted.
    storage: Arc<dyn SessionStore>,
    storage_key: String,
    flow_type: FlowType,
    detect_session_in_url: DetectSessionInUrl,
    allow_implicit_redirect_tokens: bool,
    /// Total timeout of one refresh request when the transport has none
    /// ([`REFRESH_REQUEST_TIMEOUT`]; shortened by the unit tests).
    refresh_timeout: std::time::Duration,
    /// Cross-tab mode is on: the machine checks storage before committing
    /// a refresh result (`MachineConfig::cross_tab`), and on wasm32
    /// `cross_tab` posts and receives the tabs' session events.
    cross_tab_mode: bool,
    /// The browser side of cross-tab mode (`None` when the mode is off or
    /// the environment has no `BroadcastChannel` / document).
    #[cfg(target_arch = "wasm32")]
    cross_tab: Option<crate::cross_tab::CrossTab>,
    /// OAuth refresh tokens `oauth_token_refresh` (and the grants built
    /// from this client) rotated: re-sending one fails locally.
    oauth_spent: Arc<OAuthSpentGuard>,
    #[cfg(feature = "jwt-verify")]
    jwks: std::sync::Mutex<JwksState>,
    /// Single-flight lock for JWKS fetches: held only by the caller doing the
    /// fetch, never while the cache is merely read.
    #[cfg(feature = "jwt-verify")]
    jwks_fetch: tokio::sync::Mutex<()>,
}

impl AuthClientInner {
    fn code_verifier_key(&self) -> String {
        format!("{}-code-verifier", self.storage_key)
    }

    fn code_verifier_flows_key(&self) -> String {
        format!("{}-code-verifier-flows", self.storage_key)
    }

    /// Remove the stored PKCE verifier (best effort).
    async fn discard_code_verifier(&self) {
        if let Err(err) = self.storage.remove_item(&self.code_verifier_key()).await {
            tracing::warn!(error = %err, "failed to remove PKCE code verifier from storage");
        }
    }
}

/// The session I/O behind the token machine: GoTrue's `/token` endpoint,
/// the [`SessionStore`], the token slot and the event channel.
impl TokenIo for AuthClientInner {
    fn driver(&self) -> &TokenDriver {
        &self.tokens
    }

    fn refresh(&self, refresh_token: String) -> IoFuture<Result<TokenSet, AuthError>> {
        let http = self.http.clone();
        let base_url = self.base_url.clone();
        let timeout = self.refresh_timeout;
        Box::pin(async move {
            refresh_request(&http, &base_url, &refresh_token, timeout)
                .await
                .map(TokenSet::from_session)
        })
    }

    fn load_stored(&self) -> IoFuture<Result<Option<String>, AuthError>> {
        let storage = self.storage.clone();
        let key = self.storage_key.clone();
        Box::pin(async move { storage.get_item(&key).await })
    }

    /// Write the session JSON to the store (or remove it). Storage failures
    /// are logged, not returned to the caller: the in-memory session keeps
    /// working.
    fn persist(&self, value: Option<String>) -> IoFuture<Result<(), AuthError>> {
        let storage = self.storage.clone();
        let key = self.storage_key.clone();
        Box::pin(async move {
            let result = match &value {
                Some(json) => storage.set_item(&key, json).await,
                None => storage.remove_item(&key).await,
            };
            if let Err(err) = &result {
                tracing::warn!(error = %err, key = %key, "failed to persist auth session");
            }
            result
        })
    }

    fn remove_code_verifier(&self) -> IoFuture<()> {
        let storage = self.storage.clone();
        let key = self.code_verifier_key();
        let flows_key = self.code_verifier_flows_key();
        Box::pin(async move {
            if let Err(err) = storage.remove_item(&key).await {
                tracing::warn!(error = %err, "failed to remove PKCE code verifier from storage");
            }
            let _ = storage.remove_item(&flows_key).await;
        })
    }

    fn sync_token_sink(&self, token: Option<String>) {
        if let Some(sink) = &self.token_sink {
            sink.replace(token);
        }
    }

    fn emit(&self, change: Change) {
        match change {
            Change::Session(change) => {
                #[cfg(target_arch = "wasm32")]
                if let Some(cross_tab) = &self.cross_tab {
                    cross_tab.post(&change);
                }
                let _ = self.event_tx.send(*change);
            }
            // State another tab wrote: the subscribers are told, the other
            // tabs already have it.
            Change::Adopted(change) => {
                let _ = self.event_tx.send(*change);
            }
            // A session machine never produces these (`ManagedOAuthGrant`
            // has its own `TokenIo`).
            Change::GrantRefreshed(_) | Change::GrantRevoked(_) => {
                tracing::debug!("grant change on a session client; dropped");
            }
        }
    }
}

impl Drop for AuthClientInner {
    fn drop(&mut self) {
        // The driver task only holds a Weak reference, so it cannot keep
        // the client alive; abort it so it does not linger until its next
        // tick. Nothing can observe a refresh result any more.
        self.tokens.abort();
    }
}

impl std::fmt::Debug for AuthClientInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthClientInner")
            .field("base_url", &self.base_url)
            .field("api_key", &"***")
            .field("storage_key", &self.storage_key)
            .field("flow_type", &self.flow_type)
            .finish()
    }
}

/// Controls whether and how [`AuthClient`] detects incoming auth redirect URLs
/// (OAuth callbacks, magic links, email-change confirmations).
#[derive(Clone, Default)]
pub enum DetectSessionInUrl {
    /// Do not automatically detect auth parameters in browser URLs.
    Disabled,
    /// Automatically detect auth redirect URLs using the default rules.
    #[default]
    Enabled,
    /// Only treat a URL as an auth redirect when the predicate returns `true`
    /// (useful when an application handles callbacks from multiple OAuth
    /// providers).
    Predicate(Arc<dyn Fn(&str) -> bool + Send + Sync>),
}

impl std::fmt::Debug for DetectSessionInUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Disabled => f.write_str("Disabled"),
            Self::Enabled => f.write_str("Enabled"),
            Self::Predicate(_) => f.write_str("Predicate(<fn>)"),
        }
    }
}

/// Outcome of [`AuthClient::handle_redirect_url`].
#[derive(Debug, Clone)]
pub enum RedirectUrlOutcome {
    /// The URL did not match any auth redirect flow (or was rejected by a
    /// configured [`DetectSessionInUrl::Predicate`]).
    NotAuthRedirect,
    /// A session was established and stored from the redirect (PKCE code
    /// exchange or accepted implicit tokens).
    Session(Box<Session>),
    /// The server accepted the first link of an email-change confirmation and
    /// is waiting for the second. No session was changed and no event emitted.
    EmailChangePending {
        /// Confirmation status message from the redirect `message` parameter.
        message: String,
    },
}

/// Options for [`AuthClient::with_options`].
///
/// Mirrors the `auth` options of `supabase-js` `createClient`: `storage`,
/// `storageKey`, `flowType`, `detectSessionInUrl`.
#[non_exhaustive]
#[derive(Clone, Default)]
pub struct AuthClientOptions {
    /// Where the session is persisted. Default: an in-memory [`MemoryStore`].
    pub storage: Option<Arc<dyn SessionStore>>,
    /// Key the session is stored under. Default: `sb-<project-ref>-auth-token`,
    /// the project ref being the first label of the URL's host (so
    /// `sb-localhost-auth-token` for a local stack). The PKCE verifier is
    /// stored under `<storage_key>-code-verifier`.
    pub storage_key: Option<String>,
    /// `Implicit` (default) or `Pkce`; see [`FlowType`].
    pub flow_type: FlowType,
    /// Slot that mirrors the session's access token, see
    /// [`AuthClient::with_token_sink`].
    pub token_sink: Option<AccessToken>,
    /// Cross-tab mode, see [`AuthClientOptions::cross_tab`]. `None` (the
    /// default) follows the store: on when
    /// [`SessionStore::is_shared`] says other clients write it (the
    /// browser's `LocalStorageStore`, a `FileStore`), off otherwise.
    pub cross_tab: Option<bool>,
    /// Controls whether and how incoming OAuth/magic-link redirect URLs are
    /// detected (boolean or custom URL predicate). Defaults to
    /// [`DetectSessionInUrl::Enabled`].
    pub detect_session_in_url: DetectSessionInUrl,
    /// Whether [`AuthClient::handle_redirect_url`] accepts implicit tokens
    /// (`access_token` / `refresh_token`) directly in a redirect URL.
    ///
    /// Defaults to `false` to protect against login CSRF; enable only when
    /// accepting implicit links (e.g. admin-generated invite/recovery links).
    pub allow_implicit_redirect_tokens: bool,
    /// The unit tests' override of [`REFRESH_REQUEST_TIMEOUT`].
    pub(crate) refresh_timeout: Option<std::time::Duration>,
}

impl AuthClientOptions {
    /// Default options.
    pub fn new() -> Self {
        Self::default()
    }

    /// Persist the session in `store`.
    pub fn storage(mut self, store: impl SessionStore) -> Self {
        self.storage = Some(Arc::new(store));
        self
    }

    /// Turn cross-tab mode on or off, instead of following the store
    /// ([`SessionStore::is_shared`]: on for `LocalStorageStore` in a
    /// browser and for `FileStore`, off for `MemoryStore`).
    ///
    /// Cross-tab mode is how `supabase-js` (lockless since auth-js 2.107)
    /// keeps several clients of one storage consistent without a lock:
    ///
    /// - **Commit guard.** A refresh result is committed only if storage
    ///   still holds the refresh token the request spent; a terminal
    ///   rejection (`refresh_token_already_used`, ...) clears the session
    ///   only if storage still holds the rejected chain. Otherwise the
    ///   result is discarded and the session in storage is adopted
    ///   (`SignedIn` / `SignedOut` to this client's subscribers), so a
    ///   client that fell behind another one's rotation never deletes the
    ///   session that client stored.
    /// - **Browser (wasm32).** Session events are posted to the other tabs
    ///   on a `BroadcastChannel` named after the storage key (the same
    ///   channel and message shape as `supabase-js`), received events are
    ///   adopted and reported to the subscribers, and `visibilitychange`
    ///   pauses auto-refresh in a hidden tab and makes a tab that becomes
    ///   visible re-read storage (and refresh if due). Without
    ///   `BroadcastChannel` or a document this part is skipped with a
    ///   warning; the commit guard still applies.
    ///
    /// Every commit then costs one extra storage read. No Web Locks are
    /// used, as in auth-js. On native targets there is no broadcast: the
    /// guard and [`AuthClient::reload_session`] are the sync.
    pub fn cross_tab(mut self, on: bool) -> Self {
        self.cross_tab = Some(on);
        self
    }

    /// Store the session under `key` instead of the default.
    pub fn storage_key(mut self, key: impl Into<String>) -> Self {
        self.storage_key = Some(key.into());
        self
    }

    /// Use `flow_type` for the redirect-based flows.
    pub fn flow_type(mut self, flow_type: FlowType) -> Self {
        self.flow_type = flow_type;
        self
    }

    /// Mirror the session's access token into `token`.
    pub fn token_sink(mut self, token: AccessToken) -> Self {
        self.token_sink = Some(token);
        self
    }

    /// Enable or disable automatic redirect URL detection on browser
    /// initialization (`initialize()`).
    pub fn detect_session_in_url(mut self, enabled: bool) -> Self {
        self.detect_session_in_url = if enabled {
            DetectSessionInUrl::Enabled
        } else {
            DetectSessionInUrl::Disabled
        };
        self
    }

    /// Supply a custom predicate `(url: &str) -> bool` that decides whether a
    /// given URL should be handled as a Supabase Auth redirect.
    pub fn detect_session_in_url_predicate<F>(mut self, predicate: F) -> Self
    where
        F: Fn(&str) -> bool + Send + Sync + 'static,
    {
        self.detect_session_in_url = DetectSessionInUrl::Predicate(Arc::new(predicate));
        self
    }

    /// Allow [`AuthClient::handle_redirect_url`] (and browser redirect
    /// detection) to accept implicit tokens (`access_token` + `refresh_token`)
    /// in the URL. Off by default for CSRF safety.
    pub fn allow_implicit_redirect_tokens(mut self, allow: bool) -> Self {
        self.allow_implicit_redirect_tokens = allow;
        self
    }
}

impl std::fmt::Debug for AuthClientOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthClientOptions")
            .field(
                "storage",
                &self.storage.as_ref().map(|_| "<custom SessionStore>"),
            )
            .field("storage_key", &self.storage_key)
            .field("flow_type", &self.flow_type)
            .field("token_sink", &self.token_sink)
            .field("cross_tab", &self.cross_tab)
            .field("detect_session_in_url", &self.detect_session_in_url)
            .field(
                "allow_implicit_redirect_tokens",
                &self.allow_implicit_redirect_tokens,
            )
            .finish()
    }
}

/// HTTP client for Supabase GoTrue auth API.
///
/// Communicates with GoTrue REST endpoints at `/auth/v1/...`.
/// Provides built-in session state management (persisted through a
/// [`SessionStore`]), event broadcasting, and optional automatic token
/// refresh.
///
/// # Example
/// ```ignore
/// use supabase_client_auth::AuthClient;
///
/// let auth = AuthClient::new("https://your-project.supabase.co", "your-anon-key")?;
/// let session = auth.sign_in_with_password_email("user@example.com", "password").await?;
///
/// // Session is automatically stored — retrieve it later (refreshed if it
/// // is about to expire):
/// let stored = auth.get_session().await?;
///
/// // Subscribe to auth state changes:
/// let mut sub = auth.on_auth_state_change();
/// ```
#[derive(Debug, Clone)]
pub struct AuthClient {
    pub(crate) inner: Arc<AuthClientInner>,
}

impl AuthClient {
    /// Create a new auth client with default options (in-memory session
    /// store, implicit flow).
    ///
    /// `supabase_url` is the project URL (e.g., `https://your-project.supabase.co`).
    /// `api_key` is the Supabase anon / publishable key, sent as the `apikey` header.
    pub fn new(supabase_url: &str, api_key: &str) -> Result<Self, AuthError> {
        Self::build(supabase_url, api_key, AuthClientOptions::default())
    }

    /// Create an auth client with explicit [`AuthClientOptions`] (session
    /// store, storage key, flow type, token sink).
    pub fn with_options(
        supabase_url: &str,
        api_key: &str,
        options: AuthClientOptions,
    ) -> Result<Self, AuthError> {
        Self::build(supabase_url, api_key, options)
    }

    /// Create an auth client that mirrors its session's access token into
    /// `token` (set on sign-in and refresh, cleared on sign-out).
    ///
    /// `SupabaseClient::auth()` uses this with the client's shared token slot,
    /// so the query, storage, functions, GraphQL and realtime clients created
    /// from the same `SupabaseClient` send the signed-in user's JWT. Unlike
    /// `SupabaseClient::auth()`, every call creates an independent client.
    pub fn with_token_sink(
        supabase_url: &str,
        api_key: &str,
        token: AccessToken,
    ) -> Result<Self, AuthError> {
        Self::build(
            supabase_url,
            api_key,
            AuthClientOptions::new().token_sink(token),
        )
    }

    fn build(
        supabase_url: &str,
        api_key: &str,
        options: AuthClientOptions,
    ) -> Result<Self, AuthError> {
        Self::build_on(supabase_url, api_key, options, None)
    }

    /// Create an auth client that sends its requests through `http`, the
    /// configured transport of a `SupabaseClient` (connection pool, global
    /// headers, timeout). `SupabaseClient::auth()` uses this; the standalone
    /// constructors build their own transport.
    pub fn with_http_client(
        supabase_url: &str,
        api_key: &str,
        options: AuthClientOptions,
        http: HttpClient,
    ) -> Result<Self, AuthError> {
        Self::build_on(supabase_url, api_key, options, Some(http))
    }

    fn build_on(
        supabase_url: &str,
        api_key: &str,
        options: AuthClientOptions,
        http: Option<HttpClient>,
    ) -> Result<Self, AuthError> {
        let parsed_input = Url::parse(supabase_url)?;
        if parsed_input.cannot_be_a_base() {
            return Err(AuthError::InvalidConfig(format!(
                "supabase_url cannot be used as a base URL: {}",
                supabase_url
            )));
        }
        if !matches!(parsed_input.scheme(), "http" | "https") {
            return Err(AuthError::InvalidConfig(format!(
                "supabase_url must use http or https: {}",
                supabase_url
            )));
        }
        if parsed_input.query().is_some() || parsed_input.fragment().is_some() {
            return Err(AuthError::InvalidConfig(
                "supabase_url must not contain a query string or fragment".to_string(),
            ));
        }
        let base = supabase_url.trim_end_matches('/');
        let base_url = Url::parse(&format!("{}/auth/v1", base))?;
        supabase_client_core::keys::warn_if_privileged_on_wasm(api_key, "auth");

        let mut default_headers = HeaderMap::new();
        default_headers.insert(
            "apikey",
            sensitive_header(api_key)
                .map_err(|e| AuthError::InvalidConfig(format!("Invalid API key header: {}", e)))?,
        );
        default_headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));

        // Standalone: the crate family's defaults (same-origin redirects only,
        // so the `apikey` header is never sent to another origin, and a
        // connect timeout on native targets). Shared: the SupabaseClient's
        // transport with these headers layered over its global ones.
        let http = match http {
            Some(shared) => shared.with_default_headers(default_headers),
            None => HttpClient::standalone(default_headers).map_err(AuthError::Http)?,
        };

        let (event_tx, _) = broadcast::channel(EVENT_CHANNEL_CAPACITY);
        let storage_key = options
            .storage_key
            .unwrap_or_else(|| default_storage_key(&base_url));
        if storage_key.is_empty() {
            return Err(AuthError::InvalidConfig(
                "storage_key must not be empty".to_string(),
            ));
        }

        let storage: Arc<dyn SessionStore> = options
            .storage
            .unwrap_or_else(|| Arc::new(MemoryStore::new()));
        // Cross-tab mode follows the store unless the options say.
        let cross_tab_mode = options.cross_tab.unwrap_or_else(|| storage.is_shared());
        // A tab created in the background starts with auto-refresh paused
        // (auth-js samples the visibility state in `initialize()`).
        #[cfg(target_arch = "wasm32")]
        let hidden = cross_tab_mode && crate::cross_tab::document_hidden();
        #[cfg(not(target_arch = "wasm32"))]
        let hidden = false;
        let machine = MachineConfig::user_session()
            .cross_tab(cross_tab_mode)
            .hidden(hidden);

        // wasm32 is single-threaded and some fields are deliberately not Send/Sync
        // there (the `SessionStore` and the driver task handle);
        // on native targets the inner struct is Send + Sync.
        #[cfg_attr(target_arch = "wasm32", allow(clippy::arc_with_non_send_sync))]
        // The browser side of cross-tab mode calls back into the client:
        // it holds a weak handle, so the client is built around it.
        let inner = Arc::new_cyclic(|weak: &std::sync::Weak<AuthClientInner>| {
            #[cfg(not(target_arch = "wasm32"))]
            let _ = weak;
            AuthClientInner {
                http,
                base_url,
                api_key: api_key.to_string(),
                event_tx,
                tokens: TokenDriver::new(&machine),
                token_sink: options.token_sink,
                storage,
                #[cfg(target_arch = "wasm32")]
                cross_tab: cross_tab_mode
                    .then(|| crate::cross_tab::CrossTab::setup(weak.clone(), &storage_key))
                    .flatten(),
                storage_key,
                flow_type: options.flow_type,
                detect_session_in_url: options.detect_session_in_url,
                allow_implicit_redirect_tokens: options.allow_implicit_redirect_tokens,
                refresh_timeout: options.refresh_timeout.unwrap_or(REFRESH_REQUEST_TIMEOUT),
                cross_tab_mode,
                oauth_spent: Arc::new(OAuthSpentGuard::default()),
                #[cfg(feature = "jwt-verify")]
                jwks: std::sync::Mutex::new(JwksState::default()),
                #[cfg(feature = "jwt-verify")]
                jwks_fetch: tokio::sync::Mutex::new(()),
            }
        });
        Ok(Self { inner })
    }

    /// The shared auth client of `client`, creating it on first use.
    ///
    /// Used by `SupabaseClient::auth()`: the client is stored in the
    /// `SupabaseClient`'s [`Extensions`](supabase_client_core::Extensions),
    /// so every call on that client or any clone returns a handle to the
    /// same auth client (one session, one refresh lock, one auto-refresh
    /// loop writing the token slot) for as long as the `SupabaseClient`
    /// lives. The first call decides the options: `options` here, else the
    /// options stored by `ClientBuilder::auth_options`, else the defaults.
    /// Later calls ignore `options` (with a warning when they are given).
    pub(crate) fn shared_for_client(
        client: &SupabaseClient,
        options: Option<AuthClientOptions>,
    ) -> Result<Self, AuthError> {
        if client.has_third_party_auth() {
            return Err(AuthError::InvalidConfig(
                "Supabase Auth is disabled when a third-party access_token_provider is configured"
                    .to_string(),
            ));
        }
        let extensions = client.extensions();
        if let Some(existing) = extensions.get::<AuthClient>() {
            if options.is_some() {
                tracing::warn!(
                    "auth_with_options: the auth client for this SupabaseClient already \
                     exists; the options are ignored"
                );
            }
            return Ok((*existing).clone());
        }
        // Resolved before the insert: the initializer runs under the map's
        // write lock, so it must not read the map itself.
        let options = options
            .or_else(|| extensions.get::<PendingAuthOptions>().map(|o| o.0.clone()))
            .unwrap_or_default()
            .token_sink(client.access_token_handle());
        let shared = extensions.get_or_try_insert_with::<AuthClient, AuthError>(|| {
            Self::with_http_client(
                client.supabase_url(),
                client.api_key(),
                options,
                client.http().clone(),
            )
        })?;
        Ok((*shared).clone())
    }

    /// Whether two handles refer to the same client (same session state).
    pub fn ptr_eq(&self, other: &AuthClient) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    /// Get the base URL for the auth API.
    pub fn base_url(&self) -> &Url {
        &self.inner.base_url
    }

    /// The key the session is persisted under in the [`SessionStore`].
    pub fn storage_key(&self) -> &str {
        &self.inner.storage_key
    }

    /// The flow type used by the redirect-based sign-in methods.
    pub fn flow_type(&self) -> FlowType {
        self.inner.flow_type
    }

    /// The session store.
    pub fn storage(&self) -> &Arc<dyn SessionStore> {
        &self.inner.storage
    }

    /// Whether cross-tab mode is on (see [`AuthClientOptions::cross_tab`]).
    pub fn cross_tab(&self) -> bool {
        self.inner.cross_tab_mode
    }

    // ─── Session State Management ─────────────────────────────

    /// Load the session from the [`SessionStore`], refreshing it if it has
    /// expired or is about to.
    ///
    /// Runs at most once per client (later calls just return the current
    /// session); `get_session()` and the first `next()` of a subscription
    /// call it for you, so you only need it to control *when* the storage
    /// read and possible refresh happen. A session set before this call
    /// (sign-in, `set_session`) takes precedence over the stored one.
    ///
    /// Mirrors `supabase.auth.initialize()`. A storage read error is
    /// returned and the load is retried on the next call; a transient refresh
    /// error is logged and the (expired) stored session is kept so a later
    /// `get_session()` can retry.
    pub async fn initialize(&self) -> Result<Option<Session>, AuthError> {
        #[cfg(target_arch = "wasm32")]
        if !matches!(
            self.inner.detect_session_in_url,
            DetectSessionInUrl::Disabled
        ) {
            if let Some(href) = browser_location_href() {
                match self.handle_redirect_url(&href).await? {
                    RedirectUrlOutcome::Session(session) => {
                        strip_browser_redirect_params(&href);
                        return Ok(Some(*session));
                    }
                    RedirectUrlOutcome::EmailChangePending { .. } => {
                        strip_browser_redirect_params(&href);
                    }
                    RedirectUrlOutcome::NotAuthRedirect => {}
                }
            }
        }
        self.current(|op| Command::Initialize { op }).await
    }

    /// Inspect an OAuth / magic-link / email-change redirect URL and apply the
    /// matching flow (PKCE code exchange, implicit tokens when enabled, email
    /// change confirmation, or error extraction).
    ///
    /// Reads both the query string and fragment as a single parameter map; when
    /// a key appears in both, the fragment value wins. If a
    /// [`DetectSessionInUrl::Predicate`] is configured and returns `false` for
    /// `url`, returns [`RedirectUrlOutcome::NotAuthRedirect`] without making
    /// any network request.
    #[tracing::instrument(name = "auth.handle_redirect_url", skip_all)]
    pub async fn handle_redirect_url(&self, url: &str) -> Result<RedirectUrlOutcome, AuthError> {
        if let DetectSessionInUrl::Predicate(pred) = &self.inner.detect_session_in_url {
            if !pred(url) {
                return Ok(RedirectUrlOutcome::NotAuthRedirect);
            }
        }

        let parsed = Url::parse(url)?;
        let (query, frag) = extract_redirect_param_maps(&parsed);

        // Fragment takes strict precedence over query (rows 1-3).
        if let Some(err) = redirect_error_from_map(&frag) {
            return Err(err);
        }
        if let Some(access_token) = frag.get("access_token").filter(|t| !t.is_empty()) {
            return self
                .handle_implicit_redirect_tokens(&frag, access_token)
                .await;
        }
        if let Some(message) = frag.get("message") {
            return Ok(RedirectUrlOutcome::EmailChangePending {
                message: message.clone(),
            });
        }

        // Query parameters (rows 4-6).
        if let Some(err) = redirect_error_from_map(&query) {
            return Err(err);
        }
        if let Some(code) = query
            .get("code")
            .or_else(|| frag.get("code"))
            .filter(|c| !c.is_empty())
        {
            let session = self.exchange_code_for_session(code, None).await?;
            return Ok(RedirectUrlOutcome::Session(Box::new(session)));
        }
        if let Some(message) = query.get("message") {
            return Ok(RedirectUrlOutcome::EmailChangePending {
                message: message.clone(),
            });
        }
        if let Some(access_token) = query.get("access_token").filter(|t| !t.is_empty()) {
            return self
                .handle_implicit_redirect_tokens(&query, access_token)
                .await;
        }

        // Bare `sb` marker without any result.
        if frag.contains_key("sb") || query.contains_key("sb") {
            return Err(AuthError::InvalidConfig(
                "Auth redirect URL contains 'sb' marker without a result".to_string(),
            ));
        }

        // Not an auth redirect.
        Ok(RedirectUrlOutcome::NotAuthRedirect)
    }

    async fn handle_implicit_redirect_tokens(
        &self,
        params: &std::collections::HashMap<String, String>,
        access_token: &str,
    ) -> Result<RedirectUrlOutcome, AuthError> {
        if !self.inner.allow_implicit_redirect_tokens {
            return Err(AuthError::InvalidConfig(
                "Implicit redirect tokens are disabled; enable \
                 AuthClientOptions::allow_implicit_redirect_tokens(true) to accept them"
                    .to_string(),
            ));
        }
        let refresh_token = params
            .get("refresh_token")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                AuthError::InvalidConfig(
                    "Incomplete redirect tokens: missing refresh_token".to_string(),
                )
            })?;
        let token_type = params
            .get("token_type")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                AuthError::InvalidConfig(
                    "Incomplete redirect tokens: missing token_type".to_string(),
                )
            })?;
        let expires_in = params
            .get("expires_in")
            .and_then(|s| s.parse::<i64>().ok())
            .ok_or_else(|| {
                AuthError::InvalidConfig(
                    "Incomplete redirect tokens: missing or invalid expires_in".to_string(),
                )
            })?;
        let expires_at = params
            .get("expires_at")
            .and_then(|s| s.parse::<i64>().ok())
            .or_else(|| Some(supabase_client_core::platform::now_unix_secs() + expires_in));

        let user = self.get_user(access_token).await?;
        let session = Session {
            access_token: access_token.to_owned(),
            refresh_token: refresh_token.clone(),
            expires_in,
            expires_at,
            token_type: token_type.clone(),
            user,
        };
        let event = if params.get("type").map(String::as_str) == Some("recovery") {
            AuthChangeEvent::PasswordRecovery
        } else {
            AuthChangeEvent::SignedIn
        };
        self.store_session(&session, event).await;
        Ok(RedirectUrlOutcome::Session(Box::new(session)))
    }

    /// Read the session from the [`SessionStore`] again and adopt what
    /// another client of the same store (a browser tab, another process)
    /// wrote there, then refresh it if it has expired or is about to;
    /// returns the current session.
    ///
    /// Unlike [`initialize`](Self::initialize), which reads storage once,
    /// this reads it every time. A stored session that differs from the
    /// one held is adopted without being written back and reported to the
    /// subscribers as `SignedIn` (or `SignedOut` if storage was cleared); a
    /// matching one changes nothing. Before the first load it *is* the
    /// first load. In cross-tab mode on the web this happens by itself when
    /// the tab becomes visible, as `supabase-js` does.
    pub async fn reload_session(&self) -> Result<Option<Session>, AuthError> {
        self.current(|op| Command::Reload { op }).await
    }

    /// The stored session as is (after `initialize()`), without refreshing.
    pub(crate) async fn stored_session(&self) -> Option<Session> {
        self.current(|op| Command::Stored { op })
            .await
            .unwrap_or_default()
    }

    /// What a new subscription's first `next()` reports as `InitialSession`:
    /// the current session, refreshed if it is about to expire, or the
    /// stored one if that refresh fails. Never fails.
    pub(crate) async fn initial_session(&self) -> Option<Session> {
        self.current(|op| Command::InitialSession { op })
            .await
            .unwrap_or_default()
    }

    /// Get the current session, refreshing it first if it has expired or
    /// expires within the refresh margin (90 s by default, or the
    /// [`AutoRefreshConfig::refresh_margin`] in use).
    ///
    /// Mirrors `supabase.auth.getSession()`. Returns `Ok(None)` when nobody is
    /// signed in. If the refresh fails but the stored token has not actually
    /// expired yet, the stored session is returned; otherwise the error is.
    /// A refresh token GoTrue rejects clears the session (`SignedOut`).
    pub async fn get_session(&self) -> Result<Option<Session>, AuthError> {
        self.current(|op| Command::GetSession { op }).await
    }

    /// Run a command that completes with `OpOk::Current` and return the
    /// session it reports.
    async fn current(
        &self,
        make: impl FnOnce(crate::token_machine::OpId) -> Command,
    ) -> Result<Option<Session>, AuthError> {
        match token_driver::request(&self.inner, make).await? {
            OpOk::Current(set) => Ok(set.as_ref().and_then(TokenSet::to_session)),
            other => Err(unexpected_completion(&other)),
        }
    }

    /// Run a command that completes with `OpOk::Tokens` and return the
    /// session it produced.
    async fn tokens(
        &self,
        make: impl FnOnce(crate::token_machine::OpId) -> Command,
    ) -> Result<Session, AuthError> {
        match token_driver::request(&self.inner, make).await? {
            OpOk::Tokens(set) => set.to_session().ok_or_else(|| unexpected_completion(&set)),
            other => Err(unexpected_completion(&other)),
        }
    }

    /// Set the session from an access token and refresh token, validating
    /// them first, then emit `SignedIn`.
    ///
    /// Mirrors `supabase.auth.setSession({ access_token, refresh_token })`:
    /// if the access token has not expired its user is fetched from GoTrue
    /// (`GET /user`) and the session is built from it; if it has expired (or
    /// carries no `exp`) the refresh token is used to get a new session,
    /// which emits `TokenRefreshed` instead. That refresh follows the rules
    /// of [`refresh_session`](Self::refresh_session): a refresh token this
    /// client already rotated away from is not sent again; the current
    /// session is returned and no event is emitted.
    pub async fn set_session(
        &self,
        access_token: &str,
        refresh_token: &str,
    ) -> Result<Session, AuthError> {
        if access_token.is_empty() || refresh_token.is_empty() {
            return Err(AuthError::InvalidInput(
                "set_session needs both an access token and a refresh token".to_string(),
            ));
        }
        let claims = jwt::decode_claims_unverified(access_token)?;
        let now = now_secs();
        match claims.get("exp").and_then(JsonValue::as_i64) {
            Some(exp) if exp > now => {
                let user = self.get_user(access_token).await?;
                let session = Session {
                    access_token: access_token.to_string(),
                    refresh_token: refresh_token.to_string(),
                    expires_in: exp.saturating_sub(now),
                    expires_at: Some(exp),
                    token_type: "bearer".to_string(),
                    user,
                };
                self.store_session(&session, AuthChangeEvent::SignedIn)
                    .await;
                Ok(session)
            }
            _ => self.refresh_session(refresh_token).await,
        }
    }

    /// Set/replace the stored session as given, without validating it, and
    /// emit `SignedIn`.
    ///
    /// Use this to restore a session you obtained elsewhere; prefer
    /// [`set_session`](Self::set_session), which checks the tokens with
    /// GoTrue, or a [`SessionStore`], which restores sessions for you. If
    /// `expires_at` is missing it is filled in from `expires_in`.
    pub async fn set_session_unchecked(&self, session: Session) {
        self.store_session(&session, AuthChangeEvent::SignedIn)
            .await;
    }

    /// Clear the stored session and emit `SignedOut`.
    ///
    /// This is a local operation — it does NOT call GoTrue `/logout`.
    /// Use [`sign_out_current()`](AuthClient::sign_out_current) to also invalidate server-side.
    pub async fn clear_session(&self) {
        let _ = token_driver::request(&self.inner, |op| Command::Clear {
            op,
            reason: ClearReason::Explicit,
        })
        .await;
    }

    // ─── Event Subscription ───────────────────────────────────

    /// Subscribe to auth state change events.
    ///
    /// Returns an [`AuthSubscription`] that receives events via [`next()`](AuthSubscription::next).
    /// The first event is always `InitialSession` with the current session
    /// (see [`AuthSubscription`]). Multiple subscriptions can be active
    /// simultaneously.
    pub fn on_auth_state_change(&self) -> AuthSubscription {
        AuthSubscription {
            rx: self.inner.event_tx.subscribe(),
            initial: Some(Arc::downgrade(&self.inner)),
        }
    }

    // ─── Auto-Refresh ─────────────────────────────────────────

    /// Start automatic token refresh with default configuration.
    ///
    /// Spawns a background task that checks the stored session periodically
    /// and refreshes it before expiry.
    pub fn start_auto_refresh(&self) {
        self.start_auto_refresh_with(AutoRefreshConfig::default());
    }

    /// Start automatic token refresh with custom configuration.
    ///
    /// The task holds only a weak reference to the client and is aborted when
    /// the last clone of the client is dropped. Signing out stops the task;
    /// the next sign-in (or `set_session`) starts it again with the same
    /// configuration until [`stop_auto_refresh`](Self::stop_auto_refresh) is called.
    /// Calling this while a task is running replaces it; a refresh that task
    /// has in flight is allowed to finish.
    ///
    /// On native targets the client's driver task is spawned on the Tokio
    /// runtime of the first operation, so this should be called from within
    /// one. Outside a runtime it does not panic: the loop is armed and starts
    /// running with the client's first operation made inside a runtime (a
    /// warning is logged).
    pub fn start_auto_refresh_with(&self, config: AutoRefreshConfig) {
        token_driver::step_detached(&self.inner, |op| Command::StartAutoRefresh { op, config });
    }

    /// Stop automatic token refresh.
    ///
    /// A refresh that is in flight is allowed to finish; no new one starts.
    /// Same runtime note as [`start_auto_refresh_with`](Self::start_auto_refresh_with).
    pub fn stop_auto_refresh(&self) {
        token_driver::step_detached(&self.inner, |op| Command::StopAutoRefresh { op });
    }

    /// Whether the auto-refresh task is currently running.
    pub fn is_auto_refresh_running(&self) -> bool {
        self.inner
            .tokens
            .with_machine(|m| m.is_auto_refresh_running())
    }

    // ─── Session-Aware Convenience Methods ────────────────────

    /// Get the user from the stored session (calls GoTrue `/user`).
    ///
    /// The session is refreshed first if it is about to expire (see
    /// [`get_session`](Self::get_session)).
    ///
    /// Returns `AuthError::NoSession` if no session is stored.
    pub async fn get_session_user(&self) -> Result<User, AuthError> {
        match self.get_session().await? {
            Some(s) => self.get_user(&s.access_token).await,
            None => Err(AuthError::NoSession),
        }
    }

    /// Refresh the stored session using its refresh_token.
    ///
    /// Shares the single-flight refresh path with the auto-refresh task:
    /// concurrent callers wait for one refresh and get its result instead of
    /// spending the same refresh token twice. If the session is signed out or replaced
    /// while the request is in flight, the refreshed session is discarded.
    ///
    /// Returns `AuthError::NoSession` if no session is stored.
    pub async fn refresh_current_session(&self) -> Result<Session, AuthError> {
        self.tokens(|op| Command::RefreshCurrent { op }).await
    }

    /// Sign out using the stored session's access_token, then clear session.
    ///
    /// Returns `AuthError::NoSession` if no session is stored.
    pub async fn sign_out_current(&self) -> Result<(), AuthError> {
        self.sign_out_current_with_scope(SignOutScope::Global).await
    }

    /// Sign out with scope using the stored session's access_token.
    ///
    /// Returns `AuthError::NoSession` if no session is stored.
    pub async fn sign_out_current_with_scope(&self, scope: SignOutScope) -> Result<(), AuthError> {
        match self.stored_session().await {
            Some(s) => self.sign_out_with_scope(&s.access_token, scope).await,
            None => Err(AuthError::NoSession),
        }
    }

    // ─── Sign Up ───────────────────────────────────────────────

    /// Sign up a new user with email or phone and password.
    ///
    /// Mirrors `supabase.auth.signUp(params)`. Supports user metadata,
    /// `email_redirect_to` (sent as the `redirect_to` query parameter),
    /// captcha and the phone channel; in the PKCE flow the confirmation
    /// link completes through [`exchange_code_for_session`](Self::exchange_code_for_session).
    /// If the response includes a session, it is stored and `SignedIn` is emitted.
    #[tracing::instrument(name = "auth.sign_up", skip_all)]
    pub async fn sign_up(&self, params: SignUpParams) -> Result<AuthResponse, AuthError> {
        if params.email.is_none() == params.phone.is_none() {
            return Err(AuthError::InvalidInput(
                "sign_up needs exactly one of email or phone".to_string(),
            ));
        }
        let mut body = json!({ "password": params.password });
        if let Some(email) = &params.email {
            body["email"] = json!(email);
        }
        if let Some(phone) = &params.phone {
            body["phone"] = json!(phone);
            body["channel"] = json!(params.channel.unwrap_or(OtpChannel::Sms));
        }
        if let Some(data) = params.data {
            body["data"] = data;
        }
        add_captcha(&mut body, params.captcha_token.as_deref());

        let mut url = self.fixed_url(&["signup"]);
        let mut pkce = None;
        if params.email.is_some() {
            if let Some(redirect) = &params.email_redirect_to {
                url.query_pairs_mut().append_pair("redirect_to", redirect);
            }
            pkce = self.add_pkce_to_body(&mut body, false).await?;
        }
        let result = async {
            let resp = self.inner.http.post(url).json(&body).send().await?;
            self.handle_auth_response(resp).await
        }
        .await;
        let auth_resp = self.finish_pkce_request(pkce, result).await?;
        if let Some(session) = &auth_resp.session {
            self.store_session(session, AuthChangeEvent::SignedIn).await;
        }
        Ok(auth_resp)
    }

    /// Sign up a new user with email and password.
    ///
    /// Mirrors `supabase.auth.signUp({ email, password })`.
    /// If the response includes a session, it is stored and `SignedIn` is emitted.
    pub async fn sign_up_with_email(
        &self,
        email: &str,
        password: &str,
    ) -> Result<AuthResponse, AuthError> {
        self.sign_up(SignUpParams::email(email, password)).await
    }

    /// Sign up a new user with email, password, and custom user metadata.
    ///
    /// Mirrors `supabase.auth.signUp({ email, password, options: { data } })`.
    /// If the response includes a session, it is stored and `SignedIn` is emitted.
    pub async fn sign_up_with_email_and_data(
        &self,
        email: &str,
        password: &str,
        data: Option<JsonValue>,
    ) -> Result<AuthResponse, AuthError> {
        let mut params = SignUpParams::email(email, password);
        params.data = data;
        self.sign_up(params).await
    }

    /// Sign up a new user with phone and password.
    ///
    /// Mirrors `supabase.auth.signUp({ phone, password })`.
    /// If the response includes a session, it is stored and `SignedIn` is emitted.
    pub async fn sign_up_with_phone(
        &self,
        phone: &str,
        password: &str,
    ) -> Result<AuthResponse, AuthError> {
        self.sign_up(SignUpParams::phone(phone, password)).await
    }

    // ─── Sign In ───────────────────────────────────────────────

    /// Sign in with email or phone and password, with an optional captcha token.
    ///
    /// Mirrors `supabase.auth.signInWithPassword(params)`.
    /// Stores the session and emits `SignedIn`.
    #[tracing::instrument(name = "auth.sign_in_with_password", skip_all)]
    pub async fn sign_in_with_password(
        &self,
        params: SignInWithPasswordParams,
    ) -> Result<Session, AuthError> {
        if params.email.is_none() == params.phone.is_none() {
            return Err(AuthError::InvalidInput(
                "sign_in_with_password needs exactly one of email or phone".to_string(),
            ));
        }
        let mut body = json!({ "password": params.password });
        if let Some(email) = &params.email {
            body["email"] = json!(email);
        }
        if let Some(phone) = &params.phone {
            body["phone"] = json!(phone);
        }
        add_captcha(&mut body, params.captcha_token.as_deref());

        let url = self.fixed_url_with_query(&["token"], &[("grant_type", "password")]);
        let resp = self.inner.http.post(url).json(&body).send().await?;
        let session = self.handle_session_response(resp).await?;
        self.store_session(&session, AuthChangeEvent::SignedIn)
            .await;
        Ok(session)
    }

    /// Sign in with email and password.
    ///
    /// Mirrors `supabase.auth.signInWithPassword({ email, password })`.
    /// Stores the session and emits `SignedIn`.
    pub async fn sign_in_with_password_email(
        &self,
        email: &str,
        password: &str,
    ) -> Result<Session, AuthError> {
        self.sign_in_with_password(SignInWithPasswordParams::email(email, password))
            .await
    }

    /// Sign in with phone and password.
    ///
    /// Mirrors `supabase.auth.signInWithPassword({ phone, password })`.
    /// Stores the session and emits `SignedIn`.
    pub async fn sign_in_with_password_phone(
        &self,
        phone: &str,
        password: &str,
    ) -> Result<Session, AuthError> {
        self.sign_in_with_password(SignInWithPasswordParams::phone(phone, password))
            .await
    }

    /// Send a magic link / OTP to an email address or phone number.
    ///
    /// Mirrors `supabase.auth.signInWithOtp(params)`. Supports
    /// `email_redirect_to` (sent as the `redirect_to` query parameter),
    /// `should_create_user` (`create_user`), user metadata, captcha and the
    /// phone channel. In the PKCE flow the magic link completes through
    /// [`exchange_code_for_session`](Self::exchange_code_for_session).
    #[tracing::instrument(name = "auth.sign_in_with_otp", skip_all)]
    pub async fn sign_in_with_otp(&self, params: SignInWithOtpParams) -> Result<(), AuthError> {
        if params.email.is_none() == params.phone.is_none() {
            return Err(AuthError::InvalidInput(
                "sign_in_with_otp needs exactly one of email or phone".to_string(),
            ));
        }
        let mut body = json!({});
        if let Some(email) = &params.email {
            body["email"] = json!(email);
        }
        if let Some(phone) = &params.phone {
            body["phone"] = json!(phone);
            body["channel"] = json!(params.channel.unwrap_or(OtpChannel::Sms));
        }
        if let Some(create) = params.should_create_user {
            body["create_user"] = json!(create);
        }
        if let Some(data) = params.data {
            body["data"] = data;
        }
        add_captcha(&mut body, params.captcha_token.as_deref());

        let mut url = self.fixed_url(&["otp"]);
        let mut pkce = None;
        if params.email.is_some() {
            if let Some(redirect) = &params.email_redirect_to {
                url.query_pairs_mut().append_pair("redirect_to", redirect);
            }
            pkce = self.add_pkce_to_body(&mut body, false).await?;
        }
        let result = async {
            let resp = self.inner.http.post(url).json(&body).send().await?;
            self.handle_empty_response(resp).await
        }
        .await;
        self.finish_pkce_request(pkce, result).await
    }

    /// Send a magic link / OTP to an email address.
    ///
    /// Mirrors `supabase.auth.signInWithOtp({ email })`.
    pub async fn sign_in_with_otp_email(&self, email: &str) -> Result<(), AuthError> {
        self.sign_in_with_otp(SignInWithOtpParams::email(email))
            .await
    }

    /// Send an OTP to a phone number.
    ///
    /// Mirrors `supabase.auth.signInWithOtp({ phone, options: { channel } })`.
    pub async fn sign_in_with_otp_phone(
        &self,
        phone: &str,
        channel: OtpChannel,
    ) -> Result<(), AuthError> {
        self.sign_in_with_otp(SignInWithOtpParams::phone(phone).channel(channel))
            .await
    }

    /// Verify an OTP token.
    ///
    /// Mirrors `supabase.auth.verifyOtp(params)`.
    /// Stores the session and emits `SignedIn`, or `PasswordRecovery` for
    /// `OtpType::Recovery`.
    pub async fn verify_otp(&self, params: VerifyOtpParams) -> Result<Session, AuthError> {
        self.verify_otp_with_options(params, VerifyOtpOptions::default())
            .await
    }

    /// Verify an OTP token with a redirect and/or a captcha token.
    ///
    /// Mirrors `supabase.auth.verifyOtp({ ...params, options: { redirectTo, captchaToken } })`:
    /// the captcha token goes in the body as
    /// `gotrue_meta_security.captcha_token`, the redirect in the
    /// `redirect_to` query parameter.
    /// Stores the session and emits `SignedIn`, or `PasswordRecovery` for
    /// `OtpType::Recovery`.
    #[tracing::instrument(name = "auth.verify_otp", skip_all)]
    pub async fn verify_otp_with_options(
        &self,
        params: VerifyOtpParams,
        options: VerifyOtpOptions,
    ) -> Result<Session, AuthError> {
        let mut url = self.fixed_url(&["verify"]);
        if let Some(redirect) = &options.redirect_to {
            url.query_pairs_mut().append_pair("redirect_to", redirect);
        }
        let event = if params.otp_type == OtpType::Recovery {
            AuthChangeEvent::PasswordRecovery
        } else {
            AuthChangeEvent::SignedIn
        };
        let mut body = serde_json::to_value(&params)?;
        add_captcha(&mut body, options.captcha_token.as_deref());
        let resp = self.inner.http.post(url).json(&body).send().await?;
        let session = self.handle_session_response(resp).await?;
        self.store_session(&session, event).await;
        Ok(session)
    }

    /// Sign in anonymously, creating a new anonymous user.
    ///
    /// Mirrors `supabase.auth.signInAnonymously()`.
    /// Stores the session and emits `SignedIn`.
    pub async fn sign_in_anonymous(&self) -> Result<Session, AuthError> {
        self.sign_in_anonymously_with(SignInAnonymouslyParams::new())
            .await
    }

    /// Sign in anonymously with user metadata and/or a captcha token.
    ///
    /// Mirrors `supabase.auth.signInAnonymously({ options: { data, captchaToken } })`.
    /// Stores the session and emits `SignedIn`.
    #[tracing::instrument(name = "auth.sign_in_anonymously", skip_all)]
    pub async fn sign_in_anonymously_with(
        &self,
        params: SignInAnonymouslyParams,
    ) -> Result<Session, AuthError> {
        let url = self.fixed_url(&["signup"]);
        let mut body = json!({});
        if let Some(data) = params.data {
            body["data"] = data;
        }
        add_captcha(&mut body, params.captcha_token.as_deref());
        let resp = self.inner.http.post(url).json(&body).send().await?;
        let session = self.handle_session_response(resp).await?;
        self.store_session(&session, AuthChangeEvent::SignedIn)
            .await;
        Ok(session)
    }

    // ─── OAuth ─────────────────────────────────────────────────

    /// Build the OAuth sign-in URL for a given provider.
    ///
    /// Returns the URL to redirect the user to. This does not make a network
    /// request. In the PKCE flow it generates a code challenge, stores the
    /// verifier in a bounded concurrent flow slot in the [`SessionStore`] and
    /// adds `code_challenge` / `code_challenge_method` to the URL; the redirect
    /// then carries a `code` for
    /// [`exchange_code_for_session`](Self::exchange_code_for_session).
    ///
    /// Mirrors `supabase.auth.signInWithOAuth({ provider, options })`.
    pub async fn get_oauth_sign_in_url(
        &self,
        provider: OAuthProvider,
        redirect_to: Option<&str>,
        scopes: Option<&str>,
    ) -> Result<String, AuthError> {
        self.get_oauth_sign_in_url_with_flow(provider, redirect_to, scopes)
            .await
            .map(|r| r.url)
    }

    /// Like [`get_oauth_sign_in_url`](Self::get_oauth_sign_in_url), also
    /// returning the generated PKCE `flow_id` (`auth.sign_in.concurrent_pkce_flows`)
    /// so multiple concurrent OAuth flows can be exchanged independently via
    /// [`exchange_code_for_session_with_flow`](Self::exchange_code_for_session_with_flow).
    pub async fn get_oauth_sign_in_url_with_flow(
        &self,
        provider: OAuthProvider,
        redirect_to: Option<&str>,
        scopes: Option<&str>,
    ) -> Result<OAuthFlowUrl, AuthError> {
        let mut url = self.fixed_url(&["authorize"]);
        url.query_pairs_mut()
            .append_pair("provider", &provider.to_string());

        if let Some(redirect) = redirect_to {
            url.query_pairs_mut().append_pair("redirect_to", redirect);
        }
        if let Some(scopes) = scopes {
            url.query_pairs_mut().append_pair("scopes", scopes);
        }
        let flow_id = self.add_pkce_to_url_with_flow(&mut url, false).await?;

        Ok(OAuthFlowUrl {
            url: url.to_string(),
            flow_id,
        })
    }

    /// Exchange an auth code (from the PKCE flow) for a session.
    ///
    /// Mirrors `supabase.auth.exchangeCodeForSession(authCode)`. When
    /// `code_verifier` is `None` the most recently started flow's verifier is
    /// popped from the [`SessionStore`]; in the PKCE flow it is an error
    /// ([`AuthError::PkceVerifierMissing`]) for none to be there.
    /// Stores the session and emits `SignedIn`, or `PasswordRecovery` when
    /// the flow was started by [`reset_password_for_email`](Self::reset_password_for_email).
    #[tracing::instrument(name = "auth.exchange_code_for_session", skip_all)]
    pub async fn exchange_code_for_session(
        &self,
        code: &str,
        code_verifier: Option<&str>,
    ) -> Result<Session, AuthError> {
        self.exchange_code_for_session_with_flow(code, code_verifier, None)
            .await
    }

    /// Like [`exchange_code_for_session`](Self::exchange_code_for_session),
    /// accepting an optional `flow_id` returned by
    /// [`get_oauth_sign_in_url_with_flow`](Self::get_oauth_sign_in_url_with_flow)
    /// to consume that exact concurrent PKCE flow without disturbing sibling
    /// flows in storage.
    #[tracing::instrument(name = "auth.exchange_code_for_session_with_flow", skip_all)]
    pub async fn exchange_code_for_session_with_flow(
        &self,
        code: &str,
        code_verifier: Option<&str>,
        flow_id: Option<&str>,
    ) -> Result<Session, AuthError> {
        let mut recovery = false;
        let verifier = match code_verifier {
            Some(v) => Some(v.to_string()),
            None => match flow_id {
                Some(id) => {
                    let flows_key = self.inner.code_verifier_flows_key();
                    let stored = self.inner.storage.get_item(&flows_key).await?;
                    match stored {
                        Some(raw) => {
                            let mut slots = crate::pkce::PkceSlotStore::parse(&raw);
                            if let Some(entry) = slots.take(Some(id)) {
                                match slots.encode() {
                                    Some(encoded) => {
                                        let _ =
                                            self.inner.storage.set_item(&flows_key, &encoded).await;
                                    }
                                    None => {
                                        let _ = self.inner.storage.remove_item(&flows_key).await;
                                    }
                                }
                                recovery = entry.recovery;
                                Some(entry.verifier).filter(|v| !v.is_empty())
                            } else {
                                None
                            }
                        }
                        None => None,
                    }
                }
                None => {
                    let stored = self
                        .inner
                        .storage
                        .get_item(&self.inner.code_verifier_key())
                        .await?;
                    let extracted = stored.and_then(|stored| {
                        let (verifier, suffix) = match stored.split_once('/') {
                            Some((v, s)) => (v, Some(s)),
                            None => (stored.as_str(), None),
                        };
                        recovery = suffix == Some(PKCE_RECOVERY_SUFFIX);
                        Some(verifier.to_string()).filter(|v| !v.is_empty())
                    });
                    if extracted.is_some() {
                        // Single-use verifier whatever the outcome.
                        self.inner.discard_code_verifier().await;
                    }
                    extracted
                }
            },
        };
        if verifier.is_none() && self.inner.flow_type == FlowType::Pkce {
            return Err(AuthError::PkceVerifierMissing);
        }

        let mut body = json!({ "auth_code": code });
        if let Some(verifier) = &verifier {
            body["code_verifier"] = json!(verifier);
        }

        let url = self.fixed_url_with_query(&["token"], &[("grant_type", "pkce")]);
        let resp = self.inner.http.post(url).json(&body).send().await?;
        let session = self.handle_session_response(resp).await?;
        let event = if recovery {
            AuthChangeEvent::PasswordRecovery
        } else {
            AuthChangeEvent::SignedIn
        };
        self.store_session(&session, event).await;
        Ok(session)
    }

    // ─── Session Management ────────────────────────────────────

    /// Refresh a session using a refresh token.
    ///
    /// Mirrors `supabase.auth.refreshSession()`.
    /// Stores the new session and emits `TokenRefreshed`.
    ///
    /// GoTrue refresh tokens are single-use: a refresh returns a new one and
    /// the old one, once its short reuse interval has passed, is treated as
    /// stolen if it is sent again, and GoTrue revokes the whole session
    /// family. So `refresh_token` is handled by what this client knows about
    /// it:
    ///
    /// - the stored session's refresh token: refreshed on the same
    ///   single-flight path as
    ///   [`refresh_current_session`](Self::refresh_current_session), so
    ///   concurrent callers (and the auto-refresh task) spend it once;
    /// - a token this client already rotated away from (the stored session
    ///   descends from it: an auto-refresh or an earlier call used it): not
    ///   sent again. Any refresh in flight finishes first, then the stored
    ///   session is returned as is, or refreshed with *its* refresh token if
    ///   it has expired or is within the refresh margin. No event is emitted
    ///   unless that refresh happens;
    /// - any other token: sent to GoTrue, and the session it returns replaces
    ///   the stored one (with that token recorded as spent, so sending it
    ///   here twice makes one request).
    ///
    /// The client remembers SHA-256 digests (never the tokens) of the last 16
    /// tokens it spent on the current session; a sign-in, `set_session`, code
    /// exchange, sign-out or a refresh of an unrelated token starts a new
    /// session and forgets the earlier ones.
    #[tracing::instrument(name = "auth.refresh_session", skip_all)]
    pub async fn refresh_session(&self, refresh_token: &str) -> Result<Session, AuthError> {
        let token = refresh_token.to_string();
        self.tokens(|op| Command::RefreshWith { op, token }).await
    }

    // ─── User Management ───────────────────────────────────────

    /// Get the user associated with an access token.
    ///
    /// Makes a network request to GoTrue to validate the token and fetch the user.
    ///
    /// Mirrors `supabase.auth.getUser(jwt?)`.
    pub async fn get_user(&self, access_token: &str) -> Result<User, AuthError> {
        let url = self.fixed_url(&["user"]);
        let resp = self
            .inner
            .http
            .get(url)
            .bearer_auth(access_token)
            .send()
            .await?;
        self.handle_user_response(resp).await
    }

    /// Update the attributes of the user `access_token` belongs to.
    ///
    /// Mirrors `supabase.auth.updateUser(attributes)`. Emits `UserUpdated`;
    /// the stored session's user is updated only when `access_token` is the
    /// stored session's access token (the event carries the updated session
    /// then, `None` otherwise).
    ///
    /// In the PKCE flow, changing `email` starts a PKCE flow: the
    /// confirmation link completes through
    /// [`exchange_code_for_session`](Self::exchange_code_for_session).
    pub async fn update_user(
        &self,
        access_token: &str,
        params: UpdateUserParams,
    ) -> Result<User, AuthError> {
        self.update_user_with_options(access_token, params, UpdateUserOptions::default())
            .await
    }

    /// Update the attributes of the user `access_token` belongs to, with
    /// options.
    ///
    /// Mirrors `supabase.auth.updateUser(attributes, { emailRedirectTo })`:
    /// `email_redirect_to` is sent as the `redirect_to` query parameter. In
    /// the PKCE flow, when `params.email` is set, a code challenge is added
    /// to the body and its verifier stored, so the email-change confirmation
    /// link completes through
    /// [`exchange_code_for_session`](Self::exchange_code_for_session); the
    /// verifier is dropped again if the request fails.
    /// Emits `UserUpdated`, like [`update_user`](Self::update_user).
    pub async fn update_user_with_options(
        &self,
        access_token: &str,
        params: UpdateUserParams,
        options: UpdateUserOptions,
    ) -> Result<User, AuthError> {
        let mut url = self.fixed_url(&["user"]);
        if let Some(redirect) = &options.email_redirect_to {
            url.query_pairs_mut().append_pair("redirect_to", redirect);
        }
        let mut body = serde_json::to_value(&params)?;
        let pkce = if params.email.is_some() {
            self.add_pkce_to_body(&mut body, false).await?
        } else {
            None
        };
        let result = async {
            let resp = self
                .inner
                .http
                .put(url)
                .bearer_auth(access_token)
                .json(&body)
                .send()
                .await?;
            self.handle_user_response(resp).await
        }
        .await;
        let user = self.finish_pkce_request(pkce, result).await?;

        // Update the user in the stored session (if it is the same session)
        // and emit UserUpdated.
        let updated = Box::new(user.clone());
        let access_token = access_token.to_string();
        let _ = token_driver::request(&self.inner, |op| Command::ReplaceUser {
            op,
            access_token,
            user: updated,
        })
        .await;

        Ok(user)
    }

    // ─── Sign Out ──────────────────────────────────────────────

    /// Sign out the user (global scope by default).
    ///
    /// Mirrors `supabase.auth.signOut()`.
    /// Clears the stored session and emits `SignedOut`.
    pub async fn sign_out(&self, access_token: &str) -> Result<(), AuthError> {
        self.sign_out_with_scope(access_token, SignOutScope::Global)
            .await
    }

    /// Sign out with a specific scope.
    ///
    /// Mirrors `supabase.auth.signOut({ scope })`.
    /// For `Global` and `Local`, clears the stored session and emits
    /// `SignedOut` — but only if `access_token` is the stored session's
    /// access token, so signing out some other token never drops the
    /// current user; `Others` keeps the current session. A 401, 403 or 404
    /// from GoTrue (token already expired or revoked) is treated as success
    /// and still clears the local session.
    #[tracing::instrument(name = "auth.sign_out", skip_all)]
    pub async fn sign_out_with_scope(
        &self,
        access_token: &str,
        scope: SignOutScope,
    ) -> Result<(), AuthError> {
        let scope_str = scope.to_string();
        let url = self.fixed_url_with_query(&["logout"], &[("scope", scope_str.as_str())]);
        let resp = self
            .inner
            .http
            .post(url)
            .bearer_auth(access_token)
            .send()
            .await?;
        match self.handle_empty_response(resp).await {
            Ok(()) => {}
            // Like supabase-js: a 401/403/404 means the token is already
            // expired, revoked or unknown, so the session is gone server-side
            // and the local copy must go too.
            Err(AuthError::Api {
                status: 401 | 403 | 404,
                ..
            }) => {}
            Err(e) => return Err(e),
        }
        // `others` signs out every *other* session; this one stays valid.
        if scope != SignOutScope::Others {
            let access_token = access_token.to_string();
            let cleared = token_driver::request(&self.inner, |op| Command::Clear {
                op,
                reason: ClearReason::SignedOut { access_token },
            })
            .await;
            if let Ok(OpOk::Cleared(cleared)) = cleared {
                tracing::debug!(
                    cleared,
                    "signed out; local session cleared if it was this token's"
                );
            }
        }
        Ok(())
    }

    // ─── Password Recovery ─────────────────────────────────────

    /// Send a password reset email.
    ///
    /// Mirrors `supabase.auth.resetPasswordForEmail(email, options)`. In the
    /// PKCE flow the link completes through
    /// [`exchange_code_for_session`](Self::exchange_code_for_session), which
    /// then emits `PasswordRecovery`.
    pub async fn reset_password_for_email(
        &self,
        email: &str,
        redirect_to: Option<&str>,
    ) -> Result<(), AuthError> {
        let mut options = ResetPasswordOptions::new();
        options.redirect_to = redirect_to.map(str::to_string);
        self.reset_password_for_email_with_options(email, options)
            .await
    }

    /// Send a password reset email with a redirect and/or a captcha token.
    ///
    /// Mirrors `supabase.auth.resetPasswordForEmail(email, { redirectTo, captchaToken })`:
    /// the captcha token goes in the body as
    /// `gotrue_meta_security.captcha_token`, the redirect in the
    /// `redirect_to` query parameter. In the PKCE flow the link completes
    /// through [`exchange_code_for_session`](Self::exchange_code_for_session),
    /// which then emits `PasswordRecovery`.
    pub async fn reset_password_for_email_with_options(
        &self,
        email: &str,
        options: ResetPasswordOptions,
    ) -> Result<(), AuthError> {
        let mut body = json!({ "email": email });
        add_captcha(&mut body, options.captcha_token.as_deref());
        // GoTrue reads the redirect from the query string, not the body.
        let mut url = self.fixed_url(&["recover"]);
        if let Some(redirect) = &options.redirect_to {
            url.query_pairs_mut().append_pair("redirect_to", redirect);
        }
        let pkce = self.add_pkce_to_body(&mut body, true).await?;
        let result = async {
            let resp = self.inner.http.post(url).json(&body).send().await?;
            self.handle_empty_response(resp).await
        }
        .await;
        self.finish_pkce_request(pkce, result).await
    }

    // ─── Admin ─────────────────────────────────────────────────

    /// Create an admin client using the current API key as the service role key.
    ///
    /// The API key must be a privileged key (a `service_role` JWT or an
    /// `sb_secret_...` key) for admin operations to work.
    ///
    /// Mirrors `supabase.auth.admin`.
    pub fn admin(&self) -> AdminClient<'_> {
        AdminClient::new(self)
    }

    /// Create an admin client with an explicit service role key.
    pub fn admin_with_key<'a>(&'a self, service_role_key: &'a str) -> AdminClient<'a> {
        AdminClient::with_key(self, service_role_key)
    }

    // ─── MFA ───────────────────────────────────────────────────

    /// Enroll a new MFA factor (TOTP or phone).
    ///
    /// Mirrors `supabase.auth.mfa.enroll()`.
    pub async fn mfa_enroll(
        &self,
        access_token: &str,
        params: MfaEnrollParams,
    ) -> Result<MfaEnrollResponse, AuthError> {
        let url = self.fixed_url(&["factors"]);
        let resp = self
            .inner
            .http
            .post(url)
            .bearer_auth(access_token)
            .json(&params)
            .send()
            .await?;
        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(self.parse_error(status, resp).await);
        }
        let body: MfaEnrollResponse = resp.json().await?;
        Ok(body)
    }

    /// Create a challenge for an enrolled factor.
    ///
    /// Mirrors `supabase.auth.mfa.challenge()`.
    pub async fn mfa_challenge(
        &self,
        access_token: &str,
        factor_id: &str,
    ) -> Result<MfaChallengeResponse, AuthError> {
        self.mfa_challenge_with_params(access_token, factor_id, MfaChallengeParams::default())
            .await
    }

    /// Create a challenge for an enrolled factor with additional params.
    ///
    /// The `params` can specify the channel (sms/whatsapp) for phone factors.
    pub async fn mfa_challenge_with_params(
        &self,
        access_token: &str,
        factor_id: &str,
        params: MfaChallengeParams,
    ) -> Result<MfaChallengeResponse, AuthError> {
        let url = self.url_for(&["factors", factor_id, "challenge"])?;
        let resp = self
            .inner
            .http
            .post(url)
            .bearer_auth(access_token)
            .json(&params)
            .send()
            .await?;
        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(self.parse_error(status, resp).await);
        }
        let body: MfaChallengeResponse = resp.json().await?;
        Ok(body)
    }

    /// Verify an MFA challenge with a TOTP/SMS code. Returns a new AAL2 session.
    ///
    /// Mirrors `supabase.auth.mfa.verify()`.
    /// Stores the session and emits `MfaChallengeVerified`.
    pub async fn mfa_verify(
        &self,
        access_token: &str,
        factor_id: &str,
        params: MfaVerifyParams,
    ) -> Result<Session, AuthError> {
        let url = self.url_for(&["factors", factor_id, "verify"])?;
        let resp = self
            .inner
            .http
            .post(url)
            .bearer_auth(access_token)
            .json(&params)
            .send()
            .await?;
        let session = self.handle_session_response(resp).await?;
        self.store_session(&session, AuthChangeEvent::MfaChallengeVerified)
            .await;
        Ok(session)
    }

    /// Combined challenge + verify for TOTP factors (convenience).
    ///
    /// Mirrors `supabase.auth.mfa.challengeAndVerify()`.
    /// Stores the session and emits `MfaChallengeVerified`.
    pub async fn mfa_challenge_and_verify(
        &self,
        access_token: &str,
        factor_id: &str,
        code: &str,
    ) -> Result<Session, AuthError> {
        let challenge = self.mfa_challenge(access_token, factor_id).await?;
        self.mfa_verify(
            access_token,
            factor_id,
            MfaVerifyParams::new(&challenge.id, code),
        )
        .await
    }

    /// Unenroll (delete) an MFA factor.
    ///
    /// Mirrors `supabase.auth.mfa.unenroll()`.
    pub async fn mfa_unenroll(
        &self,
        access_token: &str,
        factor_id: &str,
    ) -> Result<MfaUnenrollResponse, AuthError> {
        let url = self.url_for(&["factors", factor_id])?;
        let resp = self
            .inner
            .http
            .delete(url)
            .bearer_auth(access_token)
            .send()
            .await?;
        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(self.parse_error(status, resp).await);
        }
        let body: MfaUnenrollResponse = resp.json().await?;
        Ok(body)
    }

    /// List the user's enrolled MFA factors, categorized by type.
    ///
    /// Fetches the user object and categorizes its factors: `all` holds
    /// every factor, `totp`, `phone` and `webauthn` only the *verified* ones
    /// of that type (like `supabase-js`).
    ///
    /// Mirrors `supabase.auth.mfa.listFactors()`.
    pub async fn mfa_list_factors(
        &self,
        access_token: &str,
    ) -> Result<MfaListFactorsResponse, AuthError> {
        let user = self.get_user(access_token).await?;
        Ok(categorize_factors(user.factors.unwrap_or_default()))
    }

    /// Get the user's authenticator assurance level.
    ///
    /// `current_level` is the `aal` claim of `access_token` (falling back to
    /// the `amr` claim: `aal2` if an MFA method is listed); `next_level` is
    /// `aal2` if the user (fetched from GoTrue) has any verified factor of
    /// any type, otherwise the current level.
    ///
    /// Mirrors `supabase.auth.mfa.getAuthenticatorAssuranceLevel()`.
    pub async fn mfa_get_authenticator_assurance_level(
        &self,
        access_token: &str,
    ) -> Result<AuthenticatorAssuranceLevelInfo, AuthError> {
        let user = self.get_user(access_token).await?;
        let factors = user.factors.unwrap_or_default();
        let claims = jwt::decode_claims_unverified(access_token).unwrap_or(JsonValue::Null);
        Ok(assurance_level_from_claims(&claims, &factors))
    }

    // ─── SSO ───────────────────────────────────────────────────

    /// Sign in with enterprise SAML SSO.
    ///
    /// Mirrors `supabase.auth.signInWithSSO()`. In the PKCE flow a code
    /// challenge is generated and its verifier stored for
    /// [`exchange_code_for_session`](Self::exchange_code_for_session), unless
    /// `params` already carries a caller-managed `code_challenge`.
    #[tracing::instrument(name = "auth.sign_in_with_sso", skip_all)]
    pub async fn sign_in_with_sso(
        &self,
        params: SsoSignInParams,
    ) -> Result<SsoSignInResponse, AuthError> {
        let url = self.fixed_url(&["sso"]);
        let caller_challenge = params.code_challenge.is_some();
        let mut body = serde_json::to_value(&params)?;
        let pkce = if caller_challenge {
            None
        } else {
            self.add_pkce_to_body(&mut body, false).await?
        };
        let result = async {
            let resp = self.inner.http.post(url).json(&body).send().await?;
            let status = resp.status().as_u16();
            if status >= 400 {
                return Err(self.parse_error(status, resp).await);
            }
            let body: SsoSignInResponse = resp.json().await?;
            Ok(body)
        }
        .await;
        self.finish_pkce_request(pkce, result).await
    }

    // ─── ID Token ──────────────────────────────────────────────

    /// Sign in with an external OIDC ID token (e.g., from Google/Apple mobile SDK).
    ///
    /// Mirrors `supabase.auth.signInWithIdToken()`.
    /// Stores the session and emits `SignedIn`.
    #[tracing::instrument(name = "auth.sign_in_with_id_token", skip_all)]
    pub async fn sign_in_with_id_token(
        &self,
        params: SignInWithIdTokenParams,
    ) -> Result<Session, AuthError> {
        let url = self.fixed_url_with_query(&["token"], &[("grant_type", "id_token")]);
        let resp = self.inner.http.post(url).json(&params).send().await?;
        let session = self.handle_session_response(resp).await?;
        self.store_session(&session, AuthChangeEvent::SignedIn)
            .await;
        Ok(session)
    }

    // ─── Identity Linking ──────────────────────────────────────

    /// Link an OAuth provider identity to the current user.
    ///
    /// Returns a URL to redirect the user to for OAuth authorization. In the
    /// PKCE flow the redirect carries a `code` for
    /// [`exchange_code_for_session`](Self::exchange_code_for_session).
    ///
    /// Mirrors `supabase.auth.linkIdentity()`.
    pub async fn link_identity(
        &self,
        access_token: &str,
        provider: OAuthProvider,
    ) -> Result<LinkIdentityResponse, AuthError> {
        let mut url = self.fixed_url(&["user", "identities", "authorize"]);
        url.query_pairs_mut()
            .append_pair("provider", &provider.to_string());
        let pkce = self.add_pkce_to_url(&mut url, false).await?;
        url.query_pairs_mut()
            .append_pair("skip_http_redirect", "true");
        let result = async {
            let resp = self
                .inner
                .http
                .get(url)
                .bearer_auth(access_token)
                .send()
                .await?;
            let status = resp.status().as_u16();
            if status >= 400 {
                return Err(self.parse_error(status, resp).await);
            }
            // The response contains a JSON object with a `url` field; a
            // response without one has nothing to redirect to.
            let body: JsonValue = resp.json().await?;
            let redirect_url = body
                .get("url")
                .and_then(|v| v.as_str())
                .filter(|u| !u.is_empty())
                .ok_or_else(|| {
                    AuthError::Serialization(
                        <serde_json::Error as serde::de::Error>::missing_field("url"),
                    )
                })?
                .to_string();
            Ok(LinkIdentityResponse { url: redirect_url })
        }
        .await;
        self.finish_pkce_request(pkce, result).await
    }

    /// Unlink an identity from the current user.
    ///
    /// Mirrors `supabase.auth.unlinkIdentity()`.
    pub async fn unlink_identity(
        &self,
        access_token: &str,
        identity_id: &str,
    ) -> Result<(), AuthError> {
        let url = self.url_for(&["user", "identities", identity_id])?;
        let resp = self
            .inner
            .http
            .delete(url)
            .bearer_auth(access_token)
            .send()
            .await?;
        self.handle_empty_response(resp).await
    }

    // ─── Resend & Reauthenticate ───────────────────────────────

    /// Resend an OTP or confirmation email/SMS.
    ///
    /// Mirrors `supabase.auth.resend()`.
    pub async fn resend(&self, params: ResendParams) -> Result<(), AuthError> {
        let url = self.fixed_url(&["resend"]);
        let resp = self.inner.http.post(url).json(&params).send().await?;
        self.handle_empty_response(resp).await
    }

    /// Send a reauthentication nonce to the user's verified email/phone.
    ///
    /// The nonce is used via the `nonce` field in `update_user()`.
    ///
    /// Mirrors `supabase.auth.reauthenticate()`.
    pub async fn reauthenticate(&self, access_token: &str) -> Result<(), AuthError> {
        let url = self.fixed_url(&["reauthenticate"]);
        let resp = self
            .inner
            .http
            .get(url)
            .bearer_auth(access_token)
            .send()
            .await?;
        self.handle_empty_response(resp).await
    }

    // ─── User Identities ──────────────────────────────────────

    /// Get the identities linked to the current user.
    ///
    /// Convenience method that calls `get_user()` and returns the `identities` field.
    ///
    /// Mirrors `supabase.auth.getUserIdentities()`.
    pub async fn get_user_identities(
        &self,
        access_token: &str,
    ) -> Result<Vec<Identity>, AuthError> {
        let user = self.get_user(access_token).await?;
        Ok(user.identities.unwrap_or_default())
    }

    // ─── OAuth Server ─────────────────────────────────────────

    /// Get authorization details for an OAuth authorization request.
    ///
    /// Returns either full details (user must consent) or a redirect (already consented).
    ///
    /// Mirrors `supabase.auth.oauth.getAuthorizationDetails()`.
    pub async fn oauth_get_authorization_details(
        &self,
        access_token: &str,
        authorization_id: &str,
    ) -> Result<OAuthAuthorizationDetailsResponse, AuthError> {
        let url = self.url_for(&["oauth", "authorizations", authorization_id])?;
        let resp = self
            .inner
            .http
            .get(url)
            .bearer_auth(access_token)
            .send()
            .await?;
        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(self.parse_error(status, resp).await);
        }
        let body: OAuthAuthorizationDetailsResponse = resp.json().await?;
        Ok(body)
    }

    /// Approve an OAuth authorization request.
    ///
    /// Mirrors `supabase.auth.oauth.approveAuthorization()`.
    pub async fn oauth_approve_authorization(
        &self,
        access_token: &str,
        authorization_id: &str,
    ) -> Result<OAuthRedirect, AuthError> {
        self.oauth_consent_action(access_token, authorization_id, "approve")
            .await
    }

    /// Deny an OAuth authorization request.
    ///
    /// Mirrors `supabase.auth.oauth.denyAuthorization()`.
    pub async fn oauth_deny_authorization(
        &self,
        access_token: &str,
        authorization_id: &str,
    ) -> Result<OAuthRedirect, AuthError> {
        self.oauth_consent_action(access_token, authorization_id, "deny")
            .await
    }

    /// List all OAuth grants (permissions) for the current user.
    ///
    /// Mirrors `supabase.auth.oauth.listGrants()`.
    pub async fn oauth_list_grants(
        &self,
        access_token: &str,
    ) -> Result<Vec<OAuthGrant>, AuthError> {
        let url = self.fixed_url(&["user", "oauth", "grants"]);
        let resp = self
            .inner
            .http
            .get(url)
            .bearer_auth(access_token)
            .send()
            .await?;
        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(self.parse_error(status, resp).await);
        }
        let grants: Vec<OAuthGrant> = resp.json().await?;
        Ok(grants)
    }

    /// Revoke an OAuth grant for a specific client.
    ///
    /// Mirrors `supabase.auth.oauth.revokeGrant()`.
    pub async fn oauth_revoke_grant(
        &self,
        access_token: &str,
        client_id: &str,
    ) -> Result<(), AuthError> {
        let mut url = self.fixed_url(&["user", "oauth", "grants"]);
        url.query_pairs_mut().append_pair("client_id", client_id);
        let resp = self
            .inner
            .http
            .delete(url)
            .bearer_auth(access_token)
            .send()
            .await?;
        self.handle_empty_response(resp).await
    }

    async fn oauth_consent_action(
        &self,
        access_token: &str,
        authorization_id: &str,
        action: &str,
    ) -> Result<OAuthRedirect, AuthError> {
        let url = self.url_for(&["oauth", "authorizations", authorization_id, "consent"])?;
        let body = serde_json::json!({ "action": action });
        let resp = self
            .inner
            .http
            .post(url)
            .bearer_auth(access_token)
            .json(&body)
            .send()
            .await?;
        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(self.parse_error(status, resp).await);
        }
        let redirect: OAuthRedirect = resp.json().await?;
        Ok(redirect)
    }

    // ─── OAuth Client-Side Flow ─────────────────────────────────

    /// Generate a PKCE (Proof Key for Code Exchange) verifier/challenge pair.
    ///
    /// Uses S256 method: the challenge is `BASE64URL(SHA256(verifier))`.
    /// The verifier is 43 URL-safe random characters.
    pub fn generate_pkce_pair() -> PkcePair {
        use rand::RngExt;

        // Generate 32 random bytes → 43 base64url chars (no padding)
        let mut rng = rand::rng();
        let random_bytes: [u8; 32] = rng.random();
        let verifier = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(random_bytes);

        // S256: challenge = BASE64URL(SHA256(verifier))
        let hash = Sha256::digest(verifier.as_bytes());
        let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hash);

        PkcePair {
            verifier: PkceCodeVerifier(verifier),
            challenge: PkceCodeChallenge(challenge),
        }
    }

    /// Build an OAuth authorization URL for the authorization code flow.
    ///
    /// Returns a URL to redirect the user to. This does not make a network request.
    pub fn build_oauth_authorize_url(&self, params: &OAuthAuthorizeUrlParams) -> String {
        let mut url = self.fixed_url(&["oauth", "authorize"]);
        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("client_id", &params.client_id);
            pairs.append_pair("redirect_uri", &params.redirect_uri);
            pairs.append_pair("response_type", "code");

            if let Some(scope) = &params.scope {
                pairs.append_pair("scope", scope);
            }
            if let Some(state) = &params.state {
                pairs.append_pair("state", state);
            }
            if let Some(challenge) = &params.code_challenge {
                pairs.append_pair("code_challenge", challenge);
                if let Some(method) = &params.code_challenge_method {
                    pairs.append_pair("code_challenge_method", method);
                }
            }
        }
        url.to_string()
    }

    /// Exchange an authorization code for tokens.
    ///
    /// POST to `/oauth/token` with `grant_type=authorization_code`.
    /// Uses `application/x-www-form-urlencoded` as per OAuth 2.1 spec.
    ///
    /// The client authenticates as
    /// [`params.client_auth`](OAuthTokenExchangeParams::client_auth) says;
    /// without it, `client_id` (and `client_secret`, if set) go in the form
    /// body, as before.
    pub async fn oauth_token_exchange(
        &self,
        params: OAuthTokenExchangeParams,
    ) -> Result<OAuthTokenResponse, AuthError> {
        let url = self.fixed_url(&["oauth", "token"]);
        if let Some(method) = params.client_auth {
            let mut form = vec![
                ("grant_type", "authorization_code".to_string()),
                ("code", params.code.clone()),
                ("redirect_uri", params.redirect_uri.clone()),
            ];
            if let Some(verifier) = &params.code_verifier {
                form.push(("code_verifier", verifier.clone()));
            }
            let resp = token_request(
                &self.inner.http,
                url,
                form,
                &params.client_id,
                params.client_secret.as_deref(),
                method,
            )?
            .send()
            .await?;
            let status = resp.status().as_u16();
            if status >= 400 {
                return Err(self.parse_error(status, resp).await);
            }
            return Ok(resp.json().await?);
        }
        let mut form: Vec<(&str, String)> = vec![
            ("grant_type", "authorization_code".to_string()),
            ("code", params.code.clone()),
            ("redirect_uri", params.redirect_uri.clone()),
            ("client_id", params.client_id.clone()),
        ];
        if let Some(secret) = &params.client_secret {
            form.push(("client_secret", secret.clone()));
        }
        if let Some(verifier) = &params.code_verifier {
            form.push(("code_verifier", verifier.clone()));
        }

        let resp = self.inner.http.post(url).form(&form).send().await?;
        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(self.parse_error(status, resp).await);
        }
        let token_resp: OAuthTokenResponse = resp.json().await?;
        Ok(token_resp)
    }

    /// Refresh an OAuth token.
    ///
    /// POST to `/oauth/token` with `grant_type=refresh_token`.
    ///
    /// GoTrue rotates the refresh token on every refresh: use the
    /// `refresh_token` of the response next time. This client remembers the
    /// refresh tokens it rotated (the last 64, as SHA-256 digests, shared by
    /// every clone and by grants built with
    /// [`ManagedOAuthGrant::builder_for`](crate::ManagedOAuthGrant::builder_for)),
    /// and passing one of them again fails with
    /// [`AuthError::RefreshTokenAlreadyUsed`] **without sending a request**.
    ///
    /// This is stricter than GoTrue on purpose. The server accepts the
    /// previous token once more (and any token within its reuse interval,
    /// 10 s by default) so that a client whose response was lost can retry;
    /// outside that window a reused token is rejected with
    /// `refresh_token_already_used` (depending on the GoTrue version, the
    /// grant's session may also be ended).
    /// When this client rotated the token, the response was not lost: the
    /// caller already has the newer tokens, so re-sending the old one is
    /// always a bug. Concurrent calls with the same token are not
    /// serialized here; for that (and for persisting the rotated token
    /// before it is used) use a [`ManagedOAuthGrant`](crate::ManagedOAuthGrant).
    ///
    /// `client_id` and `client_secret` (if given) are sent in the form body
    /// (`client_secret_post`, or `none` without a secret). For a client
    /// registered with GoTrue's default `client_secret_basic`, use
    /// [`oauth_token_refresh_with_client_auth`](Self::oauth_token_refresh_with_client_auth).
    pub async fn oauth_token_refresh(
        &self,
        client_id: &str,
        refresh_token: &str,
        client_secret: Option<&str>,
    ) -> Result<OAuthTokenResponse, AuthError> {
        let method = if client_secret.is_some() {
            OAuthClientAuth::Post
        } else {
            OAuthClientAuth::None
        };
        self.oauth_token_refresh_with_client_auth(client_id, refresh_token, client_secret, method)
            .await
    }

    /// [`oauth_token_refresh`](Self::oauth_token_refresh) with the client
    /// authenticated by `client_auth`: [`OAuthClientAuth::Basic`] sends
    /// `Authorization: Basic` (id and secret form-urlencoded, RFC 6749
    /// §2.3.1) and neither in the body; [`OAuthClientAuth::Post`] puts both
    /// in the body; [`OAuthClientAuth::None`] sends only `client_id`. The
    /// same rotated-token guard applies.
    pub async fn oauth_token_refresh_with_client_auth(
        &self,
        client_id: &str,
        refresh_token: &str,
        client_secret: Option<&str>,
        client_auth: OAuthClientAuth,
    ) -> Result<OAuthTokenResponse, AuthError> {
        if self.inner.oauth_spent.is_spent(refresh_token) {
            return Err(AuthError::RefreshTokenAlreadyUsed);
        }
        let url = self.fixed_url(&["oauth", "token"]);
        let form = vec![
            ("grant_type", "refresh_token".to_string()),
            ("refresh_token", refresh_token.to_string()),
        ];
        let resp = token_request(
            &self.inner.http,
            url,
            form,
            client_id,
            client_secret,
            client_auth,
        )?
        .send()
        .await?;
        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(self.parse_error(status, resp).await);
        }
        let token_resp: OAuthTokenResponse = resp.json().await?;
        self.inner
            .oauth_spent
            .record(refresh_token, token_resp.refresh_token.as_deref());
        Ok(token_resp)
    }

    /// Fetch the OpenID Connect discovery document.
    ///
    /// GET `/.well-known/openid-configuration`.
    pub async fn oauth_get_openid_configuration(&self) -> Result<OpenIdConfiguration, AuthError> {
        let url = self.fixed_url(&[".well-known", "openid-configuration"]);
        let resp = self.inner.http.get(url).send().await?;
        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(self.parse_error(status, resp).await);
        }
        let config: OpenIdConfiguration = resp.json().await?;
        Ok(config)
    }

    /// Fetch the JSON Web Key Set (JWKS) for token verification.
    ///
    /// GET `/.well-known/jwks.json`, with a 10 second request timeout.
    /// [`get_claims`](Self::get_claims) caches the result for 10 minutes;
    /// this always fetches.
    pub async fn oauth_get_jwks(&self) -> Result<JwksResponse, AuthError> {
        let url = self.fixed_url(&[".well-known", "jwks.json"]);
        let resp = self
            .inner
            .http
            .get(url)
            .timeout(JWKS_FETCH_TIMEOUT)
            .send()
            .await?;
        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(self.parse_error(status, resp).await);
        }
        let jwks: JwksResponse = resp.json().await?;
        Ok(jwks)
    }

    /// Fetch user info from the OAuth userinfo endpoint.
    ///
    /// GET `/oauth/userinfo` with Bearer token.
    pub async fn oauth_get_userinfo(&self, access_token: &str) -> Result<JsonValue, AuthError> {
        let url = self.fixed_url(&["oauth", "userinfo"]);
        let resp = self
            .inner
            .http
            .get(url)
            .bearer_auth(access_token)
            .send()
            .await?;
        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(self.parse_error(status, resp).await);
        }
        let userinfo: JsonValue = resp.json().await?;
        Ok(userinfo)
    }

    // ─── JWT Claims ────────────────────────────────────────────

    /// Get the *verified* claims of an access token.
    ///
    /// Mirrors `supabase.auth.getClaims(jwt?)`. `jwt` defaults to the current
    /// session's access token (via [`get_session`](Self::get_session), so it
    /// is refreshed first if about to expire). The token's `exp` (required)
    /// and `nbf` are checked with a few seconds of leeway, then:
    ///
    /// - with the `jwt-verify` feature, a token signed with an asymmetric
    ///   key (`RS256`, `ES256`, `EdDSA`) whose `kid` is found in the
    ///   project's JWKS (`/auth/v1/.well-known/jwks.json`, cached for 10
    ///   minutes) is verified locally. An unknown `kid` re-fetches the JWKS,
    ///   at most once every 30 seconds;
    /// - otherwise (`HS256`, no `kid`, key not in the JWKS, feature off) the
    ///   token is validated by GoTrue through `GET /user`, which rejects
    ///   tampered or revoked tokens.
    ///
    /// Note: like `supabase-js`, this method verifies the signature, `exp` and
    /// `nbf`, but does **not** enforce `iss`, `aud`, `role`, or `sub` — check
    /// those claims in your application or use
    /// [`get_claims_with_options`](Self::get_claims_with_options).
    ///
    /// For an unverified decode use
    /// [`decode_claims_unverified`](Self::decode_claims_unverified).
    pub async fn get_claims(&self, jwt: Option<&str>) -> Result<VerifiedClaims, AuthError> {
        self.get_claims_impl(jwt, None, None).await
    }

    /// Like [`get_claims`](Self::get_claims), plus expected `iss` / `aud`
    /// checks from [`JwtVerifyOptions`](crate::JwtVerifyOptions).
    pub async fn get_claims_with_options(
        &self,
        jwt: Option<&str>,
        options: &jwt::JwtVerifyOptions,
    ) -> Result<VerifiedClaims, AuthError> {
        self.get_claims_impl(jwt, None, Some(options)).await
    }

    /// Like [`get_claims`](Self::get_claims), but verify against the given
    /// keys (a JWKS you fetched or pinned) **only**.
    ///
    /// A token with a `kid` and a non-`HS*` alg must be signed by one of
    /// `keys`: an unknown `kid`, an alg this crate cannot verify locally, or
    /// (without the `jwt-verify` feature) any such token is an
    /// [`AuthError::InvalidToken`]. The project's JWKS is never fetched. As
    /// with `get_claims`, `HS*` tokens and tokens without a `kid` are
    /// validated by GoTrue through `GET /user`.
    ///
    /// Does not enforce `iss` or `aud`; use
    /// [`get_claims_with_keys_and_options`](Self::get_claims_with_keys_and_options)
    /// to require them.
    pub async fn get_claims_with_keys(
        &self,
        jwt: Option<&str>,
        keys: &JwksResponse,
    ) -> Result<VerifiedClaims, AuthError> {
        self.get_claims_impl(jwt, Some(keys), None).await
    }

    /// Like [`get_claims_with_keys`](Self::get_claims_with_keys), plus
    /// expected `iss` / `aud` checks from [`JwtVerifyOptions`](crate::JwtVerifyOptions).
    pub async fn get_claims_with_keys_and_options(
        &self,
        jwt: Option<&str>,
        keys: &JwksResponse,
        options: &jwt::JwtVerifyOptions,
    ) -> Result<VerifiedClaims, AuthError> {
        self.get_claims_impl(jwt, Some(keys), Some(options)).await
    }

    async fn get_claims_impl(
        &self,
        jwt: Option<&str>,
        pinned: Option<&JwksResponse>,
        options: Option<&jwt::JwtVerifyOptions>,
    ) -> Result<VerifiedClaims, AuthError> {
        let token = match jwt {
            Some(token) => token.to_string(),
            None => {
                self.get_session()
                    .await?
                    .ok_or(AuthError::NoSession)?
                    .access_token
            }
        };
        let decoded = jwt::decode_jwt(&token)?;
        jwt::validate_times(&decoded.claims, now_secs())?;
        if let Some(opts) = options {
            jwt::validate_options(&decoded.claims, opts)?;
        }

        let alg = decoded.header.alg.clone();
        let kid = decoded.header.kid.clone();

        if let Some(pinned) = pinned {
            // Pinned keys mean only those keys: never fall back to the
            // fetched JWKS, and to GoTrue only for tokens the normal path
            // could not verify locally either (shared secret or no kid).
            let shared_secret = alg.as_deref().is_some_and(|a| a.starts_with("HS"));
            if let (Some(kid), false) = (kid.as_deref(), shared_secret) {
                return self.verify_with_pinned(decoded, kid, pinned);
            }
        }

        #[cfg(feature = "jwt-verify")]
        if let (None, Some(alg), Some(kid)) = (pinned, alg.as_deref(), kid.as_deref()) {
            if jwt::is_locally_verifiable(alg) {
                if let Some(jwk) = self.find_jwk(kid, alg).await? {
                    jwt::verify_signature(
                        alg,
                        &jwk,
                        decoded.signed.as_bytes(),
                        &decoded.signature,
                    )?;
                    return Ok(decoded.into_verified());
                }
            }
        }

        // Shared-secret token, no kid, unknown key, or local verification
        // unavailable: let GoTrue validate it.
        self.get_user(&token).await?;
        Ok(decoded.into_verified())
    }

    /// Verify `decoded` (which has a `kid` and a non-`HS*` alg) against the
    /// pinned `keys` only.
    fn verify_with_pinned(
        &self,
        decoded: jwt::DecodedJwt,
        kid: &str,
        keys: &JwksResponse,
    ) -> Result<VerifiedClaims, AuthError> {
        #[cfg(feature = "jwt-verify")]
        {
            let alg = decoded.header.alg.as_deref().unwrap_or_default();
            if !jwt::is_locally_verifiable(alg) {
                return Err(AuthError::InvalidToken(format!(
                    "JWT alg {:?} cannot be verified against pinned keys",
                    decoded.header.alg
                )));
            }
            let jwk = select_signing_jwk(&keys.keys, kid, alg)
                .or_else(|| keys.keys.iter().find(|k| k.kid.as_deref() == Some(kid)))
                .ok_or_else(|| {
                    AuthError::InvalidToken(format!(
                        "JWT kid {} is not one of the pinned keys",
                        kid
                    ))
                })?;
            jwt::verify_signature(alg, jwk, decoded.signed.as_bytes(), &decoded.signature)?;
            Ok(decoded.into_verified())
        }
        #[cfg(not(feature = "jwt-verify"))]
        {
            let _ = (decoded, kid, keys);
            Err(AuthError::InvalidToken(
                "verifying a JWT against pinned keys requires the jwt-verify feature".to_string(),
            ))
        }
    }

    /// Find the signing key `kid` in the cached JWKS (if fresh), else in a
    /// freshly fetched one. `None` if no such key exists, or if the JWKS was
    /// fetched less than [`JWKS_REFETCH_INTERVAL_SECS`] ago and the key was
    /// not in it.
    ///
    /// Single-flight: concurrent misses share one fetch, and a caller that
    /// arrives while a fetch is in flight waits for it. The cache lock is
    /// never held across the request; callers that waited for another
    /// caller's fetch re-check the cache instead of fetching again.
    #[cfg(feature = "jwt-verify")]
    async fn find_jwk(&self, kid: &str, alg: &str) -> Result<Option<Jwk>, AuthError> {
        let find = |keys: &[Jwk]| {
            select_signing_jwk(keys, kid, alg)
                .or_else(|| keys.iter().find(|k| k.kid.as_deref() == Some(kid)))
                .cloned()
        };
        let lookup = |state: &JwksState, now: i64| {
            state
                .cache
                .as_ref()
                .filter(|c| c.fetched_at + JWKS_TTL_SECS > now)
                .and_then(|c| find(&c.keys))
        };
        let throttled = |state: &JwksState, now: i64| {
            state
                .last_attempt
                .is_some_and(|t| now < t + JWKS_REFETCH_INTERVAL_SECS)
        };

        let seen = {
            let state = self.jwks_state();
            let now = now_secs();
            if let Some(found) = lookup(&state, now) {
                return Ok(Some(found));
            }
            state.attempts
        };

        // Taken even when the last fetch was recent: if it is still in
        // flight, wait for its result instead of treating the key as
        // unknown. Uncontended (no fetch running) this is cheap.
        let _fetching = self.inner.jwks_fetch.lock().await;
        let now = {
            let mut state = self.jwks_state();
            let now = now_secs();
            if state.attempts != seen || throttled(&state, now) {
                // Someone else fetched while we waited: use their result.
                return Ok(lookup(&state, now));
            }
            state.attempts += 1;
            state.last_attempt = Some(now);
            now
        };

        let fetched = self.oauth_get_jwks().await?;
        if fetched.keys.is_empty() {
            return Ok(None);
        }
        let found = find(&fetched.keys);
        self.jwks_state().cache = Some(JwksCache {
            keys: fetched.keys,
            fetched_at: now,
        });
        Ok(found)
    }

    #[cfg(feature = "jwt-verify")]
    fn jwks_state(&self) -> std::sync::MutexGuard<'_, JwksState> {
        self.inner
            .jwks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// Prefer a JWK with matching `kid` that is explicitly usable for verifying
/// signatures with `alg` (`use` absent or `"sig"`, `key_ops` absent or
/// containing `"verify"`, `alg` absent or equal to `alg`).
#[cfg(feature = "jwt-verify")]
fn select_signing_jwk<'a>(keys: &'a [Jwk], kid: &str, alg: &str) -> Option<&'a Jwk> {
    keys.iter().find(|k| {
        k.kid.as_deref() == Some(kid)
            && k.use_.as_deref().is_none_or(|u| u == "sig")
            && k.key_ops
                .as_ref()
                .is_none_or(|ops| ops.iter().any(|op| op == "verify"))
            && k.alg.as_deref().is_none_or(|a| a == alg)
    })
}

impl AuthClient {
    /// Decode the claims of a JWT **without verifying its signature or
    /// expiry**.
    ///
    /// This is a client-side decode only; anyone can forge a token this
    /// accepts. Use it to read `sub`, `exp`, `role`, `email` or custom
    /// claims from a token you already trust (one GoTrue just gave you); use
    /// [`get_claims`](Self::get_claims) when the token comes from a request.
    ///
    /// Returns the payload as a `serde_json::Value` object.
    pub fn decode_claims_unverified(token: &str) -> Result<JsonValue, AuthError> {
        jwt::decode_claims_unverified(token)
    }

    // ─── Captcha Support ──────────────────────────────────────

    /// Sign up with email, password, optional user data, and optional captcha token.
    ///
    /// Shorthand for [`sign_up`](Self::sign_up) with [`SignUpParams`]. The
    /// captcha token is sent as `gotrue_meta_security.captcha_token`.
    pub async fn sign_up_with_email_full(
        &self,
        email: &str,
        password: &str,
        data: Option<JsonValue>,
        captcha_token: Option<&str>,
    ) -> Result<AuthResponse, AuthError> {
        let mut params = SignUpParams::email(email, password);
        params.data = data;
        params.captcha_token = captcha_token.map(str::to_string);
        self.sign_up(params).await
    }

    /// Sign in with email and password, with an optional captcha token.
    pub async fn sign_in_with_password_email_captcha(
        &self,
        email: &str,
        password: &str,
        captcha_token: Option<&str>,
    ) -> Result<Session, AuthError> {
        let mut params = SignInWithPasswordParams::email(email, password);
        params.captcha_token = captcha_token.map(str::to_string);
        self.sign_in_with_password(params).await
    }

    /// Sign in with phone and password, with an optional captcha token.
    pub async fn sign_in_with_password_phone_captcha(
        &self,
        phone: &str,
        password: &str,
        captcha_token: Option<&str>,
    ) -> Result<Session, AuthError> {
        let mut params = SignInWithPasswordParams::phone(phone, password);
        params.captcha_token = captcha_token.map(str::to_string);
        self.sign_in_with_password(params).await
    }

    /// Send a magic link / OTP to an email, with an optional captcha token.
    pub async fn sign_in_with_otp_email_captcha(
        &self,
        email: &str,
        captcha_token: Option<&str>,
    ) -> Result<(), AuthError> {
        let mut params = SignInWithOtpParams::email(email);
        params.captcha_token = captcha_token.map(str::to_string);
        self.sign_in_with_otp(params).await
    }

    /// Send an OTP to a phone number, with an optional captcha token.
    pub async fn sign_in_with_otp_phone_captcha(
        &self,
        phone: &str,
        channel: OtpChannel,
        captcha_token: Option<&str>,
    ) -> Result<(), AuthError> {
        let mut params = SignInWithOtpParams::phone(phone).channel(channel);
        params.captcha_token = captcha_token.map(str::to_string);
        self.sign_in_with_otp(params).await
    }

    // ─── Web3 Auth ────────────────────────────────────────────

    /// Sign in with a Web3 wallet (Ethereum or Solana).
    ///
    /// POST to `/token?grant_type=web3` with chain, address, message, signature, nonce.
    /// Stores the session and emits `SignedIn`.
    #[tracing::instrument(name = "auth.sign_in_with_web3", skip_all)]
    pub async fn sign_in_with_web3(&self, params: Web3SignInParams) -> Result<Session, AuthError> {
        let body = json!({
            "chain": params.chain,
            "address": params.address,
            "message": params.message,
            "signature": params.signature,
            "nonce": params.nonce,
        });

        let url = self.fixed_url_with_query(&["token"], &[("grant_type", "web3")]);
        let resp = self.inner.http.post(url).json(&body).send().await?;
        let session = self.handle_session_response(resp).await?;
        self.store_session(&session, AuthChangeEvent::SignedIn)
            .await;
        Ok(session)
    }

    // ─── Internal Helpers ──────────────────────────────────────

    /// In the PKCE flow: generate a pair, store the plain-string verifier under
    /// `<storage_key>-code-verifier` (for `@supabase/ssr` / `supabase-js`
    /// compatibility) AND insert a keyed entry into the bounded concurrent
    /// PKCE slot store under `<storage_key>-code-verifier-flows`.
    async fn new_pkce_challenge(
        &self,
        recovery: bool,
    ) -> Result<Option<(String, String)>, AuthError> {
        if self.inner.flow_type != FlowType::Pkce {
            return Ok(None);
        }
        let pair = Self::generate_pkce_pair();
        let stored_single = if recovery {
            format!("{}/{}", pair.verifier.as_str(), PKCE_RECOVERY_SUFFIX)
        } else {
            pair.verifier.0.clone()
        };
        self.inner
            .storage
            .set_item(&self.inner.code_verifier_key(), &stored_single)
            .await?;

        let flow_id = crate::pkce::generate_flow_id();
        let flows_key = self.inner.code_verifier_flows_key();
        let mut slots = self
            .inner
            .storage
            .get_item(&flows_key)
            .await?
            .map(|raw| crate::pkce::PkceSlotStore::parse(&raw))
            .unwrap_or_default();
        slots.insert(flow_id.clone(), pair.verifier.0.clone(), recovery);
        if let Some(encoded) = slots.encode() {
            self.inner.storage.set_item(&flows_key, &encoded).await?;
        }
        Ok(Some((flow_id, pair.challenge.0)))
    }

    /// Add `code_challenge` / `code_challenge_method` to a JSON body in the
    /// PKCE flow. Returns the created `flow_id` if a verifier was stored.
    async fn add_pkce_to_body(
        &self,
        body: &mut JsonValue,
        recovery: bool,
    ) -> Result<Option<String>, AuthError> {
        match self.new_pkce_challenge(recovery).await? {
            Some((flow_id, challenge)) => {
                body["code_challenge"] = json!(challenge);
                body["code_challenge_method"] = json!(PKCE_CHALLENGE_METHOD);
                Ok(Some(flow_id))
            }
            None => Ok(None),
        }
    }

    /// Add `code_challenge` / `code_challenge_method` to a URL's query in the
    /// PKCE flow. Returns the created `flow_id` if a verifier was stored.
    async fn add_pkce_to_url_with_flow(
        &self,
        url: &mut Url,
        recovery: bool,
    ) -> Result<Option<String>, AuthError> {
        match self.new_pkce_challenge(recovery).await? {
            Some((flow_id, challenge)) => {
                url.query_pairs_mut()
                    .append_pair("code_challenge", &challenge)
                    .append_pair("code_challenge_method", PKCE_CHALLENGE_METHOD);
                Ok(Some(flow_id))
            }
            None => Ok(None),
        }
    }

    /// Add `code_challenge` / `code_challenge_method` to a URL's query in the
    /// PKCE flow. Returns the created `flow_id` if a verifier was stored.
    async fn add_pkce_to_url(
        &self,
        url: &mut Url,
        recovery: bool,
    ) -> Result<Option<String>, AuthError> {
        self.add_pkce_to_url_with_flow(url, recovery).await
    }

    /// Drop the stored verifier if the request that started that PKCE flow
    /// failed, preserving any other concurrent flows in the companion slot map.
    async fn finish_pkce_request<T>(
        &self,
        pkce_flow_id: Option<String>,
        result: Result<T, AuthError>,
    ) -> Result<T, AuthError> {
        if let (Some(flow_id), true) = (pkce_flow_id, result.is_err()) {
            self.inner.discard_code_verifier().await;
            let flows_key = self.inner.code_verifier_flows_key();
            if let Ok(Some(raw)) = self.inner.storage.get_item(&flows_key).await {
                let mut slots = crate::pkce::PkceSlotStore::parse(&raw);
                slots.remove_flow(&flow_id);
                match slots.encode() {
                    Some(encoded) => {
                        let _ = self.inner.storage.set_item(&flows_key, &encoded).await;
                    }
                    None => {
                        let _ = self.inner.storage.remove_item(&flows_key).await;
                    }
                }
            }
        }
        result
    }

    /// Store session and emit an auth state change event.
    async fn store_session(&self, session: &Session, event: AuthChangeEvent) {
        self.store_session_spending(session, event, None).await;
    }

    /// [`store_session`](Self::store_session), where `session` was obtained
    /// by refreshing `spent` (a token the stored session did not hold): the
    /// new chain starts with `spent` already rotated away from, so
    /// [`refresh_session`](Self::refresh_session) never sends it again.
    async fn store_session_spending(
        &self,
        session: &Session,
        event: AuthChangeEvent,
        spent: Option<&str>,
    ) {
        let set = TokenSet::from_session(session.clone());
        let spent = spent.map(str::to_string);
        let _ = token_driver::request(&self.inner, |op| Command::Store {
            op,
            set,
            event,
            spent,
        })
        .await;
    }

    /// Build `base_url/seg1/seg2/...` from literal segments.
    pub(crate) fn fixed_url(&self, segments: &[&str]) -> Url {
        build_url(&self.inner.base_url, segments)
    }

    /// Build `base_url/seg1/...?k=v&...` from literal segments; the query is
    /// form-encoded.
    pub(crate) fn fixed_url_with_query(&self, segments: &[&str], query: &[(&str, &str)]) -> Url {
        let mut url = self.fixed_url(segments);
        {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in query {
                pairs.append_pair(k, v);
            }
        }
        url
    }

    /// Build a URL whose segments may include caller-supplied ids. Each
    /// segment is percent-encoded (`/`, `?`, `#` cannot change the path or
    /// add a query), and empty, `.` and `..` segments are rejected.
    ///
    /// The check is made on the text `Url` ends up with: it deletes ASCII
    /// tab, LF and CR from its input *after* `PathSegmentsMut::push` has
    /// looked for `.` / `..`, so `".\t."` would otherwise pass the check,
    /// become a `..` segment and climb out of the prefix (`DELETE
    /// /admin/users/<id>/factors/.\t.` requesting `/admin/users/<id>/`).
    pub(crate) fn url_for(&self, segments: &[&str]) -> Result<Url, AuthError> {
        for seg in segments {
            let final_text = url_segment_text(seg);
            if final_text.is_empty() || final_text == "." || final_text == ".." {
                return Err(AuthError::InvalidInput(format!(
                    "invalid path parameter {:?}: must be non-empty and not \".\" or \"..\"",
                    seg
                )));
            }
        }
        Ok(self.fixed_url(segments))
    }

    pub(crate) fn http(&self) -> &HttpClient {
        &self.inner.http
    }

    /// The OAuth spent-refresh-token guard (shared with the grants built
    /// from this client).
    pub(crate) fn oauth_spent_guard(&self) -> Arc<OAuthSpentGuard> {
        self.inner.oauth_spent.clone()
    }

    pub(crate) fn api_key(&self) -> &str {
        &self.inner.api_key
    }

    async fn handle_auth_response(
        &self,
        resp: reqwest::Response,
    ) -> Result<AuthResponse, AuthError> {
        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(self.parse_error(status, resp).await);
        }

        let mut body: AuthResponse = resp.json().await?;
        if let Some(session) = body.session.as_mut() {
            fill_expires_at(session);
        }
        Ok(body)
    }

    pub(crate) async fn store_session_pub(&self, session: &Session, event: AuthChangeEvent) {
        self.store_session(session, event).await;
    }

    pub(crate) async fn handle_session_response_pub(
        &self,
        resp: reqwest::Response,
    ) -> Result<Session, AuthError> {
        self.handle_session_response(resp).await
    }

    pub(crate) async fn handle_json_response<T: serde::de::DeserializeOwned>(
        &self,
        resp: reqwest::Response,
    ) -> Result<T, AuthError> {
        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(self.parse_error(status, resp).await);
        }
        Ok(resp.json().await?)
    }

    async fn handle_session_response(&self, resp: reqwest::Response) -> Result<Session, AuthError> {
        handle_session_response(resp).await
    }

    pub(crate) async fn handle_user_response(
        &self,
        resp: reqwest::Response,
    ) -> Result<User, AuthError> {
        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(self.parse_error(status, resp).await);
        }

        let user: User = resp.json().await?;
        Ok(user)
    }

    pub(crate) async fn handle_empty_response(
        &self,
        resp: reqwest::Response,
    ) -> Result<(), AuthError> {
        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(self.parse_error(status, resp).await);
        }
        Ok(())
    }

    async fn parse_error(&self, status: u16, resp: reqwest::Response) -> AuthError {
        parse_gotrue_error(status, resp).await
    }
}

/// [`AuthClientOptions`] stored in a `SupabaseClient`'s extensions by
/// `ClientBuilder::auth_options`, used when the shared auth client is first
/// created.
#[derive(Clone)]
pub(crate) struct PendingAuthOptions(pub(crate) AuthClientOptions);

/// `sb-<first host label>-auth-token`, like `supabase-js`
/// (`sb-<project-ref>-auth-token` for a hosted project).
fn default_storage_key(base_url: &Url) -> String {
    let project_ref = base_url
        .host_str()
        .and_then(|host| host.split('.').next())
        .filter(|label| !label.is_empty())
        .unwrap_or("local");
    format!("sb-{}-auth-token", project_ref)
}

/// Add `gotrue_meta_security.captcha_token` to a request body.
fn add_captcha(body: &mut JsonValue, captcha_token: Option<&str>) {
    if let Some(token) = captcha_token {
        body["gotrue_meta_security"] = json!({ "captcha_token": token });
    }
}

/// `seg` as `Url` will have it: ASCII tab, LF and CR deleted (its parser
/// strips them from any input). `url_for` checks this text for `.` / `..`
/// and `build_url` pushes it, so the two always agree.
fn url_segment_text(seg: &str) -> std::borrow::Cow<'_, str> {
    if seg.contains(['\t', '\n', '\r']) {
        std::borrow::Cow::Owned(seg.replace(['\t', '\n', '\r'], ""))
    } else {
        std::borrow::Cow::Borrowed(seg)
    }
}

/// Build `base/seg1/seg2/...`, percent-encoding each segment.
///
/// Segments must already be validated (`url_for`): `PathSegmentsMut::push`
/// silently drops `.` and `..`, and would turn `".\t."` into `..` (see
/// [`url_segment_text`]).
fn build_url(base: &Url, segments: &[&str]) -> Url {
    let mut url = base.clone();
    {
        let mut path = url
            .path_segments_mut()
            .expect("base_url is checked to be a base when the client is built");
        path.pop_if_empty();
        for seg in segments {
            path.push(&url_segment_text(seg));
        }
    }
    url
}

/// Unix time in seconds. Uses `time` (which works on wasm32 through its
/// `wasm-bindgen` feature; `std::time::SystemTime::now()` panics there).
pub(crate) fn now_secs() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

/// GoTrue does not always send `expires_at`; derive it from `expires_in` so
/// auto-refresh knows when the session expires. Saturating: a server could
/// send an `expires_in` near `i64::MAX`.
fn fill_expires_at(session: &mut Session) {
    if session.expires_at.is_none() {
        session.expires_at = Some(now_secs().saturating_add(session.expires_in.max(0)));
    }
}

/// Parse a GoTrue error body (at most 64 KiB of it) into `AuthError::Api`.
pub(crate) async fn parse_gotrue_error(status: u16, resp: reqwest::Response) -> AuthError {
    let body = read_error_body(resp).await;
    match serde_json::from_slice::<GoTrueErrorResponse>(&body) {
        Ok(err_resp) => AuthError::from_gotrue_response(status, err_resp),
        Err(_) => AuthError::api(status, format!("HTTP {}", status), None),
    }
}

async fn handle_session_response(resp: reqwest::Response) -> Result<Session, AuthError> {
    let status = resp.status().as_u16();
    if status >= 400 {
        return Err(parse_gotrue_error(status, resp).await);
    }
    let mut session: Session = resp.json().await?;
    fill_expires_at(&mut session);
    Ok(session)
}

/// POST `/token?grant_type=refresh_token`, within `timeout` unless the
/// transport has a total timeout of its own (see
/// [`REFRESH_REQUEST_TIMEOUT`]).
async fn refresh_request(
    http: &HttpClient,
    base_url: &Url,
    refresh_token: &str,
    timeout: std::time::Duration,
) -> Result<Session, AuthError> {
    let body = json!({
        "refresh_token": refresh_token,
    });
    let mut url = build_url(base_url, &["token"]);
    url.query_pairs_mut()
        .append_pair("grant_type", "refresh_token");
    let mut request = http.post(url).json(&body);
    if http.timeout().is_none() {
        request = request.timeout(timeout);
    }
    let resp = request.send().await?;
    handle_session_response(resp).await
}

/// The error of a machine completion of the wrong shape. The machine is
/// deterministic and completes every command with the shape its `Command`
/// documents, so this is unreachable in practice; it is an error rather
/// than a panic because a library must not take the caller down.
fn unexpected_completion(got: &dyn std::fmt::Debug) -> AuthError {
    tracing::error!(?got, "unexpected completion from the token machine");
    AuthError::InvalidConfig("unexpected completion from the auth session driver".to_string())
}

/// Whether a refresh error means the refresh token itself is no good, so
/// retrying cannot help.
pub(crate) fn is_invalid_refresh_token(err: &AuthError) -> bool {
    match err {
        AuthError::Api {
            status,
            error_code,
            message,
            ..
        } => {
            let code_says_invalid = matches!(
                error_code,
                Some(AuthErrorCode::RefreshTokenNotFound)
                    | Some(AuthErrorCode::SessionNotFound)
                    | Some(AuthErrorCode::OAuthInvalidGrant)
            ) || matches!(
                error_code,
                Some(AuthErrorCode::Unknown(c))
                    if c == "refresh_token_already_used"
                        || c == "session_expired"
                        || c == "invalid_grant"
                        || c == "user_not_found"
                        || c == "user_banned"
            );
            let message_says_invalid = message.contains("Invalid Refresh Token");
            matches!(status, 400 | 401 | 403 | 404) && (code_says_invalid || message_says_invalid)
        }
        _ => false,
    }
}

/// `all` holds every factor; `totp`, `phone` and `webauthn` only the
/// verified ones of that type (like `supabase-js` `listFactors`).
fn categorize_factors(all: Vec<Factor>) -> MfaListFactorsResponse {
    let verified_of = |kind: &str| -> Vec<Factor> {
        all.iter()
            .filter(|f| f.factor_type == kind && f.status == "verified")
            .cloned()
            .collect()
    };
    MfaListFactorsResponse {
        totp: verified_of("totp"),
        phone: verified_of("phone"),
        webauthn: verified_of("webauthn"),
        all,
    }
}

/// AAL from the token's `aal` claim (falling back to `amr`) and the user's
/// verified factors (like `supabase-js` `getAuthenticatorAssuranceLevel`).
fn assurance_level_from_claims(
    claims: &JsonValue,
    factors: &[Factor],
) -> AuthenticatorAssuranceLevelInfo {
    let amr: Vec<AmrEntry> = claims
        .get("amr")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();
    let current_level = match claims.get("aal").and_then(JsonValue::as_str) {
        Some("aal1") => Some(AuthenticatorAssuranceLevel::Aal1),
        Some("aal2") => Some(AuthenticatorAssuranceLevel::Aal2),
        _ if amr.is_empty() => None,
        // No `aal` claim (older GoTrue): infer it from the methods used.
        _ => {
            let has_mfa_amr = amr.iter().any(|e| {
                matches!(
                    e.method.as_str(),
                    "totp" | "phone" | "webauthn" | "mfa/totp" | "mfa/phone" | "mfa/webauthn"
                )
            });
            Some(if has_mfa_amr {
                AuthenticatorAssuranceLevel::Aal2
            } else {
                AuthenticatorAssuranceLevel::Aal1
            })
        }
    };
    let has_verified_factor = factors.iter().any(|f| f.status == "verified");
    let next_level = if has_verified_factor {
        Some(AuthenticatorAssuranceLevel::Aal2)
    } else {
        current_level
    };
    AuthenticatorAssuranceLevelInfo {
        current_level,
        next_level,
        current_authentication_methods: amr,
    }
}

/// Extract query + fragment parameters from an auth redirect URL.
///
/// When a key appears in both the query string and the fragment, the fragment
/// value wins (per the Supabase Auth redirect URL specification).
fn extract_redirect_param_maps(
    url: &Url,
) -> (
    std::collections::HashMap<String, String>,
    std::collections::HashMap<String, String>,
) {
    let mut query = std::collections::HashMap::new();
    for (k, v) in url.query_pairs() {
        query.insert(k.into_owned(), v.into_owned());
    }
    let mut frag = std::collections::HashMap::new();
    if let Some(f) = url.fragment() {
        for (k, v) in url::form_urlencoded::parse(f.as_bytes()) {
            frag.insert(k.into_owned(), v.into_owned());
        }
    }
    (query, frag)
}

fn redirect_error_from_map(
    params: &std::collections::HashMap<String, String>,
) -> Option<AuthError> {
    if params.contains_key("error")
        || params.contains_key("error_code")
        || params.contains_key("error_description")
    {
        let code_str = params
            .get("error_code")
            .or_else(|| params.get("error"))
            .filter(|s| !s.is_empty());
        let message = params
            .get("error_description")
            .or_else(|| params.get("error"))
            .or_else(|| params.get("error_code"))
            .cloned()
            .unwrap_or_else(|| "Authentication redirect error".to_string());
        let error_code = code_str.map(|c| AuthErrorCode::from(c.as_str()));
        Some(AuthError::api(400, message, error_code))
    } else {
        None
    }
}

/// Auth redirect parameter names stripped from `window.location` after a
/// browser redirect is handled so page reloads do not replay it.
#[cfg(target_arch = "wasm32")]
const REDIRECT_PARAM_KEYS: &[&str] = &[
    "code",
    "sb_flow_id",
    "access_token",
    "refresh_token",
    "token_type",
    "expires_in",
    "expires_at",
    "provider_token",
    "provider_refresh_token",
    "type",
    "message",
    "error",
    "error_code",
    "error_description",
    "sb",
];

#[cfg(target_arch = "wasm32")]
fn browser_location_href() -> Option<String> {
    web_sys::window().and_then(|w| w.location().href().ok())
}

#[cfg(target_arch = "wasm32")]
fn strip_browser_redirect_params(href: &str) {
    let Ok(mut parsed) = Url::parse(href) else {
        return;
    };
    let kept_query: Vec<(String, String)> = parsed
        .query_pairs()
        .filter(|(k, _)| !REDIRECT_PARAM_KEYS.contains(&k.as_ref()))
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    if kept_query.is_empty() {
        parsed.set_query(None);
    } else {
        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in kept_query {
            ser.append_pair(&k, &v);
        }
        let qs = ser.finish();
        parsed.set_query(Some(&qs));
    }
    if let Some(frag) = parsed.fragment() {
        let kept_frag: Vec<(String, String)> = url::form_urlencoded::parse(frag.as_bytes())
            .filter(|(k, _)| !REDIRECT_PARAM_KEYS.contains(&k.as_ref()))
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        if kept_frag.is_empty() {
            parsed.set_fragment(None);
        } else {
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            for (k, v) in kept_frag {
                ser.append_pair(&k, &v);
            }
            let fs = ser.finish();
            parsed.set_fragment(Some(&fs));
        }
    }
    if let Some(window) = web_sys::window() {
        if let Ok(history) = window.history() {
            let _ = history.replace_state_with_url(
                &wasm_bindgen::JsValue::NULL,
                "",
                Some(parsed.as_str()),
            );
        }
    }
}

/// White-box views of the token machine for the unit tests (the
/// behaviour-level tests below reach the machine only through the public
/// API; these let them wait for, and assert on, its internal state).
#[cfg(all(test, not(target_arch = "wasm32")))] // tokio / wiremock: native-only dev-dependencies
impl AuthClient {
    /// A refresh request is in flight (callers may be queued behind it).
    fn refresh_in_flight(&self) -> bool {
        self.inner.tokens.with_machine(|m| m.flight().is_some())
    }

    /// The auto-refresh loop is sleeping until a deadline.
    fn auto_refresh_deadline_armed(&self) -> bool {
        self.inner
            .tokens
            .with_machine(|m| m.poll_timeout().is_some())
    }

    /// Whether `refresh_token` is one the stored session's chain rotated
    /// away from.
    fn is_spent_refresh_token(&self, refresh_token: &str) -> bool {
        self.inner
            .tokens
            .with_machine(|m| m.is_spent(refresh_token))
    }

    /// The spent digests, oldest first.
    fn spent_refresh_tokens(&self) -> Vec<crate::token_machine::RefreshTokenDigest> {
        self.inner
            .tokens
            .with_machine(|m| m.spent().iter().copied().collect())
    }

    /// Record `refresh_token` as spent.
    fn remember_spent_refresh_token(&self, refresh_token: &str) {
        self.inner
            .tokens
            .with_machine_mut(|m| m.remember_spent(refresh_token))
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))] // tokio / wiremock: native-only dev-dependencies
mod tests {
    use super::*;
    use crate::token_machine::{refresh_token_digest, SPENT_REFRESH_TOKEN_HISTORY};

    #[tokio::test]
    async fn test_oauth_url_google() {
        let client = AuthClient::new("https://example.supabase.co", "test-key").unwrap();
        let url = client
            .get_oauth_sign_in_url(OAuthProvider::Google, None, None)
            .await
            .unwrap();
        assert!(!url.contains("code_challenge"), "{}", url);
        assert!(url.contains("/auth/v1/authorize"));
        assert!(url.contains("provider=google"));
    }

    #[tokio::test]
    async fn test_oauth_url_with_redirect_and_scopes() {
        let client = AuthClient::new("https://example.supabase.co", "test-key").unwrap();
        let url = client
            .get_oauth_sign_in_url(
                OAuthProvider::GitHub,
                Some("https://myapp.com/callback"),
                Some("read:user"),
            )
            .await
            .unwrap();
        assert!(url.contains("provider=github"));
        assert!(url.contains("redirect_to="));
        assert!(url.contains("scopes="));
    }

    #[tokio::test]
    async fn test_oauth_url_custom_provider() {
        let client = AuthClient::new("https://example.supabase.co", "test-key").unwrap();
        let url = client
            .get_oauth_sign_in_url(OAuthProvider::Custom("myidp".into()), None, None)
            .await
            .unwrap();
        assert!(url.contains("provider=myidp"));
    }

    #[test]
    fn test_url_building() {
        let client = AuthClient::new("https://example.supabase.co", "test-key").unwrap();
        let url = client.fixed_url(&["signup"]);
        assert_eq!(url.path(), "/auth/v1/signup");
        assert!(url.query().is_none());

        let url = client.fixed_url_with_query(&["token"], &[("grant_type", "password")]);
        assert_eq!(url.path(), "/auth/v1/token");
        assert_eq!(url.query(), Some("grant_type=password"));

        let url = client.url_for(&["factors", "a/b?c#d", "verify"]).unwrap();
        assert_eq!(url.path(), "/auth/v1/factors/a%2Fb%3Fc%23d/verify");
        assert!(url.query().is_none());
        for bad in ["", ".", ".."] {
            assert!(matches!(
                client.url_for(&["factors", bad]),
                Err(AuthError::InvalidInput(_))
            ));
        }
    }

    #[test]
    fn test_url_building_trailing_slash() {
        let client = AuthClient::new("https://example.supabase.co/", "test-key").unwrap();
        let url = client.fixed_url(&["signup"]);
        assert_eq!(url.path(), "/auth/v1/signup");
    }

    #[test]
    fn test_base_url() {
        let client = AuthClient::new("https://example.supabase.co", "test-key").unwrap();
        assert_eq!(client.base_url().path(), "/auth/v1");
    }

    #[test]
    fn default_storage_key_uses_project_ref() {
        let client = AuthClient::new("https://abcdefgh.supabase.co", "test-key").unwrap();
        assert_eq!(client.storage_key(), "sb-abcdefgh-auth-token");
        let client = AuthClient::new("http://localhost:54321", "test-key").unwrap();
        assert_eq!(client.storage_key(), "sb-localhost-auth-token");
        let client = AuthClient::new("http://127.0.0.1:54321", "test-key").unwrap();
        assert_eq!(client.storage_key(), "sb-127-auth-token");
        let client = AuthClient::with_options(
            "https://abcdefgh.supabase.co",
            "test-key",
            AuthClientOptions::new()
                .storage_key("my-app-session")
                .flow_type(FlowType::Pkce),
        )
        .unwrap();
        assert_eq!(client.storage_key(), "my-app-session");
        assert_eq!(client.flow_type(), FlowType::Pkce);
        assert!(matches!(
            AuthClient::with_options(
                "https://abcdefgh.supabase.co",
                "test-key",
                AuthClientOptions::new().storage_key(""),
            ),
            Err(AuthError::InvalidConfig(_))
        ));
    }

    // ─── PKCE Tests ──────────────────────────────────────────

    #[test]
    fn test_generate_pkce_pair() {
        let pair = AuthClient::generate_pkce_pair();
        // Verifier should be 43 chars (32 bytes base64url no padding)
        assert_eq!(pair.verifier.as_str().len(), 43);
        // Challenge should be 43 chars (32 bytes SHA256 → base64url no padding)
        assert_eq!(pair.challenge.as_str().len(), 43);
        // They should be different
        assert_ne!(pair.verifier.as_str(), pair.challenge.as_str());
    }

    #[test]
    fn test_pkce_pair_is_deterministic_for_same_verifier() {
        // Verify the S256 challenge is correctly computed
        use sha2::{Digest, Sha256};
        let pair = AuthClient::generate_pkce_pair();
        let hash = Sha256::digest(pair.verifier.as_str().as_bytes());
        let expected_challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hash);
        assert_eq!(pair.challenge.as_str(), expected_challenge);
    }

    #[test]
    fn test_pkce_pairs_are_unique() {
        let pair1 = AuthClient::generate_pkce_pair();
        let pair2 = AuthClient::generate_pkce_pair();
        assert_ne!(pair1.verifier.as_str(), pair2.verifier.as_str());
        assert_ne!(pair1.challenge.as_str(), pair2.challenge.as_str());
    }

    // ─── OAuth Authorize URL Tests ───────────────────────────

    #[test]
    fn test_build_oauth_authorize_url_basic() {
        let client = AuthClient::new("https://example.supabase.co", "test-key").unwrap();
        let params = OAuthAuthorizeUrlParams::new("client-abc", "https://app.com/callback");
        let url = client.build_oauth_authorize_url(&params);
        assert!(url.contains("/auth/v1/oauth/authorize"));
        assert!(url.contains("client_id=client-abc"));
        assert!(url.contains("redirect_uri="));
        assert!(url.contains("response_type=code"));
    }

    #[test]
    fn test_build_oauth_authorize_url_with_scope_and_state() {
        let client = AuthClient::new("https://example.supabase.co", "test-key").unwrap();
        let params = OAuthAuthorizeUrlParams::new("client-abc", "https://app.com/callback")
            .scope("openid profile")
            .state("csrf-token");
        let url = client.build_oauth_authorize_url(&params);
        assert!(url.contains("scope=openid+profile"));
        assert!(url.contains("state=csrf-token"));
    }

    #[test]
    fn test_build_oauth_authorize_url_with_pkce() {
        let client = AuthClient::new("https://example.supabase.co", "test-key").unwrap();
        let pkce = AuthClient::generate_pkce_pair();
        let params = OAuthAuthorizeUrlParams::new("client-abc", "https://app.com/callback")
            .pkce(&pkce.challenge);
        let url = client.build_oauth_authorize_url(&params);
        assert!(url.contains(&format!("code_challenge={}", pkce.challenge.as_str())));
        assert!(url.contains("code_challenge_method=S256"));
    }

    // ─── Session State Tests ────────────────────────────────

    #[tokio::test]
    async fn test_new_client_has_no_session() {
        let client = AuthClient::new("https://example.supabase.co", "test-key").unwrap();
        assert!(client.get_session().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn test_set_session_stores() {
        let client = AuthClient::new("https://example.supabase.co", "test-key").unwrap();
        let session = make_test_session();
        client.set_session_unchecked(session.clone()).await;
        let stored = client.get_session().await.unwrap().unwrap();
        assert_eq!(stored.access_token, session.access_token);
    }

    #[tokio::test]
    async fn test_clear_session() {
        let client = AuthClient::new("https://example.supabase.co", "test-key").unwrap();
        client.set_session_unchecked(make_test_session()).await;
        assert!(client.get_session().await.unwrap().is_some());
        client.clear_session().await;
        assert!(client.get_session().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn test_event_emitted_on_set_session() {
        let client = AuthClient::new("https://example.supabase.co", "test-key").unwrap();
        let mut sub = client.on_auth_state_change();
        client.set_session_unchecked(make_test_session()).await;
        let timeout = std::time::Duration::from_millis(100);
        // The first event is always the initial session, as it is when first awaited.
        let initial = tokio::time::timeout(timeout, sub.next())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(initial.event, AuthChangeEvent::InitialSession);
        assert!(initial.session.is_some());
        let event = tokio::time::timeout(timeout, sub.next())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(event.event, AuthChangeEvent::SignedIn);
        assert!(event.session.is_some());
    }

    #[tokio::test]
    async fn test_event_emitted_on_clear_session() {
        let client = AuthClient::new("https://example.supabase.co", "test-key").unwrap();
        let mut sub = client.on_auth_state_change();
        client.clear_session().await;
        let timeout = std::time::Duration::from_millis(100);
        let initial = tokio::time::timeout(timeout, sub.next())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(initial.event, AuthChangeEvent::InitialSession);
        assert!(initial.session.is_none());
        let event = tokio::time::timeout(timeout, sub.next())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(event.event, AuthChangeEvent::SignedOut);
        assert!(event.session.is_none());
    }

    #[tokio::test]
    async fn test_multiple_subscribers() {
        let client = AuthClient::new("https://example.supabase.co", "test-key").unwrap();
        let mut sub1 = client.on_auth_state_change();
        let mut sub2 = client.on_auth_state_change();
        client.set_session_unchecked(make_test_session()).await;

        let timeout = std::time::Duration::from_millis(100);
        for sub in [&mut sub1, &mut sub2] {
            let initial = tokio::time::timeout(timeout, sub.next())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(initial.event, AuthChangeEvent::InitialSession);
            let e = tokio::time::timeout(timeout, sub.next())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(e.event, AuthChangeEvent::SignedIn);
        }
    }

    #[tokio::test]
    async fn initial_session_is_delivered_once_per_subscription() {
        let client = AuthClient::new("https://example.supabase.co", "test-key").unwrap();
        // Subscribed before any session exists; awaited after sign-in.
        let mut early = client.on_auth_state_change();
        client.set_session_unchecked(make_test_session()).await;
        let mut late = client.on_auth_state_change();
        let timeout = std::time::Duration::from_millis(100);
        let e = tokio::time::timeout(timeout, early.next())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(e.event, AuthChangeEvent::InitialSession);
        assert!(e.session.is_some());
        let e = tokio::time::timeout(timeout, early.next())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(e.event, AuthChangeEvent::SignedIn);
        let e = tokio::time::timeout(timeout, late.next())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(e.event, AuthChangeEvent::InitialSession);
        assert!(e.session.is_some());
        // Nothing else is pending for the late subscriber.
        assert!(tokio::time::timeout(timeout, late.next()).await.is_err());
    }

    #[tokio::test]
    async fn test_no_session_error() {
        let client = AuthClient::new("https://example.supabase.co", "test-key").unwrap();
        let err = client.get_session_user().await.unwrap_err();
        assert!(matches!(err, AuthError::NoSession));
    }

    #[tokio::test]
    async fn test_should_refresh_logic() {
        use crate::token_machine::should_refresh;
        let margin = std::time::Duration::from_secs(60);
        let now = token_driver::now();
        let at = |expires_at: Option<i64>| {
            let mut session = make_test_session();
            session.expires_at = expires_at;
            TokenSet::from_session(session)
        };

        // Session with expires_at in the past → should refresh
        assert!(should_refresh(&at(Some(0)), margin, now));

        // Session with no expires_at → should not refresh
        assert!(!should_refresh(&at(None), margin, now));

        // Session expiring far in the future → should not refresh
        let future = now_secs() + 3600;
        assert!(!should_refresh(&at(Some(future)), margin, now));

        // Session expiring within margin → should refresh
        let soon = now_secs() + 30;
        assert!(should_refresh(&at(Some(soon)), margin, now));
    }

    /// Helper to create a test session for unit tests.
    fn make_test_session() -> Session {
        Session {
            access_token: "test-access-token".to_string(),
            refresh_token: "test-refresh-token".to_string(),
            expires_in: 3600,
            expires_at: Some(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs() as i64
                    + 3600,
            ),
            token_type: "bearer".to_string(),
            user: User {
                id: "test-user-id".to_string(),
                aud: Some("authenticated".to_string()),
                role: Some("authenticated".to_string()),
                email: Some("test@example.com".to_string()),
                phone: None,
                email_confirmed_at: None,
                phone_confirmed_at: None,
                confirmation_sent_at: None,
                recovery_sent_at: None,
                last_sign_in_at: None,
                created_at: None,
                updated_at: None,
                user_metadata: None,
                app_metadata: None,
                identities: None,
                factors: None,
                is_anonymous: None,
            },
        }
    }

    // ─── decode_claims_unverified Tests ─────────────────────

    #[test]
    fn test_get_claims_valid_jwt() {
        // Create a minimal JWT: header.payload.signature
        // payload = {"sub":"user-123","email":"test@example.com","role":"authenticated"}
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(r#"{"sub":"user-123","email":"test@example.com","role":"authenticated"}"#);
        let token = format!("eyJhbGciOiJIUzI1NiJ9.{}.fake-signature", payload);
        let claims = AuthClient::decode_claims_unverified(&token).unwrap();
        assert_eq!(claims["sub"], "user-123");
        assert_eq!(claims["email"], "test@example.com");
        assert_eq!(claims["role"], "authenticated");
    }

    #[test]
    fn test_get_claims_invalid_format() {
        let err = AuthClient::decode_claims_unverified("not-a-jwt").unwrap_err();
        assert!(matches!(err, AuthError::InvalidToken(_)));
    }

    #[test]
    fn test_get_claims_invalid_base64() {
        let err = AuthClient::decode_claims_unverified("a.!!!invalid!!!.c").unwrap_err();
        assert!(matches!(err, AuthError::InvalidToken(_)));
    }

    #[test]
    fn test_get_claims_invalid_json() {
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("not json");
        let token = format!("a.{}.c", payload);
        let err = AuthClient::decode_claims_unverified(&token).unwrap_err();
        assert!(matches!(err, AuthError::InvalidToken(_)));
    }

    // ─── Web3 Type Tests ────────────────────────────────────

    #[test]
    fn test_web3_chain_serialization() {
        assert_eq!(
            serde_json::to_string(&Web3Chain::Ethereum).unwrap(),
            "\"ethereum\""
        );
        assert_eq!(
            serde_json::to_string(&Web3Chain::Solana).unwrap(),
            "\"solana\""
        );
    }

    #[test]
    fn test_web3_chain_display() {
        assert_eq!(Web3Chain::Ethereum.to_string(), "ethereum");
        assert_eq!(Web3Chain::Solana.to_string(), "solana");
    }

    #[test]
    fn test_web3_sign_in_params() {
        let params = Web3SignInParams::new(
            Web3Chain::Ethereum,
            "0x1234567890abcdef",
            "Sign this message",
            "0xsignature",
            "random-nonce",
        );
        assert_eq!(params.chain, Web3Chain::Ethereum);
        assert_eq!(params.address, "0x1234567890abcdef");
        let json = serde_json::to_value(&params).unwrap();
        assert_eq!(json["chain"], "ethereum");
        assert_eq!(json["address"], "0x1234567890abcdef");
    }

    // ─── Captcha Body Structure Tests ───────────────────────

    #[test]
    fn test_captcha_body_structure() {
        let mut body = json!({
            "email": "test@example.com",
            "password": "pass",
        });
        let token = "captcha-abc-123";
        body["gotrue_meta_security"] = json!({ "captcha_token": token });

        assert_eq!(
            body["gotrue_meta_security"]["captcha_token"],
            "captcha-abc-123"
        );
        assert_eq!(body["email"], "test@example.com");
    }

    // ─── Wiremock Tests ──────────────────────────────────────

    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// Helper: create an AuthClient pointing at the given mock server.
    fn mock_auth(server: &MockServer) -> AuthClient {
        AuthClient::new(&server.uri(), "test-anon-key").unwrap()
    }

    /// Helper: build a valid session JSON response body.
    fn session_json() -> serde_json::Value {
        json!({
            "access_token": "mock-access-token",
            "refresh_token": "mock-refresh-token",
            "expires_in": 3600,
            "expires_at": 9999999999i64,
            "token_type": "bearer",
            "user": {
                "id": "user-123",
                "aud": "authenticated",
                "role": "authenticated",
                "email": "test@example.com"
            }
        })
    }

    // ─── Sign-Up Error ──────────────────────────────────────

    #[tokio::test]
    async fn wiremock_sign_up_422_error() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/signup"))
            .respond_with(ResponseTemplate::new(422).set_body_json(json!({
                "msg": "Password should be at least 6 characters",
                "error_code": "weak_password"
            })))
            .mount(&server)
            .await;

        let auth = mock_auth(&server);
        let err = auth
            .sign_up_with_email("user@test.com", "short")
            .await
            .unwrap_err();
        match err {
            AuthError::Api {
                status,
                message,
                error_code,
                ..
            } => {
                assert_eq!(status, 422);
                assert_eq!(message, "Password should be at least 6 characters");
                assert_eq!(error_code, Some(crate::error::AuthErrorCode::WeakPassword));
            }
            other => panic!("Expected Api error, got: {:?}", other),
        }
    }

    // ─── Sign-In Error ──────────────────────────────────────

    #[tokio::test]
    async fn wiremock_sign_in_invalid_credentials() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/token"))
            .and(query_param("grant_type", "password"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "msg": "Invalid login credentials",
                "error_code": "invalid_credentials"
            })))
            .mount(&server)
            .await;

        let auth = mock_auth(&server);
        let err = auth
            .sign_in_with_password_email("wrong@test.com", "badpass")
            .await
            .unwrap_err();
        match err {
            AuthError::Api {
                status,
                message,
                error_code,
                ..
            } => {
                assert_eq!(status, 400);
                assert_eq!(message, "Invalid login credentials");
                assert_eq!(
                    error_code,
                    Some(crate::error::AuthErrorCode::InvalidCredentials)
                );
            }
            other => panic!("Expected Api error, got: {:?}", other),
        }
    }

    // ─── Token Refresh Error ────────────────────────────────

    #[tokio::test]
    async fn wiremock_token_refresh_error() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/token"))
            .and(query_param("grant_type", "refresh_token"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "msg": "Invalid Refresh Token: Already Used",
                "error_code": "refresh_token_not_found"
            })))
            .mount(&server)
            .await;

        let auth = mock_auth(&server);
        let err = auth.refresh_session("expired-token").await.unwrap_err();
        match err {
            AuthError::Api {
                status,
                message,
                error_code,
                ..
            } => {
                assert_eq!(status, 400);
                assert!(message.contains("Already Used"));
                assert_eq!(
                    error_code,
                    Some(crate::error::AuthErrorCode::RefreshTokenNotFound)
                );
            }
            other => panic!("Expected Api error, got: {:?}", other),
        }
    }

    // ─── Password Reset Error ───────────────────────────────

    #[tokio::test]
    async fn wiremock_password_reset_error() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/recover"))
            .respond_with(ResponseTemplate::new(429).set_body_json(json!({
                "msg": "Rate limit exceeded",
                "error_code": "over_request_rate_limit"
            })))
            .mount(&server)
            .await;

        let auth = mock_auth(&server);
        let err = auth
            .reset_password_for_email("user@test.com", None)
            .await
            .unwrap_err();
        match err {
            AuthError::Api {
                status,
                message,
                error_code,
                ..
            } => {
                assert_eq!(status, 429);
                assert_eq!(message, "Rate limit exceeded");
                assert_eq!(
                    error_code,
                    Some(crate::error::AuthErrorCode::OverRequestRateLimit)
                );
            }
            other => panic!("Expected Api error, got: {:?}", other),
        }
    }

    // ─── Verify OTP Error ───────────────────────────────────

    #[tokio::test]
    async fn wiremock_verify_otp_error() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/verify"))
            .respond_with(ResponseTemplate::new(403).set_body_json(json!({
                "msg": "Token has expired or is invalid",
                "error_code": "otp_expired"
            })))
            .mount(&server)
            .await;

        let auth = mock_auth(&server);
        let params = crate::params::VerifyOtpParams {
            token: "999999".to_string(),
            otp_type: OtpType::Email,
            email: Some("user@test.com".to_string()),
            phone: None,
            token_hash: None,
        };
        let err = auth.verify_otp(params).await.unwrap_err();
        match err {
            AuthError::Api {
                status,
                message,
                error_code,
                ..
            } => {
                assert_eq!(status, 403);
                assert!(message.contains("expired"));
                assert_eq!(error_code, Some(crate::error::AuthErrorCode::OtpExpired));
            }
            other => panic!("Expected Api error, got: {:?}", other),
        }
    }

    // ─── Admin API Error ────────────────────────────────────

    #[tokio::test]
    async fn wiremock_admin_list_users_error() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/auth/v1/admin/users"))
            .respond_with(ResponseTemplate::new(401).set_body_json(json!({
                "msg": "Invalid API key"
            })))
            .mount(&server)
            .await;

        let auth = mock_auth(&server);
        let admin = auth.admin();
        let err = admin.list_users(None, None).await.unwrap_err();
        match err {
            AuthError::Api {
                status, message, ..
            } => {
                assert_eq!(status, 401);
                assert_eq!(message, "Invalid API key");
            }
            other => panic!("Expected Api error, got: {:?}", other),
        }
    }

    #[tokio::test]
    async fn wiremock_admin_delete_user_error() {
        let server = MockServer::start().await;
        Mock::given(method("DELETE"))
            .and(path("/auth/v1/admin/users/nonexistent-id"))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({
                "msg": "User not found",
                "error_code": "user_not_found"
            })))
            .mount(&server)
            .await;

        let auth = mock_auth(&server);
        let admin = auth.admin();
        let err = admin.delete_user("nonexistent-id").await.unwrap_err();
        match err {
            AuthError::Api {
                status, message, ..
            } => {
                assert_eq!(status, 404);
                assert_eq!(message, "User not found");
            }
            other => panic!("Expected Api error, got: {:?}", other),
        }
    }

    // ─── SSO Error ──────────────────────────────────────────

    #[tokio::test]
    async fn wiremock_sso_sign_in_error() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/sso"))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({
                "msg": "No SSO provider found for domain",
                "error_code": "sso_provider_not_found"
            })))
            .mount(&server)
            .await;

        let auth = mock_auth(&server);
        let params = crate::params::SsoSignInParams::domain("unknown.com");
        let err = auth.sign_in_with_sso(params).await.unwrap_err();
        match err {
            AuthError::Api {
                status,
                message,
                error_code,
                ..
            } => {
                assert_eq!(status, 404);
                assert!(message.contains("SSO provider"));
                assert_eq!(
                    error_code,
                    Some(crate::error::AuthErrorCode::SsoProviderNotFound)
                );
            }
            other => panic!("Expected Api error, got: {:?}", other),
        }
    }

    // ─── Identity Link Error ────────────────────────────────

    #[tokio::test]
    async fn wiremock_link_identity_error() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/auth/v1/user/identities/authorize"))
            .respond_with(ResponseTemplate::new(422).set_body_json(json!({
                "msg": "Identity already exists",
                "error_code": "identity_already_exists"
            })))
            .mount(&server)
            .await;

        let auth = mock_auth(&server);
        let err = auth
            .link_identity("access-token", OAuthProvider::Google)
            .await
            .unwrap_err();
        match err {
            AuthError::Api {
                status,
                message,
                error_code,
                ..
            } => {
                assert_eq!(status, 422);
                assert!(message.contains("Identity already exists"));
                assert_eq!(
                    error_code,
                    Some(crate::error::AuthErrorCode::IdentityAlreadyExists)
                );
            }
            other => panic!("Expected Api error, got: {:?}", other),
        }
    }

    // ─── Identity Unlink Error ──────────────────────────────

    #[tokio::test]
    async fn wiremock_unlink_identity_error() {
        let server = MockServer::start().await;
        Mock::given(method("DELETE"))
            .and(path("/auth/v1/user/identities/identity-123"))
            .respond_with(ResponseTemplate::new(422).set_body_json(json!({
                "msg": "Unlinking this identity is not allowed",
                "error_code": "single_identity_not_deletable"
            })))
            .mount(&server)
            .await;

        let auth = mock_auth(&server);
        let err = auth
            .unlink_identity("access-token", "identity-123")
            .await
            .unwrap_err();
        match err {
            AuthError::Api {
                status,
                message,
                error_code,
                ..
            } => {
                assert_eq!(status, 422);
                assert!(message.contains("not allowed"));
                assert_eq!(
                    error_code,
                    Some(crate::error::AuthErrorCode::SingleIdentityNotDeletable)
                );
            }
            other => panic!("Expected Api error, got: {:?}", other),
        }
    }

    // ─── Sign-In Success ────────────────────────────────────

    #[tokio::test]
    async fn wiremock_sign_in_success_stores_session() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/token"))
            .and(query_param("grant_type", "password"))
            .respond_with(ResponseTemplate::new(200).set_body_json(session_json()))
            .mount(&server)
            .await;

        let auth = mock_auth(&server);
        let session = auth
            .sign_in_with_password_email("test@example.com", "password123")
            .await
            .unwrap();
        assert_eq!(session.access_token, "mock-access-token");
        assert_eq!(session.user.id, "user-123");

        // Verify session is stored
        let stored = auth.get_session().await.unwrap().unwrap();
        assert_eq!(stored.access_token, "mock-access-token");
    }

    // ─── Sign-Out Error ─────────────────────────────────────

    #[tokio::test]
    async fn wiremock_sign_out_error() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/logout"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "msg": "Bad request"
            })))
            .mount(&server)
            .await;

        // 401/403/404 are treated as "already signed out" (see
        // regression_sign_out_401_clears_stale_session); other errors surface.
        let auth = mock_auth(&server);
        let err = auth.sign_out("bad-token").await.unwrap_err();
        match err {
            AuthError::Api { status, .. } => {
                assert_eq!(status, 400);
            }
            other => panic!("Expected Api error, got: {:?}", other),
        }
    }

    // ─── Non-JSON error response fallback ───────────────────

    #[tokio::test]
    async fn wiremock_sign_in_non_json_error_body() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/token"))
            .and(query_param("grant_type", "password"))
            .respond_with(ResponseTemplate::new(500).set_body_string("Internal Server Error"))
            .mount(&server)
            .await;

        let auth = mock_auth(&server);
        let err = auth
            .sign_in_with_password_email("user@test.com", "pass")
            .await
            .unwrap_err();
        match err {
            AuthError::Api {
                status,
                message,
                error_code,
                ..
            } => {
                assert_eq!(status, 500);
                assert_eq!(message, "HTTP 500");
                assert!(error_code.is_none());
            }
            other => panic!("Expected Api error, got: {:?}", other),
        }
    }

    // ─── Regression tests (security audit) ───────────────────

    use std::time::Duration;
    use wiremock::matchers::any;

    async fn catch_all() -> MockServer {
        let s = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(&s)
            .await;
        s
    }

    /// `Url` deletes tab / LF / CR from its input *after*
    /// `PathSegmentsMut::push` has looked for `.` and `..`, so `".\t."`
    /// used to pass `url_for` and become a `..` segment:
    /// `admin().mfa_delete_factor(uid, ".\t.")` requested `DELETE
    /// /auth/v1/admin/users/<uid>/`.
    #[tokio::test]
    async fn regression_tab_and_newline_cannot_form_dot_segments() {
        let s = catch_all().await;
        let client = mock_auth(&s);
        for bad in [
            ".\t.", ".\n.", ".\r\n.", "..\r", "\r..", ".\t", "\t", "\n", "\t\r\n",
        ] {
            assert!(
                matches!(
                    client.url_for(&["factors", bad]),
                    Err(AuthError::InvalidInput(_))
                ),
                "{bad:?}"
            );
            assert!(
                matches!(
                    client.admin().mfa_delete_factor("u1", bad).await,
                    Err(AuthError::InvalidInput(_))
                ),
                "{bad:?} as factor id"
            );
            assert!(
                matches!(
                    client.admin().mfa_delete_factor(bad, "f1").await,
                    Err(AuthError::InvalidInput(_))
                ),
                "{bad:?} as user id"
            );
        }
        assert!(s.received_requests().await.unwrap().is_empty());
        // The characters are deleted (as `Url` does anyway), the rest of the
        // id is percent-encoded as before.
        let url = client.url_for(&["factors", "a\tb/c\n", "verify"]).unwrap();
        assert_eq!(url.path(), "/auth/v1/factors/ab%2Fc/verify");
        let url = client.url_for(&["factors", "...\t"]).unwrap();
        assert_eq!(url.path(), "/auth/v1/factors/...");
    }

    /// `expires_at` derived from `expires_in` saturates instead of
    /// overflowing on a huge `expires_in`.
    #[test]
    fn fill_expires_at_saturates_on_a_huge_expires_in() {
        let session_with = |expires_in: i64| -> Session {
            serde_json::from_value(json!({
                "access_token": "a", "refresh_token": "r", "expires_in": expires_in,
                "token_type": "bearer", "user": {"id": "u1"}
            }))
            .unwrap()
        };
        let mut session = session_with(i64::MAX);
        fill_expires_at(&mut session);
        assert_eq!(session.expires_at, Some(i64::MAX));

        let mut session = session_with(-5);
        let before = now_secs();
        fill_expires_at(&mut session);
        let at = session.expires_at.unwrap();
        assert!(at >= before && at <= now_secs(), "{at}");

        // An `expires_at` the server sent is kept.
        let mut session = poc_session("a", "r", Some(7));
        fill_expires_at(&mut session);
        assert_eq!(session.expires_at, Some(7));
    }

    /// A `/token` that never answers used to hold the single-flight refresh,
    /// and with it every `get_session()`, for as long as the server kept the
    /// connection open: the refresh request now has a total timeout when the
    /// transport has none, and timing out is transient (the session is kept,
    /// the next call retries).
    #[tokio::test]
    async fn stalled_refresh_times_out_as_a_transient_failure() {
        let s = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/token"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(poc_session_json("AT2", "RT2", None))
                    .set_delay(Duration::from_secs(30)),
            )
            .mount(&s)
            .await;
        let store = Arc::new(MemoryStore::new());
        store
            .set_item(
                "sb-127-auth-token",
                &poc_session_json("AT1", "RT1", Some(0)).to_string(),
            )
            .await
            .unwrap();
        let mut options = AuthClientOptions::new().storage(store.clone());
        options.refresh_timeout = Some(Duration::from_millis(200));
        let a = AuthClient::with_options(&s.uri(), "test-anon-key", options).unwrap();

        let err = tokio::time::timeout(Duration::from_secs(10), a.get_session())
            .await
            .expect("get_session must not hang on a stalled refresh")
            .unwrap_err();
        assert!(
            matches!(&err, AuthError::Http(e) if e.is_timeout()),
            "{err:?}"
        );
        // Transient: the session is kept (in memory and in the store), no
        // refresh is left in flight, and the next call retries.
        assert!(store.get_item("sb-127-auth-token").await.unwrap().is_some());
        assert!(!a.refresh_in_flight());
        s.reset().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/token"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(poc_session_json("AT2", "RT2", None)),
            )
            .mount(&s)
            .await;
        assert_eq!(a.get_session().await.unwrap().unwrap().access_token, "AT2");
        // The default, when nothing shortens it.
        assert_eq!(REFRESH_REQUEST_TIMEOUT, Duration::from_secs(30));
    }

    /// A transport with a total timeout of its own (`ClientBuilder::timeout`)
    /// keeps it: the refresh timeout is not layered over it.
    #[tokio::test]
    async fn a_transport_with_its_own_timeout_is_left_alone() {
        let s = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/token"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(poc_session_json("AT2", "RT2", None))
                    .set_delay(Duration::from_secs(30)),
            )
            .mount(&s)
            .await;
        let store = Arc::new(MemoryStore::new());
        store
            .set_item(
                "sb-127-auth-token",
                &poc_session_json("AT1", "RT1", Some(0)).to_string(),
            )
            .await
            .unwrap();
        let http = HttpClient::standalone(HeaderMap::new())
            .unwrap()
            .with_timeout(Some(Duration::from_millis(200)));
        let mut options = AuthClientOptions::new().storage(store);
        // Would mask the transport's 200 ms if it were applied.
        options.refresh_timeout = Some(Duration::from_secs(60));
        let a = AuthClient::with_http_client(&s.uri(), "test-anon-key", options, http).unwrap();
        let started = std::time::Instant::now();
        let err = tokio::time::timeout(Duration::from_secs(10), a.get_session())
            .await
            .expect("the transport's timeout must apply")
            .unwrap_err();
        assert!(
            matches!(&err, AuthError::Http(e) if e.is_timeout()),
            "{err:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    /// A client whose driver task is gone fails its operations at once
    /// instead of queueing them behind a task that will never run them.
    #[tokio::test]
    async fn operations_fail_fast_once_the_driver_task_is_stopped() {
        let s = catch_all().await;
        let a = mock_auth(&s);
        assert!(a.get_session().await.unwrap().is_none());
        a.inner.tokens.abort();
        let result = tokio::time::timeout(Duration::from_secs(5), a.get_session())
            .await
            .expect("a stopped driver must fail the call, not hang it");
        assert!(
            matches!(&result, Err(AuthError::InvalidConfig(m)) if m.contains("stopped")),
            "{result:?}"
        );
        // Detached steps do not panic either.
        a.start_auto_refresh();
        a.stop_auto_refresh();
    }

    /// Without a Tokio runtime nothing can be spawned: a detached step must
    /// not panic (it used to, leaving the task marked stopped), a waiting
    /// one must fail instead of hanging, and the task starts with the first
    /// operation made inside a runtime.
    #[test]
    fn without_a_runtime_steps_neither_panic_nor_hang() {
        use std::future::Future;
        use std::task::{Context, Poll, Waker};

        let a = AuthClient::new("https://example.supabase.co", "test-key").unwrap();
        a.start_auto_refresh();
        assert!(a.is_auto_refresh_running());
        {
            let mut fut = std::pin::pin!(a.get_session());
            match fut.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
                Poll::Ready(Err(AuthError::InvalidConfig(m))) => {
                    assert!(m.contains("Tokio runtime"), "{m}")
                }
                other => panic!("expected an immediate error, got {other:?}"),
            }
        }
        // Inside a runtime the task starts and runs what was queued.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            assert!(a.get_session().await.unwrap().is_none());
            assert!(a.is_auto_refresh_running());
        });
    }

    fn poc_session_json(access: &str, refresh: &str, expires_at: Option<i64>) -> serde_json::Value {
        let mut v = json!({
            "access_token": access, "refresh_token": refresh, "expires_in": 3600,
            "token_type": "bearer", "user": {"id": "u1"}
        });
        if let Some(e) = expires_at {
            v["expires_at"] = json!(e);
        }
        v
    }

    fn poc_session(access: &str, refresh: &str, expires_at: Option<i64>) -> Session {
        serde_json::from_value(poc_session_json(access, refresh, expires_at)).unwrap()
    }

    fn fast_refresh() -> AutoRefreshConfig {
        AutoRefreshConfig {
            check_interval: Duration::from_millis(20),
            refresh_margin: Duration::from_secs(60),
            max_retries: 3,
        }
    }

    /// Poll `cond` until it holds; fail the test after 10 s. Replaces fixed
    /// sleeps: the wait ends as soon as the awaited state is reached.
    async fn wait_for<F, Fut>(what: &str, mut cond: F)
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = bool>,
    {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !cond().await {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for {what}"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    async fn request_count(s: &MockServer) -> usize {
        s.received_requests().await.unwrap().len()
    }

    /// No auto-refresh loop is running and no refresh is in flight (so a
    /// refresh a cancelled loop had in flight has finished).
    fn refresh_loops_finished(a: &AuthClient) -> bool {
        !a.is_auto_refresh_running() && !a.refresh_in_flight()
    }

    /// Wait until any refresh in flight (and every caller queued behind it
    /// on the single-flight path) has finished. The queue is fair, so
    /// earlier waiters go first.
    async fn wait_for_in_flight_refresh(a: &AuthClient) {
        wait_for("the in-flight refresh to finish", || {
            std::future::ready(!a.refresh_in_flight())
        })
        .await;
    }

    #[tokio::test]
    async fn regression_admin_user_id_traversal_is_rejected() {
        let s = catch_all().await;
        let a = AuthClient::new(&s.uri(), "SERVICE_ROLE_KEY").unwrap();
        let admin = a.admin();
        let evil = "../../../../rest/v1/profiles?id=not.is.null";
        // `/` is encoded, so a traversal string stays one segment under /admin/users/.
        let _ = admin.delete_user(evil).await;
        for r in s.received_requests().await.unwrap() {
            assert!(
                r.url.path().starts_with("/auth/v1/admin/users/"),
                "escaped: {}",
                r.url
            );
            assert!(r.url.query().is_none(), "query injected: {}", r.url);
        }
        for bad in ["..", ".", ""] {
            assert!(matches!(
                admin.delete_user(bad).await,
                Err(AuthError::InvalidInput(_))
            ));
            assert!(matches!(
                admin.get_user_by_id(bad).await,
                Err(AuthError::InvalidInput(_))
            ));
            assert!(matches!(
                admin.mfa_list_factors(bad).await,
                Err(AuthError::InvalidInput(_))
            ));
            assert!(matches!(
                admin.mfa_delete_factor("u", bad).await,
                Err(AuthError::InvalidInput(_))
            ));
            assert!(matches!(
                admin.oauth_get_client(bad).await,
                Err(AuthError::InvalidInput(_))
            ));
            assert!(matches!(
                admin.oauth_delete_client(bad).await,
                Err(AuthError::InvalidInput(_))
            ));
            assert!(matches!(
                a.mfa_unenroll("jwt", bad).await,
                Err(AuthError::InvalidInput(_))
            ));
            assert!(matches!(
                a.unlink_identity("jwt", bad).await,
                Err(AuthError::InvalidInput(_))
            ));
            assert!(matches!(
                a.oauth_get_authorization_details("jwt", bad).await,
                Err(AuthError::InvalidInput(_))
            ));
        }
    }

    #[tokio::test]
    async fn regression_admin_user_id_is_one_encoded_segment() {
        let s = catch_all().await;
        let a = AuthClient::new(&s.uri(), "SERVICE_ROLE_KEY").unwrap();
        let _ = a.admin().delete_user("../../x?y=1#z").await;
        let reqs = s.received_requests().await.unwrap();
        let r = reqs.last().unwrap();
        assert_eq!(r.url.path(), "/auth/v1/admin/users/..%2F..%2Fx%3Fy=1%23z");
        assert!(r.url.query().is_none());
    }

    #[test]
    fn regression_admin_debug_redacts_service_role_key() {
        let a = AuthClient::new("https://x.supabase.co", "ANON").unwrap();
        let admin = a.admin_with_key("SERVICE-ROLE-SECRET");
        let dbg = format!("{:?}", admin);
        assert!(!dbg.contains("SERVICE-ROLE-SECRET"), "{}", dbg);
        assert!(!dbg.contains("ANON"), "{}", dbg);
    }

    #[tokio::test]
    async fn regression_signup_autoconfirm_session_is_stored() {
        let s = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/signup"))
            .respond_with(ResponseTemplate::new(200).set_body_json(poc_session_json(
                "AT",
                "RT",
                Some(9999999999),
            )))
            .mount(&s)
            .await;
        let a = AuthClient::new(&s.uri(), "anon").unwrap();
        let r = a.sign_up_with_email("a@b.c", "pw123456").await.unwrap();
        assert_eq!(r.session.as_ref().unwrap().access_token, "AT");
        assert_eq!(r.user.as_ref().unwrap().id, "u1");
        assert_eq!(a.get_session().await.unwrap().unwrap().access_token, "AT");
    }

    #[tokio::test]
    async fn regression_signup_confirm_required_returns_user() {
        let s = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/signup"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"id": "u1", "aud": "authenticated", "email": "a@b.c"})),
            )
            .mount(&s)
            .await;
        let a = AuthClient::new(&s.uri(), "anon").unwrap();
        let r = a.sign_up_with_email("a@b.c", "pw123456").await.unwrap();
        assert!(r.session.is_none());
        assert_eq!(r.user.unwrap().email.as_deref(), Some("a@b.c"));
        assert!(a.get_session().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn regression_auto_refresh_does_not_resurrect_after_sign_out() {
        let s = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/token"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(poc_session_json("AT2", "RT2", Some(9999999999)))
                    .set_delay(Duration::from_millis(400)),
            )
            .mount(&s)
            .await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/logout"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&s)
            .await;
        let a = AuthClient::new(&s.uri(), "anon").unwrap();
        a.set_session_unchecked(poc_session("AT1", "RT1", Some(0)))
            .await;
        a.start_auto_refresh_with(AutoRefreshConfig {
            check_interval: Duration::from_millis(50),
            refresh_margin: Duration::from_secs(60),
            max_retries: 3,
        });
        let server = &s;
        wait_for("the auto refresh to be in flight", || async move {
            request_count(server).await > 0
        })
        .await;
        a.sign_out_current().await.unwrap();
        assert!(a.get_session().await.unwrap().is_none());
        assert!(!a.is_auto_refresh_running());
        // The cancelled loop finishes its in-flight refresh, then exits.
        wait_for("the cancelled loop to exit", || {
            std::future::ready(refresh_loops_finished(&a))
        })
        .await;
        assert!(
            a.get_session().await.unwrap().is_none(),
            "session resurrected after sign-out"
        );
    }

    #[tokio::test]
    async fn regression_manual_refresh_does_not_resurrect_after_sign_out() {
        let s = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/token"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(poc_session_json("AT2", "RT2", Some(9999999999)))
                    .set_delay(Duration::from_millis(300)),
            )
            .mount(&s)
            .await;
        let a = AuthClient::new(&s.uri(), "anon").unwrap();
        a.set_session_unchecked(poc_session("AT1", "RT1", Some(9999999999)))
            .await;
        let a2 = a.clone();
        let refresh = tokio::spawn(async move { a2.refresh_current_session().await });
        let server = &s;
        wait_for("the refresh to be in flight", || async move {
            request_count(server).await > 0
        })
        .await;
        a.clear_session().await;
        let res = refresh.await.unwrap();
        assert!(
            matches!(res, Err(AuthError::NoSession)),
            "{:?}",
            res.map(|s| s.access_token)
        );
        assert!(a.get_session().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn concurrent_refreshes_are_single_flight() {
        let s = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/token"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(poc_session_json("AT2", "RT2", Some(9999999999)))
                    .set_delay(Duration::from_millis(100)),
            )
            .mount(&s)
            .await;
        let a = AuthClient::new(&s.uri(), "anon").unwrap();
        a.set_session_unchecked(poc_session("AT1", "RT1", Some(9999999999)))
            .await;
        let (r1, r2, r3) = tokio::join!(
            a.refresh_current_session(),
            a.refresh_current_session(),
            a.refresh_session("RT1"),
        );
        assert_eq!(r1.unwrap().access_token, "AT2");
        assert_eq!(r2.unwrap().access_token, "AT2");
        assert_eq!(r3.unwrap().access_token, "AT2");
        assert_eq!(s.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn invalid_refresh_token_clears_session_without_retrying() {
        let s = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/token"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "code": 400,
                "error_code": "refresh_token_not_found",
                "msg": "Invalid Refresh Token: Refresh Token Not Found"
            })))
            .mount(&s)
            .await;
        let a = AuthClient::new(&s.uri(), "anon").unwrap();
        a.set_session_unchecked(poc_session("AT1", "RT1", Some(9999999999)))
            .await;
        let err = a.refresh_current_session().await.unwrap_err();
        match &err {
            AuthError::Api {
                status,
                message,
                error_code,
                ..
            } => {
                assert_eq!(*status, 400);
                assert!(message.contains("Refresh Token Not Found"), "{}", message);
                assert_eq!(*error_code, Some(AuthErrorCode::RefreshTokenNotFound));
            }
            other => panic!("{:?}", other),
        }
        assert!(a.get_session().await.unwrap().is_none());

        // The auto-refresh loop does not retry an invalid token either.
        a.set_session_unchecked(poc_session("AT1", "RT1", Some(0)))
            .await;
        a.start_auto_refresh_with(AutoRefreshConfig {
            check_interval: Duration::from_millis(20),
            refresh_margin: Duration::from_secs(60),
            max_retries: 100,
        });
        let auth = &a;
        wait_for("the loop to clear the session", || async move {
            auth.stored_session().await.is_none()
        })
        .await;
        // Cleared by the first failure, so there is nothing left to retry with.
        wait_for_in_flight_refresh(&a).await;
        assert!(a.get_session().await.unwrap().is_none());
        assert_eq!(s.received_requests().await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn transient_failures_do_not_wipe_newer_session() {
        let s = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/token"))
            .respond_with(ResponseTemplate::new(503).set_delay(Duration::from_millis(30)))
            .mount(&s)
            .await;
        let a = AuthClient::new(&s.uri(), "anon").unwrap();
        a.set_session_unchecked(poc_session("AT1", "RT1", Some(0)))
            .await;
        a.start_auto_refresh_with(AutoRefreshConfig {
            check_interval: Duration::from_millis(10),
            refresh_margin: Duration::from_secs(60),
            max_retries: 3,
        });
        let server = &s;
        wait_for("a failing refresh to be in flight", || async move {
            request_count(server).await > 0
        })
        .await;
        // A new sign-in replaces the session while refreshes keep failing.
        a.set_session_unchecked(poc_session("NEW", "NEW-RT", Some(9999999999)))
            .await;
        // Let every refresh of the old token that was in flight finish.
        wait_for_in_flight_refresh(&a).await;
        assert_eq!(a.get_session().await.unwrap().unwrap().access_token, "NEW");
    }

    #[tokio::test]
    async fn transient_failures_never_sign_out() {
        // 5xx from the token endpoint, and a connection error.
        let s = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/token"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&s)
            .await;
        for url in [s.uri(), "http://127.0.0.1:1".to_string()] {
            let a = AuthClient::new(&url, "anon").unwrap();
            a.set_session_unchecked(poc_session("AT1", "RT1", Some(0)))
                .await;
            a.start_auto_refresh_with(AutoRefreshConfig {
                check_interval: Duration::from_millis(10),
                refresh_margin: Duration::from_secs(60),
                max_retries: 2,
            });
            if url == s.uri() {
                // Retries continue well past max_retries (in back-off).
                let server = &s;
                wait_for("retries past max_retries", || async move {
                    request_count(server).await > 4
                })
                .await;
            } else {
                // Connection refused leaves no trace to wait for: give the
                // loop real time for several attempts.
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
            wait_for_in_flight_refresh(&a).await;
            assert_eq!(
                a.stored_session().await.unwrap().refresh_token,
                "RT1",
                "{url}"
            );
            // get_session() cannot hand out an expired session it failed to refresh.
            assert!(a.get_session().await.is_err(), "{url}");
            a.stop_auto_refresh();
        }
        // Retries continued well past max_retries (in back-off).
        assert!(s.received_requests().await.unwrap().len() > 4);
    }

    #[tokio::test]
    async fn regression_sign_out_others_keeps_current_session() {
        let s = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/logout"))
            .and(query_param("scope", "others"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&s)
            .await;
        let a = AuthClient::new(&s.uri(), "anon").unwrap();
        a.set_session_unchecked(poc_session("AT", "RT", Some(9999999999)))
            .await;
        a.sign_out_current_with_scope(SignOutScope::Others)
            .await
            .unwrap();
        assert!(a.get_session().await.unwrap().is_some());
    }

    #[tokio::test]
    async fn regression_sign_out_401_clears_stale_session() {
        for status in [401u16, 403, 404] {
            let s = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/auth/v1/logout"))
                .respond_with(
                    ResponseTemplate::new(status).set_body_json(json!({"msg":"invalid JWT"})),
                )
                .mount(&s)
                .await;
            let a = AuthClient::new(&s.uri(), "anon").unwrap();
            let mut sub = a.on_auth_state_change();
            a.set_session_unchecked(poc_session("AT", "RT", Some(0)))
                .await;
            a.sign_out_current().await.unwrap();
            assert!(a.get_session().await.unwrap().is_none(), "status {status}");
            assert_eq!(
                sub.next().await.unwrap().event,
                AuthChangeEvent::InitialSession
            );
            let _ = sub.next().await; // SignedIn
            assert_eq!(sub.next().await.unwrap().event, AuthChangeEvent::SignedOut);
        }
    }

    #[tokio::test]
    async fn sign_out_500_keeps_session_and_errors() {
        let s = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/logout"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&s)
            .await;
        let a = AuthClient::new(&s.uri(), "anon").unwrap();
        a.set_session_unchecked(poc_session("AT", "RT", Some(9999999999)))
            .await;
        assert!(a.sign_out_current().await.is_err());
        assert!(a.get_session().await.unwrap().is_some());
    }

    #[tokio::test]
    async fn regression_missing_expires_at_still_refreshes() {
        let s = catch_all().await;
        let a = AuthClient::new(&s.uri(), "anon").unwrap();
        let mut v = poc_session_json("AT", "RT", None);
        v["expires_in"] = json!(0);
        a.set_session_unchecked(serde_json::from_value(v).unwrap())
            .await;
        assert!(a.stored_session().await.unwrap().expires_at.is_some());
        a.start_auto_refresh_with(fast_refresh());
        let server = &s;
        wait_for("the auto refresh request", || async move {
            request_count(server).await > 0
        })
        .await;
    }

    #[tokio::test]
    async fn regression_auto_refresh_stops_when_client_dropped() {
        let s = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(poc_session_json(
                "AT",
                "RT",
                Some(0),
            )))
            .mount(&s)
            .await;
        {
            let a = AuthClient::new(&s.uri(), "anon").unwrap();
            a.set_session_unchecked(poc_session("AT", "RT", Some(0)))
                .await;
            a.start_auto_refresh_with(fast_refresh());
        } // client dropped here
        let before = s.received_requests().await.unwrap().len();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let after = s.received_requests().await.unwrap().len();
        assert_eq!(
            before, after,
            "background task keeps refreshing after client drop"
        );
    }

    #[tokio::test]
    async fn auto_refresh_resumes_after_sign_in() {
        let a = AuthClient::new("http://127.0.0.1:9", "anon").unwrap();
        a.start_auto_refresh();
        assert!(a.is_auto_refresh_running());
        a.clear_session().await;
        assert!(!a.is_auto_refresh_running());
        a.set_session_unchecked(poc_session("AT", "RT", Some(9999999999)))
            .await;
        assert!(a.is_auto_refresh_running());
        a.stop_auto_refresh();
        a.clear_session().await;
        a.set_session_unchecked(poc_session("AT", "RT", Some(9999999999)))
            .await;
        assert!(!a.is_auto_refresh_running());
    }

    #[tokio::test]
    async fn regression_redirect_to_is_a_query_param() {
        let s = catch_all().await;
        let a = AuthClient::new(&s.uri(), "anon").unwrap();
        a.reset_password_for_email("a@b.c", Some("https://app/reset?x=1"))
            .await
            .unwrap();
        let _ = a
            .admin()
            .invite_user_by_email("a@b.c", Some("https://app/welcome"))
            .await;
        let reqs = s.received_requests().await.unwrap();
        assert_eq!(reqs[0].url.path(), "/auth/v1/recover");
        let q: Vec<(String, String)> = reqs[0].url.query_pairs().into_owned().collect();
        assert_eq!(
            q,
            vec![("redirect_to".into(), "https://app/reset?x=1".into())]
        );
        let body: serde_json::Value = serde_json::from_slice(&reqs[0].body).unwrap();
        assert_eq!(body, json!({"email": "a@b.c"}));
        assert_eq!(reqs[1].url.path(), "/auth/v1/invite");
        let q: Vec<(String, String)> = reqs[1].url.query_pairs().into_owned().collect();
        assert_eq!(
            q,
            vec![("redirect_to".into(), "https://app/welcome".into())]
        );
    }

    #[tokio::test]
    async fn token_sink_follows_session() {
        let s = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(session_json()))
            .mount(&s)
            .await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/logout"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&s)
            .await;
        let slot = AccessToken::new();
        let a = AuthClient::with_token_sink(&s.uri(), "anon", slot.clone()).unwrap();
        a.sign_in_with_password_email("a@b.c", "pw").await.unwrap();
        assert_eq!(slot.get().as_deref(), Some("mock-access-token"));
        a.sign_out_current().await.unwrap();
        assert!(slot.get().is_none());
    }

    #[test]
    fn apikey_header_is_sensitive() {
        let a = AuthClient::new("https://x.supabase.co", "ANON-KEY-SECRET").unwrap();
        let dbg = format!("{:?} {:?}", a, a.http());
        assert!(!dbg.contains("ANON-KEY-SECRET"), "{}", dbg);
    }

    // ─── Session store / initialize / get_session ─────────────

    fn b64url(bytes: impl AsRef<[u8]>) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    }

    /// `header.payload.signature` with the given raw signature bytes.
    fn jwt_with(header: &serde_json::Value, claims: &serde_json::Value, sig: &[u8]) -> String {
        format!(
            "{}.{}.{}",
            b64url(header.to_string()),
            b64url(claims.to_string()),
            b64url(sig)
        )
    }

    fn unsigned_jwt(claims: serde_json::Value) -> String {
        jwt_with(&json!({"alg": "HS256", "typ": "JWT"}), &claims, b"sig")
    }

    fn with_store(server: &MockServer, store: Arc<MemoryStore>) -> AuthClient {
        AuthClient::with_options(
            &server.uri(),
            "test-anon-key",
            AuthClientOptions::new().storage(store),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn session_is_persisted_in_the_store_and_restored_by_another_client() {
        let s = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(session_json()))
            .mount(&s)
            .await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/logout"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&s)
            .await;
        let store = Arc::new(MemoryStore::new());
        let a = with_store(&s, store.clone());
        assert_eq!(a.storage_key(), "sb-127-auth-token");
        a.sign_in_with_password_email("a@b.c", "pw").await.unwrap();
        let raw = store.get_item(a.storage_key()).await.unwrap().unwrap();
        let stored: Session = serde_json::from_str(&raw).unwrap();
        assert_eq!(stored.access_token, "mock-access-token");

        // A second client (a restarted process) picks it up lazily.
        let b = with_store(&s, store.clone());
        let session = b.get_session().await.unwrap().unwrap();
        assert_eq!(session.access_token, "mock-access-token");
        let mut sub = b.on_auth_state_change();
        let initial = sub.next().await.unwrap();
        assert_eq!(initial.event, AuthChangeEvent::InitialSession);
        assert_eq!(initial.session.unwrap().access_token, "mock-access-token");

        a.sign_out_current().await.unwrap();
        assert!(store.get_item(a.storage_key()).await.unwrap().is_none());
        // Only the sign-in produced a token request: restoring is local.
        let token_requests = s
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path() == "/auth/v1/token")
            .count();
        assert_eq!(token_requests, 1);
    }

    #[tokio::test]
    async fn initialize_refreshes_an_expired_stored_session() {
        let s = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/token"))
            .and(query_param("grant_type", "refresh_token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(poc_session_json(
                "AT2",
                "RT2",
                Some(9999999999),
            )))
            .mount(&s)
            .await;
        let store = Arc::new(MemoryStore::new());
        store
            .set_item(
                "sb-127-auth-token",
                &poc_session_json("AT1", "RT1", Some(0)).to_string(),
            )
            .await
            .unwrap();
        let a = with_store(&s, store.clone());
        let session = a.initialize().await.unwrap().unwrap();
        assert_eq!(session.access_token, "AT2");
        // Runs once: a second call is a no-op.
        assert_eq!(a.initialize().await.unwrap().unwrap().access_token, "AT2");
        assert_eq!(s.received_requests().await.unwrap().len(), 1);
        let body: serde_json::Value =
            serde_json::from_slice(&s.received_requests().await.unwrap()[0].body).unwrap();
        assert_eq!(body["refresh_token"], "RT1");
        // The refreshed session was written back.
        let raw = store.get_item("sb-127-auth-token").await.unwrap().unwrap();
        assert!(raw.contains("AT2"), "{}", raw);
    }

    #[tokio::test]
    async fn initialize_keeps_an_expired_session_on_transient_failure_and_clears_on_invalid() {
        let s = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/token"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&s)
            .await;
        let store = Arc::new(MemoryStore::new());
        store
            .set_item(
                "sb-127-auth-token",
                &poc_session_json("AT1", "RT1", Some(0)).to_string(),
            )
            .await
            .unwrap();
        let a = with_store(&s, store.clone());
        // Transient: kept for a later retry, surfaced by get_session as an error.
        assert_eq!(a.initialize().await.unwrap().unwrap().access_token, "AT1");
        assert!(a.get_session().await.is_err());
        assert!(store.get_item("sb-127-auth-token").await.unwrap().is_some());

        s.reset().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/token"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "error_code": "refresh_token_not_found",
                "msg": "Invalid Refresh Token: Refresh Token Not Found"
            })))
            .mount(&s)
            .await;
        let b = with_store(&s, store.clone());
        let mut sub = b.on_auth_state_change();
        assert!(b.initialize().await.unwrap().is_none());
        assert!(store.get_item("sb-127-auth-token").await.unwrap().is_none());
        assert_eq!(
            sub.next().await.unwrap().event,
            AuthChangeEvent::InitialSession
        );
    }

    #[tokio::test]
    async fn initialize_discards_an_unreadable_stored_session() {
        let s = catch_all().await;
        let store = Arc::new(MemoryStore::new());
        store
            .set_item("sb-127-auth-token", "not json")
            .await
            .unwrap();
        let a = with_store(&s, store.clone());
        assert!(a.initialize().await.unwrap().is_none());
        assert!(store.get_item("sb-127-auth-token").await.unwrap().is_none());
        assert!(s.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn session_set_before_initialize_wins_over_storage() {
        let s = catch_all().await;
        let store = Arc::new(MemoryStore::new());
        store
            .set_item(
                "sb-127-auth-token",
                &poc_session_json("OLD", "OLD-RT", Some(9999999999)).to_string(),
            )
            .await
            .unwrap();
        let a = with_store(&s, store.clone());
        a.set_session_unchecked(poc_session("NEW", "NEW-RT", Some(9999999999)))
            .await;
        assert_eq!(a.initialize().await.unwrap().unwrap().access_token, "NEW");
        assert_eq!(a.get_session().await.unwrap().unwrap().access_token, "NEW");
        let raw = store.get_item("sb-127-auth-token").await.unwrap().unwrap();
        assert!(raw.contains("NEW-RT"), "{}", raw);
    }

    #[tokio::test]
    async fn get_session_refreshes_within_the_margin() {
        let s = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(poc_session_json(
                "AT2",
                "RT2",
                Some(9999999999),
            )))
            .mount(&s)
            .await;
        let a = AuthClient::new(&s.uri(), "anon").unwrap();
        let mut sub = a.on_auth_state_change();
        // Expires in 30 s: inside the default 90 s margin.
        a.set_session_unchecked(poc_session("AT1", "RT1", Some(now_secs() + 30)))
            .await;
        assert_eq!(a.get_session().await.unwrap().unwrap().access_token, "AT2");
        // Fresh now: no second request.
        assert_eq!(a.get_session().await.unwrap().unwrap().access_token, "AT2");
        assert_eq!(s.received_requests().await.unwrap().len(), 1);
        assert_eq!(
            sub.next().await.unwrap().event,
            AuthChangeEvent::InitialSession
        );
        assert_eq!(sub.next().await.unwrap().event, AuthChangeEvent::SignedIn);
        assert_eq!(
            sub.next().await.unwrap().event,
            AuthChangeEvent::TokenRefreshed
        );
    }

    #[tokio::test]
    async fn get_session_returns_unexpired_session_when_refresh_fails() {
        let s = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/token"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&s)
            .await;
        let a = AuthClient::new(&s.uri(), "anon").unwrap();
        a.set_session_unchecked(poc_session("AT1", "RT1", Some(now_secs() + 30)))
            .await;
        // Within the margin but still valid: hand it out.
        assert_eq!(a.get_session().await.unwrap().unwrap().access_token, "AT1");
        // Actually expired: the error surfaces.
        a.set_session_unchecked(poc_session("AT1", "RT1", Some(0)))
            .await;
        assert!(matches!(
            a.get_session().await,
            Err(AuthError::Api { status: 503, .. })
        ));
        assert!(
            a.stored_session().await.is_some(),
            "transient errors never sign out"
        );
    }

    #[tokio::test]
    async fn set_session_validates_with_get_user_or_refreshes() {
        let s = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/auth/v1/user"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"id": "u1", "email": "a@b.c"})),
            )
            .mount(&s)
            .await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/token"))
            .and(query_param("grant_type", "refresh_token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(poc_session_json(
                "AT2",
                "RT2",
                Some(9999999999),
            )))
            .mount(&s)
            .await;
        let a = AuthClient::new(&s.uri(), "anon").unwrap();
        let mut sub = a.on_auth_state_change();
        assert_eq!(
            sub.next().await.unwrap().event,
            AuthChangeEvent::InitialSession
        );

        let exp = now_secs() + 3600;
        let valid = unsigned_jwt(json!({"sub": "u1", "exp": exp}));
        let session = a.set_session(&valid, "RT-VALID").await.unwrap();
        assert_eq!(session.access_token, valid);
        assert_eq!(session.refresh_token, "RT-VALID");
        assert_eq!(session.expires_at, Some(exp));
        assert!(session.expires_in > 3500 && session.expires_in <= 3600);
        assert_eq!(session.user.email.as_deref(), Some("a@b.c"));
        assert_eq!(sub.next().await.unwrap().event, AuthChangeEvent::SignedIn);
        let reqs = s.received_requests().await.unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].url.path(), "/auth/v1/user");
        assert_eq!(
            reqs[0].headers["authorization"].to_str().unwrap(),
            format!("Bearer {}", valid)
        );

        let expired = unsigned_jwt(json!({"sub": "u1", "exp": now_secs() - 10}));
        let session = a.set_session(&expired, "RT-OLD").await.unwrap();
        assert_eq!(session.access_token, "AT2");
        assert_eq!(
            sub.next().await.unwrap().event,
            AuthChangeEvent::TokenRefreshed
        );
        let reqs = s.received_requests().await.unwrap();
        assert_eq!(reqs[1].url.path(), "/auth/v1/token");
        let body: serde_json::Value = serde_json::from_slice(&reqs[1].body).unwrap();
        assert_eq!(body["refresh_token"], "RT-OLD");

        assert!(matches!(
            a.set_session("", "rt").await,
            Err(AuthError::InvalidInput(_))
        ));
        assert!(matches!(
            a.set_session("not-a-jwt", "rt").await,
            Err(AuthError::InvalidToken(_))
        ));
    }

    // ─── PKCE flow ───────────────────────────────────────────

    fn pkce_client(server: &MockServer, store: Arc<MemoryStore>) -> AuthClient {
        AuthClient::with_options(
            &server.uri(),
            "test-anon-key",
            AuthClientOptions::new()
                .storage(store)
                .storage_key("app")
                .flow_type(FlowType::Pkce),
        )
        .unwrap()
    }

    /// The requests `server` received for `verb path`, in order. Tests read
    /// these instead of every received request, so a request to another
    /// endpoint (made in the background) cannot shift the indices.
    async fn received_for(server: &MockServer, verb: &str, p: &str) -> Vec<wiremock::Request> {
        server
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .filter(|r| r.method.as_str() == verb && r.url.path() == p)
            .collect()
    }

    fn query_map(url: &Url) -> std::collections::HashMap<String, String> {
        url.query_pairs().into_owned().collect()
    }

    fn challenge_for(verifier: &str) -> String {
        b64url(Sha256::digest(verifier.as_bytes()))
    }

    #[tokio::test]
    async fn pkce_oauth_url_stores_verifier_and_exchange_uses_and_removes_it() {
        let s = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/token"))
            .and(query_param("grant_type", "pkce"))
            .respond_with(ResponseTemplate::new(200).set_body_json(session_json()))
            .mount(&s)
            .await;
        let store = Arc::new(MemoryStore::new());
        let a = pkce_client(&s, store.clone());
        let mut sub = a.on_auth_state_change();
        assert_eq!(
            sub.next().await.unwrap().event,
            AuthChangeEvent::InitialSession
        );

        let url = a
            .get_oauth_sign_in_url(OAuthProvider::Google, Some("https://app/cb"), None)
            .await
            .unwrap();
        let q = query_map(&Url::parse(&url).unwrap());
        assert_eq!(q["provider"], "google");
        assert_eq!(q["redirect_to"], "https://app/cb");
        assert_eq!(q["code_challenge_method"], "s256");
        let verifier = store.get_item("app-code-verifier").await.unwrap().unwrap();
        assert_eq!(verifier.len(), 43, "{}", verifier);
        assert_eq!(q["code_challenge"], challenge_for(&verifier));

        let session = a
            .exchange_code_for_session("AUTH-CODE", None)
            .await
            .unwrap();
        assert_eq!(session.access_token, "mock-access-token");
        let reqs = s.received_requests().await.unwrap();
        assert_eq!(reqs.len(), 1);
        let body: serde_json::Value = serde_json::from_slice(&reqs[0].body).unwrap();
        assert_eq!(
            body,
            json!({"auth_code": "AUTH-CODE", "code_verifier": verifier})
        );
        // Single use.
        assert!(store.get_item("app-code-verifier").await.unwrap().is_none());
        assert_eq!(sub.next().await.unwrap().event, AuthChangeEvent::SignedIn);
        assert!(matches!(
            a.exchange_code_for_session("AUTH-CODE", None).await,
            Err(AuthError::PkceVerifierMissing)
        ));
        // An explicit verifier is always accepted.
        a.exchange_code_for_session("AUTH-CODE", Some("explicit"))
            .await
            .unwrap();
        let reqs = s.received_requests().await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&reqs[1].body).unwrap();
        assert_eq!(body["code_verifier"], "explicit");
    }

    #[tokio::test]
    async fn pkce_recovery_flow_emits_password_recovery() {
        let s = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/recover"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(&s)
            .await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(session_json()))
            .mount(&s)
            .await;
        let store = Arc::new(MemoryStore::new());
        let a = pkce_client(&s, store.clone());
        let mut sub = a.on_auth_state_change();
        assert_eq!(
            sub.next().await.unwrap().event,
            AuthChangeEvent::InitialSession
        );

        a.reset_password_for_email("a@b.c", Some("https://app/reset"))
            .await
            .unwrap();
        let stored = store.get_item("app-code-verifier").await.unwrap().unwrap();
        let (verifier, suffix) = stored.split_once('/').unwrap();
        assert_eq!(suffix, "recovery");
        let reqs = s.received_requests().await.unwrap();
        assert_eq!(query_map(&reqs[0].url)["redirect_to"], "https://app/reset");
        let body: serde_json::Value = serde_json::from_slice(&reqs[0].body).unwrap();
        assert_eq!(body["email"], "a@b.c");
        assert_eq!(body["code_challenge"], challenge_for(verifier));
        assert_eq!(body["code_challenge_method"], "s256");

        a.exchange_code_for_session("CODE", None).await.unwrap();
        let reqs = s.received_requests().await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&reqs[1].body).unwrap();
        assert_eq!(body["code_verifier"], verifier, "suffix must not be sent");
        let event = sub.next().await.unwrap();
        assert_eq!(event.event, AuthChangeEvent::PasswordRecovery);
        assert!(event.session.is_some());
    }

    #[tokio::test]
    async fn pkce_challenge_is_sent_by_otp_sign_up_and_link_identity() {
        let s = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/auth/v1/user/identities/authorize"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"url": "https://idp/authorize"})),
            )
            .mount(&s)
            .await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": "u1"})))
            .mount(&s)
            .await;
        let store = Arc::new(MemoryStore::new());
        let a = pkce_client(&s, store.clone());

        a.sign_in_with_otp(
            SignInWithOtpParams::email("a@b.c")
                .email_redirect_to("https://app/magic")
                .should_create_user(false)
                .data(json!({"plan": "pro"}))
                .captcha_token("CAPTCHA"),
        )
        .await
        .unwrap();
        let v1 = store.get_item("app-code-verifier").await.unwrap().unwrap();

        a.sign_up(
            SignUpParams::email("a@b.c", "pw123456")
                .email_redirect_to("https://app/confirm")
                .data(json!({"name": "A"}))
                .captcha_token("CAPTCHA"),
        )
        .await
        .unwrap();
        let v2 = store.get_item("app-code-verifier").await.unwrap().unwrap();
        assert_ne!(v1, v2, "each flow gets a fresh verifier");

        // Phone flows have no redirect, so no PKCE.
        a.sign_up(
            SignUpParams::phone("+15550100", "pw123456")
                .channel(OtpChannel::Whatsapp)
                .captcha_token("CAPTCHA"),
        )
        .await
        .unwrap();
        a.sign_in_with_otp(SignInWithOtpParams::phone("+15550100").channel(OtpChannel::Sms))
            .await
            .unwrap();
        assert_eq!(
            store.get_item("app-code-verifier").await.unwrap().unwrap(),
            v2
        );

        let link = a.link_identity("jwt", OAuthProvider::GitHub).await.unwrap();
        assert_eq!(link.url, "https://idp/authorize");
        let v3 = store.get_item("app-code-verifier").await.unwrap().unwrap();
        assert_ne!(v2, v3);

        let reqs = s.received_requests().await.unwrap();
        assert_eq!(reqs.len(), 5);

        // sign_in_with_otp (email)
        assert_eq!(reqs[0].url.path(), "/auth/v1/otp");
        assert_eq!(query_map(&reqs[0].url)["redirect_to"], "https://app/magic");
        let body: serde_json::Value = serde_json::from_slice(&reqs[0].body).unwrap();
        assert_eq!(
            body,
            json!({
                "email": "a@b.c", "create_user": false, "data": {"plan": "pro"},
                "gotrue_meta_security": {"captcha_token": "CAPTCHA"},
                "code_challenge": challenge_for(&v1), "code_challenge_method": "s256"
            })
        );
        // sign_up (email)
        assert_eq!(reqs[1].url.path(), "/auth/v1/signup");
        assert_eq!(
            query_map(&reqs[1].url)["redirect_to"],
            "https://app/confirm"
        );
        let body: serde_json::Value = serde_json::from_slice(&reqs[1].body).unwrap();
        assert_eq!(
            body,
            json!({
                "email": "a@b.c", "password": "pw123456", "data": {"name": "A"},
                "gotrue_meta_security": {"captcha_token": "CAPTCHA"},
                "code_challenge": challenge_for(&v2), "code_challenge_method": "s256"
            })
        );
        // sign_up (phone)
        assert!(reqs[2].url.query().is_none());
        let body: serde_json::Value = serde_json::from_slice(&reqs[2].body).unwrap();
        assert_eq!(
            body,
            json!({
                "phone": "+15550100", "password": "pw123456", "channel": "whatsapp",
                "gotrue_meta_security": {"captcha_token": "CAPTCHA"}
            })
        );
        // sign_in_with_otp (phone)
        let body: serde_json::Value = serde_json::from_slice(&reqs[3].body).unwrap();
        assert_eq!(body, json!({"phone": "+15550100", "channel": "sms"}));
        // link_identity
        let q = query_map(&reqs[4].url);
        assert_eq!(q["provider"], "github");
        assert_eq!(q["skip_http_redirect"], "true");
        assert_eq!(q["code_challenge"], challenge_for(&v3));
        assert_eq!(q["code_challenge_method"], "s256");
    }

    #[tokio::test]
    async fn implicit_flow_sends_no_pkce_and_exchange_works_without_verifier() {
        let s = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_json(session_json()))
            .mount(&s)
            .await;
        let store = Arc::new(MemoryStore::new());
        let a = with_store(&s, store.clone());
        assert_eq!(a.flow_type(), FlowType::Implicit);
        a.sign_in_with_otp_email("a@b.c").await.unwrap();
        a.reset_password_for_email("a@b.c", None).await.unwrap();
        a.sign_up_with_email("a@b.c", "pw123456").await.unwrap();
        assert!(store
            .get_item("sb-127-auth-token-code-verifier")
            .await
            .unwrap()
            .is_none());
        a.exchange_code_for_session("CODE", None).await.unwrap();
        for r in s.received_requests().await.unwrap() {
            let body: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
            assert!(body.get("code_challenge").is_none(), "{}", body);
            assert!(body.get("code_verifier").is_none(), "{}", body);
        }
    }

    #[tokio::test]
    async fn pkce_failed_request_discards_the_verifier() {
        let s = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(429).set_body_json(json!({"msg": "slow down"})))
            .mount(&s)
            .await;
        let store = Arc::new(MemoryStore::new());
        let a = pkce_client(&s, store.clone());
        assert!(a.sign_in_with_otp_email("a@b.c").await.is_err());
        assert!(store.get_item("app-code-verifier").await.unwrap().is_none());
        assert!(a.reset_password_for_email("a@b.c", None).await.is_err());
        assert!(store.get_item("app-code-verifier").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn reset_password_with_options_sends_captcha_and_redirect() {
        let s = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/recover"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(&s)
            .await;
        let store = Arc::new(MemoryStore::new());
        let a = pkce_client(&s, store.clone());

        a.reset_password_for_email_with_options(
            "a@b.c",
            ResetPasswordOptions::new()
                .redirect_to("https://app/reset")
                .captcha_token("CAPTCHA"),
        )
        .await
        .unwrap();
        let stored = store.get_item("app-code-verifier").await.unwrap().unwrap();
        let (verifier, suffix) = stored.split_once('/').unwrap();
        assert_eq!(suffix, "recovery");
        a.reset_password_for_email_with_options("a@b.c", ResetPasswordOptions::new())
            .await
            .unwrap();

        let reqs = received_for(&s, "POST", "/auth/v1/recover").await;
        assert_eq!(reqs.len(), 2);
        let q: Vec<(String, String)> = reqs[0].url.query_pairs().into_owned().collect();
        assert_eq!(q, vec![("redirect_to".into(), "https://app/reset".into())]);
        let body: serde_json::Value = serde_json::from_slice(&reqs[0].body).unwrap();
        assert_eq!(
            body,
            json!({
                "email": "a@b.c",
                "gotrue_meta_security": {"captcha_token": "CAPTCHA"},
                "code_challenge": challenge_for(verifier), "code_challenge_method": "s256"
            })
        );
        assert!(reqs[1].url.query().is_none());
        let body: serde_json::Value = serde_json::from_slice(&reqs[1].body).unwrap();
        assert!(body.get("gotrue_meta_security").is_none(), "{}", body);
    }

    #[tokio::test]
    async fn verify_otp_with_options_sends_captcha_and_redirect() {
        let s = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/verify"))
            .respond_with(ResponseTemplate::new(200).set_body_json(session_json()))
            .mount(&s)
            .await;
        let a = AuthClient::new(&s.uri(), "anon").unwrap();

        a.verify_otp_with_options(
            VerifyOtpParams::email("a@b.c", "123456", OtpType::Email),
            VerifyOtpOptions::new()
                .redirect_to("https://app/done")
                .captcha_token("CAPTCHA"),
        )
        .await
        .unwrap();
        a.verify_otp(VerifyOtpParams::email("a@b.c", "123456", OtpType::Email))
            .await
            .unwrap();

        let reqs = received_for(&s, "POST", "/auth/v1/verify").await;
        assert_eq!(reqs.len(), 2);
        let q: Vec<(String, String)> = reqs[0].url.query_pairs().into_owned().collect();
        assert_eq!(q, vec![("redirect_to".into(), "https://app/done".into())]);
        let body: serde_json::Value = serde_json::from_slice(&reqs[0].body).unwrap();
        assert_eq!(
            body,
            json!({
                "token": "123456", "type": "email", "email": "a@b.c",
                "gotrue_meta_security": {"captcha_token": "CAPTCHA"}
            })
        );
        assert!(reqs[1].url.query().is_none());
        let body: serde_json::Value = serde_json::from_slice(&reqs[1].body).unwrap();
        assert_eq!(
            body,
            json!({"token": "123456", "type": "email", "email": "a@b.c"})
        );
    }

    #[tokio::test]
    async fn pkce_update_user_email_change_sends_challenge() {
        let s = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path("/auth/v1/user"))
            .respond_with(ResponseTemplate::new(200).set_body_json(session_json()["user"].clone()))
            .mount(&s)
            .await;
        let store = Arc::new(MemoryStore::new());
        let a = pkce_client(&s, store.clone());

        a.update_user_with_options(
            "jwt",
            UpdateUserParams {
                email: Some("new@b.c".into()),
                ..Default::default()
            },
            UpdateUserOptions::new().email_redirect_to("https://app/email-changed"),
        )
        .await
        .unwrap();
        let verifier = store.get_item("app-code-verifier").await.unwrap().unwrap();
        assert!(
            !verifier.contains('/'),
            "email change is not a recovery flow"
        );

        // No email: no PKCE, the stored verifier stays.
        a.update_user(
            "jwt",
            UpdateUserParams {
                data: Some(json!({"name": "A"})),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(
            store.get_item("app-code-verifier").await.unwrap().unwrap(),
            verifier
        );

        let reqs = received_for(&s, "PUT", "/auth/v1/user").await;
        assert_eq!(reqs.len(), 2);
        assert_eq!(
            query_map(&reqs[0].url)["redirect_to"],
            "https://app/email-changed"
        );
        let body: serde_json::Value = serde_json::from_slice(&reqs[0].body).unwrap();
        assert_eq!(
            body,
            json!({
                "email": "new@b.c",
                "code_challenge": challenge_for(&verifier),
                "code_challenge_method": PKCE_CHALLENGE_METHOD
            })
        );
        assert!(reqs[1].url.query().is_none());
        let body: serde_json::Value = serde_json::from_slice(&reqs[1].body).unwrap();
        assert_eq!(body, json!({"data": {"name": "A"}}));
    }

    #[tokio::test]
    async fn implicit_update_user_email_change_sends_no_challenge() {
        let s = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path("/auth/v1/user"))
            .respond_with(ResponseTemplate::new(200).set_body_json(session_json()["user"].clone()))
            .mount(&s)
            .await;
        let store = Arc::new(MemoryStore::new());
        let a = with_store(&s, store.clone());
        a.update_user(
            "jwt",
            UpdateUserParams {
                email: Some("new@b.c".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(store
            .get_item("sb-127-auth-token-code-verifier")
            .await
            .unwrap()
            .is_none());
        let reqs = s.received_requests().await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&reqs[0].body).unwrap();
        assert_eq!(body, json!({"email": "new@b.c"}));
    }

    #[tokio::test]
    async fn pkce_update_user_failure_discards_the_verifier() {
        let s = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({"msg": "email exists"})))
            .mount(&s)
            .await;
        let store = Arc::new(MemoryStore::new());
        let a = pkce_client(&s, store.clone());
        let res = a
            .update_user(
                "jwt",
                UpdateUserParams {
                    email: Some("new@b.c".into()),
                    ..Default::default()
                },
            )
            .await;
        assert!(res.is_err());
        let reqs = received_for(&s, "PUT", "/auth/v1/user").await;
        assert_eq!(reqs.len(), 1);
        let body: serde_json::Value = serde_json::from_slice(&reqs[0].body).unwrap();
        assert!(body.get("code_challenge").is_some(), "{}", body);
        assert!(store.get_item("app-code-verifier").await.unwrap().is_none());
    }

    // ─── Verified claims ─────────────────────────────────────

    #[cfg(feature = "jwt-verify")]
    mod claims {
        use super::*;

        const RSA_TEST_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCe3Z/8Dz1HInER\nKg8Xzk1LWGXfqfWwSL90hKagwq65PlKSbGrctmhNckYlTaroTCREFL+wTRmMLGU+\nDTwErMroCM98IIDN4AimAdG5D9ho+SohE3R1IMSW37t3fppfP+xHBXktvku/9F4q\nwB1XpE4kEWt/n4B1jkvv/XnEOk5RoE95WXqTnqseYKPNHKqFWZwlkolEMD+Zep+R\n4rAzf631VL2JQtg1VU5Sy91+3t5tPksfKNrB1oyltfqH6s9bD8dLTxXGW1vHASmH\nr5PZ2IrG73u95m2kAjalAWFHq9Q/MXVLUuAmHCoKasvAR2ZOd8DfgFV4Req2eogD\n86sgbvEXAgMBAAECggEACfy0ygvLNmWb5hBW0pBNm6b7AIyWvXZVUuXj88dJZKve\nVQYr0aRF+lhswHuZevEOdpk3U8YFDSLdWoFKfKDAQMYNBSil8EtdP9JtdMziNfc0\nBtBKSfK9aR63klOLMOG74NsfOxjzeiXKpbVeItxZbTsLHwLP+JPxgizVMtjXg5oO\n/4x/H0IsF6mYWVYk2/SUd2WFuibnYCRI98nSkJaMXiZVmMeRnhRvh1YctN5CiMd9\n2Lj/FePGiLiv8x5vPBOsp7W2TUZqGMmorC/tn1KDABqIN283Wyre5rdopRgzY0o7\nD0ZOb4IlCvuU6nK7Oj+EjBwmlFT5dOwh5Tk1yanPQQKBgQDVVVazoW48RpKzoAl+\nVokMGO4wv4/VRlcZle5qaBiV8N8t5UuSztf0bGT3atoXNjmeauUeyOBHGEWf66MT\nr8VKDg4QtVCsFJReoej1juM4vrUyjAD5PifEYiMdTM8+XvMtPfi22gKMQkODYQSr\nUUQpIugMz+NdN/MbF2nc5eVlYwKBgQC+o4uPCfgNzASd+XiwxlZAw/GSspFoZU20\n9FMR8pp7o9s7MNFX8E3HhZ3TAPHtDaJWMpi/hXW/jns/iAABmjWQ6ZihdqbPj2U+\n2k4183ZrOJk1r7HVLonKJaUj4vLspjtmxy2Q08TUJJKo7fJYwOIlLmJuaAo1ZFVL\nCaxqIrO9vQKBgDwr7uGJteMQcM5zZFobJFqiKYTcc0BPr7+Kt42RwOWB5CE43IET\nEHxjmnLi05Lae5QASJHPTNsgsHqz5vJlkHsbzcHOsmtm/pZWirPAUrytpcQVEy05\n59OPbqIUCRxpgaOQKDfC9BcFla9XzQ5ZRKVpsBP1Cwc/AbXxe62Pto1LAoGBAIQ2\n0LdnZo3LDPiy6C1RoMhSHNxs08PfXkE9oc80vkc5oPYwKUAf/RF/bbHFWgPaDNhT\nRvStDrjHjFrHa5mw5a2XFLAGpjIVdVZd+RgZvesm2bsOGvuKxy1XZmy5HVlbAJ+L\nS+LBvCSVKNHYFNfRDgZTYRjJNytIZo8gKl+Bqb7RAoGBAK2Ecy2RPE0fYYN5z1Si\n33ey9VPHmJuiaJz2zpw3OJLX36bOrn0xTFnHT6mPc1Zkf9+eOEAJC+fezRG4mAZn\nmitps88L4Lf4pYvaHAs3hVgRHrkzALftp+hLkRKnqiQJ9IGXotSO5eCb7T0pUxX6\nzsbjC8i0Xr3LwiInKdML5WEl\n-----END PRIVATE KEY-----";

        fn rsa_key() -> rsa::PrivateKey {
            use rsa::pkcs8::DecodePrivateKey;
            rsa::PrivateKey::from_pkcs8_pem(RSA_TEST_PEM).unwrap()
        }

        fn rsa_jwk(kid: &str) -> serde_json::Value {
            use rsa::traits::PublicKeyParts;
            let pk = rsa_key().to_public_key();
            json!({
                "kty": "RSA", "kid": kid, "alg": "RS256", "use": "sig",
                "n": b64url(pk.n().to_be_bytes_trimmed_vartime()),
                "e": b64url(pk.e().to_be_bytes_trimmed_vartime())
            })
        }

        fn rs256_sign(msg: &[u8]) -> Vec<u8> {
            use rsa::signature::{SignatureEncoding, Signer};
            rsa::pkcs1v15::SigningKey::<rsa::sha2::Sha256>::new(rsa_key())
                .sign(msg)
                .to_vec()
        }

        fn es256_key() -> p256::ecdsa::SigningKey {
            p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap()
        }

        fn es256_jwk(kid: &str) -> serde_json::Value {
            let point = es256_key().verifying_key().to_sec1_point(false);
            json!({
                "kty": "EC", "crv": "P-256", "kid": kid, "alg": "ES256", "use": "sig",
                "x": b64url(point.x().unwrap()), "y": b64url(point.y().unwrap())
            })
        }

        fn es256_sign(msg: &[u8]) -> Vec<u8> {
            use p256::ecdsa::signature::Signer;
            let sig: p256::ecdsa::Signature = es256_key().sign(msg);
            sig.to_bytes().to_vec()
        }

        fn ed_key() -> ed25519_dalek::SigningKey {
            ed25519_dalek::SigningKey::from_bytes(&[9u8; 32])
        }

        fn ed_jwk(kid: &str) -> serde_json::Value {
            json!({
                "kty": "OKP", "crv": "Ed25519", "kid": kid, "alg": "EdDSA",
                "x": b64url(ed_key().verifying_key().to_bytes())
            })
        }

        fn ed_sign(msg: &[u8]) -> Vec<u8> {
            use ed25519_dalek::Signer;
            ed_key().sign(msg).to_bytes().to_vec()
        }

        /// A signed token: `sign` gets `header.payload`.
        fn signed_jwt(
            alg: &str,
            kid: &str,
            claims: &serde_json::Value,
            sign: impl Fn(&[u8]) -> Vec<u8>,
        ) -> String {
            let header = json!({"alg": alg, "kid": kid, "typ": "JWT"});
            let signing_input = format!(
                "{}.{}",
                b64url(header.to_string()),
                b64url(claims.to_string())
            );
            format!(
                "{}.{}",
                signing_input,
                b64url(sign(signing_input.as_bytes()))
            )
        }

        fn valid_claims() -> serde_json::Value {
            json!({"sub": "u1", "role": "authenticated", "aal": "aal1", "exp": now_secs() + 600})
        }

        async fn server_with_jwks(keys: serde_json::Value) -> MockServer {
            let s = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/auth/v1/.well-known/jwks.json"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({"keys": keys})))
                .mount(&s)
                .await;
            // GET /user must not be needed for locally verifiable tokens.
            Mock::given(method("GET"))
                .and(path("/auth/v1/user"))
                .respond_with(ResponseTemplate::new(500).set_body_string("not expected"))
                .mount(&s)
                .await;
            s
        }

        async fn requests_to(s: &MockServer, p: &str) -> usize {
            s.received_requests()
                .await
                .unwrap()
                .iter()
                .filter(|r| r.url.path() == p)
                .count()
        }

        #[tokio::test]
        async fn verifies_es256_rs256_and_eddsa_locally_with_a_cached_jwks() {
            let s = server_with_jwks(json!([es256_jwk("ec"), rsa_jwk("rsa"), ed_jwk("ed")])).await;
            let a = AuthClient::new(&s.uri(), "anon").unwrap();
            let claims = valid_claims();
            for (alg, kid, sign) in [
                ("ES256", "ec", es256_sign as fn(&[u8]) -> Vec<u8>),
                ("RS256", "rsa", rs256_sign),
                ("EdDSA", "ed", ed_sign),
            ] {
                let token = signed_jwt(alg, kid, &claims, sign);
                let verified = a
                    .get_claims(Some(&token))
                    .await
                    .unwrap_or_else(|e| panic!("{alg}: {e}"));
                assert_eq!(verified.claims["sub"], "u1", "{alg}");
                assert_eq!(verified.header.alg.as_deref(), Some(alg));
                assert_eq!(verified.header.kid.as_deref(), Some(kid));
                assert!(!verified.signature.is_empty());
            }
            // One JWKS fetch served all three; GoTrue was never asked.
            assert_eq!(requests_to(&s, "/auth/v1/.well-known/jwks.json").await, 1);
            assert_eq!(requests_to(&s, "/auth/v1/user").await, 0);
        }

        #[tokio::test]
        async fn rejects_tampered_wrong_key_and_expired_tokens() {
            let s = server_with_jwks(json!([es256_jwk("ec"), rsa_jwk("rsa")])).await;
            let a = AuthClient::new(&s.uri(), "anon").unwrap();

            // Payload changed after signing.
            let token = signed_jwt("ES256", "ec", &valid_claims(), es256_sign);
            let mut parts: Vec<String> = token.split('.').map(str::to_string).collect();
            parts[1] = b64url(
                json!({"sub": "attacker", "role": "service_role", "exp": now_secs() + 600})
                    .to_string(),
            );
            let tampered = parts.join(".");
            assert!(matches!(
                a.get_claims(Some(&tampered)).await,
                Err(AuthError::InvalidToken(m)) if m.contains("signature")
            ));

            // Signed with a key other than the one `kid` names.
            let other = p256::ecdsa::SigningKey::from_slice(&[8u8; 32]).unwrap();
            let token = signed_jwt("ES256", "ec", &valid_claims(), |m| {
                use p256::ecdsa::signature::Signer;
                let sig: p256::ecdsa::Signature = other.sign(m);
                sig.to_bytes().to_vec()
            });
            assert!(matches!(
                a.get_claims(Some(&token)).await,
                Err(AuthError::InvalidToken(_))
            ));

            // Right signature, but the header's alg does not match the key.
            let token = signed_jwt("RS256", "ec", &valid_claims(), rs256_sign);
            assert!(matches!(
                a.get_claims(Some(&token)).await,
                Err(AuthError::InvalidToken(_))
            ));

            // Expired (beyond the leeway) tokens are rejected before any request.
            let before = s.received_requests().await.unwrap().len();
            let expired = json!({"sub": "u1", "exp": now_secs() - 60});
            let token = signed_jwt("ES256", "ec", &expired, es256_sign);
            assert!(matches!(
                a.get_claims(Some(&token)).await,
                Err(AuthError::InvalidToken(m)) if m.contains("expired")
            ));
            let no_exp = json!({"sub": "u1"});
            let token = signed_jwt("ES256", "ec", &no_exp, es256_sign);
            assert!(matches!(
                a.get_claims(Some(&token)).await,
                Err(AuthError::InvalidToken(m)) if m.contains("exp")
            ));
            assert_eq!(s.received_requests().await.unwrap().len(), before);
            assert_eq!(requests_to(&s, "/auth/v1/user").await, 0);
        }

        #[tokio::test]
        async fn falls_back_to_get_user_for_hs256_and_unknown_keys() {
            let s = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/auth/v1/.well-known/jwks.json"))
                .respond_with(
                    ResponseTemplate::new(200).set_body_json(json!({"keys": [es256_jwk("ec")]})),
                )
                .mount(&s)
                .await;
            Mock::given(method("GET"))
                .and(path("/auth/v1/user"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": "u1"})))
                .mount(&s)
                .await;
            let a = AuthClient::new(&s.uri(), "anon").unwrap();

            // HS256: shared secret, cannot be checked here.
            let hs = unsigned_jwt(valid_claims());
            let verified = a.get_claims(Some(&hs)).await.unwrap();
            assert_eq!(verified.claims["sub"], "u1");
            assert_eq!(requests_to(&s, "/auth/v1/user").await, 1);
            assert_eq!(requests_to(&s, "/auth/v1/.well-known/jwks.json").await, 0);

            // Asymmetric alg but no kid: GoTrue validates.
            let token = format!(
                "{}.{}.{}",
                b64url(json!({"alg": "ES256"}).to_string()),
                b64url(valid_claims().to_string()),
                b64url("x")
            );
            a.get_claims(Some(&token)).await.unwrap();
            assert_eq!(requests_to(&s, "/auth/v1/user").await, 2);

            // Unknown kid: the JWKS is (re)fetched, then GoTrue validates.
            let token = signed_jwt("ES256", "missing", &valid_claims(), es256_sign);
            a.get_claims(Some(&token)).await.unwrap();
            assert_eq!(requests_to(&s, "/auth/v1/.well-known/jwks.json").await, 1);
            assert_eq!(requests_to(&s, "/auth/v1/user").await, 3);
            // Still unknown next time: the JWKS was fetched under 30 s ago,
            // so GoTrue validates without another fetch.
            a.get_claims(Some(&token)).await.unwrap();
            assert_eq!(requests_to(&s, "/auth/v1/.well-known/jwks.json").await, 1);
            assert_eq!(requests_to(&s, "/auth/v1/user").await, 4);

            // GoTrue rejecting the token is an error.
            let s2 = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/auth/v1/user"))
                .respond_with(ResponseTemplate::new(401).set_body_json(json!({"msg": "bad jwt"})))
                .mount(&s2)
                .await;
            let b = AuthClient::new(&s2.uri(), "anon").unwrap();
            assert!(matches!(
                b.get_claims(Some(&hs)).await,
                Err(AuthError::Api { status: 401, .. })
            ));
        }

        #[tokio::test]
        async fn get_claims_defaults_to_the_current_session_and_accepts_pinned_keys() {
            let s = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/auth/v1/.well-known/jwks.json"))
                .respond_with(ResponseTemplate::new(500))
                .mount(&s)
                .await;
            let a = AuthClient::new(&s.uri(), "anon").unwrap();
            assert!(matches!(
                a.get_claims(None).await,
                Err(AuthError::NoSession)
            ));
            let token = signed_jwt("ES256", "ec", &valid_claims(), es256_sign);
            let mut session = poc_session(&token, "RT", Some(now_secs() + 600));
            session.access_token = token.clone();
            a.set_session_unchecked(session).await;
            let pinned: JwksResponse =
                serde_json::from_value(json!({"keys": [es256_jwk("ec")]})).unwrap();
            let verified = a.get_claims_with_keys(None, &pinned).await.unwrap();
            assert_eq!(verified.claims["sub"], "u1");
            assert!(s.received_requests().await.unwrap().is_empty());
            // Without the pinned keys the JWKS endpoint failing surfaces.
            assert!(a.get_claims(None).await.is_err());
        }

        #[tokio::test]
        async fn pinned_keys_are_the_only_keys() {
            // The project's JWKS has the key; the pinned set does not.
            let s = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/auth/v1/.well-known/jwks.json"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(json!({"keys": [es256_jwk("ec"), rsa_jwk("rsa")]})),
                )
                .mount(&s)
                .await;
            Mock::given(method("GET"))
                .and(path("/auth/v1/user"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": "u1"})))
                .mount(&s)
                .await;
            let a = AuthClient::new(&s.uri(), "anon").unwrap();
            let pinned: JwksResponse =
                serde_json::from_value(json!({"keys": [es256_jwk("ec")]})).unwrap();

            // Unknown kid: an error, with no JWKS fetch and no GET /user.
            let token = signed_jwt("RS256", "rsa", &valid_claims(), rs256_sign);
            assert!(matches!(
                a.get_claims_with_keys(Some(&token), &pinned).await,
                Err(AuthError::InvalidToken(m)) if m.contains("pinned")
            ));
            // A kid the pinned set has, but signed by another key.
            let token = signed_jwt("ES256", "ec", &valid_claims(), |m| {
                use p256::ecdsa::signature::Signer;
                let other = p256::ecdsa::SigningKey::from_slice(&[8u8; 32]).unwrap();
                let sig: p256::ecdsa::Signature = other.sign(m);
                sig.to_bytes().to_vec()
            });
            assert!(a.get_claims_with_keys(Some(&token), &pinned).await.is_err());
            assert!(s.received_requests().await.unwrap().is_empty());

            // HS256 and no-kid tokens still go to GoTrue.
            let hs = unsigned_jwt(valid_claims());
            a.get_claims_with_keys(Some(&hs), &pinned).await.unwrap();
            let no_kid = format!(
                "{}.{}.{}",
                b64url(json!({"alg": "ES256"}).to_string()),
                b64url(valid_claims().to_string()),
                b64url("x")
            );
            a.get_claims_with_keys(Some(&no_kid), &pinned)
                .await
                .unwrap();
            assert_eq!(requests_to(&s, "/auth/v1/user").await, 2);
            assert_eq!(requests_to(&s, "/auth/v1/.well-known/jwks.json").await, 0);
        }

        #[tokio::test]
        async fn unknown_kids_refetch_the_jwks_at_most_once_per_window() {
            let s = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/auth/v1/.well-known/jwks.json"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(json!({"keys": [es256_jwk("ec")]}))
                        .set_delay(std::time::Duration::from_millis(200)),
                )
                .mount(&s)
                .await;
            Mock::given(method("GET"))
                .and(path("/auth/v1/user"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": "u1"})))
                .mount(&s)
                .await;
            let a = AuthClient::new(&s.uri(), "anon").unwrap();

            // Concurrent unknown kids share one in-flight fetch...
            let mut set = tokio::task::JoinSet::new();
            for i in 0..20 {
                let a = a.clone();
                let t = signed_jwt("ES256", &format!("kid-{i}"), &valid_claims(), es256_sign);
                set.spawn(async move { a.get_claims(Some(&t)).await.map(|_| ()) });
            }
            while let Some(res) = set.join_next().await {
                res.unwrap().unwrap();
            }
            // ...and later ones inside the window do not fetch at all.
            for i in 20..40 {
                let t = signed_jwt("ES256", &format!("kid-{i}"), &valid_claims(), es256_sign);
                a.get_claims(Some(&t)).await.unwrap();
            }
            assert_eq!(requests_to(&s, "/auth/v1/.well-known/jwks.json").await, 1);
            assert_eq!(requests_to(&s, "/auth/v1/user").await, 40);

            // A known kid is still verified locally from the cache.
            let t = signed_jwt("ES256", "ec", &valid_claims(), es256_sign);
            a.get_claims(Some(&t)).await.unwrap();
            assert_eq!(requests_to(&s, "/auth/v1/user").await, 40);
            assert_eq!(requests_to(&s, "/auth/v1/.well-known/jwks.json").await, 1);
        }

        // ─── Attack matrix ───────────────────────────────────

        /// A JWKS server whose `GET /user` rejects every token, so any
        /// token that is not verified locally must end in an error.
        async fn attack_server(keys: serde_json::Value) -> MockServer {
            let s = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/auth/v1/.well-known/jwks.json"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({"keys": keys})))
                .mount(&s)
                .await;
            Mock::given(method("GET"))
                .and(path("/auth/v1/user"))
                .respond_with(
                    ResponseTemplate::new(401).set_body_json(json!({"msg": "invalid JWT"})),
                )
                .mount(&s)
                .await;
            s
        }

        const JWKS_PATH: &str = "/auth/v1/.well-known/jwks.json";
        const USER_PATH: &str = "/auth/v1/user";

        fn rejected_by_gotrue(r: &Result<VerifiedClaims, AuthError>) -> bool {
            matches!(r, Err(AuthError::Api { status: 401, .. }))
        }

        fn jwk_of(v: serde_json::Value) -> Jwk {
            serde_json::from_value(v).unwrap()
        }

        fn without_alg(mut v: serde_json::Value) -> serde_json::Value {
            v.as_object_mut().unwrap().remove("alg");
            v
        }

        fn hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
            let mut k = if key.len() > 64 {
                Sha256::digest(key).to_vec()
            } else {
                key.to_vec()
            };
            k.resize(64, 0);
            let pad = |b: u8| k.iter().map(|x| x ^ b).collect::<Vec<u8>>();
            let inner = Sha256::new()
                .chain_update(pad(0x36))
                .chain_update(msg)
                .finalize();
            Sha256::new()
                .chain_update(pad(0x5c))
                .chain_update(inner)
                .finalize()
                .to_vec()
        }

        #[tokio::test]
        async fn alg_none_is_never_verified_locally() {
            let s = attack_server(json!([rsa_jwk("rsa"), es256_jwk("ec")])).await;
            let a = AuthClient::new(&s.uri(), "anon").unwrap();
            let payload = b64url(valid_claims().to_string());
            let mut sent_to_gotrue = 0;
            for alg in ["none", "None", "NONE", "nOnE", ""] {
                for kid in [Some("rsa"), Some("ec"), None] {
                    let mut header = json!({"alg": alg, "typ": "JWT"});
                    if let Some(kid) = kid {
                        header["kid"] = json!(kid);
                    }
                    let h = b64url(header.to_string());
                    // Empty signature segment, and a junk one.
                    for sig in [String::new(), b64url("x")] {
                        let token = format!("{h}.{payload}.{sig}");
                        let r = a.get_claims(Some(&token)).await;
                        assert!(rejected_by_gotrue(&r), "{alg} {kid:?} {sig:?}: {r:?}");
                        sent_to_gotrue += 1;
                    }
                    // No signature segment at all: not even a JWT.
                    let r = a.get_claims(Some(&format!("{h}.{payload}"))).await;
                    assert!(matches!(r, Err(AuthError::InvalidToken(_))), "{r:?}");
                }
            }
            // A missing alg is no different.
            let h = b64url(json!({"kid": "rsa"}).to_string());
            let r = a.get_claims(Some(&format!("{h}.{payload}."))).await;
            assert!(rejected_by_gotrue(&r), "{r:?}");
            sent_to_gotrue += 1;
            // Never treated as locally verifiable: no JWKS lookup, and every
            // well-formed token was left to GoTrue, which said no.
            assert_eq!(requests_to(&s, JWKS_PATH).await, 0);
            assert_eq!(requests_to(&s, USER_PATH).await, sent_to_gotrue);

            // Pinned keys: `none` with a kid is refused outright; without a
            // kid GoTrue decides (and refuses).
            let pinned: JwksResponse =
                serde_json::from_value(json!({"keys": [rsa_jwk("rsa")]})).unwrap();
            let with_kid = format!(
                "{}.{payload}.",
                b64url(json!({"alg": "none", "kid": "rsa"}).to_string())
            );
            assert!(matches!(
                a.get_claims_with_keys(Some(&with_kid), &pinned).await,
                Err(AuthError::InvalidToken(m)) if m.contains("pinned")
            ));
            let no_kid = format!("{}.{payload}.", b64url(json!({"alg": "none"}).to_string()));
            let r = a.get_claims_with_keys(Some(&no_kid), &pinned).await;
            assert!(rejected_by_gotrue(&r), "{r:?}");
            assert_eq!(requests_to(&s, USER_PATH).await, sent_to_gotrue + 1);
            assert_eq!(requests_to(&s, JWKS_PATH).await, 0);
        }

        #[tokio::test]
        async fn hmac_signed_with_public_key_material_is_never_verified_locally() {
            use rsa::pkcs8::EncodePublicKey;
            use rsa::traits::PublicKeyParts;

            let s = attack_server(json!([rsa_jwk("rsa"), es256_jwk("ec"), ed_jwk("ed")])).await;
            let a = AuthClient::new(&s.uri(), "anon").unwrap();
            let rsa_pub = rsa_key().to_public_key();
            let pem = rsa_pub
                .to_public_key_pem(rsa::pkcs8::LineEnding::LF)
                .unwrap();
            let der = rsa_pub.to_public_key_der().unwrap();
            let ec_point = es256_key().verifying_key().to_sec1_point(false);
            let mut sec1 = vec![0x04];
            sec1.extend_from_slice(ec_point.x().unwrap());
            sec1.extend_from_slice(ec_point.y().unwrap());
            let rsa_n = rsa_jwk("rsa")["n"].as_str().unwrap().to_string();
            let ec_x = es256_jwk("ec")["x"].as_str().unwrap().to_string();

            // What an attacker can know about each public key, used as the
            // HMAC secret.
            let materials: Vec<(&str, Vec<u8>)> = vec![
                ("rsa", pem.as_bytes().to_vec()),
                ("rsa", pem.trim_end().as_bytes().to_vec()),
                ("rsa", der.as_bytes().to_vec()),
                ("rsa", rsa_pub.n().to_be_bytes_trimmed_vartime().to_vec()),
                ("rsa", rsa_n.as_bytes().to_vec()),
                ("rsa", rsa_jwk("rsa").to_string().into_bytes()),
                ("ec", sec1.clone()),
                ("ec", sec1[1..].to_vec()),
                ("ec", ec_x.as_bytes().to_vec()),
                ("ec", es256_jwk("ec").to_string().into_bytes()),
                ("ed", ed_key().verifying_key().to_bytes().to_vec()),
                ("ed", ed_jwk("ed").to_string().into_bytes()),
            ];
            let mut to_gotrue = 0;
            for (kid, key) in &materials {
                for alg in ["HS256", "HS384", "HS512"] {
                    let token = signed_jwt(alg, kid, &valid_claims(), |m| hmac_sha256(key, m));
                    let r = a.get_claims(Some(&token)).await;
                    assert!(rejected_by_gotrue(&r), "{alg}/{kid}: {r:?}");
                    to_gotrue += 1;
                    // Pinned keys holding that very key change nothing.
                    let pinned: JwksResponse = serde_json::from_value(
                        json!({"keys": [rsa_jwk("rsa"), es256_jwk("ec"), ed_jwk("ed")]}),
                    )
                    .unwrap();
                    let r = a.get_claims_with_keys(Some(&token), &pinned).await;
                    assert!(rejected_by_gotrue(&r), "pinned {alg}/{kid}: {r:?}");
                    to_gotrue += 1;
                }
            }
            // HS* never even looks at the JWKS: no local HMAC path exists.
            assert_eq!(requests_to(&s, JWKS_PATH).await, 0);
            assert_eq!(requests_to(&s, USER_PATH).await, to_gotrue);

            // The same HMAC under the key's own asymmetric alg fails the
            // local signature check, without asking GoTrue.
            for (kid, key) in &materials {
                let alg = match *kid {
                    "rsa" => "RS256",
                    "ec" => "ES256",
                    _ => "EdDSA",
                };
                let token = signed_jwt(alg, kid, &valid_claims(), |m| hmac_sha256(key, m));
                assert!(
                    matches!(
                        a.get_claims(Some(&token)).await,
                        Err(AuthError::InvalidToken(m)) if m.contains("signature")
                    ),
                    "{alg}/{kid}"
                );
            }
            assert_eq!(requests_to(&s, USER_PATH).await, to_gotrue);
            assert_eq!(requests_to(&s, JWKS_PATH).await, 1);
        }

        #[tokio::test]
        async fn header_alg_must_match_the_key_type() {
            // Keys without an `alg`, so only the key type stands in the way.
            let keys = json!([
                without_alg(rsa_jwk("rsa")),
                without_alg(es256_jwk("ec")),
                without_alg(ed_jwk("ed"))
            ]);
            let s = attack_server(keys.clone()).await;
            let a = AuthClient::new(&s.uri(), "anon").unwrap();
            let pinned: JwksResponse = serde_json::from_value(json!({"keys": keys})).unwrap();
            type Signer = fn(&[u8]) -> Vec<u8>;
            for (alg, sign, wrong_kids) in [
                ("RS256", rs256_sign as Signer, ["ec", "ed"]),
                ("ES256", es256_sign, ["rsa", "ed"]),
                ("EdDSA", ed_sign, ["rsa", "ec"]),
            ] {
                for kid in wrong_kids {
                    let token = signed_jwt(alg, kid, &valid_claims(), sign);
                    for r in [
                        a.get_claims(Some(&token)).await,
                        a.get_claims_with_keys(Some(&token), &pinned).await,
                    ] {
                        assert!(
                            matches!(&r, Err(AuthError::InvalidToken(m)) if m.contains("key")),
                            "{alg} with {kid}: {r:?}"
                        );
                    }
                }
            }
            // The right pairings verify (so the keys themselves are fine).
            for (alg, kid, sign) in [
                ("RS256", "rsa", rs256_sign as Signer),
                ("ES256", "ec", es256_sign),
                ("EdDSA", "ed", ed_sign),
            ] {
                let token = signed_jwt(alg, kid, &valid_claims(), sign);
                a.get_claims(Some(&token)).await.unwrap();
            }
            assert_eq!(requests_to(&s, USER_PATH).await, 0);
        }

        #[tokio::test]
        async fn missing_and_unknown_kids_never_fail_open() {
            let s = attack_server(json!([rsa_jwk("rsa")])).await;
            let a = AuthClient::new(&s.uri(), "anon").unwrap();
            let pinned: JwksResponse =
                serde_json::from_value(json!({"keys": [rsa_jwk("rsa")]})).unwrap();

            // A genuinely signed token without a kid: GoTrue decides (here: no).
            let no_kid = {
                let header = b64url(json!({"alg": "RS256"}).to_string());
                let input = format!("{}.{}", header, b64url(valid_claims().to_string()));
                format!("{}.{}", input, b64url(rs256_sign(input.as_bytes())))
            };
            assert!(rejected_by_gotrue(&a.get_claims(Some(&no_kid)).await));
            assert!(rejected_by_gotrue(
                &a.get_claims_with_keys(Some(&no_kid), &pinned).await
            ));
            assert_eq!(requests_to(&s, JWKS_PATH).await, 0);
            assert_eq!(requests_to(&s, USER_PATH).await, 2);

            // A kid the JWKS does not have, even after a refetch: GoTrue decides.
            let rotated = signed_jwt("RS256", "rotated", &valid_claims(), rs256_sign);
            assert!(rejected_by_gotrue(&a.get_claims(Some(&rotated)).await));
            assert_eq!(requests_to(&s, JWKS_PATH).await, 1);
            assert_eq!(requests_to(&s, USER_PATH).await, 3);

            // A kid not in the pinned set: refused locally, nothing sent.
            assert!(matches!(
                a.get_claims_with_keys(Some(&rotated), &pinned).await,
                Err(AuthError::InvalidToken(m)) if m.contains("pinned")
            ));
            // A pinned kid with an alg this crate cannot verify: refused.
            for alg in ["PS256", "ES384", "RS512"] {
                let t = signed_jwt(alg, "rsa", &valid_claims(), rs256_sign);
                assert!(matches!(
                    a.get_claims_with_keys(Some(&t), &pinned).await,
                    Err(AuthError::InvalidToken(_))
                ));
                // Unpinned, such tokens are GoTrue's call.
                assert!(rejected_by_gotrue(&a.get_claims(Some(&t)).await));
            }
            assert_eq!(requests_to(&s, USER_PATH).await, 6);
            assert_eq!(requests_to(&s, JWKS_PATH).await, 1);
        }

        #[tokio::test]
        async fn broken_jwks_responses_never_fail_open() {
            let token = signed_jwt("RS256", "rsa", &valid_claims(), rs256_sign);
            // (label, status, content type, body, error is from GoTrue's /user)
            let cases: Vec<(&str, u16, &str, String, bool)> = vec![
                (
                    "500",
                    500,
                    "application/json",
                    json!({"msg": "boom"}).to_string(),
                    false,
                ),
                ("404", 404, "text/plain", "not found".into(), false),
                (
                    "empty keys",
                    200,
                    "application/json",
                    json!({"keys": []}).to_string(),
                    true,
                ),
                (
                    "garbage",
                    200,
                    "application/json",
                    "not json {".into(),
                    false,
                ),
                ("html", 200, "text/html", "<html>login</html>".into(), false),
                (
                    "no keys field",
                    200,
                    "application/json",
                    json!({"foo": 1}).to_string(),
                    false,
                ),
                (
                    "keys not a list",
                    200,
                    "application/json",
                    json!({"keys": "x"}).to_string(),
                    false,
                ),
                (
                    "key without kty",
                    200,
                    "application/json",
                    json!({"keys": [{"kid": "rsa", "n": "AQAB", "e": "AQAB"}]}).to_string(),
                    false,
                ),
                (
                    "key without n/e",
                    200,
                    "application/json",
                    json!({"keys": [{"kty": "RSA", "kid": "rsa"}]}).to_string(),
                    false,
                ),
                (
                    "another key under the kid",
                    200,
                    "application/json",
                    json!({"keys": [es256_jwk("rsa")]}).to_string(),
                    false,
                ),
            ];
            for (label, status, content_type, body, via_gotrue) in cases {
                let s = MockServer::start().await;
                Mock::given(method("GET"))
                    .and(path(JWKS_PATH))
                    .respond_with(
                        ResponseTemplate::new(status).set_body_raw(body.into_bytes(), content_type),
                    )
                    .mount(&s)
                    .await;
                Mock::given(method("GET"))
                    .and(path(USER_PATH))
                    .respond_with(ResponseTemplate::new(401).set_body_json(json!({"msg": "no"})))
                    .mount(&s)
                    .await;
                let a = AuthClient::new(&s.uri(), "anon").unwrap();
                let r = a.get_claims(Some(&token)).await;
                assert!(r.is_err(), "{label}: accepted");
                assert_eq!(rejected_by_gotrue(&r), via_gotrue, "{label}: {r:?}");
                assert_eq!(
                    requests_to(&s, USER_PATH).await,
                    usize::from(via_gotrue),
                    "{label}"
                );
                // Within the refetch window the JWKS is not asked again; the
                // token goes to GoTrue, which still says no.
                let r = a.get_claims(Some(&token)).await;
                assert!(r.is_err(), "{label}: accepted on retry");
                assert_eq!(requests_to(&s, JWKS_PATH).await, 1, "{label}");
            }
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn parallel_unknown_kids_share_one_jwks_fetch() {
            let s = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path(JWKS_PATH))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(json!({"keys": [rsa_jwk("rsa")]}))
                        .set_delay(std::time::Duration::from_millis(300)),
                )
                .expect(1)
                .mount(&s)
                .await;
            Mock::given(method("GET"))
                .and(path(USER_PATH))
                .respond_with(ResponseTemplate::new(401).set_body_json(json!({"msg": "no"})))
                .expect(20)
                .mount(&s)
                .await;
            let a = AuthClient::new(&s.uri(), "anon").unwrap();
            let token = signed_jwt("RS256", "unknown", &valid_claims(), rs256_sign);
            let barrier = Arc::new(tokio::sync::Barrier::new(20));
            let mut set = tokio::task::JoinSet::new();
            for _ in 0..20 {
                let (a, t, barrier) = (a.clone(), token.clone(), barrier.clone());
                set.spawn(async move {
                    barrier.wait().await;
                    a.get_claims(Some(&t)).await
                });
            }
            while let Some(r) = set.join_next().await {
                assert!(rejected_by_gotrue(&r.unwrap()));
            }
            s.verify().await;
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn parallel_cold_cache_verifications_share_one_jwks_fetch() {
            let s = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path(JWKS_PATH))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(json!({"keys": [rsa_jwk("rsa")]}))
                        .set_delay(std::time::Duration::from_millis(300)),
                )
                .expect(1)
                .mount(&s)
                .await;
            Mock::given(method("GET"))
                .and(path(USER_PATH))
                .respond_with(ResponseTemplate::new(500))
                .expect(0)
                .mount(&s)
                .await;
            let a = AuthClient::new(&s.uri(), "anon").unwrap();
            let token = signed_jwt("RS256", "rsa", &valid_claims(), rs256_sign);
            let barrier = Arc::new(tokio::sync::Barrier::new(20));
            let mut set = tokio::task::JoinSet::new();
            for _ in 0..20 {
                let (a, t, barrier) = (a.clone(), token.clone(), barrier.clone());
                set.spawn(async move {
                    barrier.wait().await;
                    a.get_claims(Some(&t)).await
                });
            }
            while let Some(r) = set.join_next().await {
                assert_eq!(r.unwrap().unwrap().claims["sub"], "u1");
            }
            s.verify().await;
        }

        #[test]
        fn verify_signature_rejects_every_malformed_key_and_signature() {
            let msg: &[u8] = b"header.payload";
            let es = es256_sign(msg);
            let rs = rs256_sign(msg);
            let ed = ed_sign(msg);
            // Controls: the genuine pairs verify.
            jwt::verify_signature("ES256", &jwk_of(es256_jwk("k")), msg, &es).unwrap();
            jwt::verify_signature("RS256", &jwk_of(rsa_jwk("k")), msg, &rs).unwrap();
            jwt::verify_signature("EdDSA", &jwk_of(ed_jwk("k")), msg, &ed).unwrap();

            let set = |mut v: serde_json::Value, field: &str, value: serde_json::Value| {
                v[field] = value;
                v
            };
            let drop_field = |mut v: serde_json::Value, field: &str| {
                v.as_object_mut().unwrap().remove(field);
                v
            };
            let ec_x = es256_key().verifying_key().to_sec1_point(false);
            let (x, y) = (ec_x.x().unwrap().to_vec(), ec_x.y().unwrap().to_vec());
            let ed_x = ed_key().verifying_key().to_bytes().to_vec();
            let with = |bytes: &[u8], extra: &[u8]| [bytes, extra].concat();
            let flip = |mut sig: Vec<u8>| {
                let i = sig.len() / 2;
                sig[i] ^= 0x01;
                sig
            };
            let ec = es256_jwk("k");
            let okp = ed_jwk("k");
            let rsa = rsa_jwk("k");

            let cases: Vec<(&str, &str, serde_json::Value, Vec<u8>, &str)> = vec![
                // Key type does not match the alg.
                (
                    "RS256/EC",
                    "RS256",
                    without_alg(ec.clone()),
                    rs.clone(),
                    "not an RSA key",
                ),
                (
                    "RS256/OKP",
                    "RS256",
                    without_alg(okp.clone()),
                    rs.clone(),
                    "not an RSA key",
                ),
                (
                    "ES256/RSA",
                    "ES256",
                    without_alg(rsa.clone()),
                    es.clone(),
                    "not a P-256",
                ),
                (
                    "ES256/OKP",
                    "ES256",
                    without_alg(okp.clone()),
                    es.clone(),
                    "not a P-256",
                ),
                (
                    "ES256/P-384",
                    "ES256",
                    set(ec.clone(), "crv", json!("P-384")),
                    es.clone(),
                    "not a P-256",
                ),
                (
                    "ES256/no crv",
                    "ES256",
                    drop_field(ec.clone(), "crv"),
                    es.clone(),
                    "not a P-256",
                ),
                (
                    "EdDSA/RSA",
                    "EdDSA",
                    without_alg(rsa.clone()),
                    ed.clone(),
                    "not an Ed25519",
                ),
                (
                    "EdDSA/EC",
                    "EdDSA",
                    without_alg(ec.clone()),
                    ed.clone(),
                    "not an Ed25519",
                ),
                (
                    "EdDSA/X25519",
                    "EdDSA",
                    set(okp.clone(), "crv", json!("X25519")),
                    ed.clone(),
                    "not an Ed25519",
                ),
                (
                    "kty lowercase",
                    "RS256",
                    set(without_alg(rsa.clone()), "kty", json!("rsa")),
                    rs.clone(),
                    "not an RSA key",
                ),
                // The key's own alg disagrees with the header.
                (
                    "key alg",
                    "ES256",
                    set(ec.clone(), "alg", json!("RS256")),
                    es.clone(),
                    "does not match the signing key",
                ),
                // EC coordinates.
                (
                    "EC x 31",
                    "ES256",
                    set(ec.clone(), "x", json!(b64url(&x[1..]))),
                    es.clone(),
                    "32 bytes",
                ),
                (
                    "EC x 33",
                    "ES256",
                    set(ec.clone(), "x", json!(b64url(with(&[0], &x)))),
                    es.clone(),
                    "32 bytes",
                ),
                (
                    "EC y 31",
                    "ES256",
                    set(ec.clone(), "y", json!(b64url(&y[1..]))),
                    es.clone(),
                    "32 bytes",
                ),
                (
                    "EC y 33",
                    "ES256",
                    set(ec.clone(), "y", json!(b64url(with(&y, &[0])))),
                    es.clone(),
                    "32 bytes",
                ),
                (
                    "EC off curve",
                    "ES256",
                    set(
                        set(ec.clone(), "x", json!(b64url([1u8; 32]))),
                        "y",
                        json!(b64url([2u8; 32])),
                    ),
                    es.clone(),
                    "Invalid EC JWK",
                ),
                (
                    "EC zero point",
                    "ES256",
                    set(
                        set(ec.clone(), "x", json!(b64url([0u8; 32]))),
                        "y",
                        json!(b64url([0u8; 32])),
                    ),
                    es.clone(),
                    "Invalid EC JWK",
                ),
                (
                    "EC y negated",
                    "ES256",
                    set(ec.clone(), "y", json!(b64url([0xffu8; 32]))),
                    es.clone(),
                    "Invalid EC JWK",
                ),
                (
                    "EC no x",
                    "ES256",
                    drop_field(ec.clone(), "x"),
                    es.clone(),
                    "missing the x field",
                ),
                (
                    "EC no y",
                    "ES256",
                    drop_field(ec.clone(), "y"),
                    es.clone(),
                    "missing the y field",
                ),
                (
                    "EC x not base64url",
                    "ES256",
                    set(ec.clone(), "x", json!("a+b/c")),
                    es.clone(),
                    "base64",
                ),
                // Ed25519 public key.
                (
                    "Ed x 31",
                    "EdDSA",
                    set(okp.clone(), "x", json!(b64url(&ed_x[1..]))),
                    ed.clone(),
                    "32 bytes",
                ),
                (
                    "Ed x 33",
                    "EdDSA",
                    set(okp.clone(), "x", json!(b64url(with(&ed_x, &[0])))),
                    ed.clone(),
                    "32 bytes",
                ),
                (
                    "Ed no x",
                    "EdDSA",
                    drop_field(okp.clone(), "x"),
                    ed.clone(),
                    "missing the x field",
                ),
                (
                    "Ed x not base64url",
                    "EdDSA",
                    set(okp.clone(), "x", json!("!!")),
                    ed.clone(),
                    "base64",
                ),
                // RSA public key.
                (
                    "RSA no n",
                    "RS256",
                    drop_field(rsa.clone(), "n"),
                    rs.clone(),
                    "missing the n field",
                ),
                (
                    "RSA no e",
                    "RS256",
                    drop_field(rsa.clone(), "e"),
                    rs.clone(),
                    "missing the e field",
                ),
                (
                    "RSA n not base64url",
                    "RS256",
                    set(rsa.clone(), "n", json!("a b")),
                    rs.clone(),
                    "base64",
                ),
                (
                    "RSA e = 0",
                    "RS256",
                    set(rsa.clone(), "e", json!(b64url([0u8]))),
                    rs.clone(),
                    "Invalid",
                ),
                // Signatures.
                (
                    "ES256 sig 63",
                    "ES256",
                    ec.clone(),
                    es[..63].to_vec(),
                    "malformed ECDSA",
                ),
                (
                    "ES256 sig 65",
                    "ES256",
                    ec.clone(),
                    with(&es, &[0]),
                    "malformed ECDSA",
                ),
                (
                    "ES256 sig empty",
                    "ES256",
                    ec.clone(),
                    vec![],
                    "malformed ECDSA",
                ),
                (
                    "ES256 sig zeros",
                    "ES256",
                    ec.clone(),
                    vec![0; 64],
                    "Invalid JWT signature",
                ),
                (
                    "ES256 sig flipped",
                    "ES256",
                    ec.clone(),
                    flip(es.clone()),
                    "Invalid JWT signature",
                ),
                (
                    "EdDSA sig 63",
                    "EdDSA",
                    okp.clone(),
                    ed[..63].to_vec(),
                    "malformed Ed25519",
                ),
                (
                    "EdDSA sig 65",
                    "EdDSA",
                    okp.clone(),
                    with(&ed, &[0]),
                    "malformed Ed25519",
                ),
                (
                    "EdDSA sig empty",
                    "EdDSA",
                    okp.clone(),
                    vec![],
                    "malformed Ed25519",
                ),
                (
                    "EdDSA sig flipped",
                    "EdDSA",
                    okp.clone(),
                    flip(ed.clone()),
                    "Invalid JWT signature",
                ),
                (
                    "RS256 sig 255",
                    "RS256",
                    rsa.clone(),
                    rs[..255].to_vec(),
                    "Invalid JWT signature",
                ),
                (
                    "RS256 sig 257",
                    "RS256",
                    rsa.clone(),
                    with(&rs, &[0]),
                    "Invalid JWT signature",
                ),
                (
                    "RS256 sig empty",
                    "RS256",
                    rsa.clone(),
                    vec![],
                    "Invalid JWT signature",
                ),
                (
                    "RS256 sig zeros",
                    "RS256",
                    rsa.clone(),
                    vec![0; 256],
                    "Invalid JWT signature",
                ),
                (
                    "RS256 sig flipped",
                    "RS256",
                    rsa.clone(),
                    flip(rs.clone()),
                    "Invalid JWT signature",
                ),
                // Algorithms that are never verified locally.
                (
                    "HS256",
                    "HS256",
                    without_alg(rsa.clone()),
                    rs.clone(),
                    "unsupported",
                ),
                (
                    "none",
                    "none",
                    without_alg(rsa.clone()),
                    vec![],
                    "unsupported",
                ),
                (
                    "PS256",
                    "PS256",
                    without_alg(rsa.clone()),
                    rs.clone(),
                    "unsupported",
                ),
                (
                    "es256",
                    "es256",
                    without_alg(ec.clone()),
                    es.clone(),
                    "unsupported",
                ),
            ];
            for (label, alg, key, sig, expected) in cases {
                match jwt::verify_signature(alg, &jwk_of(key), msg, &sig) {
                    Err(AuthError::InvalidToken(m)) if m.contains(expected) => {}
                    other => panic!("{label}: expected {expected:?}, got {other:?}"),
                }
            }
            // A good signature over a different message.
            for (alg, key, sig) in [("ES256", ec, es), ("RS256", rsa, rs), ("EdDSA", okp, ed)] {
                assert!(matches!(
                    jwt::verify_signature(alg, &jwk_of(key), b"header.other", &sig),
                    Err(AuthError::InvalidToken(m)) if m.contains("does not match")
                ));
            }
        }
    }

    // ─── Events, MFA, scoped session updates ─────────────────

    #[tokio::test]
    async fn verify_otp_recovery_and_mfa_verify_emit_their_own_events() {
        let s = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/factors/factor-1/challenge"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": "ch-1"})))
            .mount(&s)
            .await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_json(session_json()))
            .mount(&s)
            .await;
        let a = AuthClient::new(&s.uri(), "anon").unwrap();
        let mut sub = a.on_auth_state_change();
        assert_eq!(
            sub.next().await.unwrap().event,
            AuthChangeEvent::InitialSession
        );

        a.verify_otp(VerifyOtpParams::email("a@b.c", "123456", OtpType::Recovery))
            .await
            .unwrap();
        assert_eq!(
            sub.next().await.unwrap().event,
            AuthChangeEvent::PasswordRecovery
        );
        a.verify_otp(VerifyOtpParams::token_hash("hash", OtpType::MagicLink))
            .await
            .unwrap();
        assert_eq!(sub.next().await.unwrap().event, AuthChangeEvent::SignedIn);
        a.mfa_verify("jwt", "factor-1", MfaVerifyParams::new("ch-1", "123456"))
            .await
            .unwrap();
        let event = sub.next().await.unwrap();
        assert_eq!(event.event, AuthChangeEvent::MfaChallengeVerified);
        assert!(event.session.is_some());
        a.mfa_challenge_and_verify("jwt", "factor-1", "123456")
            .await
            .unwrap();
        assert_eq!(
            sub.next().await.unwrap().event,
            AuthChangeEvent::MfaChallengeVerified
        );
    }

    fn factor(id: &str, kind: &str, status: &str) -> Factor {
        Factor {
            id: id.into(),
            friendly_name: None,
            factor_type: kind.into(),
            status: status.into(),
            phone: None,
            last_challenged_at: None,
            created_at: None,
            updated_at: None,
        }
    }

    #[test]
    fn assurance_level_reads_aal_claim_and_verified_factors() {
        let none: [Factor; 0] = [];
        let verified = [factor("f1", "webauthn", "verified")];
        let unverified = [factor("f2", "totp", "unverified")];

        let aal1 = json!({"aal": "aal1", "amr": [{"method": "password", "timestamp": 1}]});
        let info = assurance_level_from_claims(&aal1, &none);
        assert_eq!(info.current_level, Some(AuthenticatorAssuranceLevel::Aal1));
        assert_eq!(info.next_level, Some(AuthenticatorAssuranceLevel::Aal1));
        assert_eq!(info.current_authentication_methods.len(), 1);
        let info = assurance_level_from_claims(&aal1, &unverified);
        assert_eq!(info.next_level, Some(AuthenticatorAssuranceLevel::Aal1));
        let info = assurance_level_from_claims(&aal1, &verified);
        assert_eq!(info.next_level, Some(AuthenticatorAssuranceLevel::Aal2));

        let aal2 = json!({"aal": "aal2", "amr": [{"method": "password"}, {"method": "totp"}]});
        let info = assurance_level_from_claims(&aal2, &verified);
        assert_eq!(info.current_level, Some(AuthenticatorAssuranceLevel::Aal2));
        assert_eq!(info.next_level, Some(AuthenticatorAssuranceLevel::Aal2));

        // No aal claim: fall back to amr.
        let amr_only = json!({"amr": [{"method": "password"}, {"method": "totp"}]});
        let info = assurance_level_from_claims(&amr_only, &none);
        assert_eq!(info.current_level, Some(AuthenticatorAssuranceLevel::Aal2));
        let amr_pw = json!({"amr": [{"method": "oauth"}]});
        let info = assurance_level_from_claims(&amr_pw, &none);
        assert_eq!(info.current_level, Some(AuthenticatorAssuranceLevel::Aal1));
        let info = assurance_level_from_claims(&json!({}), &none);
        assert_eq!(info.current_level, None);
        assert_eq!(info.next_level, None);
        let info = assurance_level_from_claims(&json!({}), &verified);
        assert_eq!(info.next_level, Some(AuthenticatorAssuranceLevel::Aal2));
    }

    #[test]
    fn list_factors_types_only_verified_factors() {
        let r = categorize_factors(vec![
            factor("t1", "totp", "verified"),
            factor("t2", "totp", "unverified"),
            factor("p1", "phone", "verified"),
            factor("w1", "webauthn", "verified"),
            factor("w2", "webauthn", "unverified"),
        ]);
        assert_eq!(r.all.len(), 5);
        assert_eq!(
            r.totp.iter().map(|f| f.id.as_str()).collect::<Vec<_>>(),
            ["t1"]
        );
        assert_eq!(
            r.phone.iter().map(|f| f.id.as_str()).collect::<Vec<_>>(),
            ["p1"]
        );
        assert_eq!(
            r.webauthn.iter().map(|f| f.id.as_str()).collect::<Vec<_>>(),
            ["w1"]
        );
    }

    #[tokio::test]
    async fn mfa_assurance_level_uses_token_claims() {
        let s = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/auth/v1/user"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "u1",
                "factors": [{"id": "f1", "factor_type": "totp", "status": "verified"}]
            })))
            .mount(&s)
            .await;
        let a = AuthClient::new(&s.uri(), "anon").unwrap();
        let token =
            unsigned_jwt(json!({"sub": "u1", "aal": "aal1", "amr": [{"method": "password"}]}));
        let info = a
            .mfa_get_authenticator_assurance_level(&token)
            .await
            .unwrap();
        assert_eq!(info.current_level, Some(AuthenticatorAssuranceLevel::Aal1));
        assert_eq!(info.next_level, Some(AuthenticatorAssuranceLevel::Aal2));
        let list = a.mfa_list_factors(&token).await.unwrap();
        assert_eq!(list.totp.len(), 1);
        assert!(list.phone.is_empty());
    }

    #[tokio::test]
    async fn update_user_and_sign_out_only_touch_the_matching_session() {
        let s = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path("/auth/v1/user"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"id": "u1", "email": "new@b.c"})),
            )
            .mount(&s)
            .await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/logout"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&s)
            .await;
        let a = AuthClient::new(&s.uri(), "anon").unwrap();
        let mut sub = a.on_auth_state_change();
        a.set_session_unchecked(poc_session("AT", "RT", Some(9999999999)))
            .await;
        assert_eq!(
            sub.next().await.unwrap().event,
            AuthChangeEvent::InitialSession
        );
        assert_eq!(sub.next().await.unwrap().event, AuthChangeEvent::SignedIn);

        // Some other user's token: the stored session is left alone.
        let params = UpdateUserParams {
            email: Some("new@b.c".into()),
            ..Default::default()
        };
        a.update_user("OTHER", params.clone()).await.unwrap();
        assert!(a.stored_session().await.unwrap().user.email.is_none());
        let e = sub.next().await.unwrap();
        assert_eq!(e.event, AuthChangeEvent::UserUpdated);
        assert!(e.session.is_none());
        a.sign_out("OTHER").await.unwrap();
        assert_eq!(a.stored_session().await.unwrap().access_token, "AT");

        // The session's own token updates / clears it.
        a.update_user("AT", params).await.unwrap();
        assert_eq!(
            a.stored_session().await.unwrap().user.email.as_deref(),
            Some("new@b.c")
        );
        let e = sub.next().await.unwrap();
        assert_eq!(e.event, AuthChangeEvent::UserUpdated);
        assert!(e.session.is_some());
        a.sign_out("AT").await.unwrap();
        assert!(a.stored_session().await.is_none());
        assert_eq!(sub.next().await.unwrap().event, AuthChangeEvent::SignedOut);
    }

    #[tokio::test]
    async fn restarting_auto_refresh_does_not_abort_an_in_flight_refresh() {
        let s = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/token"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(poc_session_json("AT2", "RT2", Some(9999999999)))
                    .set_delay(Duration::from_millis(300)),
            )
            .mount(&s)
            .await;
        let a = AuthClient::new(&s.uri(), "anon").unwrap();
        a.set_session_unchecked(poc_session("AT1", "RT1", Some(0)))
            .await;
        a.start_auto_refresh_with(fast_refresh());
        let server = &s;
        wait_for("the refresh to be in flight", || async move {
            request_count(server).await > 0
        })
        .await;
        // Restart (new config) and an explicit stop/start while it is in flight.
        a.start_auto_refresh_with(fast_refresh());
        a.stop_auto_refresh();
        assert!(!a.is_auto_refresh_running());
        a.start_auto_refresh_with(fast_refresh());
        assert!(a.is_auto_refresh_running());
        // The rotated token lands (an aborted request would have lost it)...
        let auth = &a;
        wait_for("the rotated refresh token", || async move {
            auth.stored_session().await.map(|s| s.refresh_token) == Some("RT2".into())
        })
        .await;
        // ...and, once every refresh queued behind it has run, the token
        // was spent exactly once.
        wait_for_in_flight_refresh(&a).await;
        assert_eq!(s.received_requests().await.unwrap().len(), 1);
        a.stop_auto_refresh();
        // Nothing is left running or in flight once the loop is stopped.
        wait_for("the retired loops to exit", || {
            std::future::ready(refresh_loops_finished(&a))
        })
        .await;
        assert!(!a.auto_refresh_deadline_armed());
    }

    #[tokio::test]
    async fn stop_auto_refresh_wakes_the_sleeping_loop() {
        let a = AuthClient::new("http://127.0.0.1:9", "anon").unwrap();
        a.start_auto_refresh_with(AutoRefreshConfig {
            check_interval: Duration::from_secs(3600),
            ..AutoRefreshConfig::default()
        });
        assert!(a.auto_refresh_deadline_armed());
        a.stop_auto_refresh();
        // Well under the hour-long tick: the stop ends the loop at once,
        // and nothing is left to wake the driver for.
        assert!(refresh_loops_finished(&a));
        assert!(!a.auto_refresh_deadline_armed(), "loop did not exit");
    }

    // ─── New-style API keys ──────────────────────────────────

    #[tokio::test]
    async fn new_style_api_keys_are_sent_verbatim_and_never_parsed_as_jwts() {
        let s = catch_all().await;
        for key in ["sb_secret_abc123", "sb_publishable_abc123"] {
            let a = AuthClient::new(&s.uri(), key).unwrap();
            let _ = a.admin().list_users(None, None).await;
            let _ = a.sign_in_with_password_email("a@b.c", "pw").await;
            let _ = a.get_claims(Some("not-a-jwt")).await;
        }
        let reqs = s.received_requests().await.unwrap();
        assert_eq!(reqs.len(), 4);
        assert_eq!(reqs[0].url.path(), "/auth/v1/admin/users");
        assert_eq!(
            reqs[0].headers["authorization"].to_str().unwrap(),
            "Bearer sb_secret_abc123"
        );
        assert_eq!(
            reqs[0].headers["apikey"].to_str().unwrap(),
            "sb_secret_abc123"
        );
        assert_eq!(
            reqs[1].headers["apikey"].to_str().unwrap(),
            "sb_secret_abc123"
        );
        assert_eq!(
            reqs[2].headers["authorization"].to_str().unwrap(),
            "Bearer sb_publishable_abc123"
        );
        assert_eq!(
            reqs[3].headers["apikey"].to_str().unwrap(),
            "sb_publishable_abc123"
        );
        let a = AuthClient::new(&s.uri(), "sb_publishable_abc123").unwrap();
        let admin = a.admin_with_key("sb_secret_other");
        let _ = admin.list_users(None, None).await;
        let reqs = s.received_requests().await.unwrap();
        assert_eq!(
            reqs[4].headers["authorization"].to_str().unwrap(),
            "Bearer sb_secret_other"
        );
        assert_eq!(
            reqs[4].headers["apikey"].to_str().unwrap(),
            "sb_publishable_abc123"
        );
    }

    // ─── Remaining option coverage ───────────────────────────

    #[tokio::test]
    async fn anonymous_sign_in_sends_data_and_captcha() {
        let s = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/signup"))
            .respond_with(ResponseTemplate::new(200).set_body_json(session_json()))
            .mount(&s)
            .await;
        let a = AuthClient::new(&s.uri(), "anon").unwrap();
        a.sign_in_anonymous().await.unwrap();
        a.sign_in_anonymously_with(
            SignInAnonymouslyParams::new()
                .data(json!({"guest": true}))
                .captcha_token("CAPTCHA"),
        )
        .await
        .unwrap();
        a.sign_in_with_password(
            SignInWithPasswordParams::phone("+15550100", "pw").captcha_token("CAPTCHA"),
        )
        .await
        .unwrap_err(); // no /token mock: just inspect the request
        let reqs = s.received_requests().await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&reqs[0].body).unwrap();
        assert_eq!(body, json!({}));
        let body: serde_json::Value = serde_json::from_slice(&reqs[1].body).unwrap();
        assert_eq!(
            body,
            json!({"data": {"guest": true}, "gotrue_meta_security": {"captcha_token": "CAPTCHA"}})
        );
        let body: serde_json::Value = serde_json::from_slice(&reqs[2].body).unwrap();
        assert_eq!(
            body,
            json!({"phone": "+15550100", "password": "pw", "gotrue_meta_security": {"captcha_token": "CAPTCHA"}})
        );
        assert!(matches!(
            a.sign_up(SignUpParams {
                email: Some("a@b.c".into()),
                phone: Some("+1".into()),
                ..SignUpParams::email("a@b.c", "pw")
            })
            .await,
            Err(AuthError::InvalidInput(_))
        ));
    }

    #[tokio::test]
    async fn admin_sign_out_and_typed_generate_link() {
        use crate::params::{GenerateLinkParams, GenerateLinkType};

        let s = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/logout"))
            .and(query_param("scope", "others"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&s)
            .await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/admin/generate_link"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "u1", "aud": "authenticated", "email": "a@b.c",
                "action_link": "https://x/verify?token=HASHED&type=recovery&redirect_to=https://app",
                "email_otp": "246810", "hashed_token": "HASHED",
                "redirect_to": "https://app", "verification_type": "recovery"
            })))
            .mount(&s)
            .await;
        let a = AuthClient::new(&s.uri(), "SERVICE").unwrap();
        a.set_session_unchecked(poc_session("AT", "RT", Some(9999999999)))
            .await;
        a.admin()
            .sign_out("USER-JWT", SignOutScope::Others)
            .await
            .unwrap();
        // Server-side only: the local session is untouched.
        assert_eq!(a.stored_session().await.unwrap().access_token, "AT");
        let link = a
            .admin()
            .generate_link(
                GenerateLinkParams::new(GenerateLinkType::Recovery, "a@b.c")
                    .redirect_to("https://app"),
            )
            .await
            .unwrap();
        assert_eq!(link.user.id, "u1");
        assert_eq!(link.properties.hashed_token, "HASHED");
        assert_eq!(link.properties.email_otp, "246810");
        assert_eq!(link.properties.verification_type, "recovery");
        let reqs = s.received_requests().await.unwrap();
        assert_eq!(
            reqs[0].headers["authorization"].to_str().unwrap(),
            "Bearer USER-JWT"
        );
        let body: serde_json::Value = serde_json::from_slice(&reqs[1].body).unwrap();
        assert_eq!(
            body,
            json!({"type": "recovery", "email": "a@b.c", "redirect_to": "https://app"})
        );
        assert_eq!(
            reqs[1].headers["authorization"].to_str().unwrap(),
            "Bearer SERVICE"
        );
    }

    // ─── PKCE: back-to-back flows ────────────────────────────

    #[tokio::test]
    async fn pkce_last_started_flow_wins_and_its_verifier_is_single_use() {
        use wiremock::matchers::body_partial_json;

        let s = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/token"))
            .and(query_param("grant_type", "pkce"))
            .and(body_partial_json(json!({"auth_code": "BAD"})))
            .respond_with(
                ResponseTemplate::new(400)
                    .set_body_json(json!({"error_code": "flow_state_not_found", "msg": "no"})),
            )
            .with_priority(1)
            .mount(&s)
            .await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/token"))
            .and(query_param("grant_type", "pkce"))
            .respond_with(ResponseTemplate::new(200).set_body_json(session_json()))
            .mount(&s)
            .await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/recover"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(&s)
            .await;
        let store = Arc::new(MemoryStore::new());
        let a = pkce_client(&s, store.clone());
        let stored = || async { store.get_item("app-code-verifier").await.unwrap() };
        let token_bodies = || async {
            s.received_requests()
                .await
                .unwrap()
                .iter()
                .filter(|r| r.url.path() == "/auth/v1/token")
                .map(|r| serde_json::from_slice::<serde_json::Value>(&r.body).unwrap())
                .collect::<Vec<_>>()
        };

        // Two flows started back to back: the second overwrites the first.
        let url1 = a
            .get_oauth_sign_in_url(OAuthProvider::Google, None, None)
            .await
            .unwrap();
        let v1 = stored().await.unwrap();
        let url2 = a
            .get_oauth_sign_in_url(OAuthProvider::GitHub, None, None)
            .await
            .unwrap();
        let v2 = stored().await.unwrap();
        assert_ne!(v1, v2);
        assert_eq!(
            query_map(&Url::parse(&url1).unwrap())["code_challenge"],
            challenge_for(&v1)
        );
        assert_eq!(
            query_map(&Url::parse(&url2).unwrap())["code_challenge"],
            challenge_for(&v2)
        );
        // Like auth-js: the exchange uses the last verifier, then removes it.
        a.exchange_code_for_session("CODE-2", None).await.unwrap();
        assert_eq!(
            token_bodies().await,
            vec![json!({"auth_code": "CODE-2", "code_verifier": v2})]
        );
        assert!(stored().await.is_none());

        // Nothing stored: a clear error, and no request is sent.
        assert!(matches!(
            a.exchange_code_for_session("CODE-1", None).await,
            Err(AuthError::PkceVerifierMissing)
        ));
        assert_eq!(token_bodies().await.len(), 1);

        // A failed exchange consumes the verifier too.
        a.get_oauth_sign_in_url(OAuthProvider::Google, None, None)
            .await
            .unwrap();
        let v3 = stored().await.unwrap();
        assert!(matches!(
            a.exchange_code_for_session("BAD", None).await,
            Err(AuthError::Api { status: 400, .. })
        ));
        assert_eq!(token_bodies().await[1]["code_verifier"], v3.as_str());
        assert!(stored().await.is_none());

        // A recovery flow followed by a sign-in flow: the sign-in wins, so
        // the exchange is a plain sign-in, not a password recovery.
        a.reset_password_for_email("a@b.c", None).await.unwrap();
        assert!(stored().await.unwrap().ends_with("/recovery"));
        a.get_oauth_sign_in_url(OAuthProvider::Google, None, None)
            .await
            .unwrap();
        let v4 = stored().await.unwrap();
        assert!(!v4.contains('/'));
        let mut sub = a.on_auth_state_change();
        assert_eq!(
            sub.next().await.unwrap().event,
            AuthChangeEvent::InitialSession
        );
        a.exchange_code_for_session("CODE-4", None).await.unwrap();
        assert_eq!(sub.next().await.unwrap().event, AuthChangeEvent::SignedIn);
        assert_eq!(token_bodies().await[2]["code_verifier"], v4.as_str());
        assert!(stored().await.is_none());
    }

    // ─── Redaction ───────────────────────────────────────────

    #[tokio::test]
    async fn tokens_and_passwords_never_reach_debug_output_or_logs() {
        use crate::test_support::LogCapture;

        const ANON: &str = "ANON-KEY-SECRET";
        const AT1: &str = "ACCESS-TOKEN-ONE";
        const RT1: &str = "REFRESH-TOKEN-ONE";
        const AT2: &str = "ACCESS-TOKEN-TWO";
        const RT2: &str = "REFRESH-TOKEN-TWO";
        const PASSWORD: &str = "PASSWORD-SECRET";
        const CAPTCHA: &str = "CAPTCHA-SECRET";
        const OTP: &str = "OTP-SECRET";
        const CODE: &str = "AUTH-CODE-SECRET";
        const VERIFIER: &str = "CODE-VERIFIER-SECRET";
        let secrets = [
            ANON, AT1, RT1, AT2, RT2, PASSWORD, CAPTCHA, OTP, CODE, VERIFIER,
        ];

        let s = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/token"))
            .and(query_param("grant_type", "refresh_token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(poc_session_json(
                AT2,
                RT2,
                Some(9999999999),
            )))
            .mount(&s)
            .await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(poc_session_json(
                AT1,
                RT1,
                Some(9999999999),
            )))
            .mount(&s)
            .await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/verify"))
            .respond_with(ResponseTemplate::new(200).set_body_json(poc_session_json(
                AT1,
                RT1,
                Some(9999999999),
            )))
            .mount(&s)
            .await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/logout"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&s)
            .await;

        let capture = LogCapture::new();
        let _guard = capture.install();
        let options = AuthClientOptions::new()
            .storage_key("app")
            .token_sink(AccessToken::new());
        let a = AuthClient::with_options(&s.uri(), ANON, options.clone()).unwrap();
        let mut sub = a.on_auth_state_change();
        let mut seen = Vec::new();

        let session = a
            .sign_in_with_password(
                SignInWithPasswordParams::email("a@b.c", PASSWORD).captcha_token(CAPTCHA),
            )
            .await
            .unwrap();
        seen.push(format!("{session:?} {a:?} {options:?}"));
        seen.push(format!("{:?}", a.refresh_current_session().await.unwrap()));
        seen.push(format!(
            "{:?}",
            a.verify_otp_with_options(
                VerifyOtpParams::email("a@b.c", OTP, OtpType::Email),
                VerifyOtpOptions::new().captcha_token(CAPTCHA),
            )
            .await
            .unwrap()
        ));
        seen.push(format!(
            "{:?}",
            a.exchange_code_for_session(CODE, Some(VERIFIER))
                .await
                .unwrap()
        ));
        seen.push(format!("{:?}", a.get_session().await.unwrap()));
        a.sign_out_current().await.unwrap();
        for _ in 0..6 {
            seen.push(format!("{:?}", sub.next().await.unwrap()));
        }
        seen.push(format!("{sub:?}"));

        // Errors: a transport failure while refreshing, and the options
        // with a live token in the sink.
        let offline =
            AuthClient::with_options("http://127.0.0.1:1", ANON, options.clone()).unwrap();
        let err = offline.refresh_session(RT1).await.unwrap_err();
        seen.push(format!("{err:?} {err}"));
        options.token_sink.as_ref().unwrap().set(AT1);
        seen.push(format!("{options:?} {offline:?}"));
        for err in [
            AuthError::NoSession,
            AuthError::PkceVerifierMissing,
            AuthError::SessionExpired,
            a.get_claims(Some(&format!("{AT1}.{RT1}")))
                .await
                .unwrap_err(),
            a.get_claims(Some(&format!("{AT1}.{RT1}.{PASSWORD}")))
                .await
                .unwrap_err(),
            a.set_session(AT1, RT1).await.unwrap_err(),
        ] {
            seen.push(format!("{err:?} {err}"));
        }

        let logs = capture.text();
        // The capture works: the instrumented calls were recorded.
        assert!(logs.contains("auth.sign_in_with_password"), "{logs}");
        assert!(logs.contains("auth.refresh_session"), "{logs}");
        let seen = seen.join("\n");
        for secret in secrets {
            assert!(!logs.contains(secret), "{secret} logged:\n{logs}");
            assert!(!seen.contains(secret), "{secret} in Debug/Display:\n{seen}");
        }
    }

    // ─── Shared clients and racing refreshes ─────────────────

    #[tokio::test]
    async fn auth_handles_from_one_supabase_client_share_one_refresh() {
        use crate::SupabaseClientAuthExt;
        use supabase_client_core::config::SupabaseConfig;

        let s = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/token"))
            .and(query_param("grant_type", "refresh_token"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(poc_session_json("AT2", "RT2", Some(9999999999)))
                    .set_delay(Duration::from_millis(100)),
            )
            .expect(1)
            .mount(&s)
            .await;
        let client = SupabaseClient::new(SupabaseConfig::new(s.uri(), "anon")).unwrap();
        let a = client.auth().unwrap();
        let b = client.auth().unwrap();
        assert!(a.ptr_eq(&b));
        a.set_session_unchecked(poc_session("AT1", "RT1", Some(0)))
            .await;
        assert_eq!(b.stored_session().await.unwrap().access_token, "AT1");
        // All handles notice the expired session at once.
        let c = client.auth().unwrap();
        let (ra, rb, rc) = tokio::join!(
            a.get_session(),
            b.refresh_current_session(),
            c.refresh_session("RT1"),
        );
        assert_eq!(ra.unwrap().unwrap().refresh_token, "RT2");
        assert_eq!(rb.unwrap().refresh_token, "RT2");
        assert_eq!(rc.unwrap().refresh_token, "RT2");
        assert_eq!(b.stored_session().await.unwrap().access_token, "AT2");
        assert_eq!(client.bearer_token(), "AT2");
        s.verify().await;
    }

    #[tokio::test]
    async fn manual_refresh_racing_the_auto_refresh_tick_spends_the_token_once() {
        let s = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/token"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(poc_session_json("AT2", "RT2", Some(9999999999)))
                    .set_delay(Duration::from_millis(200)),
            )
            .expect(1)
            .mount(&s)
            .await;
        let a = AuthClient::new(&s.uri(), "anon").unwrap();
        a.set_session_unchecked(poc_session("AT1", "RT1", Some(0)))
            .await;
        // Subscribed now, read later: the first `next()` (InitialSession)
        // calls get_session(), which would itself refresh the expired session.
        let mut sub = a.on_auth_state_change();
        a.start_auto_refresh_with(fast_refresh());
        let server = &s;
        wait_for("the auto refresh to be in flight", || async move {
            request_count(server).await > 0
        })
        .await;
        // Manual refreshes of the same token while the tick's request runs.
        let (r1, r2) = tokio::join!(a.refresh_current_session(), a.refresh_session("RT1"));
        assert_eq!(r1.unwrap().refresh_token, "RT2");
        assert_eq!(r2.unwrap().refresh_token, "RT2");
        let initial = sub.next().await.unwrap();
        assert_eq!(initial.event, AuthChangeEvent::InitialSession);
        assert_eq!(initial.session.unwrap().refresh_token, "RT2");
        assert_eq!(
            sub.next().await.unwrap().event,
            AuthChangeEvent::TokenRefreshed
        );
        a.stop_auto_refresh();
        wait_for("the loop to exit", || {
            std::future::ready(refresh_loops_finished(&a))
        })
        .await;
        let session = a.stored_session().await.unwrap();
        assert_eq!(
            (
                session.access_token.as_str(),
                session.refresh_token.as_str()
            ),
            ("AT2", "RT2")
        );
        s.verify().await;
    }

    // ─── Spent refresh tokens ────────────────────────────────

    /// Mount `POST /token?grant_type=refresh_token` for `refresh_token`
    /// only, answering with `session` after `delay`.
    async fn mount_refresh(
        s: &MockServer,
        refresh_token: &str,
        session: serde_json::Value,
        delay: Duration,
    ) {
        Mock::given(method("POST"))
            .and(path("/auth/v1/token"))
            .and(query_param("grant_type", "refresh_token"))
            .and(wiremock::matchers::body_partial_json(
                json!({ "refresh_token": refresh_token }),
            ))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(session)
                    .set_delay(delay),
            )
            .mount(s)
            .await;
    }

    /// Mount a password sign-in answering with `session`.
    async fn mount_password_sign_in(s: &MockServer, session: serde_json::Value) {
        Mock::given(method("POST"))
            .and(path("/auth/v1/token"))
            .and(query_param("grant_type", "password"))
            .respond_with(ResponseTemplate::new(200).set_body_json(session))
            .mount(s)
            .await;
    }

    /// The refresh tokens sent to `/token?grant_type=refresh_token`, in order.
    async fn refresh_tokens_sent(s: &MockServer) -> Vec<String> {
        received_for(s, "POST", "/auth/v1/token")
            .await
            .into_iter()
            .filter(|r| {
                query_map(&r.url).get("grant_type").map(String::as_str) == Some("refresh_token")
            })
            .map(|r| {
                let body: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
                body["refresh_token"].as_str().unwrap().to_string()
            })
            .collect()
    }

    /// `sub` has no event queued.
    async fn no_pending_event(sub: &mut AuthSubscription) {
        let pending = tokio::time::timeout(Duration::from_millis(50), sub.next()).await;
        assert!(pending.is_err(), "unexpected event: {:?}", pending.unwrap());
    }

    #[tokio::test]
    async fn refresh_session_with_a_spent_token_returns_the_current_session() {
        let s = MockServer::start().await;
        mount_password_sign_in(&s, poc_session_json("AT1", "RT1", Some(9999999999))).await;
        mount_refresh(
            &s,
            "RT1",
            poc_session_json("AT2", "RT2", Some(9999999999)),
            Duration::ZERO,
        )
        .await;
        let a = AuthClient::new(&s.uri(), "anon").unwrap();
        let mut sub = a.on_auth_state_change();
        assert_eq!(
            sub.next().await.unwrap().event,
            AuthChangeEvent::InitialSession
        );
        let signed_in = a
            .sign_in_with_password_email("a@b.c", "pw123456")
            .await
            .unwrap();
        assert_eq!(signed_in.refresh_token, "RT1");
        assert_eq!(sub.next().await.unwrap().event, AuthChangeEvent::SignedIn);
        // The auto-refresh task (or anyone) rotates RT1 away.
        assert_eq!(
            a.refresh_current_session().await.unwrap().refresh_token,
            "RT2"
        );
        assert_eq!(
            sub.next().await.unwrap().event,
            AuthChangeEvent::TokenRefreshed
        );

        // A caller still holding RT1: GoTrue never sees it again.
        let session = a.refresh_session("RT1").await.unwrap();
        assert_eq!(session.access_token, "AT2");
        assert_eq!(session.refresh_token, "RT2");
        assert_eq!(a.refresh_session("RT1").await.unwrap().refresh_token, "RT2");
        assert_eq!(refresh_tokens_sent(&s).await, vec!["RT1".to_string()]);
        assert_eq!(a.stored_session().await.unwrap().refresh_token, "RT2");
        no_pending_event(&mut sub).await;

        // `set_session` with an expired access token refreshes through the
        // same rule.
        let expired = unsigned_jwt(json!({"sub": "u1", "exp": now_secs() - 10}));
        assert_eq!(
            a.set_session(&expired, "RT1").await.unwrap().refresh_token,
            "RT2"
        );
        assert_eq!(refresh_tokens_sent(&s).await, vec!["RT1".to_string()]);
        no_pending_event(&mut sub).await;
    }

    #[tokio::test]
    async fn refresh_session_with_a_spent_token_waits_for_the_refresh_in_flight() {
        let s = MockServer::start().await;
        mount_refresh(
            &s,
            "RT1",
            poc_session_json("AT2", "RT2", Some(9999999999)),
            Duration::from_millis(200),
        )
        .await;
        mount_refresh(
            &s,
            "RT2",
            poc_session_json("AT3", "RT3", Some(9999999999)),
            Duration::from_millis(200),
        )
        .await;
        let a = AuthClient::new(&s.uri(), "anon").unwrap();
        a.set_session_unchecked(poc_session("AT1", "RT1", Some(9999999999)))
            .await;

        // RT1 is being spent right now: wait for that refresh, do not send
        // RT1 again.
        let a2 = a.clone();
        let refresh = tokio::spawn(async move { a2.refresh_current_session().await });
        let server = &s;
        wait_for("the refresh to be in flight", || async move {
            request_count(server).await > 0
        })
        .await;
        assert_eq!(a.refresh_session("RT1").await.unwrap().refresh_token, "RT2");
        assert_eq!(refresh.await.unwrap().unwrap().refresh_token, "RT2");
        assert_eq!(refresh_tokens_sent(&s).await, vec!["RT1".to_string()]);

        // RT1 is long spent and RT2 is being spent: the result of the
        // in-flight refresh (RT3) comes back, still without a request for RT1.
        let a2 = a.clone();
        let refresh = tokio::spawn(async move { a2.refresh_current_session().await });
        wait_for("the second refresh to be in flight", || async move {
            request_count(server).await > 1
        })
        .await;
        assert_eq!(a.refresh_session("RT1").await.unwrap().refresh_token, "RT3");
        assert_eq!(refresh.await.unwrap().unwrap().refresh_token, "RT3");
        assert_eq!(
            refresh_tokens_sent(&s).await,
            vec!["RT1".to_string(), "RT2".to_string()]
        );
        assert_eq!(a.stored_session().await.unwrap().access_token, "AT3");
    }

    #[tokio::test]
    async fn refresh_session_with_a_spent_token_refreshes_an_expired_stored_session() {
        let s = MockServer::start().await;
        // RT1's successor is already expired when it arrives.
        mount_refresh(
            &s,
            "RT1",
            poc_session_json("AT2", "RT2", Some(0)),
            Duration::ZERO,
        )
        .await;
        mount_refresh(
            &s,
            "RT2",
            poc_session_json("AT3", "RT3", Some(9999999999)),
            Duration::ZERO,
        )
        .await;
        let a = AuthClient::new(&s.uri(), "anon").unwrap();
        a.set_session_unchecked(poc_session("AT1", "RT1", Some(9999999999)))
            .await;
        let mut sub = a.on_auth_state_change();
        assert_eq!(
            sub.next().await.unwrap().event,
            AuthChangeEvent::InitialSession
        );
        assert_eq!(
            a.refresh_current_session().await.unwrap().refresh_token,
            "RT2"
        );
        assert_eq!(
            sub.next().await.unwrap().event,
            AuthChangeEvent::TokenRefreshed
        );

        // The stored session has expired: it is refreshed with its own token.
        let session = a.refresh_session("RT1").await.unwrap();
        assert_eq!(session.access_token, "AT3");
        assert_eq!(session.refresh_token, "RT3");
        assert_eq!(
            refresh_tokens_sent(&s).await,
            vec!["RT1".to_string(), "RT2".to_string()]
        );
        let refreshed = sub.next().await.unwrap();
        assert_eq!(refreshed.event, AuthChangeEvent::TokenRefreshed);
        assert_eq!(refreshed.session.unwrap().refresh_token, "RT3");
        no_pending_event(&mut sub).await;
        // Both RT1 and RT2 are spent now.
        assert_eq!(a.refresh_session("RT2").await.unwrap().refresh_token, "RT3");
        assert_eq!(a.refresh_session("RT1").await.unwrap().refresh_token, "RT3");
        assert_eq!(refresh_tokens_sent(&s).await.len(), 2);
    }

    #[tokio::test]
    async fn sign_out_then_sign_in_forgets_spent_refresh_tokens() {
        let s = MockServer::start().await;
        mount_refresh(
            &s,
            "RT1",
            poc_session_json("AT2", "RT2", Some(9999999999)),
            Duration::ZERO,
        )
        .await;
        mount_password_sign_in(&s, poc_session_json("AT10", "RT10", Some(9999999999))).await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/logout"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&s)
            .await;
        let a = AuthClient::new(&s.uri(), "anon").unwrap();
        a.set_session_unchecked(poc_session("AT1", "RT1", Some(9999999999)))
            .await;
        assert_eq!(
            a.refresh_current_session().await.unwrap().refresh_token,
            "RT2"
        );
        a.sign_out_current().await.unwrap();
        assert!(a.spent_refresh_tokens().is_empty());
        assert_eq!(
            a.sign_in_with_password_email("a@b.c", "pw123456")
                .await
                .unwrap()
                .refresh_token,
            "RT10"
        );

        // RT1 belongs to a session this client no longer knows: it is sent.
        assert_eq!(a.refresh_session("RT1").await.unwrap().refresh_token, "RT2");
        assert_eq!(
            refresh_tokens_sent(&s).await,
            vec!["RT1".to_string(), "RT1".to_string()]
        );
    }

    #[tokio::test]
    async fn refresh_session_with_an_unknown_token_is_sent_and_starts_a_new_chain() {
        let s = MockServer::start().await;
        mount_refresh(
            &s,
            "RT1",
            poc_session_json("AT2", "RT2", Some(9999999999)),
            Duration::ZERO,
        )
        .await;
        mount_refresh(
            &s,
            "RT-OTHER",
            poc_session_json("AT9", "RT9", Some(9999999999)),
            Duration::ZERO,
        )
        .await;
        let a = AuthClient::new(&s.uri(), "anon").unwrap();
        a.set_session_unchecked(poc_session("AT1", "RT1", Some(9999999999)))
            .await;
        assert_eq!(
            a.refresh_current_session().await.unwrap().refresh_token,
            "RT2"
        );
        assert!(a.is_spent_refresh_token("RT1"));

        // Unknown token: sent as before, and its session replaces the stored one.
        let session = a.refresh_session("RT-OTHER").await.unwrap();
        assert_eq!(session.refresh_token, "RT9");
        assert_eq!(a.stored_session().await.unwrap().access_token, "AT9");
        assert_eq!(
            refresh_tokens_sent(&s).await,
            vec!["RT1".to_string(), "RT-OTHER".to_string()]
        );
        // That started a new chain: RT1 is unknown again, RT-OTHER is spent.
        assert!(!a.is_spent_refresh_token("RT1"));
        assert!(a.is_spent_refresh_token("RT-OTHER"));
        assert_eq!(a.refresh_session("RT1").await.unwrap().refresh_token, "RT2");
        assert_eq!(refresh_tokens_sent(&s).await.len(), 3);
    }

    #[tokio::test]
    async fn refresh_session_with_an_unknown_token_twice_makes_one_request() {
        let s = MockServer::start().await;
        mount_refresh(
            &s,
            "RT-X",
            poc_session_json("AT2", "RT2", Some(9999999999)),
            Duration::ZERO,
        )
        .await;
        let a = AuthClient::new(&s.uri(), "anon").unwrap();
        let mut sub = a.on_auth_state_change();
        assert_eq!(
            sub.next().await.unwrap().event,
            AuthChangeEvent::InitialSession
        );
        // Nothing stored: RT-X is sent and its session stored.
        assert_eq!(
            a.refresh_session("RT-X").await.unwrap().refresh_token,
            "RT2"
        );
        assert_eq!(
            sub.next().await.unwrap().event,
            AuthChangeEvent::TokenRefreshed
        );
        // Two code paths holding the same token: the second gets the session
        // the first obtained, GoTrue sees RT-X once.
        let again = a.refresh_session("RT-X").await.unwrap();
        assert_eq!(
            (again.access_token.as_str(), again.refresh_token.as_str()),
            ("AT2", "RT2")
        );
        assert_eq!(refresh_tokens_sent(&s).await, vec!["RT-X".to_string()]);
        no_pending_event(&mut sub).await;
    }

    #[tokio::test]
    async fn concurrent_refresh_session_with_an_unknown_token_makes_one_request() {
        let s = MockServer::start().await;
        mount_refresh(
            &s,
            "RT-X",
            poc_session_json("AT2", "RT2", Some(9999999999)),
            Duration::from_millis(100),
        )
        .await;
        let a = AuthClient::new(&s.uri(), "anon").unwrap();
        let (first, second) = tokio::join!(a.refresh_session("RT-X"), a.refresh_session("RT-X"));
        assert_eq!(first.unwrap().refresh_token, "RT2");
        assert_eq!(second.unwrap().refresh_token, "RT2");
        assert_eq!(refresh_tokens_sent(&s).await, vec!["RT-X".to_string()]);
    }

    #[tokio::test]
    async fn user_update_keeps_spent_refresh_tokens() {
        let s = MockServer::start().await;
        mount_refresh(
            &s,
            "RT1",
            poc_session_json("AT2", "RT2", Some(9999999999)),
            Duration::ZERO,
        )
        .await;
        Mock::given(method("PUT"))
            .and(path("/auth/v1/user"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"id": "u1", "email": "n@b.c"})),
            )
            .mount(&s)
            .await;
        let a = AuthClient::new(&s.uri(), "anon").unwrap();
        a.set_session_unchecked(poc_session("AT1", "RT1", Some(9999999999)))
            .await;
        assert_eq!(
            a.refresh_current_session().await.unwrap().refresh_token,
            "RT2"
        );
        // Same refresh token, new user: the chain goes on.
        a.update_user(
            "AT2",
            UpdateUserParams {
                data: Some(json!({"name": "A"})),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(
            a.stored_session().await.unwrap().user.email.as_deref(),
            Some("n@b.c")
        );
        assert_eq!(a.refresh_session("RT1").await.unwrap().refresh_token, "RT2");
        assert_eq!(refresh_tokens_sent(&s).await, vec!["RT1".to_string()]);
    }

    #[tokio::test]
    async fn spent_refresh_tokens_are_digests_and_not_in_debug_output() {
        let s = MockServer::start().await;
        let rt1 = "refresh-token-one-SECRET";
        let rt2 = "refresh-token-two-SECRET";
        mount_refresh(
            &s,
            rt1,
            poc_session_json("AT2", rt2, Some(9999999999)),
            Duration::ZERO,
        )
        .await;
        let a = AuthClient::new(&s.uri(), "anon").unwrap();
        a.set_session_unchecked(poc_session("AT1", rt1, Some(9999999999)))
            .await;
        assert_eq!(
            a.refresh_current_session().await.unwrap().refresh_token,
            rt2
        );
        assert!(a.is_spent_refresh_token(rt1));
        assert!(!a.is_spent_refresh_token(rt2));

        let digest_hex: String = refresh_token_digest(rt1)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let dbg = format!("{:?} {:?}", a, a.inner);
        for secret in [rt1, rt2, digest_hex.as_str(), "SECRET"] {
            assert!(!dbg.contains(secret), "{secret} in Debug:\n{dbg}");
        }
        // Only the digest is kept.
        assert_eq!(
            a.spent_refresh_tokens().iter().collect::<Vec<_>>(),
            vec![&refresh_token_digest(rt1)]
        );
    }

    #[tokio::test]
    async fn spent_refresh_token_history_is_bounded_and_deduplicated() {
        let a = AuthClient::new("https://x.supabase.co", "anon").unwrap();
        for i in 0..(SPENT_REFRESH_TOKEN_HISTORY + 4) {
            a.remember_spent_refresh_token(&format!("t{i}"));
        }
        a.remember_spent_refresh_token("t19");
        a.remember_spent_refresh_token("t5");
        assert_eq!(a.spent_refresh_tokens().len(), SPENT_REFRESH_TOKEN_HISTORY);
        // The oldest four fell out; the rest are still known.
        for i in 0..4 {
            assert!(!a.is_spent_refresh_token(&format!("t{i}")), "t{i}");
        }
        for i in 4..(SPENT_REFRESH_TOKEN_HISTORY + 4) {
            assert!(a.is_spent_refresh_token(&format!("t{i}")), "t{i}");
        }
        assert!(!a.is_spent_refresh_token("t99"));
    }

    #[tokio::test]
    async fn handle_redirect_url_covers_all_spec_flows_and_predicate() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/token"))
            .and(query_param("grant_type", "pkce"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "access_token": "pkce-jwt",
                "refresh_token": "pkce-rt",
                "expires_in": 3600,
                "token_type": "bearer",
                "user": { "id": "u-1", "email": "alice@example.com" }
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/auth/v1/user"))
            .and(wiremock::matchers::header(
                "authorization",
                "Bearer imp-jwt",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "u-2",
                "email": "bob@example.com"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let auth = AuthClient::new(&server.uri(), "anon").unwrap();

        // Row 6: unrelated URL -> NotAuthRedirect
        assert!(matches!(
            auth.handle_redirect_url("https://app.example.com/home?foo=bar")
                .await
                .unwrap(),
            RedirectUrlOutcome::NotAuthRedirect
        ));

        // Row 1: error redirect (fragment wins over query)
        let err = auth
            .handle_redirect_url(
                "https://app.example.com/cb?error=query_err#error_code=otp_expired&error_description=Link+expired",
            )
            .await
            .unwrap_err();
        match err {
            AuthError::Api {
                message,
                error_code,
                ..
            } => {
                assert_eq!(message, "Link expired");
                assert_eq!(error_code, Some(AuthErrorCode::OtpExpired));
            }
            other => panic!("expected Api error, got {other:?}"),
        }

        // Row 2: email change pending
        match auth
            .handle_redirect_url("https://app.example.com/cb#message=Confirm+new+email")
            .await
            .unwrap()
        {
            RedirectUrlOutcome::EmailChangePending { message } => {
                assert_eq!(message, "Confirm new email");
            }
            other => panic!("expected EmailChangePending, got {other:?}"),
        }

        // Row 3: PKCE code exchange
        match auth
            .handle_redirect_url("https://app.example.com/cb?code=auth-code-1")
            .await
            .unwrap()
        {
            RedirectUrlOutcome::Session(s) => {
                assert_eq!(s.access_token, "pkce-jwt");
                assert_eq!(s.user.id, "u-1");
            }
            other => panic!("expected Session, got {other:?}"),
        }

        // Row 4: implicit tokens rejected by default
        let err = auth
            .handle_redirect_url(
                "https://app.example.com/cb#access_token=imp-jwt&refresh_token=imp-rt&token_type=bearer&expires_in=3600",
            )
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::InvalidConfig(_)), "{err:?}");

        // Row 4: implicit tokens accepted when explicitly enabled
        let implicit_auth = AuthClient::with_options(
            &server.uri(),
            "anon",
            AuthClientOptions::new().allow_implicit_redirect_tokens(true),
        )
        .unwrap();
        // Incomplete tokens fail without a network call
        let err = implicit_auth
            .handle_redirect_url("https://app.example.com/cb#access_token=imp-jwt")
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::InvalidConfig(_)), "{err:?}");
        // Complete tokens fetch /user and store session
        match implicit_auth
            .handle_redirect_url(
                "https://app.example.com/cb#access_token=imp-jwt&refresh_token=imp-rt&token_type=bearer&expires_in=3600",
            )
            .await
            .unwrap()
        {
            RedirectUrlOutcome::Session(s) => {
                assert_eq!(s.access_token, "imp-jwt");
                assert_eq!(s.user.id, "u-2");
            }
            other => panic!("expected Session, got {other:?}"),
        }

        // Row 5: bare `sb` marker without result -> error
        let err = auth
            .handle_redirect_url("https://app.example.com/cb?sb=")
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::InvalidConfig(_)), "{err:?}");

        // Custom predicate filters out non-matching callbacks
        let pred_auth = AuthClient::with_options(
            &server.uri(),
            "anon",
            AuthClientOptions::new()
                .detect_session_in_url_predicate(|u| u.contains("/supabase-callback")),
        )
        .unwrap();
        assert!(matches!(
            pred_auth
                .handle_redirect_url("https://app.example.com/other-oauth?code=ignore-me")
                .await
                .unwrap(),
            RedirectUrlOutcome::NotAuthRedirect
        ));
    }

    #[test]
    fn third_party_auth_disables_supabase_auth_client() {
        use crate::SupabaseClientAuthExt;
        let client = SupabaseClient::builder("https://example.supabase.co", "anon-key")
            .access_token_callback(|| async { Ok(Some("external-jwt".to_string())) })
            .build()
            .unwrap();
        assert!(client.has_third_party_auth());
        let err = client.auth().unwrap_err();
        assert!(matches!(err, AuthError::InvalidConfig(_)), "{err:?}");
    }
}
