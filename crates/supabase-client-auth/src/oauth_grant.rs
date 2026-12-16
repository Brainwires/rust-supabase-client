//! Managed third-party OAuth grants: [`ManagedOAuthGrant`].
//!
//! An app that is an OAuth client *of* a Supabase project (the project runs
//! GoTrue's OAuth 2.1 server, `[auth.oauth_server]`) holds an access token
//! and a refresh token per user grant. GoTrue rotates the refresh token on
//! every refresh, so the client must:
//!
//! - refresh **once** even when many tasks need a token at the same time
//!   (two refreshes with the same token race, and the loser's token is
//!   spent);
//! - store the new refresh token **before** using the new access token, so a
//!   crash right after a refresh cannot lose it (the old one is spent);
//! - never send a rotated refresh token again: outside GoTrue's short reuse
//!   interval that is rejected (`refresh_token_already_used`) and may end
//!   the grant's session;
//! - stop for good when the grant is gone (revoked by the user, session
//!   ended, client deleted) instead of retrying forever.
//!
//! [`ManagedOAuthGrant`] does all of that on the same token state machine as
//! [`AuthClient`]'s session: [`access_token`](ManagedOAuthGrant::access_token)
//! returns a token that is valid for at least the refresh margin (60 s by
//! default), refreshing single-flight when needed; the new tokens are passed
//! to your [`persist`](ManagedOAuthGrantBuilder::persist) callback (or written
//! to a [`SessionStore`]) and only handed out once that succeeded; a refresh
//! token the server rejects for good moves the grant to *revoked*
//! ([`AuthError::GrantRevoked`]) until you [`set_tokens`](ManagedOAuthGrant::set_tokens)
//! again.
//!
//! ```rust,no_run
//! use std::time::Duration;
//! use supabase_client_auth::{AuthClient, ManagedOAuthGrant, OAuthTokenExchangeParams, OAuthTokens};
//!
//! # async fn save(_: &OAuthTokens) -> Result<(), std::io::Error> { Ok(()) }
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! let auth = AuthClient::new("https://your-project.supabase.co", "your-anon-key")?;
//! // After the user approved your client and you got `code` on the redirect:
//! let params = OAuthTokenExchangeParams::new("code", "https://app.example/callback", "client-id")
//!     .client_secret("client-secret")
//!     .code_verifier("pkce-verifier");
//! let grant = ManagedOAuthGrant::from_code_exchange(&auth, params)
//!     .await?
//!     .persist(|tokens: OAuthTokens| async move { save(&tokens).await })
//!     .refresh_margin(Duration::from_secs(60))
//!     .build()?;
//!
//! let token = grant.access_token().await?; // fresh, refreshed if needed
//! // ... call the API; on a 401:
//! grant.invalidate(); // the next access_token() refreshes
//! # Ok(()) }
//! ```

use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use reqwest::header::{HeaderMap, AUTHORIZATION};
use serde::{Deserialize, Serialize};
use supabase_client_core::http::{read_error_body, sensitive_header, HttpClient, RequestBuilder};
use tokio::sync::broadcast;
use url::{form_urlencoded, Url};

use crate::client::AuthClient;
use crate::error::{AuthError, AuthErrorCode, GoTrueErrorResponse};
use crate::params::OAuthTokenExchangeParams;
use crate::store::{MaybeSendSync, SessionStore, StoreFuture};
use crate::token_driver::{self, IoFuture, TokenDriver, TokenIo};
use crate::token_machine::{
    refresh_token_digest, Change, Command, GrantPayload, MachineConfig, OpOk, RefreshTokenDigest,
    RevokedInfo, RevokedReason, TokenKind, TokenSet,
};
use crate::types::{AuthChangeEvent, AutoRefreshConfig, OAuthClientAuth, OAuthTokenResponse};

/// [`ManagedOAuthGrantBuilder::refresh_margin`]'s default: an access token
/// is refreshed once it expires within 60 s (AppAuth's margin).
pub const DEFAULT_GRANT_REFRESH_MARGIN: Duration = Duration::from_secs(60);

/// `expires_at` of a token set whose server sent no `expires_in`: it never
/// expires on its own (like Go `x/oauth2`'s zero expiry) and is refreshed
/// only after [`ManagedOAuthGrant::invalidate`]. Mapped back to `None` in
/// [`OAuthTokens`].
const NEVER_EXPIRES: i64 = i64::MAX;

/// How many OAuth refresh tokens an [`AuthClient`] remembers as rotated
/// (the stateless [`AuthClient::oauth_token_refresh`] guard).
const OAUTH_SPENT_HISTORY: usize = 64;

const REDACTED: &str = "[redacted]";

// ── OAuthTokens ───────────────────────────────────────────────────────────────

/// The tokens of one OAuth grant, as a [`ManagedOAuthGrant`] holds,
/// persists and reports them.
///
/// Serialize it to persist it (the shape is stable: `access_token`,
/// `refresh_token`, `expires_in`, `expires_at`, `token_type`, `scope`,
/// `id_token`) and pass it back with [`ManagedOAuthGrantBuilder::tokens`] on
/// the next start. Build one with [`OAuthTokens::new`] or from an
/// [`OAuthTokenResponse`] (`TryFrom`).
///
/// `Debug` redacts `access_token`, `refresh_token` and `id_token`.
///
/// `#[non_exhaustive]`: fields may be added.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthTokens {
    /// Bearer token for the project's APIs.
    pub access_token: String,
    /// Token the next refresh spends (rotated by every refresh).
    pub refresh_token: String,
    /// Lifetime of the access token in seconds, as issued. `None` when the
    /// server sent none: the token is then not refreshed on its own, only
    /// after [`ManagedOAuthGrant::invalidate`].
    #[serde(default)]
    pub expires_in: Option<i64>,
    /// Expiry of the access token in unix seconds. Filled in from
    /// `expires_in` when the grant stores the tokens.
    #[serde(default)]
    pub expires_at: Option<i64>,
    /// Token type, normally `bearer`.
    #[serde(default = "bearer")]
    pub token_type: String,
    /// Granted scopes, space separated, when the server sent them.
    #[serde(default)]
    pub scope: Option<String>,
    /// OpenID Connect ID token (code exchange with the `openid` scope).
    /// Kept across refreshes that do not return a new one.
    #[serde(default)]
    pub id_token: Option<String>,
}

fn bearer() -> String {
    "bearer".to_string()
}

impl OAuthTokens {
    /// Tokens with no expiry information, token type `bearer`, no scope and
    /// no ID token. Set the rest with the builder methods.
    pub fn new(access_token: impl Into<String>, refresh_token: impl Into<String>) -> Self {
        Self {
            access_token: access_token.into(),
            refresh_token: refresh_token.into(),
            expires_in: None,
            expires_at: None,
            token_type: bearer(),
            scope: None,
            id_token: None,
        }
    }

    /// Set the access token's lifetime in seconds.
    pub fn expires_in(mut self, seconds: i64) -> Self {
        self.expires_in = Some(seconds);
        self
    }

    /// Set the access token's expiry (unix seconds).
    pub fn expires_at(mut self, unix_seconds: i64) -> Self {
        self.expires_at = Some(unix_seconds);
        self
    }

    /// Set the token type.
    pub fn token_type(mut self, token_type: impl Into<String>) -> Self {
        self.token_type = token_type.into();
        self
    }

    /// Set the granted scopes (space separated).
    pub fn scope(mut self, scope: impl Into<String>) -> Self {
        self.scope = Some(scope.into());
        self
    }

    /// Set the OpenID Connect ID token.
    pub fn id_token(mut self, id_token: impl Into<String>) -> Self {
        self.id_token = Some(id_token.into());
        self
    }

    /// The machine's token set.
    fn into_set(self) -> TokenSet {
        let expires_at = match (self.expires_at, self.expires_in) {
            (None, None) => Some(NEVER_EXPIRES),
            (at, _) => at,
        };
        TokenSet::grant(
            self.access_token,
            self.refresh_token,
            self.expires_in.unwrap_or(0),
            expires_at,
            GrantPayload {
                token_type: self.token_type,
                scope: self.scope,
                id_token: self.id_token,
            },
        )
    }

    /// From the machine's token set.
    fn from_set(set: &TokenSet) -> Self {
        let never = set.expires_at == Some(NEVER_EXPIRES);
        let payload = match &set.payload {
            crate::token_machine::TokenPayload::OAuthGrant(p) => p.clone(),
            crate::token_machine::TokenPayload::UserSession(_) => GrantPayload::default(),
        };
        Self {
            access_token: set.access_token.clone(),
            refresh_token: set.refresh_token.clone(),
            expires_in: (set.expires_in != 0).then_some(set.expires_in),
            expires_at: if never { None } else { set.expires_at },
            token_type: payload.token_type,
            scope: payload.scope,
            id_token: payload.id_token,
        }
    }
}

impl TryFrom<OAuthTokenResponse> for OAuthTokens {
    type Error = AuthError;

    /// The tokens of a `/oauth/token` response. Fails with
    /// [`AuthError::InvalidInput`] when it carries no refresh token (there
    /// is nothing to manage then).
    fn try_from(resp: OAuthTokenResponse) -> Result<Self, AuthError> {
        let refresh_token = resp.refresh_token.ok_or_else(|| {
            AuthError::InvalidInput("the OAuth token response has no refresh token".to_string())
        })?;
        Ok(Self {
            access_token: resp.access_token,
            refresh_token,
            expires_in: resp.expires_in,
            expires_at: None,
            token_type: resp.token_type,
            scope: resp.scope,
            id_token: resp.id_token,
        })
    }
}

impl fmt::Debug for OAuthTokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthTokens")
            .field("access_token", &REDACTED)
            .field("refresh_token", &REDACTED)
            .field("expires_in", &self.expires_in)
            .field("expires_at", &self.expires_at)
            .field("token_type", &self.token_type)
            .field("scope", &self.scope)
            .field("id_token", &self.id_token.as_ref().map(|_| REDACTED))
            .finish()
    }
}

// ── Persistence ───────────────────────────────────────────────────────────────

/// Where a [`ManagedOAuthGrant`] saves its tokens.
///
/// [`save`](Self::save) is awaited after every refresh **before** the new
/// tokens are used: until it returns `Ok`, the caller of
/// [`access_token`](ManagedOAuthGrant::access_token) waits, and if it fails
/// that call fails with its error while the new tokens are held back (the
/// next call saves them again; the spent refresh token is never re-sent).
/// It is also called, without waiting for the result to matter, after
/// [`set_tokens`](ManagedOAuthGrant::set_tokens). [`clear`](Self::clear) is
/// called when the grant is revoked.
///
/// Any `Fn(OAuthTokens) -> impl Future<Output = Result<(), E>>` closure
/// (with `E: Display`) implements it, so
/// `.persist(|tokens| async move { db.save(tokens).await })` works. The
/// closure and its future must be `Send` on native targets (not on wasm32,
/// like [`SessionStore`]).
pub trait TokenPersister: MaybeSendSync + 'static {
    /// Save `tokens` (replacing what was saved).
    fn save(&self, tokens: OAuthTokens) -> StoreFuture<'_, ()>;

    /// Forget the saved tokens (the grant was revoked). Does nothing by
    /// default.
    fn clear(&self) -> StoreFuture<'_, ()> {
        Box::pin(async { Ok(()) })
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl<F, Fut, E> TokenPersister for F
where
    F: Fn(OAuthTokens) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(), E>> + Send + 'static,
    E: fmt::Display,
{
    fn save(&self, tokens: OAuthTokens) -> StoreFuture<'_, ()> {
        let fut = self(tokens);
        Box::pin(async move { fut.await.map_err(|e| AuthError::Storage(e.to_string())) })
    }
}

#[cfg(target_arch = "wasm32")]
impl<F, Fut, E> TokenPersister for F
where
    F: Fn(OAuthTokens) -> Fut + 'static,
    Fut: Future<Output = Result<(), E>> + 'static,
    E: fmt::Display,
{
    fn save(&self, tokens: OAuthTokens) -> StoreFuture<'_, ()> {
        let fut = self(tokens);
        Box::pin(async move { fut.await.map_err(|e| AuthError::Storage(e.to_string())) })
    }
}

/// Where the grant's tokens go.
#[derive(Clone)]
enum Backend {
    /// Memory only.
    None,
    /// A callback / [`TokenPersister`].
    Persister(Arc<dyn TokenPersister>),
    /// A [`SessionStore`] key (also loaded from on first use).
    Store {
        store: Arc<dyn SessionStore>,
        key: String,
    },
}

impl fmt::Debug for Backend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Backend::None => f.write_str("None"),
            Backend::Persister(_) => f.write_str("Persister(<callback>)"),
            Backend::Store { key, .. } => f.debug_struct("Store").field("key", key).finish(),
        }
    }
}

// ── Events ────────────────────────────────────────────────────────────────────

/// A change of a [`ManagedOAuthGrant`]'s state, delivered by
/// [`ManagedOAuthGrant::on_change`] after the change was persisted.
///
/// `#[non_exhaustive]`: match with a wildcard arm.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub enum OAuthGrantEvent {
    /// New tokens are current: a refresh (already persisted) or
    /// [`ManagedOAuthGrant::set_tokens`].
    TokenRefreshed(OAuthTokens),
    /// The server rejected the refresh token for good; the tokens are
    /// dropped and every call fails with [`AuthError::GrantRevoked`] until
    /// [`ManagedOAuthGrant::set_tokens`].
    Revoked {
        /// The rejection (an [`AuthError::GrantRevoked`] carrying GoTrue's
        /// status, message and error code).
        reason: Arc<AuthError>,
    },
}

/// A subscription to a [`ManagedOAuthGrant`]'s changes
/// ([`ManagedOAuthGrant::on_change`]).
pub struct OAuthGrantSubscription {
    rx: broadcast::Receiver<OAuthGrantEvent>,
}

impl OAuthGrantSubscription {
    /// The next change. `None` once the grant (every handle of it) is gone.
    /// Changes missed because the subscriber lagged are skipped.
    pub async fn next(&mut self) -> Option<OAuthGrantEvent> {
        loop {
            match self.rx.recv().await {
                Ok(event) => return Some(event),
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    }
}

impl fmt::Debug for OAuthGrantSubscription {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthGrantSubscription").finish()
    }
}

// ── The stateless-refresh guard ───────────────────────────────────────────────

/// The OAuth refresh tokens an [`AuthClient`] (and the grants built from it
/// with [`ManagedOAuthGrant::builder_for`]) rotated: SHA-256 digests, the
/// most recent [`OAUTH_SPENT_HISTORY`]. Never held across an `.await`.
#[derive(Default)]
pub(crate) struct OAuthSpentGuard {
    digests: Mutex<VecDeque<RefreshTokenDigest>>,
}

impl OAuthSpentGuard {
    fn lock(&self) -> std::sync::MutexGuard<'_, VecDeque<RefreshTokenDigest>> {
        self.digests.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Whether `token` was rotated by this client.
    pub(crate) fn is_spent(&self, token: &str) -> bool {
        self.lock().contains(&refresh_token_digest(token))
    }

    /// `spent` was exchanged for `new`: remember it (unless the server
    /// kept the same token).
    pub(crate) fn record(&self, spent: &str, new: Option<&str>) {
        if new.is_none_or(|new| new == spent) {
            return;
        }
        let digest = refresh_token_digest(spent);
        let mut digests = self.lock();
        if digests.contains(&digest) {
            return;
        }
        while digests.len() >= OAUTH_SPENT_HISTORY {
            digests.pop_front();
        }
        digests.push_back(digest);
    }
}

// ── The grant ─────────────────────────────────────────────────────────────────

/// A managed OAuth 2.1 grant of a third-party client of a Supabase project:
/// it refreshes the grant's tokens against GoTrue's `/oauth/token`
/// single-flight, persists them before they are used, and stops for good
/// when the server revokes the grant. See the [module
/// documentation](crate::oauth_grant).
///
/// Cheap to clone; every clone is the same grant. The background work (one
/// task per grant, started by the first call) ends when the last clone is
/// dropped.
///
/// Requests are `application/x-www-form-urlencoded`; the client
/// authenticates with the method it was registered with
/// ([`ManagedOAuthGrantBuilder::client_auth`]): `client_secret_basic` by
/// default with a secret (GoTrue's default registration), `none` without.
/// A rejected client authentication fails with
/// [`AuthError::OAuthClientAuthFailed`] and keeps the grant.
///
/// There is no server-side revoke: GoTrue's OAuth 2.1 server has no token
/// revocation endpoint (RFC 7009) for clients. The *user* can end a
/// client's grant with [`AuthClient::oauth_revoke_grant`] (`DELETE
/// /user/oauth/grants`); the grant then sees `refresh_token_not_found` on
/// its next refresh and becomes revoked. To forget the grant locally, drop
/// it and clear what your persister saved.
#[derive(Clone)]
pub struct ManagedOAuthGrant {
    inner: Arc<GrantInner>,
}

pub(crate) struct GrantInner {
    driver: TokenDriver,
    http: HttpClient,
    token_url: Url,
    client_id: String,
    client_secret: Option<String>,
    client_auth: OAuthClientAuth,
    backend: Backend,
    events: broadcast::Sender<OAuthGrantEvent>,
    /// The guard of the `AuthClient` the grant was built from, if any: the
    /// grant's rotations are recorded there too.
    guard: Option<Arc<OAuthSpentGuard>>,
    /// Total timeout of one refresh request when the transport has none
    /// (`REFRESH_REQUEST_TIMEOUT`; shortened by the unit tests).
    refresh_timeout: Duration,
}

impl Drop for GrantInner {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

impl fmt::Debug for ManagedOAuthGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManagedOAuthGrant")
            .field("token_url", &self.inner.token_url.as_str())
            .field("client_id", &self.inner.client_id)
            .field(
                "client_secret",
                &self.inner.client_secret.as_ref().map(|_| REDACTED),
            )
            .field("client_auth", &self.inner.client_auth)
            .field("backend", &self.inner.backend)
            .finish()
    }
}

impl ManagedOAuthGrant {
    /// Start building a grant of `client_id` against the project at
    /// `project_url` (e.g. `https://your-project.supabase.co`), with its own
    /// HTTP client. Set the tokens with [`ManagedOAuthGrantBuilder::tokens`]
    /// (or a [`store`](ManagedOAuthGrantBuilder::store) to load them from).
    pub fn builder(
        project_url: impl Into<String>,
        client_id: impl Into<String>,
    ) -> ManagedOAuthGrantBuilder {
        ManagedOAuthGrantBuilder::new(Target::Url(project_url.into()), client_id.into())
    }

    /// Start building a grant that sends its requests through `auth`'s
    /// HTTP client (its project, `apikey` and global headers, timeout).
    /// Refresh tokens the grant rotates are also remembered by `auth`'s
    /// [`oauth_token_refresh`](AuthClient::oauth_token_refresh) guard.
    pub fn builder_for(
        auth: &AuthClient,
        client_id: impl Into<String>,
    ) -> ManagedOAuthGrantBuilder {
        ManagedOAuthGrantBuilder::new(Target::Auth(auth.clone()), client_id.into())
    }

    /// Exchange an authorization code with
    /// [`AuthClient::oauth_token_exchange`] and start building a grant of
    /// its tokens, through `auth` (like [`builder_for`](Self::builder_for)),
    /// with the client id, secret and authentication method of `params`.
    /// When `params` sets no [`client_auth`](OAuthTokenExchangeParams::client_auth),
    /// the grant's default is used for the exchange too:
    /// [`OAuthClientAuth::Basic`] with a secret, [`OAuthClientAuth::None`]
    /// without.
    pub async fn from_code_exchange(
        auth: &AuthClient,
        mut params: OAuthTokenExchangeParams,
    ) -> Result<ManagedOAuthGrantBuilder, AuthError> {
        let client_auth = *params
            .client_auth
            .get_or_insert_with(|| default_client_auth(params.client_secret.as_deref()));
        let client_id = params.client_id.clone();
        let client_secret = params.client_secret.clone();
        let response = auth.oauth_token_exchange(params).await?;
        let tokens = OAuthTokens::try_from(response)?;
        let mut builder = Self::builder_for(auth, client_id)
            .tokens(tokens)
            .client_auth(client_auth);
        builder.client_secret = client_secret;
        Ok(builder)
    }

    /// An access token valid for at least the refresh margin.
    ///
    /// When the stored token expires within the margin (or after
    /// [`invalidate`](Self::invalidate)) the grant refreshes first: one
    /// request however many callers wait, and every waiter gets the new
    /// token. The new tokens are persisted before they are returned; if
    /// persisting fails, this fails with that error and the next call
    /// persists them again (the spent refresh token is never re-sent).
    ///
    /// On a transient failure (network, 5xx, ...) the stored token is
    /// returned while it has not actually expired (and was not
    /// invalidated); otherwise the error. When the server rejects the
    /// refresh token for good (`refresh_token_already_used`,
    /// `refresh_token_not_found`, `session_not_found`, `session_expired`,
    /// `user_banned`, `invalid_grant`, `invalid_client`,
    /// `unauthorized_client`, ...) the grant is revoked: this and every later
    /// call fail with [`AuthError::GrantRevoked`], and no request is sent,
    /// until [`set_tokens`](Self::set_tokens).
    pub async fn access_token(&self) -> Result<String, AuthError> {
        match token_driver::request(&self.inner, |op| Command::AccessToken { op }).await? {
            OpOk::AccessToken(token) => Ok(token),
            other => Err(unexpected(&other)),
        }
    }

    /// The current tokens (after loading them from the store, if one is
    /// set), without refreshing. `None` when there are none (revoked, or
    /// nothing stored).
    pub async fn tokens(&self) -> Option<OAuthTokens> {
        match token_driver::request(&self.inner, |op| Command::Stored { op }).await {
            Ok(OpOk::Current(set)) => set.as_ref().map(OAuthTokens::from_set),
            _ => None,
        }
    }

    /// Make the next [`access_token`](Self::access_token) refresh even if
    /// the token looks fresh: call it when the API answered 401 (AppAuth
    /// `setNeedsTokenRefresh`). Cleared by the next refresh or
    /// [`set_tokens`](Self::set_tokens).
    ///
    /// On native targets the grant's driver task is spawned on the Tokio
    /// runtime of the first operation, so this should be called from within
    /// one; outside one the flag is still set and the task starts with the
    /// first operation made inside a runtime.
    pub fn invalidate(&self) {
        token_driver::step_detached(&self.inner, |op| Command::Invalidate { op });
    }

    /// Replace the tokens (a new authorization): they become current at
    /// once, the grant is no longer revoked, and they are passed to the
    /// persister / store (a failure there is logged, not returned).
    /// Subscribers get [`OAuthGrantEvent::TokenRefreshed`].
    pub async fn set_tokens(&self, tokens: OAuthTokens) -> Result<(), AuthError> {
        let set = tokens.into_set();
        match token_driver::request(&self.inner, |op| Command::Store {
            op,
            set,
            event: AuthChangeEvent::TokenRefreshed,
            spent: None,
        })
        .await?
        {
            OpOk::Tokens(_) => Ok(()),
            other => Err(unexpected(&other)),
        }
    }

    /// Subscribe to the grant's changes (refreshed, revoked).
    pub fn on_change(&self) -> OAuthGrantSubscription {
        OAuthGrantSubscription {
            rx: self.inner.events.subscribe(),
        }
    }

    /// Whether the server revoked the grant (and no tokens were set since).
    pub fn is_revoked(&self) -> bool {
        self.inner.driver.with_machine(|m| m.is_revoked())
    }

    /// Whether the background refresh loop is running
    /// ([`ManagedOAuthGrantBuilder::auto_refresh`]).
    pub fn is_auto_refresh_running(&self) -> bool {
        self.inner
            .driver
            .with_machine(|m| m.is_auto_refresh_running())
    }
}

/// The default client authentication: `client_secret_basic` with a secret
/// (GoTrue's and RFC 6749's default), `none` without.
fn default_client_auth(client_secret: Option<&str>) -> OAuthClientAuth {
    if client_secret.is_some() {
        OAuthClientAuth::Basic
    } else {
        OAuthClientAuth::None
    }
}

/// The error of a completion of the wrong shape (unreachable: the machine
/// completes every command with the shape it documents).
fn unexpected(got: &dyn fmt::Debug) -> AuthError {
    tracing::error!(?got, "unexpected completion from the token machine");
    AuthError::InvalidConfig("unexpected completion from the OAuth grant driver".to_string())
}

// ── Builder ───────────────────────────────────────────────────────────────────

/// Where the grant sends its requests.
#[derive(Clone)]
enum Target {
    /// A project URL: own HTTP client.
    Url(String),
    /// Through an `AuthClient`.
    Auth(AuthClient),
}

/// Builder of a [`ManagedOAuthGrant`]: [`ManagedOAuthGrant::builder`],
/// [`builder_for`](ManagedOAuthGrant::builder_for) or
/// [`from_code_exchange`](ManagedOAuthGrant::from_code_exchange).
#[must_use = "call .build() to get the grant"]
pub struct ManagedOAuthGrantBuilder {
    target: Target,
    client_id: String,
    client_secret: Option<String>,
    client_auth: Option<OAuthClientAuth>,
    tokens: Option<OAuthTokens>,
    backend: Backend,
    refresh_margin: Duration,
    auto_refresh: Option<AutoRefreshConfig>,
    /// The unit tests' override of `REFRESH_REQUEST_TIMEOUT`.
    refresh_timeout: Option<Duration>,
}

impl fmt::Debug for ManagedOAuthGrantBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManagedOAuthGrantBuilder")
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| REDACTED),
            )
            .field("client_auth", &self.client_auth)
            .field("tokens", &self.tokens)
            .field("backend", &self.backend)
            .field("refresh_margin", &self.refresh_margin)
            .field("auto_refresh", &self.auto_refresh)
            .finish()
    }
}

impl ManagedOAuthGrantBuilder {
    fn new(target: Target, client_id: String) -> Self {
        Self {
            target,
            client_id,
            client_secret: None,
            client_auth: None,
            tokens: None,
            backend: Backend::None,
            refresh_margin: DEFAULT_GRANT_REFRESH_MARGIN,
            auto_refresh: None,
            refresh_timeout: None,
        }
    }

    /// Shorten the refresh request timeout (the unit tests' stalled server).
    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(crate) fn refresh_timeout(mut self, timeout: Duration) -> Self {
        self.refresh_timeout = Some(timeout);
        self
    }

    /// The client secret of a confidential client. Public clients have
    /// none.
    pub fn client_secret(mut self, secret: impl Into<String>) -> Self {
        self.client_secret = Some(secret.into());
        self
    }

    /// How the client authenticates at `/oauth/token`: the method it was
    /// registered with ([`OAuthClient::client_auth`](crate::OAuthClient::client_auth)).
    /// Default: [`OAuthClientAuth::Basic`] with a
    /// [`client_secret`](Self::client_secret) (GoTrue's and RFC 6749's
    /// default), [`OAuthClientAuth::None`] without one.
    pub fn client_auth(mut self, method: OAuthClientAuth) -> Self {
        self.client_auth = Some(method);
        self
    }

    /// The grant's current tokens (from the code exchange, or what you
    /// persisted). They win over anything in a [`store`](Self::store), and
    /// are not persisted again at start.
    pub fn tokens(mut self, tokens: OAuthTokens) -> Self {
        self.tokens = Some(tokens);
        self
    }

    /// Persist new tokens with `persister` (typically an async closure
    /// taking [`OAuthTokens`]) **before** they are used; see
    /// [`TokenPersister`]. Replaces a [`store`](Self::store).
    pub fn persist(mut self, persister: impl TokenPersister) -> Self {
        self.backend = Backend::Persister(Arc::new(persister));
        self
    }

    /// Persist the tokens as JSON under `key` in `store` (awaited before new
    /// tokens are used, like [`persist`](Self::persist)), and load them
    /// from there on first use when no [`tokens`](Self::tokens) are given.
    /// Replaces a [`persist`](Self::persist) callback.
    pub fn store(mut self, store: Arc<dyn SessionStore>, key: impl Into<String>) -> Self {
        self.backend = Backend::Store {
            store,
            key: key.into(),
        };
        self
    }

    /// Refresh once the access token expires within `margin` (default
    /// [`DEFAULT_GRANT_REFRESH_MARGIN`], 60 s).
    pub fn refresh_margin(mut self, margin: Duration) -> Self {
        self.refresh_margin = margin;
        self
    }

    /// Also refresh in the background (default off: tokens are refreshed
    /// on demand by [`ManagedOAuthGrant::access_token`]). The loop checks
    /// every 30 s, refreshes within the refresh margin, and backs off on
    /// transient failures; see [`auto_refresh_config`](Self::auto_refresh_config).
    pub fn auto_refresh(mut self, enabled: bool) -> Self {
        self.auto_refresh = enabled.then(AutoRefreshConfig::default);
        self
    }

    /// Refresh in the background with `config`. Its `refresh_margin`
    /// replaces [`refresh_margin`](Self::refresh_margin) (for
    /// `access_token()` too), unless you leave it at
    /// [`AutoRefreshConfig`]'s default, in which case the builder's margin
    /// is used.
    pub fn auto_refresh_config(mut self, config: AutoRefreshConfig) -> Self {
        self.auto_refresh = Some(config);
        self
    }

    /// Build the grant.
    ///
    /// Fails with [`AuthError::InvalidConfig`] for an empty client id, a
    /// project URL that cannot be a base, or when neither tokens nor a
    /// store to load them from are set. With auto-refresh on, call it from
    /// within a Tokio runtime on native targets (the loop is started here).
    pub fn build(self) -> Result<ManagedOAuthGrant, AuthError> {
        if self.client_id.is_empty() {
            return Err(AuthError::InvalidConfig(
                "client_id must not be empty".to_string(),
            ));
        }
        if self.tokens.is_none() && !matches!(self.backend, Backend::Store { .. }) {
            return Err(AuthError::InvalidConfig(
                "a ManagedOAuthGrant needs tokens (or a store to load them from)".to_string(),
            ));
        }
        let client_auth = self
            .client_auth
            .unwrap_or_else(|| default_client_auth(self.client_secret.as_deref()));
        if client_auth != OAuthClientAuth::None && self.client_secret.is_none() {
            return Err(AuthError::InvalidConfig(format!(
                "client authentication {client_auth} needs a client_secret"
            )));
        }
        let (http, token_url, guard) = match &self.target {
            Target::Url(project_url) => {
                let parsed_input = Url::parse(project_url)?;
                if !matches!(parsed_input.scheme(), "http" | "https")
                    || parsed_input.cannot_be_a_base()
                {
                    return Err(AuthError::InvalidConfig(format!(
                        "project_url must use http or https with a host: {project_url}"
                    )));
                }
                if parsed_input.query().is_some() || parsed_input.fragment().is_some() {
                    return Err(AuthError::InvalidConfig(
                        "project_url must not contain a query string or fragment".to_string(),
                    ));
                }
                let base = project_url.trim_end_matches('/');
                let url = Url::parse(&format!("{base}/auth/v1/oauth/token"))?;
                let http = HttpClient::standalone(HeaderMap::new()).map_err(AuthError::Http)?;
                (http, url, None)
            }
            Target::Auth(auth) => (
                auth.http().clone(),
                auth.fixed_url(&["oauth", "token"]),
                Some(auth.oauth_spent_guard()),
            ),
        };
        let auto = self.auto_refresh.map(|mut config| {
            if config.refresh_margin == crate::types::DEFAULT_REFRESH_MARGIN {
                config.refresh_margin = self.refresh_margin;
            }
            config
        });
        let margin = auto
            .as_ref()
            .map_or(self.refresh_margin, |c| c.refresh_margin);
        let (events, _) = broadcast::channel(64);
        #[cfg_attr(target_arch = "wasm32", allow(clippy::arc_with_non_send_sync))]
        let inner = Arc::new(GrantInner {
            driver: TokenDriver::new(&MachineConfig::oauth_grant(margin)),
            http,
            token_url,
            client_id: self.client_id,
            client_secret: self.client_secret,
            client_auth,
            backend: self.backend,
            events,
            guard,
            refresh_timeout: self
                .refresh_timeout
                .unwrap_or(crate::client::REFRESH_REQUEST_TIMEOUT),
        });
        if let Some(tokens) = self.tokens {
            inner.driver.seed(tokens.into_set());
        }
        if let Some(config) = auto {
            token_driver::step_detached(&inner, |op| Command::StartAutoRefresh { op, config });
        }
        Ok(ManagedOAuthGrant { inner })
    }
}

// ── I/O ───────────────────────────────────────────────────────────────────────

/// A `POST` of `form` to the token endpoint `url`, authenticating the client
/// with `method`:
///
/// - [`OAuthClientAuth::Basic`]: `Authorization: Basic
///   base64(urlencode(client_id) ":" urlencode(secret))` (RFC 6749 §2.3.1,
///   `application/x-www-form-urlencoded` encoding of each part); neither
///   is added to the body;
/// - [`OAuthClientAuth::Post`]: `client_id` and `client_secret` appended to
///   the body;
/// - [`OAuthClientAuth::None`]: `client_id` appended to the body.
pub(crate) fn token_request(
    http: &HttpClient,
    url: Url,
    mut form: Vec<(&'static str, String)>,
    client_id: &str,
    client_secret: Option<&str>,
    method: OAuthClientAuth,
) -> Result<RequestBuilder, AuthError> {
    let mut request = http.post(url);
    match method {
        OAuthClientAuth::Basic => {
            let secret = client_secret.ok_or_else(|| {
                AuthError::InvalidConfig(
                    "client authentication client_secret_basic needs a client_secret".to_string(),
                )
            })?;
            let encode =
                |part: &str| form_urlencoded::byte_serialize(part.as_bytes()).collect::<String>();
            let credentials = format!("{}:{}", encode(client_id), encode(secret));
            let value = format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(credentials)
            );
            let value = sensitive_header(&value)
                .map_err(|e| AuthError::InvalidConfig(format!("client credentials: {e}")))?;
            request = request.header(AUTHORIZATION, value);
        }
        OAuthClientAuth::Post => {
            let secret = client_secret.ok_or_else(|| {
                AuthError::InvalidConfig(
                    "client authentication client_secret_post needs a client_secret".to_string(),
                )
            })?;
            form.push(("client_id", client_id.to_string()));
            form.push(("client_secret", secret.to_string()));
        }
        OAuthClientAuth::None => form.push(("client_id", client_id.to_string())),
    }
    Ok(request.form(&form))
}

/// Parse a `/oauth/token` error. Both of GoTrue's shapes are read: its own
/// (`{"code": 400, "error_code": "refresh_token_already_used", "msg": ..}`)
/// and the RFC 6749 one (`{"error": "invalid_grant", "error_description":
/// ..}`), the latter also without a description; a missing code falls back
/// to the `x-sb-error-code` header.
async fn parse_token_error(status: u16, resp: reqwest::Response) -> AuthError {
    let header_code = resp
        .headers()
        .get("x-sb-error-code")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let body = read_error_body(resp).await;
    let parsed = serde_json::from_slice::<GoTrueErrorResponse>(&body).ok();
    let code = parsed
        .as_ref()
        .and_then(|b| b.code_str().or_else(|| b.error.clone()))
        .or(header_code);
    let message = parsed
        .as_ref()
        .map(|b| b.error_message())
        .unwrap_or_else(|| format!("HTTP {status}"));
    AuthError::api(status, message, code.as_deref().map(AuthErrorCode::from))
}

/// What one refresh request needs, owned (the driver polls the future
/// after `TokenIo::refresh` returned).
struct GrantRequest {
    http: HttpClient,
    token_url: Url,
    client_id: String,
    client_secret: Option<String>,
    client_auth: OAuthClientAuth,
    guard: Option<Arc<OAuthSpentGuard>>,
    /// The tokens being refreshed: their scope / ID token are carried over
    /// when the response omits them.
    previous: Option<OAuthTokens>,
    /// See `GrantInner::refresh_timeout`.
    refresh_timeout: Duration,
}

impl GrantRequest {
    /// `POST /oauth/token` `grant_type=refresh_token`, the client
    /// authenticated with its method (with [`OAuthClientAuth::Post`] the
    /// request of [`AuthClient::oauth_token_refresh`]), within
    /// `refresh_timeout` unless the transport has a total timeout of its
    /// own (see `crate::client::REFRESH_REQUEST_TIMEOUT`).
    async fn send(&self, refresh_token: &str) -> Result<OAuthTokenResponse, AuthError> {
        let form = vec![
            ("grant_type", "refresh_token".to_string()),
            ("refresh_token", refresh_token.to_string()),
        ];
        let mut request = token_request(
            &self.http,
            self.token_url.clone(),
            form,
            &self.client_id,
            self.client_secret.as_deref(),
            self.client_auth,
        )?;
        if self.http.timeout().is_none() {
            request = request.timeout(self.refresh_timeout);
        }
        let resp = request.send().await?;
        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(parse_token_error(status, resp).await);
        }
        Ok(resp.json().await?)
    }

    /// Refresh, and build the new token set: a missing refresh token keeps
    /// the old one (RFC 6749 §6), a missing scope / ID token keeps the
    /// previous one.
    async fn run(self, spent: String) -> Result<TokenSet, AuthError> {
        let resp = self.send(&spent).await?;
        if let Some(guard) = &self.guard {
            guard.record(&spent, resp.refresh_token.as_deref());
        }
        let mut tokens = OAuthTokens {
            refresh_token: resp.refresh_token.unwrap_or_else(|| spent.clone()),
            access_token: resp.access_token,
            expires_in: resp.expires_in,
            expires_at: None,
            token_type: resp.token_type,
            scope: resp.scope,
            id_token: resp.id_token,
        };
        if let Some(previous) = self.previous {
            tokens.scope = tokens.scope.or(previous.scope);
            tokens.id_token = tokens.id_token.or(previous.id_token);
        }
        Ok(tokens.into_set())
    }
}

impl TokenIo for GrantInner {
    fn driver(&self) -> &TokenDriver {
        &self.driver
    }

    fn refresh(&self, refresh_token: String) -> IoFuture<Result<TokenSet, AuthError>> {
        // The tokens being refreshed are the stored ones (a grant only
        // refreshes its own chain).
        let previous = self.driver.with_machine(|m| {
            m.tokens()
                .filter(|set| set.refresh_token == refresh_token)
                .map(OAuthTokens::from_set)
        });
        let request = GrantRequest {
            http: self.http.clone(),
            token_url: self.token_url.clone(),
            client_id: self.client_id.clone(),
            client_secret: self.client_secret.clone(),
            client_auth: self.client_auth,
            guard: self.guard.clone(),
            previous,
            refresh_timeout: self.refresh_timeout,
        };
        Box::pin(async move { request.run(refresh_token).await })
    }

    fn load_stored(&self) -> IoFuture<Result<Option<String>, AuthError>> {
        match &self.backend {
            Backend::Store { store, key } => {
                let store = store.clone();
                let key = key.clone();
                Box::pin(async move { store.get_item(&key).await })
            }
            Backend::None | Backend::Persister(_) => Box::pin(async { Ok(None) }),
        }
    }

    fn persist(&self, value: Option<String>) -> IoFuture<Result<(), AuthError>> {
        let backend = self.backend.clone();
        Box::pin(async move {
            let result = match (&backend, value) {
                (Backend::None, _) => Ok(()),
                (Backend::Store { store, key }, Some(json)) => store.set_item(key, &json).await,
                (Backend::Store { store, key }, None) => store.remove_item(key).await,
                (Backend::Persister(p), Some(json)) => {
                    match TokenSet::from_stored_json(TokenKind::OAuthGrant, &json) {
                        Ok(set) => p.save(OAuthTokens::from_set(&set)).await,
                        Err(err) => Err(AuthError::Serialization(err)),
                    }
                }
                (Backend::Persister(p), None) => p.clear().await,
            };
            if let Err(err) = &result {
                tracing::warn!(error = %err, "failed to persist OAuth grant tokens");
            }
            result
        })
    }

    fn remove_code_verifier(&self) -> IoFuture<()> {
        Box::pin(async {})
    }

    fn sync_token_sink(&self, _token: Option<String>) {}

    fn emit(&self, change: Change) {
        let event = match change {
            Change::GrantRefreshed(set) => {
                OAuthGrantEvent::TokenRefreshed(OAuthTokens::from_set(&set))
            }
            Change::GrantRevoked(reason) => {
                let err = match reason {
                    RevokedReason::Terminal(err) => RevokedInfo::of(&err).to_error(),
                    RevokedReason::Explicit => AuthError::GrantRevoked {
                        status: None,
                        message: "revoked".to_string(),
                        error_code: None,
                    },
                };
                OAuthGrantEvent::Revoked {
                    reason: Arc::new(err),
                }
            }
            Change::Session(_) | Change::Adopted(_) => {
                tracing::debug!("session change on an OAuth grant; dropped");
                return;
            }
        };
        let _ = self.events.send(event);
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))] // tokio / wiremock: native-only dev-dependencies
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// A `/oauth/token` that never answers used to hold the grant's
    /// single-flight refresh, and with it every `access_token()`, for as
    /// long as the server kept the connection open: the refresh request now
    /// has a total timeout when the transport has none, and timing out is
    /// transient (the tokens are kept, the grant is not revoked).
    #[tokio::test]
    async fn stalled_refresh_times_out_as_a_transient_failure() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/v1/oauth/token"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({
                        "access_token": "at1", "token_type": "bearer",
                        "expires_in": 3600, "refresh_token": "rt1",
                    }))
                    .set_delay(Duration::from_secs(30)),
            )
            .mount(&server)
            .await;
        let expired = OAuthTokens::new("at0", "rt0")
            .expires_in(3600)
            .expires_at(crate::client::now_secs() - 10);
        let grant = ManagedOAuthGrant::builder(server.uri(), "client-1")
            .client_secret("secret-1")
            .tokens(expired)
            .refresh_timeout(Duration::from_millis(200))
            .build()
            .unwrap();

        let result = tokio::time::timeout(Duration::from_secs(10), grant.access_token())
            .await
            .expect("access_token must not hang on a stalled refresh");
        assert!(
            matches!(&result, Err(AuthError::Http(e)) if e.is_timeout()),
            "{result:?}"
        );
        assert!(!grant.is_revoked());
        assert_eq!(grant.tokens().await.unwrap().refresh_token, "rt0");
    }
}
