//! Request-scoped SSR Supabase client creation, session initialization, and
//! verified user / hydration helpers.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use supabase_client_auth::{
    AuthClient, AuthClientOptions, FlowType, Session, SupabaseClientAuthExt, User, VerifiedClaims,
};
use supabase_client_core::{SupabaseClient, SupabaseConfig};

use crate::cookie::CookieOptions;
use crate::error::SsrError;
use crate::jar::{CookieJar, CookieSessionStore, InMemoryCookieJar};

/// Configuration for [`create_server_client`] and SSR middleware.
#[derive(Debug, Clone, Default)]
pub struct ServerClientOptions {
    /// Cookie attributes written on session creation / refresh / sign-out
    /// (defaults to `HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=400d`).
    pub cookie_options: CookieOptions,
    /// Optional custom cookie storage key (defaults to `sb-<project-ref>-auth-token`).
    pub storage_key: Option<String>,
}

impl ServerClientOptions {
    /// Default secure production options.
    pub fn new() -> Self {
        Self::default()
    }

    /// Options suitable for local `http://localhost` development (`Secure=false`).
    pub fn dev_localhost() -> Self {
        Self {
            cookie_options: CookieOptions::dev_localhost(),
            storage_key: None,
        }
    }

    /// Override cookie attributes.
    pub fn cookie_options(mut self, options: CookieOptions) -> Self {
        self.cookie_options = options;
        self
    }

    /// Override the cookie storage key name.
    pub fn storage_key(mut self, key: impl Into<String>) -> Self {
        self.storage_key = Some(key.into());
        self
    }
}

/// Public, serializable authentication state safe to pass from SSR into WASM
/// hydration (Leptos / Dioxus) without exposing `HttpOnly` refresh tokens to
/// JavaScript unless explicitly opted in.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HydrationSession {
    /// Verified authenticated user.
    pub user: User,
    /// Optional short-lived access token for direct browser PostgREST/Realtime
    /// calls during client hydration (only populated when requested via
    /// [`ServerSupabaseClient::hydration_session`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_token: Option<String>,
    /// Unix epoch timestamp (seconds) when `access_token` expires.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
}

/// Request-scoped Supabase client configured for cookie-backed SSR.
///
/// Cheaply cloneable (`Arc`-backed). Never reuse across distinct HTTP requests:
/// each incoming request gets its own cookie jar and auth session slot.
#[derive(Clone)]
pub struct ServerSupabaseClient {
    client: SupabaseClient,
    auth: AuthClient,
}

impl std::fmt::Debug for ServerSupabaseClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerSupabaseClient")
            .field("url", &self.client.supabase_url())
            .finish_non_exhaustive()
    }
}

impl ServerSupabaseClient {
    /// Access the underlying request-scoped [`SupabaseClient`] (carries the
    /// user's JWT for RLS-protected PostgREST, Storage, Functions, GraphQL,
    /// and Realtime calls once [`initialize_session`](Self::initialize_session)
    /// has run).
    pub fn client(&self) -> &SupabaseClient {
        &self.client
    }

    /// Access the request-scoped cookie-backed [`AuthClient`] (configured with
    /// `FlowType::Pkce` and [`CookieSessionStore`]).
    pub fn auth(&self) -> &AuthClient {
        &self.auth
    }

    /// Load the session from the request's cookies, automatically refreshing
    /// an expired/expiring access token and writing rotated cookies back to
    /// the [`CookieJar`].
    ///
    /// Returns `Ok(Some(session))` if a valid session is present, or `Ok(None)`
    /// for anonymous requests.
    pub async fn initialize_session(&self) -> Result<Option<Session>, SsrError> {
        Ok(self.auth.initialize().await?)
    }

    /// Verify the current session's JWT against GoTrue (`GET /auth/v1/user`)
    /// and return the authenticated [`User`].
    ///
    /// Unlike reading raw cookie JSON directly, this cryptographically / server-
    /// side verifies that the user and session are still valid before granting
    /// access to protected SSR routes.
    pub async fn verified_user(&self) -> Result<User, SsrError> {
        let Some(session) = self.auth.get_session().await? else {
            return Err(SsrError::Unauthenticated);
        };
        Ok(self.auth.get_user(&session.access_token).await?)
    }

    /// Verify the current session's JWT locally via the project's JWKS (for
    /// asymmetric RS256/ES256/EdDSA keys, falling back to `GET /auth/v1/user`
    /// for HS256), returning [`VerifiedClaims`].
    pub async fn verified_claims(&self) -> Result<VerifiedClaims, SsrError> {
        let Some(session) = self.auth.get_session().await? else {
            return Err(SsrError::Unauthenticated);
        };
        Ok(self.auth.get_claims(Some(&session.access_token)).await?)
    }

    /// Build a [`HydrationSession`] for passing verified user context to a
    /// Leptos / Dioxus WASM client.
    ///
    /// Set `include_access_token = false` to pass only the verified [`User`]
    /// metadata (keeping all tokens strictly server-side); set `true` if the
    /// hydrated browser client needs the short-lived JWT for direct PostgREST
    /// or Realtime subscriptions (refresh tokens are never included).
    pub async fn hydration_session(
        &self,
        include_access_token: bool,
    ) -> Result<Option<HydrationSession>, SsrError> {
        let Some(session) = self.auth.get_session().await? else {
            return Ok(None);
        };
        let user = self.auth.get_user(&session.access_token).await?;
        Ok(Some(HydrationSession {
            user,
            access_token: include_access_token.then_some(session.access_token),
            expires_at: session.expires_at,
        }))
    }
}

/// Create a request-scoped [`ServerSupabaseClient`] wired to `jar` via
/// [`CookieSessionStore`] and defaulting to [`FlowType::Pkce`].
pub fn create_server_client<J: CookieJar>(
    config: SupabaseConfig,
    jar: Arc<J>,
    options: ServerClientOptions,
) -> Result<ServerSupabaseClient, SsrError> {
    let client = SupabaseClient::new(config)?;
    let store = Arc::new(CookieSessionStore::new(jar, options.cookie_options));
    let mut auth_opts = AuthClientOptions::new()
        .storage(store)
        .flow_type(FlowType::Pkce)
        .detect_session_in_url(false);
    if let Some(key) = options.storage_key {
        auth_opts = auth_opts.storage_key(key);
    }
    let auth = client.auth_with_options(auth_opts)?;
    Ok(ServerSupabaseClient { client, auth })
}

/// Convenience helper for any `http::HeaderMap`-based framework: parses
/// incoming `Cookie` headers into an [`InMemoryCookieJar`] and builds a
/// request-scoped [`ServerSupabaseClient`].
pub fn create_server_client_from_headers(
    config: SupabaseConfig,
    headers: &http::HeaderMap,
    options: ServerClientOptions,
) -> Result<(ServerSupabaseClient, Arc<InMemoryCookieJar>), SsrError> {
    let jar = Arc::new(InMemoryCookieJar::from_headers(headers));
    let server_client = create_server_client(config, Arc::clone(&jar), options)?;
    Ok((server_client, jar))
}
