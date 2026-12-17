//! Supabase Auth (GoTrue) HTTP client.
//!
//! This crate provides an HTTP client for the Supabase GoTrue auth API.
//! It communicates with GoTrue REST endpoints at `/auth/v1/...`.
//!
//! # Usage
//!
//! ```no_run
//! use supabase_client_auth::SupabaseClientAuthExt;
//! use supabase_client_core::{SupabaseClient, SupabaseConfig};
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let config = SupabaseConfig::new("https://your-project.supabase.co", "your-anon-key");
//! let client = SupabaseClient::new(config)?;
//! let auth = client.auth()?;
//!
//! // Sign up
//! let response = auth.sign_up_with_email("user@example.com", "password123").await?;
//!
//! // Sign in
//! let session = auth.sign_in_with_password_email("user@example.com", "pass").await?;
//!
//! // Get current user
//! let user = auth.get_user(&session.access_token).await?;
//!
//! // Admin operations (requires service_role key)
//! let admin = auth.admin();
//! let users = admin.list_users(None, None).await?;
//! # Ok(()) }
//! ```
//!
//! # Sessions
//!
//! The client keeps the session in memory and mirrors it into a
//! [`SessionStore`] (an in-memory [`MemoryStore`] unless you pass one with
//! [`AuthClientOptions`]). `get_session()` loads it from the store on first
//! use and refreshes it when it is about to expire; `start_auto_refresh()`
//! refreshes in the background. Subscribe with `on_auth_state_change()`;
//! the first event is always `InitialSession`.
//!
//! The session (and every [`ManagedOAuthGrant`]) runs on a Sans-IO token
//! state machine, driven by one background task per client that performs
//! the HTTP, storage and timer work it asks for; the machine itself is
//! tested deterministically on a virtual clock.
//!
//! # Third-party OAuth clients
//!
//! [`ManagedOAuthGrant`] keeps an OAuth 2.1 grant of a third-party client of
//! a Supabase project fresh: `access_token()` refreshes single-flight
//! against `/oauth/token` within a margin of expiry, persists the rotated
//! tokens before handing them out, and revokes the grant on a terminal
//! rejection. Build one with [`ManagedOAuthGrant::builder`] or
//! [`ManagedOAuthGrant::builder_for`].
//!
//! # Verified claims
//!
//! `get_claims()` returns the claims of an access token after checking it:
//! locally against the project's JWKS when the token is signed with an
//! asymmetric key (`jwt-verify` feature, on by default), otherwise through
//! GoTrue. `decode_claims_unverified()` only decodes.

#![warn(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

/// Admin (service_role) API: user management, invites, generated links, OAuth clients.
pub mod admin;
/// Admin SAML SSO providers, custom OIDC/OAuth providers, and admin MFA factor update.
pub mod admin_providers;
/// The [`AuthClient`] and its options.
pub mod client;
/// Error types and GoTrue error codes.
pub mod error;
pub mod jwt;
/// MFA recovery codes (`generate`, `get_status`, `regenerate`, `unenroll`, `verify`).
pub mod mfa_recovery;
pub mod oauth_grant;
/// Request parameter types for the auth endpoints.
pub mod params;
/// Passkeys / WebAuthn registration, sign-in, and management.
pub mod passkeys;
/// Bounded concurrent PKCE flow verifier storage.
pub mod pkce;
pub mod store;
/// Response and data types returned by GoTrue.
pub mod types;

// Used by the native-only test modules (client, admin).
/// The browser side of cross-tab mode (wasm32): the `BroadcastChannel` the
/// tabs tell each other about session events on, and the
/// `visibilitychange` listener.
#[cfg(target_arch = "wasm32")]
mod cross_tab;
#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) mod test_support;
/// The driver that runs the token machine for an [`AuthClient`]: one task
/// per client doing the I/O the machine asks for (phase 2 of
/// `docs/design/auth-sans-io-plan.md`).
mod token_driver;
/// Sans-IO token state machine behind the session subsystem (phase 1 of
/// `docs/design/auth-sans-io-plan.md`).
mod token_machine;

// Re-exports for convenient access
pub use admin::AdminClient;
pub use admin_providers::{
    AdminUpdateMfaFactorParams, CreateCustomProviderParams, CreateSsoProviderParams,
    CustomProvider, CustomProviderType, SsoDomain, SsoProvider, SsoSamlConfig,
    UpdateCustomProviderParams, UpdateSsoProviderParams,
};
pub use client::{AuthClient, AuthClientOptions, DetectSessionInUrl, RedirectUrlOutcome};
pub use error::{AuthError, AuthErrorCode, GoTrueErrorResponse, WeakPassword};
pub use jwt::{JwtHeader, JwtVerifyOptions, VerifiedClaims, JWT_LEEWAY_SECS};
pub use mfa_recovery::{MfaRecoveryCodesResponse, MfaRecoveryCodesStatus};
pub use oauth_grant::{
    ManagedOAuthGrant, ManagedOAuthGrantBuilder, OAuthGrantEvent, OAuthGrantSubscription,
    OAuthTokens, TokenPersister, DEFAULT_GRANT_REFRESH_MARGIN,
};
pub use params::*;
#[cfg(target_arch = "wasm32")]
#[cfg_attr(docsrs, doc(cfg(target_arch = "wasm32")))]
pub use passkeys::BrowserPasskeyAuthenticator;
pub use passkeys::{
    Passkey, PasskeyAuthenticationChallenge, PasskeyAuthenticationOptionsParams,
    PasskeyAuthenticator, PasskeyFuture, PasskeyRegistrationChallenge,
    PasskeyRegistrationOptionsParams, UpdatePasskeyParams, VerifyPasskeyAuthenticationParams,
    VerifyPasskeyRegistrationParams,
};
pub use pkce::{PkceFlowEntry, PkceSlotStore, MAX_CONCURRENT_PKCE_FLOWS};
#[cfg(all(feature = "file-store", not(target_arch = "wasm32")))]
#[cfg_attr(docsrs, doc(cfg(feature = "file-store")))]
pub use store::FileStore;
#[cfg(target_arch = "wasm32")]
#[cfg_attr(docsrs, doc(cfg(target_arch = "wasm32")))]
pub use store::LocalStorageStore;
#[cfg(all(feature = "keyring-store", not(target_arch = "wasm32")))]
#[cfg_attr(docsrs, doc(cfg(feature = "keyring-store")))]
pub use store::{KeyringBackend, KeyringStore};
pub use store::{MaybeSendSync, MemoryStore, SessionStore, StoreFuture};
pub use types::*;

/// The `time` crate used by the timestamp fields of [`User`], [`Identity`]
/// and [`Factor`], re-exported so callers need not match its version.
pub use time;

use supabase_client_core::{ClientBuilder, SupabaseClient};

/// Extension trait to create an [`AuthClient`] from a [`SupabaseClient`].
///
/// # Example
/// ```no_run
/// use supabase_client_auth::SupabaseClientAuthExt;
/// use supabase_client_core::{SupabaseClient, SupabaseConfig};
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let config = SupabaseConfig::new("https://your-project.supabase.co", "your-anon-key");
/// let client = SupabaseClient::new(config)?;
/// let auth = client.auth()?;
/// let session = auth.sign_in_with_password_email("user@example.com", "pass").await?;
/// # Ok(()) }
/// ```
pub trait SupabaseClientAuthExt {
    /// The [`AuthClient`] for this `SupabaseClient`, created on first use.
    ///
    /// The auth client writes its session's access token into the
    /// `SupabaseClient`'s shared token slot on sign-in and refresh, and clears
    /// it on sign-out. The query builder and the storage, functions, GraphQL
    /// and realtime clients created from the same `SupabaseClient` read that
    /// slot, so their requests run as the signed-in user.
    ///
    /// Every call (on this client or any clone of it) returns a handle to the
    /// *same* auth client, kept in the `SupabaseClient`'s
    /// [`Extensions`](supabase_client_core::Extensions) for as long as the
    /// `SupabaseClient` lives, so there is a single session, refresh lock and
    /// auto-refresh loop behind the slot. Requests go through the
    /// `SupabaseClient`'s configured transport (timeout, global headers).
    ///
    /// Options come from [`ClientBuilderAuthExt::auth_options`] when the
    /// client was built with them, otherwise the defaults apply.
    fn auth(&self) -> Result<AuthClient, AuthError>;

    /// Like [`auth`](Self::auth), but create the shared auth client with
    /// `options` (session store, storage key, flow type).
    ///
    /// Call it before the first `auth()`: if the shared client already
    /// exists it is returned as is and `options` are ignored (with a
    /// warning). The `token_sink` option is overridden by the client's slot.
    /// Prefer [`ClientBuilderAuthExt::auth_options`] on the builder.
    fn auth_with_options(&self, options: AuthClientOptions) -> Result<AuthClient, AuthError>;
}

impl SupabaseClientAuthExt for SupabaseClient {
    fn auth(&self) -> Result<AuthClient, AuthError> {
        AuthClient::shared_for_client(self, None)
    }

    fn auth_with_options(&self, options: AuthClientOptions) -> Result<AuthClient, AuthError> {
        AuthClient::shared_for_client(self, Some(options))
    }
}

/// Extension trait adding auth options to [`ClientBuilder`].
///
/// ```rust,no_run
/// use supabase_client_auth::{AuthClientOptions, ClientBuilderAuthExt, FlowType, SupabaseClientAuthExt};
/// use supabase_client_core::SupabaseClient;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let client = SupabaseClient::builder("https://your-project.supabase.co", "anon-key")
///     .auth_options(AuthClientOptions::new().flow_type(FlowType::Pkce))
///     .build()?;
/// let auth = client.auth()?; // built with the PKCE flow
/// # Ok(()) }
/// ```
pub trait ClientBuilderAuthExt {
    /// Options (session store, storage key, flow type) the shared auth client
    /// of the built `SupabaseClient` is created with on the first
    /// `client.auth()`. The `token_sink` option is replaced by the client's
    /// own token slot.
    fn auth_options(self, options: AuthClientOptions) -> Self;
}

impl ClientBuilderAuthExt for ClientBuilder {
    fn auth_options(self, options: AuthClientOptions) -> Self {
        self.extension(client::PendingAuthOptions(options))
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))] // tokio / wiremock: native-only dev-dependencies
mod tests {
    use super::*;
    use supabase_client_core::config::SupabaseConfig;

    #[test]
    fn test_auth_extension_trait() {
        let config = SupabaseConfig::new("http://localhost:54321", "test-key");
        let client = SupabaseClient::new(config).unwrap();
        let auth = client.auth();
        assert!(auth.is_ok());
        let auth = auth.unwrap();
        assert_eq!(auth.base_url().path(), "/auth/v1");
    }

    #[tokio::test]
    async fn test_auth_session_is_shared_with_supabase_client() {
        let config = SupabaseConfig::new("http://localhost:54321", "anon-key");
        let client = SupabaseClient::new(config).unwrap();
        let auth = client.auth().unwrap();
        let session: Session = serde_json::from_value(serde_json::json!({
            "access_token": "user-jwt", "refresh_token": "rt", "expires_in": 3600,
            "token_type": "bearer", "user": {"id": "u1"}
        }))
        .unwrap();
        auth.set_session_unchecked(session).await;
        assert_eq!(client.bearer_token(), "user-jwt");
        auth.clear_session().await;
        assert_eq!(client.bearer_token(), "anon-key");
    }

    #[tokio::test]
    async fn auth_returns_one_shared_client_per_supabase_client() {
        let client =
            SupabaseClient::new(SupabaseConfig::new("http://localhost:54321", "k")).unwrap();
        let a = client.auth().unwrap();
        let b = client.clone().auth().unwrap();
        assert!(a.ptr_eq(&b));
        let session: Session = serde_json::from_value(serde_json::json!({
            "access_token": "user-jwt", "refresh_token": "rt", "expires_in": 3600,
            "token_type": "bearer", "user": {"id": "u1"}
        }))
        .unwrap();
        a.set_session_unchecked(session).await;
        // The other handle sees the same session state, not just the token slot.
        assert_eq!(b.get_session().await.unwrap().unwrap().refresh_token, "rt");

        // A different SupabaseClient gets its own auth client.
        let other =
            SupabaseClient::new(SupabaseConfig::new("http://localhost:54321", "k")).unwrap();
        let c = other.auth().unwrap();
        assert!(!a.ptr_eq(&c));
        assert!(c.get_session().await.unwrap().is_none());

        // The SupabaseClient owns the auth client: dropping every handle
        // keeps the session, since the client (or a clone) is still alive.
        drop((a, b));
        let d = client.auth().unwrap();
        assert_eq!(d.get_session().await.unwrap().unwrap().refresh_token, "rt");
        // A fresh SupabaseClient for the same project starts clean.
        let fresh =
            SupabaseClient::new(SupabaseConfig::new("http://localhost:54321", "k")).unwrap();
        assert!(fresh.auth().unwrap().get_session().await.unwrap().is_none());
    }

    #[test]
    fn builder_auth_options_configure_the_shared_client() {
        let client = SupabaseClient::builder("http://localhost:54321", "k")
            .auth_options(
                AuthClientOptions::new()
                    .storage_key("from-builder")
                    .flow_type(FlowType::Pkce),
            )
            .build()
            .unwrap();
        let a = client.auth().unwrap();
        assert_eq!(a.storage_key(), "from-builder");
        assert_eq!(a.flow_type(), FlowType::Pkce);
        assert!(client.clone().auth().unwrap().ptr_eq(&a));
    }

    #[test]
    fn shared_auth_client_uses_the_supabase_client_transport() {
        let client = SupabaseClient::builder("http://localhost:54321", "k")
            .header("x-app", "1")
            .timeout(std::time::Duration::from_secs(9))
            .build()
            .unwrap();
        let auth = client.auth().unwrap();
        let http = auth.http();
        assert_eq!(http.default_headers().get("x-app").unwrap(), "1");
        assert_eq!(http.default_headers().get("apikey").unwrap(), "k");
        assert_eq!(http.timeout(), Some(std::time::Duration::from_secs(9)));
        assert!(std::ptr::eq(http.inner(), http.inner()));
    }

    #[tokio::test]
    async fn auth_with_options_configures_the_shared_client() {
        let client =
            SupabaseClient::new(SupabaseConfig::new("http://localhost:54321", "k")).unwrap();
        let a = client
            .auth_with_options(
                AuthClientOptions::new()
                    .storage_key("custom-key")
                    .flow_type(FlowType::Pkce),
            )
            .unwrap();
        assert_eq!(a.storage_key(), "custom-key");
        assert_eq!(a.flow_type(), FlowType::Pkce);
        // Later calls (with or without options) return the configured client.
        let b = client.auth().unwrap();
        assert!(a.ptr_eq(&b));
        let c = client
            .auth_with_options(AuthClientOptions::new().storage_key("ignored"))
            .unwrap();
        assert!(a.ptr_eq(&c));
        assert_eq!(c.storage_key(), "custom-key");
        // And it still mirrors into the SupabaseClient's slot.
        let session: Session = serde_json::from_value(serde_json::json!({
            "access_token": "user-jwt", "refresh_token": "rt", "expires_in": 3600,
            "token_type": "bearer", "user": {"id": "u1"}
        }))
        .unwrap();
        c.set_session_unchecked(session).await;
        assert_eq!(client.bearer_token(), "user-jwt");
    }
}
