//! Supabase Auth (GoTrue) HTTP client.
//!
//! This crate provides an HTTP client for the Supabase GoTrue auth API.
//! It communicates with GoTrue REST endpoints at `/auth/v1/...`.
//!
//! # Usage
//!
//! ```ignore
//! use supabase_client_sdk::prelude::*;
//!
//! let client = SupabaseClient::new(config).await?;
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
//! # Verified claims
//!
//! `get_claims()` returns the claims of an access token after checking it:
//! locally against the project's JWKS when the token is signed with an
//! asymmetric key (`jwt-verify` feature, on by default), otherwise through
//! GoTrue. `decode_claims_unverified()` only decodes.

#![cfg_attr(docsrs, feature(doc_cfg))]

pub mod admin;
pub mod client;
pub mod error;
pub mod jwt;
pub mod params;
pub mod store;
pub mod types;

// Re-exports for convenient access
pub use admin::AdminClient;
pub use client::{AuthClient, AuthClientOptions};
pub use error::{AuthError, AuthErrorCode, GoTrueErrorResponse};
pub use jwt::{JwtHeader, VerifiedClaims, JWT_LEEWAY_SECS};
pub use params::*;
#[cfg(all(feature = "file-store", not(target_arch = "wasm32")))]
#[cfg_attr(docsrs, doc(cfg(feature = "file-store")))]
pub use store::FileStore;
pub use store::{MaybeSendSync, MemoryStore, SessionStore, StoreFuture};
pub use types::*;

use supabase_client_core::SupabaseClient;

/// Extension trait to create an [`AuthClient`] from a [`SupabaseClient`].
///
/// # Example
/// ```ignore
/// use supabase_client_sdk::prelude::*;
/// use supabase_client_auth::SupabaseClientAuthExt;
///
/// let client = SupabaseClient::new(config).await?;
/// let auth = client.auth()?;
/// let session = auth.sign_in_with_password_email("user@example.com", "pass").await?;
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
    /// *same* auth client while one is alive, so there is a single session,
    /// refresh lock and auto-refresh loop behind the slot. Once the last
    /// handle is dropped the next call creates a fresh one.
    ///
    /// Requires `supabase_url` and `supabase_key` to be set in the config.
    fn auth(&self) -> Result<AuthClient, AuthError>;

    /// Like [`auth`](Self::auth), but create the shared auth client with
    /// `options` (session store, storage key, flow type).
    ///
    /// Call it before the first `auth()`: if the shared client already
    /// exists it is returned as is and `options` are ignored (with a
    /// warning). The `token_sink` option is overridden by the client's slot.
    fn auth_with_options(&self, options: AuthClientOptions) -> Result<AuthClient, AuthError>;
}

impl SupabaseClientAuthExt for SupabaseClient {
    fn auth(&self) -> Result<AuthClient, AuthError> {
        AuthClient::shared_for_slot(
            self.supabase_url(),
            self.api_key(),
            self.access_token_handle(),
            None,
        )
    }

    fn auth_with_options(&self, options: AuthClientOptions) -> Result<AuthClient, AuthError> {
        AuthClient::shared_for_slot(
            self.supabase_url(),
            self.api_key(),
            self.access_token_handle(),
            Some(options),
        )
    }
}

#[cfg(test)]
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

        // Once every handle is gone the next call starts fresh.
        drop((a, b));
        let d = client.auth().unwrap();
        assert!(d.get_session().await.unwrap().is_none());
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
