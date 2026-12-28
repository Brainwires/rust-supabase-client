//! Supabase Realtime WebSocket client.
//!
//! This crate implements the Realtime protocol 2.0.0 (Phoenix Channels V2
//! with Realtime's binary broadcast frames) to provide
//! real-time subscriptions for Postgres changes, broadcast messages, and
//! presence tracking.
//!
//! # Usage
//!
//! ```no_run
//! use supabase_client_core::{SupabaseClient, SupabaseConfig};
//! use supabase_client_realtime::{
//!     PostgresChangesEvent, PostgresChangesFilter, SupabaseClientRealtimeExt,
//! };
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let config = SupabaseConfig::new("https://your-project.supabase.co", "your-anon-key");
//! let client = SupabaseClient::new(config)?;
//! let realtime = client.realtime()?;
//! // Optional since 0.6.0: `RealtimeConfig::auto_connect` is on by default,
//! // so `subscribe` connects on demand. Connect explicitly to fail fast, or
//! // when auto-connect is turned off with `with_auto_connect(false)`.
//! realtime.connect().await?;
//!
//! let channel = realtime.channel("db-changes")
//!     .on_postgres_changes(
//!         PostgresChangesEvent::Insert,
//!         PostgresChangesFilter::new("public", "messages"),
//!         |payload| println!("New row: {:?}", payload.record),
//!     )
//!     .subscribe(|status, _err| println!("Status: {}", status))
//!     .await?;
//! # Ok(()) }
//! ```

// `RealtimeError::WebSocket` wraps tungstenite's (large) error by value;
// boxing it would change the public variant for little gain.
#![allow(clippy::result_large_err)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![warn(missing_docs)]

/// Callback type aliases for channel event handlers.
pub mod callback;
/// Channel builder and the subscribed channel handle.
pub mod channel;
/// The Realtime WebSocket client, its configuration and connection handling.
pub mod client;
/// Error type returned by Realtime operations.
pub mod error;
// The I/O driver task that runs the machine (see docs/design/realtime-sans-io-plan.md).
pub(crate) mod driver;
// Sans-IO protocol state machine (see docs/design/realtime-sans-io-plan.md).
pub(crate) mod machine;
pub(crate) mod presence;
pub(crate) mod protocol;
pub(crate) mod transport;
/// Protocol, configuration and payload types.
pub mod types;

// Re-exports for convenient access
pub use channel::{ChannelBuilder, RealtimeChannel};
pub use client::RealtimeClient;
pub use error::RealtimeError;
pub use types::{
    BroadcastPersist, BroadcastReplayConfig, BroadcastSendOptions, ChannelState, ColumnInfo,
    PostgresChangePayload, PostgresChangesEvent, PostgresChangesFilter, PostgresRowFilter,
    PresenceMeta, PresenceState, RealtimeConfig, ReconnectConfig, SubscriptionStatus,
};

use supabase_client_core::SupabaseClient;

/// Extension trait to create a [`RealtimeClient`] from a [`SupabaseClient`].
pub trait SupabaseClientRealtimeExt {
    /// Create a [`RealtimeClient`] from the client's configuration.
    ///
    /// Requires `supabase_url` and `supabase_key` to be set in the config.
    /// The realtime client follows the client's access token
    /// ([`SupabaseClient::access_token_handle`]): channels join with the
    /// signed-in user's JWT, and refreshed tokens are pushed on the next
    /// heartbeat.
    fn realtime(&self) -> Result<RealtimeClient, RealtimeError>;
}

impl SupabaseClientRealtimeExt for SupabaseClient {
    /// The WebSocket handshake carries the client's global headers and uses
    /// its connect timeout; the HTTP broadcast fallback goes through the
    /// client's transport.
    fn realtime(&self) -> Result<RealtimeClient, RealtimeError> {
        let mut config = RealtimeConfig::new(self.supabase_url(), self.api_key());
        for (name, value) in self.global_headers() {
            if let Ok(value) = value.to_str() {
                config.headers.insert(name.to_string(), value.to_string());
            }
        }
        if let Some(t) = self.connect_timeout() {
            config = config.with_connect_timeout(t);
        }
        if let Some(t) = self.timeout() {
            config = config.with_send_timeout(t);
        }
        if let Some(provider) = self.access_token_provider() {
            config = config.with_access_token_provider(provider.clone());
            Ok(RealtimeClient::with_config(config)?.with_http_client(self.http().clone()))
        } else {
            Ok(RealtimeClient::with_config(config)?
                .with_http_client(self.http().clone())
                .with_session_token(self.access_token_handle()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use supabase_client_core::config::SupabaseConfig;

    #[test]
    fn test_realtime_extension_trait() {
        let config = SupabaseConfig::new("http://localhost:54321", "test-key");
        let client = SupabaseClient::new(config).unwrap();
        let realtime = client.realtime();
        assert!(realtime.is_ok());
        let realtime = realtime.unwrap();
        assert!(!realtime.is_connected());
    }
}
