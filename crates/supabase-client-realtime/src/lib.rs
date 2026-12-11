//! Supabase Realtime WebSocket client.
//!
//! This crate implements the Phoenix Channels v1.0.0 protocol to provide
//! real-time subscriptions for Postgres changes, broadcast messages, and
//! presence tracking.
//!
//! # Usage
//!
//! ```ignore
//! use supabase_client_sdk::prelude::*;
//!
//! let realtime = client.realtime()?;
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
//! ```

// `RealtimeError::WebSocket` wraps tungstenite's (large) error by value;
// boxing it would change the public variant for little gain.
#![allow(clippy::result_large_err)]
#![cfg_attr(docsrs, feature(doc_cfg))]

pub mod callback;
pub mod channel;
pub mod client;
pub mod error;
pub(crate) mod presence;
pub(crate) mod protocol;
pub(crate) mod transport;
pub mod types;

// Re-exports for convenient access
pub use channel::{ChannelBuilder, RealtimeChannel};
pub use client::RealtimeClient;
pub use error::RealtimeError;
pub use types::{
    BroadcastConfig, ChannelState, ColumnInfo, JoinConfig, JoinPayload, PostgresChangePayload,
    PostgresChangesEvent, PostgresChangesFilter, PresenceConfig, PresenceDiff, PresenceEntry,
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
    fn realtime(&self) -> Result<RealtimeClient, RealtimeError> {
        Ok(RealtimeClient::new(self.supabase_url(), self.api_key())?
            .with_session_token(self.access_token_handle()))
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
