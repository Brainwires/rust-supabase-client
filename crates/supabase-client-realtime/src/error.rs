use std::time::Duration;

use crate::types::ChannelState;

/// Errors returned by the Realtime client and channels.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RealtimeError {
    /// The client or channel configuration is invalid.
    #[error("Invalid configuration: {0}")]
    InvalidConfig(String),

    /// WebSocket transport error.
    #[cfg(not(target_arch = "wasm32"))]
    #[error("WebSocket error: {0}")]
    WebSocket(#[from] tokio_tungstenite::tungstenite::Error),

    /// WebSocket transport error.
    #[cfg(target_arch = "wasm32")]
    #[error("WebSocket error: {0}")]
    WebSocket(String),

    /// The Realtime URL could not be parsed.
    #[error("URL parse error: {0}")]
    UrlParse(#[from] url::ParseError),

    /// A message could not be serialized or deserialized as JSON.
    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    /// No channel exists with the given topic.
    #[error("Channel not found: {0}")]
    ChannelNotFound(String),

    /// A channel with the given topic already exists.
    #[error("Channel already exists: {0}")]
    ChannelAlreadyExists(String),

    /// The channel was not in the state the operation requires.
    #[error("Invalid channel state: expected {expected:?}, actual {actual:?}")]
    InvalidChannelState {
        /// State the operation required.
        expected: ChannelState,
        /// State the channel was actually in.
        actual: ChannelState,
    },

    /// A `phx_join` was not answered within the channel timeout. Not
    /// returned by `subscribe()` (a timed-out join is reported as
    /// `SubscriptionStatus::TimedOut` and retried with backoff); kept for
    /// callers that match on it.
    #[error("Subscribe timed out after {0:?}")]
    SubscribeTimeout(Duration),

    /// Writing a message to the WebSocket (or the HTTP broadcast fallback)
    /// took longer than `RealtimeConfig::send_timeout`.
    #[error("Send timed out after {0:?}")]
    SendTimeout(Duration),

    /// A broadcast sent with `broadcast_ack(true)` was not acknowledged by
    /// the server within the channel's timeout.
    #[error("Broadcast not acknowledged within {0:?}")]
    AckTimeout(Duration),

    /// The HTTP broadcast fallback failed at the transport level.
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),

    /// The WebSocket connection was closed.
    #[error("Connection closed")]
    ConnectionClosed,

    /// The server replied with an error.
    #[error("Server error: {0}")]
    ServerError(String),

    /// An unexpected internal failure.
    #[error("Internal error: {0}")]
    Internal(String),
}
