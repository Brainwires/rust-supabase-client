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

impl RealtimeError {
    /// A copy of this error for a second caller waiting on the same outcome
    /// (several subscribes waiting on one auto-connect). `RealtimeError` is
    /// not `Clone` because some sources are not: those keep their variant
    /// and message where the source can be rebuilt (a native WebSocket error
    /// becomes an I/O error with the same kind and text), and otherwise
    /// become [`RealtimeError::Internal`] with this error's message.
    pub(crate) fn duplicate(&self) -> Self {
        match self {
            Self::InvalidConfig(s) => Self::InvalidConfig(s.clone()),
            #[cfg(not(target_arch = "wasm32"))]
            Self::WebSocket(e) => {
                use tokio_tungstenite::tungstenite::Error as WsError;
                let io = match e {
                    WsError::Io(io) => std::io::Error::new(io.kind(), io.to_string()),
                    other => std::io::Error::other(other.to_string()),
                };
                Self::WebSocket(WsError::Io(io))
            }
            #[cfg(target_arch = "wasm32")]
            Self::WebSocket(s) => Self::WebSocket(s.clone()),
            Self::UrlParse(e) => Self::UrlParse(*e),
            Self::Serialization(_) | Self::Http(_) => Self::Internal(self.to_string()),
            Self::ChannelNotFound(s) => Self::ChannelNotFound(s.clone()),
            Self::ChannelAlreadyExists(s) => Self::ChannelAlreadyExists(s.clone()),
            Self::InvalidChannelState { expected, actual } => Self::InvalidChannelState {
                expected: *expected,
                actual: *actual,
            },
            Self::SubscribeTimeout(d) => Self::SubscribeTimeout(*d),
            Self::SendTimeout(d) => Self::SendTimeout(*d),
            Self::AckTimeout(d) => Self::AckTimeout(*d),
            Self::ConnectionClosed => Self::ConnectionClosed,
            Self::ServerError(s) => Self::ServerError(s.clone()),
            Self::Internal(s) => Self::Internal(s.clone()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_display() {
        let err = RealtimeError::InvalidConfig("test".into());
        assert_eq!(err.to_string(), "Invalid configuration: test");

        let err = RealtimeError::ChannelNotFound("my-chan".into());
        assert_eq!(err.to_string(), "Channel not found: my-chan");

        let err = RealtimeError::SubscribeTimeout(Duration::from_secs(10));
        assert_eq!(err.to_string(), "Subscribe timed out after 10s");

        let err = RealtimeError::InvalidChannelState {
            expected: ChannelState::Joined,
            actual: ChannelState::Closed,
        };
        assert!(err.to_string().contains("expected"));
    }

    #[test]
    fn duplicate_keeps_variant_and_message() {
        let errors = [
            RealtimeError::InvalidConfig("bad".into()),
            RealtimeError::ConnectionClosed,
            RealtimeError::ServerError("nope".into()),
            RealtimeError::Internal("refused".into()),
            RealtimeError::SendTimeout(Duration::from_secs(1)),
            RealtimeError::UrlParse(url::ParseError::EmptyHost),
        ];
        for e in errors {
            let copy = e.duplicate();
            assert_eq!(copy.to_string(), e.to_string());
            assert_eq!(std::mem::discriminant(&copy), std::mem::discriminant(&e));
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn duplicate_of_a_native_websocket_io_error_keeps_kind_and_text() {
        use tokio_tungstenite::tungstenite::Error as WsError;
        let e = RealtimeError::WebSocket(WsError::Io(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "refused",
        )));
        let copy = e.duplicate();
        assert_eq!(copy.to_string(), e.to_string());
        match copy {
            RealtimeError::WebSocket(WsError::Io(io)) => {
                assert_eq!(io.kind(), std::io::ErrorKind::ConnectionRefused)
            }
            other => panic!("{other:?}"),
        }
    }
}
