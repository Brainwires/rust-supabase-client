//! Native WebSocket transport using tokio-tungstenite.

#[cfg(feature = "rustls")]
use std::sync::Arc;

use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http;
use tokio_tungstenite::tungstenite::Message;

use crate::error::RealtimeError;
use crate::types::RealtimeConfig;

pub(crate) type WsSink = SplitSink<
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
    Message,
>;

pub(crate) type WsRead = SplitStream<
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
>;

/// Connect to a WebSocket URL and return split (sink, stream).
pub(crate) async fn connect_ws(
    config: &RealtimeConfig,
    ws_url: &str,
) -> Result<(WsSink, WsRead), RealtimeError> {
    let uri: http::Uri = ws_url
        .parse()
        .map_err(|e| RealtimeError::InvalidConfig(format!("Invalid WS URL: {}", e)))?;

    let mut request = uri
        .into_client_request()
        .map_err(|e| RealtimeError::InvalidConfig(format!("Failed to build WS request: {}", e)))?;

    for (key, value) in &config.headers {
        let name = http::header::HeaderName::from_bytes(key.as_bytes())
            .map_err(|e| RealtimeError::InvalidConfig(format!("Invalid header name: {}", e)))?;
        if is_reserved_ws_header(name.as_str()) {
            return Err(RealtimeError::InvalidConfig(format!(
                "Cannot override reserved WebSocket handshake header {:?}",
                name.as_str()
            )));
        }
        let mut val = http::header::HeaderValue::from_str(value.as_str())
            .map_err(|e| RealtimeError::InvalidConfig(format!("Invalid header value: {}", e)))?;
        val.set_sensitive(true);
        request.headers_mut().insert(name, val);
    }

    #[cfg(any(feature = "rustls", feature = "native-tls"))]
    let connect =
        tokio_tungstenite::connect_async_tls_with_config(request, None, false, tls_connector()?);
    // No TLS feature: plain ws:// only (wss:// fails with "TLS support not
    // compiled in").
    #[cfg(not(any(feature = "rustls", feature = "native-tls")))]
    let connect = tokio_tungstenite::connect_async(request);
    let (ws_stream, _) = tokio::time::timeout(config.connect_timeout, connect)
        .await
        .map_err(|_| {
            RealtimeError::WebSocket(tokio_tungstenite::tungstenite::Error::Io(
                std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!(
                        "WebSocket connection timed out after {:?}",
                        config.connect_timeout
                    ),
                ),
            ))
        })??;
    let (write, read) = ws_stream.split();
    Ok((write, read))
}

/// TLS connector for `wss://` URLs.
///
/// With the `rustls` feature, an explicit rustls config (see
/// [`rustls_client_config`]); it takes precedence when both TLS features are
/// enabled. With only `native-tls`, `None` lets tokio-tungstenite use
/// native-tls.
#[cfg(feature = "rustls")]
fn tls_connector() -> Result<Option<tokio_tungstenite::Connector>, RealtimeError> {
    Ok(Some(tokio_tungstenite::Connector::Rustls(
        cached_rustls_client_config()?,
    )))
}

#[cfg(feature = "rustls")]
fn cached_rustls_client_config() -> Result<Arc<rustls::ClientConfig>, RealtimeError> {
    static CONFIG: std::sync::OnceLock<Arc<rustls::ClientConfig>> = std::sync::OnceLock::new();
    if let Some(cfg) = CONFIG.get() {
        return Ok(Arc::clone(cfg));
    }
    let built = Arc::new(rustls_client_config()?);
    let _ = CONFIG.set(Arc::clone(&built));
    Ok(CONFIG.get().cloned().unwrap_or(built))
}

fn is_reserved_ws_header(name: &str) -> bool {
    matches!(
        name,
        "host"
            | "upgrade"
            | "connection"
            | "sec-websocket-key"
            | "sec-websocket-version"
            | "sec-websocket-extensions"
    )
}

#[cfg(all(feature = "native-tls", not(feature = "rustls")))]
fn tls_connector() -> Result<Option<tokio_tungstenite::Connector>, RealtimeError> {
    Ok(None)
}

/// Build the rustls client config for `wss://` connections with an explicit
/// crypto provider.
///
/// `ClientConfig::builder()` (what tokio-tungstenite uses by default) panics
/// with "Could not automatically determine the process-level CryptoProvider"
/// when the application links more than one rustls backend (e.g. another
/// dependency enables rustls' `ring` feature next to our aws-lc-rs). Use the
/// process default provider when the application installed one, otherwise
/// aws-lc-rs, the provider reqwest's `rustls` feature uses.
///
/// Certificates are checked by the OS verifier (rustls-platform-verifier),
/// the same one reqwest uses, so HTTP and WebSocket connections trust the
/// same certificate store.
#[cfg(feature = "rustls")]
fn rustls_client_config() -> Result<rustls::ClientConfig, RealtimeError> {
    use rustls_platform_verifier::BuilderVerifierExt;

    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
    let tls_err =
        |e: rustls::Error| RealtimeError::InvalidConfig(format!("TLS configuration error: {}", e));
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(tls_err)?
        .with_platform_verifier()
        .map_err(tls_err)?
        .with_no_client_auth();
    Ok(config)
}

/// Send a text message over the WebSocket sink.
pub(crate) async fn send_text(sink: &mut WsSink, text: String) -> Result<(), RealtimeError> {
    sink.send(Message::Text(text.into())).await?;
    Ok(())
}

/// Send a close frame over the WebSocket sink.
pub(crate) async fn send_close(sink: &mut WsSink) -> Result<(), RealtimeError> {
    let _ = sink.send(Message::Close(None)).await;
    Ok(())
}

/// Receive the next message from the WebSocket stream.
///
/// Returns `None` when the stream ends.
/// Ping, pong and raw frames are skipped: they are not end of stream, and
/// tungstenite answers pings itself while the stream is read.
pub(crate) async fn recv_message(read: &mut WsRead) -> Option<Result<WsMessage, RealtimeError>> {
    loop {
        return match read.next().await? {
            Ok(Message::Text(text)) => Some(Ok(WsMessage::Text(text.to_string()))),
            Ok(Message::Binary(data)) => Some(Ok(WsMessage::Binary(data.to_vec()))),
            Ok(Message::Close(_)) => Some(Ok(WsMessage::Close)),
            Ok(Message::Ping(_)) | Ok(Message::Pong(_)) | Ok(Message::Frame(_)) => continue,
            Err(e) => Some(Err(RealtimeError::WebSocket(e))),
        };
    }
}

/// Platform-neutral WebSocket message type.
pub(crate) enum WsMessage {
    Text(String),
    Binary(Vec<u8>),
    Close,
}

#[cfg(test)]
mod connect_tests {
    use std::collections::HashMap;
    use std::time::{Duration, Instant};

    use tokio::net::TcpListener;

    use super::*;

    /// A listener that is bound but never accepts: the kernel completes the
    /// TCP handshake, nobody answers the WebSocket upgrade.
    async fn black_hole() -> (TcpListener, String) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let url = format!("ws://127.0.0.1:{port}/realtime/v1/websocket?apikey=k&vsn=2.0.0");
        (l, url)
    }

    #[tokio::test]
    async fn connect_times_out_against_a_black_hole() {
        let (_l, url) = black_hole().await;
        let config = RealtimeConfig::new("http://unused", "k")
            .with_connect_timeout(Duration::from_millis(200));
        let started = Instant::now();
        let result = connect_ws(&config, &url).await;
        let elapsed = started.elapsed();
        match result {
            Err(RealtimeError::WebSocket(tokio_tungstenite::tungstenite::Error::Io(e))) => {
                assert_eq!(e.kind(), std::io::ErrorKind::TimedOut, "{e}");
                assert!(e.to_string().contains("200ms"), "{e}");
            }
            Err(other) => panic!("expected a timeout, got {other:?}"),
            Ok(_) => panic!("handshake with a black hole succeeded"),
        }
        assert!(elapsed >= Duration::from_millis(200), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(3), "{elapsed:?}");
    }

    /// An invalid custom header fails with `InvalidConfig` before any
    /// connection is attempted (the listener sees nothing, and the 10s
    /// connect timeout is not waited for).
    async fn assert_rejected_before_connect(name: &str, value: &str, expected: &str) {
        let (l, url) = black_hole().await;
        let mut headers = HashMap::new();
        headers.insert(name.to_string(), value.to_string());
        let config = RealtimeConfig::new("http://unused", "k").with_headers(headers);
        let started = Instant::now();
        match connect_ws(&config, &url).await {
            Err(RealtimeError::InvalidConfig(msg)) => {
                assert!(msg.contains(expected), "{msg}")
            }
            Err(other) => panic!("expected InvalidConfig, got {other:?}"),
            Ok(_) => panic!("connected with an invalid header"),
        }
        assert!(started.elapsed() < Duration::from_secs(2));
        let dialed = tokio::time::timeout(Duration::from_millis(50), l.accept()).await;
        assert!(dialed.is_err(), "a connection was attempted");
    }

    #[tokio::test]
    async fn invalid_header_name_fails_before_connect() {
        assert_rejected_before_connect("bad header", "v", "Invalid header name").await;
    }

    #[tokio::test]
    async fn invalid_header_value_fails_before_connect() {
        assert_rejected_before_connect("x-ok", "line\nbreak", "Invalid header value").await;
    }

    #[tokio::test]
    async fn invalid_url_fails_before_connect() {
        let config = RealtimeConfig::new("http://unused", "k");
        assert!(matches!(
            connect_ws(&config, "not a url").await,
            Err(RealtimeError::InvalidConfig(_))
        ));
    }
}

#[cfg(all(test, feature = "rustls"))]
mod tests {
    use super::*;

    #[test]
    fn tls_config_builds_with_several_crypto_providers_compiled_in() {
        // Tests compile rustls with both ring and aws-lc-rs (see the
        // dev-dependencies) and install no process default, the setup in
        // which `ClientConfig::builder()` panics.
        assert!(rustls::crypto::CryptoProvider::get_default().is_none());
        let config = rustls_client_config().unwrap();
        // Falls back to aws-lc-rs, not ring (their key-exchange groups
        // differ: aws-lc-rs offers the post-quantum X25519MLKEM768 hybrid).
        let kx_names = |p: &rustls::crypto::CryptoProvider| -> Vec<_> {
            p.kx_groups.iter().map(|g| g.name()).collect()
        };
        let aws_lc = rustls::crypto::aws_lc_rs::default_provider();
        let ring = rustls::crypto::ring::default_provider();
        assert_ne!(kx_names(&aws_lc), kx_names(&ring));
        assert_eq!(kx_names(config.crypto_provider()), kx_names(&aws_lc));
    }

    #[test]
    #[should_panic(expected = "CryptoProvider")]
    fn default_builder_panics_in_the_same_setup() {
        // Documents the failure mode the explicit provider avoids.
        let _ = rustls::ClientConfig::builder();
    }
}
