use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};

use serde_json::{json, Value};
use supabase_client_core::platform::{self, SpawnHandle};
use supabase_client_core::AccessToken;
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, warn};

use crate::channel::{
    ChannelBuilder, ChannelShared, RealtimeChannel, DEFAULT_POSTGRES_CHANGES_WAIT_TIMEOUT,
};
use crate::driver::{Done, Driver, Request, SubscribeExtras};
use crate::error::RealtimeError;
use crate::machine::{ChannelId, Command, OpId};
use crate::types::{BroadcastConfig, BroadcastPersist, BroadcastSendOptions, RealtimeConfig};

// ── ClientSender ──────────────────────────────────────────────────────────────

/// Handle passed to channels for sending messages through the client's WebSocket.
///
/// Holds a weak reference: the client owns its channels, so a strong
/// reference back from each channel would form an `Arc` cycle and leak both.
/// Once every `RealtimeClient` handle is dropped, sends fail with
/// [`RealtimeError::ConnectionClosed`].
#[derive(Clone)]
pub struct ClientSender {
    inner: Weak<Shared>,
}

impl ClientSender {
    pub(crate) fn new(inner: Weak<Shared>) -> Self {
        Self { inner }
    }

    pub(crate) fn upgrade(&self) -> Result<Arc<Shared>, RealtimeError> {
        self.inner.upgrade().ok_or(RealtimeError::ConnectionClosed)
    }
}

// ── Shared client state ───────────────────────────────────────────────────────

/// What every `RealtimeClient` handle (and, weakly, every channel handle)
/// shares: the command channel to the driver, the snapshot behind the sync
/// getters, and what the HTTP broadcast path needs. The protocol state
/// itself lives in the driver's machine.
pub(crate) struct Shared {
    pub(crate) config: RealtimeConfig,
    cmd_tx: mpsc::UnboundedSender<Request>,
    /// The command receiver, until the driver task takes it: the driver is
    /// not started before the first request, so `RealtimeClient::new` is
    /// synchronous and needs no runtime.
    cmd_rx: Mutex<Option<mpsc::UnboundedReceiver<Request>>>,
    /// The driver task. Dropping the handle with the client aborts the task
    /// on wasm; natively the task ends by itself once the command channel
    /// closes, after sending the close frame.
    driver: Mutex<Option<SpawnHandle>>,
    next_op: AtomicU64,
    /// Whether the WebSocket is up (`SnapshotDelta::Connected`).
    connected: AtomicBool,
    /// Registered channels, in registration order.
    channels: RwLock<Vec<Arc<ChannelShared>>>,
    /// User access token set with `set_auth` (mirrors the machine's; read
    /// synchronously by `channel()` and the HTTP broadcast path).
    access_token: RwLock<Option<String>>,
    /// Shared session slot followed by clients created with
    /// `SupabaseClient::realtime()` (see `RealtimeClient::with_session_token`).
    session_token: RwLock<Option<AccessToken>>,
    /// Client for the HTTP broadcast fallback: the `SupabaseClient`'s
    /// transport when created through it, else built on first use.
    http: OnceLock<supabase_client_core::HttpClient>,
    /// Monotonic generation counter for latest-call-wins ordering of
    /// overlapping `access_token_provider` invocations.
    provider_gen: AtomicU64,
}

impl Shared {
    fn new(config: RealtimeConfig) -> Self {
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        Self {
            config,
            cmd_tx,
            cmd_rx: Mutex::new(Some(cmd_rx)),
            driver: Mutex::new(None),
            next_op: AtomicU64::new(1),
            connected: AtomicBool::new(false),
            channels: RwLock::new(Vec::new()),
            access_token: RwLock::new(None),
            session_token: RwLock::new(None),
            http: OnceLock::new(),
            provider_gen: AtomicU64::new(0),
        }
    }

    pub(crate) fn is_driver_started(&self) -> bool {
        self.cmd_rx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_none()
    }

    pub(crate) fn is_connected(&self) -> bool {
        self.connected.load(Ordering::SeqCst)
    }

    /// A fresh operation id.
    pub(crate) fn next_op(&self) -> OpId {
        OpId(self.next_op.fetch_add(1, Ordering::Relaxed))
    }

    /// Start the driver task if it is not running yet. Called from async
    /// context only (the spawn needs a runtime).
    fn ensure_driver(self: &Arc<Self>) {
        let cmd_rx = self.cmd_rx.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(cmd_rx) = cmd_rx {
            let driver = Driver::new(Arc::downgrade(self), self.config.clone(), cmd_rx);
            *self.driver.lock().unwrap_or_else(|e| e.into_inner()) =
                Some(platform::spawn(driver.run()));
        }
    }

    /// Send a command to the driver and wait for its outcome. Fails with
    /// `ConnectionClosed` when the driver is gone.
    pub(crate) async fn request(
        self: &Arc<Self>,
        cmd: Command,
        subscribe: Option<SubscribeExtras>,
    ) -> Result<Done, RealtimeError> {
        self.ensure_driver();
        let (done, rx) = oneshot::channel();
        self.cmd_tx
            .send(Request {
                cmd,
                subscribe,
                done,
            })
            .map_err(|_| RealtimeError::ConnectionClosed)?;
        rx.await.unwrap_or(Err(RealtimeError::ConnectionClosed))
    }

    /// The followed session slot, if any (read by the driver before every
    /// machine input).
    pub(crate) fn session_slot(&self) -> Option<AccessToken> {
        self.session_token
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// The user JWT to use: the one set with `set_auth`, otherwise the one in
    /// the followed session slot.
    fn current_access_token(&self) -> Option<String> {
        self.access_token
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .or_else(|| self.session_slot().and_then(|slot| slot.get()))
    }

    pub(crate) fn set_connected(&self, connected: bool) {
        self.connected.store(connected, Ordering::SeqCst);
    }

    pub(crate) fn register_channel(&self, channel: Arc<ChannelShared>) {
        self.channels
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .push(channel);
    }

    pub(crate) fn unregister_channel(&self, id: ChannelId) {
        self.channels
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|c| c.id() != id);
    }

    fn http_client(&self) -> Result<supabase_client_core::HttpClient, RealtimeError> {
        if let Some(client) = self.http.get() {
            return Ok(client.clone());
        }
        let client = supabase_client_core::HttpClient::standalone(Default::default())?;
        Ok(self.http.get_or_init(|| client).clone())
    }

    /// Invoke the configured `access_token_provider` (if any), bounded by
    /// `config.send_timeout`, applying latest-call-wins ordering.
    ///
    /// - `Ok(Some(jwt))` stores `jwt` and (when `notify_driver` is true) pushes
    ///   it to joined channels.
    /// - `Ok(None)` clears the stored token and (when `notify_driver` is true
    ///   and a token was previously stored) pushes the API key to joined
    ///   channels.
    /// - Errors and timeouts leave the stored token unchanged.
    pub(crate) async fn refresh_access_token_from_provider(self: &Arc<Self>) {
        self.refresh_access_token_inner(true).await;
    }

    async fn refresh_access_token_inner(self: &Arc<Self>, notify_driver: bool) {
        let Some(provider) = self.config.access_token_provider.clone() else {
            return;
        };
        let generation = self.provider_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let timeout_dur = self.config.send_timeout;
        let outcome = platform::timeout(timeout_dur, provider.get_token()).await;
        if self.provider_gen.load(Ordering::SeqCst) != generation {
            debug!(
                generation,
                "Discarding stale access_token_provider result (newer call started)"
            );
            return;
        }
        match outcome {
            Ok(Ok(token)) => {
                *self.access_token.write().unwrap_or_else(|e| e.into_inner()) = token.clone();
                if notify_driver {
                    let op = self.next_op();
                    let _ = self
                        .request(Command::ApplyProviderToken { op, token }, None)
                        .await;
                }
            }
            Ok(Err(err)) => {
                warn!(
                    error = %err,
                    "Realtime access_token_provider returned error; keeping stored token"
                );
            }
            Err(_) => {
                warn!(
                    timeout_ms = timeout_dur.as_millis(),
                    "Realtime access_token_provider timed out; keeping stored token"
                );
            }
        }
    }

    /// Broadcast through the REST endpoint (`POST /realtime/v1/api/broadcast`):
    /// the fallback for a channel that is not joined (realtime-js does the
    /// same), [`RealtimeChannel::http_send`] and [`RealtimeClient::broadcast`].
    /// Bounded by `config.send_timeout`, like a WebSocket write.
    pub(crate) async fn send_broadcast_http(
        self: &Arc<Self>,
        sub_topic: &str,
        event: &str,
        payload: Value,
        is_private: bool,
    ) -> Result<(), RealtimeError> {
        self.send_broadcast_http_with_options(
            sub_topic,
            event,
            payload,
            is_private,
            BroadcastSendOptions::default(),
        )
        .await
    }

    /// Broadcast over HTTP with optional per-message persistence.
    pub(crate) async fn send_broadcast_http_with_options(
        self: &Arc<Self>,
        sub_topic: &str,
        event: &str,
        payload: Value,
        is_private: bool,
        options: BroadcastSendOptions,
    ) -> Result<(), RealtimeError> {
        if options.persist.is_some() && !is_private {
            return Err(RealtimeError::InvalidConfig(
                "broadcast persist can only be used on private channels".to_string(),
            ));
        }

        if self.config.access_token_provider.is_some() {
            self.refresh_access_token_inner(self.is_driver_started())
                .await;
        }

        let timeout_dur = self.config.send_timeout;
        let api_key = self.config.api_key.clone();
        let bearer_token = if self.config.access_token_provider.is_some() {
            // Per access_token_callback.md: when no token is stored, REST
            // broadcasts carry only `apikey` and no `Authorization` header.
            self.current_access_token()
        } else {
            Some(
                self.current_access_token()
                    .unwrap_or_else(|| api_key.clone()),
            )
        };

        let (url, body) = match options.persist {
            Some(persist) => {
                let url = build_persisted_broadcast_http_url(
                    &self.config.url,
                    sub_topic,
                    event,
                    persist,
                )?;
                (url, payload)
            }
            None => {
                let url = build_broadcast_http_url(&self.config.url)?;
                let body = json!({
                    "messages": [{
                        "topic": sub_topic,
                        "event": event,
                        "payload": payload,
                        "private": is_private,
                    }]
                });
                (url, body)
            }
        };

        let mut req = self.http_client()?.post(url).header("apikey", api_key);
        if let Some(token) = bearer_token {
            req = req.header("Authorization", format!("Bearer {token}"));
        }
        let request = req.json(&body).send();

        debug!(
            topic = sub_topic,
            event,
            persist = ?options.persist,
            "Sending broadcast over HTTP"
        );
        let response = platform::timeout(timeout_dur, request)
            .await
            .map_err(|_| RealtimeError::SendTimeout(timeout_dur))??;
        let status = response.status();
        if status.is_success() {
            Ok(())
        } else {
            let text = response.text().await.unwrap_or_default();
            if let Ok(json_body) = serde_json::from_str::<Value>(&text) {
                if let Some(msg) = json_body.get("message").and_then(|v| v.as_str()) {
                    if !msg.is_empty() {
                        return Err(RealtimeError::ServerError(msg.to_string()));
                    }
                }
            }
            Err(RealtimeError::ServerError(format!(
                "broadcast rejected with HTTP {status}"
            )))
        }
    }
}

// ── RealtimeClient ────────────────────────────────────────────────────────────

/// Client for Supabase Realtime WebSocket connections.
///
/// Wraps `Arc<Inner>`: cheaply cloneable, and `Send + Sync`. The WebSocket
/// and the protocol state live in a driver task that every handle talks to;
/// the task starts with the first operation.
///
/// Dropping the last handle stops the driver and closes the socket; channel
/// handles do not keep the client alive.
#[derive(Clone)]
pub struct RealtimeClient {
    inner: Arc<Shared>,
}

impl std::fmt::Debug for RealtimeClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealtimeClient")
            .field("config", &self.inner.config)
            .field("connected", &self.is_connected())
            .finish_non_exhaustive()
    }
}

impl RealtimeClient {
    /// Create a new RealtimeClient from a Supabase URL and API key.
    pub fn new(url: impl Into<String>, api_key: impl Into<String>) -> Result<Self, RealtimeError> {
        let config = RealtimeConfig::new(url, api_key);
        Self::with_config(config)
    }

    /// Create a new RealtimeClient with full configuration.
    pub fn with_config(config: RealtimeConfig) -> Result<Self, RealtimeError> {
        if config.url.is_empty() {
            return Err(RealtimeError::InvalidConfig(
                "URL must not be empty".to_string(),
            ));
        }
        if config.api_key.trim().is_empty() {
            return Err(RealtimeError::InvalidConfig(
                "API key must not be empty".to_string(),
            ));
        }
        supabase_client_core::keys::warn_if_privileged_on_wasm(&config.api_key, "realtime");
        Ok(Self {
            inner: Arc::new(Shared::new(config)),
        })
    }

    /// Send the HTTP broadcast fallback through `http`, the configured
    /// transport of a `SupabaseClient` (connection pool, global headers,
    /// timeout). `client.realtime()` sets this up. Has no effect once a
    /// transport is in use.
    pub fn with_http_client(self, http: supabase_client_core::HttpClient) -> Self {
        let _ = self.inner.http.set(http);
        self
    }

    /// Follow a shared session token (see `SupabaseClient::access_token_handle`).
    ///
    /// New channels and rejoins use the JWT in the slot (unless
    /// [`set_auth`](Self::set_auth) overrides it), and while connected the
    /// client checks the slot on every heartbeat and pushes a changed token
    /// (refresh, sign-in, or the API key after sign-out) to joined channels,
    /// like supabase-js does. `client.realtime()` sets this up.
    pub fn with_session_token(self, token: AccessToken) -> Self {
        *self
            .inner
            .session_token
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(token);
        self
    }

    /// Connect to the Supabase Realtime server via WebSocket.
    ///
    /// Establishes the WebSocket connection; the client's background task
    /// then keeps it alive (heartbeats) and reconnects with backoff if it
    /// drops. Channels that are still
    /// registered (for example after `disconnect()`) are rejoined.
    ///
    /// Calling `connect()` is optional by default: `subscribe()` opens the
    /// connection itself (see
    /// [`RealtimeConfig::with_auto_connect`](crate::types::RealtimeConfig::with_auto_connect)).
    ///
    /// Calling `connect()` while another `connect()`, or a connection
    /// opened by `subscribe()`, is in progress waits for that connection
    /// and returns its outcome (since 0.6.0): `Ok(())` once it is open, the
    /// connect error if it fails, or [`RealtimeError::ConnectionClosed`] if
    /// `disconnect()` abandons it. Calling it while already connected, or
    /// while the client is reconnecting on its own (between attempts or
    /// during one), is a no-op that returns `Ok(())` at once.
    pub async fn connect(&self) -> Result<(), RealtimeError> {
        self.inner.refresh_access_token_from_provider().await;
        let op = self.inner.next_op();
        self.inner
            .request(Command::Connect { op }, None)
            .await
            .map(drop)
    }

    /// Disconnect from the Realtime server.
    ///
    /// Registered channels are marked `Closed` and their status callbacks
    /// get `Closed`; they stay registered and are rejoined by the next
    /// [`connect`](Self::connect). Use [`remove_channel`](Self::remove_channel)
    /// or [`RealtimeChannel::unsubscribe`] to drop them for good.
    pub async fn disconnect(&self) -> Result<(), RealtimeError> {
        debug!("Disconnecting from Supabase Realtime");
        let op = self.inner.next_op();
        self.inner
            .request(Command::Disconnect { op }, None)
            .await
            .map(drop)
    }

    /// Create a ChannelBuilder for the given name.
    ///
    /// The topic will be `"realtime:<name>"`. The channel joins with the
    /// access token set by [`set_auth`](Self::set_auth) or found in the
    /// followed session slot, otherwise the API key.
    pub fn channel(&self, name: &str) -> ChannelBuilder {
        let topic = format!("realtime:{}", name);
        let access_token = if self.inner.config.access_token_provider.is_some() {
            self.inner.current_access_token()
        } else {
            Some(
                self.inner
                    .current_access_token()
                    .unwrap_or_else(|| self.inner.config.api_key.clone()),
            )
        };
        ChannelBuilder {
            name: name.to_string(),
            topic,
            broadcast_config: BroadcastConfig::default(),
            presence_key: String::new(),
            presence_enabled: false,
            postgres_changes: Vec::new(),
            bindings: Vec::new(),
            is_private: false,
            subscribe_timeout: self.inner.config.subscribe_timeout,
            postgres_changes_wait: false,
            postgres_changes_wait_timeout: DEFAULT_POSTGRES_CHANGES_WAIT_TIMEOUT,
            access_token,
            client_sender: ClientSender::new(Arc::downgrade(&self.inner)),
        }
    }

    /// Remove a channel: [`RealtimeChannel::unsubscribe`] and forget it
    /// (realtime-js `removeChannel`).
    ///
    /// Whatever its state (`Joined`, `Joining`, `Errored` and waiting for a
    /// rejoin, ...), a pending rejoin is cancelled, `phx_leave` is sent when
    /// the channel has a `join_ref` and the client is connected, the status
    /// callback gets `Closed` and the channel is unregistered. A channel that
    /// is already `Closed` or forgotten is removed without sending anything
    /// or calling back. The channel is always removed; an error only means
    /// the leave could not be sent (a lost connection is not an error).
    pub async fn remove_channel(&self, channel: &RealtimeChannel) -> Result<(), RealtimeError> {
        // The channel unsubscribes through its own client handle: channel
        // ids belong to the client that registered them.
        channel.unsubscribe().await
    }

    /// Remove all channels (see [`remove_channel`](Self::remove_channel)).
    ///
    /// Every channel is removed even if one leave fails to send; the first
    /// such error is returned.
    pub async fn remove_all_channels(&self) -> Result<(), RealtimeError> {
        let mut first_err = None;
        for ch in self.channels() {
            if let Err(e) = self.remove_channel(&ch).await {
                first_err.get_or_insert(e);
            }
        }
        first_err.map_or(Ok(()), Err)
    }

    /// Get a list of all registered channels.
    pub fn channels(&self) -> Vec<RealtimeChannel> {
        self.inner
            .channels
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|shared| RealtimeChannel::from_shared(Arc::clone(shared)))
            .collect()
    }

    /// Set the access token (user JWT) used for realtime authorization.
    ///
    /// The token is stored: channels created afterwards join with it, and
    /// every channel rejoined after a reconnect uses it. If connected, it is
    /// also pushed to the server for each joined channel (if writing fails or
    /// times out, the error is returned and the client reconnects and rejoins
    /// with the new token). Works while disconnected too (it is then only
    /// stored).
    ///
    /// The client-wide token takes precedence over both the followed session
    /// slot (use [`clear_auth`](Self::clear_auth) to resume following it) and
    /// any per-channel token set with [`RealtimeChannel::update_access_token`],
    /// as realtime-js `setAuth` does.
    ///
    /// Mirrors `supabase.realtime.setAuth(token)`.
    pub async fn set_auth(&self, token: &str) -> Result<(), RealtimeError> {
        *self
            .inner
            .access_token
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(token.to_string());
        let op = self.inner.next_op();
        self.inner
            .request(
                Command::SetAuth {
                    op,
                    token: Some(token.to_string()),
                },
                None,
            )
            .await
            .map(drop)
    }

    /// Clear the client-wide access token set by [`set_auth`](Self::set_auth),
    /// resuming the followed session token slot (or falling back to the API
    /// key). If connected, pushes the effective token to joined channels.
    pub async fn clear_auth(&self) -> Result<(), RealtimeError> {
        *self
            .inner
            .access_token
            .write()
            .unwrap_or_else(|e| e.into_inner()) = None;
        let op = self.inner.next_op();
        self.inner
            .request(Command::SetAuth { op, token: None }, None)
            .await
            .map(drop)
    }

    /// Send one broadcast message over HTTP (`POST /realtime/v1/api/broadcast`)
    /// without creating or joining a channel.
    ///
    /// `topic` is the channel name as passed to [`channel`](Self::channel),
    /// without the `realtime:` prefix; the message is public
    /// (`private: false`). Use [`RealtimeChannel::http_send`] on a channel
    /// built with [`private`](ChannelBuilder::private) for private topics.
    /// The request carries the `apikey` header and `Authorization: Bearer
    /// <token>` with the current access token (from
    /// [`set_auth`](Self::set_auth) or the followed session) or else the API
    /// key. No WebSocket connection is needed. It fails after
    /// [`RealtimeConfig::send_timeout`] with [`RealtimeError::SendTimeout`],
    /// and with [`RealtimeError::ServerError`] when the server answers with
    /// a non-success status.
    pub async fn broadcast(
        &self,
        topic: &str,
        event: &str,
        payload: Value,
    ) -> Result<(), RealtimeError> {
        self.inner
            .send_broadcast_http(topic, event, payload, false)
            .await
    }

    /// Send one broadcast message over HTTP with explicit privacy and
    /// per-message options (such as [`BroadcastSendOptions::persist`]).
    ///
    /// When `options.persist` is `Some(_)`, `is_private` must be `true`
    /// (otherwise returns [`RealtimeError::InvalidConfig`] without sending any
    /// request) and posts to
    /// `POST /realtime/v1/api/broadcast/{topic}/events/{event}` with
    /// `persist=true` or `persist[ttl]=<seconds>` in the query string.
    pub async fn broadcast_with_options(
        &self,
        topic: &str,
        event: &str,
        payload: Value,
        is_private: bool,
        options: BroadcastSendOptions,
    ) -> Result<(), RealtimeError> {
        self.inner
            .send_broadcast_http_with_options(topic, event, payload, is_private, options)
            .await
    }

    /// Notify the client that the app moved to the foreground or the machine
    /// woke from sleep.
    ///
    /// While connected, triggers a 5-second foreground liveness probe: sends an
    /// immediate heartbeat (or awaits an already-in-flight heartbeat while
    /// pausing the regular heartbeat timer), and if no reply arrives within
    /// 5 seconds closes the stale socket and reconnects immediately with zero
    /// backoff. In any non-connected state this is a no-op.
    pub async fn notify_foreground(&self) -> Result<(), RealtimeError> {
        if !self.inner.is_driver_started() {
            return Ok(());
        }
        let op = self.inner.next_op();
        self.inner
            .request(Command::ForegroundSignal { op }, None)
            .await
            .map(drop)
    }

    /// Notify the client that the network path became usable again.
    ///
    /// While waiting in reconnect backoff, cuts the remaining sleep short
    /// subject to a 2-second flapping cooldown from the start of the previous
    /// attempt (never lengthening an existing shorter wait). Ignored when
    /// already connected, connecting, disconnected, or given up.
    pub async fn notify_network_available(&self) -> Result<(), RealtimeError> {
        if !self.inner.is_driver_started() {
            return Ok(());
        }
        let op = self.inner.next_op();
        self.inner
            .request(Command::NetworkPathWake { op }, None)
            .await
            .map(drop)
    }

    /// Check if the client is currently connected.
    pub fn is_connected(&self) -> bool {
        self.inner.connected.load(Ordering::SeqCst)
    }
}

// ── URL Construction ──────────────────────────────────────────────────────────

/// Convert a Supabase HTTP URL to a WebSocket URL for the Realtime endpoint.
pub(crate) fn build_ws_url(base_url: &str, api_key: &str) -> Result<String, RealtimeError> {
    let mut parsed = url::Url::parse(base_url)?;

    // Convert scheme: http→ws, https→wss
    let ws_scheme = match parsed.scheme() {
        "http" | "ws" => "ws",
        "https" | "wss" => "wss",
        other => {
            return Err(RealtimeError::InvalidConfig(format!(
                "Unsupported URL scheme: {}",
                other
            )));
        }
    };
    parsed
        .set_scheme(ws_scheme)
        .map_err(|_| RealtimeError::InvalidConfig("Failed to set WS scheme".to_string()))?;

    // Append realtime path
    {
        let mut path = parsed.path().to_string();
        if !path.ends_with('/') {
            path.push('/');
        }
        path.push_str("realtime/v1/websocket");
        parsed.set_path(&path);
    }

    // Add query params
    parsed
        .query_pairs_mut()
        .append_pair("apikey", api_key)
        .append_pair("vsn", "2.0.0");

    Ok(parsed.to_string())
}

/// The REST broadcast endpoint for a Supabase URL:
/// `{url}/realtime/v1/api/broadcast` (realtime-js `broadcastEndpointURL`).
pub(crate) fn build_broadcast_http_url(base_url: &str) -> Result<String, RealtimeError> {
    let mut parsed = url::Url::parse(base_url)?;
    let http_scheme = match parsed.scheme() {
        "http" | "ws" => "http",
        "https" | "wss" => "https",
        other => {
            return Err(RealtimeError::InvalidConfig(format!(
                "Unsupported URL scheme: {}",
                other
            )));
        }
    };
    parsed
        .set_scheme(http_scheme)
        .map_err(|_| RealtimeError::InvalidConfig("Failed to set HTTP scheme".to_string()))?;
    {
        let mut path = parsed.path().to_string();
        if !path.ends_with('/') {
            path.push('/');
        }
        path.push_str("realtime/v1/api/broadcast");
        parsed.set_path(&path);
    }
    parsed.set_query(None);
    Ok(parsed.to_string())
}

/// The single-event persisted REST broadcast endpoint:
/// `{url}/realtime/v1/api/broadcast/{topic}/events/{event}?persist=true` or
/// `?persist[ttl]=<ttl>`.
pub(crate) fn build_persisted_broadcast_http_url(
    base_url: &str,
    sub_topic: &str,
    event: &str,
    persist: BroadcastPersist,
) -> Result<String, RealtimeError> {
    let base = build_broadcast_http_url(base_url)?;
    let mut parsed = url::Url::parse(&base)?;
    {
        let mut segments = parsed
            .path_segments_mut()
            .map_err(|()| RealtimeError::InvalidConfig("URL cannot be a base".to_string()))?;
        segments.push(sub_topic);
        segments.push("events");
        segments.push(event);
    }
    match persist {
        BroadcastPersist::MaxRetention => parsed.set_query(Some("persist=true")),
        BroadcastPersist::Ttl(ttl) => parsed.set_query(Some(&format!("persist[ttl]={ttl}"))),
    }
    Ok(parsed.to_string())
}

/// Strip the query string from a URL before logging it: the realtime URL
/// carries the API key as `?apikey=...`.
pub(crate) fn redact_url_query(url: &str) -> &str {
    url.split_once('?').map_or(url, |(base, _query)| base)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::time::Duration;

    use super::*;
    use crate::protocol::{match_server_bindings, reply_error_reason};
    use crate::types::{PhoenixMessage, PostgresChangesFilter, ReconnectConfig};

    #[test]
    fn test_redact_url_query_strips_api_key() {
        let url = build_ws_url("http://localhost:54321", "secret-key").unwrap();
        let redacted = redact_url_query(&url);
        assert_eq!(redacted, "ws://localhost:54321/realtime/v1/websocket");
        assert!(!redacted.contains("secret-key"));
        assert_eq!(redact_url_query("ws://host/path"), "ws://host/path");
    }

    #[test]
    fn test_build_ws_url_http() {
        let url = build_ws_url("http://localhost:54321", "test-key").unwrap();
        assert_eq!(
            url,
            "ws://localhost:54321/realtime/v1/websocket?apikey=test-key&vsn=2.0.0"
        );
    }

    #[test]
    fn test_build_ws_url_https() {
        let url = build_ws_url("https://example.supabase.co", "anon-key").unwrap();
        assert_eq!(
            url,
            "wss://example.supabase.co/realtime/v1/websocket?apikey=anon-key&vsn=2.0.0"
        );
    }

    #[test]
    fn test_build_ws_url_with_path() {
        let url = build_ws_url("http://localhost:54321/", "key").unwrap();
        assert!(url.starts_with("ws://localhost:54321/realtime/v1/websocket"));
    }

    #[test]
    fn realtime_client_validation() {
        assert!(RealtimeClient::new("", "key").is_err());
        assert!(RealtimeClient::new("http://localhost", "").is_err());
        assert!(RealtimeClient::new("http://localhost", "key").is_ok());
    }

    #[test]
    fn test_build_ws_url_invalid_scheme() {
        let result = build_ws_url("ftp://localhost", "key");
        assert!(result.is_err());
    }

    #[test]
    fn test_build_broadcast_http_url() {
        assert_eq!(
            build_broadcast_http_url("https://example.supabase.co").unwrap(),
            "https://example.supabase.co/realtime/v1/api/broadcast"
        );
        assert_eq!(
            build_broadcast_http_url("ws://localhost:54321/").unwrap(),
            "http://localhost:54321/realtime/v1/api/broadcast"
        );
        assert!(build_broadcast_http_url("ftp://localhost").is_err());
    }

    fn filter(table: Option<&str>, filter: Option<&str>) -> PostgresChangesFilter {
        PostgresChangesFilter {
            event: "*".to_string(),
            schema: "public".to_string(),
            table: table.map(str::to_owned),
            filter: filter.map(str::to_owned),
        }
    }

    #[test]
    fn test_match_server_bindings() {
        let client = vec![
            filter(Some("a"), None),
            filter(Some("b"), Some("id=eq.1")),
            filter(None, None),
        ];
        // No list: nothing to validate, no ids.
        assert!(match_server_bindings(&client, None).unwrap().is_empty());

        let server = vec![
            json!({"id": 11, "event": "*", "schema": "public", "table": "a"}),
            json!({"id": 12, "event": "*", "schema": "public", "table": "b", "filter": "id=eq.1"}),
            json!({"id": 13, "event": "*", "schema": "public", "table": "*"}),
        ];
        let map = match_server_bindings(&client, Some(&server)).unwrap();
        assert_eq!(map[&11], 0);
        assert_eq!(map[&12], 1);
        assert_eq!(map[&13], 2);

        // Positional mismatch (table), missing entry, filter mismatch.
        let swapped = vec![server[1].clone(), server[0].clone(), server[2].clone()];
        assert!(match_server_bindings(&client, Some(&swapped)).is_err());
        assert!(match_server_bindings(&client, Some(&server[..2].to_vec())).is_err());
        let wrong_filter = vec![
            server[0].clone(),
            json!({"id": 12, "event": "*", "schema": "public", "table": "b", "filter": "id=eq.2"}),
            server[2].clone(),
        ];
        assert!(match_server_bindings(&client, Some(&wrong_filter)).is_err());
    }

    #[test]
    fn test_reply_error_reason() {
        let reply = |payload: Value| PhoenixMessage {
            event: "phx_reply".into(),
            topic: "realtime:x".into(),
            payload,
            msg_ref: None,
            join_ref: None,
        };
        assert_eq!(
            reply_error_reason(&reply(
                json!({"status": "error", "response": {"reason": "unauthorized"}})
            )),
            "unauthorized"
        );
        assert_eq!(
            reply_error_reason(&reply(json!({"status": "error", "response": {}}))),
            "unknown"
        );
        assert_eq!(
            reply_error_reason(&reply(json!({"status": "error", "response": {"code": 1}}))),
            r#"{"code":1}"#
        );
    }

    /// `set_auth` while disconnected stores the token (no runtime is needed
    /// to build the client; the driver starts with the first operation).
    #[test]
    #[cfg(not(target_arch = "wasm32"))] // a tokio runtime (native dev-dependency)
    fn test_set_auth_stores_token_while_disconnected() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let client = RealtimeClient::new("http://localhost:54321", "test-key").unwrap();
        // Before set_auth, new channels join with the API key.
        assert_eq!(
            client.channel("a").access_token.as_deref(),
            Some("test-key")
        );
        rt.block_on(client.set_auth("user-jwt")).unwrap();
        assert_eq!(
            client.inner.current_access_token().as_deref(),
            Some("user-jwt")
        );
        assert_eq!(
            client.channel("b").access_token.as_deref(),
            Some("user-jwt")
        );
        assert!(!client.is_connected());
        assert!(client.channels().is_empty());
    }

    /// The followed session slot decides the token new channels are built
    /// with: the API key while signed out, the session JWT once signed in,
    /// and `set_auth` overrides it. (The heartbeat-time sync of a changed
    /// slot is a machine scenario: `session_token_changes_are_pushed_on_heartbeat`.)
    #[test]
    #[cfg(not(target_arch = "wasm32"))] // a tokio runtime (native dev-dependency)
    fn test_session_token_is_followed() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let slot = AccessToken::new();
        let client = RealtimeClient::new("http://localhost:54321", "test-key")
            .unwrap()
            .with_session_token(slot.clone());

        // Signed out: channels join with the API key.
        assert_eq!(
            client.channel("a").access_token.as_deref(),
            Some("test-key")
        );
        assert!(client.inner.session_slot().is_some());

        // Signed in: the session JWT.
        slot.set("session-jwt");
        assert_eq!(
            client.channel("b").access_token.as_deref(),
            Some("session-jwt")
        );
        slot.set("refreshed-jwt");
        assert_eq!(
            client.channel("b").access_token.as_deref(),
            Some("refreshed-jwt")
        );

        // set_auth overrides the session.
        rt.block_on(client.set_auth("explicit")).unwrap();
        assert_eq!(
            client.channel("c").access_token.as_deref(),
            Some("explicit")
        );

        // Without a session slot and set_auth, the client follows nothing.
        let plain = RealtimeClient::new("http://localhost:54321", "test-key").unwrap();
        assert!(plain.inner.session_slot().is_none());
        assert_eq!(plain.inner.current_access_token(), None);
    }

    #[test]
    fn test_channel_sender_does_not_keep_client_alive() {
        let client = RealtimeClient::new("http://localhost:54321", "test-key").unwrap();
        let builder = client.channel("room");
        let weak = Arc::downgrade(&client.inner);
        drop(client);
        assert!(weak.upgrade().is_none(), "channel must not own the client");
        drop(builder);
    }

    #[test]
    fn test_custom_headers_stored() {
        let mut headers = HashMap::new();
        headers.insert("X-Custom-Header".to_string(), "custom-value".to_string());
        let config =
            RealtimeConfig::new("http://localhost:54321", "test-key").with_headers(headers);
        assert_eq!(config.headers.len(), 1);
        assert_eq!(
            config.headers.get("X-Custom-Header").unwrap(),
            "custom-value"
        );
    }

    #[test]
    fn test_custom_headers_default_empty() {
        let config = RealtimeConfig::new("http://localhost:54321", "test-key");
        assert!(config.headers.is_empty());
    }

    /// A fresh client has no driver, is not connected and has no channels.
    #[test]
    fn test_new_client_is_idle() {
        let client = RealtimeClient::new("http://localhost:54321", "test-key").unwrap();
        assert!(!client.is_connected());
        assert!(client.channels().is_empty());
        assert!(client.inner.cmd_rx.lock().unwrap().is_some());
        assert!(client.inner.driver.lock().unwrap().is_none());
    }

    #[test]
    fn test_reconnect_config_intervals() {
        let config = ReconnectConfig::default();
        assert_eq!(config.intervals.len(), 4);
        assert_eq!(config.intervals[0], Duration::from_secs(1));
        assert_eq!(config.intervals[3], Duration::from_secs(10));
        assert_eq!(config.fallback, Duration::from_secs(10));
        assert_eq!(config.max_attempts, None);
        assert_eq!(config.delay_for(0), Duration::from_secs(1));
        assert_eq!(config.delay_for(3), Duration::from_secs(10));
        assert_eq!(config.delay_for(99), config.fallback);
    }

    #[test]
    fn test_build_persisted_broadcast_http_url() {
        assert_eq!(
            build_persisted_broadcast_http_url(
                "https://example.supabase.co",
                "room-1",
                "chat",
                BroadcastPersist::MaxRetention,
            )
            .unwrap(),
            "https://example.supabase.co/realtime/v1/api/broadcast/room-1/events/chat?persist=true"
        );
        assert_eq!(
            build_persisted_broadcast_http_url(
                "ws://localhost:54321/",
                "org/room 1",
                "msg sent",
                BroadcastPersist::Ttl(3600),
            )
            .unwrap(),
            "http://localhost:54321/realtime/v1/api/broadcast/org%2Froom%201/events/msg%20sent?persist[ttl]=3600"
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn test_broadcast_replay_requires_private_channel() {
        use crate::types::BroadcastReplayConfig;

        let client = RealtimeClient::new("http://localhost:54321", "test-key").unwrap();
        let err = client
            .channel("public-room")
            .broadcast_replay(BroadcastReplayConfig::new(1_700_000_000_000))
            .subscribe(|_, _| {})
            .await
            .unwrap_err();
        assert!(
            matches!(err, RealtimeError::InvalidConfig(_)),
            "expected InvalidConfig, got {err:?}"
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn test_persisted_http_broadcast_public_rejected_locally() {
        let server = wiremock::MockServer::start().await;
        let client = RealtimeClient::new(server.uri(), "test-key").unwrap();
        let err = client
            .broadcast_with_options(
                "public-room",
                "chat",
                json!({"text": "hi"}),
                false,
                BroadcastSendOptions::new().persist(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, RealtimeError::InvalidConfig(_)));
        assert!(
            server.received_requests().await.unwrap().is_empty(),
            "must send nothing when persist is used on a public channel"
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn test_persisted_http_broadcast_endpoint_query_body_and_422_message() {
        use wiremock::matchers::{body_json, header, method, path, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let client = RealtimeClient::new(server.uri(), "test-key").unwrap();

        // 1. persist=true hits single-event endpoint with raw payload (no persist key in body).
        Mock::given(method("POST"))
            .and(path("/realtime/v1/api/broadcast/room-1/events/chat"))
            .and(query_param("persist", "true"))
            .and(header("apikey", "test-key"))
            .and(body_json(json!({"text": "hello"})))
            .respond_with(ResponseTemplate::new(202))
            .expect(1)
            .mount(&server)
            .await;

        client
            .broadcast_with_options(
                "room-1",
                "chat",
                json!({"text": "hello"}),
                true,
                BroadcastSendOptions::new().persist(),
            )
            .await
            .unwrap();

        // 2. persist[ttl]=3600
        Mock::given(method("POST"))
            .and(path("/realtime/v1/api/broadcast/room-1/events/ttl_evt"))
            .and(query_param("persist[ttl]", "3600"))
            .and(body_json(json!({"v": 1})))
            .respond_with(ResponseTemplate::new(202))
            .expect(1)
            .mount(&server)
            .await;

        client
            .broadcast_with_options(
                "room-1",
                "ttl_evt",
                json!({"v": 1}),
                true,
                BroadcastSendOptions::new().persist_ttl(3600),
            )
            .await
            .unwrap();

        // 3. HTTP 422 JSON message is surfaced cleanly in RealtimeError::ServerError.
        Mock::given(method("POST"))
            .and(path("/realtime/v1/api/broadcast/room-1/events/bad_ttl"))
            .and(query_param("persist[ttl]", "0"))
            .respond_with(ResponseTemplate::new(422).set_body_json(json!({
                "message": "persist ttl must be a positive integer of seconds from 1 to 259200"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let err = client
            .broadcast_with_options(
                "room-1",
                "bad_ttl",
                json!({"v": 2}),
                true,
                BroadcastSendOptions::new().persist_ttl(0),
            )
            .await
            .unwrap_err();
        match err {
            RealtimeError::ServerError(msg) => {
                assert_eq!(
                    msg,
                    "persist ttl must be a positive integer of seconds from 1 to 259200"
                );
            }
            other => panic!("expected ServerError, got {other:?}"),
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn test_access_token_provider_http_and_error_preserves_token() {
        use std::sync::atomic::AtomicUsize;
        use wiremock::matchers::{header, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let step = Arc::new(AtomicUsize::new(0));
        let step_cb = Arc::clone(&step);

        let config =
            RealtimeConfig::new(server.uri(), "test-key").with_access_token_callback(move || {
                let s = step_cb.fetch_add(1, Ordering::SeqCst);
                async move {
                    match s {
                        0 => Ok(None),
                        1 => Ok(Some("jwt-live".to_string())),
                        _ => Err(supabase_client_core::SupabaseError::config(
                            "transient token error",
                        )),
                    }
                }
            });
        let client = RealtimeClient::with_config(config).unwrap();

        Mock::given(method("POST"))
            .and(path("/realtime/v1/api/broadcast"))
            .and(header("apikey", "test-key"))
            .respond_with(ResponseTemplate::new(202))
            .expect(3)
            .mount(&server)
            .await;

        // Call 0: Ok(None) -> no Authorization header sent.
        client.broadcast("room", "e0", json!({})).await.unwrap();
        // Call 1: Ok(Some("jwt-live")) -> Authorization: Bearer jwt-live.
        client.broadcast("room", "e1", json!({})).await.unwrap();
        // Call 2: Err(...) -> keeps previous "jwt-live" token!
        client.broadcast("room", "e2", json!({})).await.unwrap();

        let reqs = server.received_requests().await.unwrap();
        assert_eq!(reqs.len(), 3);
        assert!(
            reqs[0].headers.get("authorization").is_none(),
            "no Authorization header when provider returned None"
        );
        assert_eq!(
            reqs[1]
                .headers
                .get("authorization")
                .and_then(|v| v.to_str().ok()),
            Some("Bearer jwt-live")
        );
        assert_eq!(
            reqs[2]
                .headers
                .get("authorization")
                .and_then(|v| v.to_str().ok()),
            Some("Bearer jwt-live"),
            "provider error must keep stored token unchanged"
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn test_access_token_provider_latest_call_wins() {
        use std::sync::atomic::AtomicUsize;

        let call = Arc::new(AtomicUsize::new(0));
        let call_cb = Arc::clone(&call);
        let gate = Arc::new(tokio::sync::Notify::new());
        let gate_cb = Arc::clone(&gate);

        let config = RealtimeConfig::new("http://localhost:54321", "test-key")
            .with_access_token_callback(move || {
                let n = call_cb.fetch_add(1, Ordering::SeqCst);
                let g = Arc::clone(&gate_cb);
                async move {
                    if n == 0 {
                        // First call resolves slowly to a stale JWT.
                        g.notified().await;
                        Ok(Some("stale-jwt".to_string()))
                    } else {
                        // Second call resolves immediately to None.
                        Ok(None)
                    }
                }
            });
        let client = RealtimeClient::with_config(config).unwrap();

        // Pre-seed a token so we can confirm the second call (None) clears it.
        *client.inner.access_token.write().unwrap() = Some("initial".to_string());

        let inner1 = Arc::clone(&client.inner);
        let t1 = tokio::spawn(async move {
            inner1.refresh_access_token_inner(false).await;
        });

        // Wait briefly until call 0 has incremented provider_gen and parked on gate.
        tokio::task::yield_now().await;
        while client.inner.provider_gen.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }

        // Start and complete call 1 (returns None -> clears token).
        client.inner.refresh_access_token_inner(false).await;
        assert_eq!(client.inner.current_access_token(), None);

        // Now release call 0 (stale JWT) and wait for it to finish.
        gate.notify_one();
        t1.await.unwrap();

        // Stale result must have been discarded: token remains None!
        assert_eq!(client.inner.current_access_token(), None);
    }
}
