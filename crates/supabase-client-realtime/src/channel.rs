use std::sync::{Arc, RwLock, Weak};
use std::time::Duration;

use serde_json::Value;

use crate::callback::{Binding, StatusCallback};
use crate::client::{ClientSender, Shared};
use crate::driver::{guarded, Done, SubscribeExtras};
use crate::error::RealtimeError;
use crate::machine::{ChannelId, Command, JoinSpec};
use crate::types::{
    BroadcastConfig, BroadcastReplayConfig, BroadcastSendOptions, ChannelState,
    PostgresChangesEvent, PostgresChangesFilter, PresenceConfig, PresenceState, SubscriptionStatus,
};

/// The default of [`ChannelBuilder::postgres_changes_wait_timeout`], as
/// supabase-js and supabase-swift.
pub(crate) const DEFAULT_POSTGRES_CHANGES_WAIT_TIMEOUT: Duration = Duration::from_secs(15);

// ── ChannelBuilder ────────────────────────────────────────────────────────────

/// Builder for configuring and subscribing to a realtime channel.
///
/// Created via `RealtimeClient::channel("name")`. Consumed by `subscribe()`.
pub struct ChannelBuilder {
    pub(crate) name: String,
    pub(crate) topic: String,
    pub(crate) broadcast_config: BroadcastConfig,
    pub(crate) presence_key: String,
    pub(crate) presence_enabled: bool,
    pub(crate) postgres_changes: Vec<PostgresChangesFilter>,
    pub(crate) bindings: Vec<Binding>,
    pub(crate) is_private: bool,
    pub(crate) subscribe_timeout: Duration,
    pub(crate) postgres_changes_wait: bool,
    pub(crate) postgres_changes_wait_timeout: Duration,
    pub(crate) access_token: Option<String>,
    /// Back-reference to the client for sending messages.
    pub(crate) client_sender: ClientSender,
}

impl std::fmt::Debug for ChannelBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelBuilder")
            .field("name", &self.name)
            .field("topic", &self.topic)
            .field("is_private", &self.is_private)
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "[redacted]"),
            )
            .finish_non_exhaustive()
    }
}

impl ChannelBuilder {
    /// Listen for postgres database changes.
    pub fn on_postgres_changes<F>(
        mut self,
        event: PostgresChangesEvent,
        filter: PostgresChangesFilter,
        callback: F,
    ) -> Self
    where
        F: Fn(crate::types::PostgresChangePayload) + Send + Sync + 'static,
    {
        let filter_index = self.postgres_changes.len();
        // Store the filter with the correct event type
        let filter = filter.event(event);
        self.postgres_changes.push(filter);
        self.bindings.push(Binding::PostgresChanges {
            filter_index,
            event,
            callback: Arc::new(callback),
        });
        self
    }

    /// Listen for broadcast messages with the given event name.
    ///
    /// Event names are matched case-insensitively; `"*"` receives every
    /// broadcast event on the channel (realtime-js semantics).
    pub fn on_broadcast<F>(mut self, event: &str, callback: F) -> Self
    where
        F: Fn(Value) + Send + Sync + 'static,
    {
        self.bindings.push(Binding::Broadcast {
            event: event.to_string(),
            callback: Arc::new(callback),
        });
        self
    }

    /// Listen for presence sync events (full state).
    pub fn on_presence_sync<F>(mut self, callback: F) -> Self
    where
        F: Fn(&PresenceState) + Send + Sync + 'static,
    {
        self.bindings
            .push(Binding::PresenceSync(Arc::new(callback)));
        self
    }

    /// Listen for presence join events.
    pub fn on_presence_join<F>(mut self, callback: F) -> Self
    where
        F: Fn(String, Vec<crate::types::PresenceMeta>) + Send + Sync + 'static,
    {
        self.bindings
            .push(Binding::PresenceJoin(Arc::new(callback)));
        self
    }

    /// Listen for presence leave events.
    pub fn on_presence_leave<F>(mut self, callback: F) -> Self
    where
        F: Fn(String, Vec<crate::types::PresenceMeta>) + Send + Sync + 'static,
    {
        self.bindings
            .push(Binding::PresenceLeave(Arc::new(callback)));
        self
    }

    /// Listen for `system` messages on this channel (for example the
    /// postgres_changes subscription confirmation). The callback receives
    /// the raw message payload. A system message with `status: "error"`
    /// is also reported to the status callback as `ChannelError`.
    pub fn on_system<F>(mut self, callback: F) -> Self
    where
        F: Fn(Value) + Send + Sync + 'static,
    {
        self.bindings.push(Binding::System(Arc::new(callback)));
        self
    }

    /// Enable broadcast acknowledgement from the server.
    ///
    /// With acknowledgement on, [`RealtimeChannel::send_broadcast`] waits
    /// for the server's reply (up to the channel timeout).
    pub fn broadcast_ack(mut self, ack: bool) -> Self {
        self.broadcast_config.ack = ack;
        self
    }

    /// Enable receiving your own broadcast messages.
    pub fn broadcast_self(mut self, self_send: bool) -> Self {
        self.broadcast_config.self_send = self_send;
        self
    }

    /// Replay persisted broadcast messages from this private channel on join.
    ///
    /// Requires [`private`](Self::private) to be enabled; [`subscribe`](Self::subscribe)
    /// returns [`RealtimeError::InvalidConfig`] if `private` is not set.
    pub fn broadcast_replay(mut self, replay: BroadcastReplayConfig) -> Self {
        self.broadcast_config.replay = Some(replay);
        self
    }

    /// Set the presence key for this channel (also enables presence).
    pub fn presence_key(mut self, key: &str) -> Self {
        self.presence_enabled = true;
        self.presence_key = key.to_string();
        self
    }

    /// Ask the server to track presence on this channel even without a
    /// presence callback (sent as `config.presence.enabled`). Presence is
    /// enabled automatically when any `on_presence_*` callback is
    /// registered or a presence key is set.
    pub fn presence_enabled(mut self, enabled: bool) -> Self {
        self.presence_enabled = enabled;
        self
    }

    /// Mark this channel as private: the join sends `config.private = true`
    /// and Realtime authorizes it with RLS policies on `realtime.messages`
    /// for the access token (see [`RealtimeClient::set_auth`]).
    ///
    /// [`RealtimeClient::set_auth`]: crate::RealtimeClient::set_auth
    pub fn private(mut self) -> Self {
        self.is_private = true;
        self
    }

    /// Set the subscribe timeout for this channel. It also bounds broadcast
    /// acknowledgements. (HTTP broadcasts are bounded by
    /// [`RealtimeConfig::send_timeout`](crate::types::RealtimeConfig::send_timeout).)
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.subscribe_timeout = timeout;
        self
    }

    /// Make [`subscribe`](Self::subscribe) report `Subscribed` only once the
    /// server has set up this channel's `postgres_changes` bindings (sent as
    /// `config.postgres_changes_options.wait`). Off by default.
    ///
    /// Without it, the join is confirmed as soon as the server accepts it,
    /// and changes made right after `subscribe` returns can be missed while
    /// replication starts. With it, the server holds its reply up to
    /// [`postgres_changes_wait_timeout`](Self::postgres_changes_wait_timeout),
    /// and the channel's join timeout grows by that much. If the server
    /// cannot set up the bindings in time, it rejects the join: the status
    /// callback gets `ChannelError` and `subscribe` returns the server's
    /// reason, without a retry.
    ///
    /// It has no effect on a channel without `on_postgres_changes`, and
    /// needs Realtime v2.130.0 or later.
    pub fn postgres_changes_wait(mut self, wait: bool) -> Self {
        self.postgres_changes_wait = wait;
        self
    }

    /// How long the server may wait for the `postgres_changes` bindings
    /// when [`postgres_changes_wait`](Self::postgres_changes_wait) is on
    /// (default: 15 s, as in the other Supabase SDKs). It is sent in whole
    /// milliseconds, at least 1, and the server caps it.
    pub fn postgres_changes_wait_timeout(mut self, timeout: Duration) -> Self {
        self.postgres_changes_wait_timeout = timeout;
        self
    }

    /// Subscribe to the channel. Sends `phx_join` and waits for acknowledgement.
    ///
    /// The `status_callback` is called when subscription status changes:
    /// `Subscribed` once the server accepts the join, and later `Closed`,
    /// `ChannelError` or `TimedOut` as the channel's life goes on.
    ///
    /// A join the server does not answer within the channel
    /// [`timeout`](Self::timeout) is reported as
    /// [`SubscriptionStatus::TimedOut`] and retried with the client's
    /// [`ReconnectConfig`](crate::types::ReconnectConfig) backoff until it
    /// succeeds (then `Subscribed`) or the channel is unsubscribed, like
    /// realtime-js. `subscribe` then still returns `Ok(channel)`; the channel
    /// is `Errored` until a retry succeeds. A join the server rejects is not
    /// retried: the callback gets `ChannelError`, the channel is forgotten
    /// and the error is returned.
    ///
    /// While the client is connecting or reconnecting, the join waits for
    /// the connection. While it is not connected at all (before
    /// [`connect`](crate::RealtimeClient::connect), after
    /// [`disconnect`](crate::RealtimeClient::disconnect), or after the
    /// reconnect gave up), `subscribe` starts the connection itself and
    /// joins once it is open, like realtime-js (the default since 0.6.0, see
    /// [`RealtimeConfig::with_auto_connect`](crate::types::RealtimeConfig::with_auto_connect));
    /// if that connection attempt fails, the subscribe fails with the
    /// connect error and registers nothing. A client configured with
    /// `with_auto_connect(false)` instead fails such a subscribe with
    /// [`RealtimeError::ConnectionClosed`] and registers nothing.
    pub async fn subscribe<F>(self, status_callback: F) -> Result<RealtimeChannel, RealtimeError>
    where
        F: Fn(SubscriptionStatus, Option<RealtimeError>) + Send + Sync + 'static,
    {
        if self.broadcast_config.replay.is_some() && !self.is_private {
            return Err(RealtimeError::InvalidConfig(
                "broadcast replay requires a private channel (call .private())".to_string(),
            ));
        }
        let client = self.client_sender.upgrade()?;
        if !client.is_connected() {
            client.refresh_access_token_from_provider().await;
        }
        let presence_enabled =
            self.presence_enabled || self.bindings.iter().any(Binding::is_presence);
        let join = JoinSpec {
            broadcast: self.broadcast_config,
            presence: PresenceConfig {
                key: self.presence_key,
                enabled: presence_enabled,
            },
            postgres_changes: self.postgres_changes,
            private: self.is_private,
            access_token: self.access_token,
            postgres_changes_wait: self
                .postgres_changes_wait
                .then_some(self.postgres_changes_wait_timeout),
        };
        let specs = self.bindings.iter().map(Binding::spec).collect();
        let cmd = Command::Subscribe {
            op: client.next_op(),
            topic: self.topic,
            join,
            bindings: specs,
            timeout: self.subscribe_timeout,
        };
        let extras = SubscribeExtras {
            name: self.name,
            private: self.is_private,
            status: Arc::new(status_callback),
            bindings: self.bindings,
        };
        match client.request(cmd, Some(extras)).await? {
            Done::Subscribed(channel) => Ok(channel),
            Done::Unit | Done::UseHttp => Err(RealtimeError::Internal(
                "subscribe completed without a channel".to_string(),
            )),
        }
    }
}

// ── RealtimeChannel ───────────────────────────────────────────────────────────

/// A handle to a subscribed realtime channel.
///
/// Cheaply cloneable, and `Send + Sync`: the WebSocket lives in the
/// client's driver task, not in the handle.
#[derive(Clone)]
pub struct RealtimeChannel {
    pub(crate) inner: Arc<ChannelShared>,
}

impl std::fmt::Debug for RealtimeChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = *self.inner.state.read().unwrap_or_else(|e| e.into_inner());
        f.debug_struct("RealtimeChannel")
            .field("name", &self.inner.name)
            .field("topic", &self.inner.topic)
            .field("state", &state)
            .finish_non_exhaustive()
    }
}

/// The state a channel handle shares with the driver: identity, the
/// snapshot behind the sync getters (`state()`, `presence_state()`), and
/// the status callback. Created by the driver when the machine registers
/// the channel; updated by the driver from the machine's snapshot deltas.
pub(crate) struct ChannelShared {
    id: ChannelId,
    name: String,
    topic: String,
    is_private: bool,
    state: RwLock<ChannelState>,
    presence: RwLock<PresenceState>,
    status: StatusCallback,
    /// The client, weakly: channel handles do not keep it alive.
    client: ClientSender,
}

impl ChannelShared {
    pub(crate) fn new(
        id: ChannelId,
        name: String,
        topic: String,
        is_private: bool,
        status: StatusCallback,
        client: Weak<Shared>,
    ) -> Self {
        Self {
            id,
            name,
            topic,
            is_private,
            state: RwLock::new(ChannelState::Closed),
            presence: RwLock::new(PresenceState::new()),
            status,
            client: ClientSender::new(client),
        }
    }

    pub(crate) fn id(&self) -> ChannelId {
        self.id
    }

    pub(crate) fn topic(&self) -> &str {
        &self.topic
    }

    pub(crate) fn state(&self) -> ChannelState {
        *self.state.read().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn set_state(&self, state: ChannelState) {
        *self.state.write().unwrap_or_else(|e| e.into_inner()) = state;
    }

    pub(crate) fn set_presence(&self, presence: PresenceState) {
        *self.presence.write().unwrap_or_else(|e| e.into_inner()) = presence;
    }

    /// Run the status callback (panics contained).
    pub(crate) fn notify_status(&self, status: SubscriptionStatus, error: Option<RealtimeError>) {
        let cb = &self.status;
        guarded(&self.topic, "status", || cb(status, error));
    }
}

impl RealtimeChannel {
    pub(crate) fn from_shared(inner: Arc<ChannelShared>) -> Self {
        Self { inner }
    }

    /// Get the channel topic (e.g., "realtime:db-changes").
    pub fn topic(&self) -> &str {
        &self.inner.topic
    }

    /// Get the channel name (user-provided name without prefix).
    pub fn name(&self) -> &str {
        &self.inner.name
    }

    /// Get the current channel state.
    pub async fn state(&self) -> ChannelState {
        self.inner.state()
    }

    /// Send a broadcast message on this channel.
    ///
    /// While the channel is joined the message goes over the WebSocket;
    /// with [`broadcast_ack`](ChannelBuilder::broadcast_ack) enabled this
    /// waits for the server's acknowledgement (`Err(AckTimeout)` if none
    /// arrives within the channel timeout). When the channel is not joined
    /// (disconnected, reconnecting, closed) the message is sent with an
    /// HTTP `POST /realtime/v1/api/broadcast` instead, like realtime-js.
    pub async fn send_broadcast(&self, event: &str, payload: Value) -> Result<(), RealtimeError> {
        let client = self.inner.client.upgrade()?;
        let cmd = Command::Broadcast {
            op: client.next_op(),
            channel: self.inner.id,
            event: event.to_string(),
            payload: payload.clone(),
        };
        match client.request(cmd, None).await? {
            Done::UseHttp => {
                client
                    .send_broadcast_http(&self.inner.name, event, payload, self.inner.is_private)
                    .await
            }
            Done::Unit | Done::Subscribed(_) => Ok(()),
        }
    }

    /// Send a broadcast message on this channel with per-message options
    /// (such as [`BroadcastSendOptions::persist`]).
    ///
    /// When `options.persist` is `None`, behaves identically to
    /// [`send_broadcast`](Self::send_broadcast).
    ///
    /// Per the Supabase Realtime broadcast persistence specification:
    /// - `persist` on a public channel fails locally with
    ///   [`RealtimeError::InvalidConfig`] without sending any frame.
    /// - `persist` over WebSocket fails locally with
    ///   [`RealtimeError::InvalidConfig`] without sending any frame or falling
    ///   back to the batch HTTP endpoint: it needs the binary broadcast push
    ///   frame of protocol `2.0.0`, which this crate does not send yet. Use
    ///   [`http_send_with_options`](Self::http_send_with_options) to persist
    ///   broadcasts over HTTP.
    pub async fn send_broadcast_with_options(
        &self,
        event: &str,
        payload: Value,
        options: BroadcastSendOptions,
    ) -> Result<(), RealtimeError> {
        if options.persist.is_none() {
            return self.send_broadcast(event, payload).await;
        }
        if !self.inner.is_private {
            return Err(RealtimeError::InvalidConfig(
                "broadcast persist can only be used on private channels (call .private())"
                    .to_string(),
            ));
        }
        Err(RealtimeError::InvalidConfig(
            "persisted broadcast over WebSocket is not supported yet; use http_send_with_options() to persist broadcasts over HTTP".to_string(),
        ))
    }

    /// Send a broadcast message on this channel over HTTP
    /// (`POST /realtime/v1/api/broadcast`), even while the channel is joined.
    ///
    /// Mirrors realtime-js `channel.httpSend()`. The message uses the
    /// channel name as its topic (without the `realtime:` prefix) and the
    /// channel's [`private`](ChannelBuilder::private) flag, exactly like the
    /// HTTP fallback of [`send_broadcast`](Self::send_broadcast). The request
    /// carries the `apikey` header and `Authorization: Bearer <token>`, where
    /// the token is the client's current access token (from
    /// [`set_auth`](crate::RealtimeClient::set_auth) or the followed session)
    /// or else the API key. It fails after
    /// [`RealtimeConfig::send_timeout`](crate::types::RealtimeConfig::send_timeout)
    /// with [`RealtimeError::SendTimeout`], and with
    /// [`RealtimeError::ServerError`] when the server answers with a
    /// non-success status.
    pub async fn http_send(&self, event: &str, payload: Value) -> Result<(), RealtimeError> {
        self.http_send_with_options(event, payload, BroadcastSendOptions::default())
            .await
    }

    /// Send a broadcast message on this channel over HTTP with per-message
    /// options (such as [`BroadcastSendOptions::persist`]).
    ///
    /// When `options.persist` is `Some(_)`, requires the channel to be
    /// [`private`](ChannelBuilder::private) (otherwise fails locally with
    /// [`RealtimeError::InvalidConfig`] without sending any request) and posts
    /// to `POST /realtime/v1/api/broadcast/{topic}/events/{event}` with
    /// `persist=true` or `persist[ttl]=<seconds>` in the query string (never
    /// in the JSON payload).
    pub async fn http_send_with_options(
        &self,
        event: &str,
        payload: Value,
        options: BroadcastSendOptions,
    ) -> Result<(), RealtimeError> {
        self.inner
            .client
            .upgrade()?
            .send_broadcast_http_with_options(
                &self.inner.name,
                event,
                payload,
                self.inner.is_private,
                options,
            )
            .await
    }

    /// Track presence state on this channel.
    pub async fn track(&self, payload: Value) -> Result<(), RealtimeError> {
        self.require_joined()?;
        let client = self.inner.client.upgrade()?;
        let cmd = Command::Track {
            op: client.next_op(),
            channel: self.inner.id,
            payload,
        };
        client.request(cmd, None).await.map(drop)
    }

    /// Stop tracking presence on this channel.
    pub async fn untrack(&self) -> Result<(), RealtimeError> {
        self.require_joined()?;
        let client = self.inner.client.upgrade()?;
        let cmd = Command::Untrack {
            op: client.next_op(),
            channel: self.inner.id,
        };
        client.request(cmd, None).await.map(drop)
    }

    /// Get the current presence state for this channel.
    pub async fn presence_state(&self) -> PresenceState {
        self.inner
            .presence
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Unsubscribe from this channel. Sends `phx_leave`, marks the channel
    /// `Closed` and removes it from the client, so the same topic can be
    /// subscribed again.
    ///
    /// If the connection is already gone the channel is still closed and
    /// removed, and `Ok(())` is returned.
    pub async fn unsubscribe(&self) -> Result<(), RealtimeError> {
        let Ok(client) = self.inner.client.upgrade() else {
            // The client is gone: close the handle on its own, as before.
            if self.inner.state() != ChannelState::Closed {
                self.inner.set_state(ChannelState::Closed);
                self.inner.notify_status(SubscriptionStatus::Closed, None);
            }
            return Ok(());
        };
        let cmd = Command::Unsubscribe {
            op: client.next_op(),
            channel: self.inner.id,
        };
        match client.request(cmd, None).await {
            Ok(_) | Err(RealtimeError::ConnectionClosed) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Update the access token for this channel (e.g., after token refresh).
    ///
    /// The channel must be `Joined`. The token is pushed to the server for
    /// this channel only and used for its rejoins, as long as the client
    /// manages no token of its own. A client-wide token takes precedence,
    /// like realtime-js `setAuth`: once one is set with
    /// [`RealtimeClient::set_auth`](crate::RealtimeClient::set_auth) or
    /// followed with
    /// [`RealtimeClient::with_session_token`](crate::RealtimeClient::with_session_token),
    /// it overwrites this channel's token at the next sync (a `set_auth`
    /// call, or the heartbeat after the client token changed) and at the
    /// next rejoin.
    pub async fn update_access_token(&self, token: &str) -> Result<(), RealtimeError> {
        self.require_joined()?;
        let client = self.inner.client.upgrade()?;
        let cmd = Command::UpdateChannelToken {
            op: client.next_op(),
            channel: self.inner.id,
            token: token.to_string(),
        };
        client.request(cmd, None).await.map(drop)
    }

    /// The old client checked the channel state before anything else, so a
    /// channel that is not `Joined` is refused with `InvalidChannelState`
    /// even when the client is gone. The machine checks again.
    fn require_joined(&self) -> Result<(), RealtimeError> {
        let state = self.inner.state();
        if state != ChannelState::Joined {
            return Err(RealtimeError::InvalidChannelState {
                expected: ChannelState::Joined,
                actual: state,
            });
        }
        Ok(())
    }
}
