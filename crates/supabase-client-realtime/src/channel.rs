use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use tokio::sync::RwLock;

use crate::callback::{Binding, CallbackRegistry};
use crate::error::RealtimeError;
use crate::types::{
    BroadcastConfig, ChannelState, JoinConfig, JoinPayload, PostgresChangesEvent,
    PostgresChangesFilter, PresenceConfig, PresenceDiff, PresenceState, SubscriptionStatus,
};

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
    pub(crate) access_token: Option<String>,
    /// Back-reference to the client for sending messages.
    pub(crate) client_sender: crate::client::ClientSender,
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
    pub async fn subscribe<F>(self, status_callback: F) -> Result<RealtimeChannel, RealtimeError>
    where
        F: Fn(SubscriptionStatus, Option<RealtimeError>) + Send + Sync + 'static,
    {
        let presence_enabled =
            self.presence_enabled || self.bindings.iter().any(Binding::is_presence);
        let join_payload = JoinPayload {
            config: JoinConfig {
                broadcast: self.broadcast_config.clone(),
                presence: PresenceConfig {
                    key: self.presence_key.clone(),
                    enabled: presence_enabled,
                },
                postgres_changes: self.postgres_changes.clone(),
                private: self.is_private,
            },
            access_token: self.access_token.clone(),
        };

        let registry = CallbackRegistry::new();
        {
            let mut bindings = registry.bindings.write().await;
            for binding in self.bindings {
                bindings.push(binding);
            }
        }
        {
            let mut status_cb = registry.status_callback.write().await;
            *status_cb = Some(Arc::new(status_callback));
        }

        // wasm32 is single-threaded and some fields are deliberately not Send/Sync
        // there (callbacks and the WebSocket sender);
        // on native targets the inner struct is Send + Sync.
        #[cfg_attr(target_arch = "wasm32", allow(clippy::arc_with_non_send_sync))]
        let inner = Arc::new(ChannelInner {
            name: self.name.clone(),
            topic: self.topic.clone(),
            state: RwLock::new(ChannelState::Joining),
            join_ref: RwLock::new(None),
            join_payload: RwLock::new(join_payload),
            registry,
            presence_state: RwLock::new(PresenceState::new()),
            presence_join_ref: RwLock::new(None),
            pending_presence_diffs: RwLock::new(Vec::new()),
            pg_change_id_map: RwLock::new(HashMap::new()),
            join_gen: AtomicU64::new(0),
            rejoin_gen: AtomicU64::new(0),
            rejoin_attempt: AtomicU32::new(0),
            timeout: self.subscribe_timeout,
            client_sender: self.client_sender.clone(),
        });

        let channel = RealtimeChannel {
            inner: inner.clone(),
        };

        // Register channel with the client and send phx_join
        self.client_sender
            .subscribe_channel(channel.clone(), self.subscribe_timeout)
            .await?;

        Ok(channel)
    }
}

// ── RealtimeChannel ───────────────────────────────────────────────────────────

/// A handle to a subscribed realtime channel.
///
/// Cheaply cloneable. `Send + Sync` on native targets; on wasm32 it is
/// neither (it refers to a `web_sys::WebSocket`), like every value that
/// holds a JS object.
#[derive(Clone)]
pub struct RealtimeChannel {
    pub(crate) inner: Arc<ChannelInner>,
}

pub(crate) struct ChannelInner {
    pub(crate) name: String,
    pub(crate) topic: String,
    pub(crate) state: RwLock<ChannelState>,
    pub(crate) join_ref: RwLock<Option<String>>,
    pub(crate) join_payload: RwLock<JoinPayload>,
    pub(crate) registry: CallbackRegistry,
    pub(crate) presence_state: RwLock<PresenceState>,
    /// `join_ref` of the join whose `presence_state` was received. While it
    /// differs from the current `join_ref`, diffs are buffered in
    /// `pending_presence_diffs` and applied once the state arrives
    /// (realtime-js `inPendingSyncState`).
    pub(crate) presence_join_ref: RwLock<Option<String>>,
    pub(crate) pending_presence_diffs: RwLock<Vec<PresenceDiff>>,
    /// Maps server-assigned postgres_changes subscription IDs → filter_index
    pub(crate) pg_change_id_map: RwLock<HashMap<u64, usize>>,
    /// Connection generation on which the last `phx_join` was sent, so a
    /// reconnect only rejoins channels joined on an older connection.
    pub(crate) join_gen: AtomicU64,
    /// Bumped to cancel a scheduled rejoin (the timer task checks it).
    pub(crate) rejoin_gen: AtomicU64,
    /// Consecutive rejoin attempts, indexes the backoff schedule.
    pub(crate) rejoin_attempt: AtomicU32,
    /// Subscribe / ack timeout.
    pub(crate) timeout: Duration,
    pub(crate) client_sender: crate::client::ClientSender,
}

impl ChannelInner {
    /// Cancel a scheduled rejoin and reset the backoff.
    pub(crate) fn cancel_rejoin(&self) {
        self.rejoin_gen.fetch_add(1, Ordering::SeqCst);
        self.rejoin_attempt.store(0, Ordering::SeqCst);
    }
}

impl RealtimeChannel {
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
        *self.inner.state.read().await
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
        let state = *self.inner.state.read().await;
        let join_ref = self.inner.join_ref.read().await.clone();
        let (ack, is_private) = {
            let jp = self.inner.join_payload.read().await;
            (jp.config.broadcast.ack, jp.config.private)
        };
        let can_push = state == ChannelState::Joined && self.inner.client_sender.is_connected();
        match join_ref {
            Some(join_ref) if can_push => {
                self.inner
                    .client_sender
                    .send_broadcast(
                        &self.inner.topic,
                        event,
                        payload,
                        &join_ref,
                        ack.then_some(self.inner.timeout),
                    )
                    .await
            }
            _ => {
                self.inner
                    .client_sender
                    .send_broadcast_http(&self.inner.name, event, payload, is_private)
                    .await
            }
        }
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
        let is_private = self.inner.join_payload.read().await.config.private;
        self.inner
            .client_sender
            .send_broadcast_http(&self.inner.name, event, payload, is_private)
            .await
    }

    /// Track presence state on this channel.
    pub async fn track(&self, payload: Value) -> Result<(), RealtimeError> {
        let state = *self.inner.state.read().await;
        if state != ChannelState::Joined {
            return Err(RealtimeError::InvalidChannelState {
                expected: ChannelState::Joined,
                actual: state,
            });
        }
        let join_ref = self.inner.join_ref.read().await;
        let join_ref = join_ref
            .as_deref()
            .ok_or_else(|| RealtimeError::Internal("No join_ref".to_string()))?;
        self.inner
            .client_sender
            .send_presence_track(&self.inner.topic, payload, join_ref)
            .await
    }

    /// Stop tracking presence on this channel.
    pub async fn untrack(&self) -> Result<(), RealtimeError> {
        let state = *self.inner.state.read().await;
        if state != ChannelState::Joined {
            return Err(RealtimeError::InvalidChannelState {
                expected: ChannelState::Joined,
                actual: state,
            });
        }
        let join_ref = self.inner.join_ref.read().await;
        let join_ref = join_ref
            .as_deref()
            .ok_or_else(|| RealtimeError::Internal("No join_ref".to_string()))?;
        self.inner
            .client_sender
            .send_presence_untrack(&self.inner.topic, join_ref)
            .await
    }

    /// Get the current presence state for this channel.
    pub async fn presence_state(&self) -> PresenceState {
        self.inner.presence_state.read().await.clone()
    }

    /// Unsubscribe from this channel. Sends `phx_leave`, marks the channel
    /// `Closed` and removes it from the client, so the same topic can be
    /// subscribed again.
    ///
    /// If the connection is already gone the channel is still closed and
    /// removed, and `Ok(())` is returned.
    pub async fn unsubscribe(&self) -> Result<(), RealtimeError> {
        self.inner.cancel_rejoin();
        {
            let mut state = self.inner.state.write().await;
            match *state {
                ChannelState::Leaving => return Ok(()),
                ChannelState::Closed => {
                    // Closed by `disconnect()` (still registered) or already
                    // unsubscribed: make sure it is forgotten, nothing to send.
                    drop(state);
                    self.inner.client_sender.forget_channel(self);
                    return Ok(());
                }
                _ => *state = ChannelState::Leaving,
            }
        }
        let join_ref = self.inner.join_ref.read().await.clone();
        let sent = match join_ref {
            Some(jr) if self.inner.client_sender.is_connected() => {
                self.inner
                    .client_sender
                    .send_leave(&self.inner.topic, &jr)
                    .await
            }
            _ => Ok(()),
        };
        *self.inner.state.write().await = ChannelState::Closed;
        self.inner.client_sender.forget_channel(self);
        crate::client::notify_status(self, SubscriptionStatus::Closed, None).await;
        match sent {
            Err(RealtimeError::ConnectionClosed) => Ok(()),
            other => other,
        }
    }

    /// Update the access token for this channel (e.g., after token refresh).
    pub async fn update_access_token(&self, token: &str) -> Result<(), RealtimeError> {
        let state = *self.inner.state.read().await;
        if state != ChannelState::Joined {
            return Err(RealtimeError::InvalidChannelState {
                expected: ChannelState::Joined,
                actual: state,
            });
        }
        // Update stored join payload
        {
            let mut jp = self.inner.join_payload.write().await;
            jp.access_token = Some(token.to_string());
        }
        let join_ref = self.inner.join_ref.read().await;
        let join_ref = join_ref
            .as_deref()
            .ok_or_else(|| RealtimeError::Internal("No join_ref".to_string()))?;
        self.inner
            .client_sender
            .send_access_token(&self.inner.topic, token, join_ref)
            .await
    }
}
