use std::collections::HashMap;
use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;

use futures_util::future::{select, Either};
use serde_json::{json, Value};
use supabase_client_core::platform::{self, SpawnHandle};
use supabase_client_core::AccessToken;
use tokio::sync::{broadcast, oneshot, Mutex, Notify};
use tracing::{debug, error, info, trace, warn};

use crate::callback::Binding;
use crate::channel::{ChannelBuilder, RealtimeChannel};
use crate::error::RealtimeError;
use crate::presence;
use crate::protocol::{self, RefCounter};
use crate::transport::{self, WsMessage, WsRead, WsSink};
use crate::types::{
    BroadcastConfig, ChannelState, PhoenixMessage, PostgresChangePayload, PostgresChangesEvent,
    PostgresChangesFilter, PresenceDiff, RealtimeConfig, SubscriptionStatus,
};

// ── ClientSender ──────────────────────────────────────────────────────────────

/// Handle passed to channels for sending messages through the client's WebSocket.
///
/// Holds a weak reference: the client owns its channels, so a strong
/// reference back from each channel would form an `Arc` cycle and leak both.
/// Once every `RealtimeClient` handle is dropped, sends fail with
/// [`RealtimeError::ConnectionClosed`].
#[derive(Clone)]
pub struct ClientSender {
    inner: Weak<RealtimeClientInner>,
}

impl ClientSender {
    fn upgrade(&self) -> Result<Arc<RealtimeClientInner>, RealtimeError> {
        self.inner.upgrade().ok_or(RealtimeError::ConnectionClosed)
    }

    /// Whether the client exists and its WebSocket is up.
    pub(crate) fn is_connected(&self) -> bool {
        self.inner
            .upgrade()
            .is_some_and(|inner| inner.connected.load(Ordering::SeqCst))
    }

    /// Register a channel and send phx_join, waiting for acknowledgement.
    ///
    /// A join that times out keeps the channel registered (`Errored`, status
    /// `TimedOut`) and schedules a rejoin with backoff, like realtime-js'
    /// `rejoinTimer`; `Ok(())` is returned so the caller gets the channel
    /// handle. Every other failure (error reply, binding mismatch, lost
    /// connection, send failure) unregisters the channel and is returned.
    pub(crate) async fn subscribe_channel(
        &self,
        channel: RealtimeChannel,
        timeout_dur: Duration,
    ) -> Result<(), RealtimeError> {
        let inner = self.upgrade()?;
        let topic = channel.topic().to_string();

        // Check and register under one lock so two concurrent subscribes to
        // the same topic cannot both pass the check. The channel is stamped
        // with the current connection generation here, so the rejoin task
        // of a connection established just before does not take it for a
        // channel of an older connection and join it a second time.
        {
            let mut channels = inner.channels_mut();
            if channels.contains_key(&topic) {
                return Err(RealtimeError::ChannelAlreadyExists(topic));
            }
            channel
                .inner
                .join_gen
                .store(inner.conn_gen.load(Ordering::SeqCst), Ordering::SeqCst);
            channels.insert(topic.clone(), channel.clone());
        }
        drop(inner);

        match join_channel(&self.inner, &channel, timeout_dur).await {
            Ok(()) => Ok(()),
            Err(RealtimeError::SubscribeTimeout(_)) => {
                let inner = self.upgrade()?;
                if !inner.is_registered(&channel) {
                    // Withdrawn (unsubscribed / removed) while the join was
                    // in flight, like a late reply to a withdrawn join.
                    return Err(RealtimeError::ChannelNotFound(topic));
                }
                // `Errored` by `fail_join`: retry with backoff. Any other
                // state (closed by `disconnect()`) is left to the next
                // `connect()`, which rejoins every registered channel.
                if *channel.inner.state.read().await == ChannelState::Errored {
                    warn!(topic = %topic, "Channel join timed out; retrying with backoff");
                    schedule_rejoin(&inner, channel);
                }
                Ok(())
            }
            Err(e) => {
                if let Some(inner) = self.inner.upgrade() {
                    inner.unregister(&channel);
                }
                Err(e)
            }
        }
    }

    /// Remove a channel from the client's registry (if it is still the one
    /// registered under its topic).
    pub(crate) fn forget_channel(&self, channel: &RealtimeChannel) {
        if let Some(inner) = self.inner.upgrade() {
            inner.unregister(channel);
        }
    }

    /// Send a broadcast over the WebSocket. With `ack` set, wait that long
    /// for the server's reply.
    pub(crate) async fn send_broadcast(
        &self,
        topic: &str,
        event: &str,
        payload: Value,
        join_ref: &str,
        ack: Option<Duration>,
    ) -> Result<(), RealtimeError> {
        let inner = self.upgrade()?;
        let msg = protocol::build_broadcast(topic, event, payload, join_ref, &inner.ref_counter);
        let Some(ack_timeout) = ack else {
            return send_message(&inner, msg).await;
        };

        let ref_id = msg
            .msg_ref
            .clone()
            .ok_or_else(|| RealtimeError::Internal("broadcast without ref".to_string()))?;
        let (reply_tx, reply_rx) = oneshot::channel();
        inner.pending_replies().insert(ref_id.clone(), reply_tx);
        if let Err(e) = send_message(&inner, msg).await {
            inner.pending_replies().remove(&ref_id);
            return Err(e);
        }
        drop(inner);

        match platform::timeout(ack_timeout, reply_rx).await {
            Ok(Ok(reply)) => {
                if reply_status(&reply) == "ok" {
                    Ok(())
                } else {
                    Err(RealtimeError::ServerError(reply_error_reason(&reply)))
                }
            }
            // Reply sender dropped: the connection went away.
            Ok(Err(_)) => Err(RealtimeError::ConnectionClosed),
            Err(_) => {
                if let Some(inner) = self.inner.upgrade() {
                    inner.pending_replies().remove(&ref_id);
                }
                Err(RealtimeError::AckTimeout(ack_timeout))
            }
        }
    }

    /// Broadcast through the REST endpoint (`POST /realtime/v1/api/broadcast`):
    /// the fallback for a channel that is not joined (realtime-js does the
    /// same), [`RealtimeChannel::http_send`] and [`RealtimeClient::broadcast`].
    /// Bounded by `config.send_timeout`, like a WebSocket write.
    pub(crate) async fn send_broadcast_http(
        &self,
        sub_topic: &str,
        event: &str,
        payload: Value,
        is_private: bool,
    ) -> Result<(), RealtimeError> {
        let inner = self.upgrade()?;
        let timeout_dur = inner.config.send_timeout;
        let url = build_broadcast_http_url(&inner.config.url)?;
        let api_key = inner.config.api_key.clone();
        let token = inner
            .current_access_token()
            .unwrap_or_else(|| api_key.clone());
        let body = json!({
            "messages": [{
                "topic": sub_topic,
                "event": event,
                "payload": payload,
                "private": is_private,
            }]
        });
        let request = inner
            .http_client()?
            .post(url)
            .header("apikey", api_key)
            .header("Authorization", format!("Bearer {token}"))
            .json(&body)
            .send();
        drop(inner);

        debug!(topic = sub_topic, event, "Sending broadcast over HTTP");
        let response = platform::timeout(timeout_dur, request)
            .await
            .map_err(|_| RealtimeError::SendTimeout(timeout_dur))??;
        let status = response.status();
        if status.is_success() {
            Ok(())
        } else {
            Err(RealtimeError::ServerError(format!(
                "broadcast rejected with HTTP {status}"
            )))
        }
    }

    pub(crate) async fn send_presence_track(
        &self,
        topic: &str,
        payload: Value,
        join_ref: &str,
    ) -> Result<(), RealtimeError> {
        let inner = self.upgrade()?;
        let msg = protocol::build_presence_track(topic, payload, join_ref, &inner.ref_counter);
        send_message(&inner, msg).await
    }

    pub(crate) async fn send_presence_untrack(
        &self,
        topic: &str,
        join_ref: &str,
    ) -> Result<(), RealtimeError> {
        let inner = self.upgrade()?;
        let msg = protocol::build_presence_untrack(topic, join_ref, &inner.ref_counter);
        send_message(&inner, msg).await
    }

    pub(crate) async fn send_leave(
        &self,
        topic: &str,
        join_ref: &str,
    ) -> Result<(), RealtimeError> {
        let inner = self.upgrade()?;
        let msg = protocol::build_leave(topic, join_ref, &inner.ref_counter);
        send_message(&inner, msg).await
    }

    pub(crate) async fn send_access_token(
        &self,
        topic: &str,
        token: &str,
        join_ref: &str,
    ) -> Result<(), RealtimeError> {
        let inner = self.upgrade()?;
        let msg = protocol::build_access_token(topic, token, join_ref, &inner.ref_counter);
        send_message(&inner, msg).await
    }
}

/// Write one message to the WebSocket, bounded by `config.send_timeout`
/// (the wait for the sink lock included, so one stalled write cannot block
/// the heartbeat forever). A timed-out write means the connection is dead:
/// the reader is told to reconnect.
async fn send_message(
    inner: &RealtimeClientInner,
    msg: PhoenixMessage,
) -> Result<(), RealtimeError> {
    let text = serde_json::to_string(&msg)?;
    let send_timeout = inner.config.send_timeout;
    let send = async {
        let mut ws = inner.ws_write.lock().await;
        let sink = ws.as_mut().ok_or(RealtimeError::ConnectionClosed)?;
        trace!(topic = %msg.topic, event = %msg.event, "Sending WS message");
        transport::send_text(sink, text).await
    };
    match platform::timeout(send_timeout, send).await {
        Ok(result) => result,
        Err(_) => {
            warn!(
                topic = %msg.topic,
                event = %msg.event,
                "WebSocket send timed out; dropping connection to reconnect"
            );
            inner.force_reconnect.notify_waiters();
            Err(RealtimeError::SendTimeout(send_timeout))
        }
    }
}

fn reply_status(reply: &PhoenixMessage) -> &str {
    reply
        .payload
        .get("status")
        .and_then(|s| s.as_str())
        .unwrap_or("")
}

/// Human-readable reason of an error reply: `response.reason`, otherwise
/// the whole response.
fn reply_error_reason(reply: &PhoenixMessage) -> String {
    let response = reply.payload.get("response");
    response
        .and_then(|r| r.get("reason"))
        .and_then(|r| r.as_str())
        .map(str::to_owned)
        .or_else(|| {
            response
                .filter(|r| !r.is_null() && r.as_object().is_none_or(|o| !o.is_empty()))
                .map(|r| r.to_string())
        })
        .unwrap_or_else(|| "unknown".to_string())
}

// ── Join ──────────────────────────────────────────────────────────────────────

/// Send `phx_join` for a registered channel and wait for the reply.
///
/// Used for the first subscribe and for every rejoin, so both store the new
/// `join_ref`, register the pending reply, rebuild the postgres_changes id
/// map and move the channel to `Joined`. The join payload carries the
/// client's current access token (see
/// [`RealtimeClientInner::managed_access_token`]).
///
/// The client is held only while sending and after the reply, so a join
/// waiting for its reply does not keep a dropped client alive.
async fn join_channel(
    weak: &Weak<RealtimeClientInner>,
    channel: &RealtimeChannel,
    timeout_dur: Duration,
) -> Result<(), RealtimeError> {
    let inner = weak.upgrade().ok_or(RealtimeError::ConnectionClosed)?;
    let topic = channel.topic().to_string();
    if !inner.is_registered(channel) {
        return Err(RealtimeError::ChannelNotFound(topic));
    }

    let join_payload = {
        let mut jp = channel.inner.join_payload.write().await;
        if let Some(token) = inner.managed_access_token() {
            jp.access_token = Some(token);
        }
        jp.clone()
    };

    {
        let mut state = channel.inner.state.write().await;
        if *state == ChannelState::Leaving {
            return Err(RealtimeError::InvalidChannelState {
                expected: ChannelState::Joining,
                actual: ChannelState::Leaving,
            });
        }
        *state = ChannelState::Joining;
    }

    let join_msg = protocol::build_join(&topic, &join_payload, &inner.ref_counter);
    let join_ref = join_msg
        .join_ref
        .clone()
        .ok_or_else(|| RealtimeError::Internal("join message without join_ref".to_string()))?;
    *channel.inner.join_ref.write().await = Some(join_ref.clone());
    channel
        .inner
        .join_gen
        .store(inner.conn_gen.load(Ordering::SeqCst), Ordering::SeqCst);

    let (reply_tx, reply_rx) = oneshot::channel();
    inner.pending_replies().insert(join_ref.clone(), reply_tx);

    if let Err(e) = send_message(&inner, join_msg).await {
        inner.pending_replies().remove(&join_ref);
        fail_join(channel, &join_ref).await;
        return Err(e);
    }
    drop(inner);

    match platform::timeout(timeout_dur, reply_rx).await {
        Ok(Ok(reply)) => {
            let Some(inner) = weak.upgrade() else {
                fail_join(channel, &join_ref).await;
                return Err(RealtimeError::ConnectionClosed);
            };
            // The channel may have been unsubscribed / removed, or rejoined
            // by a newer join, while this join was in flight: its reply then
            // must not revive it (no `Joined`, no `Subscribed` callback).
            if !is_current_join(&inner, channel, &join_ref).await {
                debug!(topic = %topic, "Ignoring join reply for a withdrawn join");
                return Err(RealtimeError::ChannelNotFound(topic));
            }

            if reply_status(&reply) != "ok" {
                let reason = reply_error_reason(&reply);
                *channel.inner.state.write().await = ChannelState::Errored;
                notify_status(
                    channel,
                    SubscriptionStatus::ChannelError,
                    Some(RealtimeError::ServerError(reason.clone())),
                )
                .await;
                return Err(RealtimeError::ServerError(reason));
            }

            if let Err(reason) = apply_join_reply(channel, &reply).await {
                // Like realtime-js: leave the server-side channel we cannot
                // route events for, and report the mismatch.
                *channel.inner.state.write().await = ChannelState::Errored;
                let leave = protocol::build_leave(&topic, &join_ref, &inner.ref_counter);
                let _ = send_message(&inner, leave).await;
                notify_status(
                    channel,
                    SubscriptionStatus::ChannelError,
                    Some(RealtimeError::ServerError(reason.clone())),
                )
                .await;
                return Err(RealtimeError::ServerError(reason));
            }

            *channel.inner.state.write().await = ChannelState::Joined;
            channel.inner.cancel_rejoin();

            // A token change (`set_auth`, a refresh in the followed session)
            // that landed while this join was in flight only updated the
            // stored payload (the channel was not `Joined` yet) and may
            // already be recorded as synced: the server-side channel still
            // holds the token this join carried. Push the current one now.
            if let Some(current) = inner.managed_access_token() {
                if join_payload.access_token.as_deref() != Some(current.as_str()) {
                    debug!(topic = %topic, "Access token changed during the join; pushing it");
                    channel.inner.join_payload.write().await.access_token = Some(current.clone());
                    let msg = protocol::build_access_token(
                        &topic,
                        &current,
                        &join_ref,
                        &inner.ref_counter,
                    );
                    if let Err(e) = send_message(&inner, msg).await {
                        warn!(
                            topic = %topic,
                            error = %e,
                            "Failed to push the access token after the join"
                        );
                        // Let the next heartbeat's sync retry it.
                        *inner.synced_token() = None;
                    }
                }
            }

            notify_status(channel, SubscriptionStatus::Subscribed, None).await;
            Ok(())
        }
        Ok(Err(_)) => {
            // Reply sender dropped: the connection went away.
            fail_join(channel, &join_ref).await;
            Err(RealtimeError::ConnectionClosed)
        }
        Err(_) => {
            if let Some(inner) = weak.upgrade() {
                inner.pending_replies().remove(&join_ref);
            }
            if fail_join(channel, &join_ref).await {
                notify_status(channel, SubscriptionStatus::TimedOut, None).await;
            }
            Err(RealtimeError::SubscribeTimeout(timeout_dur))
        }
    }
}

/// Whether `join_ref` is still the channel's in-flight join: registered,
/// `Joining`, and not replaced by a newer join.
async fn is_current_join(
    inner: &RealtimeClientInner,
    channel: &RealtimeChannel,
    join_ref: &str,
) -> bool {
    inner.is_registered(channel)
        && *channel.inner.state.read().await == ChannelState::Joining
        && channel.inner.join_ref.read().await.as_deref() == Some(join_ref)
}

/// Mark the in-flight join `join_ref` as failed (`Errored`), unless the
/// channel moved on meanwhile (unsubscribed, closed by `disconnect()`, or
/// rejoined). Returns whether the state was changed.
async fn fail_join(channel: &RealtimeChannel, join_ref: &str) -> bool {
    if channel.inner.join_ref.read().await.as_deref() != Some(join_ref) {
        return false;
    }
    let mut state = channel.inner.state.write().await;
    if *state != ChannelState::Joining {
        return false;
    }
    *state = ChannelState::Errored;
    true
}

/// Validate an `ok` join reply against the channel's postgres_changes
/// bindings and rebuild the server-id → binding map. Idempotent: the reader
/// applies it before forwarding the reply (so events that follow the reply
/// on the wire are routed), and the join task applies it again to decide
/// the outcome. On a mismatch the map is cleared and the reason returned.
async fn apply_join_reply(channel: &RealtimeChannel, reply: &PhoenixMessage) -> Result<(), String> {
    let filters = channel
        .inner
        .join_payload
        .read()
        .await
        .config
        .postgres_changes
        .clone();
    let server = reply
        .payload
        .get("response")
        .and_then(|r| r.get("postgres_changes"))
        .and_then(|pc| pc.as_array());
    let result = match_server_bindings(&filters, server);
    let mut id_map = channel.inner.pg_change_id_map.write().await;
    match result {
        Ok(map) => {
            *id_map = map;
            Ok(())
        }
        Err(reason) => {
            id_map.clear();
            Err(reason)
        }
    }
}

const BINDING_MISMATCH: &str = "mismatch between server and client bindings for postgres changes";

/// Match the server's `postgres_changes` list (join reply) against the
/// client's filters by position, as realtime-js does, and collect the
/// server ids. The server echoes event/schema/table/filter with an `id`
/// added; every field must agree. No list from the server means no
/// postgres_changes bindings to validate.
fn match_server_bindings(
    client: &[PostgresChangesFilter],
    server: Option<&Vec<Value>>,
) -> Result<HashMap<u64, usize>, String> {
    let mut id_map = HashMap::new();
    let Some(server) = server else {
        return Ok(id_map);
    };
    let field = |entry: &Value, name: &str| -> Option<String> {
        entry.get(name).and_then(|v| v.as_str()).map(str::to_owned)
    };
    // `None` and `"*"` both mean "all tables"; an absent filter is no filter.
    let norm = |v: Option<String>| v.filter(|s| !s.is_empty() && s != "*");

    for (index, filter) in client.iter().enumerate() {
        let Some(entry) = server.get(index) else {
            return Err(BINDING_MISMATCH.to_string());
        };
        let event_ok = field(entry, "event").is_some_and(|e| e.eq_ignore_ascii_case(&filter.event));
        let schema_ok = field(entry, "schema").is_some_and(|s| s == filter.schema);
        let table_ok = norm(field(entry, "table")) == norm(filter.table.clone());
        let filter_ok = norm(field(entry, "filter")) == norm(filter.filter.clone());
        if !(event_ok && schema_ok && table_ok && filter_ok) {
            warn!(
                index,
                client = ?filter,
                server = %entry,
                "postgres_changes binding returned by the server does not match the client's"
            );
            return Err(BINDING_MISMATCH.to_string());
        }
        if let Some(server_id) = entry.get("id").and_then(|id| id.as_u64()) {
            id_map.insert(server_id, index);
        }
    }
    Ok(id_map)
}

/// Run a user callback, containing a panic so the reader task survives it.
fn guarded<F: FnOnce()>(topic: &str, callback: &str, f: F) {
    if panic::catch_unwind(AssertUnwindSafe(f)).is_err() {
        error!(
            topic,
            callback,
            "Realtime callback panicked; the panic was caught and the reader keeps running"
        );
    }
}

pub(crate) async fn notify_status(
    channel: &RealtimeChannel,
    status: SubscriptionStatus,
    error: Option<RealtimeError>,
) {
    let status_cb = channel.inner.registry.status_callback.read().await.clone();
    if let Some(cb) = status_cb {
        guarded(channel.topic(), "status", || cb(status, error));
    }
}

// ── RealtimeClient ────────────────────────────────────────────────────────────

/// Background tasks of the current connection.
#[derive(Default)]
struct Tasks {
    reader: Option<SpawnHandle>,
    heartbeat: Option<SpawnHandle>,
}

impl Tasks {
    fn abort_all(&mut self) {
        if let Some(mut h) = self.reader.take() {
            abort_task(&mut h);
        }
        if let Some(mut h) = self.heartbeat.take() {
            abort_task(&mut h);
        }
    }
}

/// `SpawnHandle::abort` takes `&mut self` on wasm and `&self` natively.
fn abort_task(handle: &mut SpawnHandle) {
    handle.abort();
}

struct RealtimeClientInner {
    config: RealtimeConfig,
    ws_write: Mutex<Option<WsSink>>,
    /// Registered channels by topic. A std lock, never held across an
    /// `.await`, so `RealtimeClient::channels()` can read it synchronously.
    channels: std::sync::RwLock<HashMap<String, RealtimeChannel>>,
    ref_counter: RefCounter,
    /// Waiters for `phx_reply` by `ref` (joins, acknowledged broadcasts).
    pending_replies: std::sync::Mutex<HashMap<String, oneshot::Sender<PhoenixMessage>>>,
    connected: AtomicBool,
    intentional_disconnect: AtomicBool,
    shutdown_tx: broadcast::Sender<()>,
    /// User access token set with `set_auth`, used by new channels and rejoins.
    access_token: std::sync::RwLock<Option<String>>,
    /// Shared session slot followed by clients created with
    /// `SupabaseClient::realtime()` (see `RealtimeClient::with_session_token`).
    session_token: std::sync::RwLock<Option<AccessToken>>,
    /// Token last applied to the registered channels by `sync_access_token`.
    synced_token: std::sync::Mutex<Option<String>>,
    /// Incremented for every established WebSocket connection; a heartbeat
    /// task exits when it no longer matches the generation it was started for.
    conn_gen: AtomicU64,
    /// Generation of the running reader loop (0 = none).
    reader_gen: AtomicU64,
    /// `ref` of the last heartbeat not yet acknowledged by the server.
    pending_heartbeat: std::sync::Mutex<Option<String>>,
    /// Wakes the reader loop to drop a connection that stopped answering
    /// heartbeats (or accepting writes), so it reconnects. Shared with the
    /// reader task, which holds the client weakly.
    force_reconnect: Arc<Notify>,
    /// Handles of the background tasks, aborted on reconnect/disconnect/drop.
    tasks: std::sync::Mutex<Tasks>,
    /// Serializes `connect()` and `disconnect()`.
    connect_lock: Mutex<()>,
    /// Client for the HTTP broadcast fallback: the `SupabaseClient`'s
    /// transport when created through it, else built on first use.
    http: OnceLock<supabase_client_core::HttpClient>,
}

impl RealtimeClientInner {
    /// The user JWT to use: the one set with `set_auth`, otherwise the one in
    /// the followed session slot.
    fn current_access_token(&self) -> Option<String> {
        self.access_token
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .or_else(|| self.session_slot().and_then(|slot| slot.get()))
    }

    fn session_slot(&self) -> Option<AccessToken> {
        self.session_token
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// The token the client manages for its channels, if it manages one:
    /// the user JWT when there is one; when following a session slot, the
    /// API key after sign-out. `None` (no `set_auth`, no session slot) leaves
    /// each channel's join token as it is.
    fn managed_access_token(&self) -> Option<String> {
        self.current_access_token()
            .or_else(|| self.session_slot().map(|_| self.config.api_key.clone()))
    }

    fn synced_token(&self) -> std::sync::MutexGuard<'_, Option<String>> {
        self.synced_token.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn tasks(&self) -> std::sync::MutexGuard<'_, Tasks> {
        self.tasks.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn pending_heartbeat(&self) -> std::sync::MutexGuard<'_, Option<String>> {
        self.pending_heartbeat
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    fn pending_replies(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<String, oneshot::Sender<PhoenixMessage>>> {
        self.pending_replies
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    fn channels(&self) -> std::sync::RwLockReadGuard<'_, HashMap<String, RealtimeChannel>> {
        self.channels.read().unwrap_or_else(|e| e.into_inner())
    }

    fn channels_mut(&self) -> std::sync::RwLockWriteGuard<'_, HashMap<String, RealtimeChannel>> {
        self.channels.write().unwrap_or_else(|e| e.into_inner())
    }

    fn channel_list(&self) -> Vec<RealtimeChannel> {
        self.channels().values().cloned().collect()
    }

    fn channel_by_topic(&self, topic: &str) -> Option<RealtimeChannel> {
        self.channels().get(topic).cloned()
    }

    /// Whether `channel` is the entry registered under its topic.
    fn is_registered(&self, channel: &RealtimeChannel) -> bool {
        self.channels()
            .get(channel.topic())
            .is_some_and(|c| Arc::ptr_eq(&c.inner, &channel.inner))
    }

    /// Remove `channel` from the registry if it is the entry under its topic.
    fn unregister(&self, channel: &RealtimeChannel) {
        let mut channels = self.channels_mut();
        if channels
            .get(channel.topic())
            .is_some_and(|c| Arc::ptr_eq(&c.inner, &channel.inner))
        {
            channels.remove(channel.topic());
        }
    }

    fn http_client(&self) -> Result<supabase_client_core::HttpClient, RealtimeError> {
        if let Some(client) = self.http.get() {
            return Ok(client.clone());
        }
        let client = supabase_client_core::HttpClient::standalone(Default::default())?;
        Ok(self.http.get_or_init(|| client).clone())
    }
}

impl Drop for RealtimeClientInner {
    /// The last `RealtimeClient` handle is gone (background tasks hold the
    /// client weakly, so they cannot keep it alive): stop the tasks and
    /// close the socket instead of leaking both.
    fn drop(&mut self) {
        self.tasks
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
            .abort_all();
        for channel in self
            .channels
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
            .values()
        {
            channel.inner.cancel_rejoin();
        }
        if let Some(sink) = self.ws_write.get_mut().take() {
            transport::close_detached(sink);
        }
    }
}

/// Client for Supabase Realtime WebSocket connections.
///
/// Wraps `Arc<Inner>`: cheaply cloneable, and `Send + Sync` on native
/// targets. On wasm32 it is neither (it owns a `web_sys::WebSocket`), like
/// every value that holds a JS object.
///
/// Dropping the last handle stops the background tasks and closes the
/// socket; channel handles do not keep the client alive.
#[derive(Clone)]
pub struct RealtimeClient {
    inner: Arc<RealtimeClientInner>,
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
        if config.api_key.is_empty() {
            return Err(RealtimeError::InvalidConfig(
                "API key must not be empty".to_string(),
            ));
        }

        let (shutdown_tx, _) = broadcast::channel(1);

        // wasm32 is single-threaded and some fields are deliberately not Send/Sync
        // there (the browser WebSocket and task handles);
        // on native targets the inner struct is Send + Sync.
        #[cfg_attr(target_arch = "wasm32", allow(clippy::arc_with_non_send_sync))]
        Ok(Self {
            inner: Arc::new(RealtimeClientInner {
                config,
                ws_write: Mutex::new(None),
                channels: std::sync::RwLock::new(HashMap::new()),
                ref_counter: RefCounter::new(),
                pending_replies: std::sync::Mutex::new(HashMap::new()),
                connected: AtomicBool::new(false),
                intentional_disconnect: AtomicBool::new(false),
                shutdown_tx,
                access_token: std::sync::RwLock::new(None),
                session_token: std::sync::RwLock::new(None),
                synced_token: std::sync::Mutex::new(None),
                conn_gen: AtomicU64::new(0),
                reader_gen: AtomicU64::new(0),
                pending_heartbeat: std::sync::Mutex::new(None),
                force_reconnect: Arc::new(Notify::new()),
                tasks: std::sync::Mutex::new(Tasks::default()),
                connect_lock: Mutex::new(()),
                http: OnceLock::new(),
            }),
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
    /// Establishes the WebSocket connection and starts background reader,
    /// heartbeat, and auto-reconnect tasks. Channels that are still
    /// registered (for example after `disconnect()`) are rejoined.
    ///
    /// Calling `connect()` while already connected (or while the client is
    /// reconnecting on its own) is a no-op.
    pub async fn connect(&self) -> Result<(), RealtimeError> {
        let _guard = self.inner.connect_lock.lock().await;
        if self.inner.reader_gen.load(Ordering::SeqCst) != 0 {
            debug!("Already connected to Supabase Realtime");
            return Ok(());
        }

        self.inner
            .intentional_disconnect
            .store(false, Ordering::SeqCst);

        let ws_url = build_ws_url(&self.inner.config.url, &self.inner.config.api_key)?;
        debug!(url = %redact_url_query(&ws_url), "Connecting to Supabase Realtime");

        let (write, read) = transport::connect_ws(&self.inner.config, &ws_url).await?;
        *self.inner.ws_write.lock().await = Some(write);
        self.inner.connected.store(true, Ordering::SeqCst);

        // Spawn the reconnection-aware reader loop. It holds the client
        // weakly: dropping the last handle must stop it, not the reverse.
        let reader_gen = self.inner.conn_gen.load(Ordering::SeqCst) + 1;
        self.inner.reader_gen.store(reader_gen, Ordering::SeqCst);
        let weak = Arc::downgrade(&self.inner);
        let reader = platform::spawn(run_reader_loop(weak, read, ws_url, reader_gen));
        {
            let mut tasks = self.inner.tasks();
            tasks.abort_all();
            tasks.reader = Some(reader);
        }

        on_connected(&self.inner);

        debug!("Connected to Supabase Realtime");
        Ok(())
    }

    /// Disconnect from the Realtime server.
    ///
    /// Registered channels are marked `Closed` and their status callbacks
    /// get `Closed`; they stay registered and are rejoined by the next
    /// [`connect`](Self::connect). Use [`remove_channel`](Self::remove_channel)
    /// or [`RealtimeChannel::unsubscribe`] to drop them for good.
    pub async fn disconnect(&self) -> Result<(), RealtimeError> {
        let _guard = self.inner.connect_lock.lock().await;
        debug!("Disconnecting from Supabase Realtime");
        self.inner
            .intentional_disconnect
            .store(true, Ordering::SeqCst);
        // Signal background tasks to stop, and abort them in case they are
        // not currently waiting on the shutdown signal.
        let _ = self.inner.shutdown_tx.send(());
        self.inner.tasks().abort_all();
        self.inner.reader_gen.store(0, Ordering::SeqCst);
        self.inner.connected.store(false, Ordering::SeqCst);
        *self.inner.pending_heartbeat() = None;

        // Close WebSocket
        {
            let mut ws = self.inner.ws_write.lock().await;
            if let Some(sink) = ws.as_mut() {
                let _ = transport::send_close(sink).await;
            }
            *ws = None;
        }

        // Clear pending replies (their waiters get `ConnectionClosed`).
        self.inner.pending_replies().clear();

        // Close the channels (kept registered so connect() rejoins them).
        for channel in self.inner.channel_list() {
            channel.inner.cancel_rejoin();
            let changed = {
                let mut state = channel.inner.state.write().await;
                if matches!(*state, ChannelState::Closed | ChannelState::Leaving) {
                    false
                } else {
                    *state = ChannelState::Closed;
                    true
                }
            };
            if changed {
                notify_status(&channel, SubscriptionStatus::Closed, None).await;
            }
        }

        Ok(())
    }

    /// Create a ChannelBuilder for the given name.
    ///
    /// The topic will be `"realtime:<name>"`. The channel joins with the
    /// access token set by [`set_auth`](Self::set_auth) or found in the
    /// followed session slot, otherwise the API key.
    pub fn channel(&self, name: &str) -> ChannelBuilder {
        let topic = format!("realtime:{}", name);
        let access_token = self
            .inner
            .current_access_token()
            .unwrap_or_else(|| self.inner.config.api_key.clone());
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
            access_token: Some(access_token),
            client_sender: ClientSender {
                inner: Arc::downgrade(&self.inner),
            },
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
        let result = channel.unsubscribe().await;
        // `unsubscribe` forgets the channel through its own client handle;
        // this keeps the guarantee for a channel of a client whose handle
        // is gone.
        self.inner.unregister(channel);
        result
    }

    /// Remove all channels (see [`remove_channel`](Self::remove_channel)).
    ///
    /// Every channel is removed even if one leave fails to send; the first
    /// such error is returned.
    pub async fn remove_all_channels(&self) -> Result<(), RealtimeError> {
        let mut first_err = None;
        for ch in self.inner.channel_list() {
            if let Err(e) = self.remove_channel(&ch).await {
                first_err.get_or_insert(e);
            }
        }
        first_err.map_or(Ok(()), Err)
    }

    /// Get a list of all registered channels.
    pub fn channels(&self) -> Vec<RealtimeChannel> {
        self.inner.channel_list()
    }

    /// Set the access token (user JWT) used for realtime authorization.
    ///
    /// The token is stored: channels created afterwards join with it, and
    /// every channel rejoined after a reconnect uses it. If connected, it is
    /// also pushed to the server for each joined channel; a channel it could
    /// not be pushed to is retried on the next heartbeat. Works while
    /// disconnected too (it is then only stored).
    ///
    /// Mirrors `supabase.realtime.setAuth(token)`.
    pub async fn set_auth(&self, token: &str) -> Result<(), RealtimeError> {
        *self
            .inner
            .access_token
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(token.to_string());
        let result = apply_access_token(&self.inner, token).await;
        if result.is_ok() {
            *self.inner.synced_token() = Some(token.to_string());
        }
        result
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
        ClientSender {
            inner: Arc::downgrade(&self.inner),
        }
        .send_broadcast_http(topic, event, payload, false)
        .await
    }

    /// Check if the client is currently connected.
    pub fn is_connected(&self) -> bool {
        self.inner.connected.load(Ordering::SeqCst)
    }
}

/// Put `token` in every registered channel's join payload and, if connected,
/// push it to the server for each joined channel. Best effort per channel:
/// every channel is attempted, the first failure is returned.
async fn apply_access_token(inner: &RealtimeClientInner, token: &str) -> Result<(), RealtimeError> {
    let mut first_error = None;
    for channel in inner.channel_list() {
        channel.inner.join_payload.write().await.access_token = Some(token.to_string());
        if !inner.connected.load(Ordering::SeqCst) {
            continue;
        }
        let state = *channel.inner.state.read().await;
        if state != ChannelState::Joined {
            continue;
        }
        let join_ref = channel.inner.join_ref.read().await.clone();
        let Some(jr) = join_ref else { continue };
        let msg = protocol::build_access_token(channel.topic(), token, &jr, &inner.ref_counter);
        if let Err(e) = send_message(inner, msg).await {
            warn!(topic = %channel.topic(), error = %e, "Failed to push the access token");
            first_error.get_or_insert(e);
        }
    }
    match first_error {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Apply the managed access token to the channels if it changed since the
/// last successful sync (token refresh, sign-in or sign-out in the followed
/// session). Called on every heartbeat; a failed push is retried on the
/// next one because the token is only recorded as synced after success.
async fn sync_access_token(inner: &RealtimeClientInner) -> Result<(), RealtimeError> {
    let Some(token) = inner.managed_access_token() else {
        return Ok(());
    };
    if inner.synced_token().as_deref() == Some(token.as_str()) {
        return Ok(());
    }
    debug!("Access token changed; updating realtime channels");
    apply_access_token(inner, &token).await?;
    *inner.synced_token() = Some(token);
    Ok(())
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
        .append_pair("vsn", "1.0.0");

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

/// Strip the query string from a URL before logging it: the realtime URL
/// carries the API key as `?apikey=...`.
pub(crate) fn redact_url_query(url: &str) -> &str {
    url.split_once('?').map_or(url, |(base, _query)| base)
}

// ── Connection Helpers ────────────────────────────────────────────────────────

/// Bookkeeping for a freshly established connection: bump the connection
/// generation, reset heartbeat tracking, replace the heartbeat task and
/// rejoin registered channels.
fn on_connected(inner: &Arc<RealtimeClientInner>) {
    let conn_gen = inner.conn_gen.fetch_add(1, Ordering::SeqCst) + 1;
    *inner.pending_heartbeat() = None;
    let heartbeat = spawn_heartbeat(
        Arc::downgrade(inner),
        conn_gen,
        inner.shutdown_tx.subscribe(),
        inner.config.heartbeat_interval,
    );
    {
        let mut tasks = inner.tasks();
        if let Some(mut old) = tasks.heartbeat.replace(heartbeat) {
            abort_task(&mut old);
        }
    }
    rejoin_channels(inner);
}

/// Resets `reader_gen` when the reader loop ends for any reason (normal
/// exit, panic, abort), so `connect()` does not report "already connected"
/// for a reader that is gone.
struct ReaderGuard {
    inner: Weak<RealtimeClientInner>,
    reader_gen: u64,
}

impl Drop for ReaderGuard {
    fn drop(&mut self) {
        if let Some(inner) = self.inner.upgrade() {
            let _ = inner.reader_gen.compare_exchange(
                self.reader_gen,
                0,
                Ordering::SeqCst,
                Ordering::SeqCst,
            );
        }
    }
}

enum ReadOutcome {
    /// `disconnect()` asked the reader to stop.
    Shutdown,
    /// The last client handle was dropped.
    ClientDropped,
    /// The connection is gone (closed, errored, or declared dead).
    Lost,
}

/// Run the reader loop with auto-reconnect support.
///
/// Reads from the WebSocket, handling messages. On disconnect (if not
/// intentional), attempts reconnection with backoff and rejoins channels on
/// success. Holds the client weakly, upgrading per message, so the loop
/// cannot keep a dropped client (and its socket) alive.
async fn run_reader_loop(
    weak: Weak<RealtimeClientInner>,
    initial_read: WsRead,
    ws_url: String,
    reader_gen: u64,
) {
    let _guard = ReaderGuard {
        inner: weak.clone(),
        reader_gen,
    };
    let (mut shutdown_rx, force_reconnect, config) = {
        let Some(inner) = weak.upgrade() else { return };
        (
            inner.shutdown_tx.subscribe(),
            Arc::clone(&inner.force_reconnect),
            inner.config.clone(),
        )
    };
    let mut read = initial_read;

    loop {
        // Read messages until disconnect
        let outcome =
            read_until_disconnect(&weak, &mut read, &mut shutdown_rx, &force_reconnect).await;
        match outcome {
            ReadOutcome::Shutdown | ReadOutcome::ClientDropped => break,
            ReadOutcome::Lost => {}
        }

        {
            let Some(inner) = weak.upgrade() else { break };
            if inner.intentional_disconnect.load(Ordering::SeqCst) {
                break;
            }
            // The connection is gone: drop the dead sink and fail outstanding
            // replies (their waiters get `ConnectionClosed`).
            inner.connected.store(false, Ordering::SeqCst);
            if let Some(mut sink) = inner.ws_write.lock().await.take() {
                let _ = transport::send_close(&mut sink).await;
            }
            inner.pending_replies().clear();
            *inner.pending_heartbeat() = None;
        }

        // Attempt auto-reconnect with backoff
        match attempt_reconnect(&weak, &config, &ws_url).await {
            Some(new_read) => {
                read = new_read;
                let Some(inner) = weak.upgrade() else { break };
                on_connected(&inner);
            }
            None => {
                // Gave up (max attempts) or the client is gone.
                if let Some(inner) = weak.upgrade() {
                    notify_all_channels_errored(&inner).await;
                }
                break;
            }
        }
    }
}

/// Read messages from the WebSocket until it disconnects or shutdown is signaled.
async fn read_until_disconnect(
    weak: &Weak<RealtimeClientInner>,
    read: &mut WsRead,
    shutdown_rx: &mut broadcast::Receiver<()>,
    force_reconnect: &Notify,
) -> ReadOutcome {
    loop {
        // Use futures_util::select instead of tokio::select! for WASM compatibility
        let recv_fut = transport::recv_message(read);
        let shutdown_fut = shutdown_rx.recv();
        let dead_fut = force_reconnect.notified();

        futures_util::pin_mut!(recv_fut);
        futures_util::pin_mut!(shutdown_fut);
        futures_util::pin_mut!(dead_fut);

        match select(recv_fut, select(shutdown_fut, dead_fut)).await {
            Either::Left((msg, _)) => {
                let Some(inner) = weak.upgrade() else {
                    return ReadOutcome::ClientDropped;
                };
                match msg {
                    Some(Ok(WsMessage::Text(text))) => {
                        handle_message(&inner, &text).await;
                    }
                    Some(Ok(WsMessage::Close)) => {
                        debug!("WebSocket closed by server");
                        inner.connected.store(false, Ordering::SeqCst);
                        return ReadOutcome::Lost;
                    }
                    Some(Err(e)) => {
                        warn!(error = %e, "WebSocket read error");
                        inner.connected.store(false, Ordering::SeqCst);
                        return ReadOutcome::Lost;
                    }
                    None => {
                        debug!("WebSocket stream ended");
                        inner.connected.store(false, Ordering::SeqCst);
                        return ReadOutcome::Lost;
                    }
                }
            }
            Either::Right((Either::Left(_), _)) => {
                debug!("Reader task shutting down");
                return ReadOutcome::Shutdown;
            }
            Either::Right((Either::Right(_), _)) => {
                warn!("Connection declared dead (heartbeat or send); reconnecting");
                if let Some(inner) = weak.upgrade() {
                    inner.connected.store(false, Ordering::SeqCst);
                }
                return ReadOutcome::Lost;
            }
        }
    }
}

/// Spawn a heartbeat task for connection generation `conn_gen`.
///
/// Every interval it checks that the previous heartbeat was acknowledged;
/// if not, the connection is considered dead and the reader is told to
/// reconnect. The task exits as soon as a newer connection replaces it, or
/// the client is dropped (it holds the client weakly).
fn spawn_heartbeat(
    weak: Weak<RealtimeClientInner>,
    conn_gen: u64,
    mut shutdown_rx: broadcast::Receiver<()>,
    heartbeat_interval: Duration,
) -> SpawnHandle {
    platform::spawn(async move {
        loop {
            // Sleep for heartbeat interval, racing against shutdown
            let sleep_fut = platform::sleep(heartbeat_interval);
            let shutdown_fut = shutdown_rx.recv();
            futures_util::pin_mut!(sleep_fut);
            futures_util::pin_mut!(shutdown_fut);

            match select(sleep_fut, shutdown_fut).await {
                Either::Left(_) => {
                    let Some(inner) = weak.upgrade() else { break };
                    if inner.conn_gen.load(Ordering::SeqCst) != conn_gen
                        || !inner.connected.load(Ordering::SeqCst)
                    {
                        break;
                    }
                    if inner.pending_heartbeat().is_some() {
                        warn!("Previous heartbeat was not acknowledged");
                        inner.force_reconnect.notify_waiters();
                        continue;
                    }
                    let heartbeat = protocol::build_heartbeat(&inner.ref_counter);
                    *inner.pending_heartbeat() = heartbeat.msg_ref.clone();
                    if let Err(e) = send_message(&inner, heartbeat).await {
                        warn!(error = %e, "Heartbeat send failed");
                        inner.force_reconnect.notify_waiters();
                        continue;
                    }
                    trace!("Heartbeat sent");
                    if let Err(e) = sync_access_token(&inner).await {
                        warn!(error = %e, "Failed to push the refreshed access token");
                    }
                }
                Either::Right(_) => {
                    debug!("Heartbeat task shutting down");
                    break;
                }
            }
        }
    })
}

/// Attempt to reconnect with the configured backoff, forever unless
/// `reconnect.max_attempts` is set. Returns the new read half on success, or
/// `None` when giving up or when the client was dropped meanwhile.
async fn attempt_reconnect(
    weak: &Weak<RealtimeClientInner>,
    config: &RealtimeConfig,
    ws_url: &str,
) -> Option<WsRead> {
    let mut attempt: u32 = 0;
    loop {
        if config
            .reconnect
            .max_attempts
            .is_some_and(|max| attempt >= max)
        {
            warn!(attempts = attempt, "All reconnect attempts exhausted");
            return None;
        }
        if weak
            .upgrade()?
            .intentional_disconnect
            .load(Ordering::SeqCst)
        {
            return None;
        }

        let delay = config.reconnect.delay_for(attempt as usize);
        info!(
            attempt = attempt + 1,
            delay_ms = delay.as_millis(),
            "Attempting reconnect"
        );
        platform::sleep(delay).await;

        let inner = weak.upgrade()?;
        if inner.intentional_disconnect.load(Ordering::SeqCst) {
            return None;
        }

        match transport::connect_ws(config, ws_url).await {
            Ok((write, read)) => {
                *inner.ws_write.lock().await = Some(write);
                inner.connected.store(true, Ordering::SeqCst);
                info!("Reconnected successfully");
                return Some(read);
            }
            Err(e) => {
                warn!(error = %e, attempt = attempt + 1, "Reconnect attempt failed");
            }
        }
        attempt = attempt.saturating_add(1);
    }
}

/// Rejoin every registered channel whose last join was sent on an older
/// connection, after a (re)connect: joined, errored, and channels closed by
/// `disconnect()`; only channels being left are skipped. Each rejoin runs in
/// its own task because it waits for a reply that the reader loop delivers.
fn rejoin_channels(inner: &Arc<RealtimeClientInner>) {
    let weak = Arc::downgrade(inner);
    platform::spawn(async move {
        let Some(inner) = weak.upgrade() else { return };
        let channels = inner.channel_list();
        let current_gen = inner.conn_gen.load(Ordering::SeqCst);
        drop(inner);
        for channel in channels {
            let state = *channel.inner.state.read().await;
            if state != ChannelState::Leaving
                && channel.inner.join_gen.load(Ordering::SeqCst) != current_gen
            {
                debug!(topic = %channel.topic(), "Rejoining channel after reconnect");
                platform::spawn(rejoin(weak.clone(), channel));
            }
        }
    });
}

/// Rejoin `channel` once. On a join timeout the next attempt is scheduled
/// with backoff (realtime-js `rejoinTimer`); a lost connection is left to
/// the reconnect path, and an error reply to the user (`ChannelError`).
async fn rejoin(weak: Weak<RealtimeClientInner>, channel: RealtimeChannel) {
    let timeout_dur = channel.inner.timeout;
    match join_channel(&weak, &channel, timeout_dur).await {
        Ok(()) => {}
        Err(RealtimeError::SubscribeTimeout(_)) => {
            warn!(topic = %channel.topic(), "Channel rejoin timed out");
            if let Some(inner) = weak.upgrade() {
                schedule_rejoin(&inner, channel);
            }
        }
        Err(e) => {
            warn!(topic = %channel.topic(), error = %e, "Failed to rejoin channel");
        }
    }
}

/// Schedule a rejoin of an `Errored` channel after the backoff for its
/// attempt count. Cancelled by `ChannelInner::cancel_rejoin` (successful
/// join, unsubscribe, disconnect). Not connected when the timer fires: the
/// reconnect path rejoins every registered channel itself.
fn schedule_rejoin(inner: &Arc<RealtimeClientInner>, channel: RealtimeChannel) {
    if !inner.is_registered(&channel) {
        return;
    }
    let attempt = channel.inner.rejoin_attempt.fetch_add(1, Ordering::SeqCst);
    let delay = inner.config.reconnect.delay_for(attempt as usize);
    let rejoin_gen = channel.inner.rejoin_gen.fetch_add(1, Ordering::SeqCst) + 1;
    let weak = Arc::downgrade(inner);
    debug!(
        topic = %channel.topic(),
        attempt = attempt + 1,
        delay_ms = delay.as_millis(),
        "Scheduling channel rejoin"
    );
    platform::spawn(async move {
        platform::sleep(delay).await;
        if channel.inner.rejoin_gen.load(Ordering::SeqCst) != rejoin_gen {
            return;
        }
        let Some(inner) = weak.upgrade() else { return };
        if !inner.is_registered(&channel) || !inner.connected.load(Ordering::SeqCst) {
            return;
        }
        if *channel.inner.state.read().await != ChannelState::Errored {
            return;
        }
        drop(inner);
        rejoin(weak, channel).await;
    });
}

// ── Message Routing ───────────────────────────────────────────────────────────

async fn handle_message(inner: &Arc<RealtimeClientInner>, text: &str) {
    let msg: PhoenixMessage = match serde_json::from_str(text) {
        Ok(m) => m,
        Err(e) => {
            warn!(error = %e, "Failed to parse Phoenix message");
            return;
        }
    };

    trace!(
        topic = %msg.topic,
        event = %msg.event,
        "Received WS message"
    );

    match msg.event.as_str() {
        "phx_reply" => handle_phx_reply(inner, msg).await,
        "postgres_changes" => handle_postgres_changes(inner, msg).await,
        "broadcast" => handle_broadcast(inner, msg).await,
        "presence_state" => handle_presence_state(inner, msg).await,
        "presence_diff" => handle_presence_diff(inner, msg).await,
        "phx_close" => handle_phx_close(inner, msg).await,
        "phx_error" => handle_phx_error(inner, msg).await,
        "system" => handle_system(inner, msg).await,
        _ => {
            trace!(event = %msg.event, "Unhandled event type");
        }
    }
}

async fn handle_phx_reply(inner: &RealtimeClientInner, msg: PhoenixMessage) {
    // Heartbeat acknowledgement
    if msg.topic == "phoenix" {
        let mut pending = inner.pending_heartbeat();
        if pending.is_some() && *pending == msg.msg_ref {
            *pending = None;
        }
        return;
    }
    let Some(ref_id) = msg.msg_ref.clone() else {
        return;
    };
    let waiter = inner.pending_replies().remove(&ref_id);
    let Some(tx) = waiter else {
        trace!(topic = %msg.topic, msg_ref = %ref_id, "Reply without a waiter");
        return;
    };

    // A join reply (`ref` == `join_ref`): build the postgres_changes id map
    // here, before the join task sees the reply, so a change event that
    // follows the reply on the wire is routed to its binding.
    if msg.join_ref.as_deref() == Some(ref_id.as_str()) && reply_status(&msg) == "ok" {
        if let Some(channel) = inner.channel_by_topic(&msg.topic) {
            if channel.inner.join_ref.read().await.as_deref() == Some(ref_id.as_str()) {
                let _ = apply_join_reply(&channel, &msg).await;
            }
        }
    }
    let _ = tx.send(msg);
}

async fn handle_postgres_changes(inner: &RealtimeClientInner, msg: PhoenixMessage) {
    let Some(channel) = inner.channel_by_topic(&msg.topic) else {
        return;
    };

    // Parse the payload — the actual data is nested under the message
    let data = &msg.payload;

    // Extract ids from the payload to match with filter_index
    let ids_val = data.get("ids").and_then(|v| v.as_array());

    // Parse the postgres change payload from the "data" field
    let change_data = match data.get("data") {
        Some(d) => d,
        None => {
            // Sometimes the payload IS the data directly
            data
        }
    };

    let payload: PostgresChangePayload = match serde_json::from_value(change_data.clone()) {
        Ok(p) => p,
        Err(e) => {
            warn!(error = %e, "Failed to parse postgres change payload");
            return;
        }
    };

    // Resolve server IDs to filter indices. When the join reply listed
    // server IDs, an event only reaches the bindings whose IDs it carries
    // (an event without ids then reaches none); only without known IDs is
    // the event type alone decisive (realtime-js semantics).
    let matched_indices: Option<Vec<usize>> = {
        let id_map = channel.inner.pg_change_id_map.read().await;
        if id_map.is_empty() {
            None
        } else {
            Some(
                ids_val
                    .map(|ids| {
                        ids.iter()
                            .filter_map(|id| id.as_u64())
                            .filter_map(|server_id| id_map.get(&server_id).copied())
                            .collect()
                    })
                    .unwrap_or_default(),
            )
        }
    };

    // Dispatch to matching bindings
    let bindings = channel.inner.registry.bindings.read().await;
    for binding in bindings.iter() {
        if let Binding::PostgresChanges {
            filter_index,
            event,
            callback,
        } = binding
        {
            // Check if this binding's filter_index matches
            let matches_id = matched_indices
                .as_ref()
                .is_none_or(|matched| matched.contains(filter_index));

            // Check event type matches
            let event_matches = match event {
                PostgresChangesEvent::All => true,
                PostgresChangesEvent::Insert => payload.change_type == "INSERT",
                PostgresChangesEvent::Update => payload.change_type == "UPDATE",
                PostgresChangesEvent::Delete => payload.change_type == "DELETE",
            };

            if matches_id && event_matches {
                guarded(channel.topic(), "postgres_changes", || {
                    callback(payload.clone())
                });
            }
        }
    }
}

async fn handle_broadcast(inner: &RealtimeClientInner, msg: PhoenixMessage) {
    let Some(channel) = inner.channel_by_topic(&msg.topic) else {
        return;
    };

    let event = msg
        .payload
        .get("event")
        .and_then(|e| e.as_str())
        .unwrap_or("");
    let payload = msg.payload.get("payload").cloned().unwrap_or(json!({}));

    let bindings = channel.inner.registry.bindings.read().await;
    for binding in bindings.iter() {
        if let Binding::Broadcast {
            event: bind_event,
            callback,
        } = binding
        {
            if bind_event == "*" || bind_event.eq_ignore_ascii_case(event) {
                guarded(channel.topic(), "broadcast", || callback(payload.clone()));
            }
        }
    }
}

async fn handle_presence_state(inner: &RealtimeClientInner, msg: PhoenixMessage) {
    let Some(channel) = inner.channel_by_topic(&msg.topic) else {
        return;
    };

    let join_ref = channel.inner.join_ref.read().await.clone();
    let new_state = presence::apply_state(msg.payload);
    let (joins, leaves, state) = {
        let mut state = channel.inner.presence_state.write().await;
        let (mut joins, mut leaves) = presence::sync_state(&mut state, new_state);
        // Diffs that arrived before this state belong after it.
        let pending = std::mem::take(&mut *channel.inner.pending_presence_diffs.write().await);
        for diff in pending {
            let (j, l) = presence::apply_diff(&mut state, diff);
            joins.extend(j);
            leaves.extend(l);
        }
        (joins, leaves, state.clone())
    };
    *channel.inner.presence_join_ref.write().await = join_ref;

    dispatch_presence(&channel, &joins, &leaves, &state).await;
}

async fn handle_presence_diff(inner: &RealtimeClientInner, msg: PhoenixMessage) {
    let Some(channel) = inner.channel_by_topic(&msg.topic) else {
        return;
    };

    let diff: PresenceDiff = match serde_json::from_value(msg.payload) {
        Ok(d) => d,
        Err(e) => {
            warn!(error = %e, "Failed to parse presence diff");
            return;
        }
    };

    // Until the presence_state of the current join arrived, diffs are
    // buffered and applied on top of it (realtime-js `inPendingSyncState`).
    let in_pending_sync = {
        let synced = channel.inner.presence_join_ref.read().await;
        let current = channel.inner.join_ref.read().await;
        synced.is_none() || *synced != *current
    };
    if in_pending_sync {
        channel
            .inner
            .pending_presence_diffs
            .write()
            .await
            .push(diff);
        return;
    }

    let (joins, leaves, state) = {
        let mut state = channel.inner.presence_state.write().await;
        let (joins, leaves) = presence::apply_diff(&mut state, diff);
        (joins, leaves, state.clone())
    };

    dispatch_presence(&channel, &joins, &leaves, &state).await;
}

async fn dispatch_presence(
    channel: &RealtimeChannel,
    joins: &presence::PresenceChanges,
    leaves: &presence::PresenceChanges,
    state: &crate::types::PresenceState,
) {
    let bindings = channel.inner.registry.bindings.read().await;
    for binding in bindings.iter() {
        match binding {
            Binding::PresenceJoin(callback) => {
                for (key, metas) in joins {
                    guarded(channel.topic(), "presence_join", || {
                        callback(key.clone(), metas.clone())
                    });
                }
            }
            Binding::PresenceLeave(callback) => {
                for (key, metas) in leaves {
                    guarded(channel.topic(), "presence_leave", || {
                        callback(key.clone(), metas.clone())
                    });
                }
            }
            Binding::PresenceSync(callback) => {
                guarded(channel.topic(), "presence_sync", || callback(state));
            }
            _ => {}
        }
    }
}

/// `phx_close`: the server closed the channel (after our leave, or on its
/// own). The channel is closed and forgotten, as in realtime-js, so the
/// topic can be subscribed again.
async fn handle_phx_close(inner: &RealtimeClientInner, msg: PhoenixMessage) {
    let Some(channel) = inner.channel_by_topic(&msg.topic) else {
        return;
    };
    // A close for an older join must not take down the rejoined channel.
    if msg.join_ref.is_some() && msg.join_ref != *channel.inner.join_ref.read().await {
        return;
    }
    channel.inner.cancel_rejoin();
    *channel.inner.state.write().await = ChannelState::Closed;
    inner.unregister(&channel);
    notify_status(&channel, SubscriptionStatus::Closed, None).await;
}

/// `phx_error`: the server-side channel crashed. Report it and rejoin with
/// backoff (realtime-js `rejoinTimer`).
async fn handle_phx_error(inner: &Arc<RealtimeClientInner>, msg: PhoenixMessage) {
    let Some(channel) = inner.channel_by_topic(&msg.topic) else {
        return;
    };
    if msg.join_ref.is_some() && msg.join_ref != *channel.inner.join_ref.read().await {
        return;
    }
    {
        let mut state = channel.inner.state.write().await;
        if matches!(*state, ChannelState::Leaving | ChannelState::Closed) {
            return;
        }
        *state = ChannelState::Errored;
    }
    let reason = msg
        .payload
        .get("reason")
        .and_then(|r| r.as_str())
        .unwrap_or("unknown")
        .to_string();
    notify_status(
        &channel,
        SubscriptionStatus::ChannelError,
        Some(RealtimeError::ServerError(reason)),
    )
    .await;
    schedule_rejoin(inner, channel);
}

/// `system` messages: extension status (for example the postgres_changes
/// subscription confirmation). Delivered to `on_system` callbacks; an
/// error status is also reported as `ChannelError`.
async fn handle_system(inner: &RealtimeClientInner, msg: PhoenixMessage) {
    debug!(topic = %msg.topic, "System message received");
    let Some(channel) = inner.channel_by_topic(&msg.topic) else {
        return;
    };

    let status = msg.payload.get("status").and_then(|s| s.as_str());
    if status == Some("error") {
        let message = msg
            .payload
            .get("message")
            .and_then(|m| m.as_str())
            .map(str::to_owned)
            .unwrap_or_else(|| msg.payload.to_string());
        notify_status(
            &channel,
            SubscriptionStatus::ChannelError,
            Some(RealtimeError::ServerError(message)),
        )
        .await;
    }

    let bindings = channel.inner.registry.bindings.read().await;
    for binding in bindings.iter() {
        if let Binding::System(callback) = binding {
            guarded(channel.topic(), "system", || callback(msg.payload.clone()));
        }
    }
}

/// Reconnecting was given up: the channels are not reachable. Mark them
/// `Errored` (so a later `connect()` rejoins them) and tell their callbacks.
async fn notify_all_channels_errored(inner: &RealtimeClientInner) {
    for channel in inner.channel_list() {
        let changed = {
            let mut state = channel.inner.state.write().await;
            if matches!(*state, ChannelState::Joined | ChannelState::Joining) {
                *state = ChannelState::Errored;
                true
            } else {
                false
            }
        };
        if changed {
            notify_status(
                &channel,
                SubscriptionStatus::ChannelError,
                Some(RealtimeError::ConnectionClosed),
            )
            .await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ReconnectConfig;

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
            "ws://localhost:54321/realtime/v1/websocket?apikey=test-key&vsn=1.0.0"
        );
    }

    #[test]
    fn test_build_ws_url_https() {
        let url = build_ws_url("https://example.supabase.co", "anon-key").unwrap();
        assert_eq!(
            url,
            "wss://example.supabase.co/realtime/v1/websocket?apikey=anon-key&vsn=1.0.0"
        );
    }

    #[test]
    fn test_build_ws_url_with_path() {
        let url = build_ws_url("http://localhost:54321/", "key").unwrap();
        assert!(url.starts_with("ws://localhost:54321/realtime/v1/websocket"));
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

    #[test]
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
    }

    #[test]
    fn test_session_token_is_followed() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let slot = AccessToken::new();
        let client = RealtimeClient::new("http://localhost:54321", "test-key")
            .unwrap()
            .with_session_token(slot.clone());

        // Signed out: channels join with the API key, which the client now
        // manages (so a stale JWT is replaced after sign-out).
        assert_eq!(
            client.channel("a").access_token.as_deref(),
            Some("test-key")
        );
        assert_eq!(
            client.inner.managed_access_token().as_deref(),
            Some("test-key")
        );

        // Signed in: the session JWT.
        slot.set("session-jwt");
        assert_eq!(
            client.channel("b").access_token.as_deref(),
            Some("session-jwt")
        );

        // The heartbeat sync records the change once.
        rt.block_on(sync_access_token(&client.inner)).unwrap();
        assert_eq!(client.inner.synced_token().as_deref(), Some("session-jwt"));

        // Refresh: picked up by the next sync.
        slot.set("refreshed-jwt");
        rt.block_on(sync_access_token(&client.inner)).unwrap();
        assert_eq!(
            client.inner.synced_token().as_deref(),
            Some("refreshed-jwt")
        );

        // set_auth overrides the session.
        rt.block_on(client.set_auth("explicit")).unwrap();
        assert_eq!(
            client.channel("c").access_token.as_deref(),
            Some("explicit")
        );

        // Without a session slot and set_auth, the client manages nothing.
        let plain = RealtimeClient::new("http://localhost:54321", "test-key").unwrap();
        assert_eq!(plain.inner.managed_access_token(), None);
        rt.block_on(sync_access_token(&plain.inner)).unwrap();
        assert_eq!(*plain.inner.synced_token(), None);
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

    #[test]
    fn test_intentional_disconnect_flag() {
        let client = RealtimeClient::new("http://localhost:54321", "test-key").unwrap();
        assert!(!client.inner.intentional_disconnect.load(Ordering::SeqCst));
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
}

/// The reader's decode-and-dispatch path (`handle_message`) never panics,
/// whatever the server sends.
#[cfg(all(test, not(target_arch = "wasm32")))]
mod reader_fuzz {
    use std::sync::atomic::{AtomicU32, AtomicU64};

    use proptest::prelude::*;
    use tokio::sync::RwLock;

    use super::*;
    use crate::callback::CallbackRegistry;
    use crate::channel::ChannelInner;
    use crate::protocol::tests::arb_json;
    use crate::types::{JoinConfig, JoinPayload, PresenceConfig, PresenceState};

    /// A client with one joined channel `realtime:room` that has every kind
    /// of binding and a postgres_changes id map ({1 → 0}).
    fn client_with_channel() -> RealtimeClient {
        let client = RealtimeClient::new("http://localhost:54321", "key").unwrap();
        let bindings = vec![
            Binding::PostgresChanges {
                filter_index: 0,
                event: PostgresChangesEvent::All,
                callback: Arc::new(|_| {}),
            },
            Binding::Broadcast {
                event: "*".into(),
                callback: Arc::new(|_| {}),
            },
            Binding::PresenceSync(Arc::new(|_| {})),
            Binding::PresenceJoin(Arc::new(|_, _| {})),
            Binding::PresenceLeave(Arc::new(|_, _| {})),
            Binding::System(Arc::new(|_| {})),
        ];
        let mut registry = CallbackRegistry::new();
        registry.bindings = Arc::new(RwLock::new(bindings));
        let channel = RealtimeChannel {
            inner: Arc::new(ChannelInner {
                name: "room".into(),
                topic: "realtime:room".into(),
                state: RwLock::new(ChannelState::Joined),
                join_ref: RwLock::new(Some("1".into())),
                join_payload: RwLock::new(JoinPayload {
                    config: JoinConfig {
                        broadcast: BroadcastConfig::default(),
                        presence: PresenceConfig::default(),
                        postgres_changes: vec![PostgresChangesFilter::new("public", "a")],
                        private: false,
                    },
                    access_token: None,
                }),
                registry,
                presence_state: RwLock::new(PresenceState::new()),
                presence_join_ref: RwLock::new(Some("1".into())),
                pending_presence_diffs: RwLock::new(Vec::new()),
                pg_change_id_map: RwLock::new(HashMap::from([(1, 0)])),
                join_gen: AtomicU64::new(0),
                rejoin_gen: AtomicU64::new(0),
                rejoin_attempt: AtomicU32::new(0),
                timeout: Duration::from_secs(1),
                client_sender: ClientSender {
                    inner: Arc::downgrade(&client.inner),
                },
            }),
        };
        client
            .inner
            .channels_mut()
            .insert("realtime:room".into(), channel);
        client
    }

    fn feed(texts: &[String]) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let client = client_with_channel();
            for text in texts {
                handle_message(&client.inner, text).await;
            }
        });
    }

    /// Payloads shaped like the ones the handlers look into, with arbitrary
    /// values in every slot, next to fully arbitrary JSON.
    fn arb_payload() -> impl Strategy<Value = Value> {
        prop_oneof![
            arb_json(),
            (arb_json(), arb_json(), arb_json(), arb_json()).prop_map(|(a, b, c, d)| json!({
                "joins": a, "leaves": b, "ids": c, "data": d,
                "status": "ok", "response": {"postgres_changes": []},
            })),
            (arb_json(), arb_json()).prop_map(|(a, b)| json!({
                "joins": {"u": {"metas": [a]}}, "leaves": {"u": {"metas": [b]}},
            })),
            (arb_json(), arb_json()).prop_map(|(ids, record)| json!({
                "ids": ids,
                "data": {"schema": "public", "table": "a", "type": "INSERT", "record": record},
            })),
            arb_json().prop_map(|p| json!({"type": "broadcast", "event": "e", "payload": p})),
            arb_json().prop_map(|r| json!({"status": "error", "message": r, "reason": r})),
        ]
    }

    fn arb_frame() -> impl Strategy<Value = String> {
        let event = prop_oneof![
            Just("phx_reply".to_string()),
            Just("postgres_changes".to_string()),
            Just("broadcast".to_string()),
            Just("presence_state".to_string()),
            Just("presence_diff".to_string()),
            Just("phx_close".to_string()),
            Just("phx_error".to_string()),
            Just("system".to_string()),
            any::<String>(),
        ];
        let topic = prop_oneof![
            3 => Just(Value::from("realtime:room")),
            1 => Just(Value::from("phoenix")),
            1 => arb_json(),
        ];
        let reference = prop_oneof![
            Just(Value::Null),
            Just(Value::from("1")),
            any::<String>().prop_map(Value::from),
            arb_json(),
        ];
        (event, topic, arb_payload(), reference.clone(), reference).prop_map(
            |(event, topic, payload, msg_ref, join_ref)| {
                json!({
                    "event": event, "topic": topic, "payload": payload,
                    "ref": msg_ref, "join_ref": join_ref,
                })
                .to_string()
            },
        )
    }

    proptest! {
        #[test]
        fn reader_never_panics_on_arbitrary_text(texts in prop::collection::vec(any::<String>(), 1..4)) {
            feed(&texts);
        }

        #[test]
        fn reader_never_panics_on_arbitrary_frames(frames in prop::collection::vec(arb_frame(), 1..6)) {
            feed(&frames);
        }
    }
}
