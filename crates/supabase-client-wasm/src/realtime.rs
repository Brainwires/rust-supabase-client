//! Realtime client and channels (feature `realtime`).

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use serde::Deserialize;
use serde_json::Value as JsonValue;
use tokio::sync::mpsc;
use wasm_bindgen::prelude::*;

use supabase_client_sdk::prelude::*;

use crate::{
    from_js, from_js_or_default, get_or_init, js_err, log_console_error, to_js_value, type_error,
    WasmSupabaseClient,
};

#[wasm_bindgen(typescript_custom_section)]
const TS_REALTIME: &'static str = r#"
/** Replay configuration for persisted broadcasts on a private channel. */
export interface RealtimeBroadcastReplayConfig {
  /** Unix epoch timestamp in milliseconds to start replaying from. */
  since: number;
  /** Optional maximum number of messages to replay. */
  limit?: number;
}

/** Broadcast options of `realtime.channel(name, { config: { broadcast } })`. */
export interface RealtimeBroadcastConfig {
  /** Wait for server acknowledgement when calling `sendBroadcast`. */
  ack?: boolean;
  /** Receive broadcasts sent by this client itself. */
  self?: boolean;
  /** Replay persisted messages on join (requires `private: true`). */
  replay?: RealtimeBroadcastReplayConfig;
}

/** Per-message options for `httpSend` / `sendBroadcast`. */
export interface RealtimeBroadcastSendOptions {
  /** Persist the message on a private channel (`true` for max retention, or `{ ttl }` in seconds). */
  persist?: boolean | { ttl?: number };
}

/** Presence options of `realtime.channel(name, { config: { presence } })`. */
export interface RealtimePresenceConfig {
  /** Unique presence key for this client. */
  key?: string;
  /** Request presence tracking even without `onPresence*` callbacks. */
  enabled?: boolean;
}

/** `postgres_changes` options of `realtime.channel(name, { config: { postgresChangesOptions } })`. */
export interface RealtimePostgresChangesOptions {
  /** Report `SUBSCRIBED` only once the server has set up the `postgres_changes` bindings. */
  wait?: boolean;
  /** How long the server may wait for the bindings, in milliseconds (default 15000). */
  timeout?: number;
}

/** Channel configuration passed to `realtime.channel(name, options)`. */
export interface RealtimeChannelConfig {
  broadcast?: RealtimeBroadcastConfig;
  presence?: RealtimePresenceConfig;
  /** Mark the channel as private (authorized via RLS on `realtime.messages`). */
  private?: boolean;
  postgresChangesOptions?: RealtimePostgresChangesOptions;
}

/** Options for `realtime.channel(name, options)`. */
export interface RealtimeChannelOptions {
  config?: RealtimeChannelConfig;
  /** Subscribe and broadcast-ack timeout in milliseconds. */
  timeoutMs?: number;
}

/** Database change event kind for `onPostgresChanges`. */
export type RealtimePostgresChangesEvent = "*" | "INSERT" | "UPDATE" | "DELETE";

/** Filter for `onPostgresChanges(filter, callback)`. */
export interface RealtimePostgresChangesFilter {
  /** Event to watch: `"*"` (default), `"INSERT"`, `"UPDATE"` or `"DELETE"`. */
  event?: RealtimePostgresChangesEvent;
  /** Postgres schema to watch (e.g. `"public"`). */
  schema: string;
  /** Table to watch; omit to watch every table in `schema`. */
  table?: string;
  /** Optional row filter (e.g. `"id=eq.1"`). */
  filter?: string;
}

/** Payload delivered to `onPostgresChanges` callbacks. */
export interface PostgresChangePayload {
  schema: string;
  table: string;
  type: string;
  commit_timestamp: string | null;
  columns: { name: string; type: string }[];
  record: Record<string, unknown> | null;
  old_record: Record<string, unknown> | null;
  errors: unknown | null;
}

/** One tracked presence entry. */
export interface PresenceMeta {
  phx_ref?: string | null;
  phx_ref_prev?: string | null;
  [key: string]: unknown;
}

/** Full presence state for a channel: presence key → metas. */
export type PresenceState = Record<string, PresenceMeta[]>;

/** Channel lifecycle state returned by `channel.state()`. */
export type RealtimeChannelState = "closed" | "joining" | "joined" | "errored";

/** Subscription status reported to `channel.subscribe(callback)`. */
export type RealtimeSubscribeStatus = "SUBSCRIBED" | "TIMED_OUT" | "CLOSED" | "CHANNEL_ERROR";

/** Status callback for `channel.subscribe(callback)`. */
export type RealtimeSubscribeCallback = (
  status: RealtimeSubscribeStatus,
  error: Error | null,
) => void;
"#;

// ── JS option structs ────────────────────────────────────────────────────────

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsBroadcastReplayConfig {
    since: u64,
    #[serde(default)]
    limit: Option<u32>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsBroadcastConfig {
    #[serde(default)]
    ack: Option<bool>,
    #[serde(default, rename = "self")]
    self_send: Option<bool>,
    #[serde(default)]
    replay: Option<JsBroadcastReplayConfig>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum JsBroadcastPersist {
    Bool(bool),
    Object {
        #[serde(default)]
        ttl: Option<u64>,
    },
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsBroadcastSendOptions {
    #[serde(default)]
    persist: Option<JsBroadcastPersist>,
}

fn parse_broadcast_send_options(options: JsValue) -> Result<BroadcastSendOptions, JsValue> {
    let opts: JsBroadcastSendOptions = from_js_or_default(options)?;
    let mut out = BroadcastSendOptions::new();
    match opts.persist {
        Some(JsBroadcastPersist::Bool(true)) | Some(JsBroadcastPersist::Object { ttl: None }) => {
            out = out.persist();
        }
        Some(JsBroadcastPersist::Object { ttl: Some(ttl) }) => {
            out = out.persist_ttl(ttl);
        }
        Some(JsBroadcastPersist::Bool(false)) | None => {}
    }
    Ok(out)
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsPresenceConfig {
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    enabled: Option<bool>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsPostgresChangesOptions {
    #[serde(default)]
    wait: Option<bool>,
    #[serde(default)]
    timeout: Option<u64>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsChannelConfig {
    #[serde(default)]
    broadcast: Option<JsBroadcastConfig>,
    #[serde(default)]
    presence: Option<JsPresenceConfig>,
    #[serde(default)]
    private: Option<bool>,
    #[serde(default)]
    postgres_changes_options: Option<JsPostgresChangesOptions>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsChannelOptions {
    #[serde(default)]
    config: Option<JsChannelConfig>,
    #[serde(default)]
    timeout_ms: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsPostgresFilter {
    #[serde(default)]
    event: Option<String>,
    schema: String,
    #[serde(default)]
    table: Option<String>,
    #[serde(default)]
    filter: Option<String>,
}

fn parse_pg_event(event: Option<&str>) -> Result<PostgresChangesEvent, JsValue> {
    match event.unwrap_or("*") {
        "*" => Ok(PostgresChangesEvent::All),
        "INSERT" | "insert" => Ok(PostgresChangesEvent::Insert),
        "UPDATE" | "update" => Ok(PostgresChangesEvent::Update),
        "DELETE" | "delete" => Ok(PostgresChangesEvent::Delete),
        other => Err(type_error(&format!(
            "postgresChanges event must be \"*\", \"INSERT\", \"UPDATE\" or \"DELETE\", got {other:?}"
        ))),
    }
}

// ── Safe JS callback dispatch bridge ─────────────────────────────────────────

/// Event forwarded from `Send + Sync` Rust realtime callbacks onto the
/// single-threaded JS event loop via an unbounded channel (zero `unsafe`).
enum JsChannelEvent {
    Broadcast {
        cb_idx: usize,
        payload: JsonValue,
    },
    Postgres {
        cb_idx: usize,
        payload: PostgresChangePayload,
    },
    PresenceSync {
        cb_idx: usize,
        state: PresenceState,
    },
    PresenceJoin {
        cb_idx: usize,
        key: String,
        metas: Vec<PresenceMeta>,
    },
    PresenceLeave {
        cb_idx: usize,
        key: String,
        metas: Vec<PresenceMeta>,
    },
    System {
        cb_idx: usize,
        payload: JsonValue,
    },
    Status {
        cb_idx: usize,
        status: SubscriptionStatus,
        error: Option<RealtimeError>,
    },
}

fn spawn_js_dispatcher(
    mut rx: mpsc::UnboundedReceiver<JsChannelEvent>,
    callbacks: Vec<js_sys::Function>,
) {
    wasm_bindgen_futures::spawn_local(async move {
        while let Some(event) = rx.recv().await {
            let result = match event {
                JsChannelEvent::Broadcast { cb_idx, payload } => {
                    let arg = to_js_value(&payload).unwrap_or(JsValue::NULL);
                    callbacks[cb_idx].call1(&JsValue::NULL, &arg)
                }
                JsChannelEvent::Postgres { cb_idx, payload } => {
                    let arg = to_js_value(&payload).unwrap_or(JsValue::NULL);
                    callbacks[cb_idx].call1(&JsValue::NULL, &arg)
                }
                JsChannelEvent::PresenceSync { cb_idx, state } => {
                    let arg = to_js_value(&state).unwrap_or(JsValue::NULL);
                    callbacks[cb_idx].call1(&JsValue::NULL, &arg)
                }
                JsChannelEvent::PresenceJoin { cb_idx, key, metas } => {
                    let js_key = JsValue::from_str(&key);
                    let js_metas = to_js_value(&metas).unwrap_or(JsValue::NULL);
                    callbacks[cb_idx].call2(&JsValue::NULL, &js_key, &js_metas)
                }
                JsChannelEvent::PresenceLeave { cb_idx, key, metas } => {
                    let js_key = JsValue::from_str(&key);
                    let js_metas = to_js_value(&metas).unwrap_or(JsValue::NULL);
                    callbacks[cb_idx].call2(&JsValue::NULL, &js_key, &js_metas)
                }
                JsChannelEvent::System { cb_idx, payload } => {
                    let arg = to_js_value(&payload).unwrap_or(JsValue::NULL);
                    callbacks[cb_idx].call1(&JsValue::NULL, &arg)
                }
                JsChannelEvent::Status {
                    cb_idx,
                    status,
                    error,
                } => {
                    let js_status = JsValue::from_str(&status.to_string());
                    let js_error = match error {
                        Some(err) => js_err(err),
                        None => JsValue::NULL,
                    };
                    callbacks[cb_idx].call2(&JsValue::NULL, &js_status, &js_error)
                }
            };
            if let Err(err) = result {
                log_console_error(&err);
            }
        }
    });
}

// ── WasmRealtimeClient ───────────────────────────────────────────────────────

/// Realtime client for WASM/JavaScript usage.
#[wasm_bindgen]
pub struct WasmRealtimeClient {
    inner: RealtimeClient,
}

#[wasm_bindgen]
impl WasmSupabaseClient {
    /// The realtime client. Created on first call; later calls return a
    /// handle to the same client and connection. Channels join with the
    /// signed-in user's access token.
    pub fn realtime(&self) -> Result<WasmRealtimeClient, JsValue> {
        let inner =
            get_or_init(&self.services.realtime, || self.inner.realtime()).map_err(js_err)?;
        Ok(WasmRealtimeClient { inner })
    }
}

#[wasm_bindgen]
impl WasmRealtimeClient {
    /// Connect to the Supabase Realtime server.
    pub async fn connect(&self) -> Result<(), JsValue> {
        self.inner.connect().await.map_err(js_err)
    }

    /// Disconnect from the Realtime server.
    pub async fn disconnect(&self) -> Result<(), JsValue> {
        self.inner.disconnect().await.map_err(js_err)
    }

    /// Whether the WebSocket is connected.
    #[wasm_bindgen(js_name = isConnected)]
    pub fn is_connected(&self) -> bool {
        self.inner.is_connected()
    }

    /// Set the user access token for realtime authorization (private
    /// channels, RLS on postgres changes). Stored for new channels and
    /// rejoins; pushed to joined channels when connected.
    #[wasm_bindgen(js_name = setAuth)]
    pub async fn set_auth(&self, token: &str) -> Result<(), JsValue> {
        self.inner.set_auth(token).await.map_err(js_err)
    }

    /// Clear a token set with `setAuth`, resuming the shared session token
    /// (or falling back to the API key).
    #[wasm_bindgen(js_name = clearAuth)]
    pub async fn clear_auth(&self) -> Result<(), JsValue> {
        self.inner.clear_auth().await.map_err(js_err)
    }

    /// Create a channel builder for `name` (topic `"realtime:<name>"`).
    ///
    /// Register listeners (`onBroadcast`, `onPostgresChanges`,
    /// `onPresenceSync`, `onPresenceJoin`, `onPresenceLeave`, `onSystem`) and
    /// then call `subscribe(statusCallback?)`.
    pub fn channel(
        &self,
        name: &str,
        #[wasm_bindgen(unchecked_param_type = "RealtimeChannelOptions | null | undefined")]
        options: JsValue,
    ) -> Result<WasmRealtimeChannelBuilder, JsValue> {
        let opts: JsChannelOptions = from_js_or_default(options)?;
        let mut builder = self.inner.channel(name);
        if let Some(cfg) = opts.config {
            if let Some(bc) = cfg.broadcast {
                if let Some(ack) = bc.ack {
                    builder = builder.broadcast_ack(ack);
                }
                if let Some(self_send) = bc.self_send {
                    builder = builder.broadcast_self(self_send);
                }
                if let Some(replay) = bc.replay {
                    let mut cfg = BroadcastReplayConfig::new(replay.since);
                    if let Some(limit) = replay.limit {
                        cfg = cfg.limit(limit);
                    }
                    builder = builder.broadcast_replay(cfg);
                }
            }
            if let Some(pr) = cfg.presence {
                if let Some(key) = pr.key {
                    builder = builder.presence_key(&key);
                }
                if let Some(enabled) = pr.enabled {
                    builder = builder.presence_enabled(enabled);
                }
            }
            if cfg.private == Some(true) {
                builder = builder.private();
            }
            if let Some(pg) = cfg.postgres_changes_options {
                if let Some(wait) = pg.wait {
                    builder = builder.postgres_changes_wait(wait);
                }
                if let Some(timeout_ms) = pg.timeout {
                    builder =
                        builder.postgres_changes_wait_timeout(Duration::from_millis(timeout_ms));
                }
            }
        }
        if let Some(timeout_ms) = opts.timeout_ms {
            builder = builder.timeout(Duration::from_millis(timeout_ms));
        }
        let (tx, rx) = mpsc::unbounded_channel();
        Ok(WasmRealtimeChannelBuilder {
            state: Rc::new(RefCell::new(BuilderState {
                builder: Some(builder),
                tx,
                rx: Some(rx),
                callbacks: Vec::new(),
            })),
        })
    }

    /// Unsubscribe and remove `channel` from this client.
    #[wasm_bindgen(js_name = removeChannel)]
    pub async fn remove_channel(&self, channel: &WasmRealtimeChannel) -> Result<(), JsValue> {
        self.inner
            .remove_channel(&channel.inner)
            .await
            .map_err(js_err)
    }

    /// Unsubscribe and remove all channels registered on this client.
    #[wasm_bindgen(js_name = removeAllChannels)]
    pub async fn remove_all_channels(&self) -> Result<(), JsValue> {
        self.inner.remove_all_channels().await.map_err(js_err)
    }

    /// All currently registered channels on this client.
    pub fn channels(&self) -> Vec<WasmRealtimeChannel> {
        self.inner
            .channels()
            .into_iter()
            .map(|inner| WasmRealtimeChannel { inner })
            .collect()
    }

    /// Send one broadcast message over HTTP (`POST /realtime/v1/api/broadcast`)
    /// without joining a channel.
    pub async fn broadcast(
        &self,
        topic: &str,
        event: &str,
        payload: JsValue,
    ) -> Result<(), JsValue> {
        let payload: JsonValue = if payload.is_undefined() || payload.is_null() {
            JsonValue::Object(Default::default())
        } else {
            from_js(payload)?
        };
        self.inner
            .broadcast(topic, event, payload)
            .await
            .map_err(js_err)
    }

    /// Trigger a 5-second foreground liveness probe when connected (e.g. from
    /// a `visibilitychange` listener).
    #[wasm_bindgen(js_name = notifyForeground)]
    pub async fn notify_foreground(&self) -> Result<(), JsValue> {
        self.inner.notify_foreground().await.map_err(js_err)
    }

    /// Notify the client that the network is available again (e.g. from a
    /// browser `online` listener) to shorten reconnect backoff.
    #[wasm_bindgen(js_name = notifyNetworkAvailable)]
    pub async fn notify_network_available(&self) -> Result<(), JsValue> {
        self.inner.notify_network_available().await.map_err(js_err)
    }
}

// ── WasmRealtimeChannelBuilder ───────────────────────────────────────────────

struct BuilderState {
    builder: Option<ChannelBuilder>,
    tx: mpsc::UnboundedSender<JsChannelEvent>,
    rx: Option<mpsc::UnboundedReceiver<JsChannelEvent>>,
    callbacks: Vec<js_sys::Function>,
}

/// Builder for configuring and subscribing to a realtime channel.
///
/// Created by `realtime.channel(name, options?)`. Both chained calls
/// (`realtime.channel('room').onBroadcast('msg', cb).subscribe()`) and
/// separate statements (`ch.onBroadcast(...); await ch.subscribe();`) work.
#[wasm_bindgen]
pub struct WasmRealtimeChannelBuilder {
    state: Rc<RefCell<BuilderState>>,
}

impl WasmRealtimeChannelBuilder {
    fn mutate(
        &self,
        f: impl FnOnce(
            ChannelBuilder,
            &mpsc::UnboundedSender<JsChannelEvent>,
            &mut Vec<js_sys::Function>,
        ) -> Result<ChannelBuilder, JsValue>,
    ) -> Result<Self, JsValue> {
        let mut guard = self.state.borrow_mut();
        let builder = guard
            .builder
            .take()
            .ok_or_else(|| type_error("channel builder has already been subscribed"))?;
        let tx = guard.tx.clone();
        match f(builder, &tx, &mut guard.callbacks) {
            Ok(updated) => {
                guard.builder = Some(updated);
                Ok(Self {
                    state: Rc::clone(&self.state),
                })
            }
            Err(err) => Err(err),
        }
    }
}

#[wasm_bindgen]
impl WasmRealtimeChannelBuilder {
    /// Listen for broadcast messages with the given event name (or `"*"` for
    /// every broadcast event on this channel).
    #[wasm_bindgen(js_name = onBroadcast)]
    pub fn on_broadcast(
        &self,
        event: &str,
        #[wasm_bindgen(unchecked_param_type = "(payload: any) => void")] callback: js_sys::Function,
    ) -> Result<WasmRealtimeChannelBuilder, JsValue> {
        self.mutate(|builder, tx, callbacks| {
            let cb_idx = callbacks.len();
            callbacks.push(callback);
            let tx = tx.clone();
            Ok(builder.on_broadcast(event, move |payload| {
                let _ = tx.send(JsChannelEvent::Broadcast { cb_idx, payload });
            }))
        })
    }

    /// Listen for Postgres database changes matching `filter`.
    #[wasm_bindgen(js_name = onPostgresChanges)]
    pub fn on_postgres_changes(
        &self,
        #[wasm_bindgen(unchecked_param_type = "RealtimePostgresChangesFilter")] filter: JsValue,
        #[wasm_bindgen(unchecked_param_type = "(payload: PostgresChangePayload) => void")]
        callback: js_sys::Function,
    ) -> Result<WasmRealtimeChannelBuilder, JsValue> {
        let js_filter: JsPostgresFilter = from_js(filter)?;
        let event = parse_pg_event(js_filter.event.as_deref())?;
        let mut pg_filter = match js_filter.table {
            Some(table) => PostgresChangesFilter::new(js_filter.schema, table),
            None => PostgresChangesFilter::schema_only(js_filter.schema),
        };
        if let Some(row_filter) = js_filter.filter {
            pg_filter = pg_filter.with_filter(row_filter);
        }
        self.mutate(|builder, tx, callbacks| {
            let cb_idx = callbacks.len();
            callbacks.push(callback);
            let tx = tx.clone();
            Ok(
                builder.on_postgres_changes(event, pg_filter, move |payload| {
                    let _ = tx.send(JsChannelEvent::Postgres { cb_idx, payload });
                }),
            )
        })
    }

    /// Listen for presence sync events (full presence state snapshot).
    #[wasm_bindgen(js_name = onPresenceSync)]
    pub fn on_presence_sync(
        &self,
        #[wasm_bindgen(unchecked_param_type = "(state: PresenceState) => void")]
        callback: js_sys::Function,
    ) -> Result<WasmRealtimeChannelBuilder, JsValue> {
        self.mutate(|builder, tx, callbacks| {
            let cb_idx = callbacks.len();
            callbacks.push(callback);
            let tx = tx.clone();
            Ok(builder.on_presence_sync(move |state| {
                let _ = tx.send(JsChannelEvent::PresenceSync {
                    cb_idx,
                    state: state.clone(),
                });
            }))
        })
    }

    /// Listen for presence join events (`callback(key, newPresences)`).
    #[wasm_bindgen(js_name = onPresenceJoin)]
    pub fn on_presence_join(
        &self,
        #[wasm_bindgen(unchecked_param_type = "(key: string, metas: PresenceMeta[]) => void")]
        callback: js_sys::Function,
    ) -> Result<WasmRealtimeChannelBuilder, JsValue> {
        self.mutate(|builder, tx, callbacks| {
            let cb_idx = callbacks.len();
            callbacks.push(callback);
            let tx = tx.clone();
            Ok(builder.on_presence_join(move |key, metas| {
                let _ = tx.send(JsChannelEvent::PresenceJoin { cb_idx, key, metas });
            }))
        })
    }

    /// Listen for presence leave events (`callback(key, leftPresences)`).
    #[wasm_bindgen(js_name = onPresenceLeave)]
    pub fn on_presence_leave(
        &self,
        #[wasm_bindgen(unchecked_param_type = "(key: string, metas: PresenceMeta[]) => void")]
        callback: js_sys::Function,
    ) -> Result<WasmRealtimeChannelBuilder, JsValue> {
        self.mutate(|builder, tx, callbacks| {
            let cb_idx = callbacks.len();
            callbacks.push(callback);
            let tx = tx.clone();
            Ok(builder.on_presence_leave(move |key, metas| {
                let _ = tx.send(JsChannelEvent::PresenceLeave { cb_idx, key, metas });
            }))
        })
    }

    /// Listen for `system` messages on this channel.
    #[wasm_bindgen(js_name = onSystem)]
    pub fn on_system(
        &self,
        #[wasm_bindgen(unchecked_param_type = "(payload: any) => void")] callback: js_sys::Function,
    ) -> Result<WasmRealtimeChannelBuilder, JsValue> {
        self.mutate(|builder, tx, callbacks| {
            let cb_idx = callbacks.len();
            callbacks.push(callback);
            let tx = tx.clone();
            Ok(builder.on_system(move |payload| {
                let _ = tx.send(JsChannelEvent::System { cb_idx, payload });
            }))
        })
    }

    /// Subscribe to the channel. Auto-connects if not connected yet.
    ///
    /// Resolves to the subscribed `WasmRealtimeChannel`. An optional
    /// `statusCallback(status, error)` receives `SUBSCRIBED`, `CLOSED`,
    /// `TIMED_OUT` and `CHANNEL_ERROR` transitions.
    pub async fn subscribe(
        &self,
        #[wasm_bindgen(unchecked_param_type = "RealtimeSubscribeCallback | null | undefined")]
        status_callback: Option<js_sys::Function>,
    ) -> Result<WasmRealtimeChannel, JsValue> {
        let (builder, tx, rx, mut callbacks) = {
            let mut guard = self.state.borrow_mut();
            let builder = guard
                .builder
                .take()
                .ok_or_else(|| type_error("channel builder has already been subscribed"))?;
            let rx = guard
                .rx
                .take()
                .ok_or_else(|| type_error("channel builder has already been subscribed"))?;
            let callbacks = std::mem::take(&mut guard.callbacks);
            (builder, guard.tx.clone(), rx, callbacks)
        };

        let status_cb_idx = status_callback.map(|cb| {
            let idx = callbacks.len();
            callbacks.push(cb);
            idx
        });

        // Start the JS dispatcher before awaiting `subscribe` so the initial
        // `SUBSCRIBED` status event is delivered immediately.
        if !callbacks.is_empty() {
            spawn_js_dispatcher(rx, callbacks);
        } else {
            drop(rx);
        }

        let channel = builder
            .subscribe(move |status, error| {
                if let Some(cb_idx) = status_cb_idx {
                    let _ = tx.send(JsChannelEvent::Status {
                        cb_idx,
                        status,
                        error,
                    });
                }
            })
            .await
            .map_err(js_err)?;

        Ok(WasmRealtimeChannel { inner: channel })
    }
}

// ── WasmRealtimeChannel ──────────────────────────────────────────────────────

/// A subscribed realtime channel handle.
#[wasm_bindgen]
pub struct WasmRealtimeChannel {
    inner: RealtimeChannel,
}

#[wasm_bindgen]
impl WasmRealtimeChannel {
    /// The full Phoenix topic (e.g. `"realtime:room-1"`).
    pub fn topic(&self) -> String {
        self.inner.topic().to_string()
    }

    /// The user-supplied channel name without the `"realtime:"` prefix.
    pub fn name(&self) -> String {
        self.inner.name().to_string()
    }

    /// The current lifecycle state (`"closed"`, `"joining"`, `"joined"`, or `"errored"`).
    #[wasm_bindgen(unchecked_return_type = "RealtimeChannelState")]
    pub async fn state(&self) -> String {
        self.inner.state().await.to_string()
    }

    /// Send a broadcast message on this channel (over WebSocket while joined,
    /// falling back to HTTP when not joined).
    #[wasm_bindgen(js_name = sendBroadcast)]
    pub async fn send_broadcast(
        &self,
        event: &str,
        payload: JsValue,
        #[wasm_bindgen(unchecked_param_type = "RealtimeBroadcastSendOptions | null | undefined")]
        options: JsValue,
    ) -> Result<(), JsValue> {
        let payload: JsonValue = if payload.is_undefined() || payload.is_null() {
            JsonValue::Object(Default::default())
        } else {
            from_js(payload)?
        };
        let opts = parse_broadcast_send_options(options)?;
        self.inner
            .send_broadcast_with_options(event, payload, opts)
            .await
            .map_err(js_err)
    }

    /// Send a broadcast message on this channel over HTTP even while joined.
    #[wasm_bindgen(js_name = httpSend)]
    pub async fn http_send(
        &self,
        event: &str,
        payload: JsValue,
        #[wasm_bindgen(unchecked_param_type = "RealtimeBroadcastSendOptions | null | undefined")]
        options: JsValue,
    ) -> Result<(), JsValue> {
        let payload: JsonValue = if payload.is_undefined() || payload.is_null() {
            JsonValue::Object(Default::default())
        } else {
            from_js(payload)?
        };
        let opts = parse_broadcast_send_options(options)?;
        self.inner
            .http_send_with_options(event, payload, opts)
            .await
            .map_err(js_err)
    }

    /// Track presence state on this channel.
    pub async fn track(&self, payload: JsValue) -> Result<(), JsValue> {
        let payload: JsonValue = if payload.is_undefined() || payload.is_null() {
            JsonValue::Object(Default::default())
        } else {
            from_js(payload)?
        };
        self.inner.track(payload).await.map_err(js_err)
    }

    /// Stop tracking presence on this channel.
    pub async fn untrack(&self) -> Result<(), JsValue> {
        self.inner.untrack().await.map_err(js_err)
    }

    /// Current presence state snapshot for this channel.
    #[wasm_bindgen(js_name = presenceState, unchecked_return_type = "PresenceState")]
    pub async fn presence_state(&self) -> Result<JsValue, JsValue> {
        let state = self.inner.presence_state().await;
        to_js_value(&state)
    }

    /// Update the access token for this channel.
    #[wasm_bindgen(js_name = updateAccessToken)]
    pub async fn update_access_token(&self, token: &str) -> Result<(), JsValue> {
        self.inner.update_access_token(token).await.map_err(js_err)
    }

    /// Unsubscribe from this channel and remove it from the client.
    pub async fn unsubscribe(&self) -> Result<(), JsValue> {
        self.inner.unsubscribe().await.map_err(js_err)
    }
}
