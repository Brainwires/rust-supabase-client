use std::collections::HashMap;
use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

// ── Phoenix Protocol ──────────────────────────────────────────────────────────

/// A Phoenix Channels protocol message. On the wire (protocol 2.0.0) it is
/// the JSON array `[join_ref, ref, topic, event, payload]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PhoenixMessage {
    /// Event name (e.g. `phx_join`, `phx_reply`, `broadcast`, `heartbeat`).
    pub event: String,
    /// Channel topic (e.g. `realtime:room-1`, or `phoenix` for heartbeats).
    pub topic: String,
    /// Event payload.
    pub payload: Value,
    /// Message reference used to match replies to requests.
    #[serde(rename = "ref")]
    pub msg_ref: Option<String>,
    /// Reference of the join that opened the channel.
    pub join_ref: Option<String>,
}

// ── Channel State ─────────────────────────────────────────────────────────────

/// The lifecycle state of a channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChannelState {
    /// Not joined to the topic.
    Closed,
    /// A `phx_join` is in flight.
    Joining,
    /// Joined and receiving messages.
    Joined,
    /// The join failed or the channel errored; it may be retried.
    Errored,
}

impl fmt::Display for ChannelState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => write!(f, "closed"),
            Self::Joining => write!(f, "joining"),
            Self::Joined => write!(f, "joined"),
            Self::Errored => write!(f, "errored"),
        }
    }
}

// ── Subscription Status ───────────────────────────────────────────────────────

/// Status reported to the user's subscribe callback.
/// Matches JS: SUBSCRIBED, TIMED_OUT, CLOSED, CHANNEL_ERROR.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SubscriptionStatus {
    /// The channel joined successfully.
    Subscribed,
    /// The join was not answered in time.
    TimedOut,
    /// The channel was closed.
    Closed,
    /// The channel errored.
    ChannelError,
}

impl fmt::Display for SubscriptionStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Subscribed => write!(f, "SUBSCRIBED"),
            Self::TimedOut => write!(f, "TIMED_OUT"),
            Self::Closed => write!(f, "CLOSED"),
            Self::ChannelError => write!(f, "CHANNEL_ERROR"),
        }
    }
}

// ── Postgres Changes ──────────────────────────────────────────────────────────

/// Which Postgres change events to listen for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum PostgresChangesEvent {
    /// All events (`*`).
    #[serde(rename = "*")]
    All,
    /// Row inserts.
    #[serde(rename = "INSERT")]
    Insert,
    /// Row updates.
    #[serde(rename = "UPDATE")]
    Update,
    /// Row deletes.
    #[serde(rename = "DELETE")]
    Delete,
}

impl fmt::Display for PostgresChangesEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::All => write!(f, "*"),
            Self::Insert => write!(f, "INSERT"),
            Self::Update => write!(f, "UPDATE"),
            Self::Delete => write!(f, "DELETE"),
        }
    }
}

/// Filter for postgres_changes subscriptions.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PostgresChangesFilter {
    /// Event to listen for: `*`, `INSERT`, `UPDATE` or `DELETE`.
    pub event: String,
    /// Postgres schema to watch.
    pub schema: String,
    /// Table to watch; `None` watches the whole schema.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub table: Option<String>,
    /// Optional row-level filter (e.g. `id=eq.1`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filter: Option<String>,
}

impl PostgresChangesFilter {
    /// Create a new filter for the given schema and table.
    pub fn new(schema: impl Into<String>, table: impl Into<String>) -> Self {
        Self {
            event: "*".to_string(),
            schema: schema.into(),
            table: Some(table.into()),
            filter: None,
        }
    }

    /// Create a schema-level filter (no specific table).
    pub fn schema_only(schema: impl Into<String>) -> Self {
        Self {
            event: "*".to_string(),
            schema: schema.into(),
            table: None,
            filter: None,
        }
    }

    /// Set the event type for this filter.
    pub fn event(mut self, event: PostgresChangesEvent) -> Self {
        self.event = event.to_string();
        self
    }

    /// Add a row-level filter (e.g., `"id=eq.1"`).
    ///
    /// Replaces any previously set filter. To combine multiple row filters
    /// with `AND`, use [`and_filter`](Self::and_filter) or
    /// [`with_filters`](Self::with_filters).
    pub fn with_filter(mut self, filter: impl Into<String>) -> Self {
        self.filter = Some(filter.into());
        self
    }

    /// Combine an additional row-level filter condition with `AND`
    /// (comma-separated, e.g. `id=eq.200,status=eq.active`).
    ///
    /// Accepts either a raw filter string (`"status=eq.active"`) or a
    /// [`PostgresRowFilter`].
    pub fn and_filter(mut self, filter: impl Into<String>) -> Self {
        let next = filter.into();
        if next.is_empty() {
            return self;
        }
        match self.filter.as_mut() {
            Some(existing) if !existing.is_empty() => {
                existing.push(',');
                existing.push_str(&next);
            }
            _ => self.filter = Some(next),
        }
        self
    }

    /// Set multiple row-level filter conditions combined with `AND`
    /// (comma-separated in the Realtime `filter` field).
    pub fn with_filters<I, S>(mut self, filters: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let joined: Vec<String> = filters
            .into_iter()
            .map(Into::into)
            .filter(|s| !s.is_empty())
            .collect();
        self.filter = if joined.is_empty() {
            None
        } else {
            Some(joined.join(","))
        };
        self
    }

    /// Set the table to watch (replaces the table given to [`new`](Self::new),
    /// or narrows a [`schema_only`](Self::schema_only) filter to one table).
    pub fn with_table(mut self, table: impl Into<String>) -> Self {
        self.table = Some(table.into());
        self
    }
}

/// Typed helper for building PostgREST-style `postgres_changes` row filter
/// conditions (single or comma-combined `AND` filters), automatically quoting
/// values containing `,`, `(`, `)`, `"`, or `\`.
///
/// Converts into `String` so it can be passed directly to
/// [`PostgresChangesFilter::with_filter`],
/// [`PostgresChangesFilter::and_filter`], or
/// [`PostgresChangesFilter::with_filters`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostgresRowFilter {
    column: String,
    operator: &'static str,
    value: String,
    negated: bool,
}

impl PostgresRowFilter {
    fn new(column: impl Into<String>, operator: &'static str, value: impl fmt::Display) -> Self {
        Self {
            column: column.into(),
            operator,
            value: quote_pg_filter_value(&value.to_string()),
            negated: false,
        }
    }

    /// `column=eq.<value>`
    pub fn eq(column: impl Into<String>, value: impl fmt::Display) -> Self {
        Self::new(column, "eq", value)
    }
    /// `column=neq.<value>`
    pub fn neq(column: impl Into<String>, value: impl fmt::Display) -> Self {
        Self::new(column, "neq", value)
    }
    /// `column=lt.<value>`
    pub fn lt(column: impl Into<String>, value: impl fmt::Display) -> Self {
        Self::new(column, "lt", value)
    }
    /// `column=lte.<value>`
    pub fn lte(column: impl Into<String>, value: impl fmt::Display) -> Self {
        Self::new(column, "lte", value)
    }
    /// `column=gt.<value>`
    pub fn gt(column: impl Into<String>, value: impl fmt::Display) -> Self {
        Self::new(column, "gt", value)
    }
    /// `column=gte.<value>`
    pub fn gte(column: impl Into<String>, value: impl fmt::Display) -> Self {
        Self::new(column, "gte", value)
    }
    /// `column=like.<pattern>`
    pub fn like(column: impl Into<String>, pattern: impl fmt::Display) -> Self {
        Self::new(column, "like", pattern)
    }
    /// `column=ilike.<pattern>`
    pub fn ilike(column: impl Into<String>, pattern: impl fmt::Display) -> Self {
        Self::new(column, "ilike", pattern)
    }
    /// `column=is.<value>` (e.g. `"null"`, `"true"`, `"false"`)
    pub fn is(column: impl Into<String>, value: impl fmt::Display) -> Self {
        Self::new(column, "is", value)
    }
    /// `column=match.<pattern>` (case-sensitive POSIX regex)
    pub fn match_regex(column: impl Into<String>, pattern: impl fmt::Display) -> Self {
        Self::new(column, "match", pattern)
    }
    /// `column=imatch.<pattern>` (case-insensitive POSIX regex)
    pub fn imatch_regex(column: impl Into<String>, pattern: impl fmt::Display) -> Self {
        Self::new(column, "imatch", pattern)
    }
    /// `column=isdistinct.<value>`
    pub fn is_distinct(column: impl Into<String>, value: impl fmt::Display) -> Self {
        Self::new(column, "isdistinct", value)
    }
    /// `column=in.(v1,v2,...)`
    pub fn in_<I, V>(column: impl Into<String>, values: I) -> Self
    where
        I: IntoIterator<Item = V>,
        V: fmt::Display,
    {
        let list: Vec<String> = values
            .into_iter()
            .map(|v| quote_pg_filter_value(&v.to_string()))
            .collect();
        Self {
            column: column.into(),
            operator: "in",
            value: format!("({})", list.join(",")),
            negated: false,
        }
    }

    /// Negate this filter with the `not.` prefix (e.g. `id=not.eq.5`).
    ///
    /// Also implements [`std::ops::Not`], so `!filter` is equivalent.
    #[allow(clippy::should_implement_trait)]
    pub fn not(mut self) -> Self {
        self.negated = !self.negated;
        self
    }
}

impl std::ops::Not for PostgresRowFilter {
    type Output = Self;

    fn not(self) -> Self::Output {
        PostgresRowFilter::not(self)
    }
}

impl fmt::Display for PostgresRowFilter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.negated {
            write!(f, "{}=not.{}.{}", self.column, self.operator, self.value)
        } else {
            write!(f, "{}={}.{}", self.column, self.operator, self.value)
        }
    }
}

impl From<PostgresRowFilter> for String {
    fn from(filter: PostgresRowFilter) -> Self {
        filter.to_string()
    }
}

fn quote_pg_filter_value(value: &str) -> String {
    const SPECIAL: &[char] = &[',', '(', ')', '"', '\\'];
    if value.contains(SPECIAL) {
        let mut out = String::with_capacity(value.len() + 2);
        out.push('"');
        for c in value.chars() {
            if c == '"' || c == '\\' {
                out.push('\\');
            }
            out.push(c);
        }
        out.push('"');
        out
    } else {
        value.to_string()
    }
}

/// Payload delivered for a postgres_changes event.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PostgresChangePayload {
    /// Schema of the changed table.
    pub schema: String,
    /// Name of the changed table.
    pub table: String,
    /// Change type: `INSERT`, `UPDATE` or `DELETE`.
    #[serde(rename = "type")]
    pub change_type: String,
    /// Commit timestamp of the transaction, as sent by the server.
    #[serde(default)]
    pub commit_timestamp: Option<String>,
    /// Column names and types of the table.
    #[serde(default)]
    pub columns: Vec<ColumnInfo>,
    /// The new row (inserts and updates).
    #[serde(default)]
    pub record: Option<Value>,
    /// The previous row (updates and deletes; depends on replica identity).
    #[serde(default)]
    pub old_record: Option<Value>,
    /// Errors reported by the server for this change, if any.
    #[serde(default)]
    pub errors: Option<Value>,
}

/// Column metadata from a postgres_changes payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ColumnInfo {
    /// Column name.
    pub name: String,
    /// Postgres type name of the column.
    #[serde(rename = "type")]
    pub column_type: String,
}

// ── Presence ──────────────────────────────────────────────────────────────────

/// Full presence state: key → list of presence metas.
pub type PresenceState = HashMap<String, Vec<PresenceMeta>>;

/// Metadata associated with a single presence entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PresenceMeta {
    /// Phoenix-assigned reference for this presence entry.
    #[serde(default)]
    pub phx_ref: Option<String>,
    /// Reference of the entry this one replaced, set on updates.
    #[serde(default)]
    pub phx_ref_prev: Option<String>,
    /// User-tracked presence data.
    #[serde(flatten)]
    pub data: Value,
}

/// A presence diff message from the server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PresenceDiff {
    /// Entries that joined, by presence key.
    pub joins: HashMap<String, PresenceEntry>,
    /// Entries that left, by presence key.
    pub leaves: HashMap<String, PresenceEntry>,
}

/// A single presence entry containing its metas.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PresenceEntry {
    /// The metas for this presence key.
    pub metas: Vec<PresenceMeta>,
}

// ── Join Payload ──────────────────────────────────────────────────────────────

/// The payload sent with `phx_join` to configure channel features.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct JoinPayload {
    /// Channel feature configuration.
    pub config: JoinConfig,
    /// Access token (JWT) used to authorize the join.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_token: Option<String>,
}

/// Channel configuration sent during join.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct JoinConfig {
    /// Broadcast settings.
    pub broadcast: BroadcastConfig,
    /// Presence settings.
    pub presence: PresenceConfig,
    /// Postgres changes subscriptions.
    pub postgres_changes: Vec<PostgresChangesFilter>,
    /// Private channel: Realtime authorizes the join with RLS policies on
    /// `realtime.messages` instead of allowing every client.
    #[serde(default)]
    pub private: bool,
    /// Sent only when the channel waits for its `postgres_changes` bindings
    /// (see `ChannelBuilder::postgres_changes_wait`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub postgres_changes_options: Option<PostgresChangesOptions>,
}

/// The `postgres_changes_options` of a join: the server holds its reply until
/// the `postgres_changes` bindings are set up, for up to `timeout` ms
/// (Realtime v2.130.0 or later).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PostgresChangesOptions {
    /// Hold the join reply until the bindings are set up.
    pub wait: bool,
    /// How long the server may hold the reply, in milliseconds.
    pub timeout: u64,
}

/// Replay options for historical broadcast messages on a private channel
/// (`config.broadcast.replay` in `phx_join`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct BroadcastReplayConfig {
    /// Epoch timestamp in milliseconds from which persisted messages should be
    /// replayed.
    pub since: u64,
    /// Optional maximum number of replayed messages to receive.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

impl BroadcastReplayConfig {
    /// Replay persisted messages created since `since_ms` (Unix epoch
    /// milliseconds).
    pub fn new(since_ms: u64) -> Self {
        Self {
            since: since_ms,
            limit: None,
        }
    }

    /// Cap the number of replayed messages.
    pub fn limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }
}

/// Persistence mode for a broadcast message sent on a private channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BroadcastPersist {
    /// Store the message for the server's maximum retention (`persist=true`).
    MaxRetention,
    /// Store the message for `ttl` seconds (`persist[ttl]=<ttl>`).
    Ttl(u64),
}

/// Per-message options for [`RealtimeChannel::send_broadcast_with_options`](crate::RealtimeChannel::send_broadcast_with_options)
/// and [`RealtimeChannel::http_send_with_options`](crate::RealtimeChannel::http_send_with_options).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct BroadcastSendOptions {
    /// Persist the broadcast message on a private channel so subscribers can
    /// replay it later.
    pub persist: Option<BroadcastPersist>,
}

impl BroadcastSendOptions {
    /// Empty options (ephemeral broadcast).
    pub fn new() -> Self {
        Self::default()
    }

    /// Persist the message for the server's maximum retention.
    pub fn persist(mut self) -> Self {
        self.persist = Some(BroadcastPersist::MaxRetention);
        self
    }

    /// Persist the message for `ttl_seconds` seconds.
    pub fn persist_ttl(mut self, ttl_seconds: u64) -> Self {
        self.persist = Some(BroadcastPersist::Ttl(ttl_seconds));
        self
    }
}

/// Broadcast feature configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct BroadcastConfig {
    /// Ask the server to acknowledge each broadcast.
    pub ack: bool,
    /// Receive broadcasts this client sent itself.
    #[serde(rename = "self")]
    pub self_send: bool,
    /// Replay persisted messages from a private channel on join.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replay: Option<BroadcastReplayConfig>,
}

/// Presence feature configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct PresenceConfig {
    /// Presence key identifying this client.
    pub key: String,
    /// Whether the server should track presence for this channel. Set when a
    /// presence callback is registered or `ChannelBuilder::presence_enabled`
    /// is called (realtime-js `config.presence.enabled`).
    #[serde(default)]
    pub enabled: bool,
}

// ── Realtime Client Config ────────────────────────────────────────────────────

/// Configuration for the RealtimeClient.
///
/// Build it with [`RealtimeConfig::new`] (or [`Default`] plus
/// [`with_url`](Self::with_url) / [`with_api_key`](Self::with_api_key)) and
/// the chainable `with_*` setters:
///
/// ```
/// use std::time::Duration;
/// use supabase_client_realtime::{RealtimeConfig, ReconnectConfig};
///
/// let config = RealtimeConfig::new("http://localhost:54321", "anon-key")
///     .with_heartbeat_interval(Duration::from_secs(15))
///     .with_subscribe_timeout(Duration::from_secs(5))
///     .with_header("x-client-info", "my-app")
///     .with_reconnect(ReconnectConfig::default().with_max_attempts(Some(10)));
/// assert_eq!(config.heartbeat_interval, Duration::from_secs(15));
/// ```
///
/// The user access token is not part of the configuration: set it on the
/// client with `RealtimeClient::set_auth`, or follow a session with
/// `RealtimeClient::with_session_token`.
///
/// The `Debug` output redacts `api_key` and the values of `headers`.
#[derive(Clone)]
#[non_exhaustive]
pub struct RealtimeConfig {
    /// The Supabase project URL (http/https).
    pub url: String,
    /// The Supabase API key.
    pub api_key: String,
    /// Heartbeat interval (default: 25s).
    pub heartbeat_interval: Duration,
    /// Timeout for subscribe operations (default: 10s).
    pub subscribe_timeout: Duration,
    /// Reconnection backoff intervals.
    pub reconnect: ReconnectConfig,
    /// Custom headers to include in the WebSocket handshake request.
    pub headers: HashMap<String, String>,
    /// Timeout for establishing the WebSocket connection (default: 10s).
    pub connect_timeout: Duration,
    /// Timeout for writing a single message to the WebSocket, and for the
    /// HTTP broadcast fallback (default: 10s). A write that takes longer is
    /// treated as a dead connection: it fails with
    /// [`RealtimeError::SendTimeout`](crate::RealtimeError::SendTimeout) and
    /// the client reconnects.
    pub send_timeout: Duration,
    /// Connect on demand (default: `true` since 0.6.0). See
    /// [`with_auto_connect`](Self::with_auto_connect).
    pub auto_connect: bool,
    /// Optional delay before automatically disconnecting the WebSocket after
    /// the last channel is removed (deferred socket disconnect). `None` (the
    /// default) keeps the socket open until [`RealtimeClient::disconnect`](crate::RealtimeClient::disconnect).
    pub disconnect_delay: Option<Duration>,
    /// Optional async callback providing the current JWT on connect and each
    /// heartbeat (dynamic access token callback / third-party auth).
    pub access_token_provider: Option<supabase_client_core::AccessTokenProvider>,
}

impl RealtimeConfig {
    /// Create a configuration for the given project URL and API key, with defaults for all other options.
    pub fn new(url: impl Into<String>, api_key: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            api_key: api_key.into(),
            heartbeat_interval: Duration::from_secs(25),
            subscribe_timeout: Duration::from_secs(10),
            reconnect: ReconnectConfig::default(),
            headers: HashMap::new(),
            connect_timeout: Duration::from_secs(10),
            send_timeout: Duration::from_secs(10),
            auto_connect: true,
            disconnect_delay: None,
            access_token_provider: None,
        }
    }

    /// Set the Supabase project URL (http/https).
    pub fn with_url(mut self, url: impl Into<String>) -> Self {
        self.url = url.into();
        self
    }

    /// Set the Supabase API key.
    pub fn with_api_key(mut self, api_key: impl Into<String>) -> Self {
        self.api_key = api_key.into();
        self
    }

    /// Set the heartbeat interval.
    pub fn with_heartbeat_interval(mut self, interval: Duration) -> Self {
        self.heartbeat_interval = interval;
        self
    }

    /// Set the timeout for subscribe (`phx_join`) operations.
    pub fn with_subscribe_timeout(mut self, timeout: Duration) -> Self {
        self.subscribe_timeout = timeout;
        self
    }

    /// Add one custom header for the WebSocket handshake (replacing any
    /// header with the same name).
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.insert(name.into(), value.into());
        self
    }

    /// Set the WebSocket connect timeout.
    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Set the per-message send timeout.
    pub fn with_send_timeout(mut self, timeout: Duration) -> Self {
        self.send_timeout = timeout;
        self
    }

    /// Set the reconnect / channel rejoin backoff configuration.
    pub fn with_reconnect(mut self, reconnect: ReconnectConfig) -> Self {
        self.reconnect = reconnect;
        self
    }

    /// Set custom headers for the WebSocket handshake (replaces all headers).
    pub fn with_headers(mut self, headers: HashMap<String, String>) -> Self {
        self.headers = headers;
        self
    }

    /// Whether `subscribe()` opens the connection itself, like realtime-js
    /// `channel.subscribe()` (default: `true` since 0.6.0; it was `false`
    /// in 0.5.2, where the option was introduced).
    ///
    /// With `true`, `ChannelBuilder::subscribe` on a client that is not
    /// connected (never connected, after `disconnect()`, or after the
    /// reconnect gave up) registers the channel, starts connecting as
    /// `RealtimeClient::connect` would, and joins once the socket is open;
    /// the call returns when the join is answered, as usual. Subscribes
    /// issued while that connection is being opened share it. If the
    /// connection cannot be opened, the waiting subscribes fail with the
    /// connect error (the error `connect()` would have returned) and their
    /// channels are not registered; nothing is retried. Calling
    /// `connect()` while that connection is being opened waits for it and
    /// returns its outcome: `Ok(())` once the socket is open, the connect
    /// error if it fails, or
    /// [`RealtimeError::ConnectionClosed`](crate::RealtimeError::ConnectionClosed)
    /// if `disconnect()` abandons it.
    ///
    /// With `false` (the behaviour before 0.6.0), such a `subscribe()` fails
    /// with
    /// [`RealtimeError::ConnectionClosed`](crate::RealtimeError::ConnectionClosed)
    /// and registers nothing: call `connect()` first.
    ///
    /// ```
    /// use supabase_client_realtime::RealtimeConfig;
    ///
    /// // The default since 0.6.0.
    /// assert!(RealtimeConfig::new("http://localhost:54321", "anon-key").auto_connect);
    ///
    /// // Opt out: `subscribe()` needs an explicit `connect()` first.
    /// let config = RealtimeConfig::new("http://localhost:54321", "anon-key")
    ///     .with_auto_connect(false);
    /// assert!(!config.auto_connect);
    /// ```
    pub fn with_auto_connect(mut self, auto_connect: bool) -> Self {
        self.auto_connect = auto_connect;
        self
    }

    /// Delay automatic WebSocket disconnection by `delay` after the last
    /// channel is removed. If a new channel subscribes before `delay` elapses,
    /// the disconnect is cancelled and the existing socket is reused.
    pub fn with_disconnect_delay(mut self, delay: Duration) -> Self {
        self.disconnect_delay = Some(delay);
        self
    }

    /// Supply a dynamic async JWT provider invoked on connect and on each
    /// heartbeat to keep WebSocket authorization current.
    pub fn with_access_token_provider(
        mut self,
        provider: supabase_client_core::AccessTokenProvider,
    ) -> Self {
        self.access_token_provider = Some(provider);
        self
    }

    /// Convenience wrapper around [`with_access_token_provider`](Self::with_access_token_provider)
    /// taking an async closure directly.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn with_access_token_callback<F, Fut>(self, callback: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = supabase_client_core::SupabaseResult<Option<String>>>
            + Send
            + 'static,
    {
        self.with_access_token_provider(supabase_client_core::AccessTokenProvider::new(callback))
    }

    /// Convenience wrapper around [`with_access_token_provider`](Self::with_access_token_provider)
    /// taking an async closure directly.
    #[cfg(target_arch = "wasm32")]
    pub fn with_access_token_callback<F, Fut>(self, callback: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = supabase_client_core::SupabaseResult<Option<String>>>
            + 'static,
    {
        self.with_access_token_provider(supabase_client_core::AccessTokenProvider::new(callback))
    }
}

/// Empty `url` and `api_key` (set them with [`with_url`](RealtimeConfig::with_url)
/// and [`with_api_key`](RealtimeConfig::with_api_key); `RealtimeClient::with_config`
/// rejects empty values) and the same defaults as [`RealtimeConfig::new`] for
/// everything else.
impl Default for RealtimeConfig {
    fn default() -> Self {
        Self::new(String::new(), String::new())
    }
}

impl fmt::Debug for RealtimeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealtimeConfig")
            .field("url", &self.url)
            .field("api_key", &"[redacted]")
            .field("heartbeat_interval", &self.heartbeat_interval)
            .field("subscribe_timeout", &self.subscribe_timeout)
            .field("reconnect", &self.reconnect)
            .field("headers", &RedactedHeaders(&self.headers))
            .field("connect_timeout", &self.connect_timeout)
            .field("send_timeout", &self.send_timeout)
            .field("auto_connect", &self.auto_connect)
            .field("disconnect_delay", &self.disconnect_delay)
            .field("access_token_provider", &self.access_token_provider)
            .finish()
    }
}

/// Debug helper that prints header names but hides their values, since custom
/// handshake headers commonly carry credentials.
struct RedactedHeaders<'a>(&'a HashMap<String, String>);

impl fmt::Debug for RedactedHeaders<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map()
            .entries(self.0.keys().map(|name| (name, "[redacted]")))
            .finish()
    }
}

/// Reconnection backoff configuration.
///
/// The same backoff schedule is used for reconnecting the WebSocket and for
/// rejoining a single channel after a `phx_error` or a join timeout
/// (realtime-js `reconnectAfterMs`). Channel rejoins retry indefinitely with
/// this backoff until the channel is joined or unsubscribed (realtime-js
/// `rejoinTimer`); [`max_attempts`](Self::max_attempts) only bounds socket
/// reconnects.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ReconnectConfig {
    /// Backoff intervals to try in order.
    pub intervals: Vec<Duration>,
    /// Fallback interval once all intervals are exhausted.
    pub fallback: Duration,
    /// Maximum number of consecutive reconnect attempts before the client
    /// gives up (default `None`: retry forever with the capped backoff).
    /// When it gives up, every channel is marked `Errored` and its status
    /// callback gets `ChannelError`; a later `connect()` rejoins them.
    pub max_attempts: Option<u32>,
}

impl ReconnectConfig {
    /// Set the backoff intervals to try in order.
    pub fn with_intervals(mut self, intervals: Vec<Duration>) -> Self {
        self.intervals = intervals;
        self
    }

    /// Set the fallback interval used once all intervals are exhausted.
    pub fn with_fallback(mut self, fallback: Duration) -> Self {
        self.fallback = fallback;
        self
    }

    /// Limit the number of consecutive reconnect attempts (`None` = forever).
    pub fn with_max_attempts(mut self, max_attempts: Option<u32>) -> Self {
        self.max_attempts = max_attempts;
        self
    }

    /// Backoff delay before the zero-based `attempt`.
    pub fn delay_for(&self, attempt: usize) -> Duration {
        self.intervals
            .get(attempt)
            .copied()
            .unwrap_or(self.fallback)
    }
}

impl Default for ReconnectConfig {
    fn default() -> Self {
        Self {
            intervals: vec![
                Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_secs(5),
                Duration::from_secs(10),
            ],
            fallback: Duration::from_secs(10),
            max_attempts: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn realtime_config_debug_redacts_secrets() {
        let mut headers = HashMap::new();
        headers.insert("Authorization".to_string(), "Bearer secret-jwt".to_string());
        let config =
            RealtimeConfig::new("http://localhost:54321", "secret-api-key").with_headers(headers);
        let debug = format!("{:?}", config);
        assert!(debug.contains("api_key"), "{}", debug);
        assert!(debug.contains("Authorization"), "{}", debug);
        assert!(debug.contains("[redacted]"), "{}", debug);
        assert!(!debug.contains("secret-api-key"), "{}", debug);
        assert!(!debug.contains("secret-jwt"), "{}", debug);
        assert!(debug.contains("http://localhost:54321"), "{}", debug);
    }

    /// 0.6.0: auto-connect is the default (realtime-js parity), for both
    /// constructors; `with_auto_connect(false)` opts out.
    #[test]
    fn auto_connect_is_the_default() {
        assert!(RealtimeConfig::new("http://localhost:54321", "k").auto_connect);
        assert!(RealtimeConfig::default().auto_connect);
        assert!(
            !RealtimeConfig::new("http://localhost:54321", "k")
                .with_auto_connect(false)
                .auto_connect
        );
    }

    #[test]
    fn display_matches_the_wire_and_js_names() {
        let states = [
            (ChannelState::Closed, "closed"),
            (ChannelState::Joining, "joining"),
            (ChannelState::Joined, "joined"),
            (ChannelState::Errored, "errored"),
        ];
        for (state, name) in states {
            assert_eq!(state.to_string(), name);
        }
        let statuses = [
            (SubscriptionStatus::Subscribed, "SUBSCRIBED"),
            (SubscriptionStatus::TimedOut, "TIMED_OUT"),
            (SubscriptionStatus::Closed, "CLOSED"),
            (SubscriptionStatus::ChannelError, "CHANNEL_ERROR"),
        ];
        for (status, name) in statuses {
            assert_eq!(status.to_string(), name);
        }
        let events = [
            (PostgresChangesEvent::All, "*"),
            (PostgresChangesEvent::Insert, "INSERT"),
            (PostgresChangesEvent::Update, "UPDATE"),
            (PostgresChangesEvent::Delete, "DELETE"),
        ];
        for (event, name) in events {
            assert_eq!(event.to_string(), name);
            // Display and the serde names agree, both ways.
            assert_eq!(serde_json::to_value(event).unwrap(), Value::from(name));
            let back: PostgresChangesEvent = serde_json::from_value(Value::from(name)).unwrap();
            assert_eq!(back, event);
        }
        assert!(serde_json::from_value::<PostgresChangesEvent>(Value::from("insert")).is_err());
    }

    #[test]
    fn postgres_changes_filter_builders_and_serialization() {
        let table = PostgresChangesFilter::new("public", "messages");
        assert_eq!(table.event, "*");
        assert_eq!(table.table.as_deref(), Some("messages"));
        assert_eq!(table.filter, None);
        // Absent table / filter are omitted from the join config.
        assert_eq!(
            serde_json::to_value(&table).unwrap(),
            serde_json::json!({"event": "*", "schema": "public", "table": "messages"})
        );

        let filtered = PostgresChangesFilter::new("public", "messages")
            .event(PostgresChangesEvent::Update)
            .with_filter("id=eq.1");
        assert_eq!(
            serde_json::to_value(&filtered).unwrap(),
            serde_json::json!({
                "event": "UPDATE", "schema": "public", "table": "messages", "filter": "id=eq.1"
            })
        );

        let schema =
            PostgresChangesFilter::schema_only("audit").event(PostgresChangesEvent::Delete);
        assert_eq!(
            serde_json::to_value(&schema).unwrap(),
            serde_json::json!({"event": "DELETE", "schema": "audit"})
        );
        let back: PostgresChangesFilter =
            serde_json::from_value(serde_json::json!({"event": "*", "schema": "audit"})).unwrap();
        assert_eq!(back.table, None);
        assert_eq!(back.filter, None);
    }

    #[test]
    fn realtime_config_builders() {
        let config = RealtimeConfig::new("http://localhost:54321", "key");
        assert_eq!(config.heartbeat_interval, Duration::from_secs(25));
        assert_eq!(config.subscribe_timeout, Duration::from_secs(10));
        assert_eq!(config.connect_timeout, Duration::from_secs(10));
        assert_eq!(config.send_timeout, Duration::from_secs(10));
        assert_eq!(config.reconnect.intervals.len(), 4);
        assert!(config.headers.is_empty());

        let reconnect = ReconnectConfig {
            intervals: vec![Duration::from_millis(5)],
            fallback: Duration::from_millis(7),
            max_attempts: None,
        }
        .with_max_attempts(Some(3));
        let config = config
            .with_connect_timeout(Duration::from_millis(100))
            .with_send_timeout(Duration::from_millis(200))
            .with_reconnect(reconnect);
        assert_eq!(config.connect_timeout, Duration::from_millis(100));
        assert_eq!(config.send_timeout, Duration::from_millis(200));
        assert_eq!(config.reconnect.max_attempts, Some(3));
        assert_eq!(config.reconnect.delay_for(0), Duration::from_millis(5));
        assert_eq!(config.reconnect.delay_for(1), Duration::from_millis(7));
        assert_eq!(
            config
                .reconnect
                .clone()
                .with_max_attempts(None)
                .max_attempts,
            None
        );

        // No intervals at all: every attempt uses the fallback.
        let only_fallback = ReconnectConfig {
            intervals: vec![],
            fallback: Duration::from_millis(9),
            max_attempts: None,
        };
        assert_eq!(only_fallback.delay_for(0), Duration::from_millis(9));
    }

    #[test]
    fn join_payload_wire_format() {
        let payload = JoinPayload {
            config: JoinConfig {
                broadcast: BroadcastConfig {
                    ack: true,
                    self_send: false,
                    replay: None,
                },
                presence: PresenceConfig {
                    key: "user-1".into(),
                    enabled: true,
                },
                postgres_changes: vec![PostgresChangesFilter::new("public", "a")],
                private: true,
                postgres_changes_options: None,
            },
            access_token: None,
        };
        // `self_send` is `self` on the wire; no access_token key when None.
        assert_eq!(
            serde_json::to_value(&payload).unwrap(),
            serde_json::json!({"config": {
                "broadcast": {"ack": true, "self": false},
                "presence": {"key": "user-1", "enabled": true},
                "postgres_changes": [{"event": "*", "schema": "public", "table": "a"}],
                "private": true,
            }})
        );
        let with_token = JoinPayload {
            access_token: Some("jwt".into()),
            ..payload
        };
        assert_eq!(
            serde_json::to_value(&with_token).unwrap()["access_token"],
            "jwt"
        );

        // `private` and `presence.enabled` default to false when absent.
        let decoded: JoinPayload = serde_json::from_value(serde_json::json!({"config": {
            "broadcast": {"ack": false, "self": true},
            "presence": {"key": ""},
            "postgres_changes": [],
        }}))
        .unwrap();
        assert!(!decoded.config.private);
        assert!(!decoded.config.presence.enabled);
        assert!(decoded.config.broadcast.self_send);
        assert_eq!(decoded.access_token, None);
    }

    #[test]
    fn presence_and_change_payload_serde() {
        // Unknown meta fields are kept in `data` (flatten), refs are split out.
        let meta: PresenceMeta = serde_json::from_value(
            serde_json::json!({"phx_ref": "r1", "phx_ref_prev": "r0", "status": "online"}),
        )
        .unwrap();
        assert_eq!(meta.phx_ref.as_deref(), Some("r1"));
        assert_eq!(meta.phx_ref_prev.as_deref(), Some("r0"));
        assert_eq!(meta.data, serde_json::json!({"status": "online"}));
        let bare: PresenceMeta = serde_json::from_value(serde_json::json!({})).unwrap();
        assert_eq!(bare.phx_ref, None);

        let diff: PresenceDiff = serde_json::from_value(serde_json::json!({
            "joins": {"u1": {"metas": [{"phx_ref": "a"}]}},
            "leaves": {},
        }))
        .unwrap();
        assert_eq!(diff.joins["u1"].metas.len(), 1);
        assert!(diff.leaves.is_empty());

        // Optional change fields default when the server omits them.
        let change: PostgresChangePayload = serde_json::from_value(serde_json::json!({
            "schema": "public", "table": "a", "type": "DELETE",
        }))
        .unwrap();
        assert_eq!(change.change_type, "DELETE");
        assert!(change.columns.is_empty());
        assert_eq!(change.record, None);
        assert_eq!(change.commit_timestamp, None);
        let column: ColumnInfo =
            serde_json::from_value(serde_json::json!({"name": "id", "type": "int8"})).unwrap();
        assert_eq!(column.column_type, "int8");
    }

    #[test]
    fn phoenix_message_ref_field_names() {
        let msg = PhoenixMessage {
            event: "phx_join".into(),
            topic: "realtime:room".into(),
            payload: serde_json::json!({}),
            msg_ref: Some("2".into()),
            join_ref: Some("1".into()),
        };
        assert_eq!(
            serde_json::to_value(&msg).unwrap(),
            serde_json::json!({
                "event": "phx_join", "topic": "realtime:room", "payload": {},
                "ref": "2", "join_ref": "1",
            })
        );
        // Server frames carry `"ref": null` and may omit join_ref.
        let decoded: PhoenixMessage = serde_json::from_str(
            r#"{"event":"broadcast","topic":"realtime:room","payload":{},"ref":null}"#,
        )
        .unwrap();
        assert_eq!(decoded.msg_ref, None);
        assert_eq!(decoded.join_ref, None);
        // Missing required fields are a decode error, not a panic.
        assert!(serde_json::from_str::<PhoenixMessage>(r#"{"event":"x"}"#).is_err());
    }

    #[test]
    fn postgres_row_filter_operators_negation_quoting_and_combining() {
        assert_eq!(PostgresRowFilter::eq("id", 42).to_string(), "id=eq.42");
        assert_eq!(
            PostgresRowFilter::neq("status", "deleted").to_string(),
            "status=neq.deleted"
        );
        assert_eq!(
            PostgresRowFilter::eq("id", 5).not().to_string(),
            "id=not.eq.5"
        );
        assert_eq!(
            PostgresRowFilter::in_("role", ["admin", "mod,ops"]).to_string(),
            r#"role=in.(admin,"mod,ops")"#
        );
        assert_eq!(
            PostgresRowFilter::eq("note", r#"a,"b"(c)\d"#).to_string(),
            r#"note=eq."a,\"b\"(c)\\d""#
        );
        assert_eq!(
            PostgresRowFilter::is_distinct("x", "null").to_string(),
            "x=isdistinct.null"
        );
        assert_eq!(
            PostgresRowFilter::match_regex("name", "^foo").to_string(),
            "name=match.^foo"
        );
        assert_eq!(
            PostgresRowFilter::imatch_regex("name", "^foo").to_string(),
            "name=imatch.^foo"
        );

        let multi = PostgresChangesFilter::new("public", "messages")
            .with_filter(PostgresRowFilter::eq("room_id", 10))
            .and_filter(PostgresRowFilter::neq("status", "archived"))
            .and_filter("user_id=eq.7");
        assert_eq!(
            multi.filter.as_deref(),
            Some("room_id=eq.10,status=neq.archived,user_id=eq.7")
        );

        let via_iter = PostgresChangesFilter::new("public", "messages").with_filters([
            PostgresRowFilter::gte("score", 100),
            PostgresRowFilter::is("deleted_at", "null"),
        ]);
        assert_eq!(
            via_iter.filter.as_deref(),
            Some("score=gte.100,deleted_at=is.null")
        );
    }

    #[test]
    fn broadcast_replay_config_wire_format() {
        let payload = JoinPayload {
            config: JoinConfig {
                broadcast: BroadcastConfig {
                    ack: false,
                    self_send: false,
                    replay: Some(BroadcastReplayConfig::new(1_700_000_000_000).limit(25)),
                },
                presence: PresenceConfig::default(),
                postgres_changes: vec![],
                private: true,
                postgres_changes_options: None,
            },
            access_token: None,
        };
        assert_eq!(
            serde_json::to_value(&payload).unwrap()["config"]["broadcast"],
            serde_json::json!({
                "ack": false,
                "self": false,
                "replay": {
                    "since": 1_700_000_000_000u64,
                    "limit": 25
                }
            })
        );

        let without_limit = BroadcastReplayConfig::new(1_700_000_000_000);
        assert_eq!(
            serde_json::to_value(&without_limit).unwrap(),
            serde_json::json!({ "since": 1_700_000_000_000u64 })
        );
    }
}
