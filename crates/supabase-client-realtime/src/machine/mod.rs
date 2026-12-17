//! Sans-IO core of the realtime client: the Phoenix Channels protocol as a
//! plain, single-owner state machine (see `docs/design/realtime-sans-io-*.md`).
//!
//! The machine never does I/O, never reads a clock and never runs a
//! callback. A driver feeds it inputs (`handle_*`), each stamped with the
//! time `now` since the driver's epoch, and drains what the machine wants
//! done with [`Machine::poll_output`]. Deadlines the machine owns are
//! exposed through [`Machine::poll_timeout`] and fired by
//! [`Machine::handle_timeout`]. Everything is deterministic: the same inputs
//! and `now` values give the same outputs, and no `HashMap` order can reach
//! an output.
//!
//! `conn.rs` holds the connection lifecycle (connect / disconnect,
//! heartbeat, reconnect backoff), `channel.rs` the channel lifecycle (join,
//! rejoin, leave, errors, close, token sync), `route.rs` the routing of
//! server-pushed frames (broadcast, postgres_changes, presence, system) and
//! acknowledged broadcasts, `timers.rs` the deadline set. The driver that
//! runs the machine is `crate::driver`.

mod channel;
mod conn;
mod route;
mod timers;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, VecDeque};
use std::time::Duration;

use serde_json::Value;
use tracing::{debug, trace};

use crate::error::RealtimeError;
use crate::types::{
    BroadcastConfig, ChannelState, PhoenixMessage, PostgresChangePayload, PostgresChangesEvent,
    PostgresChangesFilter, PresenceConfig, PresenceMeta, PresenceState, RealtimeConfig,
    ReconnectConfig, SubscriptionStatus,
};

pub(crate) use channel::ChannelSm;
pub(crate) use conn::{ConnState, LostReason};
pub(crate) use timers::{TimerId, TimerKind, Timers};

// ── Time ──────────────────────────────────────────────────────────────────────

/// Monotonic time since the driver's epoch. The machine never reads a clock;
/// every input carries its `now`, and the machine stores deadlines (never
/// durations in flight).
pub(crate) type Now = Duration;

/// `now + after`, saturating instead of panicking at the end of time.
fn deadline(now: Now, after: Duration) -> Now {
    now.checked_add(after).unwrap_or(Duration::MAX)
}

// ── Identities ────────────────────────────────────────────────────────────────

/// Identity of a registered channel, allocated by the machine on `Subscribe`
/// and never reused. The topic string is not the identity: a topic can be
/// removed and subscribed again, and the old channel's late frames must not
/// reach the new one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct ChannelId(pub(crate) u64);

/// Identity of a caller's pending operation, allocated by the driver or
/// handle; the machine echoes it back in exactly one [`Output::Complete`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct OpId(pub(crate) u64);

/// Index of a binding within one channel's bindings; the driver keeps the
/// callbacks in the same order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct BindingId(pub(crate) u32);

// ── Commands (API surface → machine) ──────────────────────────────────────────

/// Machine-side twin of the private `JoinConfig` plus the explicit
/// per-channel access token, if one was given.
#[derive(Debug, Clone)]
pub(crate) struct JoinSpec {
    /// Broadcast settings (`ack`, `self`).
    pub broadcast: BroadcastConfig,
    /// Presence settings (`key`, `enabled`).
    pub presence: PresenceConfig,
    /// Postgres changes subscriptions, in binding order.
    pub postgres_changes: Vec<PostgresChangesFilter>,
    /// Private channel (RLS-authorized join).
    pub private: bool,
    /// Access token the channel was built with (the handle's snapshot of
    /// the client token, like today's `ChannelBuilder::access_token`). It
    /// is the join token while the client manages none (no `set_auth`, no
    /// session slot); see [`Machine::managed_token`].
    pub access_token: Option<String>,
    /// `Some(wait)` when the join waits up to `wait` for the server to set up
    /// the `postgres_changes` bindings. Ignored without such a binding.
    pub postgres_changes_wait: Option<Duration>,
}

/// What the machine needs of a binding for routing: no callback. The
/// driver maps a [`BindingId`] (the index in the `Subscribe` list) straight
/// to the callback.
#[derive(Debug, Clone)]
pub(crate) enum BindingSpec {
    /// A `postgres_changes` binding.
    PostgresChanges {
        /// Index into `JoinSpec::postgres_changes`.
        filter_index: usize,
        /// Event type the binding listens for.
        event: PostgresChangesEvent,
    },
    /// A broadcast binding; `"*"` matches every event, case-insensitively.
    Broadcast {
        /// Event name or `"*"`.
        event: String,
    },
    /// Presence sync (full state) binding.
    PresenceSync,
    /// Presence join binding.
    PresenceJoin,
    /// Presence leave binding.
    PresenceLeave,
    /// `system` message binding.
    System,
}

/// A caller's request. `op` names the result the caller is waiting for;
/// the machine completes it exactly once.
#[derive(Debug)]
pub(crate) enum Command {
    /// Open the connection (no-op when already connecting, open or
    /// reconnecting).
    Connect {
        /// Pending result.
        op: OpId,
    },
    /// Close the connection for good: no reconnect, channels closed but
    /// kept registered.
    Disconnect {
        /// Pending result.
        op: OpId,
    },
    /// Register a channel and join it.
    Subscribe {
        /// Pending result; completes with `OpOk::Subscribed`.
        op: OpId,
        /// Full topic (`realtime:<name>`).
        topic: String,
        /// Join configuration.
        join: JoinSpec,
        /// Bindings, in `BindingId` order.
        bindings: Vec<BindingSpec>,
        /// Join (and ack) timeout of the channel.
        timeout: Duration,
    },
    /// Leave and unregister a channel (also `remove_channel` / `remove_all`).
    Unsubscribe {
        /// Pending result.
        op: OpId,
        /// Channel to leave.
        channel: ChannelId,
    },
    /// Send a broadcast; acknowledged per the channel's `JoinSpec`. Completes
    /// with [`OpOk::UseHttp`] when the channel cannot push (not `Joined`, or
    /// the connection is not Open): the handle then sends it over HTTP.
    Broadcast {
        /// Pending result.
        op: OpId,
        /// Channel to send on.
        channel: ChannelId,
        /// Broadcast event name.
        event: String,
        /// Broadcast payload.
        payload: Value,
    },
    /// Track presence.
    Track {
        /// Pending result.
        op: OpId,
        /// Channel to track on.
        channel: ChannelId,
        /// Presence payload.
        payload: Value,
    },
    /// Untrack presence.
    Untrack {
        /// Pending result.
        op: OpId,
        /// Channel to untrack on.
        channel: ChannelId,
    },
    /// Set (or clear) the client-level access token.
    SetAuth {
        /// Pending result.
        op: OpId,
        /// New token; `None` clears the `set_auth` override.
        token: Option<String>,
    },
    /// Apply a token resolved by the dynamic `access_token_provider` callback.
    ApplyProviderToken {
        /// Pending result.
        op: OpId,
        /// Resolved token, or `None` when no user is signed in.
        token: Option<String>,
    },
    /// Set one channel's explicit access token.
    UpdateChannelToken {
        /// Pending result.
        op: OpId,
        /// Channel to update.
        channel: ChannelId,
        /// New token.
        token: String,
    },
    /// App moved to foreground / machine woke from sleep: probe liveness
    /// immediately while Open.
    ForegroundSignal {
        /// Pending result.
        op: OpId,
    },
    /// Network path became usable: shorten reconnect backoff subject to the
    /// 2 s flapping cooldown.
    NetworkPathWake {
        /// Pending result.
        op: OpId,
    },
}

impl Command {
    /// The pending result this command names.
    pub(crate) fn op(&self) -> OpId {
        match self {
            Command::Connect { op }
            | Command::Disconnect { op }
            | Command::Subscribe { op, .. }
            | Command::Unsubscribe { op, .. }
            | Command::Broadcast { op, .. }
            | Command::Track { op, .. }
            | Command::Untrack { op, .. }
            | Command::SetAuth { op, .. }
            | Command::ApplyProviderToken { op, .. }
            | Command::UpdateChannelToken { op, .. }
            | Command::ForegroundSignal { op }
            | Command::NetworkPathWake { op } => *op,
        }
    }
}

// ── Outputs (machine → driver) ────────────────────────────────────────────────

/// Successful completion of a command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OpOk {
    /// Nothing to return.
    Unit,
    /// `Subscribe` registered this channel.
    Subscribed(ChannelId),
    /// `Broadcast` could not go over the WebSocket (the channel is not
    /// `Joined`, or the connection is not Open). Not an outcome for the
    /// caller: the handle turns it into the HTTP fallback
    /// (`send_broadcast_http`), as the old `RealtimeChannel::send_broadcast`
    /// did. The machine never does HTTP itself.
    UseHttp,
}

/// An event for one binding's callback, run by the driver.
#[derive(Debug, Clone)]
pub(crate) enum DispatchEvent {
    /// A decoded `postgres_changes` event.
    PostgresChange(PostgresChangePayload),
    /// A broadcast payload (`{}` when the frame had none).
    Broadcast(Value),
    /// The full presence state after a sync.
    PresenceSync(PresenceState),
    /// Presence key and the metas that joined.
    PresenceJoin(String, Vec<PresenceMeta>),
    /// Presence key and the metas that left.
    PresenceLeave(String, Vec<PresenceMeta>),
    /// Raw payload of a `system` message.
    System(Value),
}

/// A change the driver applies to the read-only snapshot behind the sync
/// getters (`is_connected()`, `state()`, `presence_state()`). It is emitted
/// before any `Complete` that depends on it, so a getter called right after
/// an awaited operation sees the new state.
///
/// Not `PartialEq`: the presence state holds `PresenceMeta`, which is not.
#[derive(Debug, Clone)]
pub(crate) enum SnapshotDelta {
    /// The connection became usable (entering Open) or stopped being usable
    /// (leaving Open, for any reason).
    Connected(bool),
    /// A channel was registered under `topic` (it shows up in `channels()`).
    ChannelRegistered {
        /// The new channel.
        channel: ChannelId,
        /// Its topic.
        topic: String,
    },
    /// A channel's state changed.
    Channel {
        /// The channel.
        channel: ChannelId,
        /// Its new state.
        state: ChannelState,
    },
    /// A channel was unregistered (unsubscribed, rejected join, `phx_close`).
    ChannelUnregistered {
        /// The channel.
        channel: ChannelId,
    },
    /// A channel's presence state changed (a `presence_state`, or a diff
    /// applied live). Emitted before the presence dispatches it causes.
    Presence {
        /// The channel.
        channel: ChannelId,
        /// Its full presence state.
        state: PresenceState,
    },
}

/// What the driver must do next, in causal order.
#[derive(Debug)]
pub(crate) enum Output {
    /// Run `connect_ws` (bounded by `connect_timeout`) and report the
    /// outcome with `handle_connected` or `handle_connect_failed`. At most
    /// one open is in flight at a time.
    OpenSocket,
    /// Send a close frame, drop the sink, and abandon an in-flight
    /// `OpenSocket` if there is one. Harmless when no socket exists.
    CloseSocket,
    /// Encode and write a frame (bounded by `send_timeout`; a timeout is
    /// reported back as `handle_connection_lost(SendTimeout)`). Only
    /// emitted while the connection is Open.
    Send(PhoenixMessage),
    /// Resolve a caller's pending result.
    Complete {
        /// The operation.
        op: OpId,
        /// Its outcome.
        result: Result<OpOk, RealtimeError>,
    },
    /// Run one binding's callback.
    Dispatch {
        /// Channel the binding belongs to.
        channel: ChannelId,
        /// Binding (index into the channel's callbacks).
        binding: BindingId,
        /// The event.
        event: DispatchEvent,
    },
    /// Run a channel's status callback.
    Status {
        /// The channel.
        channel: ChannelId,
        /// New subscription status.
        status: SubscriptionStatus,
        /// Error that goes with it, if any.
        error: Option<RealtimeError>,
    },
    /// Update the snapshot behind the sync getters.
    Snapshot(SnapshotDelta),
}

// ── Pending replies ───────────────────────────────────────────────────────────

/// A `phx_reply` the machine is waiting for, keyed by the ref it was sent
/// with. Heartbeat replies are tracked in [`ConnState::Open`] instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Pending {
    /// A `phx_join`.
    Join {
        /// Channel being joined.
        channel: ChannelId,
        /// Its timeout deadline.
        timer: TimerId,
    },
    /// An acknowledged broadcast. It outlives its channel: an ack still
    /// pending when the channel is unsubscribed (or closed by the server)
    /// resolves by its reply, its deadline or a lost connection, as in the
    /// old client.
    Ack {
        /// Caller waiting for the ack.
        op: OpId,
        /// Channel it was sent on.
        channel: ChannelId,
        /// Its timeout deadline.
        timer: TimerId,
        /// The channel timeout it was armed with (reported in `AckTimeout`).
        timeout: Duration,
    },
}

impl Pending {
    /// The timeout deadline of this reply.
    pub(crate) fn timer(&self) -> TimerId {
        match self {
            Pending::Join { timer, .. } | Pending::Ack { timer, .. } => *timer,
        }
    }
}

/// Parse a wire ref the machine could have produced: plain decimal digits
/// with no sign and no leading zeros, so that `"+5"` or `"05"` never match
/// the pending ref `5`.
fn parse_ref(text: &str) -> Option<u64> {
    let canonical = !text.is_empty()
        && text.bytes().all(|b| b.is_ascii_digit())
        && (text.len() == 1 || !text.starts_with('0'));
    if canonical {
        text.parse().ok()
    } else {
        None
    }
}

// ── Tokens ────────────────────────────────────────────────────────────────────

/// The access tokens the machine knows about.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Tokens {
    /// Token given with `set_auth`.
    set_auth: Option<String>,
    /// The followed session slot, as last observed by the driver: `None`
    /// when no slot was ever observed (no session is followed),
    /// `Some(None)` when the slot exists but holds no token (signed out).
    session: Option<Option<String>>,
    /// Managed token last applied to the channels (`set_auth`, the
    /// heartbeat sync, or a join that carried it while every `Joined`
    /// channel already held it), the old `synced_token`: the heartbeat
    /// pushes the managed token to the joined channels only when it
    /// differs.
    synced: Option<String>,
}

// ── Machine ───────────────────────────────────────────────────────────────────

/// The protocol state machine. One owner, no I/O, no clock, no locks.
#[derive(Debug)]
pub(crate) struct Machine {
    /// Interval between heartbeats.
    heartbeat_interval: Duration,
    /// Reconnect (and rejoin) backoff schedule.
    reconnect: ReconnectConfig,
    /// API key: the token of last resort once a session slot exists.
    api_key: String,
    /// `RealtimeConfig::auto_connect`: a `Subscribe` while Disconnected or
    /// GaveUp starts the connection itself instead of failing.
    auto_connect: bool,
    /// `RealtimeConfig::disconnect_delay`: delay before closing an idle Open
    /// socket once the last channel is removed.
    disconnect_delay: Option<Duration>,
    /// Whether `RealtimeConfig::access_token_provider` is configured (when
    /// true and no token is stored, `phx_join` omits `access_token`).
    has_token_provider: bool,
    /// Connection state.
    conn: ConnState,
    /// Armed deferred-disconnect deadline (only while Open with zero channels).
    deferred_disconnect_timer: Option<TimerId>,
    /// Monotonic timestamp when the most recent socket open attempt started
    /// (used for the 2 s network-path wake flapping cooldown).
    last_attempt_started: Option<Now>,
    /// Number of connections established so far (replaces `conn_gen`):
    /// a channel whose last join belongs to an older connection is
    /// rejoined on `connected`.
    conn_gen: u64,
    /// The ref the next outgoing frame gets. Starts at 1 like `RefCounter`
    /// and never resets, so refs are unique across reconnects.
    next_ref: u64,
    /// Replies the machine waits for, by ref (numeric, so iteration is in
    /// send order).
    pending: BTreeMap<u64, Pending>,
    /// Every armed deadline.
    timers: Timers,
    /// Access tokens.
    tokens: Tokens,
    /// Registered channels by identity (insertion order = subscription
    /// order, which every per-channel loop follows).
    channels: BTreeMap<ChannelId, ChannelSm>,
    /// The current channel of each registered topic (frames route by
    /// topic to it; a removed topic's late frames find nothing).
    topics: BTreeMap<String, ChannelId>,
    /// The next `ChannelId`; never reused.
    next_channel_id: u64,
    /// Outputs not yet drained by the driver, in causal order.
    outputs: VecDeque<Output>,
    /// `now` of the last `handle_timeout` call, for invariant 8.
    last_timeout_now: Now,
    /// The first channel state transition that left the documented graph
    /// (invariant 7), if any ever did.
    bad_transition: Option<String>,
}

impl Machine {
    /// A disconnected machine configured from `config` (heartbeat interval,
    /// reconnect schedule, API key, auto-connect).
    pub(crate) fn new(config: &RealtimeConfig) -> Self {
        Self {
            heartbeat_interval: config.heartbeat_interval,
            reconnect: config.reconnect.clone(),
            api_key: config.api_key.clone(),
            auto_connect: config.auto_connect,
            disconnect_delay: config.disconnect_delay,
            has_token_provider: config.access_token_provider.is_some(),
            conn: ConnState::Disconnected,
            deferred_disconnect_timer: None,
            last_attempt_started: None,
            conn_gen: 0,
            next_ref: 1,
            pending: BTreeMap::new(),
            timers: Timers::new(),
            tokens: Tokens::default(),
            channels: BTreeMap::new(),
            topics: BTreeMap::new(),
            next_channel_id: 1,
            outputs: VecDeque::new(),
            last_timeout_now: Duration::ZERO,
            bad_transition: None,
        }
    }

    // ── Inputs ────────────────────────────────────────────────────────────

    /// A caller's command.
    pub(crate) fn handle_command(&mut self, now: Now, cmd: Command) {
        match cmd {
            Command::Connect { op } => self.cmd_connect(now, op),
            Command::Disconnect { op } => self.cmd_disconnect(now, op),
            Command::Subscribe {
                op,
                topic,
                join,
                bindings,
                timeout,
            } => self.cmd_subscribe(now, op, topic, join, bindings, timeout),
            Command::Unsubscribe { op, channel } => self.cmd_unsubscribe(now, op, channel),
            Command::SetAuth { op, token } => self.cmd_set_auth(now, op, token),
            Command::ApplyProviderToken { op, token } => {
                self.cmd_apply_provider_token(now, op, token)
            }
            Command::UpdateChannelToken { op, channel, token } => {
                self.cmd_update_channel_token(now, op, channel, token)
            }
            Command::ForegroundSignal { op } => self.cmd_foreground_signal(now, op),
            Command::NetworkPathWake { op } => self.cmd_network_path_wake(now, op),
            Command::Track {
                op,
                channel,
                payload,
            } => self.cmd_track(now, op, channel, payload),
            Command::Untrack { op, channel } => self.cmd_untrack(now, op, channel),
            Command::Broadcast {
                op,
                channel,
                event,
                payload,
            } => self.cmd_broadcast(now, op, channel, event, payload),
        }
    }

    /// The driver's `OpenSocket` succeeded.
    pub(crate) fn handle_connected(&mut self, now: Now) {
        self.on_connected(now);
    }

    /// The driver's `OpenSocket` failed.
    pub(crate) fn handle_connect_failed(&mut self, now: Now, err: RealtimeError) {
        self.on_connect_failed(now, err);
    }

    /// The open socket is gone (server close, read error, EOF, write
    /// timeout).
    pub(crate) fn handle_connection_lost(&mut self, now: Now, reason: LostReason) {
        self.on_connection_lost(now, reason);
    }

    /// A frame the driver decoded. Frames that arrive while the connection
    /// is not Open (a race with a close the machine already decided) and
    /// frames nothing waits for are dropped.
    pub(crate) fn handle_frame(&mut self, now: Now, msg: PhoenixMessage) {
        if !self.is_open() {
            debug!(topic = %msg.topic, event = %msg.event, "Frame while not open; dropped");
            return;
        }
        trace!(topic = %msg.topic, event = %msg.event, "Frame");
        match msg.event.as_str() {
            "phx_reply" => self.on_reply(now, msg),
            "phx_close" => self.on_phx_close(now, &msg),
            "phx_error" => self.on_phx_error(now, &msg),
            "postgres_changes" => self.on_postgres_changes(&msg),
            "broadcast" => self.on_broadcast(&msg),
            "presence_state" => self.on_presence_state(msg),
            "presence_diff" => self.on_presence_diff(msg),
            "system" => self.on_system(&msg),
            other => trace!(event = other, "Unhandled event type"),
        }
    }

    /// Fire every deadline `<= now`, earliest first. A late call (with
    /// `now` well past a deadline) behaves as if the timer fired at its
    /// deadline, except that whatever it arms next is measured from `now`.
    pub(crate) fn handle_timeout(&mut self, now: Now) {
        self.last_timeout_now = self.last_timeout_now.max(now);
        for (id, kind) in self.timers.take_due(now) {
            match kind {
                TimerKind::Heartbeat => self.on_heartbeat_deadline(now, id),
                TimerKind::LivenessProbe => self.on_liveness_probe_deadline(now, id),
                TimerKind::DeferredDisconnect => self.on_deferred_disconnect_deadline(now, id),
                TimerKind::Backoff => self.on_backoff_deadline(now, id),
                TimerKind::JoinTimeout { channel, reference } => {
                    self.on_join_timeout(now, id, channel, reference)
                }
                TimerKind::Rejoin { channel } => self.on_rejoin_deadline(now, id, channel),
                TimerKind::AckTimeout { reference } => self.on_ack_timeout(id, reference),
            }
        }
    }

    /// The driver polled the followed session slot. `token` is the slot's
    /// content: `None` means the slot exists but holds no token (signed
    /// out), which makes the API key the token to use. Syncing a changed
    /// token to joined channels happens on the heartbeat
    /// (`sync_managed_token`), as in the old client.
    pub(crate) fn observe_session_token(&mut self, now: Now, token: Option<String>) {
        let _ = now;
        if self.tokens.session.as_ref() != Some(&token) {
            debug!(signed_in = token.is_some(), "Session token observed");
        }
        self.tokens.session = Some(token);
    }

    // ── Outputs ───────────────────────────────────────────────────────────

    /// The next output, in causal order. The driver drains until `None`
    /// after every input.
    pub(crate) fn poll_output(&mut self) -> Option<Output> {
        self.outputs.pop_front()
    }

    /// The earliest pending deadline; `None` when nothing is armed.
    pub(crate) fn poll_timeout(&self) -> Option<Now> {
        self.timers.next_deadline()
    }

    // ── Read-only state ───────────────────────────────────────────────────
    //
    // `is_open` and `managed_token` serve the machine itself; the rest is the
    // observation API of the test harness and the property tests.

    #[cfg(test)]
    /// The connection state.
    pub(crate) fn conn(&self) -> &ConnState {
        &self.conn
    }

    /// Whether the connection is Open (frames can be sent).
    pub(crate) fn is_open(&self) -> bool {
        matches!(self.conn, ConnState::Open { .. })
    }

    #[cfg(test)]
    /// Number of connections established so far.
    pub(crate) fn conn_gen(&self) -> u64 {
        self.conn_gen
    }

    /// The client-level token the precedence rule yields right now:
    /// `set_auth` > observed session token > API key once a session slot
    /// exists. `None` when neither `set_auth` nor a session is in play
    /// (channels then keep the token they were built with).
    pub(crate) fn managed_token(&self) -> Option<&str> {
        if let Some(token) = &self.tokens.set_auth {
            return Some(token);
        }
        match &self.tokens.session {
            Some(Some(token)) => Some(token),
            Some(None) => Some(&self.api_key),
            None => None,
        }
    }

    #[cfg(test)]
    /// The token last applied to the channels by `set_auth` or the
    /// heartbeat sync.
    pub(crate) fn synced_token(&self) -> Option<&str> {
        self.tokens.synced.as_deref()
    }

    #[cfg(test)]
    /// The pending replies, by ref.
    pub(crate) fn pending(&self) -> &BTreeMap<u64, Pending> {
        &self.pending
    }

    #[cfg(test)]
    /// The registered channels, in subscription order.
    pub(crate) fn channels(&self) -> &BTreeMap<ChannelId, ChannelSm> {
        &self.channels
    }

    #[cfg(test)]
    /// A registered channel.
    pub(crate) fn channel(&self, id: ChannelId) -> Option<&ChannelSm> {
        self.channels.get(&id)
    }

    #[cfg(test)]
    /// The current channel registered under `topic`.
    pub(crate) fn channel_by_topic(&self, topic: &str) -> Option<&ChannelSm> {
        self.topics.get(topic).and_then(|id| self.channels.get(id))
    }

    #[cfg(test)]
    /// The armed deadlines.
    pub(crate) fn timers(&self) -> &Timers {
        &self.timers
    }

    // ── Helpers ───────────────────────────────────────────────────────────

    /// Queue an output.
    fn emit(&mut self, output: Output) {
        self.outputs.push_back(output);
    }

    /// Queue a frame for the driver to write. Only legal while Open; a
    /// call in any other state is a machine bug and the frame is dropped
    /// (invariant 3 holds by construction).
    fn send(&mut self, msg: PhoenixMessage) {
        if !self.is_open() {
            debug_assert!(false, "send while not open: {msg:?}");
            tracing::error!(topic = %msg.topic, event = %msg.event, "Send while not open; dropped");
            return;
        }
        self.emit(Output::Send(msg));
    }

    /// Complete a caller's operation.
    fn complete(&mut self, op: OpId, result: Result<OpOk, RealtimeError>) {
        self.emit(Output::Complete { op, result });
    }

    /// Route a `phx_reply`: heartbeat acks by ref on the `phoenix` topic,
    /// everything else through the pending table.
    fn on_reply(&mut self, now: Now, msg: PhoenixMessage) {
        if msg.topic == "phoenix" {
            self.on_heartbeat_reply(now, &msg);
            return;
        }
        let Some(reference) = msg.msg_ref.as_deref().and_then(parse_ref) else {
            debug!(topic = %msg.topic, "Reply without a usable ref; dropped");
            return;
        };
        let Some(pending) = self.pending.remove(&reference) else {
            trace!(topic = %msg.topic, reference, "Reply without a waiter");
            return;
        };
        self.timers.cancel(pending.timer());
        match pending {
            Pending::Join { channel, .. } => self.on_join_reply(now, channel, reference, &msg),
            Pending::Ack { op, .. } => self.on_ack_reply(op, reference, &msg),
        }
    }

    /// Fail every pending reply because the connection went away (lost or
    /// intentionally closed): acks complete with `ConnectionClosed`, an
    /// in-flight join fails as the old `fail_join` did (a first subscribe
    /// completes with `ConnectionClosed` and is unregistered, a rejoin
    /// leaves the channel Errored for the next connection), and their
    /// deadlines are cancelled.
    fn fail_pending(&mut self) {
        let pending = std::mem::take(&mut self.pending);
        for (reference, entry) in pending {
            self.timers.cancel(entry.timer());
            match entry {
                Pending::Join { channel, .. } => {
                    debug!(reference, ?channel, "Join failed: connection closed");
                    self.fail_join_on_loss(channel);
                }
                Pending::Ack { op, .. } => self.complete(op, Err(RealtimeError::ConnectionClosed)),
            }
        }
    }

    // ── Invariants (brief §8; checked by the tests after every step) ──────

    #[cfg(test)]
    /// Check the structural invariants the machine can see on its own
    /// (1, 5, 6, 7 and 8 of the brief, plus internal consistency).
    /// Invariants 2 (the token on every join / access_token frame), 3 (no
    /// `Send` while not Open) and 4 (every `OpId` completes exactly once)
    /// are about the output stream and are checked by the test harness.
    /// Returns a description of the first violation.
    pub(crate) fn check_invariants(&self) -> Result<(), String> {
        self.timers.check_consistency()?;
        self.check_channel_invariants()?;

        // 5: pending replies belong to an Open connection.
        if !self.is_open() && !self.pending.is_empty() {
            return Err(format!(
                "{} pending replies while not open ({:?})",
                self.pending.len(),
                self.conn
            ));
        }

        // 6: deadlines only for live things.
        let mut heartbeats = 0usize;
        let mut probes = 0usize;
        let mut deferred_disconnects = 0usize;
        let mut backoffs = 0usize;
        for (id, at, kind) in self.timers.iter() {
            match kind {
                TimerKind::Heartbeat => {
                    heartbeats += 1;
                    match &self.conn {
                        ConnState::Open { heartbeat } if heartbeat.timer == Some(id) => {}
                        other => {
                            return Err(format!("heartbeat timer {id:?} while {other:?}"));
                        }
                    }
                }
                TimerKind::LivenessProbe => {
                    probes += 1;
                    match &self.conn {
                        ConnState::Open { heartbeat }
                            if heartbeat.probe_timer == Some(id) && heartbeat.unacked.is_some() => {
                        }
                        other => {
                            return Err(format!("liveness probe timer {id:?} while {other:?}"));
                        }
                    }
                }
                TimerKind::DeferredDisconnect => {
                    deferred_disconnects += 1;
                    if !self.is_open()
                        || !self.channels.is_empty()
                        || self.deferred_disconnect_timer != Some(id)
                    {
                        return Err(format!(
                            "deferred disconnect timer {id:?} while {:?} with {} channels (field {:?})",
                            self.conn,
                            self.channels.len(),
                            self.deferred_disconnect_timer
                        ));
                    }
                }
                TimerKind::Backoff => {
                    backoffs += 1;
                    match &self.conn {
                        ConnState::Backoff { timer, until, .. } if *timer == id && *until == at => {
                        }
                        other => {
                            return Err(format!("backoff timer {id:?} at {at:?} while {other:?}"));
                        }
                    }
                }
                TimerKind::JoinTimeout { channel, reference } => {
                    match self.pending.get(reference) {
                        Some(Pending::Join {
                            channel: pending_channel,
                            timer,
                        }) if *timer == id && pending_channel == channel => {}
                        other => {
                            return Err(format!(
                                "join timer {id:?} for ref {reference} of {channel:?} does not match its pending entry {other:?}"
                            ));
                        }
                    }
                }
                TimerKind::AckTimeout { reference } => match self.pending.get(reference) {
                    Some(entry @ Pending::Ack { .. }) if entry.timer() == id => {}
                    other => {
                        return Err(format!(
                            "ack timer {id:?} for ref {reference} does not match its pending entry {other:?}"
                        ));
                    }
                },
                TimerKind::Rejoin { channel } => {
                    if !self.is_open() {
                        return Err(format!(
                            "rejoin timer for {channel:?} while {:?}",
                            self.conn
                        ));
                    }
                    match self.channels.get(channel) {
                        Some(sm)
                            if sm.state == ChannelState::Errored && sm.rejoin_timer == Some(id) => {
                        }
                        other => {
                            return Err(format!(
                                "rejoin timer {id:?} for {channel:?} without a registered Errored channel holding it: {other:?}"
                            ));
                        }
                    }
                }
            }
        }
        if !self.is_open() {
            if heartbeats != 0 || probes != 0 || deferred_disconnects != 0 {
                return Err(format!(
                    "open-only timers (hb={heartbeats}, probe={probes}, deferred={deferred_disconnects}) while {:?}",
                    self.conn
                ));
            }
            if self.deferred_disconnect_timer.is_some() {
                return Err(format!(
                    "deferred_disconnect_timer armed while {:?}",
                    self.conn
                ));
            }
        }
        let in_backoff = matches!(self.conn, ConnState::Backoff { .. });
        if backoffs != usize::from(in_backoff) {
            return Err(format!("{backoffs} backoff timers while {:?}", self.conn));
        }
        if let ConnState::Open { heartbeat } = &self.conn {
            if heartbeat.timer.is_none() && heartbeat.probe_timer.is_none() {
                return Err("open with neither heartbeat nor probe timer armed".to_string());
            }
            if let Some(t) = heartbeat.timer {
                if self.timers.kind_of(t) != Some(&TimerKind::Heartbeat) {
                    return Err("open heartbeat.timer not armed as Heartbeat".to_string());
                }
            }
            if let Some(p) = heartbeat.probe_timer {
                if self.timers.kind_of(p) != Some(&TimerKind::LivenessProbe) {
                    return Err("open heartbeat.probe_timer not armed as LivenessProbe".to_string());
                }
                if heartbeat.unacked.is_none() {
                    return Err("liveness probe active without unacked heartbeat".to_string());
                }
            }
            if heartbeats != usize::from(heartbeat.timer.is_some()) {
                return Err(format!(
                    "{heartbeats} heartbeat timers, expected {}",
                    usize::from(heartbeat.timer.is_some())
                ));
            }
            if probes != usize::from(heartbeat.probe_timer.is_some()) {
                return Err(format!(
                    "{probes} probe timers, expected {}",
                    usize::from(heartbeat.probe_timer.is_some())
                ));
            }
        }
        if let Some(d) = self.deferred_disconnect_timer {
            if !self.is_open()
                || !self.channels.is_empty()
                || self.timers.kind_of(d) != Some(&TimerKind::DeferredDisconnect)
            {
                return Err("deferred_disconnect_timer out of sync with timers".to_string());
            }
        }
        for (reference, entry) in &self.pending {
            let kind = self.timers.kind_of(entry.timer());
            match entry {
                Pending::Join { channel, .. } => {
                    let expected = TimerKind::JoinTimeout {
                        channel: *channel,
                        reference: *reference,
                    };
                    if kind != Some(&expected) {
                        return Err(format!(
                            "pending join {reference} holds timer {kind:?}, not {expected:?}"
                        ));
                    }
                }
                Pending::Ack { channel, .. } => {
                    let expected = TimerKind::AckTimeout {
                        reference: *reference,
                    };
                    if kind != Some(&expected) {
                        return Err(format!(
                            "pending ack {reference} holds timer {kind:?}, not {expected:?}"
                        ));
                    }
                    // Sent on a channel the machine registered: one it
                    // allocated, and still registered unless it was
                    // unsubscribed / closed while the ack was in flight.
                    if channel.0 == 0 || channel.0 >= self.next_channel_id {
                        return Err(format!(
                            "pending ack {reference} on {channel:?}, which the machine never registered"
                        ));
                    }
                }
            }
        }

        // 8: poll_timeout is None iff nothing is armed, and never earlier
        // than the last handled `now`.
        match self.poll_timeout() {
            None if !self.timers.is_empty() => {
                return Err("poll_timeout is None with timers armed".to_string());
            }
            Some(_) if self.timers.is_empty() => {
                return Err("poll_timeout is Some with no timers".to_string());
            }
            Some(at) if at < self.last_timeout_now => {
                return Err(format!(
                    "deadline {at:?} earlier than the last handled now {:?}",
                    self.last_timeout_now
                ));
            }
            _ => {}
        }
        Ok(())
    }
}
