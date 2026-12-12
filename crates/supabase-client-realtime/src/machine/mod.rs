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
//! Phase 1 implements the connection lifecycle: connect / disconnect,
//! heartbeat, reconnect backoff, refs, the pending-reply table and the
//! session-token observation. Channels (phase 2) and routing (phase 3) are
//! marked `// phase 2` / `// phase 3` where their hooks already exist.

// Nothing outside this module uses the machine until phase 4 wires the
// drivers onto it; until then every item here is unused by the crate.
#![allow(dead_code)]

mod conn;
mod timers;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, VecDeque};
use std::time::Duration;

use serde_json::Value;
use tracing::{debug, trace};

use crate::error::RealtimeError;
use crate::types::{
    BroadcastConfig, PhoenixMessage, PostgresChangePayload, PostgresChangesEvent,
    PostgresChangesFilter, PresenceConfig, PresenceMeta, PresenceState, RealtimeConfig,
    ReconnectConfig, SubscriptionStatus,
};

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
    /// Access token given for this channel explicitly; it takes precedence
    /// over the client-level tokens.
    pub access_token: Option<String>,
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
    /// Register a channel and join it. // phase 2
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
    /// Leave and unregister a channel (also `remove_channel` / `remove_all`). // phase 2
    Unsubscribe {
        /// Pending result.
        op: OpId,
        /// Channel to leave.
        channel: ChannelId,
    },
    /// Send a broadcast; acknowledged per the channel's `JoinSpec`. // phase 3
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
    /// Track presence. // phase 3
    Track {
        /// Pending result.
        op: OpId,
        /// Channel to track on.
        channel: ChannelId,
        /// Presence payload.
        payload: Value,
    },
    /// Untrack presence. // phase 3
    Untrack {
        /// Pending result.
        op: OpId,
        /// Channel to untrack on.
        channel: ChannelId,
    },
    /// Set (or clear) the client-level access token. // phase 2
    SetAuth {
        /// Pending result.
        op: OpId,
        /// New token; `None` clears the `set_auth` override.
        token: Option<String>,
    },
    /// Set one channel's explicit access token. // phase 2
    UpdateChannelToken {
        /// Pending result.
        op: OpId,
        /// Channel to update.
        channel: ChannelId,
        /// New token.
        token: String,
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
            | Command::UpdateChannelToken { op, .. } => *op,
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SnapshotDelta {
    /// The connection became usable (entering Open) or stopped being usable
    /// (leaving Open, for any reason).
    Connected(bool),
    // phase 2: Channel { channel, state }
    // phase 3: Presence { channel, state }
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
    /// Run one binding's callback. // phase 3
    Dispatch {
        /// Channel the binding belongs to.
        channel: ChannelId,
        /// Binding (index into the channel's callbacks).
        binding: BindingId,
        /// The event.
        event: DispatchEvent,
    },
    /// Run a channel's status callback. // phase 2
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
    /// A `phx_join`. // phase 2
    Join {
        /// Channel being joined.
        channel: ChannelId,
        /// Its timeout deadline.
        timer: TimerId,
    },
    /// An acknowledged broadcast. // phase 3
    Ack {
        /// Caller waiting for the ack.
        op: OpId,
        /// Channel it was sent on.
        channel: ChannelId,
        /// Its timeout deadline.
        timer: TimerId,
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
    /// Token given with `set_auth`. // phase 2 stores it
    set_auth: Option<String>,
    /// The followed session slot, as last observed by the driver: `None`
    /// when no slot was ever observed (no session is followed),
    /// `Some(None)` when the slot exists but holds no token (signed out).
    session: Option<Option<String>>,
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
    /// Connection state.
    conn: ConnState,
    /// Number of connections established so far (replaces `conn_gen`):
    /// a channel whose last join belongs to an older connection is
    /// rejoined on `connected`. // phase 2 reads it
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
    /// Outputs not yet drained by the driver, in causal order.
    outputs: VecDeque<Output>,
    /// `now` of the last `handle_timeout` call, for invariant 8.
    last_timeout_now: Now,
}

impl Machine {
    /// A disconnected machine configured from `config` (heartbeat interval,
    /// reconnect schedule, API key).
    pub(crate) fn new(config: &RealtimeConfig) -> Self {
        Self {
            heartbeat_interval: config.heartbeat_interval,
            reconnect: config.reconnect.clone(),
            api_key: config.api_key.clone(),
            conn: ConnState::Disconnected,
            conn_gen: 0,
            next_ref: 1,
            pending: BTreeMap::new(),
            timers: Timers::new(),
            tokens: Tokens::default(),
            outputs: VecDeque::new(),
            last_timeout_now: Duration::ZERO,
        }
    }

    // ── Inputs ────────────────────────────────────────────────────────────

    /// A caller's command.
    pub(crate) fn handle_command(&mut self, now: Now, cmd: Command) {
        match cmd {
            Command::Connect { op } => self.cmd_connect(now, op),
            Command::Disconnect { op } => self.cmd_disconnect(now, op),
            // phase 2
            Command::Subscribe { op, .. }
            | Command::Unsubscribe { op, .. }
            | Command::SetAuth { op, .. }
            | Command::UpdateChannelToken { op, .. } => self.not_yet_implemented(op),
            // phase 3
            Command::Broadcast { op, .. }
            | Command::Track { op, .. }
            | Command::Untrack { op, .. } => self.not_yet_implemented(op),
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
        let _ = now;
        if !self.is_open() {
            debug!(topic = %msg.topic, event = %msg.event, "Frame while not open; dropped");
            return;
        }
        trace!(topic = %msg.topic, event = %msg.event, "Frame");
        match msg.event.as_str() {
            "phx_reply" => self.on_reply(msg),
            // phase 3: postgres_changes, broadcast, presence_state,
            // presence_diff, phx_close, phx_error, system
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
                TimerKind::Backoff => self.on_backoff_deadline(now, id),
                // phase 2
                TimerKind::JoinTimeout { .. } | TimerKind::Rejoin { .. } => {
                    debug!(?kind, "Timer kind not yet implemented");
                }
                // phase 3
                TimerKind::AckTimeout { .. } => {
                    debug!(?kind, "Timer kind not yet implemented");
                }
            }
        }
    }

    /// The driver polled the followed session slot. `token` is the slot's
    /// content: `None` means the slot exists but holds no token (signed
    /// out), which makes the API key the token to use. Syncing a changed
    /// token to joined channels happens on the heartbeat. // phase 2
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

    /// The connection state.
    pub(crate) fn conn(&self) -> &ConnState {
        &self.conn
    }

    /// Whether the connection is Open (frames can be sent).
    pub(crate) fn is_open(&self) -> bool {
        matches!(self.conn, ConnState::Open { .. })
    }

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

    /// The pending replies, by ref.
    pub(crate) fn pending(&self) -> &BTreeMap<u64, Pending> {
        &self.pending
    }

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

    /// Placeholder completion for commands of later phases.
    fn not_yet_implemented(&mut self, op: OpId) {
        self.complete(
            op,
            Err(RealtimeError::Internal("not yet implemented".to_string())),
        );
    }

    /// Route a `phx_reply`: heartbeat acks by ref on the `phoenix` topic,
    /// everything else through the pending table.
    fn on_reply(&mut self, msg: PhoenixMessage) {
        if msg.topic == "phoenix" {
            self.on_heartbeat_reply(&msg);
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
            // phase 2: join reply (ok / error / binding mismatch)
            Pending::Join { .. } => debug!(reference, "Join reply handling not yet implemented"),
            // phase 3: ack reply (ok → Complete(Ok), error → ServerError)
            Pending::Ack { op, .. } => self.not_yet_implemented(op),
        }
    }

    /// Fail every pending reply because the connection went away (lost or
    /// intentionally closed): acks complete with `ConnectionClosed`, their
    /// deadlines are cancelled.
    fn fail_pending(&mut self) {
        let pending = std::mem::take(&mut self.pending);
        for (reference, entry) in pending {
            self.timers.cancel(entry.timer());
            match entry {
                // phase 2: the channel's in-flight join fails (Errored or
                // unregistered, per the first-subscribe / rejoin rules).
                Pending::Join { .. } => debug!(reference, "Join failed: connection closed"),
                Pending::Ack { op, .. } => self.complete(op, Err(RealtimeError::ConnectionClosed)),
            }
        }
    }

    // ── Invariants (brief §8) ─────────────────────────────────────────────

    /// Check the structural invariants the machine can see on its own
    /// (5, 6 and 8 of the brief, plus internal consistency). Invariants 3
    /// (no `Send` while not Open) and 4 (every `OpId` completes exactly
    /// once) are about the output stream and are checked by the test
    /// harness. Returns a description of the first violation.
    pub(crate) fn check_invariants(&self) -> Result<(), String> {
        self.timers.check_consistency()?;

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
        let mut backoffs = 0usize;
        for (id, at, kind) in self.timers.iter() {
            match kind {
                TimerKind::Heartbeat => {
                    heartbeats += 1;
                    match &self.conn {
                        ConnState::Open { heartbeat } if heartbeat.timer == id => {}
                        other => {
                            return Err(format!("heartbeat timer {id:?} while {other:?}"));
                        }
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
                TimerKind::JoinTimeout { reference, .. } | TimerKind::AckTimeout { reference } => {
                    match self.pending.get(reference) {
                        Some(entry) if entry.timer() == id => {}
                        _ => {
                            return Err(format!(
                                "reply timer {id:?} for ref {reference} without a pending entry"
                            ));
                        }
                    }
                }
                // phase 2: registered and Errored channel
                TimerKind::Rejoin { channel } => {
                    return Err(format!(
                        "rejoin timer for {channel:?} before channels exist"
                    ));
                }
            }
        }
        if heartbeats != usize::from(self.is_open()) {
            return Err(format!(
                "{heartbeats} heartbeat timers while {:?}",
                self.conn
            ));
        }
        let in_backoff = matches!(self.conn, ConnState::Backoff { .. });
        if backoffs != usize::from(in_backoff) {
            return Err(format!("{backoffs} backoff timers while {:?}", self.conn));
        }
        if let ConnState::Open { heartbeat } = &self.conn {
            if self.timers.kind_of(heartbeat.timer) != Some(&TimerKind::Heartbeat) {
                return Err("open without an armed heartbeat timer".to_string());
            }
        }
        for (reference, entry) in &self.pending {
            if self.timers.deadline_of(entry.timer()).is_none() {
                return Err(format!("pending ref {reference} without an armed timer"));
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
