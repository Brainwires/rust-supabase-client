//! Channel lifecycle: subscribe / join, rejoin with backoff, leave, error
//! and close handling, access-token sync (brief §3, §6 "Channel").
//!
//! Replaces the old client's `subscribe_channel` / `join_channel` /
//! `fail_join` / `schedule_rejoin` / `rejoin_channels` tasks, the
//! `join_gen` / `rejoin_gen` counters and the per-channel locks with one
//! [`ChannelSm`] per registered channel, owned by the machine. Stale work
//! (a reply, close or error for an older join; a frame for a removed
//! channel) is recognised by `join_ref` and [`ChannelId`], never by timing.
//!
//! Behaviour is carried over from the old client exactly where the old
//! tests pin it; the status outputs come in the order the old code called
//! `notify_status`.

use std::collections::BTreeMap;
use std::time::Duration;

use serde_json::Value;
use tracing::{debug, warn};

use super::{
    deadline, parse_ref, BindingSpec, ChannelId, ConnState, JoinSpec, Machine, Now, OpId, OpOk,
    Output, Pending, PhoenixMessage, SnapshotDelta, TimerId, TimerKind,
};
use crate::error::RealtimeError;
use crate::protocol::{
    self, join_reply_bindings, match_server_bindings, reply_error_reason, reply_status,
};
use crate::types::{
    ChannelState, JoinConfig, JoinPayload, PostgresChangesOptions, PresenceDiff, PresenceState,
    SubscriptionStatus,
};

/// One registered channel.
#[derive(Debug)]
pub(crate) struct ChannelSm {
    /// Identity (never reused).
    pub(crate) id: ChannelId,
    /// Full topic (`realtime:<name>`).
    pub(crate) topic: String,
    /// Join configuration (its `access_token` is only the initial value of
    /// [`Self::token`]).
    pub(crate) join: JoinSpec,
    /// Bindings, in `BindingId` order (routing dispatches to them).
    pub(crate) bindings: Vec<BindingSpec>,
    /// Join (and ack) timeout.
    pub(crate) timeout: Duration,
    /// Lifecycle state. A leave is one synchronous step, so an
    /// unsubscribed channel goes straight to `Closed`.
    pub(crate) state: ChannelState,
    /// The token stored for this channel (the old `join_payload.access_token`):
    /// the token it was built with, replaced by every join, `SetAuth`, the
    /// heartbeat sync and `UpdateChannelToken`. It is the join token while
    /// the client manages none.
    pub(crate) token: Option<String>,
    /// The token the last `phx_join` carried, to detect a token that changed
    /// while the join was in flight (0.4.1 fix).
    pub(crate) join_token: Option<String>,
    /// Ref (and `join_ref`) of the last join sent; `None` until the first.
    pub(crate) join_ref: Option<u64>,
    /// Connection generation the last join was sent on (0 = never joined):
    /// a (re)connect rejoins every channel whose generation is older.
    pub(crate) join_gen: u64,
    /// Consecutive rejoin attempts, indexes the backoff schedule.
    pub(crate) rejoin_attempt: u32,
    /// The armed rejoin deadline, while Errored and waiting for it.
    pub(crate) rejoin_timer: Option<TimerId>,
    /// The caller's `Subscribe`, until the first join's outcome completes it.
    pub(crate) subscribe_op: Option<OpId>,
    /// Server-assigned `postgres_changes` ids → `filter_index`, from the
    /// last `ok` join reply.
    pub(crate) pg_id_map: BTreeMap<u64, usize>,
    /// Presence state of the channel (the old `presence_state`). Kept
    /// across rejoins, as before: the next `presence_state` is diffed
    /// against it.
    pub(crate) presence: PresenceState,
    /// `join_ref` of the join whose `presence_state` was applied last (the
    /// old `presence_join_ref`). While it differs from [`Self::join_ref`]
    /// (or is `None`), diffs go to [`Self::pending_diffs`].
    pub(crate) presence_join_ref: Option<u64>,
    /// Diffs that arrived before the current join's `presence_state`, in
    /// arrival order (realtime-js `pendingDiffs`).
    pub(crate) pending_diffs: Vec<PresenceDiff>,
}

impl ChannelSm {
    /// The wire `join_ref` of the current join.
    fn join_ref_string(&self) -> Option<String> {
        self.join_ref.map(|r| r.to_string())
    }

    /// Whether `msg` belongs to this channel's current join: a frame
    /// without `join_ref` always does, one with it must match exactly (the
    /// old client compared the strings; lenient spellings never match).
    fn frame_is_current(&self, msg: &PhoenixMessage) -> bool {
        match &msg.join_ref {
            None => true,
            Some(text) => parse_ref(text).is_some_and(|r| self.join_ref == Some(r)),
        }
    }
}

/// Whether `from → to` is an edge of the documented channel state graph
/// (invariant 7).
fn transition_allowed(from: ChannelState, to: ChannelState) -> bool {
    use ChannelState::{Closed, Errored, Joined, Joining};
    matches!(
        (from, to),
        (Closed, Joining)
            | (Joining, Joined)
            | (Joining, Errored)
            | (Joining, Closed)
            | (Joined, Errored)
            | (Joined, Closed)
            | (Joined, Joining)
            | (Errored, Joining)
            | (Errored, Closed)
    )
}

/// The `expected: Joined` state error of `track` / `untrack` /
/// `update_access_token` on a channel that is not joined (an unregistered
/// channel is `Closed`).
fn not_joined(actual: ChannelState) -> RealtimeError {
    RealtimeError::InvalidChannelState {
        expected: ChannelState::Joined,
        actual,
    }
}

impl Machine {
    // ── Commands ──────────────────────────────────────────────────────────

    /// `Subscribe`: register the channel and join it. A topic that is
    /// already registered completes with `ChannelAlreadyExists` and sends
    /// nothing. While Open the join goes out now; while a connection is
    /// being established (Connecting, Backoff) the channel is registered
    /// `Closed` and joined on `connected`; while Disconnected or GaveUp
    /// nobody will connect, so it fails with `ConnectionClosed` without
    /// registering (`channel_lifecycle_and_double_connect`), unless
    /// `auto_connect` is on: then the channel is registered and an initial
    /// connect starts (`ConnectKind::Auto`),
    /// whose failure fails the subscribe with the connect error.
    pub(super) fn cmd_subscribe(
        &mut self,
        now: Now,
        op: OpId,
        topic: String,
        join: JoinSpec,
        bindings: Vec<BindingSpec>,
        timeout: Duration,
    ) {
        if self.topics.contains_key(&topic) {
            debug!(topic = %topic, "Subscribe to a registered topic");
            self.complete(op, Err(RealtimeError::ChannelAlreadyExists(topic)));
            return;
        }
        let idle = matches!(self.conn, ConnState::Disconnected | ConnState::GaveUp);
        if idle && !self.auto_connect {
            debug!(topic = %topic, state = ?self.conn, "Subscribe while not connecting; refused");
            self.complete(op, Err(RealtimeError::ConnectionClosed));
            return;
        }

        self.cancel_deferred_disconnect();
        let id = ChannelId(self.next_channel_id);
        self.next_channel_id += 1;
        let token = join.access_token.clone();
        self.channels.insert(
            id,
            ChannelSm {
                id,
                topic: topic.clone(),
                join,
                bindings,
                timeout,
                state: ChannelState::Closed,
                token,
                join_token: None,
                join_ref: None,
                join_gen: 0,
                rejoin_attempt: 0,
                rejoin_timer: None,
                subscribe_op: Some(op),
                pg_id_map: BTreeMap::new(),
                presence: PresenceState::new(),
                presence_join_ref: None,
                pending_diffs: Vec::new(),
            },
        );
        self.topics.insert(topic.clone(), id);
        self.emit(Output::Snapshot(SnapshotDelta::ChannelRegistered {
            channel: id,
            topic,
        }));
        if self.is_open() {
            self.send_join(now, id);
        } else {
            if idle {
                self.start_auto_connect(now);
            }
            debug!(?id, state = ?self.conn, "Subscribe while connecting; join deferred");
        }
    }

    /// `Unsubscribe` (also `remove_channel` / `remove_all_channels`), from
    /// any state and idempotent: cancel a pending rejoin, withdraw an
    /// in-flight join, send `phx_leave` when the channel has a `join_ref`
    /// and the connection is Open, mark it `Closed`, unregister it and
    /// report `Closed`. A channel that is already `Closed` (by `Disconnect`,
    /// or never joined) or unregistered is forgotten silently. A first
    /// subscribe still waiting completes with `ChannelNotFound`, as its
    /// late reply would have made it (`unsubscribe_during_join_does_not_resurrect_channel`).
    pub(super) fn cmd_unsubscribe(&mut self, now: Now, op: OpId, id: ChannelId) {
        let Some(sm) = self.channels.get(&id) else {
            debug!(?id, "Unsubscribe of an unregistered channel; nothing to do");
            self.complete(op, Ok(OpOk::Unit));
            return;
        };
        let (state, topic) = (sm.state, sm.topic.clone());
        self.cancel_rejoin(id);
        match state {
            ChannelState::Closed => {
                let subscribe_op = self.unregister(id).subscribe_op;
                if let Some(sub) = subscribe_op {
                    self.complete(sub, Err(RealtimeError::ChannelNotFound(topic)));
                }
            }
            ChannelState::Joining | ChannelState::Joined | ChannelState::Errored => {
                self.withdraw_join(id);
                if self.is_open() {
                    let join_ref = self.channels[&id].join_ref_string();
                    if let Some(join_ref) = join_ref {
                        let leave = protocol::build_leave(&topic, &join_ref, &mut self.next_ref);
                        self.send(leave);
                    }
                }
                self.set_state(id, ChannelState::Closed);
                let subscribe_op = self.unregister(id).subscribe_op;
                self.status(id, SubscriptionStatus::Closed, None);
                if let Some(sub) = subscribe_op {
                    self.complete(sub, Err(RealtimeError::ChannelNotFound(topic)));
                }
            }
        }
        self.arm_deferred_disconnect_if_idle(now);
        self.complete(op, Ok(OpOk::Unit));
    }

    /// `SetAuth`: store the client-level token, put it in every registered
    /// channel and push it to each joined one (while Open), and record it
    /// as synced (the old `set_auth`). `None` only clears the override; the
    /// heartbeat sync then applies the session token if it differs.
    pub(super) fn cmd_set_auth(&mut self, now: Now, op: OpId, token: Option<String>) {
        let _ = now;
        self.tokens.set_auth = token.clone();
        if let Some(token) = token {
            self.apply_token(&token);
            self.tokens.synced = Some(token);
        }
        self.complete(op, Ok(OpOk::Unit));
    }

    /// `ApplyProviderToken`: apply a result from the dynamic
    /// `access_token_provider` callback.
    ///
    /// - `Some(jwt)` stores `jwt`, pushes it to joined channels, and records it
    ///   as synced.
    /// - `None` clears any stored token; if a token was previously stored and
    ///   an API key is present, pushes the API key to joined channels and clears
    ///   stored channel tokens so future joins omit `access_token`. If no token
    ///   was previously stored, changes nothing and sends nothing.
    pub(super) fn cmd_apply_provider_token(&mut self, now: Now, op: OpId, token: Option<String>) {
        let _ = now;
        match token {
            Some(jwt) => {
                self.tokens.set_auth = Some(jwt.clone());
                self.apply_token(&jwt);
                self.tokens.synced = Some(jwt);
            }
            None => {
                let had_token = self.tokens.set_auth.take().is_some();
                if had_token {
                    self.tokens.synced = None;
                    let open = self.is_open();
                    let push_key = (!self.api_key.is_empty()).then(|| self.api_key.clone());
                    let ids: Vec<ChannelId> = self.channels.keys().copied().collect();
                    for id in ids {
                        let sm = self.channels.get_mut(&id).expect("listed");
                        sm.token = None;
                        if !open || sm.state != ChannelState::Joined {
                            continue;
                        }
                        let (Some(key), Some(join_ref)) = (&push_key, sm.join_ref_string()) else {
                            continue;
                        };
                        let topic = sm.topic.clone();
                        let msg = protocol::build_access_token(
                            &topic,
                            key,
                            &join_ref,
                            &mut self.next_ref,
                        );
                        self.send(msg);
                    }
                }
            }
        }
        self.complete(op, Ok(OpOk::Unit));
    }

    /// `UpdateChannelToken` (`RealtimeChannel::update_access_token`): only
    /// on a `Joined` channel; store the token and push it (a push needs the
    /// connection, like every write).
    pub(super) fn cmd_update_channel_token(
        &mut self,
        now: Now,
        op: OpId,
        id: ChannelId,
        token: String,
    ) {
        let _ = now;
        let Some(sm) = self.channels.get_mut(&id) else {
            self.complete(op, Err(not_joined(ChannelState::Closed)));
            return;
        };
        if sm.state != ChannelState::Joined {
            let actual = sm.state;
            self.complete(op, Err(not_joined(actual)));
            return;
        }
        sm.token = Some(token.clone());
        let topic = sm.topic.clone();
        let Some(join_ref) = sm.join_ref_string() else {
            self.complete(op, Err(RealtimeError::Internal("No join_ref".to_string())));
            return;
        };
        if !self.is_open() {
            self.complete(op, Err(RealtimeError::ConnectionClosed));
            return;
        }
        let msg = protocol::build_access_token(&topic, &token, &join_ref, &mut self.next_ref);
        self.send(msg);
        self.complete(op, Ok(OpOk::Unit));
    }

    /// `Track`: a presence `track` frame on a `Joined` channel (the
    /// presence state itself comes back through `route.rs`).
    pub(super) fn cmd_track(&mut self, now: Now, op: OpId, id: ChannelId, payload: Value) {
        let _ = now;
        self.send_on_joined(op, id, |topic, join_ref, refs| {
            protocol::build_presence_track(topic, payload, join_ref, refs)
        });
    }

    /// `Untrack`: a presence `untrack` frame on a `Joined` channel.
    pub(super) fn cmd_untrack(&mut self, now: Now, op: OpId, id: ChannelId) {
        let _ = now;
        self.send_on_joined(op, id, |topic, join_ref, refs| {
            protocol::build_presence_untrack(topic, join_ref, refs)
        });
    }

    /// The precondition shared by `track` / `untrack`: the channel is
    /// `Joined` (else `InvalidChannelState`) and the connection is Open
    /// (else `ConnectionClosed`, as the old write would have failed); then
    /// send the frame and complete Ok.
    fn send_on_joined(
        &mut self,
        op: OpId,
        id: ChannelId,
        build: impl FnOnce(&str, &str, &mut u64) -> PhoenixMessage,
    ) {
        let Some(sm) = self.channels.get(&id) else {
            self.complete(op, Err(not_joined(ChannelState::Closed)));
            return;
        };
        if sm.state != ChannelState::Joined {
            let actual = sm.state;
            self.complete(op, Err(not_joined(actual)));
            return;
        }
        let topic = sm.topic.clone();
        let Some(join_ref) = sm.join_ref_string() else {
            self.complete(op, Err(RealtimeError::Internal("No join_ref".to_string())));
            return;
        };
        if !self.is_open() {
            self.complete(op, Err(RealtimeError::ConnectionClosed));
            return;
        }
        let msg = build(&topic, &join_ref, &mut self.next_ref);
        self.send(msg);
        self.complete(op, Ok(OpOk::Unit));
    }

    // ── Join ──────────────────────────────────────────────────────────────

    /// Send `phx_join` for a registered channel (first join or rejoin):
    /// `Joining`, a fresh ref that is also the `join_ref`, the pending reply
    /// and its timeout deadline. The payload carries the managed token when
    /// the client manages one, else the channel's own token, else the API
    /// key, and the channel stores what it sent (the old `join_channel`).
    /// Only while Open.
    fn send_join(&mut self, now: Now, id: ChannelId) {
        debug_assert!(self.is_open(), "join while not open");
        let managed = self.managed_token().map(str::to_owned);
        let conn_gen = self.conn_gen;
        let Some(sm) = self.channels.get_mut(&id) else {
            return;
        };
        let managed_join_token = managed.clone();
        let token = match managed.or_else(|| sm.token.clone()) {
            Some(tok) => Some(tok),
            None if self.has_token_provider => None,
            None => Some(self.api_key.clone()),
        };
        // Like supabase-swift: only a channel with `postgres_changes`
        // bindings waits, and the server then holds the join reply for up to
        // `wait`, so the join may take that much longer than its timeout.
        let wait = sm
            .join
            .postgres_changes_wait
            .filter(|_| !sm.join.postgres_changes.is_empty());
        let payload = JoinPayload {
            config: JoinConfig {
                broadcast: sm.join.broadcast.clone(),
                presence: sm.join.presence.clone(),
                postgres_changes: sm.join.postgres_changes.clone(),
                private: sm.join.private,
                postgres_changes_options: wait.map(|wait| PostgresChangesOptions {
                    wait: true,
                    // The server rejects a timeout of 0.
                    timeout: u64::try_from(wait.as_millis()).unwrap_or(u64::MAX).max(1),
                }),
            },
            access_token: token.clone(),
        };
        let reference = self.next_ref;
        let msg = protocol::build_join(&sm.topic, &payload, &mut self.next_ref);
        sm.token = token.clone();
        sm.join_token = token;
        sm.join_ref = Some(reference);
        sm.join_gen = conn_gen;
        let timeout = sm.timeout.saturating_add(wait.unwrap_or_default());
        let topic = sm.topic.clone();
        self.set_state(id, ChannelState::Joining);
        self.seed_synced_token(managed_join_token);
        let timer = self.timers.arm(
            deadline(now, timeout),
            TimerKind::JoinTimeout {
                channel: id,
                reference,
            },
        );
        self.pending
            .insert(reference, Pending::Join { channel: id, timer });
        debug!(topic = %topic, reference, "Joining channel");
        self.send(msg);
    }

    /// The reply to the in-flight join `reference` of `id` (its pending
    /// entry and timer are already gone). A reply for anything but the
    /// current join is ignored.
    pub(super) fn on_join_reply(
        &mut self,
        now: Now,
        id: ChannelId,
        reference: u64,
        msg: &PhoenixMessage,
    ) {
        let outcome = {
            let Some(sm) = self.channels.get(&id) else {
                debug!(
                    ?id,
                    reference, "Join reply for an unregistered channel; ignored"
                );
                return;
            };
            if sm.state != ChannelState::Joining || sm.join_ref != Some(reference) {
                debug!(?id, reference, state = ?sm.state, "Join reply for a withdrawn join; ignored");
                return;
            }
            if reply_status(msg) == "ok" {
                match_server_bindings(&sm.join.postgres_changes, join_reply_bindings(msg))
                    .map_err(|reason| (reason, true))
            } else {
                Err((reply_error_reason(msg), false))
            }
        };
        match outcome {
            // Like realtime-js: on a mismatch, leave the server-side channel
            // we cannot route events for, and report it.
            Err((reason, mismatch)) => {
                if mismatch {
                    self.channels
                        .get_mut(&id)
                        .expect("registered")
                        .pg_id_map
                        .clear();
                }
                self.fail_join_reply(now, id, reason, mismatch);
            }
            Ok(map) => {
                self.channels.get_mut(&id).expect("registered").pg_id_map =
                    map.into_iter().collect();
                self.set_state(id, ChannelState::Joined);
                self.cancel_rejoin(id);
                // A token change (`set_auth`, a refresh in the followed
                // session) that landed while this join was in flight only
                // updated the stored token: the server-side channel still
                // holds the one the join carried. Push the current one now.
                if let Some(current) = self.managed_token().map(str::to_owned) {
                    let sm = self.channels.get_mut(&id).expect("registered");
                    if sm.join_token.as_deref() != Some(current.as_str()) {
                        debug!(topic = %sm.topic, "Access token changed during the join; pushing it");
                        sm.token = Some(current.clone());
                        let (topic, join_ref) = (sm.topic.clone(), reference.to_string());
                        let msg = protocol::build_access_token(
                            &topic,
                            &current,
                            &join_ref,
                            &mut self.next_ref,
                        );
                        self.send(msg);
                    }
                }
                self.status(id, SubscriptionStatus::Subscribed, None);
                if let Some(op) = self
                    .channels
                    .get_mut(&id)
                    .and_then(|sm| sm.subscribe_op.take())
                {
                    self.complete(op, Ok(OpOk::Subscribed(id)));
                }
            }
        }
    }

    /// The join was answered with an error (or an `ok` whose bindings do
    /// not match, `leave == true`): `Errored`, `ChannelError`; a first
    /// subscribe completes with the error and is unregistered, a rejoin is
    /// not retried (realtime-js `CHANNEL_ERROR`).
    fn fail_join_reply(&mut self, now: Now, id: ChannelId, reason: String, leave: bool) {
        self.set_state(id, ChannelState::Errored);
        if leave {
            let sm = &self.channels[&id];
            let (topic, join_ref) = (sm.topic.clone(), sm.join_ref_string());
            if let Some(join_ref) = join_ref {
                let msg = protocol::build_leave(&topic, &join_ref, &mut self.next_ref);
                self.send(msg);
            }
        }
        warn!(topic = %self.channels[&id].topic, reason = %reason, "Channel join rejected");
        self.status(
            id,
            SubscriptionStatus::ChannelError,
            Some(RealtimeError::ServerError(reason.clone())),
        );
        if self.channels[&id].subscribe_op.is_some() {
            let op = self.unregister(id).subscribe_op.expect("checked");
            self.arm_deferred_disconnect_if_idle(now);
            self.complete(op, Err(RealtimeError::ServerError(reason)));
        }
    }

    /// The join `reference` of `id` was not answered in time: `Errored`,
    /// `TimedOut`, a rejoin after the backoff for the attempt (realtime-js
    /// `rejoinTimer`). A first subscribe completes Ok with the channel,
    /// which stays registered (0.4.1 behaviour).
    pub(super) fn on_join_timeout(
        &mut self,
        now: Now,
        id: TimerId,
        channel: ChannelId,
        reference: u64,
    ) {
        let is_pending = matches!(
            self.pending.get(&reference),
            Some(Pending::Join { channel: c, timer }) if *c == channel && *timer == id
        );
        if !is_pending {
            debug!(?id, reference, "Join timeout for no pending join; ignored");
            return;
        }
        self.pending.remove(&reference);
        let Some(sm) = self.channels.get(&channel) else {
            return;
        };
        if sm.state != ChannelState::Joining || sm.join_ref != Some(reference) {
            return;
        }
        warn!(topic = %sm.topic, "Channel join timed out; retrying with backoff");
        self.set_state(channel, ChannelState::Errored);
        self.status(channel, SubscriptionStatus::TimedOut, None);
        self.schedule_rejoin(now, channel);
        if let Some(op) = self
            .channels
            .get_mut(&channel)
            .and_then(|sm| sm.subscribe_op.take())
        {
            self.complete(op, Ok(OpOk::Subscribed(channel)));
        }
    }

    // ── Rejoin ────────────────────────────────────────────────────────────

    /// Arm the rejoin deadline of an `Errored` channel after the backoff
    /// for its attempt count (the old `schedule_rejoin`). Only while Open:
    /// when the connection is gone, the reconnect rejoins every channel.
    fn schedule_rejoin(&mut self, now: Now, id: ChannelId) {
        debug_assert!(self.is_open(), "rejoin scheduled while not open");
        let Some(sm) = self.channels.get_mut(&id) else {
            return;
        };
        let attempt = sm.rejoin_attempt;
        sm.rejoin_attempt = attempt.saturating_add(1);
        let delay = self.reconnect.delay_for(attempt as usize);
        if let Some(old) = sm.rejoin_timer.take() {
            self.timers.cancel(old);
        }
        debug!(
            topic = %sm.topic,
            attempt = attempt + 1,
            delay_ms = delay.as_millis(),
            "Scheduling channel rejoin"
        );
        let timer = self
            .timers
            .arm(deadline(now, delay), TimerKind::Rejoin { channel: id });
        self.channels.get_mut(&id).expect("registered").rejoin_timer = Some(timer);
    }

    /// Cancel a pending rejoin and reset the backoff (the old
    /// `cancel_rejoin`: successful join, unsubscribe, disconnect, close).
    fn cancel_rejoin(&mut self, id: ChannelId) {
        if let Some(sm) = self.channels.get_mut(&id) {
            sm.rejoin_attempt = 0;
            if let Some(timer) = sm.rejoin_timer.take() {
                self.timers.cancel(timer);
            }
        }
    }

    /// The rejoin deadline fired: join again, unless the channel moved on
    /// (unregistered, no longer Errored) or the connection is gone.
    pub(super) fn on_rejoin_deadline(&mut self, now: Now, id: TimerId, channel: ChannelId) {
        let open = self.is_open();
        let Some(sm) = self.channels.get_mut(&channel) else {
            return;
        };
        if sm.rejoin_timer != Some(id) {
            debug!(?channel, ?id, "Stale rejoin timer; ignored");
            return;
        }
        sm.rejoin_timer = None;
        if sm.state != ChannelState::Errored || !open {
            return;
        }
        debug!(topic = %sm.topic, "Rejoining channel");
        self.send_join(now, channel);
    }

    // ── Server-side close / error ─────────────────────────────────────────

    /// `phx_close`: the server closed the channel (after our leave, or on
    /// its own). For the current join (or without `join_ref`): the channel
    /// is closed, unregistered and reported `Closed`, so the topic can be
    /// subscribed again; a first subscribe still waiting completes with
    /// `ChannelNotFound`. A close for an older join is ignored.
    pub(super) fn on_phx_close(&mut self, now: Now, msg: &PhoenixMessage) {
        let Some(&id) = self.topics.get(&msg.topic) else {
            return;
        };
        let sm = &self.channels[&id];
        if !sm.frame_is_current(msg) {
            debug!(topic = %msg.topic, join_ref = ?msg.join_ref, "phx_close for an older join; ignored");
            return;
        }
        let topic = sm.topic.clone();
        self.cancel_rejoin(id);
        self.withdraw_join(id);
        if self.channels[&id].state != ChannelState::Closed {
            self.set_state(id, ChannelState::Closed);
        }
        let subscribe_op = self.unregister(id).subscribe_op;
        self.status(id, SubscriptionStatus::Closed, None);
        self.arm_deferred_disconnect_if_idle(now);
        if let Some(op) = subscribe_op {
            self.complete(op, Err(RealtimeError::ChannelNotFound(topic)));
        }
    }

    /// `phx_error`: the server-side channel crashed. For the current join
    /// of a channel that is not Closed: `Errored`, `ChannelError` with the
    /// server's reason, rejoin with backoff (realtime-js `rejoinTimer`); on
    /// a channel that is already Errored the rejoin is rescheduled with the
    /// next backoff, as the old client did. An in-flight join is withdrawn;
    /// a first subscribe then completes Ok like a timed-out one would (the
    /// channel stays and retries).
    pub(super) fn on_phx_error(&mut self, now: Now, msg: &PhoenixMessage) {
        let Some(&id) = self.topics.get(&msg.topic) else {
            return;
        };
        let sm = &self.channels[&id];
        if !sm.frame_is_current(msg) {
            debug!(topic = %msg.topic, join_ref = ?msg.join_ref, "phx_error for an older join; ignored");
            return;
        }
        if sm.state == ChannelState::Closed {
            return;
        }
        let reason = msg
            .payload
            .get("reason")
            .and_then(|r| r.as_str())
            .unwrap_or("unknown")
            .to_string();
        warn!(topic = %msg.topic, reason = %reason, "Channel error from the server");
        self.withdraw_join(id);
        if self.channels[&id].state != ChannelState::Errored {
            self.set_state(id, ChannelState::Errored);
        }
        self.status(
            id,
            SubscriptionStatus::ChannelError,
            Some(RealtimeError::ServerError(reason)),
        );
        self.schedule_rejoin(now, id);
        if let Some(op) = self
            .channels
            .get_mut(&id)
            .and_then(|sm| sm.subscribe_op.take())
        {
            self.complete(op, Ok(OpOk::Subscribed(id)));
        }
    }

    // ── Connection events ─────────────────────────────────────────────────

    /// After a (re)connect: rejoin every registered channel whose last join
    /// belongs to an older connection (joined, errored, closed by
    /// `Disconnect`, or subscribed while connecting), in subscription order.
    pub(super) fn rejoin_channels_on_connected(&mut self, now: Now) {
        let conn_gen = self.conn_gen;
        let due: Vec<ChannelId> = self
            .channels
            .values()
            .filter(|sm| sm.join_gen != conn_gen)
            .map(|sm| sm.id)
            .collect();
        for id in due {
            debug!(topic = %self.channels[&id].topic, "Rejoining channel after (re)connect");
            self.send_join(now, id);
        }
    }

    /// `Disconnect`: every channel that is not already Closed becomes
    /// Closed with a `Closed` status (an in-flight join is withdrawn), and
    /// stays registered for the next `Connect`. A first subscribe still
    /// waiting (in flight or deferred) completes with `ConnectionClosed`
    /// and is unregistered, as its lost reply made it in the old client.
    pub(super) fn close_channels_on_disconnect(&mut self) {
        let ids: Vec<ChannelId> = self.channels.keys().copied().collect();
        for id in ids {
            self.cancel_rejoin(id);
            self.withdraw_join(id);
            if self.channels[&id].state != ChannelState::Closed {
                self.set_state(id, ChannelState::Closed);
                self.status(id, SubscriptionStatus::Closed, None);
            }
            if self.channels[&id].subscribe_op.is_some() {
                let op = self.unregister(id).subscribe_op.expect("checked");
                self.complete(op, Err(RealtimeError::ConnectionClosed));
            }
        }
    }

    /// Reconnecting was given up: the channels are not reachable. Every
    /// `Joined` / `Joining` channel becomes `Errored` with
    /// `ChannelError(ConnectionClosed)`, so a later `Connect` rejoins it;
    /// a subscribe deferred to the connection that never came fails.
    pub(super) fn error_channels_on_give_up(&mut self) {
        let ids: Vec<ChannelId> = self.channels.keys().copied().collect();
        for id in ids {
            if matches!(
                self.channels[&id].state,
                ChannelState::Joined | ChannelState::Joining
            ) {
                self.withdraw_join(id);
                self.set_state(id, ChannelState::Errored);
                self.status(
                    id,
                    SubscriptionStatus::ChannelError,
                    Some(RealtimeError::ConnectionClosed),
                );
            }
        }
        self.fail_deferred_subscribes(None);
    }

    /// The connection a deferred subscribe waited for will not come
    /// (initial connect failed, reconnect given up, disconnect): complete
    /// it with `ConnectionClosed`, or with `error` when the failed connect
    /// was the subscribes' own (auto-connect: the last deferred subscribe,
    /// in subscription order, gets `error` itself, the others a
    /// [`RealtimeError::duplicate`] of it), and
    /// unregister the channel.
    pub(super) fn fail_deferred_subscribes(&mut self, error: Option<RealtimeError>) {
        let ids: Vec<ChannelId> = self
            .channels
            .values()
            .filter(|sm| sm.subscribe_op.is_some())
            .map(|sm| sm.id)
            .collect();
        let mut error = error;
        for (i, id) in ids.iter().enumerate() {
            let op = self.unregister(*id).subscribe_op.expect("filtered");
            let err = match error.take() {
                None => RealtimeError::ConnectionClosed,
                Some(err) if i + 1 == ids.len() => err,
                Some(err) => {
                    let copy = err.duplicate();
                    error = Some(err);
                    copy
                }
            };
            self.complete(op, Err(err));
        }
    }

    /// The connection was lost with the join of `id` in flight (the old
    /// `fail_join` on a dropped reply sender): a first subscribe completes
    /// with `ConnectionClosed` and is unregistered; a rejoin leaves the
    /// channel `Errored`, silently, for the reconnect to rejoin.
    pub(super) fn fail_join_on_loss(&mut self, id: ChannelId) {
        let Some(sm) = self.channels.get(&id) else {
            return;
        };
        if sm.state != ChannelState::Joining {
            return;
        }
        self.set_state(id, ChannelState::Errored);
        if self.channels[&id].subscribe_op.is_some() {
            let op = self.unregister(id).subscribe_op.expect("checked");
            self.complete(op, Err(RealtimeError::ConnectionClosed));
        }
    }

    /// The connection was lost: pending rejoins are pointless (the
    /// reconnect rejoins every channel), so their deadlines go; the attempt
    /// counters stay, as in the old client.
    pub(super) fn cancel_rejoin_timers_on_loss(&mut self) {
        let timers: Vec<TimerId> = self
            .channels
            .values_mut()
            .filter_map(|sm| sm.rejoin_timer.take())
            .collect();
        for timer in timers {
            self.timers.cancel(timer);
        }
    }

    // ── Tokens ────────────────────────────────────────────────────────────

    /// Heartbeat-time sync (the old `sync_access_token`): when the managed
    /// token differs from the one last applied, store it in every channel,
    /// push it to the joined ones and record it as synced.
    pub(super) fn sync_managed_token(&mut self) {
        let Some(token) = self.managed_token().map(str::to_owned) else {
            return;
        };
        if self.tokens.synced.as_deref() == Some(token.as_str()) {
            return;
        }
        debug!("Access token changed; updating realtime channels");
        self.apply_token(&token);
        self.tokens.synced = Some(token);
    }

    /// A join just went out carrying the managed `token` (`None`: it
    /// carried no managed token): record it as synced when every `Joined`
    /// channel already holds it, so the next heartbeat does not push to
    /// each channel the token it joined with. A `Joined` channel holding
    /// another token (an older managed one, its own, or one from
    /// `update_access_token`) keeps the heartbeat push, as before. A
    /// `Joining` channel needs nothing here: its join reply pushes the
    /// current managed token when it differs from the one it joined with.
    fn seed_synced_token(&mut self, token: Option<String>) {
        let Some(token) = token else {
            return;
        };
        if self.tokens.synced.as_deref() == Some(token.as_str()) {
            return;
        }
        let all_hold_it = self
            .channels
            .values()
            .filter(|sm| sm.state == ChannelState::Joined)
            .all(|sm| sm.token.as_deref() == Some(token.as_str()));
        if all_hold_it {
            self.tokens.synced = Some(token);
        }
    }

    /// Put `token` in every registered channel and, while Open, push it to
    /// each `Joined` one (the old `apply_access_token`), in subscription
    /// order.
    fn apply_token(&mut self, token: &str) {
        let open = self.is_open();
        let ids: Vec<ChannelId> = self.channels.keys().copied().collect();
        for id in ids {
            let sm = self.channels.get_mut(&id).expect("listed");
            sm.token = Some(token.to_string());
            if !open || sm.state != ChannelState::Joined {
                continue;
            }
            let Some(join_ref) = sm.join_ref_string() else {
                continue;
            };
            let topic = sm.topic.clone();
            let msg = protocol::build_access_token(&topic, token, &join_ref, &mut self.next_ref);
            self.send(msg);
        }
    }

    // ── Bookkeeping ───────────────────────────────────────────────────────

    /// Move a registered channel to `to`, recording an edge outside the
    /// documented graph (invariant 7) and emitting the snapshot delta.
    fn set_state(&mut self, id: ChannelId, to: ChannelState) {
        let Some(sm) = self.channels.get_mut(&id) else {
            return;
        };
        let from = sm.state;
        if !transition_allowed(from, to) {
            let violation = format!("{id:?} ({}): {from:?} -> {to:?}", sm.topic);
            debug_assert!(false, "channel transition outside the graph: {violation}");
            tracing::error!(%violation, "Channel transition outside the documented graph");
            self.bad_transition.get_or_insert(violation);
        }
        sm.state = to;
        self.emit(Output::Snapshot(SnapshotDelta::Channel {
            channel: id,
            state: to,
        }));
    }

    /// Forget a registered channel (its topic becomes free). Returns it.
    fn unregister(&mut self, id: ChannelId) -> ChannelSm {
        let sm = self
            .channels
            .remove(&id)
            .expect("unregister of a registered channel");
        if self.topics.get(&sm.topic) == Some(&id) {
            self.topics.remove(&sm.topic);
        }
        if let Some(timer) = sm.rejoin_timer {
            self.timers.cancel(timer);
        }
        self.emit(Output::Snapshot(SnapshotDelta::ChannelUnregistered {
            channel: id,
        }));
        sm
    }

    /// Drop the pending entry and timeout of an in-flight join, so its late
    /// reply finds no waiter.
    fn withdraw_join(&mut self, id: ChannelId) {
        let Some(sm) = self.channels.get(&id) else {
            return;
        };
        if sm.state != ChannelState::Joining {
            return;
        }
        let Some(reference) = sm.join_ref else {
            return;
        };
        let is_ours = matches!(
            self.pending.get(&reference),
            Some(Pending::Join { channel, .. }) if *channel == id
        );
        if is_ours {
            if let Some(entry) = self.pending.remove(&reference) {
                self.timers.cancel(entry.timer());
            }
        }
    }

    /// Queue a status callback.
    pub(super) fn status(
        &mut self,
        id: ChannelId,
        status: SubscriptionStatus,
        error: Option<RealtimeError>,
    ) {
        self.emit(Output::Status {
            channel: id,
            status,
            error,
        });
    }

    // ── Invariants (brief §8: 1, 6 and 7 for channels) ────────────────────

    #[cfg(test)]
    /// Channel-side invariants: the topic index matches the registry, at
    /// most one join is in flight per channel and only for a registered
    /// `Joining` channel while Open, every `Joining` channel has its join
    /// pending, rejoin deadlines belong to registered Errored channels,
    /// a first subscribe is only pending before its first outcome, and no
    /// transition left the documented graph.
    pub(super) fn check_channel_invariants(&self) -> Result<(), String> {
        if let Some(violation) = &self.bad_transition {
            return Err(format!("channel transition outside the graph: {violation}"));
        }
        if self.topics.len() != self.channels.len() {
            return Err(format!(
                "{} topics for {} channels",
                self.topics.len(),
                self.channels.len()
            ));
        }
        for (topic, id) in &self.topics {
            match self.channels.get(id) {
                Some(sm) if &sm.topic == topic => {}
                other => return Err(format!("topic {topic} maps to {id:?}: {other:?}")),
            }
        }
        let mut joining = BTreeMap::new();
        for (reference, entry) in &self.pending {
            let Pending::Join { channel, .. } = entry else {
                continue;
            };
            if joining.insert(*channel, *reference).is_some() {
                return Err(format!("two joins in flight for {channel:?}"));
            }
            match self.channels.get(channel) {
                Some(sm)
                    if sm.state == ChannelState::Joining && sm.join_ref == Some(*reference) => {}
                other => {
                    return Err(format!(
                        "join {reference} in flight for {channel:?} which is {other:?}"
                    ));
                }
            }
        }
        for (id, sm) in &self.channels {
            if sm.id != *id {
                return Err(format!("channel {:?} stored under {id:?}", sm.id));
            }
            if sm.state == ChannelState::Joining {
                if !self.is_open() {
                    return Err(format!("{:?} Joining while {:?}", sm.id, self.conn));
                }
                if joining.get(&sm.id) != sm.join_ref.as_ref() {
                    return Err(format!(
                        "{:?} Joining with join_ref {:?} but pending join {:?}",
                        sm.id,
                        sm.join_ref,
                        joining.get(&sm.id)
                    ));
                }
            }
            if sm.state != ChannelState::Closed && sm.join_ref.is_none() {
                return Err(format!("{:?} is {:?} without a join_ref", sm.id, sm.state));
            }
            if let Some(timer) = sm.rejoin_timer {
                if sm.state != ChannelState::Errored {
                    return Err(format!(
                        "{:?} has a rejoin timer while {:?}",
                        sm.id, sm.state
                    ));
                }
                if self.timers.kind_of(timer) != Some(&TimerKind::Rejoin { channel: sm.id }) {
                    return Err(format!(
                        "{:?} holds rejoin timer {timer:?} which is not armed for it",
                        sm.id
                    ));
                }
            }
            if sm.subscribe_op.is_some()
                && !matches!(sm.state, ChannelState::Joining | ChannelState::Closed)
            {
                return Err(format!(
                    "{:?} has its subscribe pending while {:?}",
                    sm.id, sm.state
                ));
            }
            if sm.subscribe_op.is_some() && sm.state == ChannelState::Closed && sm.join_gen != 0 {
                return Err(format!(
                    "{:?} deferred subscribe but already joined once",
                    sm.id
                ));
            }
        }
        Ok(())
    }
}
