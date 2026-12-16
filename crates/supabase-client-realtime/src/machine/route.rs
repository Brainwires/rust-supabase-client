//! Routing of server-pushed frames and acknowledged broadcasts (brief §6
//! "Routing" and "Broadcast send").
//!
//! Replaces the old client's `handle_broadcast`, `handle_postgres_changes`,
//! `handle_presence_state` / `handle_presence_diff` / `dispatch_presence`,
//! `handle_system` and the ack half of `ClientSender::send_broadcast`. Each
//! callback the old code invoked becomes one [`Output::Dispatch`], in the
//! same order: bindings in registration order, and within a presence
//! binding one dispatch per `(key, metas)`. The machine runs no callback.
//!
//! A frame is routed by topic to the channel currently registered under it
//! (a removed topic's late frames find nothing). Its `join_ref` is not
//! checked: like the old client and realtime-js (`isMember` drops a stale
//! `joinRef` only for lifecycle events), broadcast, postgres_changes,
//! presence and system frames of an older join are delivered. Only the
//! lifecycle frames (reply, close, error; see `channel.rs`) and the
//! presence-diff buffering (`presence_join_ref` vs the current join) use
//! `join_ref`. Dropping stale data frames is a planned follow-up (plan,
//! "Follow-ups after the swap", 5).
//!
//! The decoding and matching rules are the shared pure helpers of
//! `protocol` (used by the old client too) and `presence::{apply_state,
//! sync_state, apply_diff}` as they are. `presence` reports joins and
//! leaves in `HashMap` order; the machine sorts each batch by key (stably)
//! so no hash order reaches an output.

use serde_json::Value;
use tracing::{debug, trace, warn};

use super::{
    deadline, BindingId, BindingSpec, ChannelId, DispatchEvent, Machine, Now, OpId, OpOk, Output,
    Pending, PhoenixMessage, SnapshotDelta, TimerId, TimerKind,
};
use crate::error::RealtimeError;
use crate::presence::{self, PresenceChanges};
use crate::protocol::{self, reply_error_reason, reply_status};
use crate::types::{ChannelState, PresenceDiff, PresenceState, SubscriptionStatus};

/// The [`BindingId`] of the binding at `index`.
fn binding_id(index: usize) -> BindingId {
    BindingId(u32::try_from(index).unwrap_or(u32::MAX))
}

/// One batch of presence joins or leaves, sorted by key (stable, so
/// entries of one key keep their order).
fn by_key(mut changes: PresenceChanges) -> PresenceChanges {
    changes.sort_by(|a, b| a.0.cmp(&b.0));
    changes
}

impl Machine {
    // ── Frame routing ─────────────────────────────────────────────────────

    /// The channel a pushed data frame is for: the one registered under
    /// its topic, whatever the frame's `join_ref` (old-client parity).
    fn route_target(&self, msg: &PhoenixMessage) -> Option<ChannelId> {
        let id = *self.topics.get(&msg.topic)?;
        self.channels.contains_key(&id).then_some(id)
    }

    /// Queue a dispatch to binding `index` of `channel`.
    fn dispatch(&mut self, channel: ChannelId, index: usize, event: DispatchEvent) {
        self.emit(Output::Dispatch {
            channel,
            binding: binding_id(index),
            event,
        });
    }

    /// `broadcast`: the inner payload (`{}` when missing) to every broadcast
    /// binding whose event matches (`"*"` all, otherwise case-insensitive).
    /// Whether our own broadcasts come back is the server's business
    /// (`config.broadcast.self`).
    pub(super) fn on_broadcast(&mut self, msg: &PhoenixMessage) {
        let Some(id) = self.route_target(msg) else {
            return;
        };
        let (event, payload) = protocol::broadcast_parts(&msg.payload);
        let targets: Vec<usize> = self.channels[&id]
            .bindings
            .iter()
            .enumerate()
            .filter(|(_, b)| {
                matches!(b, BindingSpec::Broadcast { event: bound }
                    if protocol::broadcast_event_matches(bound, event))
            })
            .map(|(index, _)| index)
            .collect();
        for index in targets {
            self.dispatch(id, index, DispatchEvent::Broadcast(payload.clone()));
        }
    }

    /// `postgres_changes`: decode the change (from `data`, or the payload
    /// itself), then dispatch it to every `postgres_changes` binding whose
    /// filter the frame's server ids name (all of them while the join
    /// reply listed no ids) and whose event matches the change type. A
    /// change that does not decode is dropped.
    pub(super) fn on_postgres_changes(&mut self, msg: &PhoenixMessage) {
        let Some(id) = self.route_target(msg) else {
            return;
        };
        let change = match protocol::decode_postgres_change(&msg.payload) {
            Ok(change) => change,
            Err(error) => {
                warn!(topic = %msg.topic, %error, "Failed to parse postgres change payload");
                return;
            }
        };
        let sm = &self.channels[&id];
        let matched =
            protocol::postgres_change_indices(&msg.payload, sm.pg_id_map.is_empty(), |server| {
                sm.pg_id_map.get(&server).copied()
            });
        let targets: Vec<usize> = sm
            .bindings
            .iter()
            .enumerate()
            .filter(|(_, b)| match b {
                BindingSpec::PostgresChanges {
                    filter_index,
                    event,
                } => {
                    matched
                        .as_ref()
                        .is_none_or(|indices| indices.contains(filter_index))
                        && protocol::postgres_event_matches(*event, &change.change_type)
                }
                _ => false,
            })
            .map(|(index, _)| index)
            .collect();
        for index in targets {
            self.dispatch(id, index, DispatchEvent::PostgresChange(change.clone()));
        }
    }

    /// `presence_state`: replace the presence state, apply the diffs that
    /// were waiting for it, mark the current join as synced, and dispatch
    /// the joins / leaves / sync (the old `handle_presence_state`).
    pub(super) fn on_presence_state(&mut self, msg: PhoenixMessage) {
        let Some(id) = self.route_target(&msg) else {
            return;
        };
        let new_state = presence::apply_state(msg.payload);
        let sm = self
            .channels
            .get_mut(&id)
            .expect("routed to a registered channel");
        let (joins, leaves) = presence::sync_state(&mut sm.presence, new_state);
        let (mut joins, mut leaves) = (by_key(joins), by_key(leaves));
        // Diffs that arrived before this state belong after it.
        for diff in std::mem::take(&mut sm.pending_diffs) {
            let (j, l) = presence::apply_diff(&mut sm.presence, diff);
            joins.extend(by_key(j));
            leaves.extend(by_key(l));
        }
        sm.presence_join_ref = sm.join_ref;
        let state = sm.presence.clone();
        self.presence_changed(id, joins, leaves, state);
    }

    /// `presence_diff`: dropped when it does not decode; buffered until the
    /// current join's `presence_state` arrived (realtime-js
    /// `inPendingSyncState`); otherwise applied and dispatched.
    pub(super) fn on_presence_diff(&mut self, msg: PhoenixMessage) {
        let Some(id) = self.route_target(&msg) else {
            return;
        };
        let diff: PresenceDiff = match serde_json::from_value(msg.payload) {
            Ok(diff) => diff,
            Err(error) => {
                warn!(topic = %msg.topic, %error, "Failed to parse presence diff");
                return;
            }
        };
        let sm = self
            .channels
            .get_mut(&id)
            .expect("routed to a registered channel");
        if sm.presence_join_ref.is_none() || sm.presence_join_ref != sm.join_ref {
            const MAX_PENDING_DIFFS: usize = 1024;
            if sm.pending_diffs.len() >= MAX_PENDING_DIFFS {
                warn!(
                    topic = %sm.topic,
                    limit = MAX_PENDING_DIFFS,
                    "Pending presence_diff buffer full; dropping diff"
                );
                return;
            }
            trace!(topic = %sm.topic, "Presence diff before the join's state; buffered");
            sm.pending_diffs.push(diff);
            return;
        }
        let (joins, leaves) = presence::apply_diff(&mut sm.presence, diff);
        let state = sm.presence.clone();
        self.presence_changed(id, by_key(joins), by_key(leaves), state);
    }

    /// Publish a channel's new presence state, then dispatch to its presence
    /// bindings in binding order (the old `dispatch_presence`): a join
    /// binding gets every join, a leave binding every leave, a sync binding
    /// the full state once.
    fn presence_changed(
        &mut self,
        id: ChannelId,
        joins: PresenceChanges,
        leaves: PresenceChanges,
        state: PresenceState,
    ) {
        self.emit(Output::Snapshot(SnapshotDelta::Presence {
            channel: id,
            state: state.clone(),
        }));
        let sm = &self.channels[&id];
        for (index, binding) in sm.bindings.iter().enumerate() {
            let events: Vec<DispatchEvent> = match binding {
                BindingSpec::PresenceJoin => joins
                    .iter()
                    .map(|(key, metas)| DispatchEvent::PresenceJoin(key.clone(), metas.clone()))
                    .collect(),
                BindingSpec::PresenceLeave => leaves
                    .iter()
                    .map(|(key, metas)| DispatchEvent::PresenceLeave(key.clone(), metas.clone()))
                    .collect(),
                BindingSpec::PresenceSync => vec![DispatchEvent::PresenceSync(state.clone())],
                _ => continue,
            };
            for event in events {
                self.outputs.push_back(Output::Dispatch {
                    channel: id,
                    binding: binding_id(index),
                    event,
                });
            }
        }
    }

    /// `system`: an `error` status is reported as `ChannelError` (with the
    /// message, or the whole payload) without changing the channel state;
    /// then every system binding gets the raw payload.
    pub(super) fn on_system(&mut self, msg: &PhoenixMessage) {
        debug!(topic = %msg.topic, "System message received");
        let Some(id) = self.route_target(msg) else {
            return;
        };
        if let Some(message) = protocol::system_error_message(&msg.payload) {
            self.status(
                id,
                SubscriptionStatus::ChannelError,
                Some(RealtimeError::ServerError(message)),
            );
        }
        let targets: Vec<usize> = self.channels[&id]
            .bindings
            .iter()
            .enumerate()
            .filter(|(_, b)| matches!(b, BindingSpec::System))
            .map(|(index, _)| index)
            .collect();
        for index in targets {
            self.dispatch(id, index, DispatchEvent::System(msg.payload.clone()));
        }
    }

    // ── Broadcast send ────────────────────────────────────────────────────

    /// `Broadcast`: on a `Joined` channel while Open, send the frame with
    /// the channel's `join_ref` (the old `build_broadcast`). With
    /// `broadcast.ack` the caller waits for the reply, bounded by the
    /// channel timeout; without it, the op completes once the frame is
    /// queued. Anything else (not registered, not `Joined`, not Open)
    /// completes with [`OpOk::UseHttp`]: the handle falls back to HTTP.
    pub(super) fn cmd_broadcast(
        &mut self,
        now: Now,
        op: OpId,
        id: ChannelId,
        event: String,
        payload: Value,
    ) {
        let open = self.is_open();
        let target = self
            .channels
            .get(&id)
            .filter(|sm| open && sm.state == ChannelState::Joined)
            .and_then(|sm| {
                sm.join_ref.map(|join_ref| {
                    (
                        sm.topic.clone(),
                        join_ref.to_string(),
                        sm.join.broadcast.ack,
                        sm.timeout,
                    )
                })
            });
        let Some((topic, join_ref, ack, timeout)) = target else {
            debug!(
                ?id,
                open, "Broadcast on a channel that cannot push; use HTTP"
            );
            self.complete(op, Ok(OpOk::UseHttp));
            return;
        };
        let reference = self.next_ref;
        let msg = protocol::build_broadcast(&topic, &event, payload, &join_ref, &mut self.next_ref);
        if ack {
            let timer = self
                .timers
                .arm(deadline(now, timeout), TimerKind::AckTimeout { reference });
            self.pending.insert(
                reference,
                Pending::Ack {
                    op,
                    channel: id,
                    timer,
                    timeout,
                },
            );
            self.send(msg);
        } else {
            self.send(msg);
            self.complete(op, Ok(OpOk::Unit));
        }
    }

    /// The reply to an acknowledged broadcast (its pending entry and timer
    /// are already gone): `ok` succeeds, anything else is a `ServerError`
    /// with the reply's reason.
    pub(super) fn on_ack_reply(&mut self, op: OpId, reference: u64, msg: &PhoenixMessage) {
        if reply_status(msg) == "ok" {
            trace!(reference, "Broadcast acknowledged");
            self.complete(op, Ok(OpOk::Unit));
        } else {
            let reason = reply_error_reason(msg);
            debug!(reference, reason = %reason, "Broadcast rejected");
            self.complete(op, Err(RealtimeError::ServerError(reason)));
        }
    }

    /// The ack deadline of broadcast `reference` fired: the caller gets
    /// `AckTimeout` with the channel timeout; a late reply then finds no
    /// waiter.
    pub(super) fn on_ack_timeout(&mut self, id: TimerId, reference: u64) {
        let is_pending = matches!(
            self.pending.get(&reference),
            Some(Pending::Ack { timer, .. }) if *timer == id
        );
        if !is_pending {
            debug!(?id, reference, "Ack timeout for no pending ack; ignored");
            return;
        }
        if let Some(Pending::Ack { op, timeout, .. }) = self.pending.remove(&reference) {
            debug!(reference, "Broadcast ack timed out");
            self.complete(op, Err(RealtimeError::AckTimeout(timeout)));
        }
    }
}
