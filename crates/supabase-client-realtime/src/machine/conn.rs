//! Connection lifecycle: connect / disconnect, heartbeat, reconnect backoff
//! (brief §6 "Connection").
//!
//! Replaces the old client's `connected`, `reader_gen`,
//! `intentional_disconnect`, `pending_heartbeat`, the heartbeat task and the
//! `attempt_reconnect` loop with one enum and two deadlines. The channel
//! side of each event (rejoin on connect, close on disconnect, error on
//! give-up, token sync on heartbeat) lives in `channel.rs`.

use std::time::Duration;

use tracing::{debug, info, trace, warn};

use super::{
    deadline, Machine, Now, OpId, OpOk, Output, PhoenixMessage, SnapshotDelta, TimerId, TimerKind,
};
use crate::error::RealtimeError;
use crate::protocol;

/// Deadline for a foreground liveness probe heartbeat reply (spec: 5 s).
const FOREGROUND_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Minimum cooldown between reconnect attempts when woken by a network-path
/// signal (spec: 2 s).
const NETWORK_WAKE_COOLDOWN: Duration = Duration::from_secs(2);

/// Why the open socket went away, as reported by the driver (or, for
/// `HeartbeatTimeout`, decided by the machine).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LostReason {
    /// The server sent a close frame.
    ServerClose,
    /// A read failed.
    Error(String),
    /// The stream ended.
    Eof,
    /// A write did not finish within `send_timeout`.
    SendTimeout,
    /// The previous heartbeat was not acknowledged by the next heartbeat
    /// deadline (raised by the machine itself).
    HeartbeatTimeout,
}

/// Why a socket is being opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ConnectKind {
    /// A caller's `Connect`: its outcome completes `op`, and a failure does
    /// not retry.
    Initial {
        /// The caller's pending result.
        op: OpId,
        /// Further `Connect` ops issued while this connect was in flight
        /// (since 0.6.0): each completes with the same outcome as `op`
        /// (Ok on `connected`, a copy of the connect error on
        /// `connect_failed`, `ConnectionClosed` on `Disconnect`), after
        /// `op`, in arrival order.
        waiters: Vec<OpId>,
    },
    /// An initial connect started by a `Subscribe` while Disconnected or
    /// GaveUp with `auto_connect` on. A failure fails the deferred
    /// subscribes with the connect error and does not retry (like
    /// `Initial`).
    Auto {
        /// `Connect` ops issued while this connect was in flight (since
        /// 0.6.0): each completes with its outcome (Ok on `connected`, the
        /// connect error on `connect_failed`, `ConnectionClosed` on
        /// `Disconnect`), in arrival order.
        waiters: Vec<OpId>,
    },
    /// Reconnect attempt number `attempt` (zero-based) after a lost
    /// connection; a failure schedules the next backoff.
    Reconnect {
        /// Zero-based attempt index (`delay_for(attempt)` was waited).
        attempt: u32,
    },
}

/// Heartbeat bookkeeping of an Open connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Heartbeat {
    /// The armed regular heartbeat deadline (`None` only while paused during a
    /// foreground liveness probe for an already-unacked heartbeat).
    pub(crate) timer: Option<TimerId>,
    /// Ref of the last heartbeat the server has not acknowledged yet.
    pub(crate) unacked: Option<u64>,
    /// The armed 5 s foreground liveness probe deadline, if a probe is active.
    pub(crate) probe_timer: Option<TimerId>,
}

/// Connection state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ConnState {
    /// No socket, nothing scheduled. The initial state, and the state after
    /// `Disconnect` or a failed initial `Connect`.
    Disconnected,
    /// `OpenSocket` was emitted; waiting for `connected` / `connect_failed`.
    Connecting {
        /// Initial connect or reconnect attempt.
        kind: ConnectKind,
    },
    /// The socket is usable: frames flow, heartbeats run.
    Open {
        /// Heartbeat deadline and outstanding ack.
        heartbeat: Heartbeat,
    },
    /// The connection was lost; waiting for the backoff before attempt
    /// `attempt`.
    Backoff {
        /// Zero-based attempt index this backoff precedes.
        attempt: u32,
        /// When the attempt starts.
        until: Now,
        /// The armed backoff deadline.
        timer: TimerId,
    },
    /// `max_attempts` reconnects failed. Nothing is scheduled; a caller's
    /// `Connect` starts over.
    GaveUp,
}

impl Machine {
    // ── Commands ──────────────────────────────────────────────────────────

    /// `Connect`: open the socket from Disconnected or GaveUp. While an
    /// initial connect (a caller's or an auto-connect) is in flight the op
    /// attaches to it and completes with its outcome (0.6.0). In every
    /// other state (open, reconnect backoff, reconnect attempt in flight)
    /// it is a no-op that completes Ok
    /// (`channel_lifecycle_and_double_connect`): the client already is, or
    /// keeps trying to be, connected.
    pub(super) fn cmd_connect(&mut self, now: Now, op: OpId) {
        self.cancel_deferred_disconnect();
        match &mut self.conn {
            ConnState::Disconnected | ConnState::GaveUp => {
                debug!("Connecting");
                self.conn = ConnState::Connecting {
                    kind: ConnectKind::Initial {
                        op,
                        waiters: Vec::new(),
                    },
                };
                self.last_attempt_started = Some(now);
                self.emit(Output::OpenSocket);
            }
            ConnState::Connecting {
                kind: ConnectKind::Initial { waiters, .. } | ConnectKind::Auto { waiters },
            } => {
                debug!("Connect during an initial connect; waiting for its outcome");
                waiters.push(op);
            }
            ConnState::Connecting { .. } | ConnState::Open { .. } | ConnState::Backoff { .. } => {
                debug!(state = ?self.conn, "Already connected; connect is a no-op");
                self.complete(op, Ok(OpOk::Unit));
            }
        }
    }

    /// `Disconnect`: close the socket (or abandon the open in flight), close
    /// every channel (they stay registered for the next `Connect`), fail
    /// every pending operation with `ConnectionClosed`, cancel every
    /// deadline and never reconnect. Idempotent: from Disconnected or
    /// GaveUp it only completes Ok (channels are already Closed then).
    pub(super) fn cmd_disconnect(&mut self, now: Now, op: OpId) {
        let _ = now;
        debug!(state = ?self.conn, "Disconnecting");
        self.cancel_deferred_disconnect();
        match std::mem::replace(&mut self.conn, ConnState::Disconnected) {
            ConnState::Disconnected | ConnState::GaveUp => {}
            ConnState::Connecting { kind } => {
                self.emit(Output::CloseSocket);
                match kind {
                    ConnectKind::Initial {
                        op: pending,
                        waiters,
                    } => {
                        self.complete(pending, Err(RealtimeError::ConnectionClosed));
                        for pending in waiters {
                            self.complete(pending, Err(RealtimeError::ConnectionClosed));
                        }
                    }
                    ConnectKind::Auto { waiters } => {
                        for pending in waiters {
                            self.complete(pending, Err(RealtimeError::ConnectionClosed));
                        }
                    }
                    ConnectKind::Reconnect { .. } => {}
                }
            }
            ConnState::Open { heartbeat } => {
                if let Some(t) = heartbeat.timer {
                    self.timers.cancel(t);
                }
                if let Some(p) = heartbeat.probe_timer {
                    self.timers.cancel(p);
                }
                self.emit(Output::Snapshot(SnapshotDelta::Connected(false)));
                self.emit(Output::CloseSocket);
            }
            ConnState::Backoff { timer, .. } => {
                self.timers.cancel(timer);
            }
        }
        // Channels first: an in-flight join is withdrawn there (its channel
        // reports Closed, a first subscribe fails), then the pending acks.
        self.close_channels_on_disconnect();
        self.fail_pending();
        // Every deadline belongs to the connection or to a channel; both
        // stopped above.
        self.timers.clear();
        self.complete(op, Ok(OpOk::Unit));
    }

    /// Start an initial connect on behalf of a `Subscribe` (`auto_connect`),
    /// as `Connect` would from Disconnected or GaveUp, without a caller op.
    pub(super) fn start_auto_connect(&mut self, now: Now) {
        debug_assert!(matches!(
            self.conn,
            ConnState::Disconnected | ConnState::GaveUp
        ));
        debug!("Connecting for a subscribe (auto-connect)");
        self.conn = ConnState::Connecting {
            kind: ConnectKind::Auto {
                waiters: Vec::new(),
            },
        };
        self.last_attempt_started = Some(now);
        self.emit(Output::OpenSocket);
    }

    // ── Socket outcomes ───────────────────────────────────────────────────

    /// The socket opened: enter Open, arm the heartbeat, complete the
    /// caller's `Connect` if this was one, and the `Connect`s that waited
    /// for this initial connect. A `connected` that nothing waits
    /// for (the driver did not abandon an open after `CloseSocket`) is not
    /// adopted: the stray socket is closed, unless a live connection is
    /// Open, which is left alone.
    pub(super) fn on_connected(&mut self, now: Now) {
        match self.conn {
            ConnState::Connecting { .. } => {
                self.conn_gen = self.conn_gen.wrapping_add(1);
                let timer = self.arm_heartbeat(now);
                let ConnState::Connecting { kind } = std::mem::replace(
                    &mut self.conn,
                    ConnState::Open {
                        heartbeat: Heartbeat {
                            timer: Some(timer),
                            unacked: None,
                            probe_timer: None,
                        },
                    },
                ) else {
                    unreachable!("matched Connecting above");
                };
                match &kind {
                    ConnectKind::Initial { .. } | ConnectKind::Auto { .. } => {
                        debug!("Connected to Supabase Realtime")
                    }
                    ConnectKind::Reconnect { attempt } => {
                        info!(attempt = attempt + 1, "Reconnected successfully")
                    }
                }
                self.emit(Output::Snapshot(SnapshotDelta::Connected(true)));
                self.rejoin_channels_on_connected(now);
                match kind {
                    ConnectKind::Initial { op, waiters } => {
                        self.complete(op, Ok(OpOk::Unit));
                        for op in waiters {
                            self.complete(op, Ok(OpOk::Unit));
                        }
                    }
                    ConnectKind::Auto { waiters } => {
                        for op in waiters {
                            self.complete(op, Ok(OpOk::Unit));
                        }
                    }
                    ConnectKind::Reconnect { .. } => {}
                }
            }
            ConnState::Open { .. } => {
                warn!("Unexpected `connected` while already open; ignored");
            }
            ConnState::Disconnected | ConnState::Backoff { .. } | ConnState::GaveUp => {
                warn!(state = ?self.conn, "Unexpected `connected`; closing the stray socket");
                self.emit(Output::CloseSocket);
            }
        }
    }

    /// The open failed. An initial `Connect` reports the error to its
    /// caller and stays Disconnected; a reconnect attempt schedules the
    /// next backoff (or gives up).
    pub(super) fn on_connect_failed(&mut self, now: Now, err: RealtimeError) {
        match &mut self.conn {
            ConnState::Connecting {
                kind: ConnectKind::Initial { op, waiters },
            } => {
                // The caller gets the error, the `Connect`s that waited
                // for it a copy each.
                let (op, waiters) = (*op, std::mem::take(waiters));
                debug!(error = %err, "Connect failed");
                self.conn = ConnState::Disconnected;
                let copies: Vec<RealtimeError> = waiters.iter().map(|_| err.duplicate()).collect();
                self.complete(op, Err(err));
                for (waiter, copy) in waiters.into_iter().zip(copies) {
                    self.complete(waiter, Err(copy));
                }
                self.fail_deferred_subscribes(None);
            }
            ConnState::Connecting {
                kind: ConnectKind::Auto { waiters },
            } => {
                // The subscribes that started this connect and the
                // `Connect`s that waited for it all get its error: the
                // waiting connects first (as an initial connect's caller
                // is completed first), each with a duplicate; the original
                // goes to the last deferred subscribe, or to the last
                // waiting connect when no subscribe is left.
                let waiters = std::mem::take(waiters);
                debug!(error = %err, "Auto-connect failed");
                self.conn = ConnState::Disconnected;
                let subscribes_left = self.channels.values().any(|sm| sm.subscribe_op.is_some());
                let mut err = Some(err);
                let last = waiters.len().checked_sub(1);
                for (i, op) in waiters.into_iter().enumerate() {
                    let result = match err.take() {
                        Some(e) if !subscribes_left && Some(i) == last => e,
                        Some(e) => {
                            let copy = e.duplicate();
                            err = Some(e);
                            copy
                        }
                        None => unreachable!("taken only by the last waiter"),
                    };
                    self.complete(op, Err(result));
                }
                if let Some(err) = err {
                    self.fail_deferred_subscribes(Some(err));
                }
            }
            ConnState::Connecting {
                kind: ConnectKind::Reconnect { attempt },
            } => {
                let attempt = *attempt;
                warn!(error = %err, attempt = attempt + 1, "Reconnect attempt failed");
                self.enter_backoff(now, attempt.saturating_add(1));
            }
            _ => debug!(state = ?self.conn, error = %err, "Unexpected `connect_failed`; ignored"),
        }
    }

    /// The driver reports the open socket gone. Only meaningful while
    /// Open; a report for a socket the machine already gave up on is
    /// ignored.
    pub(super) fn on_connection_lost(&mut self, now: Now, reason: LostReason) {
        if self.is_open() {
            self.lose_connection(now, reason);
        } else {
            debug!(state = ?self.conn, ?reason, "`connection_lost` while not open; ignored");
        }
    }

    // ── Heartbeat ─────────────────────────────────────────────────────────

    /// Arm the next heartbeat deadline, measured from `now`.
    fn arm_heartbeat(&mut self, now: Now) -> TimerId {
        self.timers
            .arm(deadline(now, self.heartbeat_interval), TimerKind::Heartbeat)
    }

    /// The heartbeat deadline fired. An unacknowledged previous heartbeat
    /// means the connection is dead (`unacked_heartbeat_triggers_reconnect`);
    /// otherwise send one, remember its ref and re-arm from `now` (so a
    /// late call never bursts).
    pub(super) fn on_heartbeat_deadline(&mut self, now: Now, id: TimerId) {
        let ConnState::Open { heartbeat } = &mut self.conn else {
            return;
        };
        if heartbeat.timer != Some(id) {
            return;
        }
        if heartbeat.unacked.is_some() {
            warn!("Previous heartbeat was not acknowledged; dropping the connection");
            self.lose_connection(now, LostReason::HeartbeatTimeout);
            return;
        }
        let reference = self.next_ref;
        let msg = protocol::build_heartbeat(&mut self.next_ref);
        heartbeat.unacked = Some(reference);
        heartbeat.timer = Some(
            self.timers
                .arm(deadline(now, self.heartbeat_interval), TimerKind::Heartbeat),
        );
        trace!(reference, "Heartbeat sent");
        self.send(msg);
        self.sync_managed_token();
    }

    /// A `phx_reply` on the `phoenix` topic: acknowledges the outstanding
    /// heartbeat when the ref matches exactly. Also ends an active foreground
    /// liveness probe and restarts a paused heartbeat schedule from `now`.
    pub(super) fn on_heartbeat_reply(&mut self, now: Now, msg: &PhoenixMessage) {
        let ConnState::Open { heartbeat } = &mut self.conn else {
            return;
        };
        match heartbeat.unacked {
            Some(reference) if msg.msg_ref.as_deref() == Some(reference.to_string().as_str()) => {
                trace!(reference, "Heartbeat acknowledged");
                heartbeat.unacked = None;
                if let Some(probe) = heartbeat.probe_timer.take() {
                    self.timers.cancel(probe);
                }
                if heartbeat.timer.is_none() {
                    heartbeat.timer = Some(
                        self.timers
                            .arm(deadline(now, self.heartbeat_interval), TimerKind::Heartbeat),
                    );
                }
            }
            _ => debug!(msg_ref = ?msg.msg_ref, "Reply on `phoenix` for no outstanding heartbeat"),
        }
    }

    // ── Foreground liveness probe, network wake, deferred disconnect ──────

    /// App returned to foreground (or machine woke from sleep): while Open,
    /// immediately verify socket liveness within 5 s.
    ///
    /// - If no heartbeat is in flight, send one immediately, restart the
    ///   regular heartbeat interval from `now`, and arm the 5 s probe deadline.
    /// - If a heartbeat is already unacked, send no second heartbeat, pause
    ///   the regular heartbeat timer so an overdue tick cannot fail the socket
    ///   before the probe deadline, and arm the 5 s probe deadline (if not
    ///   already probing).
    /// - In any non-Open state, this is a no-op.
    pub(super) fn cmd_foreground_signal(&mut self, now: Now, op: OpId) {
        if let ConnState::Open { heartbeat } = &mut self.conn {
            if heartbeat.unacked.is_none() {
                if let Some(old) = heartbeat.timer.take() {
                    self.timers.cancel(old);
                }
                if let Some(old_probe) = heartbeat.probe_timer.take() {
                    self.timers.cancel(old_probe);
                }
                let reference = self.next_ref;
                let msg = protocol::build_heartbeat(&mut self.next_ref);
                heartbeat.unacked = Some(reference);
                heartbeat.timer = Some(
                    self.timers
                        .arm(deadline(now, self.heartbeat_interval), TimerKind::Heartbeat),
                );
                heartbeat.probe_timer = Some(self.timers.arm(
                    deadline(now, FOREGROUND_PROBE_TIMEOUT),
                    TimerKind::LivenessProbe,
                ));
                debug!(reference, "Foreground liveness probe: heartbeat sent");
                self.send(msg);
                self.sync_managed_token();
            } else {
                if let Some(old) = heartbeat.timer.take() {
                    self.timers.cancel(old);
                }
                if heartbeat.probe_timer.is_none() {
                    heartbeat.probe_timer = Some(self.timers.arm(
                        deadline(now, FOREGROUND_PROBE_TIMEOUT),
                        TimerKind::LivenessProbe,
                    ));
                    debug!("Foreground liveness probe: waiting on in-flight heartbeat");
                }
            }
        }
        self.complete(op, Ok(OpOk::Unit));
    }

    /// The 5 s foreground liveness probe deadline fired: if the heartbeat is
    /// still unacknowledged, close the zombie socket and reconnect immediately
    /// without backoff.
    pub(super) fn on_liveness_probe_deadline(&mut self, now: Now, id: TimerId) {
        let should_reconnect = match &mut self.conn {
            ConnState::Open { heartbeat } if heartbeat.probe_timer == Some(id) => {
                heartbeat.probe_timer = None;
                if heartbeat.unacked.is_some() {
                    true
                } else {
                    if heartbeat.timer.is_none() {
                        heartbeat.timer = Some(
                            self.timers
                                .arm(deadline(now, self.heartbeat_interval), TimerKind::Heartbeat),
                        );
                    }
                    false
                }
            }
            _ => false,
        };
        if !should_reconnect {
            return;
        }
        let ConnState::Open { heartbeat } =
            std::mem::replace(&mut self.conn, ConnState::Disconnected)
        else {
            return;
        };
        warn!("Foreground liveness probe timed out; closing socket and reconnecting immediately");
        if let Some(t) = heartbeat.timer {
            self.timers.cancel(t);
        }
        self.cancel_deferred_disconnect();
        self.emit(Output::Snapshot(SnapshotDelta::Connected(false)));
        self.emit(Output::CloseSocket);
        self.fail_pending();
        self.cancel_rejoin_timers_on_loss();
        if self.reconnect.max_attempts == Some(0) {
            self.give_up(0);
        } else {
            self.conn = ConnState::Connecting {
                kind: ConnectKind::Reconnect { attempt: 0 },
            };
            self.last_attempt_started = Some(now);
            self.emit(Output::OpenSocket);
        }
    }

    /// Network path became usable again: while waiting in `Backoff`, cut the
    /// wait short subject to the 2 s flapping cooldown from the start of the
    /// last attempt (never lengthening an existing shorter wait). Ignored in
    /// every other connection state.
    pub(super) fn cmd_network_path_wake(&mut self, now: Now, op: OpId) {
        if let ConnState::Backoff {
            attempt,
            until,
            timer,
        } = self.conn
        {
            let earliest = self
                .last_attempt_started
                .map_or(now, |t| deadline(t, NETWORK_WAKE_COOLDOWN));
            if now >= earliest {
                self.timers.cancel(timer);
                info!(
                    attempt = attempt + 1,
                    "Network path wake: retrying reconnect immediately"
                );
                self.conn = ConnState::Connecting {
                    kind: ConnectKind::Reconnect { attempt },
                };
                self.last_attempt_started = Some(now);
                self.emit(Output::OpenSocket);
            } else if earliest < until {
                self.timers.cancel(timer);
                let new_timer = self.timers.arm(earliest, TimerKind::Backoff);
                debug!(
                    attempt = attempt + 1,
                    delay_ms = earliest.saturating_sub(now).as_millis(),
                    "Network path wake: shortened reconnect backoff to cooldown"
                );
                self.conn = ConnState::Backoff {
                    attempt,
                    until: earliest,
                    timer: new_timer,
                };
            }
        }
        self.complete(op, Ok(OpOk::Unit));
    }

    /// Cancel an armed deferred-disconnect timer, if any.
    pub(super) fn cancel_deferred_disconnect(&mut self) {
        if let Some(id) = self.deferred_disconnect_timer.take() {
            self.timers.cancel(id);
        }
    }

    /// When `disconnect_delay` is configured and the connection is Open with
    /// zero registered channels, arm the deferred-disconnect timer.
    pub(super) fn arm_deferred_disconnect_if_idle(&mut self, now: Now) {
        if !self.is_open() || !self.channels.is_empty() {
            return;
        }
        let Some(delay) = self.disconnect_delay else {
            return;
        };
        self.cancel_deferred_disconnect();
        let id = self
            .timers
            .arm(deadline(now, delay), TimerKind::DeferredDisconnect);
        self.deferred_disconnect_timer = Some(id);
        debug!(
            delay_ms = delay.as_millis(),
            "Last channel removed; scheduling deferred socket disconnect"
        );
    }

    /// The deferred-disconnect timer fired: if still Open with zero channels,
    /// close the socket cleanly without scheduling a reconnect.
    pub(super) fn on_deferred_disconnect_deadline(&mut self, _now: Now, id: TimerId) {
        if self.deferred_disconnect_timer != Some(id) {
            return;
        }
        self.deferred_disconnect_timer = None;
        if !self.is_open() || !self.channels.is_empty() {
            return;
        }
        let ConnState::Open { heartbeat } =
            std::mem::replace(&mut self.conn, ConnState::Disconnected)
        else {
            return;
        };
        debug!("Deferred disconnect elapsed with no channels; closing socket");
        if let Some(t) = heartbeat.timer {
            self.timers.cancel(t);
        }
        if let Some(p) = heartbeat.probe_timer {
            self.timers.cancel(p);
        }
        self.emit(Output::Snapshot(SnapshotDelta::Connected(false)));
        self.emit(Output::CloseSocket);
        self.fail_pending();
        self.timers.clear();
    }

    // ── Loss and backoff ──────────────────────────────────────────────────

    /// Leave Open because the connection is gone (not intentional): close
    /// the dead socket, fail every pending reply, and schedule the first
    /// reconnect attempt.
    fn lose_connection(&mut self, now: Now, reason: LostReason) {
        let ConnState::Open { heartbeat } =
            std::mem::replace(&mut self.conn, ConnState::Disconnected)
        else {
            return;
        };
        warn!(?reason, "Connection lost; reconnecting");
        if let Some(t) = heartbeat.timer {
            self.timers.cancel(t);
        }
        if let Some(p) = heartbeat.probe_timer {
            self.timers.cancel(p);
        }
        self.cancel_deferred_disconnect();
        self.emit(Output::Snapshot(SnapshotDelta::Connected(false)));
        self.emit(Output::CloseSocket);
        self.fail_pending();
        self.cancel_rejoin_timers_on_loss();
        self.enter_backoff(now, 0);
    }

    /// Wait `delay_for(attempt)` from `now` before reconnect attempt
    /// `attempt`, or give up when `max_attempts` is reached (attempts are
    /// counted like the old `attempt_reconnect` loop: `attempt >= max`
    /// gives up, so `Some(0)` never reconnects).
    fn enter_backoff(&mut self, now: Now, attempt: u32) {
        if self
            .reconnect
            .max_attempts
            .is_some_and(|max| attempt >= max)
        {
            self.give_up(attempt);
            return;
        }
        let delay = self.reconnect.delay_for(attempt as usize);
        let until = deadline(now, delay);
        let timer = self.timers.arm(until, TimerKind::Backoff);
        info!(
            attempt = attempt + 1,
            delay_ms = delay.as_millis(),
            "Scheduling reconnect"
        );
        self.conn = ConnState::Backoff {
            attempt,
            until,
            timer,
        };
    }

    /// The backoff deadline fired: open the socket for the attempt.
    pub(super) fn on_backoff_deadline(&mut self, now: Now, id: TimerId) {
        let ConnState::Backoff { attempt, timer, .. } = self.conn else {
            return;
        };
        if timer != id {
            return;
        }
        info!(attempt = attempt + 1, "Attempting reconnect");
        self.conn = ConnState::Connecting {
            kind: ConnectKind::Reconnect { attempt },
        };
        self.last_attempt_started = Some(now);
        self.emit(Output::OpenSocket);
    }

    /// Stop reconnecting.
    fn give_up(&mut self, attempts: u32) {
        warn!(attempts, "All reconnect attempts exhausted");
        self.conn = ConnState::GaveUp;
        // (`reconnect_gives_up_after_max_attempts_and_connect_rejoins`)
        self.error_channels_on_give_up();
    }
}
