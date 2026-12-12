//! Connection lifecycle: connect / disconnect, heartbeat, reconnect backoff
//! (brief §6 "Connection").
//!
//! Replaces the old client's `connected`, `reader_gen`,
//! `intentional_disconnect`, `pending_heartbeat`, the heartbeat task and the
//! `attempt_reconnect` loop with one enum and two deadlines. The channel
//! side of each event (rejoin on connect, close on disconnect, error on
//! give-up, token sync on heartbeat) lives in `channel.rs`.

use tracing::{debug, info, trace, warn};

use super::{
    deadline, Machine, Now, OpId, OpOk, Output, PhoenixMessage, SnapshotDelta, TimerId, TimerKind,
};
use crate::error::RealtimeError;
use crate::protocol;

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
    /// The armed heartbeat deadline.
    pub(crate) timer: TimerId,
    /// Ref of the last heartbeat the server has not acknowledged yet.
    pub(crate) unacked: Option<u64>,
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
        let _ = now;
        match &mut self.conn {
            ConnState::Disconnected | ConnState::GaveUp => {
                debug!("Connecting");
                self.conn = ConnState::Connecting {
                    kind: ConnectKind::Initial {
                        op,
                        waiters: Vec::new(),
                    },
                };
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
                self.timers.cancel(heartbeat.timer);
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
    pub(super) fn start_auto_connect(&mut self) {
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
                            timer,
                            unacked: None,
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
        if heartbeat.timer != id {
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
        heartbeat.timer = self
            .timers
            .arm(deadline(now, self.heartbeat_interval), TimerKind::Heartbeat);
        trace!(reference, "Heartbeat sent");
        self.send(msg);
        self.sync_managed_token();
    }

    /// A `phx_reply` on the `phoenix` topic: acknowledges the outstanding
    /// heartbeat when the ref matches exactly.
    pub(super) fn on_heartbeat_reply(&mut self, msg: &PhoenixMessage) {
        let ConnState::Open { heartbeat } = &mut self.conn else {
            return;
        };
        match heartbeat.unacked {
            Some(reference) if msg.msg_ref.as_deref() == Some(reference.to_string().as_str()) => {
                trace!(reference, "Heartbeat acknowledged");
                heartbeat.unacked = None;
            }
            _ => debug!(msg_ref = ?msg.msg_ref, "Reply on `phoenix` for no outstanding heartbeat"),
        }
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
        self.timers.cancel(heartbeat.timer);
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
        let _ = now;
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
