//! Connection lifecycle scenarios (brief §6 "Connection"), each running on
//! the virtual clock with exact timestamps and exact output sequences.

// On wasm32 these scenarios run under `wasm-bindgen-test` in Node
// (`make wasm-test-machine`); the import shadows the built-in `#[test]`.
#[cfg(target_arch = "wasm32")]
use wasm_bindgen_test::wasm_bindgen_test as test;

use std::time::Duration;

use serde_json::json;

use super::harness::{ms, secs, spec, Harness, JOIN_TIMEOUT};
use crate::error::RealtimeError;
use crate::machine::conn::{ConnectKind, Heartbeat};
use crate::machine::{ChannelId, Command, ConnState, LostReason, OpId, OpOk};
use crate::types::{BroadcastConfig, ReconnectConfig, SubscriptionStatus};

/// The default reconnect schedule: intervals then the fallback.
const DEFAULT_SCHEDULE: [Duration; 6] = [secs(1), secs(2), secs(5), secs(10), secs(10), secs(10)];

fn config_with_max_attempts(max: Option<u32>) -> crate::types::RealtimeConfig {
    Harness::default_config().with_reconnect(ReconnectConfig::default().with_max_attempts(max))
}

fn backoff_of(h: &Harness) -> (u32, Duration) {
    match h.machine.conn() {
        ConnState::Backoff { attempt, until, .. } => (*attempt, *until),
        other => panic!("expected Backoff, got {other:?}"),
    }
}

fn unacked_of(h: &Harness) -> Option<u64> {
    match h.machine.conn() {
        ConnState::Open {
            heartbeat: Heartbeat { unacked, .. },
        } => *unacked,
        other => panic!("expected Open, got {other:?}"),
    }
}

/// Lose the open connection by a missed heartbeat ack: `heartbeat_interval`
/// later a heartbeat goes out, another interval later it is still unacked.
/// Returns the time of the loss.
fn lose_by_missed_ack(h: &mut Harness) -> Duration {
    let interval = secs(25);
    h.advance(interval);
    h.expect_heartbeat();
    h.expect_nothing();
    h.advance(interval);
    h.expect_snapshot_connected(false);
    h.expect_close_socket();
    h.expect_nothing();
    h.now
}

// ── Connect ───────────────────────────────────────────────────────────────────

#[test]
fn connect_opens_socket_and_completes_on_connected() {
    let mut h = Harness::with_defaults();
    assert_eq!(h.machine.conn(), &ConnState::Disconnected);
    assert_eq!(h.machine.poll_timeout(), None);

    let op = h.connect();
    h.expect_open_socket();
    h.expect_nothing();
    assert_eq!(
        h.machine.conn(),
        &ConnState::Connecting {
            kind: ConnectKind::Initial {
                op,
                waiters: Vec::new()
            }
        }
    );
    assert_eq!(
        h.machine.poll_timeout(),
        None,
        "nothing to time while opening"
    );
    assert_eq!(h.completions_of(op), 0);

    h.connected();
    h.expect_snapshot_connected(true);
    assert_eq!(h.expect_complete_ok(op), OpOk::Unit);
    h.expect_nothing();
    assert!(h.machine.is_open());
    assert_eq!(unacked_of(&h), None);
    assert_eq!(h.machine.conn_gen(), 1);
    assert_eq!(h.machine.poll_timeout(), Some(secs(25)), "first heartbeat");
    h.assert_all_ops_completed_once();
}

#[test]
fn connect_failed_completes_with_the_error_and_does_not_retry() {
    let mut h = Harness::with_defaults();
    let op = h.connect();
    h.expect_open_socket();
    h.connect_failed(RealtimeError::Internal("refused".to_string()));
    match h.expect_complete_err(op) {
        RealtimeError::Internal(reason) => assert_eq!(reason, "refused"),
        other => panic!("{other:?}"),
    }
    h.expect_nothing();
    assert_eq!(h.machine.conn(), &ConnState::Disconnected);
    assert_eq!(h.machine.poll_timeout(), None);
    assert_eq!(h.machine.conn_gen(), 0);

    // No reconnect ever.
    h.advance(secs(3600));
    h.expect_nothing();

    // A later Connect starts over.
    let op2 = h.connect();
    h.expect_open_socket();
    h.connected();
    h.expect_snapshot_connected(true);
    h.expect_complete_ok(op2);
    h.expect_nothing();
    h.assert_all_ops_completed_once();
}

#[test]
fn double_connect_waits_for_an_initial_connect_and_is_a_no_op_otherwise() {
    let mut h = Harness::with_defaults();

    // While a caller's Connect is in flight (0.6.0): no second
    // OpenSocket; the second Connect waits and completes after the first
    // when the socket opens.
    let first = h.connect();
    h.expect_open_socket();
    let second = h.connect();
    h.expect_nothing();
    assert_eq!(h.completions_of(first), 0);
    assert_eq!(h.completions_of(second), 0);
    h.connected();
    h.expect_snapshot_connected(true);
    h.expect_complete_ok(first);
    h.expect_complete_ok(second);
    h.expect_nothing();

    // While Open.
    let third = h.connect();
    h.expect_complete_ok(third);
    h.expect_nothing();
    assert_eq!(h.machine.conn_gen(), 1);

    // While in Backoff (reconnecting on its own).
    lose_by_missed_ack(&mut h);
    let (attempt, until) = backoff_of(&h);
    let fourth = h.connect();
    h.expect_complete_ok(fourth);
    h.expect_nothing();
    assert_eq!(backoff_of(&h), (attempt, until), "backoff untouched");

    // While Connecting for a reconnect.
    h.advance_to(until);
    h.expect_open_socket();
    let fifth = h.connect();
    h.expect_complete_ok(fifth);
    h.expect_nothing();
    assert_eq!(
        h.machine.conn(),
        &ConnState::Connecting {
            kind: ConnectKind::Reconnect { attempt: 0 }
        }
    );
    h.assert_all_ops_completed_once();
}

// ── Heartbeat ─────────────────────────────────────────────────────────────────

/// New (0.6.0): `Connect`s that waited for a caller's initial connect get
/// its outcome too, each exactly once and after the caller's op: a copy of
/// the connect error when it fails, `ConnectionClosed` when a `Disconnect`
/// abandons it.
#[test]
fn connects_waiting_for_an_initial_connect_share_its_failure() {
    let mut h = Harness::with_defaults();
    let first = h.connect();
    h.expect_open_socket();
    let second = h.connect();
    let third = h.connect();
    h.expect_nothing();
    h.connect_failed(RealtimeError::Internal("connection refused".to_string()));
    for op in [first, second, third] {
        match h.expect_complete_err(op) {
            RealtimeError::Internal(msg) => assert_eq!(msg, "connection refused"),
            other => panic!("expected the connect error for {op:?}, got {other:?}"),
        }
    }
    h.expect_nothing();
    assert_eq!(h.machine.conn(), &ConnState::Disconnected);
    assert_eq!(h.machine.poll_timeout(), None, "no retry");
    h.assert_all_ops_completed_once();

    // Disconnect abandons the initial connect: every waiter fails with
    // ConnectionClosed, then the Disconnect completes.
    let first = h.connect();
    h.expect_open_socket();
    let second = h.connect();
    h.expect_nothing();
    let off = h.disconnect();
    h.expect_close_socket();
    for op in [first, second] {
        assert!(matches!(
            h.expect_complete_err(op),
            RealtimeError::ConnectionClosed
        ));
    }
    h.expect_complete_ok(off);
    h.expect_nothing();
    h.assert_all_ops_completed_once();
}

#[test]
fn heartbeat_cadence_is_exact_and_refs_are_monotonic() {
    let mut h = Harness::with_defaults();
    h.connect_ok();
    for n in 1..=6u64 {
        assert_eq!(h.machine.poll_timeout(), Some(secs(25 * n)));
        h.advance(secs(25));
        assert_eq!(h.now, secs(25 * n));
        let reference = h.expect_heartbeat();
        h.expect_nothing();
        assert_eq!(reference, n.to_string());
        assert_eq!(unacked_of(&h), Some(n));
        assert_eq!(
            h.machine.poll_timeout(),
            Some(secs(25 * (n + 1))),
            "re-armed one interval after the send"
        );
        h.ack_heartbeat(&reference);
        h.expect_nothing();
        assert_eq!(unacked_of(&h), None);
    }
    h.assert_all_ops_completed_once();
}

#[test]
fn heartbeat_ack_requires_the_exact_ref_on_the_phoenix_topic() {
    let mut h = Harness::with_defaults();
    h.connect_ok();
    h.advance(secs(25));
    let reference = h.expect_heartbeat();
    assert_eq!(reference, "1");

    // Not an ack: wrong ref, lenient spellings of the right ref, the right
    // ref on another topic, no ref, unknown events, non-reply frames.
    h.ack_heartbeat("2");
    h.ack_heartbeat("+1");
    h.ack_heartbeat("01");
    h.ack_heartbeat("");
    h.server_reply_ok("realtime:room", "1", json!({}));
    h.server_frame("phx_reply", "phoenix", json!({"status": "ok"}), None, None);
    h.server_frame("heartbeat", "phoenix", json!({}), Some("1"), None);
    h.server_frame("nonsense", "phoenix", json!(null), Some("1"), Some("1"));
    h.server_frame(
        "broadcast",
        "realtime:room",
        json!({"event": "x"}),
        None,
        None,
    );
    h.expect_nothing();
    assert_eq!(unacked_of(&h), Some(1));

    // The ack.
    h.ack_heartbeat(&reference);
    h.expect_nothing();
    assert_eq!(unacked_of(&h), None);

    // An ack with nothing outstanding is ignored.
    h.ack_heartbeat(&reference);
    h.expect_nothing();
    assert_eq!(unacked_of(&h), None);

    // The connection stays up across the next deadline.
    h.advance(secs(25));
    assert_eq!(h.expect_heartbeat(), "2");
    h.expect_nothing();
    assert!(h.machine.is_open());
    h.assert_all_ops_completed_once();
}

#[test]
fn missed_heartbeat_ack_reconnects_with_the_exact_backoff_schedule() {
    let mut h = Harness::with_defaults();
    h.connect_ok();
    let lost_at = lose_by_missed_ack(&mut h);
    assert_eq!(lost_at, secs(50));
    assert!(!h.machine.is_open());

    let mut t = lost_at;
    for (attempt, delay) in DEFAULT_SCHEDULE.iter().enumerate() {
        let attempt = attempt as u32;
        t += *delay;
        assert_eq!(backoff_of(&h), (attempt, t), "attempt {attempt}");
        assert_eq!(h.machine.poll_timeout(), Some(t));

        // Nothing happens before the deadline.
        h.advance_to(t - ms(1));
        h.expect_nothing();

        h.advance_to(t);
        h.expect_open_socket();
        h.expect_nothing();
        assert_eq!(
            h.machine.conn(),
            &ConnState::Connecting {
                kind: ConnectKind::Reconnect { attempt }
            }
        );
        assert_eq!(h.machine.poll_timeout(), None);
        h.connect_refused();
    }
    // 1 + 2 + 5 + 10 + 10 + 10 seconds after the loss.
    assert_eq!(t, secs(88));
    // The 7th attempt uses the fallback again.
    assert_eq!(backoff_of(&h), (6, secs(98)));

    // The next attempt succeeds: Open again, heartbeat re-armed from the
    // (re)connect, no caller to complete, attempt counter reset.
    h.advance_to(secs(98));
    h.expect_open_socket();
    h.connected();
    h.expect_snapshot_connected(true);
    h.expect_nothing();
    assert!(h.machine.is_open());
    assert_eq!(h.machine.conn_gen(), 2);
    assert_eq!(h.machine.poll_timeout(), Some(secs(98 + 25)));

    // Heartbeat refs continue where they left off (never reset).
    h.advance(secs(25));
    assert_eq!(h.expect_heartbeat(), "2");
    h.advance(secs(25));
    h.expect_snapshot_connected(false);
    h.expect_close_socket();
    h.expect_nothing();
    assert_eq!(backoff_of(&h), (0, secs(148 + 1)), "attempt counter reset");
    h.assert_all_ops_completed_once();
}

#[test]
fn every_lost_reason_reconnects_and_stray_reports_are_ignored() {
    for reason in [
        LostReason::ServerClose,
        LostReason::Error("boom".to_string()),
        LostReason::Eof,
        LostReason::SendTimeout,
        LostReason::HeartbeatTimeout,
    ] {
        let mut h = Harness::with_defaults();
        h.connect_ok();
        h.advance(secs(10));
        h.drop_connection(reason.clone());
        h.expect_snapshot_connected(false);
        h.expect_close_socket();
        h.expect_nothing();
        assert_eq!(backoff_of(&h), (0, secs(11)), "{reason:?}");

        // Lost while in Backoff: ignored.
        h.drop_connection(reason.clone());
        h.expect_nothing();
        assert_eq!(backoff_of(&h), (0, secs(11)));

        // Lost while Connecting: ignored.
        h.advance_to(secs(11));
        h.expect_open_socket();
        h.drop_connection(reason.clone());
        h.expect_nothing();
        assert!(matches!(h.machine.conn(), ConnState::Connecting { .. }));

        // Lost while Disconnected: ignored.
        let op = h.disconnect();
        h.expect_close_socket();
        h.expect_complete_ok(op);
        h.drop_connection(reason);
        h.expect_nothing();
        assert_eq!(h.machine.conn(), &ConnState::Disconnected);
        h.assert_all_ops_completed_once();
    }
}

// ── max_attempts ──────────────────────────────────────────────────────────────

#[test]
fn reconnect_gives_up_after_max_attempts_and_connect_starts_over() {
    let mut h = Harness::new(&config_with_max_attempts(Some(3)));
    h.connect_ok();
    let lost_at = lose_by_missed_ack(&mut h);

    let mut t = lost_at;
    for (attempt, delay) in DEFAULT_SCHEDULE[..3].iter().enumerate() {
        t += *delay;
        assert_eq!(backoff_of(&h), (attempt as u32, t));
        h.advance_to(t);
        h.expect_open_socket();
        h.connect_refused();
    }
    // Three failed attempts: gave up, nothing scheduled, nothing emitted
    // (no channel is registered).
    h.expect_nothing();
    assert_eq!(h.machine.conn(), &ConnState::GaveUp);
    assert_eq!(h.machine.poll_timeout(), None);
    h.advance(secs(3600));
    h.expect_nothing();

    // A caller's Connect starts over, with a full set of attempts.
    let op = h.connect();
    h.expect_open_socket();
    h.connected();
    h.expect_snapshot_connected(true);
    h.expect_complete_ok(op);
    h.expect_nothing();
    assert_eq!(h.machine.conn_gen(), 2);
    let lost_again = lose_by_missed_ack(&mut h);
    assert_eq!(backoff_of(&h), (0, lost_again + secs(1)));
    h.assert_all_ops_completed_once();
}

#[test]
fn zero_max_attempts_gives_up_without_an_attempt() {
    let mut h = Harness::new(&config_with_max_attempts(Some(0)));
    h.connect_ok();
    h.drop_connection(LostReason::Eof);
    h.expect_snapshot_connected(false);
    h.expect_close_socket();
    h.expect_nothing();
    assert_eq!(h.machine.conn(), &ConnState::GaveUp);
    assert_eq!(h.machine.poll_timeout(), None);

    // Disconnect from GaveUp is a plain Ok.
    let op = h.disconnect();
    h.expect_complete_ok(op);
    h.expect_nothing();
    assert_eq!(h.machine.conn(), &ConnState::Disconnected);
    h.assert_all_ops_completed_once();
}

#[test]
fn custom_backoff_schedule_is_followed_from_each_failure() {
    // The schedule of `reconnect_follows_backoff_schedule_then_gives_up`.
    let config = Harness::default_config().with_reconnect(
        ReconnectConfig::default()
            .with_intervals(vec![ms(100), ms(300)])
            .with_fallback(ms(600))
            .with_max_attempts(Some(3)),
    );
    let mut h = Harness::new(&config);
    h.connect_ok();
    h.advance(secs(5));
    h.drop_connection(LostReason::ServerClose);
    h.expect_snapshot_connected(false);
    h.expect_close_socket();

    let mut t = secs(5);
    for (attempt, delay) in [ms(100), ms(300), ms(600)].into_iter().enumerate() {
        t += delay;
        assert_eq!(backoff_of(&h), (attempt as u32, t));
        h.advance_to(t);
        h.expect_open_socket();
        // The driver takes a while to fail: the next backoff counts from
        // the failure, not from the attempt's start.
        h.advance(ms(50));
        t += ms(50);
        h.connect_refused();
    }
    h.expect_nothing();
    assert_eq!(h.machine.conn(), &ConnState::GaveUp);
    h.assert_all_ops_completed_once();
}

// ── Disconnect ────────────────────────────────────────────────────────────────

#[test]
fn disconnect_from_open_closes_cancels_and_never_reconnects() {
    let mut h = Harness::with_defaults();
    h.connect_ok();
    h.advance(secs(25));
    let reference = h.expect_heartbeat();
    assert_eq!(unacked_of(&h), Some(1));

    let op = h.disconnect();
    h.expect_snapshot_connected(false);
    h.expect_close_socket();
    h.expect_complete_ok(op);
    h.expect_nothing();
    assert_eq!(h.machine.conn(), &ConnState::Disconnected);
    assert_eq!(h.machine.poll_timeout(), None, "every deadline cancelled");
    assert!(h.machine.timers().is_empty());

    // Nothing that follows revives it: late frames and acks are dropped,
    // a lost report is ignored, the clock changes nothing.
    h.ack_heartbeat(&reference);
    h.server_frame("broadcast", "realtime:room", json!({}), None, None);
    h.drop_connection(LostReason::ServerClose);
    h.advance(secs(3600));
    h.expect_nothing();
    assert_eq!(h.machine.conn(), &ConnState::Disconnected);

    // A `connected` for a socket the driver failed to abandon is closed,
    // not adopted.
    h.connected();
    h.expect_close_socket();
    h.expect_nothing();
    assert_eq!(h.machine.conn(), &ConnState::Disconnected);
    h.assert_all_ops_completed_once();
}

#[test]
fn disconnect_while_connecting_fails_the_connect_op() {
    let mut h = Harness::with_defaults();
    let connect = h.connect();
    h.expect_open_socket();
    let disconnect = h.disconnect();
    h.expect_close_socket();
    assert!(matches!(
        h.expect_complete_err(connect),
        RealtimeError::ConnectionClosed
    ));
    h.expect_complete_ok(disconnect);
    h.expect_nothing();
    assert_eq!(h.machine.conn(), &ConnState::Disconnected);

    // The abandoned open completing anyway is not adopted.
    h.connected();
    h.expect_close_socket();
    h.expect_nothing();
    // And its failure is ignored.
    h.connect_refused();
    h.expect_nothing();
    assert_eq!(h.machine.conn(), &ConnState::Disconnected);
    assert_eq!(h.machine.conn_gen(), 0);
    h.assert_all_ops_completed_once();
}

#[test]
fn disconnect_during_backoff_cancels_the_reconnect() {
    let mut h = Harness::with_defaults();
    h.connect_ok();
    lose_by_missed_ack(&mut h);
    assert_eq!(h.machine.poll_timeout(), Some(secs(51)));

    let op = h.disconnect();
    // No socket exists in Backoff, so nothing to close.
    h.expect_complete_ok(op);
    h.expect_nothing();
    assert_eq!(h.machine.conn(), &ConnState::Disconnected);
    assert_eq!(h.machine.poll_timeout(), None);
    h.advance(secs(3600));
    h.expect_nothing();
    h.assert_all_ops_completed_once();
}

#[test]
fn disconnect_while_reconnecting_abandons_the_attempt() {
    let mut h = Harness::with_defaults();
    h.connect_ok();
    lose_by_missed_ack(&mut h);
    h.advance(secs(1));
    h.expect_open_socket();

    let op = h.disconnect();
    h.expect_close_socket();
    h.expect_complete_ok(op);
    h.expect_nothing();
    assert_eq!(h.machine.conn(), &ConnState::Disconnected);
    h.connect_refused();
    h.expect_nothing();
    h.assert_all_ops_completed_once();
}

#[test]
fn disconnect_is_idempotent_and_works_from_idle() {
    let mut h = Harness::with_defaults();
    let a = h.disconnect();
    h.expect_complete_ok(a);
    h.expect_nothing();
    let b = h.disconnect();
    h.expect_complete_ok(b);
    h.expect_nothing();
    assert_eq!(h.machine.conn(), &ConnState::Disconnected);

    // Connect still works afterwards (`disconnect_sends_close_frame_and_reconnect_rejoins`
    // disconnects before the first connect).
    h.connect_ok();
    h.assert_all_ops_completed_once();
}

// ── Late timeouts ─────────────────────────────────────────────────────────────

#[test]
fn late_heartbeat_timeout_sends_once_and_rearms_from_now() {
    let mut h = Harness::with_defaults();
    h.connect_ok();

    // The driver wakes 15 s after the deadline: one heartbeat, re-armed
    // one interval after the late call, not after the missed deadline.
    h.jump_and_timeout(secs(40));
    assert_eq!(h.expect_heartbeat(), "1");
    h.expect_nothing();
    assert_eq!(h.machine.poll_timeout(), Some(secs(65)));
    h.ack_heartbeat("1");

    // A call before any deadline does nothing.
    h.jump_and_timeout(secs(10));
    h.expect_nothing();
    assert_eq!(h.machine.poll_timeout(), Some(secs(65)));

    // Very late with the heartbeat unacked: exactly one loss, backoff
    // counted from the late call.
    h.advance_to(secs(65));
    assert_eq!(h.expect_heartbeat(), "2");
    h.jump_and_timeout(secs(1000));
    h.expect_snapshot_connected(false);
    h.expect_close_socket();
    h.expect_nothing();
    assert_eq!(backoff_of(&h), (0, secs(1065 + 1)));

    // Late backoff: the attempt starts at the late call, and a failure
    // schedules the next attempt from that call.
    h.jump_and_timeout(secs(30));
    h.expect_open_socket();
    h.expect_nothing();
    h.connect_refused();
    assert_eq!(backoff_of(&h), (1, secs(1095 + 2)));

    // A late call with nothing armed is harmless.
    let op = h.disconnect();
    h.expect_complete_ok(op);
    h.jump_and_timeout(secs(3600));
    h.expect_nothing();
    h.assert_all_ops_completed_once();
}

#[test]
fn stale_timer_ids_do_not_fire_after_a_state_change() {
    // The heartbeat timer armed by the first connection must not act on
    // the second connection, whatever happens to deadlines in between.
    let mut h = Harness::with_defaults();
    h.connect_ok();
    h.advance(secs(10));
    h.drop_connection(LostReason::Eof);
    h.expect_snapshot_connected(false);
    h.expect_close_socket();
    assert_eq!(h.machine.timers().len(), 1, "only the backoff is armed");
    h.advance(secs(1));
    h.expect_open_socket();
    h.connected();
    h.expect_snapshot_connected(true);
    assert_eq!(h.machine.poll_timeout(), Some(secs(11 + 25)));
    h.advance(secs(25));
    assert_eq!(
        h.expect_heartbeat(),
        "1",
        "first heartbeat of the new connection"
    );
    h.expect_nothing();
    h.assert_all_ops_completed_once();
}

// ── Frames while not open ─────────────────────────────────────────────────────

#[test]
fn frames_while_not_open_are_dropped() {
    let mut h = Harness::with_defaults();
    h.ack_heartbeat("1");
    h.server_frame("broadcast", "realtime:room", json!({}), None, None);
    h.expect_nothing();

    h.connect();
    h.expect_open_socket();
    h.ack_heartbeat("1");
    h.expect_nothing();
    h.connected();
    h.expect_snapshot_connected(true);
    h.log.clear();

    h.drop_connection(LostReason::Eof);
    h.expect_snapshot_connected(false);
    h.expect_close_socket();
    h.ack_heartbeat("1");
    h.server_frame(
        "phx_reply",
        "realtime:room",
        json!({"status": "ok"}),
        Some("1"),
        None,
    );
    h.expect_nothing();
    assert!(matches!(h.machine.conn(), ConnState::Backoff { .. }));
}

// ── Pending replies ───────────────────────────────────────────────────────────

/// A pending ack (an acknowledged broadcast on a joined channel) fails
/// with `ConnectionClosed` when the connection is lost or closed, and its
/// deadline goes with it.
#[test]
fn pending_replies_fail_on_lost_and_on_disconnect() {
    /// Join `realtime:room` with `broadcast.ack` on.
    fn ack_channel(h: &mut Harness) -> ChannelId {
        let mut join = spec();
        join.broadcast = BroadcastConfig {
            ack: true,
            self_send: false,
        };
        let op = h.subscribe_with("realtime:room", join, vec![], JOIN_TIMEOUT);
        let frame = h.expect_join("realtime:room");
        let id = h.channel_id("realtime:room").expect("registered");
        h.reply_ok(&frame, json!({}));
        h.expect_status(id, SubscriptionStatus::Subscribed);
        assert_eq!(h.expect_subscribed(op), id);
        h.expect_nothing();
        id
    }
    /// Send an acknowledged broadcast; returns its op and ref.
    fn broadcast(h: &mut Harness, channel: ChannelId) -> (OpId, String) {
        let op = h.command(|op| Command::Broadcast {
            op,
            channel,
            event: "e".to_string(),
            payload: json!({}),
        });
        let frame = h.expect_sent("broadcast", "realtime:room");
        h.expect_nothing();
        (op, frame.msg_ref.expect("broadcast ref"))
    }

    // Lost connection: every pending ack completes, in ref order.
    let mut h = Harness::with_defaults();
    h.connect_ok();
    let room = ack_channel(&mut h);
    let (a, _) = broadcast(&mut h, room);
    let (b, _) = broadcast(&mut h, room);
    assert_eq!(h.machine.pending().len(), 2);
    h.drop_connection(LostReason::Eof);
    h.expect_snapshot_connected(false);
    h.expect_close_socket();
    assert!(matches!(
        h.expect_complete_err(a),
        RealtimeError::ConnectionClosed
    ));
    assert!(matches!(
        h.expect_complete_err(b),
        RealtimeError::ConnectionClosed
    ));
    h.expect_nothing();
    assert!(h.machine.pending().is_empty());
    assert_eq!(h.machine.timers().len(), 1, "only the backoff remains");
    h.assert_all_ops_completed_once();

    // Disconnect: same, after the channel is closed and before the
    // disconnect itself completes.
    let mut h = Harness::with_defaults();
    h.connect_ok();
    let room = ack_channel(&mut h);
    let (a, _) = broadcast(&mut h, room);
    let op = h.disconnect();
    h.expect_snapshot_connected(false);
    h.expect_close_socket();
    h.expect_status(room, SubscriptionStatus::Closed);
    assert!(matches!(
        h.expect_complete_err(a),
        RealtimeError::ConnectionClosed
    ));
    h.expect_complete_ok(op);
    h.expect_nothing();
    assert!(h.machine.pending().is_empty());
    assert!(h.machine.timers().is_empty());
    h.assert_all_ops_completed_once();

    // A reply with the exact ref consumes the entry (and its timer); a
    // lenient spelling or another ref does not.
    let mut h = Harness::with_defaults();
    h.connect_ok();
    let room = ack_channel(&mut h);
    let (a, reference) = broadcast(&mut h, room);
    let n: u64 = reference.parse().unwrap();
    h.server_reply_ok("realtime:room", &format!("0{n}"), json!({}));
    h.server_reply_ok("realtime:room", &format!("+{n}"), json!({}));
    h.server_reply_ok("realtime:room", &(n + 1).to_string(), json!({}));
    h.server_reply_ok("realtime:room", "", json!({}));
    h.expect_nothing();
    assert_eq!(h.machine.pending().len(), 1);
    h.server_reply_ok("realtime:room", &reference, json!({}));
    assert_eq!(h.expect_complete_ok(a), OpOk::Unit);
    h.expect_nothing();
    assert!(h.machine.pending().is_empty());
    assert_eq!(h.machine.timers().len(), 1, "only the heartbeat remains");
    h.assert_all_ops_completed_once();
}

// ── Session token ─────────────────────────────────────────────────────────────

#[test]
fn session_token_observation_is_stored_silently() {
    let mut h = Harness::with_defaults();
    assert_eq!(h.machine.managed_token(), None, "no session followed");

    // Works in every connection state and never produces an output.
    h.observe_token(Some("jwt-1"));
    h.expect_nothing();
    assert_eq!(h.machine.managed_token(), Some("jwt-1"));

    h.connect_ok();
    h.observe_token(Some("jwt-2"));
    h.expect_nothing();
    assert_eq!(h.machine.managed_token(), Some("jwt-2"));

    // Signed out: the slot exists but is empty, so the API key applies.
    h.observe_token(None);
    h.expect_nothing();
    assert_eq!(h.machine.managed_token(), Some("anon-key"));

    h.observe_token(Some("jwt-3"));
    assert_eq!(h.machine.managed_token(), Some("jwt-3"));

    // Unchanged observations are idempotent.
    h.observe_token(Some("jwt-3"));
    h.expect_nothing();
    assert_eq!(h.machine.managed_token(), Some("jwt-3"));

    let op = h.disconnect();
    h.log.clear();
    assert_eq!(h.completions_of(op), 1);
    assert_eq!(
        h.machine.managed_token(),
        Some("jwt-3"),
        "survives disconnect"
    );
    h.assert_all_ops_completed_once();
}

// ── Operation accounting ──────────────────────────────────────────────────────

#[test]
fn every_op_completes_exactly_once_across_a_mixed_sequence() {
    let mut h = Harness::with_defaults();
    let d0 = h.disconnect();
    let c1 = h.connect();
    let c2 = h.connect();
    h.connected();
    let c3 = h.connect();
    let d1 = h.disconnect();
    let c4 = h.connect();
    h.connect_refused();
    let c5 = h.connect();
    let d2 = h.disconnect();
    let d3 = h.disconnect();
    h.connected(); // stray
    h.connect_refused(); // stray
    let c6 = h.connect();
    h.connected();
    // Outputs so far are accounted for by `completions`; the helper below
    // asserts on the log from here on.
    h.log.clear();
    lose_by_missed_ack(&mut h);
    let c7 = h.connect();
    let d4 = h.disconnect();

    h.assert_all_ops_completed_once();
    for op in [d0, c1, c2, c3, d1, d2, d3, c6, c7, d4] {
        assert_eq!(h.completions[&op], vec!["Ok(Unit)".to_string()], "{op:?}");
    }
    // The open refused by the driver.
    assert_eq!(
        h.completions[&c4],
        vec!["Err(Internal(\"connection refused\"))".to_string()]
    );
    // The open abandoned by `Disconnect`.
    assert_eq!(
        h.completions[&c5],
        vec!["Err(ConnectionClosed)".to_string()]
    );
    assert_eq!(h.machine.conn(), &ConnState::Disconnected);
    assert_eq!(h.machine.poll_timeout(), None);
}

/// Every command is implemented: a `Broadcast` for a channel the machine
/// does not know completes once with the HTTP fallback marker and touches
/// nothing else.
#[test]
fn broadcast_on_an_unknown_channel_completes_once_with_use_http() {
    let mut h = Harness::with_defaults();
    h.connect_ok();
    let op = h.command(|op| Command::Broadcast {
        op,
        channel: ChannelId(1),
        event: "e".to_string(),
        payload: json!({}),
    });
    assert_eq!(h.expect_complete_ok(op), OpOk::UseHttp);
    h.expect_nothing();
    assert!(h.machine.is_open(), "the connection is untouched");
    assert!(h.machine.pending().is_empty());
    h.assert_all_ops_completed_once();
}

#[test]
fn command_op_accessor_names_every_variant() {
    let op = OpId(9);
    assert_eq!(Command::Connect { op }.op(), op);
    assert_eq!(Command::Disconnect { op }.op(), op);
    assert_eq!(Command::SetAuth { op, token: None }.op(), op);
}
