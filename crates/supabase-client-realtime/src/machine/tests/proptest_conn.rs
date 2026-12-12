//! Model-based property test of the connection lifecycle (plan, "Testing"
//! §2): random sequences of commands, socket outcomes, heartbeat acks,
//! garbage frames and clock movements. After every machine input:
//!
//! - `Machine::check_invariants()` holds (the harness panics otherwise);
//! - no `Send` while the connection is not Open, judged from the output
//!   stream alone (`Snapshot(Connected(..))` marks every transition);
//! - every `OpId` completes exactly once (checked once a final `Disconnect`
//!   flushed the operations still pending);
//! - a newly entered Backoff is at `now + delay_for(attempt)`, with the
//!   attempt counter following the old `attempt_reconnect` loop;
//! - an unacked heartbeat at its deadline loses the connection, an acked
//!   one sends exactly one heartbeat;
//! - no armed deadline lies in the past once everything due was fired.

use std::time::Duration;

use proptest::prelude::*;

use super::harness::Harness;
use crate::error::RealtimeError;
use crate::machine::conn::ConnectKind;
use crate::machine::{ConnState, LostReason, Output, SnapshotDelta};
use crate::protocol::tests::arb_json;
use crate::types::{PhoenixMessage, RealtimeConfig, ReconnectConfig};

const fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// One input to the machine.
#[derive(Debug, Clone)]
enum Step {
    Connect,
    Disconnect,
    Connected,
    ConnectFailed,
    Lost(LostReason),
    /// Acknowledge the last heartbeat that was sent (or ref `1` if none).
    AckHeartbeat,
    Frame(PhoenixMessage),
    /// Move the clock, firing every deadline crossed.
    Advance(u64),
    /// Jump the clock and call `handle_timeout` once (a late driver).
    LateTimeout(u64),
    Observe(Option<String>),
}

fn arb_lost() -> impl Strategy<Value = LostReason> {
    prop_oneof![
        Just(LostReason::ServerClose),
        "[a-z]{0,8}".prop_map(LostReason::Error),
        Just(LostReason::Eof),
        Just(LostReason::SendTimeout),
        Just(LostReason::HeartbeatTimeout),
    ]
}

fn arb_ref() -> impl Strategy<Value = Option<String>> {
    prop::option::of(prop_oneof![
        4 => (0u64..6).prop_map(|n| n.to_string()),
        1 => prop::sample::select(vec!["+1", "01", "", "abc", "18446744073709551616", "-1"])
            .prop_map(str::to_owned),
        1 => "[0-9]{1,4}",
    ])
}

/// Frames the server could plausibly send, plus nonsense.
fn arb_frame() -> impl Strategy<Value = PhoenixMessage> {
    let event = prop_oneof![
        5 => prop::sample::select(vec![
            "phx_reply",
            "heartbeat",
            "broadcast",
            "presence_diff",
            "presence_state",
            "postgres_changes",
            "phx_close",
            "phx_error",
            "system",
        ])
        .prop_map(str::to_owned),
        1 => "[a-z_]{0,10}",
    ];
    let topic = prop_oneof![
        5 => prop::sample::select(vec!["phoenix", "realtime:room", ""]).prop_map(str::to_owned),
        1 => "[a-z:]{0,12}",
    ];
    (event, topic, arb_json(), arb_ref(), arb_ref()).prop_map(
        |(event, topic, payload, msg_ref, join_ref)| PhoenixMessage {
            event,
            topic,
            payload,
            msg_ref,
            join_ref,
        },
    )
}

fn arb_step() -> impl Strategy<Value = Step> {
    prop_oneof![
        3 => Just(Step::Connect),
        1 => Just(Step::Disconnect),
        3 => Just(Step::Connected),
        2 => Just(Step::ConnectFailed),
        2 => arb_lost().prop_map(Step::Lost),
        4 => Just(Step::AckHeartbeat),
        2 => arb_frame().prop_map(Step::Frame),
        6 => (0u64..120_000).prop_map(Step::Advance),
        2 => (0u64..300_000).prop_map(Step::LateTimeout),
        1 => prop::option::of("[a-z]{1,6}").prop_map(Step::Observe),
    ]
}

fn arb_config() -> impl Strategy<Value = RealtimeConfig> {
    (
        1u64..60_000,
        prop::option::of(0u32..5),
        prop::collection::vec(1u64..20_000, 0..4),
        1u64..20_000,
    )
        .prop_map(|(heartbeat, max_attempts, intervals, fallback)| {
            RealtimeConfig::new("http://localhost:54321", "anon-key")
                .with_heartbeat_interval(ms(heartbeat))
                .with_reconnect(
                    ReconnectConfig::default()
                        .with_intervals(intervals.into_iter().map(ms).collect())
                        .with_fallback(ms(fallback))
                        .with_max_attempts(max_attempts),
                )
        })
}

/// What the oracle knows from the output stream.
struct Oracle {
    /// Open-ness as told by `Snapshot(Connected(..))`.
    open: bool,
    /// Ref of the last heartbeat sent.
    last_heartbeat: Option<String>,
}

/// Facts about the machine just before an input, for the checks after it.
struct Before {
    conn: ConnState,
    /// The heartbeat deadline, when Open; and whether a heartbeat was
    /// outstanding.
    heartbeat_due: Option<(Duration, bool)>,
}

fn before(h: &Harness) -> Before {
    let conn = h.machine.conn().clone();
    let heartbeat_due = match &conn {
        ConnState::Open { heartbeat } => h
            .machine
            .poll_timeout()
            .map(|at| (at, heartbeat.unacked.is_some())),
        _ => None,
    };
    Before {
        conn,
        heartbeat_due,
    }
}

/// Drain the harness log through the oracle and check the step's effects.
fn check(
    h: &mut Harness,
    oracle: &mut Oracle,
    before: &Before,
    timeout_call: bool,
    config: &RealtimeConfig,
) -> Result<(), TestCaseError> {
    let mut heartbeats_sent = 0usize;
    while let Some(output) = h.log.pop_front() {
        match output {
            Output::Snapshot(SnapshotDelta::Connected(open)) => {
                prop_assert_ne!(
                    open,
                    oracle.open,
                    "Snapshot(Connected) without a transition"
                );
                oracle.open = open;
            }
            Output::Send(msg) => {
                prop_assert!(oracle.open, "Send while not open: {:?}", msg);
                prop_assert_eq!(&msg.event, "heartbeat", "only heartbeats exist in phase 1");
                prop_assert_eq!(&msg.topic, "phoenix");
                heartbeats_sent += 1;
                oracle.last_heartbeat = msg.msg_ref.clone();
            }
            Output::OpenSocket => prop_assert!(!oracle.open, "OpenSocket while open"),
            Output::CloseSocket => prop_assert!(!oracle.open, "CloseSocket while still open"),
            Output::Complete { .. } => {}
            other @ (Output::Dispatch { .. } | Output::Status { .. } | Output::Snapshot(_)) => {
                prop_assert!(false, "channel output without channels: {:?}", other);
            }
        }
    }
    prop_assert_eq!(
        oracle.open,
        h.machine.is_open(),
        "snapshot drifted from the state"
    );

    if let Some(at) = h.machine.poll_timeout() {
        prop_assert!(at >= h.now, "deadline {:?} in the past at {:?}", at, h.now);
    }

    // Backoff entered now: exact delay from `now`, attempt counter as the
    // old reconnect loop counted it.
    if let ConnState::Backoff { attempt, until, .. } = h.machine.conn() {
        let same = matches!(
            &before.conn,
            ConnState::Backoff { attempt: a, until: u, .. } if a == attempt && u == until
        );
        if !same {
            prop_assert_eq!(
                *until,
                h.now + config.reconnect.delay_for(*attempt as usize),
                "backoff deadline"
            );
            let expected_attempt = match &before.conn {
                ConnState::Open { .. } => 0,
                ConnState::Connecting {
                    kind: ConnectKind::Reconnect { attempt },
                } => attempt + 1,
                other => {
                    prop_assert!(false, "Backoff entered from {:?}", other);
                    unreachable!()
                }
            };
            prop_assert_eq!(*attempt, expected_attempt, "attempt counter");
            prop_assert!(
                config
                    .reconnect
                    .max_attempts
                    .is_none_or(|max| *attempt < max),
                "backoff beyond max_attempts"
            );
        }
    }
    if matches!(h.machine.conn(), ConnState::GaveUp) && !matches!(before.conn, ConnState::GaveUp) {
        let attempts_made = match &before.conn {
            ConnState::Open { .. } => 0,
            ConnState::Connecting {
                kind: ConnectKind::Reconnect { attempt },
            } => attempt + 1,
            other => {
                prop_assert!(false, "GaveUp entered from {:?}", other);
                unreachable!()
            }
        };
        prop_assert_eq!(
            config.reconnect.max_attempts,
            Some(attempts_made),
            "gave up at the wrong count"
        );
    }

    // Heartbeat deadline crossed by this timeout call: an unacked heartbeat
    // loses the connection, an acked one sends exactly one heartbeat.
    if timeout_call {
        if let Some((at, unacked)) = before.heartbeat_due {
            if h.now >= at {
                if unacked {
                    prop_assert!(
                        !h.machine.is_open(),
                        "unacked heartbeat kept the connection"
                    );
                    prop_assert_eq!(heartbeats_sent, 0);
                } else {
                    prop_assert_eq!(heartbeats_sent, 1, "one heartbeat per deadline");
                    prop_assert!(h.machine.is_open());
                }
            } else {
                prop_assert_eq!(heartbeats_sent, 0, "heartbeat before its deadline");
            }
        }
    } else {
        prop_assert_eq!(heartbeats_sent, 0, "heartbeat outside a timeout call");
    }
    Ok(())
}

fn run(config: RealtimeConfig, steps: Vec<Step>) -> Result<(), TestCaseError> {
    let mut h = Harness::new(&config);
    let mut oracle = Oracle {
        open: false,
        last_heartbeat: None,
    };
    for step in steps {
        let snapshot = before(&h);
        let mut timeout_call = false;
        match step {
            Step::Connect => {
                h.connect();
            }
            Step::Disconnect => {
                h.disconnect();
            }
            Step::Connected => h.connected(),
            Step::ConnectFailed => h.connect_failed(RealtimeError::Internal("refused".to_string())),
            Step::Lost(reason) => h.drop_connection(reason),
            Step::AckHeartbeat => {
                let reference = oracle
                    .last_heartbeat
                    .clone()
                    .unwrap_or_else(|| "1".to_string());
                h.ack_heartbeat(&reference);
            }
            Step::Frame(msg) => h.frame(msg),
            Step::Observe(token) => h.observe_token(token.as_deref()),
            Step::Advance(by) => {
                // Fire each deadline as its own checked step, so the checks
                // see the `now` of every transition.
                let target = h.now + ms(by);
                let mut fired = 0;
                while let Some(at) = h.machine.poll_timeout() {
                    if at > target {
                        break;
                    }
                    let snapshot = before(&h);
                    h.now = at.max(h.now);
                    h.step(|m, now| m.handle_timeout(now));
                    check(&mut h, &mut oracle, &snapshot, true, &config)?;
                    fired += 1;
                    prop_assert!(fired < 10_000, "deadline storm");
                }
                h.now = target;
                continue;
            }
            Step::LateTimeout(by) => {
                h.jump_and_timeout(ms(by));
                timeout_call = true;
            }
        }
        check(&mut h, &mut oracle, &snapshot, timeout_call, &config)?;
    }

    // Flush: a final Disconnect completes whatever is still pending (the
    // Connect of an open in flight), then every op completed exactly once.
    let snapshot = before(&h);
    h.disconnect();
    check(&mut h, &mut oracle, &snapshot, false, &config)?;
    prop_assert_eq!(h.machine.conn(), &ConnState::Disconnected);
    prop_assert_eq!(h.machine.poll_timeout(), None);
    for (op, results) in &h.completions {
        prop_assert_eq!(results.len(), 1, "{:?} completed {:?}", op, results);
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 1024,
        .. ProptestConfig::default()
    })]

    /// Random interleavings of inputs and clock movements keep the
    /// connection invariants (see the module docs).
    #[test]
    fn connection_lifecycle_invariants(
        config in arb_config(),
        steps in prop::collection::vec(arb_step(), 1..80),
    ) {
        run(config, steps)?;
    }
}
