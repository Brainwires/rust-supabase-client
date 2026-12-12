//! Model-based property test of the channel lifecycle on top of the
//! connection one (plan, "Testing" §2): random sequences of commands
//! (Subscribe / Unsubscribe / SetAuth / UpdateChannelToken / Track /
//! Untrack, plus Connect / Disconnect), socket outcomes, server join
//! replies (ok, error, binding mismatch; for the current join and for
//! stale ones), `phx_error` / `phx_close` (current and stale), session
//! token observations, garbage frames and clock movements. After every
//! machine input:
//!
//! - `Machine::check_invariants()` holds (the harness panics otherwise):
//!   one join in flight per channel at most, only for registered Joining
//!   channels; deadlines only for live things; the transition graph;
//! - every `phx_join` / `access_token` frame carries the right token (the
//!   harness checks it);
//! - no `Send` while the connection is not Open, judged from the output
//!   stream alone;
//! - a stale reply, close or error (an older join of the topic) changes no
//!   channel state and emits nothing;
//! - a reply to the in-flight join, a `phx_error` or a `phx_close` for the
//!   current join have exactly their documented effect;
//! - statuses and `Subscribed` completions name registered channels (or
//!   ones unregistered in the same step, for `Closed`);
//! - at most one join per channel per step;
//! - every `OpId` completes exactly once (checked once a final
//!   `Disconnect` flushed the subscribes still pending).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use proptest::prelude::*;
use serde_json::json;

use super::harness::{spec, Harness};
use crate::error::RealtimeError;
use crate::machine::{
    BindingSpec, ChannelId, ConnState, JoinSpec, LostReason, OpOk, Output, SnapshotDelta,
};
use crate::protocol::tests::arb_json;
use crate::protocol::{join_reply_bindings, match_server_bindings};
use crate::types::{
    ChannelState, PhoenixMessage, PostgresChangesEvent, PostgresChangesFilter, RealtimeConfig,
    ReconnectConfig, SubscriptionStatus,
};

const fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

const TOPICS: [&str; 3] = ["realtime:a", "realtime:b", "realtime:c"];

/// Which join of a topic a server frame refers to.
#[derive(Debug, Clone, Copy)]
enum Which {
    /// The last join sent on the topic.
    Current,
    /// An earlier join of the topic (or a made-up ref when there is none).
    Stale,
}

/// The server's answer to a join.
#[derive(Debug, Clone, Copy)]
enum Reply {
    Ok,
    /// `ok` with a `postgres_changes` list that cannot match a channel with
    /// bindings (a channel without any accepts it).
    Mismatch,
    Error,
}

/// One input to the machine.
#[derive(Debug, Clone)]
enum Step {
    Connect,
    Disconnect,
    Connected,
    ConnectFailed,
    Lost(LostReason),
    AckHeartbeat,
    Garbage(PhoenixMessage),
    Advance(u64),
    LateTimeout(u64),
    Observe(Option<String>),
    Subscribe {
        topic: usize,
        with_pg: bool,
        token: Option<String>,
        timeout_ms: u64,
    },
    Unsubscribe(prop::sample::Index),
    SetAuth(Option<String>),
    UpdateToken(prop::sample::Index, String),
    Track(prop::sample::Index),
    Untrack(prop::sample::Index),
    JoinReply {
        topic: usize,
        which: Which,
        reply: Reply,
    },
    PhxError {
        topic: usize,
        which: Which,
    },
    PhxClose {
        topic: usize,
        which: Which,
        /// Without `join_ref` (applies to any join).
        bare: bool,
    },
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
        4 => (0u64..12).prop_map(|n| n.to_string()),
        1 => prop::sample::select(vec!["+1", "01", "", "abc", "18446744073709551616", "-1"])
            .prop_map(str::to_owned),
        1 => "[0-9]{1,4}",
    ])
}

fn arb_garbage() -> impl Strategy<Value = PhoenixMessage> {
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
        5 => prop::sample::select(vec!["phoenix", "realtime:a", "realtime:b", ""]).prop_map(str::to_owned),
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

fn arb_which() -> impl Strategy<Value = Which> {
    prop_oneof![3 => Just(Which::Current), 1 => Just(Which::Stale)]
}

fn arb_token() -> impl Strategy<Value = Option<String>> {
    prop::option::of("[a-z]{1,6}")
}

fn arb_step() -> impl Strategy<Value = Step> {
    let topic = 0usize..TOPICS.len();
    prop_oneof![
        3 => Just(Step::Connect),
        1 => Just(Step::Disconnect),
        3 => Just(Step::Connected),
        1 => Just(Step::ConnectFailed),
        2 => arb_lost().prop_map(Step::Lost),
        4 => Just(Step::AckHeartbeat),
        1 => arb_garbage().prop_map(Step::Garbage),
        6 => (0u64..60_000).prop_map(Step::Advance),
        1 => (0u64..120_000).prop_map(Step::LateTimeout),
        1 => arb_token().prop_map(Step::Observe),
        4 => (topic.clone(), any::<bool>(), arb_token(), 1u64..20_000).prop_map(
            |(topic, with_pg, token, timeout_ms)| Step::Subscribe { topic, with_pg, token, timeout_ms }
        ),
        2 => any::<prop::sample::Index>().prop_map(Step::Unsubscribe),
        1 => arb_token().prop_map(Step::SetAuth),
        1 => (any::<prop::sample::Index>(), "[a-z]{1,6}").prop_map(|(i, t)| Step::UpdateToken(i, t)),
        1 => any::<prop::sample::Index>().prop_map(Step::Track),
        1 => any::<prop::sample::Index>().prop_map(Step::Untrack),
        5 => (topic.clone(), arb_which(), prop_oneof![3 => Just(Reply::Ok), 1 => Just(Reply::Mismatch), 1 => Just(Reply::Error)])
            .prop_map(|(topic, which, reply)| Step::JoinReply { topic, which, reply }),
        2 => (topic.clone(), arb_which()).prop_map(|(topic, which)| Step::PhxError { topic, which }),
        1 => (topic, arb_which(), any::<bool>()).prop_map(|(topic, which, bare)| Step::PhxClose { topic, which, bare }),
    ]
}

fn arb_config() -> impl Strategy<Value = RealtimeConfig> {
    (
        1u64..60_000,
        prop::option::of(0u32..4),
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
#[derive(Default)]
struct Oracle {
    open: bool,
    last_heartbeat: Option<String>,
    /// Every channel ever registered, in order (for indexing commands).
    known: Vec<ChannelId>,
    /// Registered channels and their state, from the snapshots.
    registered: BTreeMap<ChannelId, ChannelState>,
    /// Every `phx_join` sent per topic, in order.
    joins: BTreeMap<String, Vec<PhoenixMessage>>,
    /// The step is a `system` frame: it may report `ChannelError` without
    /// a state change (routing, phase 3).
    system_frame: bool,
}

impl Oracle {
    fn pick(&self, index: prop::sample::Index) -> ChannelId {
        if self.known.is_empty() {
            ChannelId(u64::MAX)
        } else {
            *index.get(&self.known)
        }
    }

    /// The join a server frame refers to, and whether it is stale.
    fn join_of(&self, topic: &str, which: Which) -> (PhoenixMessage, bool) {
        let joins = self.joins.get(topic).map(Vec::as_slice).unwrap_or(&[]);
        match (which, joins) {
            (Which::Current, [.., last]) => (last.clone(), false),
            (Which::Stale, [older, .., _]) => (older.clone(), true),
            _ => (
                PhoenixMessage {
                    event: "phx_join".to_string(),
                    topic: topic.to_string(),
                    payload: json!({}),
                    msg_ref: Some("424242".to_string()),
                    join_ref: Some("424242".to_string()),
                },
                true,
            ),
        }
    }
}

/// Facts about the machine just before an input.
struct Before {
    conn: ConnState,
    channels: BTreeMap<ChannelId, (ChannelState, Option<u64>)>,
    pending_joins: BTreeSet<u64>,
}

fn before(h: &Harness) -> Before {
    Before {
        conn: h.machine.conn().clone(),
        channels: h
            .machine
            .channels()
            .values()
            .map(|sm| (sm.id, (sm.state, sm.join_ref)))
            .collect(),
        pending_joins: h
            .machine
            .pending()
            .iter()
            .filter(|(_, p)| matches!(p, crate::machine::Pending::Join { .. }))
            .map(|(r, _)| *r)
            .collect(),
    }
}

/// What a server frame for a channel is expected to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expect {
    /// Nothing at all: no state change, no output.
    Nothing,
    /// The channel ends Joined with a `Subscribed` status.
    Joined(ChannelId),
    /// The channel ends Errored with a `ChannelError` status.
    Errored(ChannelId),
    /// The channel ends unregistered with a `Closed` status.
    Closed(ChannelId),
    /// Unconstrained (a frame for the current join that may or may not
    /// have a waiter).
    Any,
}

/// Drain the harness log through the oracle and check the step's effects.
fn check(
    h: &mut Harness,
    oracle: &mut Oracle,
    before: &Before,
    expect: Expect,
    config: &RealtimeConfig,
) -> Result<(), TestCaseError> {
    let mut unregistered_now = BTreeSet::new();
    let mut joined_topics = BTreeSet::new();
    let mut statuses: Vec<(ChannelId, SubscriptionStatus)> = Vec::new();
    let mut outputs = 0usize;
    while let Some(output) = h.log.pop_front() {
        outputs += 1;
        match output {
            Output::Snapshot(SnapshotDelta::Connected(open)) => {
                prop_assert_ne!(
                    open,
                    oracle.open,
                    "Snapshot(Connected) without a transition"
                );
                oracle.open = open;
            }
            Output::Snapshot(SnapshotDelta::ChannelRegistered { channel, topic }) => {
                prop_assert!(
                    !oracle.registered.contains_key(&channel),
                    "registered twice"
                );
                prop_assert!(!oracle.known.contains(&channel), "channel id reused");
                prop_assert!(
                    !oracle.registered.keys().any(|id| h
                        .machine
                        .channel(*id)
                        .is_some_and(|sm| sm.topic == topic && sm.id != channel)),
                    "two channels for {}",
                    topic
                );
                oracle.known.push(channel);
                oracle.registered.insert(channel, ChannelState::Closed);
            }
            Output::Snapshot(SnapshotDelta::Channel { channel, state }) => {
                let known = oracle.registered.get_mut(&channel);
                prop_assert!(
                    known.is_some(),
                    "state snapshot for unregistered {:?}",
                    channel
                );
                *known.unwrap() = state;
            }
            Output::Snapshot(SnapshotDelta::Presence { channel, .. }) => {
                prop_assert!(
                    oracle.registered.contains_key(&channel),
                    "presence snapshot for unregistered {:?}",
                    channel
                );
            }
            Output::Snapshot(SnapshotDelta::ChannelUnregistered { channel }) => {
                prop_assert!(
                    oracle.registered.remove(&channel).is_some(),
                    "unregistered twice"
                );
                unregistered_now.insert(channel);
            }
            Output::Send(msg) => {
                prop_assert!(oracle.open, "Send while not open: {:?}", msg);
                match msg.event.as_str() {
                    "heartbeat" => oracle.last_heartbeat = msg.msg_ref.clone(),
                    "phx_join" => {
                        prop_assert!(
                            joined_topics.insert(msg.topic.clone()),
                            "two joins for {} in one step",
                            msg.topic
                        );
                        oracle.joins.entry(msg.topic.clone()).or_default().push(msg);
                    }
                    _ => {}
                }
            }
            Output::OpenSocket => prop_assert!(!oracle.open, "OpenSocket while open"),
            Output::CloseSocket => prop_assert!(!oracle.open, "CloseSocket while still open"),
            Output::Complete {
                result: Ok(OpOk::Subscribed(id)),
                ..
            } => {
                prop_assert!(
                    oracle.registered.contains_key(&id),
                    "Subscribed for unregistered {:?}",
                    id
                );
                let state = oracle.registered[&id];
                prop_assert!(
                    matches!(state, ChannelState::Joined | ChannelState::Errored),
                    "Subscribed while {:?}",
                    state
                );
            }
            Output::Complete { .. } => {}
            Output::Status {
                channel,
                status,
                error,
            } => {
                let live = oracle.registered.contains_key(&channel);
                let gone = unregistered_now.contains(&channel);
                prop_assert!(live || gone, "status for unknown {:?}", channel);
                match status {
                    SubscriptionStatus::Subscribed => {
                        prop_assert!(error.is_none());
                        prop_assert_eq!(
                            oracle.registered.get(&channel),
                            Some(&ChannelState::Joined)
                        );
                    }
                    SubscriptionStatus::TimedOut => {
                        prop_assert!(error.is_none());
                        prop_assert_eq!(
                            oracle.registered.get(&channel),
                            Some(&ChannelState::Errored)
                        );
                    }
                    SubscriptionStatus::ChannelError => {
                        prop_assert!(error.is_some());
                        prop_assert!(
                            gone || oracle.system_frame
                                || oracle.registered.get(&channel) == Some(&ChannelState::Errored),
                            "ChannelError while {:?}",
                            oracle.registered.get(&channel)
                        );
                    }
                    SubscriptionStatus::Closed => {
                        prop_assert!(error.is_none());
                        prop_assert!(
                            gone || oracle.registered.get(&channel) == Some(&ChannelState::Closed),
                            "Closed while {:?}",
                            oracle.registered.get(&channel)
                        );
                    }
                }
                statuses.push((channel, status));
            }
            Output::Dispatch {
                channel, binding, ..
            } => {
                // Routing itself is checked by `proptest_route`; here only
                // that it targets a live binding.
                let sm = h.machine.channel(channel);
                prop_assert!(sm.is_some(), "dispatch to unregistered {:?}", channel);
                prop_assert!(
                    (binding.0 as usize) < sm.unwrap().bindings.len(),
                    "dispatch to unknown binding {:?}",
                    binding
                );
            }
        }
    }
    prop_assert_eq!(
        oracle.open,
        h.machine.is_open(),
        "snapshot drifted from the state"
    );
    let actual: BTreeMap<ChannelId, ChannelState> = h
        .machine
        .channels()
        .values()
        .map(|sm| (sm.id, sm.state))
        .collect();
    prop_assert_eq!(
        &oracle.registered,
        &actual,
        "channel snapshots drifted from the state"
    );

    if let Some(at) = h.machine.poll_timeout() {
        prop_assert!(at >= h.now, "deadline {:?} in the past at {:?}", at, h.now);
    }
    if let ConnState::Backoff { attempt, until, .. } = h.machine.conn() {
        let same = matches!(&before.conn, ConnState::Backoff { attempt: a, until: u, .. } if a == attempt && u == until);
        if !same {
            prop_assert_eq!(
                *until,
                h.now + config.reconnect.delay_for(*attempt as usize)
            );
        }
    }

    match expect {
        Expect::Nothing => {
            prop_assert_eq!(outputs, 0, "a stale frame produced output");
            let after: BTreeMap<ChannelId, (ChannelState, Option<u64>)> = h
                .machine
                .channels()
                .values()
                .map(|sm| (sm.id, (sm.state, sm.join_ref)))
                .collect();
            prop_assert_eq!(&after, &before.channels, "a stale frame changed a channel");
        }
        Expect::Joined(id) => {
            prop_assert_eq!(actual.get(&id), Some(&ChannelState::Joined));
            prop_assert_eq!(statuses, vec![(id, SubscriptionStatus::Subscribed)]);
        }
        Expect::Errored(id) => {
            prop_assert_eq!(statuses, vec![(id, SubscriptionStatus::ChannelError)]);
            if !unregistered_now.contains(&id) {
                prop_assert_eq!(actual.get(&id), Some(&ChannelState::Errored));
            }
        }
        Expect::Closed(id) => {
            prop_assert!(unregistered_now.contains(&id), "phx_close kept {:?}", id);
            prop_assert_eq!(statuses, vec![(id, SubscriptionStatus::Closed)]);
        }
        Expect::Any => {}
    }
    Ok(())
}

fn run(config: RealtimeConfig, steps: Vec<Step>) -> Result<(), TestCaseError> {
    let mut h = Harness::new(&config);
    let mut oracle = Oracle::default();
    for step in steps {
        let snapshot = before(&h);
        let mut expect = Expect::Any;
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
            Step::Garbage(msg) => {
                oracle.system_frame = msg.event == "system";
                h.frame(msg);
            }
            Step::Observe(token) => h.observe_token(token.as_deref()),
            Step::Advance(by) => {
                let target = h.now + ms(by);
                let mut fired = 0;
                while let Some(at) = h.machine.poll_timeout() {
                    if at > target {
                        break;
                    }
                    let snapshot = before(&h);
                    h.now = at.max(h.now);
                    h.step(|m, now| m.handle_timeout(now));
                    check(&mut h, &mut oracle, &snapshot, Expect::Any, &config)?;
                    fired += 1;
                    prop_assert!(fired < 10_000, "deadline storm");
                }
                h.now = target;
                continue;
            }
            Step::LateTimeout(by) => h.jump_and_timeout(ms(by)),
            Step::Subscribe {
                topic,
                with_pg,
                token,
                timeout_ms,
            } => {
                let (filters, bindings) = if with_pg {
                    (
                        vec![PostgresChangesFilter::new("public", "t")
                            .event(PostgresChangesEvent::Insert)],
                        vec![BindingSpec::PostgresChanges {
                            filter_index: 0,
                            event: PostgresChangesEvent::Insert,
                        }],
                    )
                } else {
                    (vec![], vec![BindingSpec::System])
                };
                h.subscribe_with(
                    TOPICS[topic],
                    JoinSpec {
                        postgres_changes: filters,
                        access_token: token,
                        ..spec()
                    },
                    bindings,
                    ms(timeout_ms),
                );
            }
            Step::Unsubscribe(index) => {
                let id = oracle.pick(index);
                h.unsubscribe(id);
            }
            Step::SetAuth(token) => {
                h.set_auth(token.as_deref());
            }
            Step::UpdateToken(index, token) => {
                let id = oracle.pick(index);
                h.update_channel_token(id, &token);
            }
            Step::Track(index) => {
                let id = oracle.pick(index);
                h.track(id, json!({"k": 1}));
            }
            Step::Untrack(index) => {
                let id = oracle.pick(index);
                h.untrack(id);
            }
            Step::JoinReply {
                topic,
                which,
                reply,
            } => {
                let (join, stale) = oracle.join_of(TOPICS[topic], which);
                let reference = join.msg_ref.as_deref().and_then(|r| r.parse::<u64>().ok());
                let current = h.machine.channel_by_topic(TOPICS[topic]).filter(|sm| {
                    sm.state == ChannelState::Joining
                        && sm.join_ref == reference
                        && reference.is_some_and(|r| snapshot.pending_joins.contains(&r))
                });
                let response = match reply {
                    Reply::Ok => json!({}),
                    Reply::Mismatch => json!({"postgres_changes": [
                        {"id": 1, "event": "*", "schema": "public", "table": "zzz"}
                    ]}),
                    Reply::Error => json!({"reason": "nope"}),
                };
                expect = match (current, reply, stale) {
                    (_, _, true) => Expect::Nothing,
                    (None, _, false) => Expect::Nothing,
                    (Some(sm), Reply::Error, false) => Expect::Errored(sm.id),
                    (Some(sm), _, false) => {
                        let frame = PhoenixMessage {
                            event: "phx_reply".to_string(),
                            topic: join.topic.clone(),
                            payload: json!({"status": "ok", "response": response}),
                            msg_ref: None,
                            join_ref: None,
                        };
                        if match_server_bindings(
                            &sm.join.postgres_changes,
                            join_reply_bindings(&frame),
                        )
                        .is_ok()
                        {
                            Expect::Joined(sm.id)
                        } else {
                            Expect::Errored(sm.id)
                        }
                    }
                };
                if h.machine.is_open() {
                    h.reply_status(
                        &join,
                        if matches!(reply, Reply::Error) {
                            "error"
                        } else {
                            "ok"
                        },
                        response,
                    );
                } else {
                    expect = Expect::Nothing;
                    h.reply_status(&join, "ok", json!({}));
                }
            }
            Step::PhxError { topic, which } => {
                let (join, stale) = oracle.join_of(TOPICS[topic], which);
                let reference = join.join_ref.as_deref().and_then(|r| r.parse::<u64>().ok());
                let target = h
                    .machine
                    .channel_by_topic(TOPICS[topic])
                    .filter(|sm| sm.join_ref == reference && sm.state != ChannelState::Closed);
                expect = match (target, stale, h.machine.is_open()) {
                    (Some(sm), false, true) => Expect::Errored(sm.id),
                    _ => Expect::Nothing,
                };
                h.phx_error(TOPICS[topic], join.join_ref.as_deref(), "crash");
            }
            Step::PhxClose { topic, which, bare } => {
                let (join, stale) = oracle.join_of(TOPICS[topic], which);
                let reference = join.join_ref.as_deref().and_then(|r| r.parse::<u64>().ok());
                let target = h
                    .machine
                    .channel_by_topic(TOPICS[topic])
                    .filter(|sm| bare || sm.join_ref == reference);
                expect = match (target, stale && !bare, h.machine.is_open()) {
                    (Some(sm), false, true) => Expect::Closed(sm.id),
                    _ => Expect::Nothing,
                };
                h.phx_close(
                    TOPICS[topic],
                    if bare { None } else { join.join_ref.as_deref() },
                );
            }
        }
        check(&mut h, &mut oracle, &snapshot, expect, &config)?;
        oracle.system_frame = false;
    }

    // Flush: a final Disconnect completes whatever is still pending, then
    // every op completed exactly once and nothing is live.
    let snapshot = before(&h);
    h.disconnect();
    check(&mut h, &mut oracle, &snapshot, Expect::Any, &config)?;
    prop_assert_eq!(h.machine.conn(), &ConnState::Disconnected);
    prop_assert_eq!(h.machine.poll_timeout(), None);
    prop_assert!(h.machine.pending().is_empty());
    for sm in h.machine.channels().values() {
        prop_assert_eq!(sm.state, ChannelState::Closed);
        prop_assert!(sm.subscribe_op.is_none());
    }
    for (op, results) in &h.completions {
        prop_assert_eq!(results.len(), 1, "{:?} completed {:?}", op, results);
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 768,
        .. ProptestConfig::default()
    })]

    /// Random interleavings of channel commands, server frames, connection
    /// events and clock movements keep the channel invariants (see the
    /// module docs).
    #[test]
    fn channel_lifecycle_invariants(
        config in arb_config(),
        steps in prop::collection::vec(arb_step(), 1..100),
    ) {
        run(config, steps)?;
    }
}
