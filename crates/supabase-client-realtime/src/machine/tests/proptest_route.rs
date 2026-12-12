//! Model-based property test of routing (brief §6 "Routing" and
//! "Broadcast send"): random sequences of channel commands (Subscribe with
//! and without `broadcast.ack`, Unsubscribe, Broadcast), join replies
//! (with and without server ids, errors; current and stale), ack replies
//! (ok / error, exact and lenient refs, for live and finished broadcasts),
//! server-pushed broadcast / postgres_changes / presence_state /
//! presence_diff / system frames (well-formed and malformed, for the
//! current join, an older one, a lenient spelling or no `join_ref`),
//! `phx_error` / `phx_close` for an older join or a lenient spelling,
//! garbage, connection events and clock movements. After every machine
//! input:
//!
//! - `Machine::check_invariants()` holds (the harness panics otherwise),
//!   including "every pending ack holds its `AckTimeout` timer and every
//!   `AckTimeout` timer its pending ack";
//! - nothing is sent while the connection is not Open;
//! - every `Dispatch` targets a registered channel and an existing binding
//!   of the event's kind, and only a server frame dispatches;
//! - parity rule for `join_ref` (old client, realtime-js `isMember`): a
//!   lifecycle frame (`phx_error` / `phx_close`) for an older join or a
//!   lenient spelling produces no output and changes nothing; a data frame
//!   (broadcast / postgres_changes / presence / system) is routed by topic
//!   alone, whatever its `join_ref`. A data frame for an unknown topic or
//!   received while not Open produces no output and changes nothing;
//! - a routed broadcast / postgres_changes / system frame dispatches to
//!   exactly the bindings an independent model of the old rules selects,
//!   in binding order, with the exact payload; a system error reports
//!   `ChannelError` first and changes no state;
//! - presence: a state applies the buffered diffs and syncs once; a diff
//!   before the current join's state is buffered silently; a live diff
//!   dispatches one join / leave per key and syncs once; malformed diffs
//!   are dropped;
//! - `Broadcast` sends the exact frame on a Joined channel while Open and
//!   completes at once without ack; otherwise it completes `UseHttp` and
//!   sends nothing;
//! - an acknowledged broadcast completes exactly once: `Ok` / `ServerError`
//!   only from its own exact reply, `AckTimeout(timeout)` only at its
//!   deadline, `ConnectionClosed` only when the connection goes away;
//! - every `OpId` completes exactly once (after a final `Disconnect`).

use std::collections::BTreeMap;
use std::time::Duration;

use proptest::prelude::*;
use serde_json::{json, Value};

use super::harness::{spec, Harness};
use crate::error::RealtimeError;
use crate::machine::{
    BindingSpec, ChannelId, Command, ConnState, DispatchEvent, JoinSpec, LostReason, OpId, OpOk,
    Output, SnapshotDelta,
};
use crate::protocol::tests::arb_json;
use crate::types::{
    BroadcastConfig, ChannelState, PhoenixMessage, PostgresChangesEvent, PostgresChangesFilter,
    PresenceState, RealtimeConfig, ReconnectConfig, SubscriptionStatus,
};

const fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

const TOPICS: [&str; 2] = ["realtime:a", "realtime:b"];

/// Every channel gets the same bindings, one of each kind.
fn bindings() -> Vec<BindingSpec> {
    vec![
        BindingSpec::Broadcast {
            event: "e".to_string(),
        },
        BindingSpec::Broadcast {
            event: "*".to_string(),
        },
        BindingSpec::Broadcast {
            event: "E2".to_string(),
        },
        BindingSpec::PostgresChanges {
            filter_index: 0,
            event: PostgresChangesEvent::Insert,
        },
        BindingSpec::PostgresChanges {
            filter_index: 1,
            event: PostgresChangesEvent::All,
        },
        BindingSpec::PresenceSync,
        BindingSpec::PresenceJoin,
        BindingSpec::PresenceLeave,
        BindingSpec::System,
    ]
}
const B_PG_INSERT: u32 = 3;
const B_PG_ALL: u32 = 4;
const B_SYNC: u32 = 5;
const B_JOIN: u32 = 6;
const B_LEAVE: u32 = 7;
const B_SYSTEM: u32 = 8;

fn join_spec(ack: bool) -> JoinSpec {
    JoinSpec {
        broadcast: BroadcastConfig {
            ack,
            self_send: false,
        },
        postgres_changes: vec![
            PostgresChangesFilter::new("public", "a").event(PostgresChangesEvent::Insert),
            PostgresChangesFilter::new("public", "b").event(PostgresChangesEvent::All),
        ],
        ..spec()
    }
}

/// Which join a server frame names.
#[derive(Debug, Clone, Copy)]
enum Jr {
    /// The channel's current join.
    Current,
    /// An older join of the topic (or a made-up ref).
    Stale,
    /// No `join_ref`: belongs to the current join.
    Absent,
    /// The current ref spelled with a leading `0` or `+`.
    Lenient(bool),
}

/// The server's answer to a join.
#[derive(Debug, Clone, Copy)]
enum JoinAnswer {
    /// `ok` with server ids `10 + k` and `20 + k`.
    WithIds(u64),
    /// `ok` without a `postgres_changes` list (no ids: event type routes).
    NoIds,
    Error,
}

#[derive(Debug, Clone)]
enum Pg {
    Change {
        ids: Option<Value>,
        change_type: String,
        wrapped: bool,
    },
    /// Does not decode (no `schema`).
    Malformed,
}

#[derive(Debug, Clone)]
enum Step {
    Connect,
    Disconnect,
    Connected,
    Lost(LostReason),
    AckHeartbeat,
    Advance(u64),
    LateTimeout(u64),
    Subscribe {
        topic: usize,
        ack: bool,
        timeout_ms: u64,
    },
    Unsubscribe(prop::sample::Index),
    JoinReply {
        topic: usize,
        stale: bool,
        answer: JoinAnswer,
    },
    Broadcast {
        channel: prop::sample::Index,
        event: String,
    },
    AckReply {
        broadcast: prop::sample::Index,
        ok: bool,
        lenient: bool,
    },
    ServerBroadcast {
        topic: usize,
        jr: Jr,
        event: Option<String>,
        payload: Option<Value>,
    },
    ServerPg {
        topic: usize,
        jr: Jr,
        pg: Pg,
    },
    PresenceState {
        topic: usize,
        jr: Jr,
        payload: Value,
    },
    PresenceDiff {
        topic: usize,
        jr: Jr,
        payload: Value,
    },
    System {
        topic: usize,
        jr: Jr,
        error: bool,
        message: Option<String>,
    },
    /// A `phx_error` (or `phx_close`) for an older join or a lenient
    /// spelling of the current one: ignored.
    StaleLifecycle {
        topic: usize,
        lenient: bool,
        close: bool,
    },
    Garbage(PhoenixMessage),
}

fn arb_jr() -> impl Strategy<Value = Jr> {
    prop_oneof![
        4 => Just(Jr::Current),
        2 => Just(Jr::Stale),
        2 => Just(Jr::Absent),
        1 => any::<bool>().prop_map(Jr::Lenient),
    ]
}

fn arb_metas() -> impl Strategy<Value = Value> {
    prop::sample::subsequence(vec!["r1", "r2", "r3"], 0..=3).prop_map(|refs| {
        json!({"metas": refs.into_iter().map(|r| json!({"phx_ref": r, "v": 1})).collect::<Vec<_>>()})
    })
}

fn arb_presence_map() -> impl Strategy<Value = Value> {
    prop::collection::btree_map(
        prop::sample::select(vec!["k1", "k2", "k3"]),
        arb_metas(),
        0..3,
    )
    .prop_map(|m| Value::Object(m.into_iter().map(|(k, v)| (k.to_string(), v)).collect()))
}

fn arb_state_payload() -> impl Strategy<Value = Value> {
    prop_oneof![
        6 => arb_presence_map(),
        1 => Just(json!(7)),
        1 => Just(json!([1, 2])),
        1 => Just(json!({"k1": {"nometas": true}, "k2": 3})),
    ]
}

fn arb_diff_payload() -> impl Strategy<Value = Value> {
    prop_oneof![
        6 => (arb_presence_map(), arb_presence_map())
            .prop_map(|(joins, leaves)| json!({"joins": joins, "leaves": leaves})),
        1 => Just(json!({"joins": {}})),
        1 => Just(json!("x")),
        1 => Just(json!({"joins": 1, "leaves": {}})),
    ]
}

fn arb_pg() -> impl Strategy<Value = Pg> {
    let ids = prop_oneof![
        2 => Just(None),
        5 => prop::collection::vec(prop::sample::select(vec![10u64, 11, 12, 20, 21, 22, 99]), 0..3)
            .prop_map(|v| Some(json!(v))),
        1 => Just(Some(json!("x"))),
        1 => Just(Some(json!(["10"]))),
    ];
    let change_type = prop::sample::select(vec!["INSERT", "UPDATE", "DELETE", "TRUNCATE"]);
    prop_oneof![
        8 => (ids, change_type, any::<bool>()).prop_map(|(ids, t, wrapped)| Pg::Change {
            ids,
            change_type: t.to_string(),
            wrapped,
        }),
        1 => Just(Pg::Malformed),
    ]
}

fn arb_garbage() -> impl Strategy<Value = PhoenixMessage> {
    let event = prop::sample::select(vec![
        "broadcast",
        "presence_diff",
        "presence_state",
        "postgres_changes",
        "system",
        "phx_reply",
    ]);
    let topic = prop::sample::select(vec!["realtime:a", "realtime:b", "realtime:z", "phoenix"]);
    let jr = prop::option::of(prop::sample::select(vec!["1", "2", "3", "x", "01"]));
    (event, topic, arb_json(), jr).prop_map(|(event, topic, payload, join_ref)| PhoenixMessage {
        event: event.to_string(),
        topic: topic.to_string(),
        payload,
        msg_ref: None,
        join_ref: join_ref.map(str::to_owned),
    })
}

fn arb_lost() -> impl Strategy<Value = LostReason> {
    prop_oneof![
        Just(LostReason::ServerClose),
        Just(LostReason::Eof),
        Just(LostReason::SendTimeout),
    ]
}

fn arb_step() -> impl Strategy<Value = Step> {
    let topic = 0usize..TOPICS.len();
    prop_oneof![
        2 => Just(Step::Connect),
        1 => Just(Step::Disconnect),
        2 => Just(Step::Connected),
        1 => arb_lost().prop_map(Step::Lost),
        3 => Just(Step::AckHeartbeat),
        4 => (0u64..6_000).prop_map(Step::Advance),
        1 => (0u64..12_000).prop_map(Step::LateTimeout),
        3 => (topic.clone(), any::<bool>(), 1u64..5_000)
            .prop_map(|(topic, ack, timeout_ms)| Step::Subscribe { topic, ack, timeout_ms }),
        1 => any::<prop::sample::Index>().prop_map(Step::Unsubscribe),
        5 => (
            topic.clone(),
            prop::bool::weighted(0.2),
            prop_oneof![
                3 => (0u64..3).prop_map(JoinAnswer::WithIds),
                2 => Just(JoinAnswer::NoIds),
                1 => Just(JoinAnswer::Error),
            ],
        )
            .prop_map(|(topic, stale, answer)| Step::JoinReply { topic, stale, answer }),
        4 => (any::<prop::sample::Index>(), prop::sample::select(vec!["e", "E", "e2", "x"]))
            .prop_map(|(channel, event)| Step::Broadcast { channel, event: event.to_string() }),
        3 => (any::<prop::sample::Index>(), any::<bool>(), prop::bool::weighted(0.2))
            .prop_map(|(broadcast, ok, lenient)| Step::AckReply { broadcast, ok, lenient }),
        4 => (
            topic.clone(),
            arb_jr(),
            prop::option::of(prop::sample::select(vec!["e", "E", "e2", "E2", "x", ""]).prop_map(str::to_owned)),
            prop::option::of(prop_oneof![Just(json!({"n": 1})), Just(Value::Null), Just(json!([1]))]),
        )
            .prop_map(|(topic, jr, event, payload)| Step::ServerBroadcast { topic, jr, event, payload }),
        4 => (topic.clone(), arb_jr(), arb_pg()).prop_map(|(topic, jr, pg)| Step::ServerPg { topic, jr, pg }),
        3 => (topic.clone(), arb_jr(), arb_state_payload())
            .prop_map(|(topic, jr, payload)| Step::PresenceState { topic, jr, payload }),
        4 => (topic.clone(), arb_jr(), arb_diff_payload())
            .prop_map(|(topic, jr, payload)| Step::PresenceDiff { topic, jr, payload }),
        2 => (topic, arb_jr(), any::<bool>(), prop::option::of("[a-z]{1,5}"))
            .prop_map(|(topic, jr, error, message)| Step::System { topic, jr, error, message }),
        2 => (0usize..TOPICS.len(), any::<bool>(), any::<bool>())
            .prop_map(|(topic, lenient, close)| Step::StaleLifecycle { topic, lenient, close }),
        1 => arb_garbage().prop_map(Step::Garbage),
    ]
}

fn arb_config() -> impl Strategy<Value = RealtimeConfig> {
    (
        1_000u64..30_000,
        prop::collection::vec(1u64..3_000, 0..3),
        1u64..3_000,
    )
        .prop_map(|(heartbeat, intervals, fallback)| {
            RealtimeConfig::new("http://localhost:54321", "anon-key")
                .with_heartbeat_interval(ms(heartbeat))
                .with_reconnect(
                    ReconnectConfig::default()
                        .with_intervals(intervals.into_iter().map(ms).collect())
                        .with_fallback(ms(fallback)),
                )
        })
}

/// An acknowledged broadcast the oracle saw go out.
#[derive(Debug, Clone)]
struct AckSent {
    op: OpId,
    timeout: Duration,
    deadline: Duration,
    done: bool,
}

#[derive(Default)]
struct Oracle {
    open: bool,
    last_heartbeat: Option<String>,
    known: Vec<ChannelId>,
    registered: BTreeMap<ChannelId, ChannelState>,
    joins: BTreeMap<String, Vec<PhoenixMessage>>,
    /// Acknowledged broadcasts, by wire ref.
    acks: BTreeMap<String, AckSent>,
    /// Every broadcast frame sent (ack or not), for `AckReply` to pick.
    broadcasts: Vec<PhoenixMessage>,
}

/// What kind of input a step is, for the checks shared by every step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Input {
    /// A server frame: the only input that may dispatch.
    Frame,
    /// A deadline firing (`handle_timeout`).
    Timeout,
    /// The connection went away (lost or disconnect).
    Loss,
    /// Anything else.
    Other,
}

/// Facts about one channel before a step.
#[derive(Debug, Clone, PartialEq)]
struct ChanFacts {
    state: ChannelState,
    join_ref: Option<u64>,
    presence: Vec<(String, Vec<String>)>,
    presence_join_ref: Option<u64>,
    pending_diffs: usize,
    pg_id_map: BTreeMap<u64, usize>,
}

fn state_refs(state: &PresenceState) -> Vec<(String, Vec<String>)> {
    let mut v: Vec<_> = state
        .iter()
        .map(|(k, metas)| {
            let mut r: Vec<String> = metas.iter().filter_map(|m| m.phx_ref.clone()).collect();
            r.sort();
            (k.clone(), r)
        })
        .collect();
    v.sort();
    v
}

fn facts(h: &Harness) -> BTreeMap<ChannelId, ChanFacts> {
    h.machine
        .channels()
        .values()
        .map(|sm| {
            (
                sm.id,
                ChanFacts {
                    state: sm.state,
                    join_ref: sm.join_ref,
                    presence: state_refs(&sm.presence),
                    presence_join_ref: sm.presence_join_ref,
                    pending_diffs: sm.pending_diffs.len(),
                    pg_id_map: sm.pg_id_map.clone(),
                },
            )
        })
        .collect()
}

/// Whether binding `spec` may receive `event` at all.
fn kind_matches(spec: &BindingSpec, event: &DispatchEvent) -> bool {
    matches!(
        (spec, event),
        (BindingSpec::Broadcast { .. }, DispatchEvent::Broadcast(_))
            | (
                BindingSpec::PostgresChanges { .. },
                DispatchEvent::PostgresChange(_)
            )
            | (BindingSpec::PresenceSync, DispatchEvent::PresenceSync(_))
            | (BindingSpec::PresenceJoin, DispatchEvent::PresenceJoin(..))
            | (BindingSpec::PresenceLeave, DispatchEvent::PresenceLeave(..))
            | (BindingSpec::System, DispatchEvent::System(_))
    )
}

/// Drain the log through the oracle, run the checks every step shares, and
/// return the outputs for the step-specific checks.
fn drain(h: &mut Harness, oracle: &mut Oracle, input: Input) -> Result<Vec<Output>, TestCaseError> {
    let outputs: Vec<Output> = h.log.drain(..).collect();
    for output in &outputs {
        match output {
            Output::Snapshot(SnapshotDelta::Connected(open)) => {
                prop_assert_ne!(
                    *open,
                    oracle.open,
                    "Snapshot(Connected) without a transition"
                );
                oracle.open = *open;
            }
            Output::Snapshot(SnapshotDelta::ChannelRegistered { channel, .. }) => {
                prop_assert!(!oracle.known.contains(channel), "channel id reused");
                oracle.known.push(*channel);
                oracle.registered.insert(*channel, ChannelState::Closed);
            }
            Output::Snapshot(SnapshotDelta::Channel { channel, state }) => {
                let known = oracle.registered.get_mut(channel);
                prop_assert!(known.is_some(), "state of unregistered {:?}", channel);
                *known.unwrap() = *state;
            }
            Output::Snapshot(SnapshotDelta::ChannelUnregistered { channel }) => {
                prop_assert!(oracle.registered.remove(channel).is_some());
            }
            Output::Snapshot(SnapshotDelta::Presence { channel, .. }) => {
                prop_assert_eq!(input, Input::Frame, "presence snapshot outside a frame");
                prop_assert!(oracle.registered.contains_key(channel));
            }
            Output::Send(msg) => {
                prop_assert!(oracle.open, "Send while not open: {:?}", msg);
                match msg.event.as_str() {
                    "heartbeat" => oracle.last_heartbeat = msg.msg_ref.clone(),
                    "phx_join" => oracle
                        .joins
                        .entry(msg.topic.clone())
                        .or_default()
                        .push(msg.clone()),
                    "broadcast" => oracle.broadcasts.push(msg.clone()),
                    _ => {}
                }
            }
            Output::Dispatch {
                channel,
                binding,
                event,
            } => {
                prop_assert_eq!(input, Input::Frame, "dispatch outside a frame: {:?}", event);
                let sm = h.machine.channel(*channel);
                prop_assert!(sm.is_some(), "dispatch to unregistered {:?}", channel);
                let spec = sm.unwrap().bindings.get(binding.0 as usize);
                prop_assert!(spec.is_some(), "dispatch to unknown {:?}", binding);
                prop_assert!(
                    kind_matches(spec.unwrap(), event),
                    "{:?} dispatched to {:?}",
                    event,
                    spec
                );
            }
            Output::Complete { op, result } => {
                let ack = oracle.acks.values_mut().find(|a| a.op == *op);
                if let Some(ack) = ack {
                    prop_assert!(!ack.done, "ack {:?} completed twice", op);
                    ack.done = true;
                    match result {
                        Ok(OpOk::Unit) | Err(RealtimeError::ServerError(_)) => {
                            prop_assert_eq!(input, Input::Frame, "ack result outside a reply");
                        }
                        Err(RealtimeError::AckTimeout(d)) => {
                            prop_assert_eq!(input, Input::Timeout);
                            prop_assert_eq!(*d, ack.timeout);
                            prop_assert!(h.now >= ack.deadline, "ack timed out early");
                        }
                        Err(RealtimeError::ConnectionClosed) => {
                            prop_assert!(
                                matches!(input, Input::Loss | Input::Timeout),
                                "ConnectionClosed on {:?}",
                                input
                            );
                        }
                        other => prop_assert!(false, "ack {:?} completed {:?}", op, other),
                    }
                }
            }
            Output::OpenSocket | Output::CloseSocket | Output::Status { .. } => {}
        }
    }
    prop_assert_eq!(oracle.open, h.machine.is_open());
    Ok(outputs)
}

/// The join_ref spelling for `jr` on `topic`, given the channel there.
fn join_ref_for(h: &Harness, oracle: &Oracle, topic: &str, jr: Jr) -> Option<String> {
    let current = h
        .machine
        .channel_by_topic(topic)
        .and_then(|sm| sm.join_ref)
        .map(|r| r.to_string());
    match jr {
        Jr::Absent => None,
        Jr::Current => Some(current.unwrap_or_else(|| "424242".to_string())),
        Jr::Lenient(zero) => Some(format!(
            "{}{}",
            if zero { "0" } else { "+" },
            current.unwrap_or_else(|| "1".to_string())
        )),
        Jr::Stale => {
            let joins = oracle.joins.get(topic).map(Vec::as_slice).unwrap_or(&[]);
            match (joins, current) {
                ([older, .., _], Some(current)) if older.join_ref.as_ref() != Some(&current) => {
                    older.join_ref.clone()
                }
                _ => Some("424242".to_string()),
            }
        }
    }
}

/// The channel a data frame reaches: the one registered under the topic
/// while the connection is Open. Its `join_ref` plays no part (old-client
/// and realtime-js parity; see the plan's follow-up 5).
fn routed(h: &Harness, topic: &str, _join_ref: Option<&str>) -> Option<ChannelId> {
    if !h.machine.is_open() {
        return None;
    }
    h.machine.channel_by_topic(topic).map(|sm| sm.id)
}

/// The dispatches among `outputs`, as `(channel, binding, event)`.
fn dispatches(outputs: &[Output]) -> Vec<(ChannelId, u32, &DispatchEvent)> {
    outputs
        .iter()
        .filter_map(|o| match o {
            Output::Dispatch {
                channel,
                binding,
                event,
            } => Some((*channel, binding.0, event)),
            _ => None,
        })
        .collect()
}

/// A frame that must change nothing and emit nothing.
fn assert_silent(
    outputs: &[Output],
    before: &BTreeMap<ChannelId, ChanFacts>,
    after: &BTreeMap<ChannelId, ChanFacts>,
    what: &str,
) -> Result<(), TestCaseError> {
    prop_assert!(outputs.is_empty(), "{} produced {:?}", what, outputs);
    prop_assert_eq!(before, after, "{} changed a channel", what);
    Ok(())
}

fn run(config: RealtimeConfig, steps: Vec<Step>) -> Result<(), TestCaseError> {
    let mut h = Harness::new(&config);
    let mut oracle = Oracle::default();
    for step in steps {
        let before = facts(&h);
        match step {
            Step::Connect => {
                h.connect();
                drain(&mut h, &mut oracle, Input::Other)?;
            }
            Step::Disconnect => {
                h.disconnect();
                drain(&mut h, &mut oracle, Input::Loss)?;
                prop_assert!(h.machine.pending().is_empty());
            }
            Step::Connected => {
                h.connected();
                drain(&mut h, &mut oracle, Input::Other)?;
            }
            Step::Lost(reason) => {
                h.drop_connection(reason);
                drain(&mut h, &mut oracle, Input::Loss)?;
                prop_assert!(h.machine.pending().is_empty());
            }
            Step::AckHeartbeat => {
                let reference = oracle
                    .last_heartbeat
                    .clone()
                    .unwrap_or_else(|| "1".to_string());
                h.ack_heartbeat(&reference);
                let out = drain(&mut h, &mut oracle, Input::Frame)?;
                prop_assert!(out.is_empty());
            }
            Step::Advance(by) => {
                let target = h.now + ms(by);
                let mut fired = 0;
                while let Some(at) = h.machine.poll_timeout() {
                    if at > target {
                        break;
                    }
                    h.now = at.max(h.now);
                    h.step(|m, now| m.handle_timeout(now));
                    drain(&mut h, &mut oracle, Input::Timeout)?;
                    fired += 1;
                    prop_assert!(fired < 10_000, "deadline storm");
                }
                h.now = target;
            }
            Step::LateTimeout(by) => {
                h.jump_and_timeout(ms(by));
                drain(&mut h, &mut oracle, Input::Timeout)?;
            }
            Step::Subscribe {
                topic,
                ack,
                timeout_ms,
            } => {
                h.subscribe_with(TOPICS[topic], join_spec(ack), bindings(), ms(timeout_ms));
                drain(&mut h, &mut oracle, Input::Other)?;
            }
            Step::Unsubscribe(index) => {
                let id = if oracle.known.is_empty() {
                    ChannelId(u64::MAX)
                } else {
                    *index.get(&oracle.known)
                };
                h.unsubscribe(id);
                drain(&mut h, &mut oracle, Input::Other)?;
            }
            Step::JoinReply {
                topic,
                stale,
                answer,
            } => {
                let joins = oracle.joins.get(TOPICS[topic]).cloned().unwrap_or_default();
                let join = match (stale, joins.as_slice()) {
                    (false, [.., last]) => last.clone(),
                    (true, [older, .., _]) => older.clone(),
                    _ => continue,
                };
                let response = match answer {
                    JoinAnswer::WithIds(k) => json!({"postgres_changes": [
                        {"id": 10 + k, "event": "INSERT", "schema": "public", "table": "a"},
                        {"id": 20 + k, "event": "*", "schema": "public", "table": "b"},
                    ]}),
                    JoinAnswer::NoIds => json!({}),
                    JoinAnswer::Error => json!({"reason": "nope"}),
                };
                let status = if matches!(answer, JoinAnswer::Error) {
                    "error"
                } else {
                    "ok"
                };
                h.reply_status(&join, status, response);
                let out = drain(&mut h, &mut oracle, Input::Frame)?;
                prop_assert!(dispatches(&out).is_empty(), "a join reply dispatched");
            }
            Step::Broadcast { channel, event } => {
                let id = if oracle.known.is_empty() {
                    ChannelId(u64::MAX)
                } else {
                    *channel.get(&oracle.known)
                };
                let target = h
                    .machine
                    .channel(id)
                    .filter(|sm| h.machine.is_open() && sm.state == ChannelState::Joined)
                    .map(|sm| {
                        (
                            sm.topic.clone(),
                            sm.join_ref,
                            sm.join.broadcast.ack,
                            sm.timeout,
                        )
                    });
                let pending_before = h.machine.pending().len();
                let payload = json!({"n": oracle.broadcasts.len()});
                let op = h.command(|op| Command::Broadcast {
                    op,
                    channel: id,
                    event: event.clone(),
                    payload: payload.clone(),
                });
                let out = drain(&mut h, &mut oracle, Input::Other)?;
                match target {
                    None => {
                        prop_assert_eq!(out.len(), 1, "{:?}", out);
                        prop_assert!(
                            matches!(
                                &out[0],
                                Output::Complete { op: o, result: Ok(OpOk::UseHttp) } if *o == op
                            ),
                            "unexpected outputs"
                        );
                    }
                    Some((topic, join_ref, ack, timeout)) => {
                        let Some(Output::Send(frame)) = out.first() else {
                            return Err(TestCaseError::fail(format!("no broadcast sent: {out:?}")));
                        };
                        prop_assert_eq!(&frame.event, "broadcast");
                        prop_assert_eq!(&frame.topic, &topic);
                        prop_assert_eq!(frame.join_ref.clone(), join_ref.map(|r| r.to_string()));
                        prop_assert_eq!(
                            &frame.payload,
                            &json!({"event": event, "payload": payload, "type": "broadcast"})
                        );
                        let reference = frame.msg_ref.clone().expect("broadcast ref");
                        if ack {
                            prop_assert_eq!(out.len(), 1, "{:?}", out);
                            prop_assert_eq!(h.machine.pending().len(), pending_before + 1);
                            oracle.acks.insert(
                                reference,
                                AckSent {
                                    op,
                                    timeout,
                                    deadline: h.now + timeout,
                                    done: false,
                                },
                            );
                        } else {
                            prop_assert_eq!(out.len(), 2, "{:?}", out);
                            prop_assert!(
                                matches!(
                                    &out[1],
                                    Output::Complete { op: o, result: Ok(OpOk::Unit) } if *o == op
                                ),
                                "unexpected outputs"
                            );
                        }
                    }
                }
            }
            Step::AckReply {
                broadcast,
                ok,
                lenient,
            } => {
                if oracle.broadcasts.is_empty() {
                    continue;
                }
                let frame = broadcast.get(&oracle.broadcasts).clone();
                let reference = frame.msg_ref.clone().expect("broadcast ref");
                let waiting = h.machine.is_open()
                    && !lenient
                    && reference
                        .parse::<u64>()
                        .is_ok_and(|r| h.machine.pending().contains_key(&r));
                let mut reply = frame.clone();
                if lenient {
                    reply.msg_ref = Some(format!("0{reference}"));
                }
                if ok {
                    h.reply_ok(&reply, json!({}));
                } else {
                    h.reply_error(&reply, json!({"reason": "rate limited"}));
                }
                let out = drain(&mut h, &mut oracle, Input::Frame)?;
                if waiting {
                    let ack = &oracle.acks[&reference];
                    prop_assert!(ack.done, "the exact reply did not complete the ack");
                    prop_assert_eq!(out.len(), 1, "{:?}", out);
                    let Some(Output::Complete { op, result }) = out.first() else {
                        return Err(TestCaseError::fail(format!("{out:?}")));
                    };
                    prop_assert_eq!(*op, ack.op);
                    if ok {
                        prop_assert!(matches!(result, Ok(OpOk::Unit)), "{:?}", result);
                    } else {
                        prop_assert!(
                            matches!(result, Err(RealtimeError::ServerError(r)) if r == "rate limited"),
                            "{:?}",
                            result
                        );
                    }
                } else {
                    prop_assert!(out.is_empty(), "a reply nothing waits for: {:?}", out);
                }
            }
            Step::ServerBroadcast {
                topic,
                jr,
                event,
                payload,
            } => {
                let join_ref = join_ref_for(&h, &oracle, TOPICS[topic], jr);
                let mut body = serde_json::Map::new();
                body.insert("type".to_string(), json!("broadcast"));
                if let Some(event) = &event {
                    body.insert("event".to_string(), json!(event));
                }
                if let Some(payload) = &payload {
                    body.insert("payload".to_string(), payload.clone());
                }
                let target = routed(&h, TOPICS[topic], join_ref.as_deref());
                h.server_frame(
                    "broadcast",
                    TOPICS[topic],
                    Value::Object(body),
                    None,
                    join_ref.as_deref(),
                );
                let out = drain(&mut h, &mut oracle, Input::Frame)?;
                let after = facts(&h);
                match target {
                    None => assert_silent(&out, &before, &after, "unroutable broadcast")?,
                    Some(id) => {
                        let event = event.unwrap_or_default();
                        let inner = payload.unwrap_or_else(|| json!({}));
                        let expected: Vec<u32> = bindings()
                            .iter()
                            .enumerate()
                            .filter_map(|(i, b)| match b {
                                BindingSpec::Broadcast { event: bound }
                                    if bound == "*"
                                        || bound.to_lowercase() == event.to_lowercase() =>
                                {
                                    Some(i as u32)
                                }
                                _ => None,
                            })
                            .collect();
                        prop_assert_eq!(out.len(), expected.len(), "{:?}", out);
                        let got = dispatches(&out);
                        prop_assert_eq!(
                            got.iter().map(|(c, b, _)| (*c, *b)).collect::<Vec<_>>(),
                            expected.iter().map(|b| (id, *b)).collect::<Vec<_>>()
                        );
                        for (_, _, e) in got {
                            prop_assert!(matches!(e, DispatchEvent::Broadcast(p) if *p == inner));
                        }
                        prop_assert_eq!(&before, &after);
                    }
                }
            }
            Step::ServerPg { topic, jr, pg } => {
                let join_ref = join_ref_for(&h, &oracle, TOPICS[topic], jr);
                let (payload, ids, change_type) = match &pg {
                    Pg::Change {
                        ids,
                        change_type,
                        wrapped,
                    } => {
                        let data = json!({"schema": "public", "table": "a", "type": change_type, "record": {"x": 1}});
                        let mut payload = if *wrapped {
                            json!({"data": data})
                        } else {
                            data
                        };
                        if let Some(ids) = ids {
                            payload["ids"] = ids.clone();
                        }
                        (payload, ids.clone(), Some(change_type.clone()))
                    }
                    Pg::Malformed => (
                        json!({"data": {"table": "a", "type": "INSERT"}}),
                        None,
                        None,
                    ),
                };
                let target = routed(&h, TOPICS[topic], join_ref.as_deref());
                h.server_frame(
                    "postgres_changes",
                    TOPICS[topic],
                    payload,
                    None,
                    join_ref.as_deref(),
                );
                let out = drain(&mut h, &mut oracle, Input::Frame)?;
                let after = facts(&h);
                match (target, change_type) {
                    (Some(id), Some(change_type)) => {
                        let map = &before[&id].pg_id_map;
                        let matched: Option<Vec<usize>> = if map.is_empty() {
                            None
                        } else {
                            Some(match ids.as_ref().and_then(Value::as_array) {
                                Some(ids) => ids
                                    .iter()
                                    .filter_map(Value::as_u64)
                                    .filter_map(|i| map.get(&i).copied())
                                    .collect(),
                                None => vec![],
                            })
                        };
                        let fires = |filter: usize, insert_only: bool| {
                            matched.as_ref().is_none_or(|m| m.contains(&filter))
                                && (!insert_only || change_type == "INSERT")
                        };
                        let mut expected = vec![];
                        if fires(0, true) {
                            expected.push((id, B_PG_INSERT));
                        }
                        if fires(1, false) {
                            expected.push((id, B_PG_ALL));
                        }
                        prop_assert_eq!(out.len(), expected.len(), "{:?}", out);
                        let got = dispatches(&out);
                        prop_assert_eq!(
                            got.iter().map(|(c, b, _)| (*c, *b)).collect::<Vec<_>>(),
                            expected
                        );
                        for (_, _, e) in got {
                            prop_assert!(
                                matches!(
                                    e,
                                    DispatchEvent::PostgresChange(p)
                                        if p.change_type == change_type && p.record == Some(json!({"x": 1}))
                                ),
                                "unexpected outputs"
                            );
                        }
                        prop_assert_eq!(&before, &after);
                    }
                    _ => assert_silent(&out, &before, &after, "unroutable or malformed change")?,
                }
            }
            Step::PresenceState { topic, jr, payload } => {
                let join_ref = join_ref_for(&h, &oracle, TOPICS[topic], jr);
                let target = routed(&h, TOPICS[topic], join_ref.as_deref());
                h.server_frame(
                    "presence_state",
                    TOPICS[topic],
                    payload,
                    None,
                    join_ref.as_deref(),
                );
                let out = drain(&mut h, &mut oracle, Input::Frame)?;
                let after = facts(&h);
                let Some(id) = target else {
                    assert_silent(&out, &before, &after, "unroutable presence_state")?;
                    continue;
                };
                let now = &after[&id];
                prop_assert_eq!(now.pending_diffs, 0, "buffered diffs left after the state");
                prop_assert_eq!(now.presence_join_ref, now.join_ref);
                prop_assert!(
                    matches!(out.first(), Some(Output::Snapshot(SnapshotDelta::Presence { channel, state }))
                        if *channel == id && state_refs(state) == now.presence),
                    "{:?}",
                    out
                );
                check_presence_dispatches(&out[1..], id, &now.presence, None)?;
            }
            Step::PresenceDiff { topic, jr, payload } => {
                let join_ref = join_ref_for(&h, &oracle, TOPICS[topic], jr);
                let target = routed(&h, TOPICS[topic], join_ref.as_deref());
                let decoded =
                    serde_json::from_value::<crate::types::PresenceDiff>(payload.clone()).ok();
                h.server_frame(
                    "presence_diff",
                    TOPICS[topic],
                    payload,
                    None,
                    join_ref.as_deref(),
                );
                let out = drain(&mut h, &mut oracle, Input::Frame)?;
                let after = facts(&h);
                let (Some(id), Some(diff)) = (target, decoded) else {
                    assert_silent(&out, &before, &after, "unroutable or malformed diff")?;
                    continue;
                };
                let was = &before[&id];
                let now = &after[&id];
                if was.presence_join_ref.is_none() || was.presence_join_ref != was.join_ref {
                    prop_assert!(out.is_empty(), "a buffered diff produced {:?}", out);
                    prop_assert_eq!(now.pending_diffs, was.pending_diffs + 1);
                    prop_assert_eq!(
                        &now.presence,
                        &was.presence,
                        "a buffered diff changed the state"
                    );
                } else {
                    prop_assert_eq!(now.pending_diffs, 0);
                    prop_assert!(
                        matches!(out.first(), Some(Output::Snapshot(SnapshotDelta::Presence { channel, state }))
                            if *channel == id && state_refs(state) == now.presence),
                        "{:?}",
                        out
                    );
                    check_presence_dispatches(
                        &out[1..],
                        id,
                        &now.presence,
                        Some((diff.joins.len(), diff.leaves.len())),
                    )?;
                }
            }
            Step::System {
                topic,
                jr,
                error,
                message,
            } => {
                let join_ref = join_ref_for(&h, &oracle, TOPICS[topic], jr);
                let mut payload =
                    json!({"status": if error { "error" } else { "ok" }, "extension": "x"});
                if let Some(message) = &message {
                    payload["message"] = json!(message);
                }
                let target = routed(&h, TOPICS[topic], join_ref.as_deref());
                h.server_frame(
                    "system",
                    TOPICS[topic],
                    payload.clone(),
                    None,
                    join_ref.as_deref(),
                );
                let out = drain(&mut h, &mut oracle, Input::Frame)?;
                let after = facts(&h);
                let Some(id) = target else {
                    assert_silent(&out, &before, &after, "unroutable system frame")?;
                    continue;
                };
                let mut rest = out.as_slice();
                if error {
                    let expected = message.clone().unwrap_or_else(|| payload.to_string());
                    prop_assert!(
                        matches!(rest.first(), Some(Output::Status {
                            channel,
                            status: SubscriptionStatus::ChannelError,
                            error: Some(RealtimeError::ServerError(m)),
                        }) if *channel == id && *m == expected),
                        "{:?}",
                        out
                    );
                    rest = &rest[1..];
                }
                prop_assert_eq!(rest.len(), 1, "{:?}", out);
                prop_assert!(
                    matches!(
                        &rest[0],
                        Output::Dispatch { channel, binding, event: DispatchEvent::System(p) }
                            if *channel == id && binding.0 == B_SYSTEM && *p == payload
                    ),
                    "unexpected outputs"
                );
                prop_assert_eq!(&before, &after, "a system frame changed a channel");
            }
            Step::StaleLifecycle {
                topic,
                lenient,
                close,
            } => {
                let jr = if lenient {
                    Jr::Lenient(close)
                } else {
                    Jr::Stale
                };
                let join_ref = join_ref_for(&h, &oracle, TOPICS[topic], jr);
                if close {
                    h.phx_close(TOPICS[topic], join_ref.as_deref());
                } else {
                    h.phx_error(TOPICS[topic], join_ref.as_deref(), "crash");
                }
                let out = drain(&mut h, &mut oracle, Input::Frame)?;
                let after = facts(&h);
                assert_silent(&out, &before, &after, "stale lifecycle frame")?;
            }
            Step::Garbage(msg) => {
                h.frame(msg);
                drain(&mut h, &mut oracle, Input::Frame)?;
            }
        }
    }

    // Flush: a final Disconnect completes everything still pending.
    h.disconnect();
    drain(&mut h, &mut oracle, Input::Loss)?;
    prop_assert_eq!(h.machine.conn(), &ConnState::Disconnected);
    prop_assert_eq!(h.machine.poll_timeout(), None);
    prop_assert!(h.machine.pending().is_empty());
    for ack in oracle.acks.values() {
        prop_assert!(ack.done, "ack {:?} never completed", ack.op);
    }
    for (op, results) in &h.completions {
        prop_assert_eq!(results.len(), 1, "{:?} completed {:?}", op, results);
    }
    Ok(())
}

/// The dispatches of one presence update: only presence bindings, in
/// binding order, one sync carrying the new state, and (for a live diff)
/// one join / leave per key of the diff.
fn check_presence_dispatches(
    outputs: &[Output],
    id: ChannelId,
    state: &[(String, Vec<String>)],
    diff_sizes: Option<(usize, usize)>,
) -> Result<(), TestCaseError> {
    let got = dispatches(outputs);
    prop_assert_eq!(got.len(), outputs.len(), "{:?}", outputs);
    let mut last = 0;
    let (mut syncs, mut joins, mut leaves) = (0, 0, 0);
    for (channel, binding, event) in got {
        prop_assert_eq!(channel, id);
        prop_assert!(binding >= last, "presence dispatches out of binding order");
        last = binding;
        match event {
            DispatchEvent::PresenceSync(s) => {
                prop_assert_eq!(binding, B_SYNC);
                prop_assert_eq!(&state_refs(s), state);
                syncs += 1;
            }
            DispatchEvent::PresenceJoin(..) => {
                prop_assert_eq!(binding, B_JOIN);
                joins += 1;
            }
            DispatchEvent::PresenceLeave(..) => {
                prop_assert_eq!(binding, B_LEAVE);
                leaves += 1;
            }
            other => prop_assert!(false, "non-presence dispatch {:?}", other),
        }
    }
    prop_assert_eq!(syncs, 1, "one sync per update");
    if let Some((j, l)) = diff_sizes {
        prop_assert_eq!((joins, leaves), (j, l));
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 512,
        .. ProptestConfig::default()
    })]

    /// Random interleavings of routed frames, broadcasts with and without
    /// ack, channel commands, connection events and clock movements keep
    /// the routing invariants (see the module docs).
    #[test]
    fn routing_invariants(
        config in arb_config(),
        steps in prop::collection::vec(arb_step(), 1..120),
    ) {
        run(config, steps)?;
    }
}
