//! Whole-machine model-based property test (plan, "Testing" §2): every
//! kind of input interleaved on one machine. Connection events (connect
//! outcomes, losses for every reason), every command (Connect / Disconnect
//! / Subscribe with random binding sets and `JoinSpec`s / Unsubscribe /
//! Broadcast with and without ack / Track / Untrack / SetAuth /
//! UpdateChannelToken), session token observations, server frames of every
//! kind (join replies ok / error / binding mismatch, request replies,
//! `phx_error` / `phx_close`, broadcast, postgres_changes, presence state
//! and diff, system, heartbeat acks, garbage) for the current join and for
//! stale ones, across three topics that get removed and re-subscribed, and
//! clock movements: deadline by deadline, a late driver that jumps the
//! clock and fires once, and a clock that moves without firing (inputs
//! then arrive with deadlines overdue).
//!
//! After every machine input:
//!
//! - `Machine::check_invariants()` holds and every `phx_join` /
//!   `access_token` frame carries the token of the precedence rule (the
//!   harness checks both, brief §8 invariants 1, 2, 5–8);
//! - invariant 3: nothing is sent, opened or closed out of turn, judged
//!   from the output stream alone (`Snapshot(Connected(..))` marks every
//!   transition); no pending reply survives the connection;
//! - invariant 4 (as far as a step can tell): no operation completes
//!   twice, and nothing completes that was never issued;
//! - invariant 7, independently of the machine's own record: every
//!   `Snapshot(Channel)` is an edge of the documented graph, channel ids
//!   are never reused, at most one join per topic per input;
//! - a dispatch only comes from a server frame and reaches an existing
//!   binding of the event's kind on a registered channel;
//! - an unacknowledged heartbeat at its deadline loses the connection, an
//!   acknowledged one sends exactly one heartbeat;
//! - a newly entered Backoff is at `now + delay_for(attempt)`, the attempt
//!   counts from 0 after an Open connection (reset on success) and up by
//!   one per failed reconnect; GaveUp only at `max_attempts`;
//! - every frame while not Open, a reply to a ref nothing waits for, a
//!   stale join reply, a `phx_error` / `phx_close` for an older join and a
//!   heartbeat ack with the wrong ref emit nothing and change nothing;
//! - after a deadline fired, none is due any more.
//!
//! The configuration is random too, `auto_connect` included (a `Subscribe`
//! while Disconnected or GaveUp then opens the socket itself, and a
//! `Connect` while that open, or a caller's initial `Connect`, is in
//! flight waits for it: it stays pending until the open ends, then
//! completes exactly once, Ok iff the socket opened).
//!
//! At the end a final `Disconnect` flushes what is still pending, then every
//! operation completed exactly once and nothing is live. Last, the recorded
//! input trace is replayed on a fresh machine: its output log (with
//! `poll_timeout()` after every input) must be byte-identical (determinism,
//! brief §0).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use proptest::prelude::*;
use serde_json::{json, Value};

use super::harness::Harness;
use crate::error::RealtimeError;
use crate::machine::conn::ConnectKind;
use crate::machine::{
    BindingSpec, ChannelId, Command, ConnState, DispatchEvent, JoinSpec, LostReason, Machine, Now,
    OpId, OpOk, Output, Pending, SnapshotDelta,
};
use crate::protocol::tests::arb_json;
use crate::types::{
    BroadcastConfig, ChannelState, PhoenixMessage, PostgresChangesEvent, PostgresChangesFilter,
    PresenceConfig, PresenceMeta, PresenceState, RealtimeConfig, ReconnectConfig,
};

const fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

const TOPICS: [&str; 3] = ["realtime:a", "realtime:b", "realtime:c"];

// ── Inputs ────────────────────────────────────────────────────────────────────

/// Which join of a topic a lifecycle frame names.
#[derive(Debug, Clone, Copy)]
enum Which {
    /// The last join sent on the topic.
    Current,
    /// An older join of the topic (or a made-up ref).
    Stale,
}

/// Which `join_ref` a data frame carries (data frames route by topic).
#[derive(Debug, Clone, Copy)]
enum Jr {
    Current,
    Stale,
    Absent,
}

/// The server's answer to a join.
#[derive(Debug, Clone, Copy)]
enum Answer {
    Ok,
    /// `ok` with server ids `10 + k` (table `a`) and `20 + k` (table `b`).
    OkIds(u64),
    /// `ok` with a `postgres_changes` list no channel with bindings matches.
    Mismatch,
    Error,
}

/// A server-pushed data frame.
#[derive(Debug, Clone)]
enum Data {
    Broadcast {
        event: Option<String>,
        payload: Option<Value>,
    },
    Pg {
        ids: Option<Value>,
        change_type: String,
        wrapped: bool,
    },
    PgMalformed,
    PresenceState(Value),
    PresenceDiff(Value),
    System {
        error: bool,
        message: Option<String>,
    },
}

#[derive(Debug, Clone)]
enum Step {
    Connect,
    Disconnect,
    Connected,
    ConnectFailed,
    Lost(LostReason),
    /// Acknowledge the last heartbeat sent (`stale`: a ref that is not it).
    AckHeartbeat {
        stale: bool,
    },
    /// Move the clock, firing every deadline crossed, one at a time.
    Advance(u64),
    /// Jump the clock and call `handle_timeout` once (a late driver).
    LateTimeout(u64),
    /// Move the clock without firing anything (the driver has not woken
    /// yet; the next inputs arrive with deadlines overdue).
    Skew(u64),
    Observe(Option<String>),
    Subscribe {
        topic: usize,
        join: JoinSpec,
        bindings: Vec<BindingSpec>,
        timeout_ms: u64,
    },
    Unsubscribe(prop::sample::Index),
    Broadcast {
        channel: prop::sample::Index,
        event: String,
    },
    Track(prop::sample::Index),
    Untrack(prop::sample::Index),
    SetAuth(Option<String>),
    UpdateToken(prop::sample::Index, String),
    JoinReply {
        topic: usize,
        which: Which,
        answer: Answer,
    },
    /// Reply to a request frame the machine sent (broadcast, presence,
    /// access_token, leave), or to a ref it never sent (`bogus`).
    Reply {
        request: prop::sample::Index,
        ok: bool,
        bogus: bool,
    },
    PhxError {
        topic: usize,
        which: Which,
    },
    PhxClose {
        topic: usize,
        which: Which,
        /// Without `join_ref`.
        bare: bool,
    },
    Data {
        topic: usize,
        jr: Jr,
        data: Data,
    },
    Garbage(PhoenixMessage),
    /// Whatever moves the run forward from here: connect when down, open
    /// the socket when connecting, accept the oldest join in flight, else
    /// acknowledge the heartbeat. Keeps runs deep enough to reach joined
    /// channels, acks and presence.
    Progress,
}

/// A machine input as fed, for the determinism replay.
enum Rec {
    Command(Command),
    Connected,
    ConnectFailed,
    Lost(LostReason),
    Frame(PhoenixMessage),
    Timeout,
    Observe(Option<String>),
}

fn clone_command(cmd: &Command) -> Command {
    match cmd {
        Command::Connect { op } => Command::Connect { op: *op },
        Command::Disconnect { op } => Command::Disconnect { op: *op },
        Command::Subscribe {
            op,
            topic,
            join,
            bindings,
            timeout,
        } => Command::Subscribe {
            op: *op,
            topic: topic.clone(),
            join: join.clone(),
            bindings: bindings.clone(),
            timeout: *timeout,
        },
        Command::Unsubscribe { op, channel } => Command::Unsubscribe {
            op: *op,
            channel: *channel,
        },
        Command::Broadcast {
            op,
            channel,
            event,
            payload,
        } => Command::Broadcast {
            op: *op,
            channel: *channel,
            event: event.clone(),
            payload: payload.clone(),
        },
        Command::Track {
            op,
            channel,
            payload,
        } => Command::Track {
            op: *op,
            channel: *channel,
            payload: payload.clone(),
        },
        Command::Untrack { op, channel } => Command::Untrack {
            op: *op,
            channel: *channel,
        },
        Command::SetAuth { op, token } => Command::SetAuth {
            op: *op,
            token: token.clone(),
        },
        Command::ApplyProviderToken { op, token } => Command::ApplyProviderToken {
            op: *op,
            token: token.clone(),
        },
        Command::UpdateChannelToken { op, channel, token } => Command::UpdateChannelToken {
            op: *op,
            channel: *channel,
            token: token.clone(),
        },
        Command::ForegroundSignal { op } => Command::ForegroundSignal { op: *op },
        Command::NetworkPathWake { op } => Command::NetworkPathWake { op: *op },
    }
}

impl Clone for Rec {
    fn clone(&self) -> Self {
        match self {
            Rec::Command(cmd) => Rec::Command(clone_command(cmd)),
            Rec::Connected => Rec::Connected,
            Rec::ConnectFailed => Rec::ConnectFailed,
            Rec::Lost(reason) => Rec::Lost(reason.clone()),
            Rec::Frame(msg) => Rec::Frame(msg.clone()),
            Rec::Timeout => Rec::Timeout,
            Rec::Observe(token) => Rec::Observe(token.clone()),
        }
    }
}

fn apply(m: &mut Machine, now: Now, rec: Rec) {
    match rec {
        Rec::Command(cmd) => m.handle_command(now, cmd),
        Rec::Connected => m.handle_connected(now),
        Rec::ConnectFailed => m.handle_connect_failed(
            now,
            RealtimeError::Internal("connection refused".to_string()),
        ),
        Rec::Lost(reason) => m.handle_connection_lost(now, reason),
        Rec::Frame(msg) => m.handle_frame(now, msg),
        Rec::Timeout => m.handle_timeout(now),
        Rec::Observe(token) => m.observe_session_token(now, token),
    }
}

// ── Strategies ────────────────────────────────────────────────────────────────

/// The binding menu a subscribe picks from; postgres bindings get their
/// filter index assigned in pick order.
fn binding_menu() -> Vec<BindingSpec> {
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
            filter_index: 0,
            event: PostgresChangesEvent::All,
        },
        BindingSpec::PresenceSync,
        BindingSpec::PresenceJoin,
        BindingSpec::PresenceLeave,
        BindingSpec::System,
    ]
}

/// A random `JoinSpec` and a consistent random binding set (one postgres
/// filter per postgres binding, in binding order, like the builder).
fn arb_subscription() -> impl Strategy<Value = (JoinSpec, Vec<BindingSpec>)> {
    (
        prop::sample::subsequence(binding_menu(), 0..=binding_menu().len()),
        any::<(bool, bool, bool, bool)>(),
        prop::option::of(prop::sample::select(vec!["", "me"])),
        prop::option::of(prop::sample::select(vec!["ct1", "ct2"])),
        prop::option::of(0u64..20_000),
    )
        .prop_map(
            |(picked, (ack, self_send, presence, private), key, token, wait_ms)| {
                let mut filters = Vec::new();
                let bindings = picked
                    .into_iter()
                    .map(|binding| match binding {
                        BindingSpec::PostgresChanges { event, .. } => {
                            let table = if event == PostgresChangesEvent::Insert {
                                "a"
                            } else {
                                "b"
                            };
                            filters.push(PostgresChangesFilter::new("public", table).event(event));
                            BindingSpec::PostgresChanges {
                                filter_index: filters.len() - 1,
                                event,
                            }
                        }
                        other => other,
                    })
                    .collect();
                let join = JoinSpec {
                    broadcast: BroadcastConfig {
                        ack,
                        self_send,
                        replay: None,
                    },
                    presence: PresenceConfig {
                        key: key.unwrap_or_default().to_string(),
                        enabled: presence,
                    },
                    postgres_changes: filters,
                    private,
                    access_token: token.map(str::to_owned),
                    postgres_changes_wait: wait_ms.map(Duration::from_millis),
                };
                (join, bindings)
            },
        )
}

fn arb_lost() -> impl Strategy<Value = LostReason> {
    prop_oneof![
        Just(LostReason::ServerClose),
        "[a-z]{0,6}".prop_map(LostReason::Error),
        Just(LostReason::Eof),
        Just(LostReason::SendTimeout),
        Just(LostReason::HeartbeatTimeout),
    ]
}

fn arb_token() -> impl Strategy<Value = Option<String>> {
    prop::option::of(prop::sample::select(vec!["t1", "t2", "t3"]).prop_map(str::to_owned))
}

fn arb_which() -> impl Strategy<Value = Which> {
    prop_oneof![3 => Just(Which::Current), 1 => Just(Which::Stale)]
}

fn arb_jr() -> impl Strategy<Value = Jr> {
    prop_oneof![3 => Just(Jr::Current), 1 => Just(Jr::Stale), 1 => Just(Jr::Absent)]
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

fn arb_data() -> impl Strategy<Value = Data> {
    let ids = prop_oneof![
        2 => Just(None),
        4 => prop::collection::vec(prop::sample::select(vec![10u64, 11, 20, 21, 99]), 0..3)
            .prop_map(|v| Some(json!(v))),
        1 => Just(Some(json!("x"))),
    ];
    prop_oneof![
        3 => (
            prop::option::of(prop::sample::select(vec!["e", "E", "e2", "E2", ""]).prop_map(str::to_owned)),
            prop::option::of(prop_oneof![Just(json!({"n": 1})), Just(Value::Null), Just(json!([1]))]),
        )
            .prop_map(|(event, payload)| Data::Broadcast { event, payload }),
        3 => (ids, prop::sample::select(vec!["INSERT", "UPDATE", "DELETE"]), any::<bool>())
            .prop_map(|(ids, t, wrapped)| Data::Pg { ids, change_type: t.to_string(), wrapped }),
        1 => Just(Data::PgMalformed),
        3 => prop_oneof![
            5 => arb_presence_map(),
            1 => Just(json!(7)),
            1 => Just(json!({"k1": {"nometas": true}})),
        ]
        .prop_map(Data::PresenceState),
        3 => prop_oneof![
            5 => (arb_presence_map(), arb_presence_map())
                .prop_map(|(joins, leaves)| json!({"joins": joins, "leaves": leaves})),
            1 => Just(json!("x")),
            1 => Just(json!({"joins": 1, "leaves": {}})),
        ]
        .prop_map(Data::PresenceDiff),
        2 => (any::<bool>(), prop::option::of("[a-z]{1,4}"))
            .prop_map(|(error, message)| Data::System { error, message }),
    ]
}

fn arb_ref() -> impl Strategy<Value = Option<String>> {
    prop::option::of(prop_oneof![
        4 => (0u64..12).prop_map(|n| n.to_string()),
        1 => prop::sample::select(vec!["+1", "01", "", "abc", "-1"]).prop_map(str::to_owned),
    ])
}

fn arb_garbage() -> impl Strategy<Value = PhoenixMessage> {
    let event = prop_oneof![
        5 => prop::sample::select(vec![
            "phx_reply", "heartbeat", "broadcast", "presence_diff", "presence_state",
            "postgres_changes", "phx_close", "phx_error", "system",
        ])
        .prop_map(str::to_owned),
        1 => "[a-z_]{0,8}",
    ];
    let topic = prop::sample::select(vec![
        "phoenix",
        "realtime:a",
        "realtime:b",
        "realtime:z",
        "",
    ]);
    (event, topic, arb_json(), arb_ref(), arb_ref()).prop_map(
        |(event, topic, payload, msg_ref, join_ref)| PhoenixMessage {
            event,
            topic: topic.to_string(),
            payload,
            msg_ref,
            join_ref,
        },
    )
}

fn arb_step() -> impl Strategy<Value = Step> {
    let topic = 0usize..TOPICS.len();
    let index = any::<prop::sample::Index>;
    prop_oneof![
        3 => Just(Step::Connect),
        1 => Just(Step::Disconnect),
        3 => Just(Step::Connected),
        1 => Just(Step::ConnectFailed),
        2 => arb_lost().prop_map(Step::Lost),
        4 => prop::bool::weighted(0.15).prop_map(|stale| Step::AckHeartbeat { stale }),
        4 => (0u64..2_000).prop_map(Step::Advance),
        2 => (0u64..40_000).prop_map(Step::Advance),
        1 => (0u64..90_000).prop_map(Step::LateTimeout),
        1 => (0u64..20_000).prop_map(Step::Skew),
        1 => arb_token().prop_map(Step::Observe),
        4 => (topic.clone(), arb_subscription(), 1u64..20_000).prop_map(
            |(topic, (join, bindings), timeout_ms)| Step::Subscribe { topic, join, bindings, timeout_ms }
        ),
        2 => index().prop_map(Step::Unsubscribe),
        3 => (index(), prop::sample::select(vec!["e", "E2", "x"]))
            .prop_map(|(channel, event)| Step::Broadcast { channel, event: event.to_string() }),
        1 => index().prop_map(Step::Track),
        1 => index().prop_map(Step::Untrack),
        1 => arb_token().prop_map(Step::SetAuth),
        1 => (index(), "[a-z]{1,3}").prop_map(|(i, t)| Step::UpdateToken(i, t)),
        10 => (
            topic.clone(),
            arb_which(),
            prop_oneof![
                3 => Just(Answer::Ok),
                3 => (0u64..2).prop_map(Answer::OkIds),
                1 => Just(Answer::Mismatch),
                1 => Just(Answer::Error),
            ],
        )
            .prop_map(|(topic, which, answer)| Step::JoinReply { topic, which, answer }),
        3 => (index(), any::<bool>(), prop::bool::weighted(0.2))
            .prop_map(|(request, ok, bogus)| Step::Reply { request, ok, bogus }),
        2 => (topic.clone(), arb_which()).prop_map(|(topic, which)| Step::PhxError { topic, which }),
        1 => (topic.clone(), arb_which(), prop::bool::weighted(0.3))
            .prop_map(|(topic, which, bare)| Step::PhxClose { topic, which, bare }),
        8 => (topic, arb_jr(), arb_data()).prop_map(|(topic, jr, data)| Step::Data { topic, jr, data }),
        1 => arb_garbage().prop_map(Step::Garbage),
        8 => Just(Step::Progress),
    ]
}

fn arb_config() -> impl Strategy<Value = RealtimeConfig> {
    (
        1_000u64..40_000,
        prop::option::of(0u32..4),
        prop::collection::vec(1u64..10_000, 0..4),
        1u64..10_000,
        any::<bool>(),
    )
        .prop_map(
            |(heartbeat, max_attempts, intervals, fallback, auto_connect)| {
                RealtimeConfig::new("http://localhost:54321", "anon-key")
                    .with_heartbeat_interval(ms(heartbeat))
                    .with_auto_connect(auto_connect)
                    .with_reconnect(
                        ReconnectConfig::default()
                            .with_intervals(intervals.into_iter().map(ms).collect())
                            .with_fallback(ms(fallback))
                            .with_max_attempts(max_attempts),
                    )
            },
        )
}

// ── Oracle ────────────────────────────────────────────────────────────────────

/// What a step needs to remember about the run.
#[derive(Default)]
struct Oracle {
    /// The connection is Open, per `Snapshot(Connected(..))`.
    open: bool,
    last_heartbeat: Option<String>,
    /// Every channel id ever registered, in order.
    known: Vec<ChannelId>,
    /// Registered channels and their state, per the snapshots.
    registered: BTreeMap<ChannelId, ChannelState>,
    /// Every `phx_join` sent, per topic.
    joins: BTreeMap<String, Vec<PhoenixMessage>>,
    /// Every other request frame sent (it has a ref a reply can name).
    requests: Vec<PhoenixMessage>,
    /// Canonical output log, for the determinism replay.
    log: Vec<String>,
    /// The input trace, for the determinism replay.
    trace: Vec<(Now, Rec)>,
    /// Every operation issued.
    issued: BTreeSet<OpId>,
    /// `Connect`s issued while an initial connect (a caller's or an
    /// auto-connect) was in flight, not yet resolved: they must stay
    /// pending until that connect ends, then complete once with its
    /// outcome (0.6.0).
    connect_waiters: Vec<OpId>,
    /// Invariant 1 from the output stream (see [`JoinModel`]).
    jm: JoinModel,
}

// ── Join model ────────────────────────────────────────────────────────────────

/// A `phx_join` on the wire that nothing has resolved yet.
#[derive(Debug, Clone, Copy)]
struct InFlight {
    channel: ChannelId,
    reference: u64,
    /// When its join timeout fires: sent at + the subscribe's timeout.
    deadline: Now,
}

/// Invariant 1 ("at most one in-flight join per channel; never a join for
/// a Closed / removed channel"), judged from the inputs fed and the outputs
/// emitted alone, never from the machine's state (the machine's own
/// `check_invariants` checks its tables; this checks the wire).
///
/// The protocol rules modelled (channel.rs):
///
/// - a `phx_join` is in flight from its `Send` until: a `phx_reply` whose
///   `msg_ref` is its ref (any topic but `phoenix`, any status: replies
///   route by ref alone); a timeout call at or past `sent + timeout`; a
///   current `phx_error` / `phx_close` of its channel (no `join_ref`, or
///   the ref of the channel's last join); `Unsubscribe` of its channel; the
///   connection leaving Open (`Snapshot(Connected(false))`, lost or
///   `Disconnect`). Frames while not Open change nothing.
/// - a join has a cause: the `Subscribe` that registered its channel while
///   Open (from Closed); the connection opening in the same input (every
///   registered channel rejoins, from any state, Closed included: a channel
///   `Disconnect` closed stays registered and the next connect rejoins it,
///   the one documented exception to "never a join for a Closed
///   channel"); or, in a timeout call, a due rejoin deadline of an Errored
///   channel. Nothing else joins.
/// - a rejoin deadline is armed at `now + delay_for(attempt)` (attempt then
///   counts up) by a join timeout and by a current `phx_error` of a channel
///   that is not Closed (an error reply is not retried). It is dropped by
///   a successful join, `Unsubscribe`, `phx_close`, `Disconnect` and the
///   connection leaving Open. The attempt resets to 0 on a successful join
///   (`Snapshot(Channel(Joined))`) and on `Disconnect`; a connection loss
///   keeps it.
/// - liveness: an opened connection joins every registered channel, a
///   `Subscribe` while Open joins its channel, and a due rejoin joins,
///   unless the connection is lost in the same timeout call (then its
///   timers fire or not depending on their order with the heartbeat
///   deadline, which the model does not track: the joins become "may",
///   and the attempt of a join that expired in that call is unknown until
///   the next reset).
#[derive(Default)]
struct JoinModel {
    /// Topic of every channel ever registered (`ChannelRegistered`).
    topic_of: BTreeMap<ChannelId, String>,
    /// Join timeout of every channel, from its `Subscribe`.
    timeout_of: BTreeMap<ChannelId, Duration>,
    /// Channels the caller unsubscribed.
    removed: BTreeSet<ChannelId>,
    /// The ref of each channel's last join sent.
    last_join: BTreeMap<ChannelId, u64>,
    /// Unresolved joins, per topic.
    in_flight: BTreeMap<String, InFlight>,
    /// Armed rejoin deadlines (`None`: armed, deadline unknown).
    rejoin: BTreeMap<ChannelId, Option<Now>>,
    /// Rejoin attempt counters (`None`: unknown, see above).
    attempt: BTreeMap<ChannelId, Option<u32>>,
    /// What the current input did, for the output scan.
    step: JoinStep,
}

#[derive(Default)]
struct JoinStep {
    /// A `Subscribe` of this topic with this join timeout.
    subscribe: Option<(String, Duration)>,
    /// A timeout call.
    timeout: bool,
    /// Rejoin deadlines due at this timeout call (`true`: the deadline is
    /// known, so it must join unless the connection is lost).
    due: BTreeMap<ChannelId, bool>,
    /// Channels whose join timed out at this call.
    expired: BTreeSet<ChannelId>,
    /// The channel the `Subscribe` registered.
    registered: Option<ChannelId>,
    /// `Connected(true)` / `Connected(false)` seen.
    connected: bool,
    lost: bool,
    /// The last `Joining` edge seen: (channel, from).
    joining: Option<(ChannelId, ChannelState)>,
    /// Channels that sent a join.
    joined: BTreeSet<ChannelId>,
}

/// The wire ref rule the machine routes replies by (canonical decimal:
/// no sign, no leading zero), restated so the model does not trust it.
fn wire_ref(text: Option<&str>) -> Option<u64> {
    let text = text?;
    let canonical = !text.is_empty()
        && text.bytes().all(|b| b.is_ascii_digit())
        && (text.len() == 1 || !text.starts_with('0'));
    canonical.then(|| text.parse().ok()).flatten()
}

impl JoinModel {
    /// The registered channel of `topic`, per the snapshots.
    fn channel_of(
        &self,
        registered: &BTreeMap<ChannelId, ChannelState>,
        topic: &str,
    ) -> Option<ChannelId> {
        registered
            .keys()
            .copied()
            .find(|c| self.topic_of.get(c).is_some_and(|t| t == topic))
    }

    /// A lifecycle frame names the channel's current join: no `join_ref`,
    /// or exactly the ref of its last join.
    fn is_current(&self, channel: ChannelId, msg: &PhoenixMessage) -> bool {
        match &msg.join_ref {
            None => true,
            Some(text) => {
                wire_ref(Some(text)).is_some_and(|r| self.last_join.get(&channel) == Some(&r))
            }
        }
    }

    fn drop_in_flight(&mut self, channel: ChannelId) {
        self.in_flight.retain(|_, j| j.channel != channel);
    }

    /// The channel is gone (unsubscribed, closed by the server).
    fn forget(&mut self, channel: ChannelId) {
        self.drop_in_flight(channel);
        self.rejoin.remove(&channel);
        self.attempt.remove(&channel);
    }

    /// Arm the rejoin deadline after the backoff for the attempt.
    fn schedule(&mut self, channel: ChannelId, now: Now, reconnect: &ReconnectConfig) {
        let attempt = self.attempt.entry(channel).or_insert(Some(0));
        let at = attempt.map(|a| {
            now.checked_add(reconnect.delay_for(a as usize))
                .unwrap_or(Duration::MAX)
        });
        *attempt = attempt.map(|a| a.saturating_add(1));
        self.rejoin.insert(channel, at);
    }

    /// What the input does to the model, before its outputs are scanned.
    fn pre(
        &mut self,
        rec: &Rec,
        now: Now,
        open: bool,
        registered: &BTreeMap<ChannelId, ChannelState>,
        reconnect: &ReconnectConfig,
    ) {
        self.step = JoinStep::default();
        match rec {
            Rec::Command(Command::Subscribe {
                topic,
                join,
                timeout,
                ..
            }) => {
                // A `postgres_changes_wait` join may take that much longer.
                let wait = join
                    .postgres_changes_wait
                    .filter(|_| !join.postgres_changes.is_empty())
                    .unwrap_or_default();
                self.step.subscribe = Some((topic.clone(), timeout.saturating_add(wait)));
            }
            Rec::Command(Command::Unsubscribe { channel, .. }) => {
                if registered.contains_key(channel) {
                    self.removed.insert(*channel);
                    self.forget(*channel);
                }
            }
            Rec::Command(Command::Disconnect { .. }) => {
                self.in_flight.clear();
                self.rejoin.clear();
                for attempt in self.attempt.values_mut() {
                    *attempt = Some(0);
                }
            }
            Rec::Frame(msg) if open => match msg.event.as_str() {
                "phx_reply" if msg.topic != "phoenix" => {
                    if let Some(r) = wire_ref(msg.msg_ref.as_deref()) {
                        self.in_flight.retain(|_, j| j.reference != r);
                    }
                }
                "phx_close" => {
                    if let Some(c) = self.channel_of(registered, &msg.topic) {
                        if self.is_current(c, msg) {
                            self.forget(c);
                        }
                    }
                }
                "phx_error" => {
                    if let Some(c) = self.channel_of(registered, &msg.topic) {
                        if self.is_current(c, msg) && registered[&c] != ChannelState::Closed {
                            self.drop_in_flight(c);
                            self.schedule(c, now, reconnect);
                        }
                    }
                }
                _ => {}
            },
            Rec::Timeout => {
                self.step.timeout = true;
                for (c, at) in &self.rejoin {
                    match at {
                        Some(at) if *at <= now => {
                            self.step.due.insert(*c, true);
                        }
                        Some(_) => {}
                        None => {
                            self.step.due.insert(*c, false);
                        }
                    }
                }
                for (c, known) in &self.step.due {
                    if *known {
                        self.rejoin.remove(c);
                    }
                }
                let expired: Vec<ChannelId> = self
                    .in_flight
                    .values()
                    .filter(|j| j.deadline <= now)
                    .map(|j| j.channel)
                    .collect();
                for c in expired {
                    self.drop_in_flight(c);
                    self.schedule(c, now, reconnect);
                    self.step.expired.insert(c);
                }
            }
            _ => {}
        }
    }
}

impl Oracle {
    fn pick(&self, index: prop::sample::Index) -> ChannelId {
        if self.known.is_empty() {
            ChannelId(u64::MAX)
        } else {
            *index.get(&self.known)
        }
    }

    /// The join a lifecycle frame refers to: the last one sent on the
    /// topic, or (stale) an older one that is not the channel's current
    /// join, or a made-up ref.
    fn join_of(&self, h: &Harness, topic: &str, which: Which) -> Option<PhoenixMessage> {
        let current = current_join_ref(h, topic);
        let joins = self.joins.get(topic).map(Vec::as_slice).unwrap_or(&[]);
        match which {
            Which::Current => joins.last().cloned(),
            Which::Stale => Some(
                joins
                    .iter()
                    .find(|j| j.join_ref.is_some() && j.join_ref != current)
                    .cloned()
                    .unwrap_or_else(|| PhoenixMessage {
                        event: "phx_join".to_string(),
                        topic: topic.to_string(),
                        payload: json!({}),
                        msg_ref: Some("424242".to_string()),
                        join_ref: Some("424242".to_string()),
                    }),
            ),
        }
    }
}

fn current_join_ref(h: &Harness, topic: &str) -> Option<String> {
    h.machine
        .channel_by_topic(topic)
        .and_then(|sm| sm.join_ref)
        .map(|r| r.to_string())
}

/// Facts about one channel, compared around frames that must change nothing.
#[derive(Debug, Clone, PartialEq)]
struct ChanFacts {
    state: ChannelState,
    join_ref: Option<u64>,
    token: Option<String>,
    presence: Vec<(String, Vec<String>)>,
    presence_join_ref: Option<u64>,
    pending_diffs: usize,
    pg_id_map: BTreeMap<u64, usize>,
    rejoin_attempt: u32,
}

/// The machine before an input.
#[derive(Debug, Clone, PartialEq)]
struct Before {
    conn: ConnState,
    channels: BTreeMap<ChannelId, ChanFacts>,
    pending: BTreeMap<u64, Pending>,
    timers: usize,
    /// While Open: the heartbeat deadline and whether one is unacked.
    heartbeat: Option<(Now, bool)>,
}

fn before(h: &Harness) -> Before {
    let channels = h
        .machine
        .channels()
        .values()
        .map(|sm| {
            let mut presence: Vec<(String, Vec<String>)> = sm
                .presence
                .iter()
                .map(|(k, metas)| {
                    let mut refs: Vec<String> =
                        metas.iter().filter_map(|m| m.phx_ref.clone()).collect();
                    refs.sort();
                    (k.clone(), refs)
                })
                .collect();
            presence.sort();
            (
                sm.id,
                ChanFacts {
                    state: sm.state,
                    join_ref: sm.join_ref,
                    token: sm.token.clone(),
                    presence,
                    presence_join_ref: sm.presence_join_ref,
                    pending_diffs: sm.pending_diffs.len(),
                    pg_id_map: sm.pg_id_map.clone(),
                    rejoin_attempt: sm.rejoin_attempt,
                },
            )
        })
        .collect();
    let heartbeat = match h.machine.conn() {
        ConnState::Open { heartbeat } => heartbeat
            .timer
            .and_then(|t| h.machine.timers().deadline_of(t))
            .map(|at| (at, heartbeat.unacked.is_some())),
        _ => None,
    };
    Before {
        conn: h.machine.conn().clone(),
        channels,
        pending: h.machine.pending().clone(),
        timers: h.machine.timers().len(),
        heartbeat,
    }
}

/// What kind of input a step is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Frame,
    Timeout,
    Other,
}

/// The documented channel graph (brief §6, invariant 7), restated here so
/// the test does not trust the machine's own table.
fn edge(from: ChannelState, to: ChannelState) -> bool {
    use ChannelState::{Closed, Errored, Joined, Joining};
    matches!(
        (from, to),
        (Closed, Joining)
            | (Joining, Joined | Errored | Closed)
            | (Joined, Errored | Closed | Joining)
            | (Errored, Joining | Closed)
    )
}

/// An initial connect (a caller's `Connect` or an auto-connect) is in
/// flight: a `Connect` now waits for its outcome (0.6.0).
fn initial_connect_in_flight(conn: &ConnState) -> bool {
    matches!(
        conn,
        ConnState::Connecting {
            kind: ConnectKind::Initial { .. } | ConnectKind::Auto { .. }
        }
    )
}

fn binding_accepts(spec: &BindingSpec, event: &DispatchEvent) -> bool {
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

fn sorted(state: &PresenceState) -> BTreeMap<&String, &Vec<PresenceMeta>> {
    state.iter().collect()
}

/// `Debug` of an output, with the presence maps (a `HashMap`, whose
/// iteration order differs between two maps) in key order.
fn canon(output: &Output) -> String {
    match output {
        Output::Dispatch {
            channel,
            binding,
            event: DispatchEvent::PresenceSync(state),
        } => format!(
            "Dispatch {{ channel: {channel:?}, binding: {binding:?}, event: PresenceSync({:?}) }}",
            sorted(state)
        ),
        Output::Snapshot(SnapshotDelta::Presence { channel, state }) => format!(
            "Snapshot(Presence {{ channel: {channel:?}, state: {:?} }})",
            sorted(state)
        ),
        other => format!("{other:?}"),
    }
}

/// One `phx_join` on the wire, against the join model: a registered
/// channel the caller did not remove, no join of the topic in flight, a
/// cause (see [`JoinModel`]); it is in flight from here.
fn check_join(
    jm: &mut JoinModel,
    registered: &BTreeMap<ChannelId, ChannelState>,
    kind: Kind,
    now: Now,
    msg: &PhoenixMessage,
    prev: Option<&Output>,
) -> Result<(), TestCaseError> {
    let Some(c) = jm.channel_of(registered, &msg.topic) else {
        return Err(TestCaseError::fail(format!(
            "phx_join for {} with no registered channel (never subscribed, or removed)",
            msg.topic
        )));
    };
    prop_assert!(
        !jm.removed.contains(&c),
        "phx_join for unsubscribed {:?}",
        c
    );
    if let Some(j) = jm.in_flight.get(&msg.topic) {
        return Err(TestCaseError::fail(format!(
            "second phx_join on {} while join {} of {:?} is unanswered",
            msg.topic, j.reference, j.channel
        )));
    }
    // The channel enters Joining right before its join goes out.
    let edge = matches!(
        prev,
        Some(Output::Snapshot(SnapshotDelta::Channel {
            channel,
            state: ChannelState::Joining,
        })) if *channel == c
    );
    prop_assert!(
        edge,
        "phx_join for {:?} not right after its Joining edge",
        c
    );
    let Some((_, from)) = jm.step.joining else {
        return Err(TestCaseError::fail("Joining edge not recorded"));
    };
    let caused = if jm.step.connected {
        // Rejoin on (re)connect, from any state (a Closed one included).
        true
    } else if jm.step.registered == Some(c) {
        from == ChannelState::Closed
    } else if kind == Kind::Timeout && jm.step.due.contains_key(&c) {
        jm.rejoin.remove(&c);
        from == ChannelState::Errored
    } else {
        false
    };
    prop_assert!(
        caused,
        "phx_join for {:?} (from {:?}) without a cause: {:?}",
        c,
        from,
        msg
    );
    let reference = wire_ref(msg.msg_ref.as_deref());
    prop_assert!(
        reference.is_some() && msg.join_ref == msg.msg_ref,
        "join refs: {:?}",
        msg
    );
    let reference = reference.expect("checked");
    let timeout = jm.timeout_of.get(&c).copied().unwrap_or(Duration::ZERO);
    jm.in_flight.insert(
        msg.topic.clone(),
        InFlight {
            channel: c,
            reference,
            deadline: now.checked_add(timeout).unwrap_or(Duration::MAX),
        },
    );
    jm.last_join.insert(c, reference);
    jm.step.joined.insert(c);
    Ok(())
}

// ── Driving ───────────────────────────────────────────────────────────────────

struct Run {
    h: Harness,
    o: Oracle,
    config: RealtimeConfig,
}

impl Run {
    /// Feed one non-command input, record it, and check the step.
    fn input(&mut self, rec: Rec, kind: Kind) -> Result<(Before, Vec<Output>), TestCaseError> {
        let snapshot = before(&self.h);
        self.o.jm.pre(
            &rec,
            self.h.now,
            self.o.open,
            &self.o.registered,
            &self.config.reconnect,
        );
        self.o.trace.push((self.h.now, rec.clone()));
        self.h.step(move |m, now| apply(m, now, rec));
        let out = self.check(&snapshot, kind)?;
        Ok((snapshot, out))
    }

    /// Issue a command, record it, and check the step.
    fn command(
        &mut self,
        make: impl FnOnce(OpId) -> Command,
    ) -> Result<(OpId, Vec<Output>), TestCaseError> {
        let snapshot = before(&self.h);
        let mut copy = None;
        let op = self.h.command(|op| {
            let cmd = make(op);
            copy = Some(clone_command(&cmd));
            cmd
        });
        let rec = Rec::Command(copy.expect("built"));
        // The command already ran: its outputs sit in the log, and the
        // model's view (`o.open`, `o.registered`) is still the one before.
        self.o.jm.pre(
            &rec,
            self.h.now,
            self.o.open,
            &self.o.registered,
            &self.config.reconnect,
        );
        self.o.trace.push((self.h.now, rec));
        self.o.issued.insert(op);
        let out = self.check(&snapshot, Kind::Other)?;
        Ok((op, out))
    }

    fn frame(&mut self, msg: PhoenixMessage) -> Result<(Before, Vec<Output>), TestCaseError> {
        self.input(Rec::Frame(msg), Kind::Frame)
    }

    /// The checks every input shares; returns the outputs it produced.
    fn check(&mut self, snapshot: &Before, kind: Kind) -> Result<Vec<Output>, TestCaseError> {
        let h = &mut self.h;
        let o = &mut self.o;
        let outputs: Vec<Output> = h.log.drain(..).collect();
        let mut joins_per_topic: BTreeMap<&str, usize> = BTreeMap::new();
        let mut heartbeats = 0usize;
        for (i, output) in outputs.iter().enumerate() {
            o.log.push(canon(output));
            match output {
                Output::Snapshot(SnapshotDelta::Connected(open)) => {
                    prop_assert_ne!(*open, o.open, "Snapshot(Connected) without a transition");
                    o.open = *open;
                    if *open {
                        prop_assert!(
                            o.jm.in_flight.is_empty(),
                            "joins in flight across connections: {:?}",
                            o.jm.in_flight
                        );
                        o.jm.step.connected = true;
                    } else {
                        // Leaving Open resolves every join and drops every
                        // rejoin deadline.
                        o.jm.in_flight.clear();
                        o.jm.rejoin.clear();
                        o.jm.step.lost = true;
                    }
                }
                Output::OpenSocket => prop_assert!(!o.open, "OpenSocket while open"),
                Output::CloseSocket => prop_assert!(!o.open, "CloseSocket while still open"),
                Output::Send(msg) => {
                    prop_assert!(o.open, "Send while not open: {:?}", msg);
                    match msg.event.as_str() {
                        "heartbeat" => {
                            heartbeats += 1;
                            o.last_heartbeat = msg.msg_ref.clone();
                        }
                        "phx_join" => {
                            let prev = i.checked_sub(1).map(|p| &outputs[p]);
                            check_join(&mut o.jm, &o.registered, kind, h.now, msg, prev)?;
                            *joins_per_topic.entry(msg.topic.as_str()).or_default() += 1;
                            o.joins
                                .entry(msg.topic.clone())
                                .or_default()
                                .push(msg.clone());
                        }
                        _ if msg.msg_ref.is_some() => o.requests.push(msg.clone()),
                        _ => {}
                    }
                }
                Output::Snapshot(SnapshotDelta::ChannelRegistered { channel, topic }) => {
                    prop_assert!(
                        !o.known.contains(channel),
                        "channel id {:?} reused",
                        channel
                    );
                    o.known.push(*channel);
                    o.registered.insert(*channel, ChannelState::Closed);
                    // Only a `Subscribe` of the topic adds a channel.
                    let Some((subscribed, timeout)) = o.jm.step.subscribe.clone() else {
                        return Err(TestCaseError::fail(format!(
                            "{channel:?} registered outside a Subscribe"
                        )));
                    };
                    prop_assert_eq!(&subscribed, topic, "registered under another topic");
                    o.jm.topic_of.insert(*channel, topic.clone());
                    o.jm.timeout_of.insert(*channel, timeout);
                    o.jm.attempt.insert(*channel, Some(0));
                    o.jm.step.registered = Some(*channel);
                }
                Output::Snapshot(SnapshotDelta::Channel { channel, state }) => {
                    let Some(from) = o.registered.get_mut(channel) else {
                        return Err(TestCaseError::fail(format!(
                            "state of unregistered {channel:?}"
                        )));
                    };
                    prop_assert!(
                        edge(*from, *state),
                        "{:?}: {:?} -> {:?} is not an edge",
                        channel,
                        *from,
                        state
                    );
                    match state {
                        ChannelState::Joining => o.jm.step.joining = Some((*channel, *from)),
                        // A successful join cancels the rejoin and resets
                        // its backoff.
                        ChannelState::Joined => {
                            o.jm.attempt.insert(*channel, Some(0));
                            o.jm.rejoin.remove(channel);
                        }
                        _ => {}
                    }
                    *from = *state;
                }
                Output::Snapshot(SnapshotDelta::ChannelUnregistered { channel }) => {
                    prop_assert!(
                        o.registered.remove(channel).is_some(),
                        "unregistered {:?} twice",
                        channel
                    );
                    // Every way a channel goes resolved its join and its
                    // rejoin first (see `JoinModel`).
                    prop_assert!(
                        !o.jm.in_flight.values().any(|j| j.channel == *channel),
                        "{:?} unregistered with its join unresolved: {:?}",
                        channel,
                        o.jm.in_flight
                    );
                    prop_assert!(
                        !o.jm.rejoin.contains_key(channel),
                        "{:?} unregistered with a rejoin armed",
                        channel
                    );
                    o.jm.attempt.remove(channel);
                }
                Output::Snapshot(SnapshotDelta::Presence { channel, .. }) => {
                    prop_assert_eq!(kind, Kind::Frame, "presence snapshot outside a frame");
                    prop_assert!(o.registered.contains_key(channel));
                }
                Output::Dispatch {
                    channel,
                    binding,
                    event,
                } => {
                    prop_assert_eq!(kind, Kind::Frame, "dispatch outside a frame: {:?}", event);
                    let spec = h
                        .machine
                        .channel(*channel)
                        .and_then(|sm| sm.bindings.get(binding.0 as usize));
                    prop_assert!(
                        spec.is_some_and(|spec| binding_accepts(spec, event)),
                        "{:?} dispatched to {:?} of {:?}",
                        event,
                        binding,
                        channel
                    );
                }
                Output::Status { channel, .. } => {
                    prop_assert!(
                        o.known.contains(channel),
                        "status for unknown {:?}",
                        channel
                    );
                }
                Output::Complete { op, result } => {
                    prop_assert!(o.issued.contains(op), "{:?} was never issued", op);
                    if let Ok(OpOk::Subscribed(id)) = result {
                        prop_assert!(o.known.contains(id), "subscribed to unknown {:?}", id);
                    }
                }
            }
        }
        o.log
            .push(format!("poll_timeout {:?}", h.machine.poll_timeout()));

        // Invariant 3 and 5, and the snapshot follows the state.
        prop_assert_eq!(o.open, h.machine.is_open(), "Connected snapshot drifted");
        if !h.machine.is_open() {
            prop_assert!(
                h.machine.pending().is_empty(),
                "pending replies while not open"
            );
        }
        // The snapshot registry follows the machine's.
        let registered: Vec<(ChannelId, ChannelState)> = h
            .machine
            .channels()
            .values()
            .map(|sm| (sm.id, sm.state))
            .collect();
        let snapshots: Vec<(ChannelId, ChannelState)> =
            o.registered.iter().map(|(id, s)| (*id, *s)).collect();
        prop_assert_eq!(registered, snapshots, "channel snapshots drifted");
        // Invariant 4, step-wise.
        for (op, results) in &h.completions {
            prop_assert!(results.len() <= 1, "{:?} completed {:?}", op, results);
        }
        // Connects attached to an initial connect: pending while it is in
        // flight, then completed exactly once with its outcome (Ok iff the
        // socket opened).
        if initial_connect_in_flight(h.machine.conn()) {
            for op in &o.connect_waiters {
                prop_assert_eq!(
                    h.completions_of(*op),
                    0,
                    "{:?} completed while its initial connect is in flight",
                    op
                );
            }
        } else {
            let open = h.machine.is_open();
            for op in o.connect_waiters.drain(..) {
                let results = &h.completions[&op];
                prop_assert_eq!(results.len(), 1, "{:?} completed {:?}", op, results);
                prop_assert_eq!(
                    results[0].starts_with("Ok("),
                    open,
                    "{:?} completed {} but the connection is {:?}",
                    op,
                    results[0],
                    h.machine.conn()
                );
            }
        }
        // Invariant 1, per input.
        for (topic, n) in &joins_per_topic {
            prop_assert_eq!(*n, 1, "{} joins on {} in one input", n, topic);
        }
        // Invariant 1, liveness side of the join model.
        let step = std::mem::take(&mut o.jm.step);
        if step.lost {
            // Whether a join that expired in this call bumped its attempt
            // depends on its order with the heartbeat deadline.
            for c in &step.expired {
                if let Some(attempt) = o.jm.attempt.get_mut(c) {
                    *attempt = None;
                }
            }
        }
        if step.connected {
            for c in o.registered.keys() {
                prop_assert!(step.joined.contains(c), "{:?} not rejoined on connect", c);
            }
        }
        if let Some(c) = step.registered {
            if o.open && o.registered.contains_key(&c) {
                prop_assert!(
                    step.joined.contains(&c),
                    "Subscribe while Open sent no join"
                );
            }
        }
        if !step.lost {
            for (c, known) in &step.due {
                if *known && o.registered.contains_key(c) {
                    prop_assert!(
                        step.joined.contains(c),
                        "{:?}: rejoin deadline passed without a join",
                        c
                    );
                }
            }
        }

        // Heartbeat deadline crossed by a timeout call.
        if kind == Kind::Timeout {
            if let Some((at, unacked)) = snapshot.heartbeat {
                if at <= h.now {
                    if unacked {
                        prop_assert!(
                            matches!(
                                h.machine.conn(),
                                ConnState::Backoff { .. } | ConnState::GaveUp
                            ),
                            "unacked heartbeat at its deadline left {:?}",
                            h.machine.conn()
                        );
                        prop_assert_eq!(heartbeats, 0);
                    } else {
                        prop_assert!(h.machine.is_open(), "acked heartbeat lost the connection");
                        prop_assert_eq!(heartbeats, 1, "one heartbeat per deadline");
                    }
                } else {
                    prop_assert_eq!(heartbeats, 0, "heartbeat before its deadline");
                }
            }
            if let Some(at) = h.machine.poll_timeout() {
                prop_assert!(at > h.now, "deadline {:?} still due at {:?}", at, h.now);
            }
        } else {
            prop_assert_eq!(heartbeats, 0, "heartbeat outside its deadline");
        }

        // Backoff entered now: exact delay from `now`, attempt counter.
        let reconnect = &self.config.reconnect;
        match h.machine.conn() {
            ConnState::Backoff { attempt, until, .. } if snapshot.conn != *h.machine.conn() => {
                let expected = match &snapshot.conn {
                    ConnState::Open { .. } => 0,
                    ConnState::Connecting {
                        kind: ConnectKind::Reconnect { attempt },
                    } => attempt + 1,
                    other => {
                        return Err(TestCaseError::fail(format!(
                            "Backoff entered from {other:?}"
                        )));
                    }
                };
                prop_assert_eq!(*attempt, expected, "attempt counter");
                prop_assert_eq!(
                    *until,
                    h.now + reconnect.delay_for(*attempt as usize),
                    "backoff deadline"
                );
            }
            ConnState::GaveUp if snapshot.conn != ConnState::GaveUp => {
                let attempts = match &snapshot.conn {
                    ConnState::Open { .. } => 0,
                    ConnState::Connecting {
                        kind: ConnectKind::Reconnect { attempt },
                    } => attempt + 1,
                    other => {
                        return Err(TestCaseError::fail(format!(
                            "GaveUp entered from {other:?}"
                        )));
                    }
                };
                prop_assert!(
                    reconnect.max_attempts.is_some_and(|max| attempts >= max),
                    "gave up after {} attempts with max {:?}",
                    attempts,
                    reconnect.max_attempts
                );
            }
            _ => {}
        }
        Ok(outputs)
    }

    /// An input that must change nothing and emit nothing.
    fn silent(
        &self,
        snapshot: &Before,
        out: &[Output],
        what: impl std::fmt::Display,
    ) -> Result<(), TestCaseError> {
        prop_assert!(out.is_empty(), "{} produced {:?}", what, out);
        prop_assert_eq!(snapshot, &before(&self.h), "{} changed the machine", what);
        Ok(())
    }

    fn step(&mut self, step: Step) -> Result<(), TestCaseError> {
        let was_open = self.h.machine.is_open();
        match step {
            Step::Progress => {
                let pending_join = self.h.machine.pending().iter().find_map(|(r, p)| match p {
                    Pending::Join { channel, .. } => Some((*r, *channel)),
                    Pending::Ack { .. } => None,
                });
                match (self.h.machine.conn(), pending_join) {
                    (ConnState::Disconnected | ConnState::GaveUp, _) => {
                        return self.step(Step::Connect);
                    }
                    (ConnState::Connecting { .. }, _) => return self.step(Step::Connected),
                    (ConnState::Backoff { .. }, _) => {
                        let by = self.h.machine.poll_timeout().map_or(0, |at| {
                            u64::try_from(at.saturating_sub(self.h.now).as_millis()).unwrap_or(0)
                        });
                        return self.step(Step::Advance(by));
                    }
                    (ConnState::Open { .. }, Some((reference, channel))) => {
                        let topic = self
                            .h
                            .machine
                            .channel(channel)
                            .expect("joining")
                            .topic
                            .clone();
                        let msg = PhoenixMessage {
                            event: "phx_reply".to_string(),
                            topic,
                            payload: json!({"status": "ok", "response": {}}),
                            msg_ref: Some(reference.to_string()),
                            join_ref: Some(reference.to_string()),
                        };
                        self.frame(msg)?;
                    }
                    (ConnState::Open { .. }, None) => {
                        return self.step(Step::AckHeartbeat { stale: false });
                    }
                }
            }
            Step::Connect => {
                let attaches = initial_connect_in_flight(self.h.machine.conn());
                let (op, _) = self.command(|op| Command::Connect { op })?;
                if attaches {
                    prop_assert_eq!(
                        self.h.completions_of(op),
                        0,
                        "connect during an initial connect completed at once"
                    );
                    self.o.connect_waiters.push(op);
                }
            }
            Step::Disconnect => {
                self.command(|op| Command::Disconnect { op })?;
                prop_assert_eq!(self.h.machine.conn(), &ConnState::Disconnected);
                prop_assert_eq!(self.h.machine.poll_timeout(), None);
            }
            Step::Connected => {
                self.input(Rec::Connected, Kind::Other)?;
            }
            Step::ConnectFailed => {
                self.input(Rec::ConnectFailed, Kind::Other)?;
            }
            Step::Lost(reason) => {
                self.input(Rec::Lost(reason), Kind::Other)?;
            }
            Step::AckHeartbeat { stale } => {
                let last = self.o.last_heartbeat.clone();
                let reference = match (&last, stale) {
                    (Some(r), false) => r.clone(),
                    (Some(r), true) => format!("0{r}"),
                    (None, _) => "1".to_string(),
                };
                let msg = PhoenixMessage {
                    event: "phx_reply".to_string(),
                    topic: "phoenix".to_string(),
                    payload: json!({"status": "ok", "response": {}}),
                    msg_ref: Some(reference),
                    join_ref: None,
                };
                let (snapshot, out) = self.frame(msg)?;
                if stale || !was_open {
                    self.silent(&snapshot, &out, "stale heartbeat ack")?;
                } else {
                    prop_assert!(out.is_empty(), "heartbeat ack produced {:?}", out);
                }
            }
            Step::Advance(by) => {
                let target = self.h.now + ms(by);
                let mut fired = 0usize;
                let mut same_instant = 0usize;
                let max_fired = usize::try_from(by)
                    .unwrap_or(usize::MAX / 4)
                    .saturating_mul(4)
                    .saturating_add(64);
                while let Some(at) = self.h.machine.poll_timeout() {
                    if at > target {
                        break;
                    }
                    let prev = self.h.now;
                    self.h.now = at.max(self.h.now);
                    if self.h.now == prev {
                        same_instant += 1;
                        prop_assert!(
                            same_instant < 32,
                            "zero-progress deadline storm at {:?}",
                            self.h.now
                        );
                    } else {
                        same_instant = 0;
                    }
                    self.input(Rec::Timeout, Kind::Timeout)?;
                    fired += 1;
                    prop_assert!(fired <= max_fired, "deadline storm ({fired} > {max_fired})");
                }
                self.h.now = target;
            }
            Step::LateTimeout(by) => {
                self.h.now += ms(by);
                self.input(Rec::Timeout, Kind::Timeout)?;
            }
            Step::Skew(by) => self.h.now += ms(by),
            Step::Observe(token) => {
                let (snapshot, out) = self.input(Rec::Observe(token), Kind::Other)?;
                // Observing only records the token: it syncs on the heartbeat.
                prop_assert!(out.is_empty(), "observing produced {:?}", out);
                prop_assert_eq!(&snapshot.channels, &before(&self.h).channels);
            }
            Step::Subscribe {
                topic,
                join,
                bindings,
                timeout_ms,
            } => {
                let topic = TOPICS[topic].to_string();
                self.command(|op| Command::Subscribe {
                    op,
                    topic,
                    join,
                    bindings,
                    timeout: ms(timeout_ms),
                })?;
            }
            Step::Unsubscribe(index) => {
                let channel = self.o.pick(index);
                let (op, out) = self.command(|op| Command::Unsubscribe { op, channel })?;
                // Idempotent and immediate.
                prop_assert!(self.h.machine.channel(channel).is_none());
                let completed = out.iter().any(|o| {
                    matches!(o, Output::Complete { op: got, result: Ok(OpOk::Unit) } if *got == op)
                });
                prop_assert!(completed, "unsubscribe did not complete Ok: {:?}", out);
            }
            Step::Broadcast { channel, event } => {
                let channel = self.o.pick(channel);
                let payload = json!({"n": self.o.requests.len()});
                self.command(|op| Command::Broadcast {
                    op,
                    channel,
                    event,
                    payload,
                })?;
            }
            Step::Track(index) => {
                let channel = self.o.pick(index);
                self.command(|op| Command::Track {
                    op,
                    channel,
                    payload: json!({"k": 1}),
                })?;
            }
            Step::Untrack(index) => {
                let channel = self.o.pick(index);
                self.command(|op| Command::Untrack { op, channel })?;
            }
            Step::SetAuth(token) => {
                self.command(|op| Command::SetAuth { op, token })?;
            }
            Step::UpdateToken(index, token) => {
                let channel = self.o.pick(index);
                self.command(|op| Command::UpdateChannelToken { op, channel, token })?;
            }
            Step::JoinReply {
                topic,
                which,
                answer,
            } => {
                let topic = TOPICS[topic];
                let Some(join) = self.o.join_of(&self.h, topic, which) else {
                    return Ok(());
                };
                let stale = join.join_ref != current_join_ref(&self.h, topic);
                let (status, response) = match answer {
                    Answer::Ok => ("ok", json!({})),
                    Answer::OkIds(k) => (
                        "ok",
                        json!({"postgres_changes": [
                            {"id": 10 + k, "event": "INSERT", "schema": "public", "table": "a"},
                            {"id": 20 + k, "event": "*", "schema": "public", "table": "b"},
                        ]}),
                    ),
                    Answer::Mismatch => (
                        "ok",
                        json!({"postgres_changes": [
                            {"id": 1, "event": "*", "schema": "public", "table": "zzz"}
                        ]}),
                    ),
                    Answer::Error => ("error", json!({"reason": "nope"})),
                };
                let msg = PhoenixMessage {
                    event: "phx_reply".to_string(),
                    topic: topic.to_string(),
                    payload: json!({"status": status, "response": response}),
                    msg_ref: join.msg_ref.clone(),
                    join_ref: join.join_ref.clone(),
                };
                let (snapshot, out) = self.frame(msg)?;
                if stale || !was_open {
                    self.silent(&snapshot, &out, "stale join reply")?;
                }
                prop_assert!(
                    !out.iter().any(|o| matches!(o, Output::Dispatch { .. })),
                    "a join reply dispatched"
                );
            }
            Step::Reply { request, ok, bogus } => {
                let reference = if bogus || self.o.requests.is_empty() {
                    "424243".to_string()
                } else {
                    request
                        .get(&self.o.requests)
                        .msg_ref
                        .clone()
                        .expect("requests have refs")
                };
                let waiting = reference
                    .parse::<u64>()
                    .ok()
                    .and_then(|r| self.h.machine.pending().get(&r).cloned());
                let msg = PhoenixMessage {
                    event: "phx_reply".to_string(),
                    topic: TOPICS[0].to_string(),
                    payload: json!({"status": if ok { "ok" } else { "error" }, "response": {}}),
                    msg_ref: Some(reference),
                    join_ref: None,
                };
                let (snapshot, out) = self.frame(msg)?;
                match waiting {
                    Some(Pending::Ack { op, .. }) if was_open => {
                        prop_assert_eq!(out.len(), 1, "{:?}", out);
                        let completed = match &out[0] {
                            Output::Complete { op: got, result } if *got == op => {
                                if ok {
                                    matches!(result, Ok(OpOk::Unit))
                                } else {
                                    matches!(result, Err(RealtimeError::ServerError(_)))
                                }
                            }
                            _ => false,
                        };
                        prop_assert!(completed, "ack reply produced {:?}", out);
                    }
                    Some(Pending::Join { .. }) => {
                        return Err(TestCaseError::fail("a request ref is a pending join"));
                    }
                    _ => self.silent(&snapshot, &out, "reply nothing waits for")?,
                }
            }
            Step::PhxError { topic, which } => {
                let topic = TOPICS[topic];
                let Some(join) = self.o.join_of(&self.h, topic, which) else {
                    return Ok(());
                };
                let stale = join.join_ref != current_join_ref(&self.h, topic);
                let msg = PhoenixMessage {
                    event: "phx_error".to_string(),
                    topic: topic.to_string(),
                    payload: json!({"reason": "crash"}),
                    msg_ref: None,
                    join_ref: join.join_ref.clone(),
                };
                let (snapshot, out) = self.frame(msg)?;
                if stale || !was_open {
                    self.silent(&snapshot, &out, "stale phx_error")?;
                }
            }
            Step::PhxClose { topic, which, bare } => {
                let topic = TOPICS[topic];
                let Some(join) = self.o.join_of(&self.h, topic, which) else {
                    return Ok(());
                };
                let stale = !bare && join.join_ref != current_join_ref(&self.h, topic);
                let msg = PhoenixMessage {
                    event: "phx_close".to_string(),
                    topic: topic.to_string(),
                    payload: json!({}),
                    msg_ref: None,
                    join_ref: if bare { None } else { join.join_ref.clone() },
                };
                let target = self.h.channel_id(topic);
                let (snapshot, out) = self.frame(msg)?;
                if stale || !was_open {
                    self.silent(&snapshot, &out, "stale phx_close")?;
                } else if let Some(id) = target {
                    prop_assert!(
                        self.h.machine.channel(id).is_none(),
                        "phx_close kept {:?}",
                        id
                    );
                }
            }
            Step::Data { topic, jr, data } => {
                let topic = TOPICS[topic];
                let join_ref = match jr {
                    Jr::Current => current_join_ref(&self.h, topic),
                    Jr::Stale => self
                        .o
                        .join_of(&self.h, topic, Which::Stale)
                        .and_then(|j| j.join_ref),
                    Jr::Absent => None,
                };
                let (event, payload) = match data {
                    Data::Broadcast { event, payload } => {
                        let mut p = json!({"type": "broadcast"});
                        if let Some(event) = event {
                            p["event"] = json!(event);
                        }
                        if let Some(payload) = payload {
                            p["payload"] = payload;
                        }
                        ("broadcast", p)
                    }
                    Data::Pg {
                        ids,
                        change_type,
                        wrapped,
                    } => {
                        let data = json!({"schema": "public", "table": "a", "type": change_type, "record": {"x": 1}});
                        let mut p = if wrapped { json!({"data": data}) } else { data };
                        if let Some(ids) = ids {
                            p["ids"] = ids;
                        }
                        ("postgres_changes", p)
                    }
                    Data::PgMalformed => (
                        "postgres_changes",
                        json!({"data": {"table": "a", "type": "INSERT"}}),
                    ),
                    Data::PresenceState(p) => ("presence_state", p),
                    Data::PresenceDiff(p) => ("presence_diff", p),
                    Data::System { error, message } => {
                        let mut p =
                            json!({"status": if error { "error" } else { "ok" }, "extension": "x"});
                        if let Some(message) = message {
                            p["message"] = json!(message);
                        }
                        ("system", p)
                    }
                };
                let routed = was_open && self.h.channel_id(topic).is_some();
                let msg = PhoenixMessage {
                    event: event.to_string(),
                    topic: topic.to_string(),
                    payload,
                    msg_ref: None,
                    join_ref,
                };
                let (snapshot, out) = self.frame(msg)?;
                if !routed {
                    self.silent(&snapshot, &out, "unroutable data frame")?;
                } else {
                    // Data frames never move a channel or the connection.
                    let after = before(&self.h);
                    prop_assert_eq!(&snapshot.conn, &after.conn);
                    prop_assert_eq!(&snapshot.pending, &after.pending);
                    for (id, facts) in &snapshot.channels {
                        prop_assert_eq!(Some(facts.state), after.channels.get(id).map(|f| f.state));
                    }
                }
            }
            Step::Garbage(msg) => {
                let (snapshot, out) = self.frame(msg)?;
                if !was_open {
                    self.silent(&snapshot, &out, "frame while not open")?;
                }
            }
        }
        Ok(())
    }
}

/// Replay `trace` on a fresh machine; returns its canonical output log.
fn replay(config: &RealtimeConfig, trace: &[(Now, Rec)]) -> Vec<String> {
    let mut m = Machine::new(config);
    let mut log = Vec::new();
    for (now, rec) in trace {
        apply(&mut m, *now, rec.clone());
        while let Some(output) = m.poll_output() {
            log.push(canon(&output));
        }
        log.push(format!("poll_timeout {:?}", m.poll_timeout()));
    }
    log
}

fn run(config: RealtimeConfig, steps: Vec<Step>) -> Result<(), TestCaseError> {
    let mut r = Run {
        h: Harness::new(&config),
        o: Oracle::default(),
        config: config.clone(),
    };
    for step in steps {
        r.step(step)?;
    }

    // Flush: a final Disconnect completes whatever is still pending; then
    // every op completed exactly once and nothing is live.
    r.command(|op| Command::Disconnect { op })?;
    prop_assert_eq!(r.h.machine.conn(), &ConnState::Disconnected);
    prop_assert_eq!(r.h.machine.poll_timeout(), None);
    prop_assert!(r.h.machine.pending().is_empty());
    let unclosed: BTreeSet<ChannelId> =
        r.h.machine
            .channels()
            .values()
            .filter(|sm| sm.state != ChannelState::Closed || sm.subscribe_op.is_some())
            .map(|sm| sm.id)
            .collect();
    prop_assert!(
        unclosed.is_empty(),
        "live channels after disconnect: {:?}",
        unclosed
    );
    for (op, results) in &r.h.completions {
        prop_assert_eq!(results.len(), 1, "{:?} completed {:?}", op, results);
    }

    // Determinism: the same inputs give byte-identical outputs.
    let again = replay(&config, &r.o.trace);
    prop_assert_eq!(again.len(), r.o.log.len(), "replay output count");
    for (i, (a, b)) in r.o.log.iter().zip(&again).enumerate() {
        prop_assert_eq!(a, b, "replay diverged at output {}", i);
    }
    Ok(())
}

proptest! {
    #![proptest_config(super::proptest_config(192))]

    /// Every input kind interleaved on one machine keeps every invariant,
    /// completes every operation exactly once and is deterministic (see
    /// the module docs).
    #[test]
    fn whole_machine_invariants(
        config in arb_config(),
        steps in prop::collection::vec(arb_step(), 1..150),
    ) {
        run(config, steps)?;
    }
}
