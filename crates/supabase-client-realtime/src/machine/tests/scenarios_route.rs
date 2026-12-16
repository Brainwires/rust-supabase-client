//! Routing scenarios (brief §6 "Routing" and "Broadcast send"):
//! deterministic ports of every routing scenario of
//! `tests/protocol_regressions.rs` and `tests/hardening.rs`, each with the
//! exact output sequence. The old test a scenario ports is named in its doc
//! comment. A `Dispatch` stands for one callback invocation of the old
//! client, in the order the old client invoked them; callback panics are
//! the driver's business (phase 4), so the panic tests port as ordering
//! tests.

// On wasm32 these scenarios run under `wasm-bindgen-test` in Node
// (`make wasm-test-machine`); the import shadows the built-in `#[test]`.
#[cfg(target_arch = "wasm32")]
use wasm_bindgen_test::wasm_bindgen_test as test;

use serde_json::{json, Value};

use super::harness::{ms, secs, spec, Harness, JOIN_TIMEOUT};
use crate::error::RealtimeError;
use crate::machine::{
    BindingSpec, ChannelId, Command, DispatchEvent, JoinSpec, LostReason, OpId, OpOk, SnapshotDelta,
};
use crate::types::{
    BroadcastConfig, ChannelState, PhoenixMessage, PostgresChangePayload, PostgresChangesEvent,
    PostgresChangesFilter, PresenceMeta, PresenceState, SubscriptionStatus,
};

// ── Helpers ───────────────────────────────────────────────────────────────────

/// A connected machine with the default config.
fn open() -> Harness {
    let mut h = Harness::with_defaults();
    h.connect_ok();
    h
}

/// Subscribe to `realtime:<name>` with `join` and `bindings`, and have the
/// server accept the join with `response`; asserts the exact outputs.
fn join_with(
    h: &mut Harness,
    name: &str,
    join: JoinSpec,
    bindings: Vec<BindingSpec>,
    response: Value,
) -> (ChannelId, PhoenixMessage) {
    let topic = format!("realtime:{name}");
    let op = h.subscribe_with(&topic, join, bindings, JOIN_TIMEOUT);
    let frame = h.expect_join(&topic);
    h.expect_nothing();
    let id = h.channel_id(&topic).expect("registered");
    h.reply_ok(&frame, response);
    h.expect_status(id, SubscriptionStatus::Subscribed);
    assert_eq!(h.expect_subscribed(op), id);
    h.expect_nothing();
    (id, frame)
}

/// A spec with `broadcast.ack` on.
fn ack_spec() -> JoinSpec {
    JoinSpec {
        broadcast: BroadcastConfig {
            ack: true,
            self_send: false,
            replay: None,
        },
        ..spec()
    }
}

/// `postgres_changes` filters and their bindings, one binding per filter.
fn pg_spec(
    filters: Vec<(PostgresChangesFilter, PostgresChangesEvent)>,
) -> (JoinSpec, Vec<BindingSpec>) {
    let bindings = filters
        .iter()
        .enumerate()
        .map(|(filter_index, (_, event))| BindingSpec::PostgresChanges {
            filter_index,
            event: *event,
        })
        .collect();
    let filters = filters.into_iter().map(|(f, e)| f.event(e)).collect();
    (
        JoinSpec {
            postgres_changes: filters,
            ..spec()
        },
        bindings,
    )
}

fn broadcast_binding(event: &str) -> BindingSpec {
    BindingSpec::Broadcast {
        event: event.to_string(),
    }
}

/// A server frame without `ref`.
fn push(h: &mut Harness, event: &str, topic: &str, payload: Value, join_ref: Option<&str>) {
    h.server_frame(event, topic, payload, None, join_ref);
}

/// The hardening suite's `broadcast_frame`.
fn broadcast_frame(h: &mut Harness, topic: &str, event: &str, payload: Value) {
    push(
        h,
        "broadcast",
        topic,
        json!({"event": event, "payload": payload, "type": "broadcast"}),
        None,
    );
}

/// The hardening suite's `pg_frame`.
fn pg_frame(h: &mut Harness, topic: &str, ids: Option<Value>, data: Value, join_ref: Option<&str>) {
    let mut payload = json!({ "data": data });
    if let Some(ids) = ids {
        payload["ids"] = ids;
    }
    push(h, "postgres_changes", topic, payload, join_ref);
}

/// The hardening suite's `change`.
fn change(kind: &str, record: Value, old_record: Value) -> Value {
    json!({
        "schema": "public", "table": "messages", "commit_timestamp": "2024-01-01T00:00:00Z",
        "type": kind,
        "columns": [{"name": "id", "type": "int8"}, {"name": "body", "type": "text"}],
        "record": record, "old_record": old_record, "errors": null,
    })
}

fn broadcast_payload(event: DispatchEvent) -> Value {
    match event {
        DispatchEvent::Broadcast(payload) => payload,
        other => panic!("expected a broadcast dispatch, got {other:?}"),
    }
}

fn pg_change(event: DispatchEvent) -> PostgresChangePayload {
    match event {
        DispatchEvent::PostgresChange(change) => change,
        other => panic!("expected a postgres_changes dispatch, got {other:?}"),
    }
}

fn refs(metas: &[PresenceMeta]) -> Vec<String> {
    metas.iter().filter_map(|m| m.phx_ref.clone()).collect()
}

/// `key -> sorted phx_refs` of a presence state (the old `state_refs`).
fn state_refs(state: &PresenceState) -> Vec<(String, Vec<String>)> {
    let mut v: Vec<_> = state
        .iter()
        .map(|(k, metas)| {
            let mut r = refs(metas);
            r.sort();
            (k.clone(), r)
        })
        .collect();
    v.sort();
    v
}

fn pe(key: &str, r: &[&str]) -> (String, Vec<String>) {
    (key.to_string(), r.iter().map(|s| s.to_string()).collect())
}

/// A presence dispatch in a comparable form: `("join" | "leave", key,
/// refs)` or `("sync", "", sorted keys)`.
type Tag = (&'static str, String, Vec<String>);

/// The [`Tag`] of a presence dispatch.
fn presence_tag(event: &DispatchEvent) -> Tag {
    match event {
        DispatchEvent::PresenceJoin(key, metas) => ("join", key.clone(), refs(metas)),
        DispatchEvent::PresenceLeave(key, metas) => ("leave", key.clone(), refs(metas)),
        DispatchEvent::PresenceSync(state) => {
            let mut keys: Vec<String> = state.keys().cloned().collect();
            keys.sort();
            ("sync", String::new(), keys)
        }
        other => panic!("expected a presence dispatch, got {other:?}"),
    }
}

fn tag(kind: &'static str, key: &str, items: &[&str]) -> Tag {
    (
        kind,
        key.to_string(),
        items.iter().map(|s| s.to_string()).collect(),
    )
}

/// The presence dispatches at the front of the log, as `(binding, tag)`.
fn presence_dispatches(h: &mut Harness, id: ChannelId) -> Vec<(u32, Tag)> {
    h.take_dispatches()
        .into_iter()
        .map(|(channel, binding, event)| {
            assert_eq!(channel, id);
            (binding, presence_tag(&event))
        })
        .collect()
}

fn presence_of(h: &Harness, id: ChannelId) -> PresenceState {
    h.machine.channel(id).expect("registered").presence.clone()
}

/// The presence snapshots collected so far, as `state_refs`.
fn presence_snapshots(h: &mut Harness) -> Vec<Vec<(String, Vec<String>)>> {
    h.take_channel_snapshots()
        .into_iter()
        .filter_map(|delta| match delta {
            SnapshotDelta::Presence { state, .. } => Some(state_refs(&state)),
            _ => None,
        })
        .collect()
}

/// Issue a `Broadcast` command.
fn send_broadcast(h: &mut Harness, channel: ChannelId, event: &str, payload: Value) -> OpId {
    let event = event.to_string();
    h.command(|op| Command::Broadcast {
        op,
        channel,
        event,
        payload,
    })
}

/// Lose the connection (EOF) and reconnect after the first backoff (1 s);
/// leaves the rejoin `phx_join` of every channel in the log.
fn lose_and_reconnect(h: &mut Harness) {
    h.drop_connection(LostReason::Eof);
    h.expect_snapshot_connected(false);
    h.expect_close_socket();
    h.expect_nothing();
    h.advance(secs(1));
    h.expect_open_socket();
    h.expect_nothing();
    h.connected();
    h.expect_snapshot_connected(true);
}

// ── postgres_changes ──────────────────────────────────────────────────────────

/// `postgres_changes_decode_and_route_by_event_type` (hardening): without
/// server ids, the event type alone routes; every field decodes.
#[test]
fn pg_decode_and_route_by_event_type() {
    let mut h = open();
    let f = || PostgresChangesFilter::new("public", "messages");
    let (join, bindings) = pg_spec(vec![
        (f(), PostgresChangesEvent::All),
        (f(), PostgresChangesEvent::Insert),
        (f(), PostgresChangesEvent::Update),
        (f(), PostgresChangesEvent::Delete),
    ]);
    let (id, _) = join_with(&mut h, "db", join, bindings, json!({}));
    let t = "realtime:db";

    pg_frame(
        &mut h,
        t,
        None,
        change("INSERT", json!({"id": 1, "body": "hi"}), json!({})),
        None,
    );
    pg_change(h.expect_dispatch(id, 0));
    let insert = pg_change(h.expect_dispatch(id, 1));
    h.expect_nothing();
    pg_frame(
        &mut h,
        t,
        None,
        change(
            "UPDATE",
            json!({"id": 1, "body": "edited"}),
            json!({"id": 1}),
        ),
        None,
    );
    pg_change(h.expect_dispatch(id, 0));
    let update = pg_change(h.expect_dispatch(id, 2));
    h.expect_nothing();
    pg_frame(
        &mut h,
        t,
        None,
        change("DELETE", Value::Null, json!({"id": 1})),
        None,
    );
    pg_change(h.expect_dispatch(id, 0));
    let delete = pg_change(h.expect_dispatch(id, 3));
    h.expect_nothing();

    assert_eq!(insert.change_type, "INSERT");
    assert_eq!(insert.schema, "public");
    assert_eq!(insert.table, "messages");
    assert_eq!(
        insert.commit_timestamp.as_deref(),
        Some("2024-01-01T00:00:00Z")
    );
    let cols: Vec<(String, String)> = insert
        .columns
        .iter()
        .map(|c| (c.name.clone(), c.column_type.clone()))
        .collect();
    assert_eq!(
        cols,
        vec![
            ("id".to_string(), "int8".to_string()),
            ("body".to_string(), "text".to_string())
        ]
    );
    assert_eq!(insert.record, Some(json!({"id": 1, "body": "hi"})));
    assert_eq!(insert.old_record, Some(json!({})));
    assert_eq!(insert.errors, None);
    assert_eq!(update.change_type, "UPDATE");
    assert_eq!(update.record, Some(json!({"id": 1, "body": "edited"})));
    assert_eq!(update.old_record, Some(json!({"id": 1})));
    assert_eq!(delete.change_type, "DELETE");
    assert_eq!(delete.record, None);
    assert_eq!(delete.old_record, Some(json!({"id": 1})));
    h.assert_all_ops_completed_once();
}

/// `postgres_changes_minimal_and_unwrapped_payloads` (hardening): optional
/// fields may be missing; without the `data` wrapper the payload itself is
/// the change; `errors` passes through.
#[test]
fn pg_minimal_and_unwrapped_payloads() {
    let mut h = open();
    let (join, bindings) = pg_spec(vec![(
        PostgresChangesFilter::new("public", "t"),
        PostgresChangesEvent::All,
    )]);
    let (id, _) = join_with(&mut h, "db", join, bindings, json!({}));
    let t = "realtime:db";

    pg_frame(
        &mut h,
        t,
        None,
        json!({"schema": "public", "table": "t", "type": "INSERT"}),
        None,
    );
    let minimal = pg_change(h.expect_dispatch(id, 0));
    h.expect_nothing();
    push(
        &mut h,
        "postgres_changes",
        t,
        json!({"schema": "public", "table": "t", "type": "UPDATE",
               "record": {"id": 2}, "errors": ["denied column"]}),
        None,
    );
    let unwrapped = pg_change(h.expect_dispatch(id, 0));
    h.expect_nothing();

    assert_eq!(minimal.change_type, "INSERT");
    assert!(minimal.columns.is_empty());
    assert_eq!(minimal.commit_timestamp, None);
    assert_eq!(minimal.record, None);
    assert_eq!(minimal.old_record, None);
    assert_eq!(unwrapped.change_type, "UPDATE");
    assert_eq!(unwrapped.record, Some(json!({"id": 2})));
    assert_eq!(unwrapped.errors, Some(json!(["denied column"])));
}

/// `postgres_changes_id_routing_and_mismatched_ids` (hardening): with
/// server ids known, a change reaches the bindings whose id it carries and
/// whose event matches; unknown, absent or non-numeric ids reach none.
#[test]
fn pg_id_routing_and_mismatched_ids() {
    let mut h = open();
    let (join, bindings) = pg_spec(vec![
        (
            PostgresChangesFilter::new("public", "a"),
            PostgresChangesEvent::Insert,
        ),
        (
            PostgresChangesFilter::new("public", "a"),
            PostgresChangesEvent::Delete,
        ),
        (
            PostgresChangesFilter::new("public", "b"),
            PostgresChangesEvent::All,
        ),
    ]);
    let (id, _) = join_with(
        &mut h,
        "db",
        join,
        bindings,
        json!({"postgres_changes": [
            {"id": 101, "event": "INSERT", "schema": "public", "table": "a"},
            {"id": 102, "event": "DELETE", "schema": "public", "table": "a"},
            {"id": 103, "event": "*", "schema": "public", "table": "b"},
        ]}),
    );
    let t = "realtime:db";
    let ins = change("INSERT", json!({"id": 1}), Value::Null);

    // Ids of both table-a bindings: only the INSERT one fires.
    pg_frame(&mut h, t, Some(json!([101, 102])), ins.clone(), None);
    h.expect_dispatch(id, 0);
    h.expect_nothing();
    // Unknown id, no ids, non-numeric ids: nobody.
    pg_frame(&mut h, t, Some(json!([999])), ins.clone(), None);
    pg_frame(&mut h, t, None, ins.clone(), None);
    pg_frame(&mut h, t, Some(json!(["101"])), ins.clone(), None);
    h.expect_nothing();
    // Ids of a and b: both bindings that match the event, in binding order.
    pg_frame(&mut h, t, Some(json!([103, 101])), ins, None);
    h.expect_dispatch(id, 0);
    h.expect_dispatch(id, 2);
    h.expect_nothing();
}

/// `postgres_changes_server_echo_normalization_and_short_list` (hardening),
/// routing half: the ids of a normalized echo route (the join half is in
/// `scenarios_channel`).
#[test]
fn pg_server_echo_normalized_ids_route() {
    let mut h = open();
    let (join, bindings) = pg_spec(vec![
        (
            PostgresChangesFilter::schema_only("public"),
            PostgresChangesEvent::Insert,
        ),
        (
            PostgresChangesFilter::new("public", "t"),
            PostgresChangesEvent::Update,
        ),
    ]);
    let (id, _) = join_with(
        &mut h,
        "ok",
        join,
        bindings,
        json!({"postgres_changes": [
            {"id": 7, "event": "insert", "schema": "public", "table": "*", "filter": ""},
            {"id": 8, "event": "update", "schema": "public", "table": "t"},
        ]}),
    );
    pg_frame(
        &mut h,
        "realtime:ok",
        Some(json!([7])),
        change("INSERT", json!({}), Value::Null),
        None,
    );
    h.expect_dispatch(id, 0);
    h.expect_nothing();
}

/// `postgres_changes_routing_survives_rejoin` (protocol_regressions): the
/// rejoin's reply brings new server ids and routing follows them; the old
/// ids no longer route. A change naming the first join's `join_ref` is still
/// routed, by the current ids (old-client parity).
#[test]
fn pg_routing_survives_rejoin() {
    let mut h = open();
    let (join, bindings) = pg_spec(vec![
        (
            PostgresChangesFilter::new("public", "a"),
            PostgresChangesEvent::All,
        ),
        (
            PostgresChangesFilter::new("public", "b"),
            PostgresChangesEvent::All,
        ),
    ]);
    let (id, first) = join_with(
        &mut h,
        "db",
        join,
        bindings,
        json!({"postgres_changes": [
            {"id": 11, "event": "*", "schema": "public", "table": "a"},
            {"id": 12, "event": "*", "schema": "public", "table": "b"},
        ]}),
    );
    lose_and_reconnect(&mut h);
    let rejoin = h.expect_join("realtime:db");
    h.expect_nothing();
    h.reply_ok(
        &rejoin,
        json!({"postgres_changes": [
            {"id": 21, "event": "*", "schema": "public", "table": "a"},
            {"id": 22, "event": "*", "schema": "public", "table": "b"},
        ]}),
    );
    h.expect_status(id, SubscriptionStatus::Subscribed);
    h.expect_nothing();

    let data = json!({
        "schema": "public", "table": "b", "commit_timestamp": "2024-01-01T00:00:00Z",
        "type": "INSERT", "columns": [], "record": {"id": 1}, "old_record": null, "errors": null
    });
    pg_frame(
        &mut h,
        "realtime:db",
        Some(json!([22])),
        data.clone(),
        rejoin.join_ref.as_deref(),
    );
    h.expect_dispatch(id, 1);
    h.expect_nothing();
    // The first join's ids are gone.
    pg_frame(
        &mut h,
        "realtime:db",
        Some(json!([12])),
        data.clone(),
        rejoin.join_ref.as_deref(),
    );
    h.expect_nothing();
    // The first join's join_ref does not filter a data frame.
    pg_frame(
        &mut h,
        "realtime:db",
        Some(json!([22])),
        data,
        first.join_ref.as_deref(),
    );
    h.expect_dispatch(id, 1);
    h.expect_nothing();
}

/// `postgres_changes_event_right_after_join_reply_is_routed`
/// (protocol_regressions): the id map is in place as soon as the reply is
/// handled, so a change right behind it is routed.
#[test]
fn pg_event_right_after_join_reply_is_routed() {
    let mut h = open();
    let (join_spec, bindings) = pg_spec(vec![
        (
            PostgresChangesFilter::new("public", "a"),
            PostgresChangesEvent::All,
        ),
        (
            PostgresChangesFilter::new("public", "b"),
            PostgresChangesEvent::All,
        ),
    ]);
    let op = h.subscribe_with("realtime:db", join_spec, bindings, JOIN_TIMEOUT);
    let join = h.expect_join("realtime:db");
    let id = h.channel_id("realtime:db").unwrap();
    h.reply_ok(
        &join,
        json!({"postgres_changes": [
            {"id": 11, "event": "*", "schema": "public", "table": "a"},
            {"id": 12, "event": "*", "schema": "public", "table": "b"},
        ]}),
    );
    pg_frame(
        &mut h,
        "realtime:db",
        Some(json!([12])),
        json!({
            "schema": "public", "table": "b", "type": "INSERT", "columns": [],
            "commit_timestamp": "2024-01-01T00:00:00Z", "record": {"id": 1},
            "old_record": null, "errors": null
        }),
        join.join_ref.as_deref(),
    );
    h.expect_status(id, SubscriptionStatus::Subscribed);
    assert_eq!(h.expect_subscribed(op), id);
    h.expect_dispatch(id, 1);
    h.expect_nothing();
}

/// `postgres_changes_filter_matrix` (protocol_regressions): ids × event
/// types × filters, every frame dispatched in order.
#[test]
fn pg_filter_matrix() {
    let mut h = open();
    let (join_spec, bindings) = pg_spec(vec![
        (
            PostgresChangesFilter::new("public", "a"),
            PostgresChangesEvent::Insert,
        ),
        (
            PostgresChangesFilter::new("public", "b").with_filter("id=eq.1"),
            PostgresChangesEvent::All,
        ),
        (
            PostgresChangesFilter::new("other_schema", "c"),
            PostgresChangesEvent::Update,
        ),
    ]);
    let (id, join) = join_with(
        &mut h,
        "db",
        join_spec,
        bindings,
        json!({"postgres_changes": [
            {"id": 101, "event": "INSERT", "schema": "public", "table": "a"},
            {"id": 102, "event": "*", "schema": "public", "table": "b", "filter": "id=eq.1"},
            {"id": 103, "event": "UPDATE", "schema": "other_schema", "table": "c"},
        ]}),
    );
    assert_eq!(
        join.payload["config"]["postgres_changes"],
        json!([
            {"event": "INSERT", "schema": "public", "table": "a"},
            {"event": "*", "schema": "public", "table": "b", "filter": "id=eq.1"},
            {"event": "UPDATE", "schema": "other_schema", "table": "c"},
        ])
    );
    let frames: [(Value, &str, &str, &str, u32); 11] = [
        (json!([101]), "public", "a", "INSERT", 1),
        (json!([102]), "public", "b", "UPDATE", 2),
        (json!([102]), "public", "b", "DELETE", 3),
        (json!([103]), "other_schema", "c", "UPDATE", 4),
        (json!([102, 103]), "public", "b", "UPDATE", 5),
        (json!([999]), "public", "a", "INSERT", 6),
        (Value::Null, "public", "a", "INSERT", 7),
        (json!([101]), "public", "a", "UPDATE", 8),
        (json!([103]), "other_schema", "c", "DELETE", 9),
        (json!([]), "public", "b", "INSERT", 10),
        (json!([103]), "other_schema", "c", "UPDATE", 11),
    ];
    for (ids, schema, table, kind, n) in frames {
        let data = json!({
            "schema": schema, "table": table, "type": kind, "columns": [],
            "commit_timestamp": "2024-01-01T00:00:00Z", "record": {"id": 1, "n": n},
            "old_record": null, "errors": null
        });
        let ids = (!ids.is_null()).then_some(ids);
        pg_frame(&mut h, "realtime:db", ids, data, join.join_ref.as_deref());
    }
    let got: Vec<(u32, String, String, Value)> = h
        .take_dispatches()
        .into_iter()
        .map(|(channel, binding, event)| {
            assert_eq!(channel, id);
            let p = pg_change(event);
            (
                binding,
                format!("{}.{}", p.schema, p.table),
                p.change_type,
                p.record.unwrap_or(Value::Null)["n"].clone(),
            )
        })
        .collect();
    h.expect_nothing();
    let row = |b: u32, t: &str, k: &str, n: u32| (b, t.to_string(), k.to_string(), json!(n));
    assert_eq!(
        got,
        vec![
            row(0, "public.a", "INSERT", 1),
            row(1, "public.b", "UPDATE", 2),
            row(1, "public.b", "DELETE", 3),
            row(2, "other_schema.c", "UPDATE", 4),
            row(1, "public.b", "UPDATE", 5),
            row(2, "public.b", "UPDATE", 5),
            row(2, "other_schema.c", "UPDATE", 11),
        ]
    );
}

/// `postgres_changes_schema_mismatch_and_unknown_topic` (hardening), with
/// the old frames' `join_ref: null`: frames for a topic without a channel
/// reach nothing (the join half is in `scenarios_channel`).
#[test]
fn frames_for_an_unknown_topic_reach_nothing() {
    let mut h = open();
    let (id, _) = join_with(
        &mut h,
        "sync",
        spec(),
        vec![
            broadcast_binding("*"),
            BindingSpec::System,
            BindingSpec::PresenceSync,
        ],
        json!({}),
    );
    h.take_channel_snapshots();
    for event in [
        "postgres_changes",
        "broadcast",
        "presence_state",
        "presence_diff",
        "phx_close",
        "phx_error",
        "system",
    ] {
        push(&mut h, event, "realtime:nobody", json!({}), None);
        h.expect_nothing();
    }
    assert_eq!(h.channel_state(id), Some(ChannelState::Joined));
    assert!(h.take_channel_snapshots().is_empty());
}

// ── Broadcast send ────────────────────────────────────────────────────────────

/// `broadcast_frame_shape_without_ack` (hardening): the exact frame with
/// the channel's join_ref; without ack the op completes right after the
/// Send; refs increase.
#[test]
fn broadcast_frame_shape_without_ack() {
    let mut h = open();
    let (id, join) = join_with(&mut h, "room", spec(), vec![], json!({}));
    let op = send_broadcast(&mut h, id, "cursor", json!({"x": 1, "y": 2}));
    let b = h.expect_sent("broadcast", "realtime:room");
    assert_eq!(h.expect_complete_ok(op), OpOk::Unit);
    h.expect_nothing();
    assert_eq!(b.join_ref, join.join_ref);
    assert_eq!(
        b.payload,
        json!({"event": "cursor", "payload": {"x": 1, "y": 2}, "type": "broadcast"})
    );
    let r1: u64 = b.msg_ref.unwrap().parse().unwrap();
    let op = send_broadcast(&mut h, id, "cursor", json!({}));
    let b2 = h.expect_sent("broadcast", "realtime:room");
    assert_eq!(h.expect_complete_ok(op), OpOk::Unit);
    let r2: u64 = b2.msg_ref.unwrap().parse().unwrap();
    assert!(r2 > r1, "refs increase: {r1} then {r2}");
    assert!(h.machine.pending().is_empty(), "no ack pending without ack");
    h.assert_all_ops_completed_once();
}

/// `broadcast_ack_ok_error_and_timeout` (hardening): `ok` succeeds, an
/// `error` reply is a `ServerError` with the reason, no reply is an
/// `AckTimeout` of exactly the channel timeout; a late reply is harmless
/// and the channel still works.
#[test]
fn broadcast_ack_ok_error_and_timeout() {
    let mut h = open();
    let timeout = ms(300);
    let topic = "realtime:room";
    let op = h.subscribe_with(topic, ack_spec(), vec![], timeout);
    let join = h.expect_join(topic);
    let id = h.channel_id(topic).unwrap();
    h.reply_ok(&join, json!({}));
    h.expect_status(id, SubscriptionStatus::Subscribed);
    h.expect_subscribed(op);

    // ok
    let op = send_broadcast(&mut h, id, "e", json!({"n": 1}));
    let b = h.expect_sent("broadcast", topic);
    h.expect_nothing();
    h.reply_ok(&b, json!({}));
    assert_eq!(h.expect_complete_ok(op), OpOk::Unit);
    h.expect_nothing();

    // error with reason
    let op = send_broadcast(&mut h, id, "e", json!({}));
    let b = h.expect_sent("broadcast", topic);
    h.reply_error(&b, json!({"reason": "rate limited"}));
    assert!(matches!(
        h.expect_complete_err(op),
        RealtimeError::ServerError(r) if r == "rate limited"
    ));
    h.expect_nothing();

    // timeout, at exactly the channel timeout
    let op = send_broadcast(&mut h, id, "e", json!({}));
    let late = h.expect_sent("broadcast", topic);
    h.advance(timeout - ms(1));
    h.expect_nothing();
    h.advance(ms(1));
    assert!(matches!(
        h.expect_complete_err(op),
        RealtimeError::AckTimeout(d) if d == timeout
    ));
    h.expect_nothing();
    assert!(h.machine.pending().is_empty());

    // A late reply for the timed-out broadcast finds no waiter.
    h.reply_ok(&late, json!({}));
    h.expect_nothing();
    let op = send_broadcast(&mut h, id, "again", json!({}));
    h.expect_sent("broadcast", topic);
    h.reply_ok(&late, json!({}));
    h.expect_nothing();
    assert_eq!(h.completions_of(op), 0, "only its own reply completes it");
    let op2 = h.disconnect();
    h.log.clear();
    assert_eq!(
        h.completions[&op],
        vec!["Err(ConnectionClosed)".to_string()]
    );
    assert_eq!(h.completions_of(op2), 1);
    h.assert_all_ops_completed_once();
}

/// `broadcast_ack_waits_for_reply_and_times_out` (protocol_regressions):
/// the join carries `broadcast.ack`; the op waits for the reply, and times
/// out after the channel timeout (400 ms).
#[test]
fn broadcast_ack_waits_for_reply_and_times_out() {
    let mut h = open();
    let topic = "realtime:room";
    let op = h.subscribe_with(topic, ack_spec(), vec![], ms(400));
    let join = h.expect_join(topic);
    assert_eq!(join.payload["config"]["broadcast"]["ack"], true);
    let id = h.channel_id(topic).unwrap();
    h.reply_ok(&join, json!({}));
    h.expect_status(id, SubscriptionStatus::Subscribed);
    h.expect_subscribed(op);

    let op = send_broadcast(&mut h, id, "e", json!({"n": 1}));
    let b = h.expect_sent("broadcast", topic);
    assert!(b.msg_ref.is_some());
    assert_eq!(b.payload["payload"]["n"], 1);
    h.advance(ms(399));
    h.expect_nothing();
    assert_eq!(h.completions_of(op), 0, "waits for the reply");
    h.reply_ok(&b, json!({}));
    h.expect_complete_ok(op);

    let start = h.now;
    let op = send_broadcast(&mut h, id, "e", json!({"n": 2}));
    h.expect_sent("broadcast", topic);
    h.advance(secs(1));
    assert!(matches!(
        h.expect_complete_err(op),
        RealtimeError::AckTimeout(_)
    ));
    h.expect_nothing();
    assert_eq!(
        h.completions[&op],
        vec![format!("Err(AckTimeout({:?}))", ms(400))]
    );
    // It fired at start + 400 ms: the next deadline is the heartbeat.
    assert!(h.now >= start + ms(400));
}

/// `broadcast_ack_fails_when_connection_goes_away` (hardening): a pending
/// ack fails with `ConnectionClosed` when the connection is lost and when
/// `Disconnect` closes it.
#[test]
fn broadcast_ack_fails_on_lost_and_on_disconnect() {
    let mut h = open();
    let topic = "realtime:room";
    let op = h.subscribe_with(topic, ack_spec(), vec![], JOIN_TIMEOUT);
    let join = h.expect_join(topic);
    let id = h.channel_id(topic).unwrap();
    h.reply_ok(&join, json!({}));
    h.expect_status(id, SubscriptionStatus::Subscribed);
    h.expect_subscribed(op);

    let op = send_broadcast(&mut h, id, "e", json!({}));
    h.expect_sent("broadcast", topic);
    h.drop_connection(LostReason::Eof);
    h.expect_snapshot_connected(false);
    h.expect_close_socket();
    assert!(matches!(
        h.expect_complete_err(op),
        RealtimeError::ConnectionClosed
    ));
    h.expect_nothing();

    h.advance(secs(1));
    h.expect_open_socket();
    h.connected();
    h.expect_snapshot_connected(true);
    let rejoin = h.expect_join(topic);
    h.reply_ok(&rejoin, json!({}));
    h.expect_status(id, SubscriptionStatus::Subscribed);
    h.expect_nothing();

    let op = send_broadcast(&mut h, id, "e", json!({}));
    let b = h.expect_sent("broadcast", topic);
    assert_eq!(b.join_ref, rejoin.join_ref, "the rejoin's join_ref");
    let disconnect = h.disconnect();
    h.expect_snapshot_connected(false);
    h.expect_close_socket();
    h.expect_status(id, SubscriptionStatus::Closed);
    assert!(matches!(
        h.expect_complete_err(op),
        RealtimeError::ConnectionClosed
    ));
    h.expect_complete_ok(disconnect);
    h.expect_nothing();
    assert!(h.machine.timers().is_empty());
    h.assert_all_ops_completed_once();
}

/// `broadcast_falls_back_to_http_when_not_joined` (protocol_regressions)
/// and `broadcast_on_errored_channel_uses_http` (hardening): a channel
/// that cannot push (Closed by `Disconnect`, Errored, rejoining, Joined
/// while reconnecting, unregistered) completes with `UseHttp` and sends
/// nothing; the handle does the HTTP request.
#[test]
fn broadcast_falls_back_to_http_whenever_the_channel_cannot_push() {
    let mut h = open();
    let (id, join) = join_with(&mut h, "room", spec(), vec![], json!({}));

    // Errored (still connected): a phx_error for the current join.
    h.phx_error("realtime:room", join.join_ref.as_deref(), "unknown");
    h.expect_status_error(
        id,
        SubscriptionStatus::ChannelError,
        "Server error: unknown",
    );
    h.expect_nothing();
    assert_eq!(h.channel_state(id), Some(ChannelState::Errored));
    let op = send_broadcast(&mut h, id, "hello", json!({"a": true}));
    assert_eq!(h.expect_complete_ok(op), OpOk::UseHttp);
    h.expect_nothing();

    // Rejoining (Joining).
    h.advance(secs(1));
    let rejoin = h.expect_join("realtime:room");
    let op = send_broadcast(&mut h, id, "hello", json!({}));
    assert_eq!(h.expect_complete_ok(op), OpOk::UseHttp);
    h.expect_nothing();
    h.reply_ok(&rejoin, json!({}));
    h.expect_status(id, SubscriptionStatus::Subscribed);

    // Joined but the connection is gone (backoff).
    h.drop_connection(LostReason::Eof);
    h.log.clear();
    assert_eq!(h.channel_state(id), Some(ChannelState::Joined));
    let op = send_broadcast(&mut h, id, "hello", json!({}));
    assert_eq!(h.expect_complete_ok(op), OpOk::UseHttp);
    h.expect_nothing();

    // Closed by Disconnect (still registered).
    let d = h.disconnect();
    h.expect_status(id, SubscriptionStatus::Closed);
    h.expect_complete_ok(d);
    assert_eq!(h.channel_state(id), Some(ChannelState::Closed));
    let op = send_broadcast(&mut h, id, "hello", json!({"x": 1}));
    assert_eq!(h.expect_complete_ok(op), OpOk::UseHttp);
    h.expect_nothing();

    // Unregistered.
    let u = h.unsubscribe(id);
    h.expect_complete_ok(u);
    let op = send_broadcast(&mut h, id, "hello", json!({}));
    assert_eq!(h.expect_complete_ok(op), OpOk::UseHttp);
    h.expect_nothing();
    h.assert_all_ops_completed_once();
}

/// An ack in flight outlives its channel, as in the old client (the ack
/// waited on its reply sender, not on the channel): after `Unsubscribe`
/// the reply still completes it, and so does its deadline.
#[test]
fn a_pending_ack_outlives_unsubscribe() {
    let mut h = open();
    let topic = "realtime:room";
    let op = h.subscribe_with(topic, ack_spec(), vec![], ms(500));
    let join = h.expect_join(topic);
    let id = h.channel_id(topic).unwrap();
    h.reply_ok(&join, json!({}));
    h.log.clear();
    assert_eq!(h.completions_of(op), 1);

    let a = send_broadcast(&mut h, id, "e", json!({}));
    let ba = h.expect_sent("broadcast", topic);
    let b = send_broadcast(&mut h, id, "e", json!({}));
    h.expect_sent("broadcast", topic);
    let u = h.unsubscribe(id);
    h.expect_leave(topic, join.join_ref.as_deref().unwrap());
    h.expect_status(id, SubscriptionStatus::Closed);
    h.expect_complete_ok(u);
    h.expect_nothing();
    assert_eq!(h.machine.pending().len(), 2);

    h.reply_ok(&ba, json!({}));
    assert_eq!(h.expect_complete_ok(a), OpOk::Unit);
    h.advance(ms(500));
    assert!(matches!(
        h.expect_complete_err(b),
        RealtimeError::AckTimeout(d) if d == ms(500)
    ));
    h.expect_nothing();
    h.assert_all_ops_completed_once();
}

// ── Incoming broadcast ────────────────────────────────────────────────────────

/// `incoming_broadcast_matching` (hardening): case-insensitive event match,
/// `*` wildcard, non-matching bindings skipped, a missing inner payload
/// delivered as `{}`; bindings in registration order.
#[test]
fn incoming_broadcast_matching() {
    let mut h = open();
    join_with(
        &mut h,
        "room",
        spec(),
        vec![broadcast_binding("Cursor-Move"), broadcast_binding("*")],
        json!({}),
    );
    let t = "realtime:room";
    broadcast_frame(&mut h, t, "cursor-move", json!({"x": 1}));
    broadcast_frame(&mut h, t, "CURSOR-MOVE", json!({"x": 2}));
    broadcast_frame(&mut h, t, "other", json!({"x": 3}));
    push(
        &mut h,
        "broadcast",
        t,
        json!({"event": "cursor-move"}),
        None,
    );
    let got: Vec<(u32, Value)> = h
        .take_dispatches()
        .into_iter()
        .map(|(_, b, e)| (b, broadcast_payload(e)))
        .collect();
    h.expect_nothing();
    assert_eq!(
        got,
        vec![
            (0, json!({"x": 1})),
            (1, json!({"x": 1})),
            (0, json!({"x": 2})),
            (1, json!({"x": 2})),
            (1, json!({"x": 3})),
            (0, json!({})),
            (1, json!({})),
        ]
    );
}

/// `panicking_callback_does_not_kill_the_reader` (protocol_regressions):
/// every broadcast reaches each matching binding, in order (the panic
/// containment itself is the driver's).
#[test]
fn every_broadcast_reaches_each_matching_binding_in_order() {
    let mut h = open();
    let (id, join) = join_with(
        &mut h,
        "room",
        spec(),
        vec![broadcast_binding("boom"), broadcast_binding("*")],
        json!({}),
    );
    for event in ["boom", "BOOM", "other"] {
        push(
            &mut h,
            "broadcast",
            "realtime:room",
            json!({"type": "broadcast", "event": event, "payload": {}}),
            join.join_ref.as_deref(),
        );
    }
    let bindings: Vec<u32> = h.take_dispatches().into_iter().map(|(_, b, _)| b).collect();
    assert_eq!(bindings, vec![0, 1, 0, 1, 1]);
    h.expect_nothing();
    assert!(h.machine.is_open());
    assert_eq!(h.channel_state(id), Some(ChannelState::Joined));
}

// ── Presence ──────────────────────────────────────────────────────────────────

/// `presence_state_decode_and_resync` (hardening): metas decode (phx_ref,
/// phx_ref_prev, flattened data); a second full state yields joins and
/// leaves relative to the first; each state publishes a presence snapshot
/// before its dispatches.
#[test]
fn presence_state_decode_and_resync() {
    let mut h = open();
    let (id, _) = join_with(
        &mut h,
        "lobby",
        JoinSpec {
            presence: crate::types::PresenceConfig {
                key: String::new(),
                enabled: true,
            },
            ..spec()
        },
        vec![
            BindingSpec::PresenceJoin,
            BindingSpec::PresenceLeave,
            BindingSpec::PresenceSync,
        ],
        json!({}),
    );
    let t = "realtime:lobby";
    push(
        &mut h,
        "presence_state",
        t,
        json!({
            "alice": {"metas": [{"phx_ref": "a1", "phx_ref_prev": "a0", "online_at": 5}]},
            "bob": {"metas": [{"phx_ref": "b1"}, {"phx_ref": "b2"}]},
        }),
        None,
    );
    assert_eq!(
        presence_dispatches(&mut h, id),
        vec![
            (0, tag("join", "alice", &["a1"])),
            (0, tag("join", "bob", &["b1", "b2"])),
            (2, tag("sync", "", &["alice", "bob"])),
        ]
    );
    h.expect_nothing();
    assert_eq!(
        presence_snapshots(&mut h),
        vec![vec![pe("alice", &["a1"]), pe("bob", &["b1", "b2"])]]
    );
    let state = presence_of(&h, id);
    let alice = &state["alice"][0];
    assert_eq!(alice.phx_ref.as_deref(), Some("a1"));
    assert_eq!(alice.phx_ref_prev.as_deref(), Some("a0"));
    assert_eq!(alice.data["online_at"], 5);

    push(
        &mut h,
        "presence_state",
        t,
        json!({
            "bob": {"metas": [{"phx_ref": "b2"}, {"phx_ref": "b3"}]},
            "carol": {"metas": [{"phx_ref": "c1"}]},
        }),
        None,
    );
    assert_eq!(
        presence_dispatches(&mut h, id),
        vec![
            (0, tag("join", "bob", &["b3"])),
            (0, tag("join", "carol", &["c1"])),
            (1, tag("leave", "alice", &["a1"])),
            (1, tag("leave", "bob", &["b1"])),
            (2, tag("sync", "", &["bob", "carol"])),
        ]
    );
    h.expect_nothing();
    assert_eq!(
        state_refs(&presence_of(&h, id)),
        vec![pe("bob", &["b2", "b3"]), pe("carol", &["c1"])]
    );
}

/// `presence_diff_replace_remove_and_unknown_leave` (hardening): a re-sent
/// phx_ref replaces instead of duplicating; a leave that empties a key
/// removes it; a leave for an unknown key is still reported.
#[test]
fn presence_diff_replace_remove_and_unknown_leave() {
    let mut h = open();
    let (id, _) = join_with(
        &mut h,
        "lobby",
        spec(),
        vec![BindingSpec::PresenceJoin, BindingSpec::PresenceLeave],
        json!({}),
    );
    let t = "realtime:lobby";
    push(
        &mut h,
        "presence_state",
        t,
        json!({"u": {"metas": [{"phx_ref": "1", "v": 1}]}}),
        None,
    );
    push(
        &mut h,
        "presence_diff",
        t,
        json!({"joins": {"u": {"metas": [{"phx_ref": "1", "v": 2}]}}, "leaves": {}}),
        None,
    );
    assert_eq!(
        presence_dispatches(&mut h, id),
        vec![(0, tag("join", "u", &["1"])), (0, tag("join", "u", &["1"]))]
    );
    let state = presence_of(&h, id);
    assert_eq!(state["u"].len(), 1);
    assert_eq!(state["u"][0].data["v"], 2);

    push(
        &mut h,
        "presence_diff",
        t,
        json!({"joins": {}, "leaves": {
            "u": {"metas": [{"phx_ref": "1"}]},
            "ghost": {"metas": [{"phx_ref": "g"}]},
        }}),
        None,
    );
    assert_eq!(
        presence_dispatches(&mut h, id),
        vec![
            (1, tag("leave", "ghost", &["g"])),
            (1, tag("leave", "u", &["1"]))
        ]
    );
    h.expect_nothing();
    assert!(presence_of(&h, id).is_empty());
    assert_eq!(presence_snapshots(&mut h).last(), Some(&vec![]));
}

/// `presence_diffs_buffered_after_rejoin_until_new_state` (hardening):
/// after a rejoin, diffs wait for the new join's state and are applied on
/// top of it; the state survives the rejoin meanwhile.
#[test]
fn presence_diffs_buffered_after_rejoin_until_new_state() {
    let mut h = open();
    let (id, _) = join_with(
        &mut h,
        "lobby",
        spec(),
        vec![BindingSpec::PresenceJoin],
        json!({}),
    );
    let t = "realtime:lobby";
    push(
        &mut h,
        "presence_state",
        t,
        json!({"a": {"metas": [{"phx_ref": "a1"}]}}),
        None,
    );
    assert_eq!(
        presence_dispatches(&mut h, id),
        vec![(0, tag("join", "a", &["a1"]))]
    );

    lose_and_reconnect(&mut h);
    let rejoin = h.expect_join(t);
    h.reply_ok(&rejoin, json!({}));
    h.expect_status(id, SubscriptionStatus::Subscribed);
    h.expect_nothing();

    push(
        &mut h,
        "presence_diff",
        t,
        json!({"joins": {"b": {"metas": [{"phx_ref": "b1"}]}}, "leaves": {}}),
        None,
    );
    h.expect_nothing();
    assert!(
        presence_snapshots(&mut h).len() == 1,
        "buffered: no new snapshot"
    );
    assert_eq!(state_refs(&presence_of(&h, id)), vec![pe("a", &["a1"])]);

    push(
        &mut h,
        "presence_state",
        t,
        json!({"a": {"metas": [{"phx_ref": "a1"}]}}),
        None,
    );
    assert_eq!(
        presence_dispatches(&mut h, id),
        vec![(0, tag("join", "b", &["b1"]))]
    );
    h.expect_nothing();
    assert_eq!(
        state_refs(&presence_of(&h, id)),
        vec![pe("a", &["a1"]), pe("b", &["b1"])]
    );
    assert!(h.machine.channel(id).unwrap().pending_diffs.is_empty());
}

/// `presence_diff_before_state_is_buffered` (protocol_regressions): a diff
/// before the first state is buffered; the state then dispatches its sync
/// first (binding order) and the joins of the state, then those of the
/// buffered diff; a live diff afterwards syncs again.
#[test]
fn presence_diff_before_state_is_buffered() {
    let mut h = open();
    let (id, join) = join_with(
        &mut h,
        "room",
        spec(),
        vec![BindingSpec::PresenceSync, BindingSpec::PresenceJoin],
        json!({}),
    );
    let t = "realtime:room";
    let jr = join.join_ref.as_deref();
    push(
        &mut h,
        "presence_diff",
        t,
        json!({"joins": {"u1": {"metas": [{"phx_ref": "r1"}]}}, "leaves": {}}),
        jr,
    );
    h.expect_nothing();
    push(
        &mut h,
        "presence_state",
        t,
        json!({"u2": {"metas": [{"phx_ref": "r2"}]}}),
        jr,
    );
    assert_eq!(
        presence_dispatches(&mut h, id),
        vec![
            (0, tag("sync", "", &["u1", "u2"])),
            (1, tag("join", "u2", &["r2"])),
            (1, tag("join", "u1", &["r1"])),
        ]
    );
    h.expect_nothing();
    assert_eq!(presence_of(&h, id).len(), 2);

    push(
        &mut h,
        "presence_diff",
        t,
        json!({"joins": {"u3": {"metas": [{"phx_ref": "r3"}]}}, "leaves": {}}),
        jr,
    );
    assert_eq!(
        presence_dispatches(&mut h, id),
        vec![
            (0, tag("sync", "", &["u1", "u2", "u3"])),
            (1, tag("join", "u3", &["r3"])),
        ]
    );
    h.expect_nothing();
}

/// `presence_track_untrack_leave_and_callbacks` (protocol_regressions),
/// routing half (the track / untrack / leave frames are in
/// `scenarios_channel`): full state, diff, and a new full state that drops
/// a key, with sync / join / leave bindings.
#[test]
fn presence_state_diff_and_resync_callbacks() {
    let mut h = open();
    let (id, join) = join_with(
        &mut h,
        "lobby",
        JoinSpec {
            presence: crate::types::PresenceConfig {
                key: "user-1".to_string(),
                enabled: true,
            },
            ..spec()
        },
        vec![
            BindingSpec::PresenceSync,
            BindingSpec::PresenceJoin,
            BindingSpec::PresenceLeave,
        ],
        json!({}),
    );
    let t = "realtime:lobby";
    let jr = join.join_ref.as_deref();
    push(
        &mut h,
        "presence_state",
        t,
        json!({
            "user-1": {"metas": [{"phx_ref": "r1", "status": "online"}]},
            "user-2": {"metas": [{"phx_ref": "r2"}]},
        }),
        jr,
    );
    assert_eq!(
        presence_dispatches(&mut h, id),
        vec![
            (0, tag("sync", "", &["user-1", "user-2"])),
            (1, tag("join", "user-1", &["r1"])),
            (1, tag("join", "user-2", &["r2"])),
        ]
    );
    assert_eq!(
        presence_of(&h, id)["user-1"][0].data,
        json!({"status": "online"})
    );

    push(
        &mut h,
        "presence_diff",
        t,
        json!({
            "joins": {"user-3": {"metas": [{"phx_ref": "r3"}]}},
            "leaves": {"user-2": {"metas": [{"phx_ref": "r2"}]}},
        }),
        jr,
    );
    assert_eq!(
        presence_dispatches(&mut h, id),
        vec![
            (0, tag("sync", "", &["user-1", "user-3"])),
            (1, tag("join", "user-3", &["r3"])),
            (2, tag("leave", "user-2", &["r2"])),
        ]
    );

    push(
        &mut h,
        "presence_state",
        t,
        json!({"user-3": {"metas": [{"phx_ref": "r3"}]}}),
        jr,
    );
    assert_eq!(
        presence_dispatches(&mut h, id),
        vec![
            (0, tag("sync", "", &["user-3"])),
            (2, tag("leave", "user-1", &["r1"])),
        ]
    );
    h.expect_nothing();
    assert_eq!(
        state_refs(&presence_of(&h, id)),
        vec![pe("user-3", &["r3"])]
    );
}

/// `malformed_presence_frames_are_ignored` (hardening): a state that is
/// not an object is empty, entries without metas are skipped; a diff that
/// does not decode is dropped (not even buffered).
#[test]
fn malformed_presence_frames_are_ignored() {
    let mut h = open();
    let (id, _) = join_with(
        &mut h,
        "lobby",
        spec(),
        vec![BindingSpec::PresenceSync],
        json!({}),
    );
    let t = "realtime:lobby";
    push(&mut h, "presence_state", t, json!([1, 2]), None);
    assert_eq!(
        presence_dispatches(&mut h, id),
        vec![(0, tag("sync", "", &[]))]
    );
    push(
        &mut h,
        "presence_state",
        t,
        json!({"ok": {"metas": [{"phx_ref": "1"}]}, "bad": {"nometas": true}, "worse": 3}),
        None,
    );
    assert_eq!(
        presence_dispatches(&mut h, id),
        vec![(0, tag("sync", "", &["ok"]))]
    );
    push(&mut h, "presence_diff", t, json!({"joins": {}}), None);
    push(&mut h, "presence_diff", t, json!("x"), None);
    h.expect_nothing();
    assert_eq!(state_refs(&presence_of(&h, id)), vec![pe("ok", &["1"])]);
    assert!(h.machine.channel(id).unwrap().pending_diffs.is_empty());
}

// ── System ────────────────────────────────────────────────────────────────────

/// `system_messages_are_surfaced` (protocol_regressions): every system
/// message reaches the system bindings; an error status is reported as
/// `ChannelError` first, with the message, and the state does not change.
#[test]
fn system_messages_are_surfaced() {
    let mut h = open();
    let (id, join) = join_with(&mut h, "db", spec(), vec![BindingSpec::System], json!({}));
    h.take_channel_snapshots();
    let jr = join.join_ref.as_deref();
    let ok = json!({"status": "ok", "extension": "postgres_changes", "message": "Subscribed to PostgreSQL", "channel": "db"});
    let err = json!({"status": "error", "extension": "postgres_changes", "message": "Unable to subscribe to changes", "channel": "db"});
    push(&mut h, "system", "realtime:db", ok.clone(), jr);
    assert!(matches!(h.expect_dispatch(id, 0), DispatchEvent::System(p) if p == ok));
    h.expect_nothing();
    push(&mut h, "system", "realtime:db", err.clone(), jr);
    h.expect_status_error(
        id,
        SubscriptionStatus::ChannelError,
        "Server error: Unable to subscribe to changes",
    );
    assert!(matches!(h.expect_dispatch(id, 0), DispatchEvent::System(p) if p == err));
    h.expect_nothing();
    assert_eq!(h.channel_state(id), Some(ChannelState::Joined));
    assert!(h.take_channel_snapshots().is_empty(), "no state change");
}

/// `system_error_without_message_reports_payload` (hardening): without a
/// message, the error is the whole payload; the state stays Joined.
#[test]
fn system_error_without_message_reports_payload() {
    let mut h = open();
    let (id, _) = join_with(&mut h, "room", spec(), vec![BindingSpec::System], json!({}));
    let payload = json!({"status": "error", "extension": "postgres_changes"});
    push(&mut h, "system", "realtime:room", payload.clone(), None);
    h.expect_status_error(
        id,
        SubscriptionStatus::ChannelError,
        &format!("Server error: {payload}"),
    );
    assert!(matches!(h.expect_dispatch(id, 0), DispatchEvent::System(p) if p == payload));
    push(
        &mut h,
        "system",
        "realtime:room",
        json!({"status": "ok", "message": "subscribed"}),
        None,
    );
    h.expect_dispatch(id, 0);
    h.expect_nothing();
    assert_eq!(h.channel_state(id), Some(ChannelState::Joined));
}

// ── Every kind, stale and malformed frames ────────────────────────────────────

/// `panicking_callbacks_of_every_kind_are_contained` (hardening): the
/// dispatches and statuses a channel with every kind of binding gets, in
/// order (containment of the panics is the driver's).
#[test]
fn every_binding_kind_dispatches_in_order() {
    let mut h = open();
    let (pg, _) = pg_spec(vec![(
        PostgresChangesFilter::new("public", "t"),
        PostgresChangesEvent::All,
    )]);
    let (id, _) = join_with(
        &mut h,
        "room",
        pg,
        vec![
            BindingSpec::PostgresChanges {
                filter_index: 0,
                event: PostgresChangesEvent::All,
            },
            BindingSpec::PresenceSync,
            BindingSpec::PresenceJoin,
            BindingSpec::PresenceLeave,
            BindingSpec::System,
            broadcast_binding("__sync"),
        ],
        json!({}),
    );
    let t = "realtime:room";
    pg_frame(
        &mut h,
        t,
        None,
        change("INSERT", json!({}), Value::Null),
        None,
    );
    h.expect_dispatch(id, 0);
    push(
        &mut h,
        "presence_state",
        t,
        json!({"u": {"metas": [{"phx_ref": "1"}]}}),
        None,
    );
    assert_eq!(
        presence_dispatches(&mut h, id),
        vec![(1, tag("sync", "", &["u"])), (2, tag("join", "u", &["1"]))]
    );
    push(
        &mut h,
        "presence_diff",
        t,
        json!({"joins": {}, "leaves": {"u": {"metas": [{"phx_ref": "1"}]}}}),
        None,
    );
    assert_eq!(
        presence_dispatches(&mut h, id),
        vec![(1, tag("sync", "", &[])), (3, tag("leave", "u", &["1"]))]
    );
    push(
        &mut h,
        "system",
        t,
        json!({"status": "error", "message": "x"}),
        None,
    );
    h.expect_status_error(id, SubscriptionStatus::ChannelError, "Server error: x");
    h.expect_dispatch(id, 4);
    broadcast_frame(&mut h, t, "__sync", json!({}));
    h.expect_dispatch(id, 5);
    h.expect_nothing();
    assert!(presence_of(&h, id).is_empty());
}

/// Parity rule (old client, realtime-js `isMember`): `join_ref` filters
/// only lifecycle frames. After a rejoin, a `phx_error` / `phx_close` for
/// the older join (or a spelling the machine never sent) is ignored, while
/// broadcast, postgres_changes, system and presence frames that name it are
/// delivered as if current. Presence diffs are still buffered until a
/// `presence_state` arrives after the rejoin, whatever join that state
/// names; the state then marks the current join as synced.
#[test]
fn stale_join_ref_lifecycle_frames_are_ignored_and_data_frames_delivered() {
    let mut h = open();
    let (pg, _) = pg_spec(vec![(
        PostgresChangesFilter::new("public", "t"),
        PostgresChangesEvent::All,
    )]);
    let (id, first) = join_with(
        &mut h,
        "room",
        pg,
        vec![
            broadcast_binding("*"),
            BindingSpec::PostgresChanges {
                filter_index: 0,
                event: PostgresChangesEvent::All,
            },
            BindingSpec::PresenceSync,
            BindingSpec::System,
        ],
        json!({}),
    );
    let t = "realtime:room";
    push(
        &mut h,
        "presence_state",
        t,
        json!({"a": {"metas": [{"phx_ref": "a1"}]}}),
        None,
    );
    h.take_dispatches();
    lose_and_reconnect(&mut h);
    let rejoin = h.expect_join(t);
    h.reply_ok(&rejoin, json!({}));
    h.expect_status(id, SubscriptionStatus::Subscribed);
    h.expect_nothing();
    h.take_channel_snapshots();

    let old = first.join_ref.clone().unwrap();
    let current = rejoin.join_ref.clone().unwrap();
    assert_ne!(old, current);

    // Lifecycle frames for the older join (or a lenient spelling): ignored.
    for jr in [old.clone(), format!("0{current}"), format!("+{current}")] {
        h.phx_error(t, Some(&jr), "crash");
        h.phx_close(t, Some(&jr));
        h.expect_nothing();
    }
    assert_eq!(h.channel_state(id), Some(ChannelState::Joined));
    assert!(h.take_channel_snapshots().is_empty());

    // A diff before the rejoin's state is buffered, whatever it names.
    push(
        &mut h,
        "presence_diff",
        t,
        json!({"joins": {"y": {"metas": [{"phx_ref": "y1"}]}}, "leaves": {}}),
        Some(&current),
    );
    h.expect_nothing();
    assert_eq!(h.machine.channel(id).unwrap().pending_diffs.len(), 1);

    // Data frames naming the older join are delivered.
    for jr in [old.clone(), format!("0{current}"), "x".to_string()] {
        push(
            &mut h,
            "broadcast",
            t,
            json!({"event": "e", "payload": {}}),
            Some(&jr),
        );
        h.expect_dispatch(id, 0);
        push(
            &mut h,
            "postgres_changes",
            t,
            json!({"data": {"schema": "public", "table": "t", "type": "INSERT"}}),
            Some(&jr),
        );
        h.expect_dispatch(id, 1);
        push(
            &mut h,
            "system",
            t,
            json!({"status": "error", "message": "x"}),
            Some(&jr),
        );
        h.expect_status_error(id, SubscriptionStatus::ChannelError, "Server error: x");
        h.expect_dispatch(id, 3);
        h.expect_nothing();
    }
    assert_eq!(h.channel_state(id), Some(ChannelState::Joined));

    // A state naming the older join is applied (with the buffered diff) and
    // marks the current join as synced, as the old client did.
    push(
        &mut h,
        "presence_state",
        t,
        json!({"z": {"metas": [{"phx_ref": "z1"}]}}),
        Some(&old),
    );
    assert!(matches!(
        h.expect_dispatch(id, 2),
        DispatchEvent::PresenceSync(_)
    ));
    h.expect_nothing();
    assert_eq!(
        state_refs(&presence_of(&h, id)),
        vec![pe("y", &["y1"]), pe("z", &["z1"])]
    );
    let sm = h.machine.channel(id).unwrap();
    assert_eq!(sm.presence_join_ref, sm.join_ref);
    assert!(sm.pending_diffs.is_empty());

    // From now on diffs apply live, whatever join they name.
    push(
        &mut h,
        "presence_diff",
        t,
        json!({"joins": {}, "leaves": {"z": {"metas": [{"phx_ref": "z1"}]}}}),
        Some(&old),
    );
    assert!(matches!(
        h.expect_dispatch(id, 2),
        DispatchEvent::PresenceSync(_)
    ));
    h.expect_nothing();
    assert_eq!(state_refs(&presence_of(&h, id)), vec![pe("y", &["y1"])]);
}

/// `malformed_frames_do_not_kill_the_reader` (hardening): every bad frame
/// of the old test that the codec decodes reaches the machine and is
/// dropped (the rest never get past the driver's decoder; binary and ping
/// frames are transport-level). Nothing is dispatched, nothing reported,
/// the connection and the channel stay as they are and still carry a
/// broadcast.
#[test]
fn malformed_frames_are_dropped() {
    let mut h = open();
    let (pg, _) = pg_spec(vec![(
        PostgresChangesFilter::new("public", "t"),
        PostgresChangesEvent::All,
    )]);
    let (id, _) = join_with(
        &mut h,
        "room",
        pg,
        vec![
            BindingSpec::PostgresChanges {
                filter_index: 0,
                event: PostgresChangesEvent::All,
            },
            broadcast_binding("__sync"),
        ],
        json!({}),
    );
    let t = "realtime:room";

    let deep_array = "[".repeat(100_000);
    let deep_broadcast = format!(
        "{{\"event\":\"broadcast\",\"topic\":\"{t}\",\"ref\":null,\"payload\":{}{}}}",
        "{\"a\":".repeat(5_000),
        "}".repeat(5_000)
    );
    let raw: Vec<&str> = vec![
        "",
        "not json",
        "{",
        "[1,2,3]",
        "null",
        "42",
        "{\"event\":\"broadcast\"}",
        "{\"topic\":\"realtime:room\",\"payload\":{}}",
        "{\"event\":\"broadcast\",\"topic\":\"realtime:room\",\"ref\":null}",
        "{\"event\":1,\"topic\":\"realtime:room\",\"payload\":{},\"ref\":null}",
        "{\"event\":\"broadcast\",\"topic\":\"realtime:room\",\"payload\":{},\"ref\":7}",
        &deep_array,
        &deep_broadcast,
    ];
    let mut decoded = 0;
    for text in &raw {
        if let Ok(msg) = serde_json::from_str::<PhoenixMessage>(text) {
            decoded += 1;
            h.frame(msg);
            h.expect_nothing();
        }
    }
    let typed = vec![
        json!({"event": "phx_reply", "topic": t, "ref": null, "join_ref": null,
               "payload": {"status": "ok", "response": {}}}),
        json!({"event": "phx_reply", "topic": t, "ref": "999999", "join_ref": null,
               "payload": {"status": "ok", "response": {}}}),
        json!({"event": "phx_reply", "topic": "phoenix", "ref": "1", "join_ref": null,
               "payload": {"status": "ok", "response": {}}}),
        json!({"event": "something_new", "topic": t, "ref": null, "join_ref": null, "payload": {}}),
        json!({"event": "broadcast", "topic": t, "ref": null, "join_ref": null, "payload": "str"}),
        json!({"event": "postgres_changes", "topic": t, "ref": null, "join_ref": null,
               "payload": {"data": {"table": "t", "type": "INSERT"}}}),
        json!({"event": "postgres_changes", "topic": t, "ref": null, "join_ref": null,
               "payload": {"data": {"schema": 1, "table": "t", "type": "INSERT"}}}),
        json!({"event": "postgres_changes", "topic": t, "ref": null, "join_ref": null,
               "payload": {"ids": "not-an-array", "data":
                   {"schema": "public", "table": "t", "type": "INSERT", "columns": "bad"}}}),
        // Non-object payloads of every routed event.
        json!({"event": "presence_state", "topic": t, "ref": null, "join_ref": null, "payload": 7}),
        json!({"event": "presence_diff", "topic": t, "ref": null, "join_ref": null, "payload": null}),
        json!({"event": "system", "topic": t, "ref": null, "join_ref": null, "payload": "x"}),
        json!({"event": "postgres_changes", "topic": t, "ref": null, "join_ref": null, "payload": []}),
    ];
    let typed_count = typed.len();
    for frame in typed {
        let msg: PhoenixMessage = serde_json::from_value(frame).expect("typed frames decode");
        h.frame(msg);
        // A non-object `system` payload carries no error status (and there
        // is no system binding); a non-object state is an empty state (a
        // presence snapshot, no presence binding).
        h.expect_nothing();
    }
    assert!(presence_of(&h, id).is_empty());
    assert_eq!(decoded, 0, "the codec rejects every raw bad frame");
    assert_eq!(typed_count, 12);
    assert_eq!(h.channel_state(id), Some(ChannelState::Joined));
    assert!(h.machine.is_open());
    let op = send_broadcast(&mut h, id, "alive", json!({}));
    let b = h.expect_sent("broadcast", t);
    assert_eq!(b.payload["event"], "alive");
    h.expect_complete_ok(op);
    h.expect_nothing();
}
