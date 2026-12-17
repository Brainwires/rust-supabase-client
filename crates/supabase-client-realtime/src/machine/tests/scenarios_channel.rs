//! Channel lifecycle scenarios (brief §6 "Channel"): deterministic ports of
//! every join / rejoin / leave / token scenario of
//! `tests/protocol_regressions.rs` and `tests/hardening.rs`, each running
//! on the virtual clock with exact timestamps and exact output sequences.
//! The old test a scenario ports is named in its doc comment.
//!
//! Output order follows the old client's `notify_status` call order; the
//! channel snapshot deltas are checked once, in
//! `snapshots_precede_the_outputs_that_depend_on_them`.

// On wasm32 these scenarios run under `wasm-bindgen-test` in Node
// (`make wasm-test-machine`); the import shadows the built-in `#[test]`.
#[cfg(target_arch = "wasm32")]
use wasm_bindgen_test::wasm_bindgen_test as test;

use std::time::Duration;

use serde_json::json;

use super::harness::{ms, secs, spec, Harness, JOIN_TIMEOUT};
use crate::error::RealtimeError;
use crate::machine::{
    BindingSpec, ChannelId, ConnState, JoinSpec, LostReason, Output, SnapshotDelta,
};
use crate::types::{
    BroadcastConfig, ChannelState, PostgresChangesEvent, PostgresChangesFilter, PresenceConfig,
    RealtimeConfig, ReconnectConfig, SubscriptionStatus,
};

/// A connected machine with the default config.
fn open() -> Harness {
    let mut h = Harness::with_defaults();
    h.connect_ok();
    h
}

/// The default config with a flat reconnect / rejoin backoff of `delay`
/// (the old suites' 50 ms, here any value: the clock is virtual).
fn flat_backoff(delay: Duration, max_attempts: Option<u32>) -> RealtimeConfig {
    Harness::default_config().with_reconnect(
        ReconnectConfig::default()
            .with_intervals(vec![delay])
            .with_fallback(delay)
            .with_max_attempts(max_attempts),
    )
}

fn pg(filter: PostgresChangesFilter, event: PostgresChangesEvent) -> PostgresChangesFilter {
    filter.event(event)
}

fn pg_spec(filters: Vec<PostgresChangesFilter>) -> (JoinSpec, Vec<BindingSpec>) {
    let bindings = filters
        .iter()
        .enumerate()
        .map(|(filter_index, f)| BindingSpec::PostgresChanges {
            filter_index,
            event: match f.event.as_str() {
                "INSERT" => PostgresChangesEvent::Insert,
                "UPDATE" => PostgresChangesEvent::Update,
                "DELETE" => PostgresChangesEvent::Delete,
                _ => PostgresChangesEvent::All,
            },
        })
        .collect();
    (
        JoinSpec {
            postgres_changes: filters,
            ..spec()
        },
        bindings,
    )
}

fn pg_map(h: &Harness, id: ChannelId) -> Vec<(u64, usize)> {
    h.machine
        .channel(id)
        .unwrap()
        .pg_id_map
        .iter()
        .map(|(k, v)| (*k, *v))
        .collect()
}

/// Lose the connection and reconnect; returns nothing, leaves the log at
/// `Snapshot(Connected(true))` consumed and the rejoins pending.
fn lose_and_reconnect(h: &mut Harness) {
    h.drop_connection(LostReason::Eof);
    h.expect_snapshot_connected(false);
    h.expect_close_socket();
    h.expect_nothing();
    let ConnState::Backoff { until, .. } = *h.machine.conn() else {
        panic!("{:?}", h.machine.conn());
    };
    h.advance_to(until);
    h.expect_open_socket();
    h.connected();
    h.expect_snapshot_connected(true);
}

// ── Join frame ────────────────────────────────────────────────────────────────

/// `join_frame_carries_exact_config` (hardening).
#[test]
fn join_frame_carries_exact_config() {
    let mut h = open();
    let (mut join_spec, bindings) = pg_spec(vec![
        pg(
            PostgresChangesFilter::new("public", "messages").with_filter("room_id=eq.7"),
            PostgresChangesEvent::Insert,
        ),
        pg(
            PostgresChangesFilter::schema_only("audit"),
            PostgresChangesEvent::All,
        ),
    ]);
    join_spec.broadcast = BroadcastConfig {
        ack: true,
        self_send: true,
        replay: None,
    };
    let op = h.subscribe_with("realtime:db", join_spec, bindings, JOIN_TIMEOUT);
    let join = h.expect_join("realtime:db");
    h.expect_nothing();
    assert_eq!(
        join.payload,
        json!({
            "config": {
                "broadcast": {"ack": true, "self": true},
                "presence": {"key": "", "enabled": false},
                "postgres_changes": [
                    {"event": "INSERT", "schema": "public", "table": "messages", "filter": "room_id=eq.7"},
                    {"event": "*", "schema": "audit"},
                ],
                "private": false,
            },
            "access_token": "anon-key",
        })
    );
    let id = h.channel_id("realtime:db").unwrap();
    assert_eq!(h.channel_state(id), Some(ChannelState::Joining));
    assert_eq!(h.completions_of(op), 0);

    h.reply_ok(&join, json!({}));
    assert!(h
        .expect_status(id, SubscriptionStatus::Subscribed)
        .is_none());
    assert_eq!(h.expect_subscribed(op), id);
    h.expect_nothing();
    assert_eq!(h.channel_state(id), Some(ChannelState::Joined));
    assert_eq!(h.machine.channel(id).unwrap().topic, "realtime:db");
    h.assert_all_ops_completed_once();
}

/// `presence_key_and_presence_enabled_in_join_config` (hardening).
#[test]
fn presence_config_in_join_and_distinct_join_refs() {
    let mut h = open();
    let a = h.subscribe_with(
        "realtime:a",
        JoinSpec {
            presence: PresenceConfig {
                key: "user-1".to_string(),
                enabled: true,
            },
            ..spec()
        },
        vec![BindingSpec::PresenceSync],
        JOIN_TIMEOUT,
    );
    let join_a = h.expect_join("realtime:a");
    assert_eq!(
        join_a.payload["config"]["presence"],
        json!({"key": "user-1", "enabled": true})
    );
    h.reply_ok(&join_a, json!({}));
    h.log.clear();
    assert_eq!(h.completions_of(a), 1);

    let b = h.subscribe_with(
        "realtime:b",
        JoinSpec {
            presence: PresenceConfig {
                key: String::new(),
                enabled: true,
            },
            ..spec()
        },
        vec![],
        JOIN_TIMEOUT,
    );
    let join_b = h.expect_join("realtime:b");
    assert_eq!(
        join_b.payload["config"]["presence"],
        json!({"key": "", "enabled": true})
    );
    assert_ne!(
        join_a.join_ref, join_b.join_ref,
        "join refs are distinct per join"
    );
    h.reply_ok(&join_b, json!({}));
    h.log.clear();
    assert_eq!(h.completions_of(b), 1);
    h.assert_all_ops_completed_once();
}

/// `duplicate_topic_is_rejected_without_a_join` (hardening) and the
/// "topic still taken while the channel retries" half of
/// `subscribe_timeout_keeps_channel_and_rejoins` (protocol_regressions).
#[test]
fn duplicate_topic_completes_channel_already_exists_without_a_join() {
    let mut h = open();
    let (id, _) = h.join_ok("room");
    let dup = h.subscribe("room");
    match h.expect_complete_err(dup) {
        RealtimeError::ChannelAlreadyExists(topic) => assert_eq!(topic, "realtime:room"),
        other => panic!("{other:?}"),
    }
    h.expect_nothing();
    assert_eq!(h.topics(), vec!["realtime:room"]);
    assert_eq!(h.channel_state(id), Some(ChannelState::Joined));

    // Also while the channel is Joining and while it is Errored.
    let op = h.subscribe("other");
    let join = h.expect_join("realtime:other");
    let dup = h.subscribe("other");
    assert!(matches!(
        h.expect_complete_err(dup),
        RealtimeError::ChannelAlreadyExists(_)
    ));
    h.expect_nothing();
    h.advance(JOIN_TIMEOUT);
    h.log.clear();
    assert_eq!(h.completions_of(op), 1);
    assert_eq!(
        h.channel_state(h.channel_id("realtime:other").unwrap()),
        Some(ChannelState::Errored)
    );
    let dup = h.subscribe("other");
    assert!(matches!(
        h.expect_complete_err(dup),
        RealtimeError::ChannelAlreadyExists(_)
    ));
    h.expect_nothing();
    let _ = join;
    h.assert_all_ops_completed_once();
}

// ── Error replies ─────────────────────────────────────────────────────────────

/// `join_error_reply_reasons` (hardening).
#[test]
fn error_reply_reasons() {
    let mut h = open();
    for (response, expected) in [
        (
            json!({"reason": "unauthorized"}),
            "unauthorized".to_string(),
        ),
        (json!({"code": 42}), json!({"code": 42}).to_string()),
        (json!({}), "unknown".to_string()),
    ] {
        let op = h.subscribe("room");
        let join = h.expect_join("realtime:room");
        let id = h.channel_id("realtime:room").unwrap();
        h.reply_error(&join, response);
        h.expect_status_error(
            id,
            SubscriptionStatus::ChannelError,
            &format!("Server error: {expected}"),
        );
        match h.expect_complete_err(op) {
            RealtimeError::ServerError(reason) => assert_eq!(reason, expected),
            other => panic!("{other:?}"),
        }
        h.expect_nothing();
        assert!(h.topics().is_empty(), "a rejected join is unregistered");
        assert_eq!(h.channel_state(id), None);
    }
    h.assert_all_ops_completed_once();
}

/// `join_error_reply_fails_subscribe_without_retry` (protocol_regressions).
#[test]
fn error_reply_to_first_join_fails_subscribe_without_retry() {
    let mut h = Harness::new(&flat_backoff(ms(50), None));
    h.connect_ok();
    let op = h.subscribe("denied");
    let join = h.expect_join("realtime:denied");
    let id = h.channel_id("realtime:denied").unwrap();
    h.reply_error(&join, json!({"reason": "Unauthorized"}));
    h.expect_status_error(
        id,
        SubscriptionStatus::ChannelError,
        "Server error: Unauthorized",
    );
    assert!(matches!(
        h.expect_complete_err(op),
        RealtimeError::ServerError(reason) if reason == "Unauthorized"
    ));
    h.expect_nothing();
    assert!(h.topics().is_empty());

    // Many backoffs later: nothing was sent for the channel (only
    // heartbeats, which are acknowledged).
    for _ in 0..3 {
        h.advance(secs(25));
        let hb = h.expect_heartbeat();
        h.ack_heartbeat(&hb);
        h.expect_nothing();
    }
    h.assert_all_ops_completed_once();
}

// ── Waiting for postgres_changes ─────────────────────────────────────────────

/// A machine with a heartbeat interval longer than every wait below, so
/// only the channel's deadlines fire.
fn open_quiet() -> Harness {
    let mut h = Harness::new(&Harness::default_config().with_heartbeat_interval(secs(3600)));
    h.connect_ok();
    h
}

/// A `postgres_changes` spec on `public.t` that waits up to `wait` for the
/// server's confirmation.
fn waiting_pg_spec(wait: Duration) -> (JoinSpec, Vec<BindingSpec>) {
    let (join_spec, bindings) = pg_spec(vec![PostgresChangesFilter::new("public", "t")]);
    (
        JoinSpec {
            postgres_changes_wait: Some(wait),
            ..join_spec
        },
        bindings,
    )
}

/// A wait shorter than a millisecond is sent as 1 ms: the server rejects 0.
#[test]
fn postgres_changes_wait_sends_at_least_one_millisecond() {
    let mut h = open_quiet();
    let (join_spec, bindings) = waiting_pg_spec(Duration::ZERO);
    h.subscribe_with("realtime:db", join_spec, bindings, JOIN_TIMEOUT);
    let join = h.expect_join("realtime:db");
    assert_eq!(
        join.payload["config"]["postgres_changes_options"],
        json!({"wait": true, "timeout": 1})
    );
}

/// Without the option, the join sends no `postgres_changes_options` and its
/// timeout is the channel timeout: the default behaviour is unchanged.
#[test]
fn postgres_changes_wait_is_off_by_default() {
    let mut h = open_quiet();
    let (join_spec, bindings) = pg_spec(vec![PostgresChangesFilter::new("public", "t")]);
    h.subscribe_with("realtime:db", join_spec, bindings, JOIN_TIMEOUT);
    let join = h.expect_join("realtime:db");
    assert!(join.payload["config"]
        .get("postgres_changes_options")
        .is_none());
    assert_eq!(h.machine.poll_timeout(), Some(h.now + JOIN_TIMEOUT));
}

/// With the option, the join asks the server to hold its reply until the
/// bindings are live (`postgres_changes_options`, timeout in ms), and the
/// join timeout grows by that wait: the reply may come after the channel
/// timeout. The `ok` reply then confirms the subscription.
#[test]
fn postgres_changes_wait_sends_the_options_and_extends_the_join_timeout() {
    let mut h = open_quiet();
    let (join_spec, bindings) = waiting_pg_spec(secs(15));
    let op = h.subscribe_with("realtime:db", join_spec, bindings, JOIN_TIMEOUT);
    let join = h.expect_join("realtime:db");
    h.expect_nothing();
    assert_eq!(
        join.payload["config"]["postgres_changes_options"],
        json!({"wait": true, "timeout": 15000})
    );
    let id = h.channel_id("realtime:db").unwrap();
    assert_eq!(
        h.machine.poll_timeout(),
        Some(h.now + JOIN_TIMEOUT + secs(15))
    );

    // Past the channel timeout, the join still waits.
    h.advance(JOIN_TIMEOUT + secs(14));
    h.expect_nothing();
    assert_eq!(h.channel_state(id), Some(ChannelState::Joining));
    assert_eq!(h.completions_of(op), 0);

    h.reply_ok(
        &join,
        json!({"postgres_changes": [{"id": 7, "event": "*", "schema": "public", "table": "t"}]}),
    );
    h.expect_status(id, SubscriptionStatus::Subscribed);
    assert_eq!(h.expect_subscribed(op), id);
    h.expect_nothing();
    assert_eq!(h.channel_state(id), Some(ChannelState::Joined));
    assert_eq!(pg_map(&h, id), vec![(7, 0)]);
    h.assert_all_ops_completed_once();
}

/// The server refuses the join when it cannot confirm the bindings in time
/// ("subscription not confirmed" / server-side timeout in the spec): the
/// subscribe fails with the server's reason and is not retried, so the
/// caller never sees a false success.
#[test]
fn postgres_changes_wait_refused_by_the_server_fails_the_subscribe_without_retry() {
    let mut h = open_quiet();
    let (join_spec, bindings) = waiting_pg_spec(secs(15));
    let op = h.subscribe_with("realtime:db", join_spec, bindings, JOIN_TIMEOUT);
    let join = h.expect_join("realtime:db");
    let id = h.channel_id("realtime:db").unwrap();
    let reason = "PostgresChangesSubscribeTimeout: Timed out after 15000ms";
    h.reply_error(&join, json!({ "reason": reason }));
    h.expect_status_error(
        id,
        SubscriptionStatus::ChannelError,
        &format!("Server error: {reason}"),
    );
    assert!(matches!(
        h.expect_complete_err(op),
        RealtimeError::ServerError(r) if r == reason
    ));
    h.expect_nothing();
    assert!(h.topics().is_empty());

    h.advance(secs(60));
    h.expect_nothing();
    h.assert_all_ops_completed_once();
}

/// No reply at all within the channel timeout plus the wait: the join times
/// out like any other join (`TimedOut`, then a rejoin), and the rejoin asks
/// for the confirmation again.
#[test]
fn postgres_changes_wait_without_a_reply_times_out_and_the_rejoin_waits_again() {
    let mut h = open_quiet();
    let (join_spec, bindings) = waiting_pg_spec(secs(15));
    let op = h.subscribe_with("realtime:db", join_spec, bindings, JOIN_TIMEOUT);
    let join = h.expect_join("realtime:db");
    let id = h.channel_id("realtime:db").unwrap();

    h.advance(JOIN_TIMEOUT + secs(15) - ms(1));
    h.expect_nothing();
    h.advance(ms(1));
    h.expect_status(id, SubscriptionStatus::TimedOut);
    assert_eq!(h.expect_subscribed(op), id);
    h.expect_nothing();

    let at = h.machine.poll_timeout().expect("a rejoin is armed");
    h.advance_to(at);
    let rejoin = h.expect_join("realtime:db");
    assert_ne!(rejoin.join_ref, join.join_ref);
    assert_eq!(rejoin.payload, join.payload);
    assert_eq!(
        h.machine.poll_timeout(),
        Some(h.now + JOIN_TIMEOUT + secs(15))
    );
}

/// The option only applies to `postgres_changes` bindings: on a channel
/// without any, nothing is sent and the timeout is the channel timeout.
#[test]
fn postgres_changes_wait_without_postgres_changes_bindings_is_ignored() {
    let mut h = open_quiet();
    let join_spec = JoinSpec {
        postgres_changes_wait: Some(secs(15)),
        ..spec()
    };
    h.subscribe_with("realtime:room", join_spec, vec![], JOIN_TIMEOUT);
    let join = h.expect_join("realtime:room");
    assert!(join.payload["config"]
        .get("postgres_changes_options")
        .is_none());
    assert_eq!(h.machine.poll_timeout(), Some(h.now + JOIN_TIMEOUT));
}

// ── Binding validation ────────────────────────────────────────────────────────

/// `server_binding_mismatch_fails_subscribe` (protocol_regressions).
#[test]
fn binding_mismatch_on_first_join_errors_leaves_and_unregisters() {
    let mut h = open();
    let (join_spec, bindings) = pg_spec(vec![pg(
        PostgresChangesFilter::new("public", "a"),
        PostgresChangesEvent::Insert,
    )]);
    let op = h.subscribe_with("realtime:db", join_spec, bindings, JOIN_TIMEOUT);
    let join = h.expect_join("realtime:db");
    let id = h.channel_id("realtime:db").unwrap();
    h.reply_ok(
        &join,
        json!({"postgres_changes": [
            {"id": 11, "event": "INSERT", "schema": "public", "table": "b"},
        ]}),
    );
    h.expect_leave("realtime:db", join.join_ref.as_deref().unwrap());
    let error = h.expect_status(id, SubscriptionStatus::ChannelError);
    assert!(error.unwrap().to_string().contains("mismatch"));
    let err = h.expect_complete_err(op);
    assert!(err.to_string().contains("mismatch"), "{err}");
    h.expect_nothing();
    assert!(h.topics().is_empty());
    h.assert_all_ops_completed_once();
}

/// `postgres_changes_server_echo_normalization_and_short_list` (hardening):
/// the join half (the routing of the event is phase 3).
#[test]
fn server_echo_normalization_builds_the_id_map_and_a_short_list_is_a_mismatch() {
    let mut h = open();
    let (join_spec, bindings) = pg_spec(vec![
        pg(
            PostgresChangesFilter::schema_only("public"),
            PostgresChangesEvent::Insert,
        ),
        pg(
            PostgresChangesFilter::new("public", "t"),
            PostgresChangesEvent::Update,
        ),
    ]);
    let op = h.subscribe_with("realtime:ok", join_spec, bindings, JOIN_TIMEOUT);
    let join = h.expect_join("realtime:ok");
    let ok = h.channel_id("realtime:ok").unwrap();
    h.reply_ok(
        &join,
        json!({"postgres_changes": [
            {"id": 7, "event": "insert", "schema": "public", "table": "*", "filter": ""},
            {"id": 8, "event": "update", "schema": "public", "table": "t"},
        ]}),
    );
    h.expect_status(ok, SubscriptionStatus::Subscribed);
    h.expect_subscribed(op);
    h.expect_nothing();
    assert_eq!(h.channel_state(ok), Some(ChannelState::Joined));
    assert_eq!(pg_map(&h, ok), vec![(7, 0), (8, 1)]);

    // Mismatch: two client bindings, one server entry.
    let (join_spec, bindings) = pg_spec(vec![
        pg(
            PostgresChangesFilter::new("public", "a"),
            PostgresChangesEvent::All,
        ),
        pg(
            PostgresChangesFilter::new("public", "b"),
            PostgresChangesEvent::All,
        ),
    ]);
    let op = h.subscribe_with("realtime:bad", join_spec, bindings, JOIN_TIMEOUT);
    let join = h.expect_join("realtime:bad");
    let bad = h.channel_id("realtime:bad").unwrap();
    h.reply_ok(
        &join,
        json!({"postgres_changes": [{"id": 1, "event": "*", "schema": "public", "table": "a"}]}),
    );
    let leave = h.expect_leave("realtime:bad", join.join_ref.as_deref().unwrap());
    assert_eq!(leave.payload, json!({}));
    h.expect_status_error(
        bad,
        SubscriptionStatus::ChannelError,
        "Server error: mismatch between server and client bindings for postgres changes",
    );
    assert!(matches!(
        h.expect_complete_err(op),
        RealtimeError::ServerError(reason) if reason.contains("mismatch")
    ));
    h.expect_nothing();
    assert_eq!(
        h.topics(),
        vec!["realtime:ok"],
        "only the good channel remains"
    );
    h.assert_all_ops_completed_once();
}

/// `postgres_changes_schema_mismatch_and_unknown_topic` (hardening).
#[test]
fn schema_mismatch_fails_the_join_and_frames_for_unknown_topics_are_ignored() {
    let mut h = open();
    h.join_ok("sync");
    for event in [
        "postgres_changes",
        "broadcast",
        "presence_state",
        "presence_diff",
        "phx_close",
        "phx_error",
        "system",
        "phx_reply",
    ] {
        h.server_frame(event, "realtime:nobody", json!({}), Some("1"), Some("1"));
    }
    h.expect_nothing();
    assert_eq!(h.topics(), vec!["realtime:sync"]);

    let (join_spec, bindings) = pg_spec(vec![pg(
        PostgresChangesFilter::new("public", "a"),
        PostgresChangesEvent::All,
    )]);
    let op = h.subscribe_with("realtime:bad", join_spec, bindings, JOIN_TIMEOUT);
    let join = h.expect_join("realtime:bad");
    h.reply_ok(
        &join,
        json!({"postgres_changes": [{"id": 1, "event": "*", "schema": "private", "table": "a"}]}),
    );
    h.log.clear();
    assert!(matches!(
        h.completions[&op].as_slice(),
        [one] if one.starts_with("Err(ServerError(")
    ));
    assert_eq!(h.topics(), vec!["realtime:sync"]);
    h.assert_all_ops_completed_once();
}

/// `postgres_changes_routing_survives_rejoin` (protocol_regressions): the
/// id map is rebuilt from the rejoin's reply (routing itself is phase 3).
#[test]
fn rejoin_reply_rebuilds_the_postgres_changes_id_map() {
    let mut h = open();
    let (join_spec, bindings) = pg_spec(vec![
        pg(
            PostgresChangesFilter::new("public", "a"),
            PostgresChangesEvent::All,
        ),
        pg(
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
    h.expect_status(id, SubscriptionStatus::Subscribed);
    h.expect_subscribed(op);
    assert_eq!(pg_map(&h, id), vec![(11, 0), (12, 1)]);

    lose_and_reconnect(&mut h);
    let rejoin = h.expect_join("realtime:db");
    h.expect_nothing();
    assert_ne!(rejoin.join_ref, join.join_ref);
    assert_eq!(rejoin.payload, join.payload);
    h.reply_ok(
        &rejoin,
        json!({"postgres_changes": [
            {"id": 21, "event": "*", "schema": "public", "table": "a"},
            {"id": 22, "event": "*", "schema": "public", "table": "b"},
        ]}),
    );
    h.expect_status(id, SubscriptionStatus::Subscribed);
    h.expect_nothing();
    assert_eq!(h.channel_state(id), Some(ChannelState::Joined));
    assert_eq!(pg_map(&h, id), vec![(21, 0), (22, 1)]);
    h.assert_all_ops_completed_once();
}

// ── Rejoin after a lost connection ────────────────────────────────────────────

/// `private_flag_rejoin_heartbeats_and_binary_frames` (protocol_regressions):
/// the join carries `private`, the rejoin after a lost connection has a new
/// `join_ref`, and sends afterwards use it.
#[test]
fn private_join_config_and_rejoin_after_loss_uses_a_new_join_ref() {
    let mut h = open();
    let op = h.subscribe_with(
        "realtime:room",
        JoinSpec {
            private: true,
            ..spec()
        },
        vec![BindingSpec::Broadcast {
            event: "ping".to_string(),
        }],
        JOIN_TIMEOUT,
    );
    let join = h.expect_join("realtime:room");
    assert_eq!(join.payload["config"]["private"], true);
    let id = h.channel_id("realtime:room").unwrap();
    h.reply_ok(&join, json!({}));
    h.expect_status(id, SubscriptionStatus::Subscribed);
    h.expect_subscribed(op);
    assert_eq!(h.channel_state(id), Some(ChannelState::Joined));

    lose_and_reconnect(&mut h);
    let rejoin = h.expect_join("realtime:room");
    h.expect_nothing();
    assert_ne!(rejoin.join_ref, join.join_ref);
    assert_eq!(rejoin.payload["config"]["private"], true);
    assert_eq!(h.channel_state(id), Some(ChannelState::Joining));
    h.reply_ok(&rejoin, json!({}));
    h.expect_status(id, SubscriptionStatus::Subscribed);
    h.expect_nothing();
    assert_eq!(h.channel_state(id), Some(ChannelState::Joined));

    let track = h.track(id, json!({}));
    let frame = h.expect_sent("presence", "realtime:room");
    assert_eq!(
        frame.join_ref, rejoin.join_ref,
        "sends use the new join_ref"
    );
    h.expect_complete_ok(track);
    h.expect_nothing();
    h.assert_all_ops_completed_once();
}

/// `heartbeat_timeout_reconnects_and_rejoins_all_channels` (hardening):
/// every channel is rejoined with the same payload and a new `join_ref`,
/// in subscription order; `Joined` channels stay `Joined` until their
/// rejoin goes out (no status for the loss).
#[test]
fn heartbeat_timeout_rejoins_all_channels_with_the_same_payload() {
    let mut h = Harness::new(&Harness::default_config().with_heartbeat_interval(ms(100)));
    h.connect_ok();
    let a_op = h.subscribe_with(
        "realtime:a",
        JoinSpec {
            private: true,
            ..spec()
        },
        vec![BindingSpec::Broadcast {
            event: "ev".to_string(),
        }],
        JOIN_TIMEOUT,
    );
    let ja = h.expect_join("realtime:a");
    let a = h.channel_id("realtime:a").unwrap();
    h.reply_ok(&ja, json!({}));
    h.expect_status(a, SubscriptionStatus::Subscribed);
    h.expect_subscribed(a_op);
    let b_op = h.subscribe_with(
        "realtime:b",
        JoinSpec {
            presence: PresenceConfig {
                key: "k".to_string(),
                enabled: true,
            },
            ..spec()
        },
        vec![],
        JOIN_TIMEOUT,
    );
    let jb = h.expect_join("realtime:b");
    let b = h.channel_id("realtime:b").unwrap();
    h.reply_ok(&jb, json!({}));
    h.expect_status(b, SubscriptionStatus::Subscribed);
    h.expect_subscribed(b_op);
    h.expect_nothing();

    // The heartbeat is never answered.
    h.advance(ms(100));
    h.expect_heartbeat();
    h.advance(ms(100));
    h.expect_snapshot_connected(false);
    h.expect_close_socket();
    h.expect_nothing();
    assert_eq!(h.channel_state(a), Some(ChannelState::Joined));
    assert_eq!(h.channel_state(b), Some(ChannelState::Joined));
    assert_eq!(h.machine.timers().len(), 1, "only the backoff is armed");

    h.advance(secs(1));
    h.expect_open_socket();
    h.connected();
    h.expect_snapshot_connected(true);
    let ra = h.expect_join("realtime:a");
    let rb = h.expect_join("realtime:b");
    h.expect_nothing();
    assert_ne!(ra.join_ref, ja.join_ref);
    assert_ne!(rb.join_ref, jb.join_ref);
    assert_eq!(ra.payload, ja.payload);
    assert_eq!(rb.payload, jb.payload);
    assert_eq!(h.channel_state(a), Some(ChannelState::Joining));
    h.reply_ok(&ra, json!({}));
    h.expect_status(a, SubscriptionStatus::Subscribed);
    h.reply_ok(&rb, json!({}));
    h.expect_status(b, SubscriptionStatus::Subscribed);
    h.expect_nothing();
    assert_eq!(h.channel_state(a), Some(ChannelState::Joined));
    assert_eq!(h.channel_state(b), Some(ChannelState::Joined));
    h.assert_all_ops_completed_once();
}

/// `server_close_frame_triggers_reconnect` (hardening).
#[test]
fn server_close_reconnects_and_rejoins_the_channel() {
    let mut h = open();
    let (id, join) = h.join_ok("room");
    h.drop_connection(LostReason::ServerClose);
    h.expect_snapshot_connected(false);
    h.expect_close_socket();
    h.expect_nothing();
    h.advance(secs(1));
    h.expect_open_socket();
    h.connected();
    h.expect_snapshot_connected(true);
    let rejoin = h.expect_join("realtime:room");
    assert_ne!(rejoin.join_ref, join.join_ref);
    h.reply_ok(&rejoin, json!({}));
    h.expect_status(id, SubscriptionStatus::Subscribed);
    h.expect_nothing();
    assert_eq!(h.channel_state(id), Some(ChannelState::Joined));
    assert!(h.machine.is_open());
    h.assert_all_ops_completed_once();
}

/// `reconnect_gives_up_after_max_attempts_and_connect_rejoins`
/// (protocol_regressions).
#[test]
fn give_up_errors_joined_channels_and_connect_rejoins_them() {
    let mut h = Harness::new(&flat_backoff(ms(50), Some(2)));
    h.connect_ok();
    let (id, join) = h.join_ok("room");

    h.drop_connection(LostReason::Eof);
    h.expect_snapshot_connected(false);
    h.expect_close_socket();
    h.expect_nothing();
    for _ in 0..2 {
        h.advance(ms(50));
        h.expect_open_socket();
        h.connect_refused();
    }
    // Gave up: the joined channel is Errored with ChannelError(ConnectionClosed).
    h.expect_status_error(id, SubscriptionStatus::ChannelError, "Connection closed");
    h.expect_nothing();
    assert_eq!(h.machine.conn(), &ConnState::GaveUp);
    assert_eq!(h.channel_state(id), Some(ChannelState::Errored));
    assert_eq!(
        h.machine.poll_timeout(),
        None,
        "no rejoin timer while not open"
    );
    h.advance(secs(3600));
    h.expect_nothing();

    // Server is back: connect() rejoins the errored channel.
    let op = h.connect();
    h.expect_open_socket();
    h.connected();
    h.expect_snapshot_connected(true);
    let rejoin = h.expect_join("realtime:room");
    assert_ne!(rejoin.join_ref, join.join_ref);
    h.expect_complete_ok(op);
    h.expect_nothing();
    h.reply_ok(&rejoin, json!({}));
    h.expect_status(id, SubscriptionStatus::Subscribed);
    h.expect_nothing();
    assert_eq!(h.channel_state(id), Some(ChannelState::Joined));
    h.assert_all_ops_completed_once();
}

// ── Tokens ────────────────────────────────────────────────────────────────────

/// `set_auth_token_used_for_new_channels_and_rejoins` (protocol_regressions).
#[test]
fn set_auth_token_is_used_for_new_joins_pushed_when_joined_and_used_for_rejoins() {
    let mut h = Harness::with_defaults();
    let auth = h.set_auth(Some("jwt-1"));
    h.expect_complete_ok(auth);
    h.expect_nothing();
    h.connect_ok();

    let op = h.subscribe("room");
    let join = h.expect_join("realtime:room");
    assert_eq!(join.payload["access_token"], "jwt-1");
    let id = h.channel_id("realtime:room").unwrap();
    h.reply_ok(&join, json!({}));
    h.expect_status(id, SubscriptionStatus::Subscribed);
    h.expect_subscribed(op);
    h.expect_nothing();

    // Token refresh while connected: pushed to the joined channel.
    let auth = h.set_auth(Some("jwt-2"));
    h.expect_access_token("realtime:room", join.join_ref.as_deref().unwrap(), "jwt-2");
    h.expect_complete_ok(auth);
    h.expect_nothing();
    assert_eq!(h.machine.synced_token(), Some("jwt-2"));

    lose_and_reconnect(&mut h);
    let rejoin = h.expect_join("realtime:room");
    assert_eq!(rejoin.payload["access_token"], "jwt-2");
    h.expect_nothing();
    h.assert_all_ops_completed_once();
}

/// `token_changed_during_join_is_pushed_once_joined` (protocol_regressions):
/// the first of the four 0.4.1 bugs.
#[test]
fn token_changed_during_join_is_pushed_right_after_joined() {
    let mut h = Harness::with_defaults();
    let auth = h.set_auth(Some("jwt-1"));
    h.expect_complete_ok(auth);
    h.connect_ok();

    let op = h.subscribe("room");
    let join = h.expect_join("realtime:room");
    assert_eq!(join.payload["access_token"], "jwt-1");
    let id = h.channel_id("realtime:room").unwrap();
    // Nothing is joined yet, so this only stores the token.
    let auth = h.set_auth(Some("jwt-2"));
    h.expect_complete_ok(auth);
    h.expect_nothing();

    h.reply_ok(&join, json!({}));
    // The push comes first, then Subscribed, then the completion.
    h.expect_access_token("realtime:room", join.join_ref.as_deref().unwrap(), "jwt-2");
    h.expect_status(id, SubscriptionStatus::Subscribed);
    h.expect_subscribed(op);
    h.expect_nothing();
    assert_eq!(h.channel_state(id), Some(ChannelState::Joined));

    // Unchanged token: the next join is followed by no push.
    let op = h.subscribe("other");
    let join2 = h.expect_join("realtime:other");
    assert_eq!(join2.payload["access_token"], "jwt-2");
    let other = h.channel_id("realtime:other").unwrap();
    h.reply_ok(&join2, json!({}));
    h.expect_status(other, SubscriptionStatus::Subscribed);
    h.expect_subscribed(op);
    h.expect_nothing();

    // Both channels rejoin with the new token.
    lose_and_reconnect(&mut h);
    for topic in ["realtime:room", "realtime:other"] {
        let rejoin = h.expect_join(topic);
        assert_eq!(rejoin.payload["access_token"], "jwt-2", "{rejoin:?}");
    }
    h.expect_nothing();
    h.assert_all_ops_completed_once();
}

/// The same bug through the followed session: a refresh observed while the
/// join is in flight is synced on the heartbeat to the joined channel only,
/// and pushed to the joining one right after its reply.
#[test]
fn session_token_changed_during_join_is_pushed_right_after_joined() {
    let mut h = Harness::new(&Harness::default_config().with_heartbeat_interval(secs(5)));
    h.observe_token(Some("s1"));
    h.connect_ok();
    let (room, jr) = h.join_ok("room");
    assert_eq!(jr.payload["access_token"], "s1");
    // The join recorded s1 as synced: the first heartbeat pushes nothing.
    h.advance(secs(5));
    let hb = h.expect_heartbeat();
    h.expect_nothing();
    h.ack_heartbeat(&hb);

    // A join that outlives the next heartbeat.
    let op = h.subscribe_with("realtime:other", spec(), vec![], secs(30));
    let join = h.expect_join("realtime:other");
    assert_eq!(join.payload["access_token"], "s1");
    let other = h.channel_id("realtime:other").unwrap();
    h.observe_token(Some("s2"));
    h.expect_nothing();
    h.advance(secs(5));
    let hb = h.expect_heartbeat();
    h.expect_access_token("realtime:room", jr.join_ref.as_deref().unwrap(), "s2");
    h.expect_nothing();
    h.ack_heartbeat(&hb);

    h.reply_ok(&join, json!({}));
    h.expect_access_token("realtime:other", join.join_ref.as_deref().unwrap(), "s2");
    h.expect_status(other, SubscriptionStatus::Subscribed);
    h.expect_subscribed(op);
    h.expect_nothing();
    assert_eq!(
        h.machine.channel(other).unwrap().token.as_deref(),
        Some("s2")
    );
    assert_eq!(
        h.machine.channel(room).unwrap().token.as_deref(),
        Some("s2")
    );
    h.assert_all_ops_completed_once();
}

/// `channel_update_access_token_frame_and_rejoin` (hardening).
#[test]
fn update_channel_token_frame_and_rejoin_carries_it() {
    let mut h = open();
    let (id, join) = h.join_ok("room");
    let op = h.update_channel_token(id, "custom-jwt");
    let push = h.expect_access_token(
        "realtime:room",
        join.join_ref.as_deref().unwrap(),
        "custom-jwt",
    );
    assert!(push.msg_ref.is_some());
    h.expect_complete_ok(op);
    h.expect_nothing();

    lose_and_reconnect(&mut h);
    let rejoin = h.expect_join("realtime:room");
    assert_eq!(rejoin.payload["access_token"], "custom-jwt");
    h.expect_nothing();
    h.assert_all_ops_completed_once();
}

/// `set_auth_pushes_to_each_joined_channel_only` (hardening): one frame per
/// joined channel, with that channel's `join_ref`, in subscription order;
/// an Errored one gets nothing.
#[test]
fn set_auth_pushes_to_each_joined_channel_only() {
    let mut h = Harness::new(&flat_backoff(secs(30), None));
    h.connect_ok();
    let (a, ja) = h.join_ok("a");
    let (b, jb) = h.join_ok("b");
    let (c, jc) = h.join_ok("c");

    // c errors (no rejoin within the test: 30 s backoff).
    h.phx_error("realtime:c", jc.join_ref.as_deref(), "crash");
    h.expect_status_error(c, SubscriptionStatus::ChannelError, "Server error: crash");
    h.expect_nothing();
    assert_eq!(h.channel_state(c), Some(ChannelState::Errored));

    let op = h.set_auth(Some("jwt-new"));
    h.expect_access_token("realtime:a", ja.join_ref.as_deref().unwrap(), "jwt-new");
    h.expect_access_token("realtime:b", jb.join_ref.as_deref().unwrap(), "jwt-new");
    h.expect_complete_ok(op);
    h.expect_nothing();
    for id in [a, b, c] {
        assert_eq!(
            h.machine.channel(id).unwrap().token.as_deref(),
            Some("jwt-new"),
            "stored for every channel, joined or not"
        );
    }
    h.assert_all_ops_completed_once();
}

/// `set_auth_while_disconnected_is_used_on_reconnect` (hardening).
#[test]
fn set_auth_while_disconnected_is_used_on_reconnect() {
    let mut h = open();
    let (id, _) = h.join_ok("room");
    let off = h.disconnect();
    h.expect_snapshot_connected(false);
    h.expect_close_socket();
    h.expect_status(id, SubscriptionStatus::Closed);
    h.expect_complete_ok(off);
    h.expect_nothing();
    assert!(!h.machine.is_open());

    let auth = h.set_auth(Some("offline-jwt"));
    h.expect_complete_ok(auth);
    h.expect_nothing();

    let on = h.connect();
    h.expect_open_socket();
    h.connected();
    h.expect_snapshot_connected(true);
    let rejoin = h.expect_join("realtime:room");
    assert_eq!(rejoin.payload["access_token"], "offline-jwt");
    h.expect_complete_ok(on);
    h.expect_nothing();
    h.reply_ok(&rejoin, json!({}));
    h.expect_status(id, SubscriptionStatus::Subscribed);
    h.expect_nothing();
    assert_eq!(h.channel_state(id), Some(ChannelState::Joined));

    let op = h.subscribe("new");
    let join = h.expect_join("realtime:new");
    assert_eq!(join.payload["access_token"], "offline-jwt");
    h.reply_ok(&join, json!({}));
    h.log.clear();
    assert_eq!(h.completions_of(op), 1);
    h.assert_all_ops_completed_once();
}

/// `session_token_changes_are_pushed_on_heartbeat` (hardening): joins use
/// the slot's JWT; the first heartbeat does not push it again (since
/// 0.5.2); a refresh, then a sign-out (API key) are pushed on the following
/// heartbeats; `set_auth` overrides the slot.
#[test]
fn session_token_changes_are_pushed_on_heartbeat() {
    let mut h = Harness::new(&Harness::default_config().with_heartbeat_interval(ms(100)));
    h.observe_token(Some("session-1"));
    h.connect_ok();
    let (room, join) = h.join_ok("room");
    assert_eq!(join.payload["access_token"], "session-1");
    let jr = join.join_ref.as_deref().unwrap();

    // The join recorded the token as synced: the first heartbeat does not
    // push the token the channel joined with (0.5.1 and the old client
    // did, their `synced_token` starting empty).
    assert_eq!(h.machine.synced_token(), Some("session-1"));
    h.advance(ms(100));
    let hb = h.expect_heartbeat();
    h.expect_nothing();
    h.ack_heartbeat(&hb);
    assert_eq!(h.machine.synced_token(), Some("session-1"));

    // Refresh: observed between heartbeats, pushed on the next one.
    h.observe_token(Some("session-2"));
    h.expect_nothing();
    h.advance(ms(100));
    let hb = h.expect_heartbeat();
    h.expect_access_token("realtime:room", jr, "session-2");
    h.expect_nothing();
    h.ack_heartbeat(&hb);

    // Unchanged: no push.
    h.advance(ms(100));
    let hb = h.expect_heartbeat();
    h.expect_nothing();
    h.ack_heartbeat(&hb);

    // Sign-out: the API key.
    h.observe_token(None);
    h.advance(ms(100));
    let hb = h.expect_heartbeat();
    h.expect_access_token("realtime:room", jr, "anon-key");
    h.expect_nothing();
    h.ack_heartbeat(&hb);

    // set_auth overrides the slot, at once and for new channels.
    let auth = h.set_auth(Some("explicit"));
    h.expect_access_token("realtime:room", jr, "explicit");
    h.expect_complete_ok(auth);
    h.expect_nothing();
    let op = h.subscribe("other");
    let join2 = h.expect_join("realtime:other");
    assert_eq!(join2.payload["access_token"], "explicit");
    h.reply_ok(&join2, json!({}));
    h.log.clear();
    assert_eq!(h.completions_of(op), 1);
    h.advance(ms(100));
    h.expect_heartbeat();
    h.expect_nothing();
    assert_eq!(h.channel_state(room), Some(ChannelState::Joined));
    h.assert_all_ops_completed_once();
}

/// New: after a lost connection the rejoin carries the latest token, from
/// the session observed or the `set_auth` issued during the backoff.
#[test]
fn rejoin_after_reconnect_uses_the_latest_token() {
    let mut h = Harness::with_defaults();
    h.observe_token(Some("s1"));
    h.connect_ok();
    let (id, join) = h.join_ok("room");
    assert_eq!(join.payload["access_token"], "s1");

    h.drop_connection(LostReason::Eof);
    h.log.clear();
    h.observe_token(Some("s2"));
    h.expect_nothing();
    h.advance(secs(1));
    h.expect_open_socket();
    h.connected();
    h.expect_snapshot_connected(true);
    let rejoin = h.expect_join("realtime:room");
    assert_eq!(rejoin.payload["access_token"], "s2");
    h.reply_ok(&rejoin, json!({}));
    h.expect_status(id, SubscriptionStatus::Subscribed);
    h.expect_nothing();

    // set_auth during the backoff beats the session.
    h.drop_connection(LostReason::Eof);
    h.log.clear();
    let auth = h.set_auth(Some("explicit"));
    h.expect_complete_ok(auth);
    h.expect_nothing();
    h.observe_token(Some("s3"));
    h.advance(secs(1));
    h.expect_open_socket();
    h.connected();
    h.expect_snapshot_connected(true);
    let rejoin = h.expect_join("realtime:room");
    assert_eq!(rejoin.payload["access_token"], "explicit");
    h.expect_nothing();
    h.assert_all_ops_completed_once();
}

/// `SetAuth(None)` clears the override: the session token applies again on
/// the next heartbeat.
#[test]
fn clearing_set_auth_falls_back_to_the_session_on_the_next_heartbeat() {
    let mut h = Harness::new(&Harness::default_config().with_heartbeat_interval(secs(5)));
    h.observe_token(Some("s1"));
    let auth = h.set_auth(Some("explicit"));
    h.expect_complete_ok(auth);
    h.connect_ok();
    let (_, join) = h.join_ok("room");
    assert_eq!(join.payload["access_token"], "explicit");
    let jr = join.join_ref.as_deref().unwrap();
    assert_eq!(h.machine.managed_token(), Some("explicit"));

    let clear = h.set_auth(None);
    h.expect_complete_ok(clear);
    h.expect_nothing();
    assert_eq!(h.machine.managed_token(), Some("s1"));
    h.advance(secs(5));
    let hb = h.expect_heartbeat();
    h.expect_access_token("realtime:room", jr, "s1");
    h.expect_nothing();
    h.ack_heartbeat(&hb);
    h.assert_all_ops_completed_once();
}

// ── Track / untrack ───────────────────────────────────────────────────────────

/// `presence_track_untrack_frames_and_state_errors` (hardening): the frames
/// of `track` / `untrack`, and the `expected: Joined` errors of `track`,
/// `untrack` and `update_access_token` on a closed channel.
#[test]
fn track_untrack_frames_and_state_preconditions() {
    let mut h = open();
    let op = h.subscribe_with(
        "realtime:lobby",
        JoinSpec {
            presence: PresenceConfig {
                key: "me".to_string(),
                enabled: true,
            },
            ..spec()
        },
        vec![],
        JOIN_TIMEOUT,
    );
    let join = h.expect_join("realtime:lobby");
    let id = h.channel_id("realtime:lobby").unwrap();
    h.reply_ok(&join, json!({}));
    h.expect_status(id, SubscriptionStatus::Subscribed);
    h.expect_subscribed(op);

    let track = h.track(id, json!({"status": "online"}));
    let tr = h.expect_sent("presence", "realtime:lobby");
    assert_eq!(tr.join_ref, join.join_ref);
    assert_eq!(
        tr.payload,
        json!({"type": "presence", "event": "track", "payload": {"status": "online"}})
    );
    h.expect_complete_ok(track);
    let untrack = h.untrack(id);
    let un = h.expect_sent("presence", "realtime:lobby");
    assert_eq!(un.join_ref, join.join_ref);
    assert_eq!(un.payload, json!({"type": "presence", "event": "untrack"}));
    assert_ne!(tr.msg_ref, un.msg_ref);
    h.expect_complete_ok(untrack);
    h.expect_nothing();

    // Not joined (closed by disconnect): refused, nothing sent.
    let off = h.disconnect();
    h.log.clear();
    assert_eq!(h.completions_of(off), 1);
    assert_eq!(h.channel_state(id), Some(ChannelState::Closed));
    let ops = [
        h.track(id, json!({})),
        h.untrack(id),
        h.update_channel_token(id, "t"),
    ];
    for op in ops {
        assert!(
            matches!(
                h.expect_complete_err(op),
                RealtimeError::InvalidChannelState {
                    expected: ChannelState::Joined,
                    actual: ChannelState::Closed
                }
            ),
            "{op:?}"
        );
    }
    h.expect_nothing();

    // Unregistered channel: the same error (an unregistered channel is
    // Closed); Joined but not Open: the write fails with ConnectionClosed.
    let mut h = open();
    let (id, _) = h.join_ok("room");
    let gone = h.unsubscribe(id);
    h.log.clear();
    assert_eq!(h.completions_of(gone), 1);
    let op = h.track(id, json!({}));
    assert!(matches!(
        h.expect_complete_err(op),
        RealtimeError::InvalidChannelState {
            expected: ChannelState::Joined,
            actual: ChannelState::Closed
        }
    ));
    let (id, _) = h.join_ok("again");
    h.drop_connection(LostReason::Eof);
    h.log.clear();
    assert_eq!(h.channel_state(id), Some(ChannelState::Joined));
    let ops = [
        h.track(id, json!({})),
        h.untrack(id),
        h.update_channel_token(id, "t"),
    ];
    for op in ops {
        assert!(matches!(
            h.expect_complete_err(op),
            RealtimeError::ConnectionClosed
        ));
    }
    h.expect_nothing();
    assert_eq!(
        h.machine.channel(id).unwrap().token.as_deref(),
        Some("t"),
        "update_access_token stores the token before the failed push"
    );
    h.assert_all_ops_completed_once();
}

// ── phx_close / phx_error ─────────────────────────────────────────────────────

/// `phx_close_closes_and_forgets_channel` (hardening).
#[test]
fn phx_close_closes_and_unregisters_and_a_stale_close_is_ignored() {
    let mut h = open();
    let (room, join) = h.join_ok("room");
    let (sync, _) = h.join_ok("sync");

    // Stale join_ref: ignored.
    h.phx_close("realtime:room", Some("stale"));
    h.expect_nothing();
    assert_eq!(h.channel_state(room), Some(ChannelState::Joined));

    h.phx_close("realtime:room", join.join_ref.as_deref());
    h.expect_status(room, SubscriptionStatus::Closed);
    h.expect_nothing();
    assert_eq!(h.channel_state(room), None);
    assert_eq!(h.topics(), vec!["realtime:sync"]);
    // unsubscribe on the closed channel is a no-op.
    let op = h.unsubscribe(room);
    h.expect_complete_ok(op);
    h.expect_nothing();

    // Same topic can be joined again.
    let (room2, _) = h.join_ok("room");
    assert_ne!(room2, room, "a new identity");
    // phx_close without join_ref applies too.
    h.phx_close("realtime:room", None);
    h.expect_status(room2, SubscriptionStatus::Closed);
    h.expect_nothing();
    assert_eq!(h.channel_state(room2), None);
    assert_eq!(h.channel_state(sync), Some(ChannelState::Joined));
    h.assert_all_ops_completed_once();
}

/// `phx_error_stale_reason_and_failed_rejoin` (hardening).
#[test]
fn phx_error_stale_is_ignored_and_a_rejected_rejoin_is_not_retried() {
    let mut h = Harness::new(&flat_backoff(ms(50), None));
    h.connect_ok();
    let (id, join) = h.join_ok("room");

    h.phx_error("realtime:room", Some("old"), "stale");
    h.expect_nothing();
    assert_eq!(h.channel_state(id), Some(ChannelState::Joined));

    h.phx_error("realtime:room", join.join_ref.as_deref(), "boom");
    h.expect_status_error(id, SubscriptionStatus::ChannelError, "Server error: boom");
    h.expect_nothing();
    assert_eq!(h.channel_state(id), Some(ChannelState::Errored));
    assert_eq!(h.machine.poll_timeout(), Some(h.now + ms(50)));
    h.advance(ms(50));
    let rejoin = h.expect_join("realtime:room");
    assert_ne!(rejoin.join_ref, join.join_ref);
    h.expect_nothing();
    h.reply_error(&rejoin, json!({"reason": "denied"}));
    h.expect_status_error(id, SubscriptionStatus::ChannelError, "Server error: denied");
    h.expect_nothing();
    assert_eq!(h.channel_state(id), Some(ChannelState::Errored));
    assert_eq!(
        h.topics(),
        vec!["realtime:room"],
        "a rejected rejoin stays registered"
    );

    // No retry after an error reply: many backoffs later only heartbeats.
    h.advance(secs(25));
    let hb = h.expect_heartbeat();
    h.ack_heartbeat(&hb);
    h.expect_nothing();
    assert_eq!(
        h.machine.poll_timeout(),
        Some(secs(50)),
        "only the heartbeat"
    );
    h.assert_all_ops_completed_once();
}

/// `phx_error_triggers_rejoin_with_backoff` (protocol_regressions).
#[test]
fn phx_error_errors_the_channel_and_rejoins_after_the_backoff() {
    let mut h = open();
    let (id, join) = h.join_ok("room");
    h.phx_error("realtime:room", join.join_ref.as_deref(), "crash");
    h.expect_status_error(id, SubscriptionStatus::ChannelError, "Server error: crash");
    h.expect_nothing();
    assert_eq!(h.channel_state(id), Some(ChannelState::Errored));

    // The first backoff of the default schedule.
    h.advance(secs(1) - ms(1));
    h.expect_nothing();
    h.advance(ms(1));
    let rejoin = h.expect_join("realtime:room");
    assert_ne!(rejoin.join_ref, join.join_ref);
    assert_eq!(rejoin.payload, join.payload);
    assert_eq!(h.channel_state(id), Some(ChannelState::Joining));
    h.reply_ok(&rejoin, json!({}));
    h.expect_status(id, SubscriptionStatus::Subscribed);
    h.expect_nothing();
    assert_eq!(h.channel_state(id), Some(ChannelState::Joined));
    assert_eq!(
        h.machine.channel(id).unwrap().rejoin_attempt,
        0,
        "reset by the join"
    );

    // Sends use the new join_ref.
    let track = h.track(id, json!({}));
    assert_eq!(
        h.expect_sent("presence", "realtime:room").join_ref,
        rejoin.join_ref
    );
    h.expect_complete_ok(track);
    h.assert_all_ops_completed_once();
}

/// Rejoin attempts after repeated timeouts follow the backoff schedule from
/// each timeout, and a `phx_error` during a first join is treated like a
/// timeout (the subscribe completes Ok, the channel retries).
#[test]
fn repeated_rejoin_timeouts_follow_the_backoff_schedule() {
    // A heartbeat interval longer than the schedule, so only the channel's
    // deadlines fire here.
    let mut h = Harness::new(&Harness::default_config().with_heartbeat_interval(secs(3600)));
    h.connect_ok();
    let op = h.subscribe_with("realtime:slow", spec(), vec![], ms(200));
    let join = h.expect_join("realtime:slow");
    let id = h.channel_id("realtime:slow").unwrap();
    h.phx_error("realtime:slow", join.join_ref.as_deref(), "early");
    h.expect_status_error(id, SubscriptionStatus::ChannelError, "Server error: early");
    assert_eq!(h.expect_subscribed(op), id);
    h.expect_nothing();
    assert!(h.machine.pending().is_empty(), "the join was withdrawn");
    // A late reply to the withdrawn join is ignored.
    h.reply_ok(&join, json!({}));
    h.expect_nothing();

    let mut t = h.now;
    let mut last = join;
    for delay in [secs(1), secs(2), secs(5), secs(10), secs(10)] {
        t += delay;
        assert_eq!(h.machine.poll_timeout(), Some(t), "rejoin at {t:?}");
        h.advance_to(t);
        let rejoin = h.expect_join("realtime:slow");
        assert_ne!(rejoin.join_ref, last.join_ref);
        h.expect_nothing();
        t += ms(200);
        h.advance_to(t);
        h.expect_status(id, SubscriptionStatus::TimedOut);
        h.expect_nothing();
        last = rejoin;
    }
    h.reply_ok(&last, json!({}));
    h.expect_nothing();
    assert_eq!(
        h.channel_state(id),
        Some(ChannelState::Errored),
        "a stale reply changes nothing"
    );
    h.assert_all_ops_completed_once();
}

// ── Unsubscribe ───────────────────────────────────────────────────────────────

/// `remove_channel_leaves_and_forgets` (hardening).
#[test]
fn unsubscribe_joined_channel_leaves_and_unregisters() {
    let mut h = open();
    let (id, join) = h.join_ok("room");
    let op = h.unsubscribe(id);
    let leave = h.expect_leave("realtime:room", join.join_ref.as_deref().unwrap());
    assert_ne!(leave.msg_ref, join.msg_ref);
    h.expect_status(id, SubscriptionStatus::Closed);
    h.expect_complete_ok(op);
    h.expect_nothing();
    assert_eq!(h.channel_state(id), None);
    assert!(h.topics().is_empty());

    // Removing again is harmless and sends nothing.
    let again = h.unsubscribe(id);
    h.expect_complete_ok(again);
    h.expect_nothing();
    h.join_ok("x");
    h.assert_all_ops_completed_once();
}

/// `remove_all_channels_leaves_each_once` (hardening).
#[test]
fn unsubscribing_every_channel_leaves_each_once() {
    let mut h = open();
    let channels: Vec<_> = ["a", "b", "c"].into_iter().map(|n| h.join_ok(n)).collect();
    assert_eq!(h.topics().len(), 3);
    for (id, join) in &channels {
        let op = h.unsubscribe(*id);
        h.expect_leave(&join.topic, join.join_ref.as_deref().unwrap());
        h.expect_status(*id, SubscriptionStatus::Closed);
        h.expect_complete_ok(op);
        h.expect_nothing();
        assert_eq!(h.channel_state(*id), None);
    }
    assert!(h.topics().is_empty());
    h.assert_all_ops_completed_once();
}

/// `remove_closed_channel_while_disconnected` (hardening).
#[test]
fn unsubscribe_closed_channel_while_disconnected_is_silent_and_nothing_rejoins() {
    let mut h = open();
    let (id, _) = h.join_ok("room");
    let off = h.disconnect();
    h.expect_snapshot_connected(false);
    h.expect_close_socket();
    h.expect_status(id, SubscriptionStatus::Closed);
    h.expect_complete_ok(off);
    h.expect_nothing();
    assert_eq!(h.topics().len(), 1, "disconnect keeps channels");

    let op = h.unsubscribe(id);
    h.expect_complete_ok(op);
    h.expect_nothing();
    assert!(h.topics().is_empty());

    // Reconnect: nothing to rejoin.
    h.connect_ok();
    h.advance(secs(25));
    h.expect_heartbeat();
    h.expect_nothing();
    h.assert_all_ops_completed_once();
}

/// `unsubscribe_is_idempotent` (hardening).
#[test]
fn unsubscribe_is_idempotent() {
    let mut h = open();
    let (id, join) = h.join_ok("room");
    let (other, _) = h.join_ok("other");
    let first = h.unsubscribe(id);
    let second = h.unsubscribe(id);
    h.expect_leave("realtime:room", join.join_ref.as_deref().unwrap());
    h.expect_status(id, SubscriptionStatus::Closed);
    h.expect_complete_ok(first);
    h.expect_complete_ok(second);
    h.expect_nothing();
    assert_eq!(h.channel_state(other), Some(ChannelState::Joined));
    h.assert_all_ops_completed_once();
}

/// `remove_channel_leaves_errored_and_joined_channels`
/// (protocol_regressions): the third of the four 0.4.1 bugs.
#[test]
fn unsubscribe_leaves_errored_and_joined_channels_and_cancels_the_rejoin() {
    let mut h = Harness::new(&flat_backoff(ms(300), None));
    h.connect_ok();
    let (errored, join_e) = h.join_ok("errored");
    let (joined, join_j) = h.join_ok("joined");

    // The server-side channel of `errored` crashes: Errored, rejoin pending.
    h.phx_error("realtime:errored", join_e.join_ref.as_deref(), "crash");
    h.expect_status_error(
        errored,
        SubscriptionStatus::ChannelError,
        "Server error: crash",
    );
    h.expect_nothing();
    assert_eq!(h.channel_state(errored), Some(ChannelState::Errored));
    assert_eq!(h.machine.timers().len(), 2, "heartbeat and the rejoin");

    let op = h.unsubscribe(errored);
    h.expect_leave("realtime:errored", join_e.join_ref.as_deref().unwrap());
    h.expect_status(errored, SubscriptionStatus::Closed);
    h.expect_complete_ok(op);
    h.expect_nothing();
    assert_eq!(h.channel_state(errored), None);
    assert_eq!(h.topics(), vec!["realtime:joined"]);
    assert_eq!(h.machine.timers().len(), 1, "the rejoin is cancelled");

    let op = h.unsubscribe(joined);
    h.expect_leave("realtime:joined", join_j.join_ref.as_deref().unwrap());
    h.expect_status(joined, SubscriptionStatus::Closed);
    h.expect_complete_ok(op);
    h.expect_nothing();
    assert!(h.topics().is_empty());

    // Already removed: idempotent, silent.
    for id in [errored, joined, joined] {
        let op = h.unsubscribe(id);
        h.expect_complete_ok(op);
        h.expect_nothing();
    }

    // Past the backoff: no rejoin of `errored`, no second leave.
    h.advance(ms(600));
    h.expect_nothing();
    h.assert_all_ops_completed_once();
}

/// `unsubscribe_during_rejoin_backoff_stops_retries` (protocol_regressions).
#[test]
fn unsubscribe_during_rejoin_backoff_cancels_the_retry() {
    let mut h = Harness::new(&flat_backoff(ms(300), None));
    h.connect_ok();
    let a_op = h.subscribe_with("realtime:a", spec(), vec![], ms(100));
    let ja = h.expect_join("realtime:a");
    let b_op = h.subscribe_with("realtime:b", spec(), vec![], ms(100));
    let jb = h.expect_join("realtime:b");
    let (a, b) = (
        h.channel_id("realtime:a").unwrap(),
        h.channel_id("realtime:b").unwrap(),
    );
    h.advance(ms(100));
    h.expect_status(a, SubscriptionStatus::TimedOut);
    assert_eq!(h.expect_subscribed(a_op), a);
    h.expect_status(b, SubscriptionStatus::TimedOut);
    assert_eq!(h.expect_subscribed(b_op), b);
    h.expect_nothing();
    assert_eq!(h.topics().len(), 2);

    let op = h.unsubscribe(a);
    h.expect_leave("realtime:a", ja.join_ref.as_deref().unwrap());
    h.expect_status(a, SubscriptionStatus::Closed);
    h.expect_complete_ok(op);
    let op = h.unsubscribe(b);
    h.expect_leave("realtime:b", jb.join_ref.as_deref().unwrap());
    h.expect_status(b, SubscriptionStatus::Closed);
    h.expect_complete_ok(op);
    h.expect_nothing();
    assert!(h.topics().is_empty());
    assert_eq!(h.channel_state(a), None);
    assert_eq!(h.channel_state(b), None);

    // Well past the backoff: no join.
    h.advance(ms(600));
    h.expect_nothing();
    assert!(h.machine.is_open());
    h.assert_all_ops_completed_once();
}

/// `unsubscribe_during_join_does_not_resurrect_channel`
/// (protocol_regressions): the channel is left and forgotten, the subscribe
/// completes with `ChannelNotFound`, and the late reply is ignored.
#[test]
fn unsubscribe_during_join_leaves_and_ignores_the_late_reply() {
    let mut h = open();
    let op = h.subscribe("room");
    let join = h.expect_join("realtime:room");
    let id = h.channel_id("realtime:room").unwrap();
    assert_eq!(h.topics().len(), 1);

    let remove = h.unsubscribe(id);
    h.expect_leave("realtime:room", join.join_ref.as_deref().unwrap());
    h.expect_status(id, SubscriptionStatus::Closed);
    assert!(matches!(
        h.expect_complete_err(op),
        RealtimeError::ChannelNotFound(topic) if topic == "realtime:room"
    ));
    h.expect_complete_ok(remove);
    h.expect_nothing();
    assert!(h.topics().is_empty());
    assert!(h.machine.pending().is_empty());

    // The server's reply to the withdrawn join arrives now.
    h.reply_ok(&join, json!({}));
    h.expect_nothing();
    assert_eq!(h.channel_state(id), None);
    h.advance(JOIN_TIMEOUT);
    h.expect_nothing();
    h.assert_all_ops_completed_once();
}

/// `channel_lifecycle_and_double_connect` (protocol_regressions): the
/// channel half (double connect is `double_connect_waits_for_an_initial_connect_and_is_a_no_op_otherwise`).
#[test]
fn unsubscribe_frees_the_topic_and_a_rejected_join_of_it_unregisters() {
    let mut h = open();
    let op = h.subscribe("room");
    let join = h.expect_join("realtime:room");
    // No presence binding: presence is not enabled in the join config.
    assert_eq!(join.payload["config"]["presence"]["enabled"], false);
    let id = h.channel_id("realtime:room").unwrap();
    h.reply_ok(&join, json!({}));
    h.expect_status(id, SubscriptionStatus::Subscribed);
    h.expect_subscribed(op);
    assert_eq!(h.topics().len(), 1);

    let op = h.unsubscribe(id);
    let leave = h.expect_leave("realtime:room", join.join_ref.as_deref().unwrap());
    assert_eq!(leave.topic, "realtime:room");
    h.expect_status(id, SubscriptionStatus::Closed);
    h.expect_complete_ok(op);
    assert_eq!(h.channel_state(id), None);
    assert!(h.topics().is_empty(), "unsubscribe left the channel");

    // Same topic again; the server rejects the join.
    let op = h.subscribe("room");
    let join = h.expect_join("realtime:room");
    let id2 = h.channel_id("realtime:room").unwrap();
    assert_ne!(id2, id);
    h.reply_error(&join, json!({"reason": "unauthorized"}));
    h.expect_status_error(
        id2,
        SubscriptionStatus::ChannelError,
        "Server error: unauthorized",
    );
    assert!(matches!(
        h.expect_complete_err(op),
        RealtimeError::ServerError(_)
    ));
    assert!(h.topics().is_empty(), "failed join left the channel");

    // Subscribing while disconnected fails and does not register the channel.
    let off = h.disconnect();
    h.log.clear();
    assert_eq!(h.completions_of(off), 1);
    let op = h.subscribe("x");
    assert!(matches!(
        h.expect_complete_err(op),
        RealtimeError::ConnectionClosed
    ));
    h.expect_nothing();
    assert!(h.topics().is_empty());
    h.assert_all_ops_completed_once();
}

// ── Timeouts ──────────────────────────────────────────────────────────────────

/// `subscribe_timeout_keeps_channel_and_rejoins` (protocol_regressions):
/// the fourth of the four 0.4.1 bugs.
#[test]
fn first_join_timeout_completes_ok_keeps_the_channel_and_retries_with_backoff() {
    let mut h = Harness::new(&flat_backoff(ms(300), None));
    h.connect_ok();
    let timeout = ms(200);
    let op = h.subscribe_with("realtime:slow", spec(), vec![], timeout);
    let join = h.expect_join("realtime:slow");
    let id = h.channel_id("realtime:slow").unwrap();
    h.expect_nothing();
    assert_eq!(h.machine.poll_timeout(), Some(h.now + timeout));

    h.advance(timeout - ms(1));
    h.expect_nothing();
    assert_eq!(h.completions_of(op), 0);
    h.advance(ms(1));
    assert!(h.expect_status(id, SubscriptionStatus::TimedOut).is_none());
    assert_eq!(
        h.expect_subscribed(op),
        id,
        "a timed-out subscribe returns the channel"
    );
    h.expect_nothing();
    assert_eq!(h.channel_state(id), Some(ChannelState::Errored));
    assert_eq!(h.topics().len(), 1, "the channel stays registered");
    assert!(h.machine.pending().is_empty());
    let dup = h.subscribe("slow");
    assert!(
        matches!(
            h.expect_complete_err(dup),
            RealtimeError::ChannelAlreadyExists(_)
        ),
        "the topic is still taken while the channel retries"
    );
    let rejoin_at = h.now + ms(300);
    assert_eq!(h.machine.poll_timeout(), Some(rejoin_at));

    // The retry is a new join with the same payload.
    h.advance_to(rejoin_at);
    let retry = h.expect_join("realtime:slow");
    h.expect_nothing();
    assert_ne!(retry.join_ref, join.join_ref);
    assert_eq!(retry.payload, join.payload);
    assert_eq!(h.channel_state(id), Some(ChannelState::Joining));
    h.reply_ok(&retry, json!({}));
    h.expect_status(id, SubscriptionStatus::Subscribed);
    h.expect_nothing();
    assert_eq!(h.channel_state(id), Some(ChannelState::Joined));
    let track = h.track(id, json!({}));
    assert_eq!(
        h.expect_sent("presence", "realtime:slow").join_ref,
        retry.join_ref
    );
    h.expect_complete_ok(track);
    h.assert_all_ops_completed_once();
}

/// `stale_reply_to_timed_out_join_is_ignored` (protocol_regressions): the
/// second of the four 0.4.1 bugs.
#[test]
fn stale_replies_to_a_timed_out_join_are_ignored() {
    let mut h = Harness::new(&flat_backoff(ms(50), None));
    h.connect_ok();
    let op = h.subscribe_with("realtime:slow", spec(), vec![], ms(100));
    let join = h.expect_join("realtime:slow");
    let id = h.channel_id("realtime:slow").unwrap();
    h.advance(ms(100));
    h.expect_status(id, SubscriptionStatus::TimedOut);
    h.expect_subscribed(op);
    h.advance(ms(50));
    let retry = h.expect_join("realtime:slow");
    assert_ne!(retry.join_ref, join.join_ref);
    assert_eq!(h.channel_state(id), Some(ChannelState::Joining));

    // Stale error reply: accepted, it would show up as `ChannelError`.
    h.reply_error(&join, json!({"reason": "stale"}));
    h.expect_nothing();
    // Stale ok reply: accepted, it would show up as an extra `Subscribed`.
    h.reply_ok(&join, json!({}));
    h.expect_nothing();
    assert_eq!(h.channel_state(id), Some(ChannelState::Joining));

    h.reply_ok(&retry, json!({}));
    h.expect_status(id, SubscriptionStatus::Subscribed);
    h.expect_nothing();
    assert_eq!(h.channel_state(id), Some(ChannelState::Joined));
    let track = h.track(id, json!({}));
    assert_eq!(
        h.expect_sent("presence", "realtime:slow").join_ref,
        retry.join_ref
    );
    h.expect_complete_ok(track);
    h.assert_all_ops_completed_once();
}

/// A late driver: the join timeout handled well after its deadline fires
/// once, and the rejoin backoff is measured from the late call.
#[test]
fn late_join_timeout_fires_once_and_rejoin_backoff_counts_from_the_late_call() {
    let mut h = open();
    let op = h.subscribe("slow");
    h.expect_join("realtime:slow");
    let id = h.channel_id("realtime:slow").unwrap();
    h.jump_and_timeout(secs(10));
    h.expect_status(id, SubscriptionStatus::TimedOut);
    h.expect_subscribed(op);
    h.expect_nothing();
    assert_eq!(h.machine.poll_timeout(), Some(secs(10) + secs(1)));
    // Rejoin (due at 11 s) and heartbeat (due at 25 s) both fire, in
    // deadline order.
    h.jump_and_timeout(secs(100));
    h.expect_join("realtime:slow");
    h.expect_heartbeat();
    h.expect_nothing();
    h.assert_all_ops_completed_once();
}

// ── Disconnect / reconnect ────────────────────────────────────────────────────

/// `disconnect_closes_channels_and_connect_rejoins` (protocol_regressions).
#[test]
fn disconnect_closes_channels_and_connect_rejoins_them() {
    let mut h = open();
    let (id, join) = h.join_ok("room");

    let off = h.disconnect();
    h.expect_snapshot_connected(false);
    h.expect_close_socket();
    assert!(h.expect_status(id, SubscriptionStatus::Closed).is_none());
    h.expect_complete_ok(off);
    h.expect_nothing();
    assert_eq!(h.channel_state(id), Some(ChannelState::Closed));
    assert_eq!(h.topics().len(), 1);

    let on = h.connect();
    h.expect_open_socket();
    h.connected();
    h.expect_snapshot_connected(true);
    let rejoin = h.expect_join("realtime:room");
    assert_ne!(rejoin.join_ref, join.join_ref);
    h.expect_complete_ok(on);
    h.expect_nothing();
    h.reply_ok(&rejoin, json!({}));
    h.expect_status(id, SubscriptionStatus::Subscribed);
    h.expect_nothing();
    assert_eq!(h.channel_state(id), Some(ChannelState::Joined));

    // Unsubscribing a channel closed by disconnect() still forgets it.
    let off = h.disconnect();
    h.expect_snapshot_connected(false);
    h.expect_close_socket();
    h.expect_status(id, SubscriptionStatus::Closed);
    h.expect_complete_ok(off);
    let op = h.unsubscribe(id);
    h.expect_complete_ok(op);
    h.expect_nothing();
    assert!(h.topics().is_empty());
    h.assert_all_ops_completed_once();
}

/// `disconnect_sends_close_frame_and_reconnect_rejoins` (hardening).
#[test]
fn disconnect_then_connect_rejoins_with_a_new_join_ref() {
    let mut h = Harness::with_defaults();
    let idle = h.disconnect();
    h.expect_complete_ok(idle);
    h.connect_ok();
    let (id, join) = h.join_ok("room");
    let off = h.disconnect();
    h.expect_snapshot_connected(false);
    h.expect_close_socket();
    h.expect_status(id, SubscriptionStatus::Closed);
    h.expect_complete_ok(off);
    let again = h.disconnect();
    h.expect_complete_ok(again);
    h.expect_nothing();

    let on = h.connect();
    h.expect_open_socket();
    h.connected();
    h.expect_snapshot_connected(true);
    let rejoin = h.expect_join("realtime:room");
    assert_ne!(rejoin.join_ref, join.join_ref);
    h.expect_complete_ok(on);
    h.reply_ok(&rejoin, json!({}));
    h.expect_status(id, SubscriptionStatus::Subscribed);
    h.expect_nothing();
    assert_eq!(h.channel_state(id), Some(ChannelState::Joined));
    h.assert_all_ops_completed_once();
}

/// New: `Disconnect` with channels in every state, then `Connect` rejoins
/// the Closed-but-registered ones (joined, errored) in subscription order;
/// a first subscribe in flight fails and is unregistered.
#[test]
fn disconnect_then_connect_rejoins_closed_but_registered_channels() {
    let mut h = Harness::new(&flat_backoff(secs(30), None));
    h.connect_ok();
    let (a, _) = h.join_ok("a");
    let (b, jb) = h.join_ok("b");
    h.phx_error("realtime:b", jb.join_ref.as_deref(), "crash");
    h.expect_status_error(b, SubscriptionStatus::ChannelError, "Server error: crash");
    let c_op = h.subscribe("c");
    h.expect_join("realtime:c");
    let c = h.channel_id("realtime:c").unwrap();
    h.expect_nothing();

    let off = h.disconnect();
    h.expect_snapshot_connected(false);
    h.expect_close_socket();
    h.expect_status(a, SubscriptionStatus::Closed);
    h.expect_status(b, SubscriptionStatus::Closed);
    h.expect_status(c, SubscriptionStatus::Closed);
    assert!(matches!(
        h.expect_complete_err(c_op),
        RealtimeError::ConnectionClosed
    ));
    h.expect_complete_ok(off);
    h.expect_nothing();
    assert_eq!(h.topics(), vec!["realtime:a", "realtime:b"]);
    assert_eq!(h.channel_state(a), Some(ChannelState::Closed));
    assert_eq!(h.channel_state(b), Some(ChannelState::Closed));
    assert_eq!(h.channel_state(c), None);
    assert!(h.machine.timers().is_empty());
    assert_eq!(
        h.machine.channel(b).unwrap().rejoin_attempt,
        0,
        "reset by disconnect"
    );

    let on = h.connect();
    h.expect_open_socket();
    h.connected();
    h.expect_snapshot_connected(true);
    let ra = h.expect_join("realtime:a");
    let rb = h.expect_join("realtime:b");
    h.expect_complete_ok(on);
    h.expect_nothing();
    h.reply_ok(&ra, json!({}));
    h.expect_status(a, SubscriptionStatus::Subscribed);
    h.reply_ok(&rb, json!({}));
    h.expect_status(b, SubscriptionStatus::Subscribed);
    h.expect_nothing();
    h.assert_all_ops_completed_once();
}

/// New: a lost connection fails a first join in flight with
/// `ConnectionClosed` (unregistered, no status) and leaves an in-flight
/// rejoin Errored silently; the pending rejoin deadline goes with it and
/// the reconnect rejoins the registered channel.
#[test]
fn lost_connection_fails_a_first_join_and_silently_errors_a_rejoin() {
    let mut h = open();
    let (b, jb) = h.join_ok("b");
    h.phx_error("realtime:b", jb.join_ref.as_deref(), "crash");
    h.log.clear();
    h.advance(secs(1));
    h.expect_join("realtime:b");
    assert_eq!(h.channel_state(b), Some(ChannelState::Joining));
    let a_op = h.subscribe("a");
    h.expect_join("realtime:a");
    let a = h.channel_id("realtime:a").unwrap();
    h.expect_nothing();
    assert_eq!(h.machine.pending().len(), 2);

    h.drop_connection(LostReason::Error("boom".to_string()));
    h.expect_snapshot_connected(false);
    h.expect_close_socket();
    assert!(matches!(
        h.expect_complete_err(a_op),
        RealtimeError::ConnectionClosed
    ));
    h.expect_nothing();
    assert_eq!(h.channel_state(a), None);
    assert_eq!(h.channel_state(b), Some(ChannelState::Errored));
    assert!(h.machine.pending().is_empty());
    assert_eq!(h.machine.timers().len(), 1, "only the backoff");

    h.advance(secs(1));
    h.expect_open_socket();
    h.connected();
    h.expect_snapshot_connected(true);
    h.expect_join("realtime:b");
    h.expect_nothing();
    h.assert_all_ops_completed_once();
}

/// New: a `Subscribe` while the connection is being established is
/// registered and joined on `connected`; the connection failing instead
/// (initial connect failed, reconnect given up, disconnect) fails it with
/// `ConnectionClosed` and unregisters it.
#[test]
fn subscribe_while_connecting_is_deferred_until_connected() {
    // Initial connect in flight.
    let mut h = Harness::with_defaults();
    let on = h.connect();
    h.expect_open_socket();
    let op = h.subscribe("room");
    h.expect_nothing();
    let id = h.channel_id("realtime:room").unwrap();
    assert_eq!(h.channel_state(id), Some(ChannelState::Closed));
    h.connected();
    h.expect_snapshot_connected(true);
    let join = h.expect_join("realtime:room");
    h.expect_complete_ok(on);
    h.expect_nothing();
    h.reply_ok(&join, json!({}));
    h.expect_status(id, SubscriptionStatus::Subscribed);
    assert_eq!(h.expect_subscribed(op), id);
    h.expect_nothing();

    // Reconnect backoff: joined after the registered channel's rejoin.
    h.drop_connection(LostReason::Eof);
    h.log.clear();
    let op = h.subscribe("other");
    h.expect_nothing();
    let other = h.channel_id("realtime:other").unwrap();
    h.advance(secs(1));
    h.expect_open_socket();
    h.connected();
    h.expect_snapshot_connected(true);
    h.expect_join("realtime:room");
    let join = h.expect_join("realtime:other");
    h.expect_nothing();
    h.reply_ok(&join, json!({}));
    h.expect_status(other, SubscriptionStatus::Subscribed);
    assert_eq!(h.expect_subscribed(op), other);
    h.expect_nothing();

    // Deferred, then the initial connect fails.
    let mut h = Harness::with_defaults();
    let on = h.connect();
    h.expect_open_socket();
    let op = h.subscribe("room");
    h.connect_refused();
    h.expect_complete_err(on);
    assert!(matches!(
        h.expect_complete_err(op),
        RealtimeError::ConnectionClosed
    ));
    h.expect_nothing();
    assert!(h.topics().is_empty());

    // Deferred, then Disconnect: no status, the channel was never joined.
    let on = h.connect();
    h.expect_open_socket();
    let op = h.subscribe("room");
    let off = h.disconnect();
    h.expect_close_socket();
    h.expect_complete_err(on);
    assert!(matches!(
        h.expect_complete_err(op),
        RealtimeError::ConnectionClosed
    ));
    h.expect_complete_ok(off);
    h.expect_nothing();
    assert!(h.topics().is_empty());

    // Deferred during a backoff, then the reconnect gives up.
    let mut h = Harness::new(&flat_backoff(ms(50), Some(1)));
    h.connect_ok();
    let (joined, _) = h.join_ok("joined");
    h.drop_connection(LostReason::Eof);
    h.log.clear();
    let op = h.subscribe("late");
    h.expect_nothing();
    h.advance(ms(50));
    h.expect_open_socket();
    h.connect_refused();
    h.expect_status_error(
        joined,
        SubscriptionStatus::ChannelError,
        "Connection closed",
    );
    assert!(matches!(
        h.expect_complete_err(op),
        RealtimeError::ConnectionClosed
    ));
    h.expect_nothing();
    assert_eq!(h.topics(), vec!["realtime:joined"]);
    // GaveUp: a subscribe is refused at once.
    let op = h.subscribe("never");
    assert!(matches!(
        h.expect_complete_err(op),
        RealtimeError::ConnectionClosed
    ));
    h.expect_nothing();
    h.assert_all_ops_completed_once();
}

// ── Identity ──────────────────────────────────────────────────────────────────

/// New: a topic removed and subscribed again gets a new `ChannelId`; the
/// old channel's late frames (join reply, error, close) never reach the
/// new one.
#[test]
fn resubscribed_topic_ignores_the_old_channels_late_frames() {
    let mut h = open();
    let op1 = h.subscribe("room");
    let join1 = h.expect_join("realtime:room");
    let id1 = h.channel_id("realtime:room").unwrap();
    let remove = h.unsubscribe(id1);
    h.log.clear();
    assert_eq!(h.completions_of(op1), 1);
    assert_eq!(h.completions_of(remove), 1);

    let op2 = h.subscribe("room");
    let join2 = h.expect_join("realtime:room");
    let id2 = h.channel_id("realtime:room").unwrap();
    assert_ne!(id1, id2);
    assert_ne!(join1.join_ref, join2.join_ref);

    // The old join's reply, error and close.
    h.reply_ok(&join1, json!({}));
    h.reply_error(&join1, json!({"reason": "late"}));
    h.phx_error("realtime:room", join1.join_ref.as_deref(), "late");
    h.phx_close("realtime:room", join1.join_ref.as_deref());
    h.expect_nothing();
    assert_eq!(h.channel_state(id2), Some(ChannelState::Joining));
    assert_eq!(h.completions_of(op2), 0);

    h.reply_ok(&join2, json!({}));
    h.expect_status(id2, SubscriptionStatus::Subscribed);
    assert_eq!(h.expect_subscribed(op2), id2);
    h.expect_nothing();
    h.phx_error("realtime:room", join1.join_ref.as_deref(), "late");
    h.phx_close("realtime:room", join1.join_ref.as_deref());
    h.expect_nothing();
    assert_eq!(h.channel_state(id2), Some(ChannelState::Joined));
    // Commands on the old identity do nothing to the new channel.
    let op = h.unsubscribe(id1);
    h.expect_complete_ok(op);
    let op = h.track(id1, json!({}));
    assert!(matches!(
        h.expect_complete_err(op),
        RealtimeError::InvalidChannelState { .. }
    ));
    h.expect_nothing();
    assert_eq!(h.channel_state(id2), Some(ChannelState::Joined));
    h.assert_all_ops_completed_once();
}

// ── Snapshots ─────────────────────────────────────────────────────────────────

/// The channel snapshot deltas come before the statuses and completions
/// that depend on them (brief §5 ordering contract), with the raw log.
#[test]
fn snapshots_precede_the_outputs_that_depend_on_them() {
    /// Drain the raw log into short tags.
    fn tags(h: &mut Harness) -> Vec<String> {
        h.log
            .drain(..)
            .map(|o| match o {
                Output::Snapshot(SnapshotDelta::ChannelRegistered { channel, topic }) => {
                    format!("Registered({},{topic})", channel.0)
                }
                Output::Snapshot(SnapshotDelta::Channel { channel, state }) => {
                    format!("State({},{state})", channel.0)
                }
                Output::Snapshot(SnapshotDelta::ChannelUnregistered { channel }) => {
                    format!("Unregistered({})", channel.0)
                }
                Output::Snapshot(SnapshotDelta::Connected(c)) => format!("Connected({c})"),
                Output::Send(msg) => format!("Send({})", msg.event),
                Output::Status { status, .. } => format!("Status({status})"),
                Output::Complete { result, .. } => {
                    format!("Complete({})", if result.is_ok() { "Ok" } else { "Err" })
                }
                other => format!("{other:?}"),
            })
            .collect()
    }
    /// The join frame in the raw log, without consuming anything.
    fn join_in_log(h: &Harness) -> crate::types::PhoenixMessage {
        h.log
            .iter()
            .find_map(|o| match o {
                Output::Send(msg) if msg.event == "phx_join" => Some(msg.clone()),
                _ => None,
            })
            .expect("a join in the log")
    }

    let mut h = open();
    let op = h.subscribe("room");
    let join = join_in_log(&h);
    assert_eq!(
        tags(&mut h),
        [
            "Registered(1,realtime:room)",
            "State(1,joining)",
            "Send(phx_join)"
        ]
    );
    h.reply_ok(&join, json!({}));
    assert_eq!(
        tags(&mut h),
        ["State(1,joined)", "Status(SUBSCRIBED)", "Complete(Ok)"]
    );
    assert_eq!(h.completions_of(op), 1);
    h.phx_error("realtime:room", join.join_ref.as_deref(), "x");
    assert_eq!(tags(&mut h), ["State(1,errored)", "Status(CHANNEL_ERROR)"]);
    h.unsubscribe(ChannelId(1));
    assert_eq!(
        tags(&mut h),
        [
            "Send(phx_leave)",
            "State(1,closed)",
            "Unregistered(1)",
            "Status(CLOSED)",
            "Complete(Ok)"
        ]
    );

    let op = h.subscribe("again");
    let join = join_in_log(&h);
    tags(&mut h);
    h.reply_error(&join, json!({}));
    assert_eq!(
        tags(&mut h),
        [
            "State(2,errored)",
            "Status(CHANNEL_ERROR)",
            "Unregistered(2)",
            "Complete(Err)"
        ]
    );
    assert_eq!(h.completions_of(op), 1);

    let op = h.subscribe("slow");
    tags(&mut h);
    h.advance(JOIN_TIMEOUT);
    assert_eq!(
        tags(&mut h),
        ["State(3,errored)", "Status(TIMED_OUT)", "Complete(Ok)"]
    );
    assert_eq!(h.completions_of(op), 1);

    h.join_ok("fourth");
    tags(&mut h);
    h.disconnect();
    assert_eq!(
        tags(&mut h),
        [
            "Connected(false)",
            "CloseSocket",
            "State(3,closed)",
            "Status(CLOSED)",
            "State(4,closed)",
            "Status(CLOSED)",
            "Complete(Ok)"
        ]
    );
    h.assert_all_ops_completed_once();
}

// ── Auto-connect (0.5.2; the default since 0.6.0) ─────────────────────────────

/// The default test config with `auto_connect` on (the library default
/// since 0.6.0).
fn auto() -> RealtimeConfig {
    Harness::default_config().with_auto_connect(true)
}

/// New (0.5.2): with `auto_connect`, a `Subscribe` while Disconnected
/// registers the channel and opens the socket (no caller op), then joins
/// on `connected` and completes Subscribed; a second subscribe before the
/// socket opens shares the same open, and a `Connect` meanwhile waits for
/// it (0.6.0).
#[test]
fn auto_connect_subscribe_while_disconnected_opens_and_joins() {
    use crate::machine::conn::ConnectKind;

    let mut h = Harness::new(&auto());
    let op = h.subscribe("room");
    h.expect_open_socket();
    h.expect_nothing();
    let room = h.channel_id("realtime:room").unwrap();
    assert_eq!(h.channel_state(room), Some(ChannelState::Closed));
    assert_eq!(
        h.machine.conn(),
        &ConnState::Connecting {
            kind: ConnectKind::Auto {
                waiters: Vec::new()
            }
        }
    );
    assert_eq!(
        h.take_channel_snapshots().first().map(|d| format!("{d:?}")),
        Some(format!(
            "{:?}",
            SnapshotDelta::ChannelRegistered {
                channel: room,
                topic: "realtime:room".to_string()
            }
        )),
        "registered before the open"
    );

    // A second subscribe while the auto-connect is in flight: no second
    // OpenSocket.
    let op2 = h.subscribe("other");
    h.expect_nothing();
    let other = h.channel_id("realtime:other").unwrap();
    // `Connect` meanwhile attaches to the auto-connect (0.6.0): it
    // completes when the socket opens, after the joins went out, as a
    // caller's own connect does.
    let on = h.connect();
    h.expect_nothing();
    assert_eq!(h.completions_of(on), 0);

    h.connected();
    h.expect_snapshot_connected(true);
    let j1 = h.expect_join("realtime:room");
    let j2 = h.expect_join("realtime:other");
    h.expect_complete_ok(on);
    h.expect_nothing();
    h.reply_ok(&j1, json!({}));
    h.expect_status(room, SubscriptionStatus::Subscribed);
    assert_eq!(h.expect_subscribed(op), room);
    h.reply_ok(&j2, json!({}));
    h.expect_status(other, SubscriptionStatus::Subscribed);
    assert_eq!(h.expect_subscribed(op2), other);
    h.expect_nothing();
    assert!(h.machine.is_open());

    // Once open, a subscribe joins at once, as without auto-connect.
    let (_, _) = h.join_ok("third");

    // After a Disconnect the channels stay registered (Closed): the next
    // auto-connecting subscribe opens the socket and rejoins them too.
    let off = h.disconnect();
    h.log.clear();
    assert_eq!(h.completions_of(off), 1);
    let op4 = h.subscribe("fourth");
    h.expect_open_socket();
    h.expect_nothing();
    h.connected();
    h.expect_snapshot_connected(true);
    h.expect_join("realtime:room");
    h.expect_join("realtime:other");
    h.expect_join("realtime:third");
    let j4 = h.expect_join("realtime:fourth");
    h.expect_nothing();
    let fourth = h.channel_id("realtime:fourth").unwrap();
    h.reply_ok(&j4, json!({}));
    h.expect_status(fourth, SubscriptionStatus::Subscribed);
    assert_eq!(h.expect_subscribed(op4), fourth);
    h.expect_nothing();
    h.assert_all_ops_completed_once();
}

/// New (0.5.2): the auto-connect fails: every subscribe waiting on it
/// completes with the connect error (the first ones with a copy) and is
/// unregistered; nothing is retried. A later subscribe tries again.
#[test]
fn auto_connect_failure_fails_the_subscribes_with_the_connect_error() {
    let mut h = Harness::new(&auto());
    let a = h.subscribe("a");
    h.expect_open_socket();
    let b = h.subscribe("b");
    h.expect_nothing();
    h.connect_failed(RealtimeError::Internal("connection refused".to_string()));
    for op in [a, b] {
        match h.expect_complete_err(op) {
            RealtimeError::Internal(msg) => assert_eq!(msg, "connection refused"),
            other => panic!("expected the connect error, got {other:?}"),
        }
    }
    h.expect_nothing();
    assert!(h.topics().is_empty());
    assert_eq!(h.machine.conn(), &ConnState::Disconnected);
    assert_eq!(h.machine.poll_timeout(), None, "no retry");
    h.advance(secs(3600));
    h.expect_nothing();

    // Disconnect during the auto-connect: the deferred subscribe fails with
    // ConnectionClosed, as a deferred one always did.
    let c = h.subscribe("c");
    h.expect_open_socket();
    let off = h.disconnect();
    h.expect_close_socket();
    assert!(matches!(
        h.expect_complete_err(c),
        RealtimeError::ConnectionClosed
    ));
    h.expect_complete_ok(off);
    h.expect_nothing();
    assert!(h.topics().is_empty());

    // The next subscribe tries again and succeeds.
    let d = h.subscribe("d");
    h.expect_open_socket();
    h.connected();
    h.expect_snapshot_connected(true);
    let join = h.expect_join("realtime:d");
    h.reply_ok(&join, json!({}));
    let id = h.channel_id("realtime:d").unwrap();
    h.expect_status(id, SubscriptionStatus::Subscribed);
    assert_eq!(h.expect_subscribed(d), id);
    h.expect_nothing();
    h.assert_all_ops_completed_once();
}

/// New (0.6.0): `Connect`s issued during an auto-connect wait for it and
/// get its real outcome, each exactly once: the connect error when it
/// fails (the waiting connects first, with copies; the original goes to
/// the last deferred subscribe), `ConnectionClosed` when a `Disconnect`
/// abandons it, and the error itself when no subscribe is left to take it.
#[test]
fn connect_during_auto_connect_gets_its_outcome() {
    // Failure: two waiting connects and two deferred subscribes.
    let mut h = Harness::new(&auto());
    let a = h.subscribe("a");
    h.expect_open_socket();
    let c1 = h.connect();
    let b = h.subscribe("b");
    let c2 = h.connect();
    h.expect_nothing();
    h.connect_failed(RealtimeError::Internal("connection refused".to_string()));
    for op in [c1, c2, a, b] {
        match h.expect_complete_err(op) {
            RealtimeError::Internal(msg) => assert_eq!(msg, "connection refused"),
            other => panic!("expected the connect error for {op:?}, got {other:?}"),
        }
    }
    h.expect_nothing();
    assert!(h.topics().is_empty());
    assert_eq!(h.machine.conn(), &ConnState::Disconnected);
    assert_eq!(h.machine.poll_timeout(), None, "no retry");
    h.assert_all_ops_completed_once();

    // Failure with no subscribe left (it was unsubscribed while the
    // connect was in flight): the waiting connect gets the error itself.
    let mut h = Harness::new(&auto());
    let a = h.subscribe("a");
    h.expect_open_socket();
    let room = h.channel_id("realtime:a").unwrap();
    let off = h.unsubscribe(room);
    assert!(matches!(
        h.expect_complete_err(a),
        RealtimeError::ChannelNotFound(_)
    ));
    h.expect_complete_ok(off);
    let c = h.connect();
    h.expect_nothing();
    h.connect_failed(RealtimeError::Internal("connection refused".to_string()));
    assert!(matches!(
        h.expect_complete_err(c),
        RealtimeError::Internal(_)
    ));
    h.expect_nothing();
    assert_eq!(h.machine.conn(), &ConnState::Disconnected);
    h.assert_all_ops_completed_once();

    // Disconnect abandons the auto-connect: the waiting connect fails with
    // ConnectionClosed before the deferred subscribe does, as a caller's
    // own initial connect would.
    let mut h = Harness::new(&auto());
    let a = h.subscribe("a");
    h.expect_open_socket();
    let c = h.connect();
    h.expect_nothing();
    let off = h.disconnect();
    h.expect_close_socket();
    assert!(matches!(
        h.expect_complete_err(c),
        RealtimeError::ConnectionClosed
    ));
    assert!(matches!(
        h.expect_complete_err(a),
        RealtimeError::ConnectionClosed
    ));
    h.expect_complete_ok(off);
    h.expect_nothing();
    // A late `connected` for the abandoned open completes nothing again.
    h.connected();
    h.expect_close_socket();
    h.expect_nothing();
    h.assert_all_ops_completed_once();

    // A `Connect` after the auto-connect succeeded is the usual Ok no-op.
    let mut h = Harness::new(&auto());
    h.subscribe("a");
    h.expect_open_socket();
    h.connected();
    h.log.clear();
    let c = h.connect();
    h.expect_complete_ok(c);
    h.expect_nothing();
}

/// 0.6.0: auto-connect is the library default, so a machine built from
/// `RealtimeConfig::new` opens the socket on a subscribe while
/// Disconnected.
#[test]
fn auto_connect_is_the_default_config() {
    let config = RealtimeConfig::new("http://localhost:54321", "anon-key");
    assert!(config.auto_connect);
    let mut h = Harness::new(&config);
    let op = h.subscribe("room");
    h.expect_open_socket();
    h.expect_nothing();
    h.connected();
    h.expect_snapshot_connected(true);
    let join = h.expect_join("realtime:room");
    h.reply_ok(&join, json!({}));
    let room = h.channel_id("realtime:room").unwrap();
    h.expect_status(room, SubscriptionStatus::Subscribed);
    assert_eq!(h.expect_subscribed(op), room);
    h.expect_nothing();
    h.assert_all_ops_completed_once();
}

/// New (0.5.2): with `auto_connect`, a subscribe after the reconnect gave
/// up starts a connection like `connect()` would: the errored channels are
/// rejoined with the new one.
#[test]
fn auto_connect_subscribe_after_give_up_reconnects_and_rejoins() {
    let mut h = Harness::new(&flat_backoff(ms(50), Some(1)).with_auto_connect(true));
    h.connect_ok();
    let (room, _) = h.join_ok("room");
    h.drop_connection(LostReason::Eof);
    h.log.clear();
    h.advance(ms(50));
    h.expect_open_socket();
    h.connect_refused();
    h.expect_status_error(room, SubscriptionStatus::ChannelError, "Connection closed");
    h.expect_nothing();
    assert_eq!(h.machine.conn(), &ConnState::GaveUp);

    let op = h.subscribe("late");
    h.expect_open_socket();
    h.expect_nothing();
    h.connected();
    h.expect_snapshot_connected(true);
    let rejoin = h.expect_join("realtime:room");
    let join = h.expect_join("realtime:late");
    h.expect_nothing();
    h.reply_ok(&rejoin, json!({}));
    h.expect_status(room, SubscriptionStatus::Subscribed);
    h.reply_ok(&join, json!({}));
    let late = h.channel_id("realtime:late").unwrap();
    h.expect_status(late, SubscriptionStatus::Subscribed);
    assert_eq!(h.expect_subscribed(op), late);
    h.expect_nothing();

    // A failed auto-connect from GaveUp leaves Disconnected, and the
    // errored channel registered (as a failed `connect()` would).
    let mut h = Harness::new(&flat_backoff(ms(50), Some(1)).with_auto_connect(true));
    h.connect_ok();
    let (room, _) = h.join_ok("room");
    h.drop_connection(LostReason::Eof);
    h.advance(ms(50));
    h.connect_refused();
    h.log.clear();
    let op = h.subscribe("late");
    h.expect_open_socket();
    h.connect_refused();
    assert!(matches!(
        h.expect_complete_err(op),
        RealtimeError::Internal(_)
    ));
    h.expect_nothing();
    assert_eq!(h.machine.conn(), &ConnState::Disconnected);
    assert_eq!(h.topics(), vec!["realtime:room"]);
    assert_eq!(h.channel_state(room), Some(ChannelState::Errored));
    h.assert_all_ops_completed_once();
}

/// With `with_auto_connect(false)` (the default before 0.6.0) a subscribe
/// while Disconnected or GaveUp is refused at once and registers nothing.
#[test]
fn without_auto_connect_subscribe_while_disconnected_is_refused() {
    let config = RealtimeConfig::new("http://localhost:54321", "anon-key").with_auto_connect(false);
    let mut h = Harness::new(&config);
    let op = h.subscribe("room");
    assert!(matches!(
        h.expect_complete_err(op),
        RealtimeError::ConnectionClosed
    ));
    h.expect_nothing();
    assert!(h.topics().is_empty());
    assert_eq!(h.machine.conn(), &ConnState::Disconnected);
    h.assert_all_ops_completed_once();
}

// ── Synced token seeding (0.5.2) ──────────────────────────────────────────────

/// New (0.5.2): a join seeds the synced token only when every `Joined`
/// channel already holds the managed token it carried; a channel that
/// joined with another token still gets the heartbeat push.
#[test]
fn join_seeds_the_synced_token_only_when_every_joined_channel_holds_it() {
    let mut h = Harness::new(&Harness::default_config().with_heartbeat_interval(secs(5)));
    h.connect_ok();
    // Joined before any session slot: with the API key.
    let (a, ja) = h.join_ok("a");
    assert_eq!(ja.payload["access_token"], "anon-key");
    h.observe_token(Some("s1"));
    let (_, jb) = h.join_ok("b");
    assert_eq!(jb.payload["access_token"], "s1");
    assert_eq!(h.machine.synced_token(), None, "a holds another token");

    // The heartbeat pushes s1 to both (b's push is the old redundancy,
    // kept because a needed it).
    h.advance(secs(5));
    let hb = h.expect_heartbeat();
    h.expect_access_token("realtime:a", ja.join_ref.as_deref().unwrap(), "s1");
    h.expect_access_token("realtime:b", jb.join_ref.as_deref().unwrap(), "s1");
    h.expect_nothing();
    h.ack_heartbeat(&hb);
    assert_eq!(h.machine.synced_token(), Some("s1"));
    assert_eq!(h.machine.channel(a).unwrap().token.as_deref(), Some("s1"));

    // Refresh observed, then a new join with it while a still holds s1:
    // no seed, the heartbeat pushes s2 to everyone joined.
    h.observe_token(Some("s2"));
    let (_, jc) = h.join_ok("c");
    assert_eq!(jc.payload["access_token"], "s2");
    assert_eq!(h.machine.synced_token(), Some("s1"));
    h.advance(secs(5));
    let hb = h.expect_heartbeat();
    h.expect_access_token("realtime:a", ja.join_ref.as_deref().unwrap(), "s2");
    h.expect_access_token("realtime:b", jb.join_ref.as_deref().unwrap(), "s2");
    h.expect_access_token("realtime:c", jc.join_ref.as_deref().unwrap(), "s2");
    h.expect_nothing();
    h.ack_heartbeat(&hb);

    // Unchanged afterwards: no push.
    h.advance(secs(5));
    h.expect_heartbeat();
    h.expect_nothing();
    h.assert_all_ops_completed_once();
}

/// New (0.5.2): after a reconnect the rejoins carry the current managed
/// token and seed it, so the next heartbeat pushes nothing.
#[test]
fn rejoins_seed_the_synced_token() {
    let mut h = Harness::new(&Harness::default_config().with_heartbeat_interval(secs(5)));
    h.observe_token(Some("s1"));
    h.connect_ok();
    let (a, _) = h.join_ok("a");
    let (b, _) = h.join_ok("b");
    h.drop_connection(LostReason::Eof);
    h.log.clear();
    h.observe_token(Some("s2"));
    h.advance(secs(1));
    h.expect_open_socket();
    h.connected();
    h.expect_snapshot_connected(true);
    let ra = h.expect_join("realtime:a");
    let rb = h.expect_join("realtime:b");
    h.expect_nothing();
    assert_eq!(rb.payload["access_token"], "s2");
    assert_eq!(h.machine.synced_token(), Some("s2"));
    h.reply_ok(&ra, json!({}));
    h.expect_status(a, SubscriptionStatus::Subscribed);
    h.reply_ok(&rb, json!({}));
    h.expect_status(b, SubscriptionStatus::Subscribed);
    h.expect_nothing();
    h.advance(secs(5));
    h.expect_heartbeat();
    h.expect_nothing();
    h.assert_all_ops_completed_once();
}
