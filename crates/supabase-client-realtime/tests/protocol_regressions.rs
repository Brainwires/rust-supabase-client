//! Regression tests for the realtime protocol audit findings, run against a
//! local Phoenix-like WebSocket server (no Supabase instance needed).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;

use supabase_client_realtime::types::{RealtimeConfig, ReconnectConfig};
use supabase_client_realtime::{
    ChannelState, PostgresChangesEvent, PostgresChangesFilter, RealtimeClient, RealtimeError,
    SubscriptionStatus,
};

type Ws = tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>;

async fn accept(l: &TcpListener) -> Ws {
    let (s, _) = l.accept().await.unwrap();
    tokio_tungstenite::accept_async(s).await.unwrap()
}

/// Accept within 3s, or fail the test (instead of hanging).
async fn accept_within(l: &TcpListener) -> Ws {
    tokio::time::timeout(Duration::from_secs(3), accept(l))
        .await
        .expect("no connection within 3s")
}

/// Status callback recorder: `(status, error message)`.
type Statuses = Arc<Mutex<Vec<(SubscriptionStatus, Option<String>)>>>;

fn recorder() -> (
    Statuses,
    impl Fn(SubscriptionStatus, Option<RealtimeError>) + Send + Sync,
) {
    let statuses: Statuses = Arc::new(Mutex::new(Vec::new()));
    let s = statuses.clone();
    (statuses, move |status, err| {
        s.lock().unwrap().push((status, err.map(|e| e.to_string())));
    })
}

fn status_list(statuses: &Statuses) -> Vec<SubscriptionStatus> {
    statuses.lock().unwrap().iter().map(|(s, _)| *s).collect()
}

async fn send_json(ws: &mut Ws, v: Value) {
    ws.send(Message::Text(v.to_string().into())).await.unwrap();
}

/// Read frames for `dur`; answer heartbeats when `ack_heartbeats` is set.
/// Returns (non-heartbeat messages, heartbeat count).
async fn drain(ws: &mut Ws, dur: Duration, ack_heartbeats: bool) -> (Vec<Value>, usize) {
    let end = Instant::now() + dur;
    let (mut msgs, mut hb) = (vec![], 0);
    while let Ok(Some(Ok(m))) = tokio::time::timeout_at(end.into(), ws.next()).await {
        if let Message::Text(t) = m {
            let v: Value = serde_json::from_str(&t).unwrap();
            if v["event"] == "heartbeat" {
                hb += 1;
                if ack_heartbeats {
                    reply(ws, &v, json!({})).await;
                }
            } else {
                msgs.push(v)
            }
        }
    }
    (msgs, hb)
}

/// Wait for the next message with the given event (answering heartbeats).
async fn next_event(ws: &mut Ws, event: &str) -> Value {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(Instant::now() < deadline, "timed out waiting for {event}");
        let (msgs, _) = drain(ws, Duration::from_millis(50), true).await;
        if let Some(m) = msgs.into_iter().find(|v| v["event"] == event) {
            return m;
        }
    }
}

async fn reply(ws: &mut Ws, req: &Value, response: Value) {
    let r = json!({
        "event": "phx_reply",
        "topic": req["topic"],
        "ref": req["ref"],
        "join_ref": req["join_ref"],
        "payload": {"status": "ok", "response": response},
    });
    ws.send(Message::Text(r.to_string().into())).await.unwrap();
}

async fn setup(heartbeat: Duration) -> (TcpListener, RealtimeClient) {
    setup_with(heartbeat, None).await
}

async fn setup_with(
    heartbeat: Duration,
    max_reconnect_attempts: Option<u32>,
) -> (TcpListener, RealtimeClient) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let mut cfg = RealtimeConfig::new(format!("http://127.0.0.1:{port}"), "anon-key");
    cfg.heartbeat_interval = heartbeat;
    cfg.subscribe_timeout = Duration::from_secs(3);
    cfg.reconnect = ReconnectConfig {
        intervals: vec![Duration::from_millis(50)],
        fallback: Duration::from_millis(50),
        max_attempts: max_reconnect_attempts,
    };
    (l, RealtimeClient::with_config(cfg).unwrap())
}

/// H4: private() must be sent in the join config.
/// H5: after a reconnect the rejoin completes (state Joined, sends work).
/// M3: heartbeats do not pile up across reconnects.
/// M4: a binary frame is not treated as end of stream.
#[tokio::test(flavor = "multi_thread")]
async fn private_flag_rejoin_heartbeats_and_binary_frames() {
    let (l, client) = setup(Duration::from_millis(400)).await;
    let (r, mut ws1) = tokio::join!(client.connect(), accept(&l));
    r.unwrap();

    let c2 = client.clone();
    let sub = tokio::spawn(async move { c2.channel("room").private().subscribe(|_, _| {}).await });
    let join = next_event(&mut ws1, "phx_join").await;
    assert_eq!(join["payload"]["config"]["private"], true, "{join}");
    reply(&mut ws1, &join, json!({})).await;
    let ch = sub.await.unwrap().unwrap();
    assert_eq!(ch.state().await, ChannelState::Joined);

    // Server drops the connection -> client reconnects and rejoins.
    drop(ws1);
    let mut ws2 = accept(&l).await;
    let rejoin = next_event(&mut ws2, "phx_join").await;
    assert_ne!(rejoin["join_ref"], join["join_ref"]);
    assert_eq!(rejoin["payload"]["config"]["private"], true);
    reply(&mut ws2, &rejoin, json!({})).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        ch.state().await,
        ChannelState::Joined,
        "rejoin never completed"
    );
    ch.send_broadcast("e", json!({})).await.unwrap();
    let b = next_event(&mut ws2, "broadcast").await;
    assert_eq!(
        b["join_ref"], rejoin["join_ref"],
        "broadcast must use the new join_ref"
    );

    // One heartbeat task only: 3-4 heartbeats in 1.5s at 400ms, not 7-8.
    let (_, hb) = drain(&mut ws2, Duration::from_millis(1500), true).await;
    assert!((2..=5).contains(&hb), "heartbeats in 1.5s: {hb}");

    // A binary frame must not drop the connection.
    ws2.send(Message::Binary(vec![1u8, 2, 3].into()))
        .await
        .unwrap();
    ws2.send(Message::Pong(vec![].into())).await.unwrap();
    // Keep acknowledging heartbeats meanwhile, or the missed-ack check
    // would (correctly) reconnect.
    let (_, reconnected) = tokio::join!(
        drain(&mut ws2, Duration::from_millis(800), true),
        tokio::time::timeout(Duration::from_millis(800), accept(&l)),
    );
    assert!(
        reconnected.is_err(),
        "client reconnected after a binary/pong frame"
    );
    assert!(client.is_connected());

    client.disconnect().await.unwrap();
}

/// M3: an un-acknowledged heartbeat makes the client reconnect.
#[tokio::test(flavor = "multi_thread")]
async fn unacked_heartbeat_triggers_reconnect() {
    let (l, client) = setup(Duration::from_millis(150)).await;
    let (r, mut ws1) = tokio::join!(client.connect(), accept(&l));
    r.unwrap();
    // Read but never answer heartbeats (keep the socket open).
    let silent = tokio::spawn(async move { while let Some(Ok(_)) = ws1.next().await {} });
    let ws2 = tokio::time::timeout(Duration::from_secs(3), accept(&l)).await;
    assert!(ws2.is_ok(), "no reconnect after missed heartbeat ack");
    client.disconnect().await.unwrap();
    silent.abort();
}

/// H5: postgres_changes callbacks after a rejoin only fire for their own
/// server-assigned subscription ids (the id map is rebuilt).
#[tokio::test(flavor = "multi_thread")]
async fn postgres_changes_routing_survives_rejoin() {
    let (l, client) = setup(Duration::from_secs(30)).await;
    let (r, mut ws1) = tokio::join!(client.connect(), accept(&l));
    r.unwrap();

    let hits_a = Arc::new(AtomicUsize::new(0));
    let hits_b = Arc::new(AtomicUsize::new(0));
    let (ha, hb) = (hits_a.clone(), hits_b.clone());
    let c2 = client.clone();
    let sub = tokio::spawn(async move {
        c2.channel("db")
            .on_postgres_changes(
                PostgresChangesEvent::All,
                PostgresChangesFilter::new("public", "a"),
                move |_| {
                    ha.fetch_add(1, Ordering::SeqCst);
                },
            )
            .on_postgres_changes(
                PostgresChangesEvent::All,
                PostgresChangesFilter::new("public", "b"),
                move |_| {
                    hb.fetch_add(1, Ordering::SeqCst);
                },
            )
            .subscribe(|_, _| {})
            .await
    });
    let join = next_event(&mut ws1, "phx_join").await;
    reply(
        &mut ws1,
        &join,
        json!({"postgres_changes": [
            {"id": 11, "event": "*", "schema": "public", "table": "a"},
            {"id": 12, "event": "*", "schema": "public", "table": "b"},
        ]}),
    )
    .await;
    let ch = sub.await.unwrap().unwrap();

    drop(ws1);
    let mut ws2 = accept(&l).await;
    let rejoin = next_event(&mut ws2, "phx_join").await;
    // New server ids after the rejoin.
    reply(
        &mut ws2,
        &rejoin,
        json!({"postgres_changes": [
            {"id": 21, "event": "*", "schema": "public", "table": "a"},
            {"id": 22, "event": "*", "schema": "public", "table": "b"},
        ]}),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(ch.state().await, ChannelState::Joined);

    let change = json!({
        "event": "postgres_changes",
        "topic": "realtime:db",
        "ref": null,
        "join_ref": rejoin["join_ref"],
        "payload": {
            "ids": [22],
            "data": {
                "schema": "public", "table": "b", "commit_timestamp": "2024-01-01T00:00:00Z",
                "type": "INSERT", "columns": [], "record": {"id": 1}, "old_record": null,
                "errors": null
            }
        }
    });
    ws2.send(Message::Text(change.to_string().into()))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        hits_a.load(Ordering::SeqCst),
        0,
        "callback for table a fired"
    );
    assert_eq!(hits_b.load(Ordering::SeqCst), 1);
    client.disconnect().await.unwrap();
}

/// M5: set_auth stores the token; new channels and rejoins use it.
#[tokio::test(flavor = "multi_thread")]
async fn set_auth_token_used_for_new_channels_and_rejoins() {
    let (l, client) = setup(Duration::from_secs(30)).await;
    client.set_auth("jwt-1").await.unwrap();
    let (r, mut ws1) = tokio::join!(client.connect(), accept(&l));
    r.unwrap();

    let c2 = client.clone();
    let sub = tokio::spawn(async move { c2.channel("room").subscribe(|_, _| {}).await });
    let join = next_event(&mut ws1, "phx_join").await;
    assert_eq!(join["payload"]["access_token"], "jwt-1");
    reply(&mut ws1, &join, json!({})).await;
    let _ch = sub.await.unwrap().unwrap();

    // Token refresh while connected: pushed to the joined channel.
    client.set_auth("jwt-2").await.unwrap();
    let push = next_event(&mut ws1, "access_token").await;
    assert_eq!(push["payload"]["access_token"], "jwt-2");

    drop(ws1);
    let mut ws2 = accept(&l).await;
    let rejoin = next_event(&mut ws2, "phx_join").await;
    assert_eq!(rejoin["payload"]["access_token"], "jwt-2");
    client.disconnect().await.unwrap();
}

/// Lifecycle: unsubscribe removes the channel (topic can be reused), a
/// failed join does not leave the channel registered, and connect() twice
/// does not start a second reader/connection.
#[tokio::test(flavor = "multi_thread")]
async fn channel_lifecycle_and_double_connect() {
    let (l, client) = setup(Duration::from_secs(30)).await;
    let (r, mut ws1) = tokio::join!(client.connect(), accept(&l));
    r.unwrap();

    // Second connect is a no-op: no new connection is accepted.
    client.connect().await.unwrap();
    let second = tokio::time::timeout(Duration::from_millis(300), accept(&l))
        .await
        .is_ok();
    assert!(!second, "connect() twice opened a second connection");

    let c2 = client.clone();
    let sub = tokio::spawn(async move { c2.channel("room").subscribe(|_, _| {}).await });
    let join = next_event(&mut ws1, "phx_join").await;
    // No presence callback: presence is not enabled in the join config.
    assert_eq!(join["payload"]["config"]["presence"]["enabled"], false);
    reply(&mut ws1, &join, json!({})).await;
    let ch = sub.await.unwrap().unwrap();
    assert_eq!(client.channels().len(), 1);

    ch.unsubscribe().await.unwrap();
    let leave = next_event(&mut ws1, "phx_leave").await;
    assert_eq!(leave["topic"], "realtime:room");
    assert_eq!(ch.state().await, ChannelState::Closed);
    assert!(client.channels().is_empty(), "unsubscribe left the channel");

    // Same topic again; the server rejects the join.
    let c3 = client.clone();
    let sub = tokio::spawn(async move { c3.channel("room").subscribe(|_, _| {}).await });
    let join = next_event(&mut ws1, "phx_join").await;
    let err = json!({
        "event": "phx_reply", "topic": join["topic"], "ref": join["ref"],
        "join_ref": join["join_ref"],
        "payload": {"status": "error", "response": {"reason": "unauthorized"}},
    });
    ws1.send(Message::Text(err.to_string().into()))
        .await
        .unwrap();
    assert!(sub.await.unwrap().is_err());
    assert!(client.channels().is_empty(), "failed join left the channel");

    client.disconnect().await.unwrap();
    // Subscribing while disconnected fails and does not register the channel.
    assert!(client.channel("x").subscribe(|_, _| {}).await.is_err());
    assert!(client.channels().is_empty());
}

// ── Audit round 2 ─────────────────────────────────────────────────────────────

/// Join a channel on `ws` with the recorder as status callback.
async fn join_room(
    client: &RealtimeClient,
    ws: &mut Ws,
    name: &str,
) -> (supabase_client_realtime::RealtimeChannel, Statuses, Value) {
    let (statuses, cb) = recorder();
    let c2 = client.clone();
    let name_owned = name.to_string();
    let sub = tokio::spawn(async move { c2.channel(&name_owned).subscribe(cb).await });
    let join = next_event(ws, "phx_join").await;
    reply(ws, &join, json!({})).await;
    let ch = sub.await.unwrap().unwrap();
    (ch, statuses, join)
}

/// 1: dropping the last client handle stops the tasks and closes the socket;
/// a channel handle alone does not keep the client alive.
#[tokio::test(flavor = "multi_thread")]
async fn dropping_last_client_handle_closes_the_socket() {
    let (l, client) = setup(Duration::from_millis(200)).await;
    let (r, mut ws1) = tokio::join!(client.connect(), accept(&l));
    r.unwrap();
    let (ch, _statuses, _) = join_room(&client, &mut ws1, "room").await;

    drop(client);
    let closed = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match ws1.next().await {
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                _ => {}
            }
        }
    })
    .await;
    assert!(
        closed.is_ok(),
        "socket stayed open after the last client handle was dropped"
    );
    assert!(matches!(
        ch.send_broadcast("e", json!({})).await,
        Err(RealtimeError::ConnectionClosed)
    ));
}

/// 2: a panicking user callback is contained; later messages are still
/// delivered and the connection stays up. 16: `*` receives every event,
/// names match case-insensitively.
#[tokio::test(flavor = "multi_thread")]
async fn panicking_callback_does_not_kill_the_reader() {
    let (l, client) = setup(Duration::from_millis(200)).await;
    let (r, mut ws1) = tokio::join!(client.connect(), accept(&l));
    r.unwrap();

    let boom = Arc::new(AtomicUsize::new(0));
    let all = Arc::new(AtomicUsize::new(0));
    let (b, a) = (boom.clone(), all.clone());
    let c2 = client.clone();
    let sub = tokio::spawn(async move {
        c2.channel("room")
            .on_broadcast("boom", move |_| {
                if b.fetch_add(1, Ordering::SeqCst) == 0 {
                    panic!("user callback panic");
                }
            })
            .on_broadcast("*", move |_| {
                a.fetch_add(1, Ordering::SeqCst);
            })
            .subscribe(|_, _| {})
            .await
    });
    let join = next_event(&mut ws1, "phx_join").await;
    reply(&mut ws1, &join, json!({})).await;
    sub.await.unwrap().unwrap();

    for event in ["boom", "BOOM", "other"] {
        send_json(
            &mut ws1,
            json!({
                "event": "broadcast", "topic": "realtime:room", "ref": null,
                "join_ref": join["join_ref"],
                "payload": {"type": "broadcast", "event": event, "payload": {}},
            }),
        )
        .await;
    }
    let (_, hb) = drain(&mut ws1, Duration::from_millis(500), true).await;
    assert_eq!(
        boom.load(Ordering::SeqCst),
        2,
        "second message not delivered"
    );
    assert_eq!(all.load(Ordering::SeqCst), 3, "wildcard binding");
    assert!(client.is_connected());
    assert!(hb >= 1, "heartbeat stopped after the panic");
    client.disconnect().await.unwrap();
}

/// 3: with `max_attempts` the client gives up, channels become `Errored`
/// (status `ChannelError`), and a later `connect()` rejoins them.
#[tokio::test(flavor = "multi_thread")]
async fn reconnect_gives_up_after_max_attempts_and_connect_rejoins() {
    let (l, client) = setup_with(Duration::from_secs(30), Some(2)).await;
    let port = l.local_addr().unwrap().port();
    let (r, mut ws1) = tokio::join!(client.connect(), accept(&l));
    r.unwrap();
    let (ch, statuses, join) = join_room(&client, &mut ws1, "room").await;

    // Server goes away entirely: both reconnect attempts are refused.
    drop(l);
    drop(ws1);
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(ch.state().await, ChannelState::Errored);
    assert!(!client.is_connected());
    assert_eq!(
        status_list(&statuses),
        vec![
            SubscriptionStatus::Subscribed,
            SubscriptionStatus::ChannelError
        ]
    );

    // Server is back: connect() works again (the dead reader was forgotten)
    // and the errored channel is rejoined.
    let l = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
    let (r, mut ws2) = tokio::join!(client.connect(), accept_within(&l));
    r.unwrap();
    let rejoin = next_event(&mut ws2, "phx_join").await;
    assert_ne!(rejoin["join_ref"], join["join_ref"]);
    reply(&mut ws2, &rejoin, json!({})).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(ch.state().await, ChannelState::Joined);
    assert_eq!(
        status_list(&statuses).last(),
        Some(&SubscriptionStatus::Subscribed)
    );
    client.disconnect().await.unwrap();
}

/// 4: a postgres_changes event that follows the join reply on the wire is
/// routed by server id (the id map is built by the reader, before the join
/// task runs), not broadcast to every binding.
#[tokio::test(flavor = "multi_thread")]
async fn postgres_changes_event_right_after_join_reply_is_routed() {
    let (l, client) = setup(Duration::from_secs(30)).await;
    let (r, mut ws1) = tokio::join!(client.connect(), accept(&l));
    r.unwrap();

    let hits_a = Arc::new(AtomicUsize::new(0));
    let hits_b = Arc::new(AtomicUsize::new(0));
    let (ha, hb) = (hits_a.clone(), hits_b.clone());
    let c2 = client.clone();
    let sub = tokio::spawn(async move {
        c2.channel("db")
            .on_postgres_changes(
                PostgresChangesEvent::All,
                PostgresChangesFilter::new("public", "a"),
                move |_| {
                    ha.fetch_add(1, Ordering::SeqCst);
                },
            )
            .on_postgres_changes(
                PostgresChangesEvent::All,
                PostgresChangesFilter::new("public", "b"),
                move |_| {
                    hb.fetch_add(1, Ordering::SeqCst);
                },
            )
            .subscribe(|_, _| {})
            .await
    });
    let join = next_event(&mut ws1, "phx_join").await;
    let pg = &join["payload"]["config"]["postgres_changes"];
    assert_eq!(pg[0]["table"], "a");
    reply(
        &mut ws1,
        &join,
        json!({"postgres_changes": [
            {"id": 11, "event": "*", "schema": "public", "table": "a"},
            {"id": 12, "event": "*", "schema": "public", "table": "b"},
        ]}),
    )
    .await;
    // Straight after the reply, before the subscriber had a chance to run.
    send_json(
        &mut ws1,
        json!({
            "event": "postgres_changes", "topic": "realtime:db", "ref": null,
            "join_ref": join["join_ref"],
            "payload": {
                "ids": [12],
                "data": {
                    "schema": "public", "table": "b", "type": "INSERT", "columns": [],
                    "commit_timestamp": "2024-01-01T00:00:00Z", "record": {"id": 1},
                    "old_record": null, "errors": null
                }
            }
        }),
    )
    .await;
    sub.await.unwrap().unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(hits_a.load(Ordering::SeqCst), 0, "event routed to table a");
    assert_eq!(hits_b.load(Ordering::SeqCst), 1);
    client.disconnect().await.unwrap();
}

/// 5: the server's postgres_changes list must match the client's bindings
/// by position; otherwise the subscribe fails with `ChannelError`, the
/// channel is not registered and the server-side channel is left.
#[tokio::test(flavor = "multi_thread")]
async fn server_binding_mismatch_fails_subscribe() {
    let (l, client) = setup(Duration::from_secs(30)).await;
    let (r, mut ws1) = tokio::join!(client.connect(), accept(&l));
    r.unwrap();

    let (statuses, cb) = recorder();
    let c2 = client.clone();
    let sub = tokio::spawn(async move {
        c2.channel("db")
            .on_postgres_changes(
                PostgresChangesEvent::Insert,
                PostgresChangesFilter::new("public", "a"),
                |_| {},
            )
            .subscribe(cb)
            .await
    });
    let join = next_event(&mut ws1, "phx_join").await;
    reply(
        &mut ws1,
        &join,
        json!({"postgres_changes": [
            {"id": 11, "event": "INSERT", "schema": "public", "table": "b"},
        ]}),
    )
    .await;
    let err = sub.await.unwrap().err().expect("subscribe must fail");
    assert!(err.to_string().contains("mismatch"), "{err}");
    assert_eq!(
        status_list(&statuses),
        vec![SubscriptionStatus::ChannelError]
    );
    assert!(client.channels().is_empty());
    let leave = next_event(&mut ws1, "phx_leave").await;
    assert_eq!(leave["join_ref"], join["join_ref"]);
    client.disconnect().await.unwrap();
}

/// 6 + 17: `system` messages reach `on_system`; one with `status: "error"`
/// is also reported as `ChannelError` with the server's message.
#[tokio::test(flavor = "multi_thread")]
async fn system_messages_are_surfaced() {
    let (l, client) = setup(Duration::from_secs(30)).await;
    let (r, mut ws1) = tokio::join!(client.connect(), accept(&l));
    r.unwrap();

    let (statuses, cb) = recorder();
    let system: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let sys = system.clone();
    let c2 = client.clone();
    let sub = tokio::spawn(async move {
        c2.channel("db")
            .on_system(move |payload| sys.lock().unwrap().push(payload))
            .subscribe(cb)
            .await
    });
    let join = next_event(&mut ws1, "phx_join").await;
    reply(&mut ws1, &join, json!({})).await;
    sub.await.unwrap().unwrap();

    for payload in [
        json!({"status": "ok", "extension": "postgres_changes", "message": "Subscribed to PostgreSQL", "channel": "db"}),
        json!({"status": "error", "extension": "postgres_changes", "message": "Unable to subscribe to changes", "channel": "db"}),
    ] {
        send_json(
            &mut ws1,
            json!({"event": "system", "topic": "realtime:db", "ref": null,
                   "join_ref": join["join_ref"], "payload": payload}),
        )
        .await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let system = system.lock().unwrap().clone();
    assert_eq!(system.len(), 2, "{system:?}");
    assert_eq!(system[0]["message"], "Subscribed to PostgreSQL");
    let statuses = statuses.lock().unwrap().clone();
    assert_eq!(statuses.len(), 2, "{statuses:?}");
    assert_eq!(statuses[1].0, SubscriptionStatus::ChannelError);
    assert!(
        statuses[1]
            .1
            .as_deref()
            .is_some_and(|m| m.contains("Unable to subscribe to changes")),
        "{statuses:?}"
    );
    client.disconnect().await.unwrap();
}

/// 8: after a `phx_error` the channel reports `ChannelError` and rejoins by
/// itself after the backoff (realtime-js rejoinTimer).
#[tokio::test(flavor = "multi_thread")]
async fn phx_error_triggers_rejoin_with_backoff() {
    let (l, client) = setup(Duration::from_secs(30)).await;
    let (r, mut ws1) = tokio::join!(client.connect(), accept(&l));
    r.unwrap();
    let (ch, statuses, join) = join_room(&client, &mut ws1, "room").await;

    send_json(
        &mut ws1,
        json!({"event": "phx_error", "topic": "realtime:room", "ref": null,
               "join_ref": join["join_ref"], "payload": {"reason": "crash"}}),
    )
    .await;
    let rejoin = next_event(&mut ws1, "phx_join").await;
    assert_ne!(rejoin["join_ref"], join["join_ref"]);
    assert_eq!(ch.state().await, ChannelState::Joining);
    reply(&mut ws1, &rejoin, json!({})).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(ch.state().await, ChannelState::Joined);
    assert_eq!(
        status_list(&statuses),
        vec![
            SubscriptionStatus::Subscribed,
            SubscriptionStatus::ChannelError,
            SubscriptionStatus::Subscribed,
        ]
    );
    // Broadcasts use the new join_ref.
    ch.send_broadcast("e", json!({})).await.unwrap();
    let b = next_event(&mut ws1, "broadcast").await;
    assert_eq!(b["join_ref"], rejoin["join_ref"]);
    client.disconnect().await.unwrap();
}

/// 10: a channel removed while its join is in flight is not revived by the
/// late join reply (no `Joined`, no `Subscribed`).
#[tokio::test(flavor = "multi_thread")]
async fn unsubscribe_during_join_does_not_resurrect_channel() {
    let (l, client) = setup(Duration::from_secs(30)).await;
    let (r, mut ws1) = tokio::join!(client.connect(), accept(&l));
    r.unwrap();

    let (statuses, cb) = recorder();
    let c2 = client.clone();
    let sub = tokio::spawn(async move { c2.channel("room").subscribe(cb).await });
    let join = next_event(&mut ws1, "phx_join").await;
    assert_eq!(client.channels().len(), 1);
    client.remove_all_channels().await.unwrap();
    let leave = next_event(&mut ws1, "phx_leave").await;
    assert_eq!(leave["join_ref"], join["join_ref"]);
    // The server's reply to the withdrawn join arrives now.
    reply(&mut ws1, &join, json!({})).await;
    assert!(sub.await.unwrap().is_err());
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(client.channels().is_empty());
    assert_eq!(status_list(&statuses), vec![SubscriptionStatus::Closed]);
    client.disconnect().await.unwrap();
}

/// 11: `disconnect()` closes the channels (status `Closed`) but keeps them
/// registered; `connect()` rejoins them.
#[tokio::test(flavor = "multi_thread")]
async fn disconnect_closes_channels_and_connect_rejoins() {
    let (l, client) = setup(Duration::from_secs(30)).await;
    let (r, mut ws1) = tokio::join!(client.connect(), accept(&l));
    r.unwrap();
    let (ch, statuses, join) = join_room(&client, &mut ws1, "room").await;

    client.disconnect().await.unwrap();
    assert_eq!(ch.state().await, ChannelState::Closed);
    assert_eq!(client.channels().len(), 1);
    assert_eq!(
        status_list(&statuses),
        vec![SubscriptionStatus::Subscribed, SubscriptionStatus::Closed]
    );

    let (r, mut ws2) = tokio::join!(client.connect(), accept_within(&l));
    r.unwrap();
    let rejoin = next_event(&mut ws2, "phx_join").await;
    assert_ne!(rejoin["join_ref"], join["join_ref"]);
    reply(&mut ws2, &rejoin, json!({})).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(ch.state().await, ChannelState::Joined);
    assert_eq!(
        status_list(&statuses).last(),
        Some(&SubscriptionStatus::Subscribed)
    );

    // Unsubscribing a channel closed by disconnect() still forgets it.
    client.disconnect().await.unwrap();
    ch.unsubscribe().await.unwrap();
    assert!(client.channels().is_empty());
}

/// 11 + 15: presence diffs that arrive before the presence_state of the
/// current join are buffered and applied after it; presence callbacks
/// enable presence in the join config.
#[tokio::test(flavor = "multi_thread")]
async fn presence_diff_before_state_is_buffered() {
    let (l, client) = setup(Duration::from_secs(30)).await;
    let (r, mut ws1) = tokio::join!(client.connect(), accept(&l));
    r.unwrap();

    let syncs = Arc::new(AtomicUsize::new(0));
    let joins = Arc::new(AtomicUsize::new(0));
    let (s, j) = (syncs.clone(), joins.clone());
    let c2 = client.clone();
    let sub = tokio::spawn(async move {
        c2.channel("room")
            .on_presence_sync(move |_| {
                s.fetch_add(1, Ordering::SeqCst);
            })
            .on_presence_join(move |_, _| {
                j.fetch_add(1, Ordering::SeqCst);
            })
            .subscribe(|_, _| {})
            .await
    });
    let join = next_event(&mut ws1, "phx_join").await;
    assert_eq!(join["payload"]["config"]["presence"]["enabled"], true);
    reply(&mut ws1, &join, json!({})).await;
    let ch = sub.await.unwrap().unwrap();

    let msg = |event: &str, payload: Value| {
        json!({"event": event, "topic": "realtime:room", "ref": null,
               "join_ref": join["join_ref"], "payload": payload})
    };
    // Diff first (buffered), then the state, then a live diff.
    send_json(
        &mut ws1,
        msg(
            "presence_diff",
            json!({"joins": {"u1": {"metas": [{"phx_ref": "r1"}]}}, "leaves": {}}),
        ),
    )
    .await;
    send_json(
        &mut ws1,
        msg(
            "presence_state",
            json!({"u2": {"metas": [{"phx_ref": "r2"}]}}),
        ),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let state = ch.presence_state().await;
    assert_eq!(state.len(), 2, "{state:?}");
    assert_eq!(
        syncs.load(Ordering::SeqCst),
        1,
        "buffered diff must not sync"
    );
    assert_eq!(
        joins.load(Ordering::SeqCst),
        2,
        "u2 from state, u1 from diff"
    );

    send_json(
        &mut ws1,
        msg(
            "presence_diff",
            json!({"joins": {"u3": {"metas": [{"phx_ref": "r3"}]}}, "leaves": {}}),
        ),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(ch.presence_state().await.len(), 3);
    assert_eq!(syncs.load(Ordering::SeqCst), 2);
    client.disconnect().await.unwrap();
}

/// 13: with `broadcast_ack(true)`, `send_broadcast` waits for the reply and
/// times out when none comes.
#[tokio::test(flavor = "multi_thread")]
async fn broadcast_ack_waits_for_reply_and_times_out() {
    let (l, client) = setup(Duration::from_secs(30)).await;
    let (r, mut ws1) = tokio::join!(client.connect(), accept(&l));
    r.unwrap();

    let c2 = client.clone();
    let sub = tokio::spawn(async move {
        c2.channel("room")
            .broadcast_ack(true)
            .timeout(Duration::from_millis(400))
            .subscribe(|_, _| {})
            .await
    });
    let join = next_event(&mut ws1, "phx_join").await;
    assert_eq!(join["payload"]["config"]["broadcast"]["ack"], true);
    reply(&mut ws1, &join, json!({})).await;
    let ch = sub.await.unwrap().unwrap();

    // Acknowledged: resolves once the reply arrives.
    let (sent, b) = tokio::join!(ch.send_broadcast("e", json!({"n": 1})), async {
        let b = next_event(&mut ws1, "broadcast").await;
        assert!(b["ref"].is_string());
        reply(&mut ws1, &b, json!({})).await;
        b
    });
    sent.unwrap();
    assert_eq!(b["payload"]["payload"]["n"], 1);

    // Not acknowledged: AckTimeout after the channel timeout.
    let started = Instant::now();
    let (sent, _) = tokio::join!(
        ch.send_broadcast("e", json!({"n": 2})),
        next_event(&mut ws1, "broadcast")
    );
    assert!(
        matches!(sent, Err(RealtimeError::AckTimeout(_))),
        "{sent:?}"
    );
    assert!(started.elapsed() >= Duration::from_millis(350));
    client.disconnect().await.unwrap();
}

/// Minimal HTTP/1.1 server for one request on the test listener.
/// Returns (request line + headers, body) and answers with `status`.
async fn serve_http_once(l: &TcpListener, status: &str) -> (String, Value) {
    let (mut s, _) = tokio::time::timeout(Duration::from_secs(3), l.accept())
        .await
        .expect("no HTTP request within 3s")
        .unwrap();
    let mut buf = Vec::new();
    let head_end = loop {
        let mut chunk = [0u8; 1024];
        let n = s.read(&mut chunk).await.unwrap();
        assert!(n > 0, "connection closed before headers");
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let len: usize = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse().unwrap())
        })
        .expect("content-length");
    while buf.len() < head_end + len {
        let mut chunk = [0u8; 1024];
        let n = s.read(&mut chunk).await.unwrap();
        assert!(n > 0);
        buf.extend_from_slice(&chunk[..n]);
    }
    let body: Value = serde_json::from_slice(&buf[head_end..head_end + len]).unwrap();
    s.write_all(
        format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    s.shutdown().await.unwrap();
    (head, body)
}

/// 14: a broadcast on a channel that is not joined goes out as
/// `POST /realtime/v1/api/broadcast` with apikey + Authorization.
#[tokio::test(flavor = "multi_thread")]
async fn broadcast_falls_back_to_http_when_not_joined() {
    let (l, client) = setup(Duration::from_secs(30)).await;
    client.set_auth("user-jwt").await.unwrap();
    let (r, mut ws1) = tokio::join!(client.connect(), accept(&l));
    r.unwrap();
    let c2 = client.clone();
    let sub = tokio::spawn(async move { c2.channel("room").private().subscribe(|_, _| {}).await });
    let join = next_event(&mut ws1, "phx_join").await;
    reply(&mut ws1, &join, json!({})).await;
    let ch = sub.await.unwrap().unwrap();

    client.disconnect().await.unwrap();
    assert_eq!(ch.state().await, ChannelState::Closed);

    let (sent, (head, body)) = tokio::join!(
        ch.send_broadcast("hello", json!({"x": 1})),
        serve_http_once(&l, "202 Accepted")
    );
    sent.unwrap();
    let request_line = head.lines().next().unwrap();
    assert!(
        request_line.starts_with("POST /realtime/v1/api/broadcast "),
        "{request_line}"
    );
    let header = |name: &str| {
        head.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case(name).then(|| v.trim().to_string())
        })
    };
    assert_eq!(header("apikey").as_deref(), Some("anon-key"));
    assert_eq!(header("authorization").as_deref(), Some("Bearer user-jwt"));
    assert!(header("content-type").is_some_and(|c| c.starts_with("application/json")));
    assert_eq!(
        body,
        json!({"messages": [{"topic": "room", "event": "hello", "payload": {"x": 1}, "private": true}]})
    );

    // A non-2xx answer is an error.
    let (sent, _) = tokio::join!(
        ch.send_broadcast("hello", json!({})),
        serve_http_once(&l, "401 Unauthorized")
    );
    assert!(
        matches!(sent, Err(RealtimeError::ServerError(_))),
        "{sent:?}"
    );
}
