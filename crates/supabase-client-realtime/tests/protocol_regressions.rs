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

/// A frame as the server writes it: the protocol 2.0.0 array of the
/// `{join_ref, ref, topic, event, payload}` object a test builds.
fn to_wire(v: &Value) -> String {
    json!([
        v["join_ref"],
        v["ref"],
        v["topic"],
        v["event"],
        v["payload"]
    ])
    .to_string()
}

/// A frame the client wrote (a protocol 2.0.0 array), read back as the
/// `{join_ref, ref, topic, event, payload}` object the tests check.
fn from_wire(text: &str) -> Value {
    let items: Vec<Value> = serde_json::from_str(text).expect("a JSON array frame");
    let [join_ref, msg_ref, topic, event, payload]: [Value; 5] =
        items.try_into().expect("a frame of 5 elements");
    json!({"join_ref": join_ref, "ref": msg_ref, "topic": topic, "event": event, "payload": payload})
}

async fn send_json(ws: &mut Ws, v: Value) {
    ws.send(Message::Text(to_wire(&v).into())).await.unwrap();
}

/// Read frames for `dur`; answer heartbeats when `ack_heartbeats` is set.
/// Returns (non-heartbeat messages, heartbeat count).
async fn drain(ws: &mut Ws, dur: Duration, ack_heartbeats: bool) -> (Vec<Value>, usize) {
    let end = Instant::now() + dur;
    let (mut msgs, mut hb) = (vec![], 0);
    while let Ok(Some(Ok(m))) = tokio::time::timeout_at(end.into(), ws.next()).await {
        if let Message::Text(t) = m {
            let v = from_wire(&t);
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

/// Upper bound for every event-driven wait below; only reached on failure.
const WAIT: Duration = Duration::from_secs(5);

/// Read the next text frame within `WAIT`, failing on timeout or end of
/// stream. Heartbeats are acknowledged and returned like any other frame.
async fn next_frame(ws: &mut Ws, what: &str) -> Value {
    let deadline = Instant::now() + WAIT;
    loop {
        let frame = tokio::time::timeout_at(deadline.into(), ws.next())
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for {what}"));
        match frame {
            Some(Ok(Message::Text(t))) => {
                let v = from_wire(&t);
                if v["event"] == "heartbeat" {
                    reply(ws, &v, json!({})).await;
                }
                return v;
            }
            Some(Ok(_)) => {}
            other => panic!("connection ended while waiting for {what}: {other:?}"),
        }
    }
}

/// Wait for the next message with the given event, one frame at a time
/// (answering heartbeats). Frames read after the match stay unread.
async fn next_event(ws: &mut Ws, event: &str) -> Value {
    loop {
        let v = next_frame(ws, event).await;
        if v["event"] == event {
            return v;
        }
    }
}

/// Wait for the next heartbeat and acknowledge it.
async fn next_heartbeat(ws: &mut Ws) -> Value {
    next_event(ws, "heartbeat").await
}

/// Poll `cond` until it holds; fail after `WAIT`. Replaces fixed sleeps:
/// returns as soon as the client reached the expected state.
async fn wait_for<F, Fut>(what: &str, mut cond: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = Instant::now() + WAIT;
    while !cond().await {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Whether a connection is already waiting on `l` (the client dialed).
/// Only used after an explicit signal that no dial can still be underway.
async fn dialed(l: &TcpListener) -> bool {
    tokio::time::timeout(Duration::from_millis(50), l.accept())
        .await
        .is_ok()
}

async fn reply(ws: &mut Ws, req: &Value, response: Value) {
    let r = json!({
        "event": "phx_reply",
        "topic": req["topic"],
        "ref": req["ref"],
        "join_ref": req["join_ref"],
        "payload": {"status": "ok", "response": response},
    });
    ws.send(Message::Text(to_wire(&r).into())).await.unwrap();
}

async fn setup(heartbeat: Duration) -> (TcpListener, RealtimeClient) {
    setup_with(heartbeat, None).await
}

async fn setup_with(
    heartbeat: Duration,
    max_reconnect_attempts: Option<u32>,
) -> (TcpListener, RealtimeClient) {
    setup_cfg(heartbeat, Duration::from_millis(50), max_reconnect_attempts).await
}

/// Like `setup` with a 30 s heartbeat, but with the given reconnect / rejoin
/// backoff delay (for tests that must act before a rejoin timer fires).
async fn setup_rejoin_delay(delay: Duration) -> (TcpListener, RealtimeClient) {
    setup_cfg(Duration::from_secs(30), delay, None).await
}

async fn setup_cfg(
    heartbeat: Duration,
    backoff: Duration,
    max_reconnect_attempts: Option<u32>,
) -> (TcpListener, RealtimeClient) {
    setup_tweak(|cfg| {
        cfg.heartbeat_interval = heartbeat;
        cfg.reconnect = ReconnectConfig::default()
            .with_intervals(vec![backoff])
            .with_fallback(backoff)
            .with_max_attempts(max_reconnect_attempts);
    })
    .await
}

/// `setup` defaults (30 s heartbeat, 3 s subscribe timeout, 50 ms backoff)
/// with `f` applied on top.
async fn setup_tweak(f: impl FnOnce(&mut RealtimeConfig)) -> (TcpListener, RealtimeClient) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let mut cfg = RealtimeConfig::new(format!("http://127.0.0.1:{port}"), "anon-key");
    cfg.heartbeat_interval = Duration::from_secs(30);
    cfg.subscribe_timeout = Duration::from_secs(3);
    cfg.reconnect = ReconnectConfig::default()
        .with_intervals(vec![Duration::from_millis(50)])
        .with_fallback(Duration::from_millis(50))
        .with_max_attempts(None);
    f(&mut cfg);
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

    let pings = Arc::new(AtomicUsize::new(0));
    let p = pings.clone();
    let c2 = client.clone();
    let sub = tokio::spawn(async move {
        c2.channel("room")
            .private()
            .on_broadcast("ping", move |_| {
                p.fetch_add(1, Ordering::SeqCst);
            })
            .subscribe(|_, _| {})
            .await
    });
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
    wait_for("the rejoin to complete", || async {
        ch.state().await == ChannelState::Joined
    })
    .await;
    ch.send_broadcast("e", json!({})).await.unwrap();
    let b = next_event(&mut ws2, "broadcast").await;
    assert_eq!(
        b["join_ref"], rejoin["join_ref"],
        "broadcast must use the new join_ref"
    );

    // One heartbeat task only: 3-4 heartbeats in 1.5s at 400ms, not 7-8.
    let (_, hb) = drain(&mut ws2, Duration::from_millis(1500), true).await;
    assert!((2..=5).contains(&hb), "heartbeats in 1.5s: {hb}");

    // A binary frame must not drop the connection: a broadcast sent after
    // the binary and pong frames is still delivered from the same stream,
    // and the client keeps sending heartbeats on that connection.
    ws2.send(Message::Binary(vec![1u8, 2, 3].into()))
        .await
        .unwrap();
    ws2.send(Message::Pong(vec![].into())).await.unwrap();
    send_json(
        &mut ws2,
        json!({
            "event": "broadcast", "topic": "realtime:room", "ref": null,
            "join_ref": rejoin["join_ref"],
            "payload": {"type": "broadcast", "event": "ping", "payload": {}},
        }),
    )
    .await;
    wait_for("the broadcast after the binary frame", || async {
        pings.load(Ordering::SeqCst) == 1
    })
    .await;
    next_heartbeat(&mut ws2).await;
    next_heartbeat(&mut ws2).await;
    assert!(client.is_connected());
    assert!(
        !dialed(&l).await,
        "client reconnected after a binary/pong frame"
    );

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
    wait_for("the rejoin to complete", || async {
        ch.state().await == ChannelState::Joined
    })
    .await;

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
    ws2.send(Message::Text(to_wire(&change).into()))
        .await
        .unwrap();
    // Every binding of one event is dispatched in the same pass, so once b
    // fired, a would have too.
    wait_for("the table b callback", || async {
        hits_b.load(Ordering::SeqCst) == 1
    })
    .await;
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

    // Second connect is a no-op. A new connection would wait for a
    // WebSocket handshake nobody answers, so returning at once is the
    // signal; and nothing was dialed.
    tokio::time::timeout(Duration::from_secs(2), client.connect())
        .await
        .expect("second connect() waited for a new handshake")
        .unwrap();
    assert!(
        !dialed(&l).await,
        "connect() twice opened a second connection"
    );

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
    ws1.send(Message::Text(to_wire(&err).into())).await.unwrap();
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
    // Messages are dispatched in order: once the last one reached the
    // wildcard binding, both "boom" messages were handled.
    wait_for("the last broadcast", || async {
        all.load(Ordering::SeqCst) >= 3
    })
    .await;
    assert_eq!(
        boom.load(Ordering::SeqCst),
        2,
        "second message not delivered"
    );
    assert_eq!(all.load(Ordering::SeqCst), 3, "wildcard binding");
    assert!(client.is_connected());
    // At most one heartbeat is outstanding (an unacknowledged one makes the
    // client reconnect instead), so the second one read here was sent after
    // the panic.
    next_heartbeat(&mut ws1).await;
    next_heartbeat(&mut ws1).await;
    assert!(client.is_connected(), "heartbeat stopped after the panic");
    client.disconnect().await.unwrap();
}

/// 3: with `max_attempts` the client gives up, channels become `Errored`
/// (status `ChannelError`), and a later `connect()` rejoins them.
#[tokio::test(flavor = "multi_thread")]
async fn reconnect_gives_up_after_max_attempts_and_connect_rejoins() {
    let (l, client) = setup_with(Duration::from_secs(30), Some(2)).await;
    let (r, mut ws1) = tokio::join!(client.connect(), accept(&l));
    r.unwrap();
    let (ch, statuses, join) = join_room(&client, &mut ws1, "room").await;

    // Server goes away: both reconnect attempts fail (TCP accepted and
    // dropped before the WebSocket handshake). The listener is kept, so the
    // port cannot be lost to another socket before the server is back.
    let l = Arc::new(l);
    let attempts = Arc::new(AtomicUsize::new(0));
    let rejecter = {
        let (l, attempts) = (l.clone(), attempts.clone());
        tokio::spawn(async move {
            loop {
                let (s, _) = l.accept().await.unwrap();
                attempts.fetch_add(1, Ordering::SeqCst);
                drop(s);
            }
        })
    };
    drop(ws1);
    // `ChannelError` is reported once the reconnect loop gave up, so no
    // further attempt can follow it.
    wait_for("the give-up ChannelError", || async {
        status_list(&statuses).len() >= 2
    })
    .await;
    rejecter.abort();
    let _ = rejecter.await;
    assert_eq!(attempts.load(Ordering::SeqCst), 2, "max_attempts = 2");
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
    let (r, mut ws2) = tokio::join!(client.connect(), accept_within(&l));
    r.unwrap();
    let rejoin = next_event(&mut ws2, "phx_join").await;
    assert_ne!(rejoin["join_ref"], join["join_ref"]);
    reply(&mut ws2, &rejoin, json!({})).await;
    // `Subscribed` is reported after the state moved to `Joined`.
    wait_for("Subscribed after the rejoin", || async {
        status_list(&statuses).len() == 3
    })
    .await;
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
    wait_for("the table b callback", || async {
        hits_b.load(Ordering::SeqCst) == 1
    })
    .await;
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
    let err = sub.await.unwrap().expect_err("subscribe must fail");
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
    // The error status is reported before the system callbacks run.
    wait_for("both system messages", || async {
        system.lock().unwrap().len() >= 2
    })
    .await;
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
    wait_for("Subscribed after the rejoin", || async {
        status_list(&statuses).len() >= 3
    })
    .await;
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
    // `ChannelNotFound` (not `SubscribeTimeout`) means the join task got the
    // late reply and rejected it; nothing runs for this join after that.
    let err = sub.await.unwrap().expect_err("withdrawn join must fail");
    assert!(matches!(err, RealtimeError::ChannelNotFound(_)), "{err:?}");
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
    wait_for("Subscribed after the rejoin", || async {
        status_list(&statuses).len() >= 3
    })
    .await;
    assert_eq!(ch.state().await, ChannelState::Joined);
    assert_eq!(
        status_list(&statuses),
        vec![
            SubscriptionStatus::Subscribed,
            SubscriptionStatus::Closed,
            SubscriptionStatus::Subscribed
        ]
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
    // The sync callback runs before the join callbacks of the same update.
    wait_for("joins from the state and the buffered diff", || async {
        joins.load(Ordering::SeqCst) >= 2
    })
    .await;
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
    wait_for("the sync of the live diff", || async {
        syncs.load(Ordering::SeqCst) >= 2
    })
    .await;
    assert_eq!(ch.presence_state().await.len(), 3);
    assert_eq!(syncs.load(Ordering::SeqCst), 2);
    assert_eq!(joins.load(Ordering::SeqCst), 3);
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

/// Accept one HTTP connection on `l`, read the start of the request and
/// never answer. The socket is returned so it stays open until dropped.
async fn hold_http_once(l: &TcpListener) -> tokio::net::TcpStream {
    let (mut s, _) = l.accept().await.unwrap();
    let mut buf = [0u8; 4096];
    let n = s.read(&mut buf).await.unwrap();
    assert!(
        String::from_utf8_lossy(&buf[..n]).starts_with("POST "),
        "not an HTTP request"
    );
    s
}

/// Every HTTP broadcast path (`RealtimeClient::broadcast`,
/// `RealtimeChannel::http_send`, the `send_broadcast` fallback of a channel
/// that is not joined) is bounded by `RealtimeConfig::send_timeout`, as its
/// docs say, not by the subscribe / channel timeout.
#[tokio::test(flavor = "multi_thread")]
async fn http_broadcast_paths_use_send_timeout() {
    let send_timeout = Duration::from_millis(150);
    let (l, client) = setup_tweak(|cfg| {
        cfg.send_timeout = send_timeout;
        cfg.subscribe_timeout = Duration::from_secs(3);
    })
    .await;

    async fn expect_send_timeout(
        what: &str,
        call: impl std::future::Future<Output = Result<(), RealtimeError>>,
        l: &TcpListener,
        send_timeout: Duration,
    ) {
        let started = Instant::now();
        let (result, held) = tokio::join!(call, hold_http_once(l));
        let elapsed = started.elapsed();
        drop(held);
        let err = result
            .err()
            .unwrap_or_else(|| panic!("{what}: unanswered request succeeded"));
        assert!(
            matches!(err, RealtimeError::SendTimeout(d) if d == send_timeout),
            "{what}: {err:?}"
        );
        assert!(elapsed >= send_timeout, "{what}: {elapsed:?}");
        assert!(
            elapsed < Duration::from_secs(2),
            "{what}: waited {elapsed:?}, the channel timeout is 3 s"
        );
    }

    // No WebSocket at all.
    expect_send_timeout(
        "client.broadcast",
        client.broadcast("t", "e", json!({})),
        &l,
        send_timeout,
    )
    .await;

    let (r, mut ws1) = tokio::join!(client.connect(), accept(&l));
    r.unwrap();
    let (statuses, cb) = recorder();
    let c2 = client.clone();
    let sub = tokio::spawn(async move {
        c2.channel("room")
            .timeout(Duration::from_secs(3))
            .subscribe(cb)
            .await
    });
    let join = next_event(&mut ws1, "phx_join").await;
    reply(&mut ws1, &join, json!({})).await;
    let ch = sub.await.unwrap().unwrap();
    assert_eq!(status_list(&statuses), vec![SubscriptionStatus::Subscribed]);

    // Joined: http_send always goes over HTTP.
    expect_send_timeout("http_send", ch.http_send("e", json!({})), &l, send_timeout).await;

    // Not joined any more: send_broadcast falls back to HTTP.
    client.disconnect().await.unwrap();
    assert_eq!(ch.state().await, ChannelState::Closed);
    expect_send_timeout(
        "send_broadcast fallback",
        ch.send_broadcast("e", json!({})),
        &l,
        send_timeout,
    )
    .await;
}

/// A token change (`set_auth`) that lands after `phx_join` was sent but
/// before its reply is pushed to the server as an `access_token` frame as
/// soon as the channel is `Joined` (the join carried the old token and
/// `set_auth` found no joined channel to push to). With an unchanged token
/// no frame is sent. Rejoins carry the new token.
#[tokio::test(flavor = "multi_thread")]
async fn token_changed_during_join_is_pushed_once_joined() {
    let (l, client) = setup(Duration::from_secs(30)).await;
    client.set_auth("jwt-1").await.unwrap();
    let (r, mut ws1) = tokio::join!(client.connect(), accept(&l));
    r.unwrap();

    let (statuses, cb) = recorder();
    let c2 = client.clone();
    let sub = tokio::spawn(async move { c2.channel("room").subscribe(cb).await });
    let join = next_event(&mut ws1, "phx_join").await;
    assert_eq!(join["payload"]["access_token"], "jwt-1");
    // Nothing is joined yet, so this only stores the token.
    client.set_auth("jwt-2").await.unwrap();
    reply(&mut ws1, &join, json!({})).await;
    let ch = sub.await.unwrap().unwrap();
    assert_eq!(ch.state().await, ChannelState::Joined);

    let push = next_frame(&mut ws1, "the access_token push").await;
    assert_eq!(push["event"], "access_token", "{push}");
    assert_eq!(push["topic"], "realtime:room");
    assert_eq!(push["join_ref"], join["join_ref"]);
    assert_eq!(push["payload"], json!({"access_token": "jwt-2"}));
    assert_eq!(status_list(&statuses), vec![SubscriptionStatus::Subscribed]);

    // Unchanged token: the next join is followed by no push. A broadcast
    // right after it is the next frame on the wire.
    let (other, _, join2) = join_room(&client, &mut ws1, "other").await;
    assert_eq!(join2["payload"]["access_token"], "jwt-2");
    other.send_broadcast("sentinel", json!({})).await.unwrap();
    let next = next_frame(&mut ws1, "the sentinel broadcast").await;
    assert_eq!(next["event"], "broadcast", "{next}");

    // Both channels rejoin with the new token.
    drop(ws1);
    let mut ws2 = accept(&l).await;
    for _ in 0..2 {
        let rejoin = next_event(&mut ws2, "phx_join").await;
        assert_eq!(rejoin["payload"]["access_token"], "jwt-2", "{rejoin}");
    }
    client.disconnect().await.unwrap();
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

/// Header value from a raw request head (case-insensitive name).
fn head_header(head: &str, name: &str) -> Option<String> {
    head.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.eq_ignore_ascii_case(name).then(|| v.trim().to_string())
    })
}

/// `RealtimeChannel::http_send` always uses the REST endpoint, even while
/// the channel is joined, with the channel's private flag and the same body
/// shape as the not-joined fallback.
#[tokio::test(flavor = "multi_thread")]
async fn http_send_uses_rest_even_when_joined() {
    let (l, client) = setup(Duration::from_secs(30)).await;
    client.set_auth("user-jwt").await.unwrap();
    let (r, mut ws1) = tokio::join!(client.connect(), accept(&l));
    r.unwrap();
    let c2 = client.clone();
    let sub = tokio::spawn(async move { c2.channel("room").private().subscribe(|_, _| {}).await });
    let join = next_event(&mut ws1, "phx_join").await;
    reply(&mut ws1, &join, json!({})).await;
    let ch = sub.await.unwrap().unwrap();
    assert_eq!(ch.state().await, ChannelState::Joined);

    let (sent, (head, body)) = tokio::join!(
        ch.http_send("hello", json!({"x": 1})),
        serve_http_once(&l, "202 Accepted")
    );
    sent.unwrap();
    let request_line = head.lines().next().unwrap();
    assert!(
        request_line.starts_with("POST /realtime/v1/api/broadcast "),
        "{request_line}"
    );
    assert_eq!(head_header(&head, "apikey").as_deref(), Some("anon-key"));
    assert_eq!(
        head_header(&head, "authorization").as_deref(),
        Some("Bearer user-jwt")
    );
    assert!(head_header(&head, "content-type").is_some_and(|c| c.starts_with("application/json")));
    assert_eq!(
        body,
        json!({"messages": [{"topic": "room", "event": "hello", "payload": {"x": 1}, "private": true}]})
    );

    // A non-2xx answer is an error.
    let (sent, _) = tokio::join!(
        ch.http_send("hello", json!({})),
        serve_http_once(&l, "403 Forbidden")
    );
    assert!(
        matches!(sent, Err(RealtimeError::ServerError(_))),
        "{sent:?}"
    );
    client.disconnect().await.unwrap();
}

/// `RealtimeClient::broadcast` sends one public message over REST without a
/// channel or a WebSocket connection; without an access token the API key is
/// the bearer.
#[tokio::test(flavor = "multi_thread")]
async fn client_broadcast_one_shot_without_channel() {
    let (l, client) = setup(Duration::from_secs(30)).await;

    let (sent, (head, body)) = tokio::join!(
        client.broadcast("lobby", "ping", json!({"n": 1})),
        serve_http_once(&l, "202 Accepted")
    );
    sent.unwrap();
    assert!(!client.is_connected());
    assert!(client.channels().is_empty());
    let request_line = head.lines().next().unwrap();
    assert!(
        request_line.starts_with("POST /realtime/v1/api/broadcast "),
        "{request_line}"
    );
    assert_eq!(head_header(&head, "apikey").as_deref(), Some("anon-key"));
    assert_eq!(
        head_header(&head, "authorization").as_deref(),
        Some("Bearer anon-key")
    );
    assert_eq!(
        body,
        json!({"messages": [{"topic": "lobby", "event": "ping", "payload": {"n": 1}, "private": false}]})
    );

    // With an access token set, it is the bearer.
    client.set_auth("user-jwt").await.unwrap();
    let (sent, (head, _)) = tokio::join!(
        client.broadcast("lobby", "ping", json!({})),
        serve_http_once(&l, "200 OK")
    );
    sent.unwrap();
    assert_eq!(
        head_header(&head, "authorization").as_deref(),
        Some("Bearer user-jwt")
    );
}

// ── Presence, timeouts, backoff, postgres_changes routing ────────────────────

/// `(key, phx_refs)` per presence join/leave callback.
type PresenceEvents = Arc<Mutex<Vec<(String, Vec<String>)>>>;

fn presence_recorder() -> (
    PresenceEvents,
    impl Fn(String, Vec<supabase_client_realtime::PresenceMeta>) + Send + Sync,
) {
    let events: PresenceEvents = Arc::new(Mutex::new(Vec::new()));
    let e = events.clone();
    (events, move |key, metas| {
        let refs = metas.into_iter().filter_map(|m| m.phx_ref).collect();
        e.lock().unwrap().push((key, refs));
    })
}

fn sorted(events: &PresenceEvents) -> Vec<(String, Vec<String>)> {
    let mut v = events.lock().unwrap().clone();
    v.sort();
    v
}

fn presence_entry(key: &str, phx_ref: &str) -> (String, Vec<String>) {
    (key.to_string(), vec![phx_ref.to_string()])
}

/// Presence: exact `track` / `untrack` / `phx_leave` frames;
/// `presence_state` and `presence_diff` reach the sync, join and leave
/// callbacks; presence calls on a closed channel fail without sending.
#[tokio::test(flavor = "multi_thread")]
async fn presence_track_untrack_leave_and_callbacks() {
    let (l, client) = setup(Duration::from_secs(30)).await;
    let (r, mut ws1) = tokio::join!(client.connect(), accept(&l));
    r.unwrap();

    let syncs: Arc<Mutex<Vec<Vec<String>>>> = Arc::new(Mutex::new(Vec::new()));
    let s = syncs.clone();
    let (joins, on_join) = presence_recorder();
    let (leaves, on_leave) = presence_recorder();
    let (statuses, cb) = recorder();
    let c2 = client.clone();
    let sub = tokio::spawn(async move {
        c2.channel("lobby")
            .presence_key("user-1")
            .on_presence_sync(move |state| {
                let mut keys: Vec<String> = state.keys().cloned().collect();
                keys.sort();
                s.lock().unwrap().push(keys);
            })
            .on_presence_join(on_join)
            .on_presence_leave(on_leave)
            .subscribe(cb)
            .await
    });
    let join = next_event(&mut ws1, "phx_join").await;
    assert_eq!(
        join["payload"]["config"]["presence"],
        json!({"key": "user-1", "enabled": true})
    );
    reply(&mut ws1, &join, json!({})).await;
    let ch = sub.await.unwrap().unwrap();

    // track: topic, event "presence", {type, event: "track", payload},
    // the channel's join_ref and a fresh ref.
    ch.track(json!({"status": "online"})).await.unwrap();
    let track = next_event(&mut ws1, "presence").await;
    assert_eq!(track["topic"], "realtime:lobby");
    assert_eq!(
        track["payload"],
        json!({"type": "presence", "event": "track", "payload": {"status": "online"}})
    );
    assert_eq!(track["join_ref"], join["join_ref"]);
    assert!(track["ref"].is_string(), "{track}");
    assert_ne!(track["ref"], join["ref"]);

    ch.untrack().await.unwrap();
    let untrack = next_event(&mut ws1, "presence").await;
    assert_eq!(untrack["topic"], "realtime:lobby");
    assert_eq!(
        untrack["payload"],
        json!({"type": "presence", "event": "untrack"})
    );
    assert_eq!(untrack["join_ref"], join["join_ref"]);
    assert!(untrack["ref"].is_string(), "{untrack}");
    assert_ne!(untrack["ref"], track["ref"]);

    let msg = |event: &str, payload: Value| {
        json!({"event": event, "topic": "realtime:lobby", "ref": null,
               "join_ref": join["join_ref"], "payload": payload})
    };

    // Full state: one sync, a join per key, no leave.
    send_json(
        &mut ws1,
        msg(
            "presence_state",
            json!({
                "user-1": {"metas": [{"phx_ref": "r1", "status": "online"}]},
                "user-2": {"metas": [{"phx_ref": "r2"}]},
            }),
        ),
    )
    .await;
    wait_for("the first presence sync", || async {
        !syncs.lock().unwrap().is_empty()
    })
    .await;
    assert_eq!(
        *syncs.lock().unwrap(),
        vec![vec!["user-1".to_string(), "user-2".to_string()]]
    );
    assert_eq!(
        sorted(&joins),
        vec![
            presence_entry("user-1", "r1"),
            presence_entry("user-2", "r2")
        ]
    );
    assert!(leaves.lock().unwrap().is_empty());
    let state = ch.presence_state().await;
    assert_eq!(state["user-1"][0].data, json!({"status": "online"}));

    // Diff: user-2 leaves, user-3 joins.
    send_json(
        &mut ws1,
        msg(
            "presence_diff",
            json!({
                "joins": {"user-3": {"metas": [{"phx_ref": "r3"}]}},
                "leaves": {"user-2": {"metas": [{"phx_ref": "r2"}]}},
            }),
        ),
    )
    .await;
    wait_for("the diff sync", || async {
        syncs.lock().unwrap().len() >= 2
    })
    .await;
    assert_eq!(
        syncs.lock().unwrap()[1],
        vec!["user-1".to_string(), "user-3".to_string()]
    );
    assert_eq!(sorted(&leaves), vec![presence_entry("user-2", "r2")]);
    assert_eq!(joins.lock().unwrap().len(), 3);
    assert_eq!(joins.lock().unwrap()[2], presence_entry("user-3", "r3"));

    // A new full state without user-1: reported as a leave; user-3 (same
    // phx_ref) is not reported again.
    send_json(
        &mut ws1,
        msg(
            "presence_state",
            json!({"user-3": {"metas": [{"phx_ref": "r3"}]}}),
        ),
    )
    .await;
    wait_for("the second state sync", || async {
        syncs.lock().unwrap().len() >= 3
    })
    .await;
    assert_eq!(syncs.lock().unwrap()[2], vec!["user-3".to_string()]);
    assert_eq!(
        sorted(&leaves),
        vec![
            presence_entry("user-1", "r1"),
            presence_entry("user-2", "r2")
        ]
    );
    assert_eq!(joins.lock().unwrap().len(), 3);
    assert_eq!(
        ch.presence_state().await.keys().collect::<Vec<_>>(),
        vec!["user-3"]
    );

    // Leave: phx_leave with the join_ref and an empty payload.
    ch.unsubscribe().await.unwrap();
    let leave = next_event(&mut ws1, "phx_leave").await;
    assert_eq!(leave["topic"], "realtime:lobby");
    assert_eq!(leave["payload"], json!({}));
    assert_eq!(leave["join_ref"], join["join_ref"]);
    assert!(leave["ref"].is_string(), "{leave}");
    assert_ne!(leave["ref"], untrack["ref"]);
    assert_eq!(
        status_list(&statuses),
        vec![SubscriptionStatus::Subscribed, SubscriptionStatus::Closed]
    );

    // Presence on a closed channel is refused locally.
    for result in [ch.track(json!({})).await, ch.untrack().await] {
        assert!(
            matches!(
                result,
                Err(RealtimeError::InvalidChannelState {
                    expected: ChannelState::Joined,
                    actual: ChannelState::Closed
                })
            ),
            "{result:?}"
        );
    }

    // on_presence_leave alone enables presence (no key).
    let c3 = client.clone();
    let sub = tokio::spawn(async move {
        c3.channel("leaves-only")
            .on_presence_leave(|_, _| {})
            .subscribe(|_, _| {})
            .await
    });
    let join2 = next_event(&mut ws1, "phx_join").await;
    assert_eq!(join2["topic"], "realtime:leaves-only");
    assert_eq!(
        join2["payload"]["config"]["presence"],
        json!({"key": "", "enabled": true})
    );
    reply(&mut ws1, &join2, json!({})).await;
    sub.await.unwrap().unwrap();

    // The refused presence calls sent nothing.
    client.disconnect().await.unwrap();
    let rest = drain_until_closed(&mut ws1).await;
    assert!(rest.iter().all(|v| v["event"] != "presence"), "{rest:?}");
}

/// Read the remaining text frames until the client closes the connection.
async fn drain_until_closed(ws: &mut Ws) -> Vec<Value> {
    let mut frames = vec![];
    let deadline = Instant::now() + WAIT;
    loop {
        match tokio::time::timeout_at(deadline.into(), ws.next()).await {
            Ok(Some(Ok(Message::Text(t)))) => frames.push(from_wire(&t)),
            Ok(Some(Ok(Message::Close(_)))) | Ok(Some(Err(_))) | Ok(None) => return frames,
            Ok(Some(Ok(_))) => {}
            Err(_) => panic!("connection not closed"),
        }
    }
}

/// A `phx_join` that is never answered (realtime-js `rejoinTimer` parity):
/// `subscribe` returns the channel after the channel timeout, the status
/// callback gets `TimedOut`, the channel stays registered as `Errored` (the
/// topic is taken), and a new `phx_join` goes out after the backoff. Once
/// the server answers that one, the channel is `Joined`, the callback gets
/// `Subscribed` and sends use the new `join_ref`.
#[tokio::test(flavor = "multi_thread")]
async fn subscribe_timeout_keeps_channel_and_rejoins() {
    // A backoff long enough that the checks below run before the retry.
    let (l, client) = setup_rejoin_delay(Duration::from_millis(300)).await;
    let (r, mut ws1) = tokio::join!(client.connect(), accept(&l));
    r.unwrap();

    let timeout = Duration::from_millis(200);
    let (statuses, cb) = recorder();
    let started = Instant::now();
    let (result, join) = tokio::join!(
        client.channel("slow").timeout(timeout).subscribe(cb),
        next_event(&mut ws1, "phx_join")
    );
    let elapsed = started.elapsed();
    let ch = result.expect("a timed-out subscribe returns the channel");
    assert!(elapsed >= timeout, "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
    assert_eq!(
        *statuses.lock().unwrap(),
        vec![(SubscriptionStatus::TimedOut, None)]
    );
    assert_eq!(ch.state().await, ChannelState::Errored);
    assert_eq!(client.channels().len(), 1, "the channel stays registered");
    let dup = client.channel("slow").subscribe(|_, _| {}).await.err();
    assert!(
        matches!(dup, Some(RealtimeError::ChannelAlreadyExists(_))),
        "the topic is still taken while the channel retries: {dup:?}"
    );

    // The retry is a new join with the same payload.
    let retry = next_event(&mut ws1, "phx_join").await;
    assert_ne!(retry["join_ref"], join["join_ref"]);
    assert_eq!(retry["payload"], join["payload"]);
    assert_eq!(ch.state().await, ChannelState::Joining);
    reply(&mut ws1, &retry, json!({})).await;
    wait_for("Subscribed after the retry", || async {
        status_list(&statuses).len() >= 2
    })
    .await;
    assert_eq!(ch.state().await, ChannelState::Joined);
    assert_eq!(
        status_list(&statuses),
        vec![SubscriptionStatus::TimedOut, SubscriptionStatus::Subscribed]
    );
    ch.send_broadcast("e", json!({})).await.unwrap();
    let b = next_event(&mut ws1, "broadcast").await;
    assert_eq!(b["join_ref"], retry["join_ref"]);
    client.disconnect().await.unwrap();
}

/// Unsubscribing or removing a channel while it waits for its rejoin cancels
/// the retry: the unsubscribed one sends `phx_leave`, and no `phx_join` goes
/// out for either after the backoff.
#[tokio::test(flavor = "multi_thread")]
async fn unsubscribe_during_rejoin_backoff_stops_retries() {
    let backoff = Duration::from_millis(300);
    let (l, client) = setup_rejoin_delay(backoff).await;
    let (r, mut ws1) = tokio::join!(client.connect(), accept(&l));
    r.unwrap();

    let timeout = Duration::from_millis(100);
    let (statuses_a, cb_a) = recorder();
    let (statuses_b, cb_b) = recorder();
    let (a, b, joins) = tokio::join!(
        client.channel("a").timeout(timeout).subscribe(cb_a),
        client.channel("b").timeout(timeout).subscribe(cb_b),
        async {
            let first = next_event(&mut ws1, "phx_join").await;
            let second = next_event(&mut ws1, "phx_join").await;
            [first, second]
        }
    );
    let (a, b) = (a.unwrap(), b.unwrap());
    let mut topics: Vec<&str> = joins.iter().map(|j| j["topic"].as_str().unwrap()).collect();
    topics.sort_unstable();
    assert_eq!(topics, ["realtime:a", "realtime:b"]);
    assert_eq!(status_list(&statuses_a), vec![SubscriptionStatus::TimedOut]);
    assert_eq!(status_list(&statuses_b), vec![SubscriptionStatus::TimedOut]);
    assert_eq!(client.channels().len(), 2);

    a.unsubscribe().await.unwrap();
    client.remove_channel(&b).await.unwrap();
    assert!(client.channels().is_empty());
    assert_eq!(a.state().await, ChannelState::Closed);
    assert_eq!(b.state().await, ChannelState::Closed);

    // Well past the backoff: one leave each (with the timed-out join_ref),
    // and no join.
    let (msgs, _) = drain(&mut ws1, backoff * 2, true).await;
    let mut leaves: Vec<(&str, &Value)> = msgs
        .iter()
        .map(|m| {
            assert_eq!(m["event"], "phx_leave", "{msgs:?}");
            (m["topic"].as_str().unwrap(), &m["join_ref"])
        })
        .collect();
    leaves.sort_unstable_by_key(|(topic, _)| *topic);
    let mut expected: Vec<(&str, &Value)> = joins
        .iter()
        .map(|j| (j["topic"].as_str().unwrap(), &j["join_ref"]))
        .collect();
    expected.sort_unstable_by_key(|(topic, _)| *topic);
    assert_eq!(leaves, expected);
    assert_eq!(
        status_list(&statuses_a),
        vec![SubscriptionStatus::TimedOut, SubscriptionStatus::Closed]
    );
    assert_eq!(
        status_list(&statuses_b),
        vec![SubscriptionStatus::TimedOut, SubscriptionStatus::Closed]
    );
    assert!(client.is_connected());
    client.disconnect().await.unwrap();
}

/// `remove_channel` has `unsubscribe` semantics in every state (realtime-js
/// `removeChannel`): an `Errored` channel waiting for its rejoin and a
/// `Joined` one both send `phx_leave` with their `join_ref`, report `Closed`
/// and are forgotten; the rejoin is cancelled. Removing an already
/// unsubscribed channel sends nothing and calls nothing back.
#[tokio::test(flavor = "multi_thread")]
async fn remove_channel_leaves_errored_and_joined_channels() {
    let backoff = Duration::from_millis(300);
    let (l, client) = setup_rejoin_delay(backoff).await;
    let (r, mut ws1) = tokio::join!(client.connect(), accept(&l));
    r.unwrap();
    let (errored, statuses_e, join_e) = join_room(&client, &mut ws1, "errored").await;
    let (joined, statuses_j, join_j) = join_room(&client, &mut ws1, "joined").await;

    // The server-side channel of `errored` crashes: `Errored`, rejoin pending.
    send_json(
        &mut ws1,
        json!({"event": "phx_error", "topic": "realtime:errored", "ref": null,
               "join_ref": join_e["join_ref"], "payload": {"reason": "crash"}}),
    )
    .await;
    wait_for("ChannelError after phx_error", || async {
        status_list(&statuses_e).len() >= 2
    })
    .await;
    assert_eq!(errored.state().await, ChannelState::Errored);

    client.remove_channel(&errored).await.unwrap();
    let leave = next_event(&mut ws1, "phx_leave").await;
    assert_eq!(leave["topic"], "realtime:errored");
    assert_eq!(leave["join_ref"], join_e["join_ref"]);
    assert_eq!(errored.state().await, ChannelState::Closed);
    assert_eq!(
        status_list(&statuses_e),
        vec![
            SubscriptionStatus::Subscribed,
            SubscriptionStatus::ChannelError,
            SubscriptionStatus::Closed,
        ]
    );
    assert_eq!(client.channels().len(), 1);

    client.remove_channel(&joined).await.unwrap();
    let leave = next_event(&mut ws1, "phx_leave").await;
    assert_eq!(leave["topic"], "realtime:joined");
    assert_eq!(leave["join_ref"], join_j["join_ref"]);
    assert_eq!(joined.state().await, ChannelState::Closed);
    assert_eq!(
        status_list(&statuses_j),
        vec![SubscriptionStatus::Subscribed, SubscriptionStatus::Closed]
    );
    assert!(client.channels().is_empty());

    // Already removed / unsubscribed: idempotent, silent.
    client.remove_channel(&errored).await.unwrap();
    joined.unsubscribe().await.unwrap();
    client.remove_channel(&joined).await.unwrap();
    client.remove_all_channels().await.unwrap();

    // Past the backoff: no rejoin of `errored`, no second leave.
    let (msgs, _) = drain(&mut ws1, backoff * 2, true).await;
    assert!(msgs.is_empty(), "{msgs:?}");
    assert_eq!(status_list(&statuses_e).len(), 3);
    assert_eq!(status_list(&statuses_j).len(), 2);
    client.disconnect().await.unwrap();
}

/// An error reply to the first join is not retried (realtime-js
/// `CHANNEL_ERROR`): `subscribe` fails with the server's reason, the
/// callback gets `ChannelError`, the channel is forgotten and no further
/// `phx_join` is sent.
#[tokio::test(flavor = "multi_thread")]
async fn join_error_reply_fails_subscribe_without_retry() {
    let (l, client) = setup(Duration::from_secs(30)).await;
    let (r, mut ws1) = tokio::join!(client.connect(), accept(&l));
    r.unwrap();

    let (statuses, cb) = recorder();
    let c2 = client.clone();
    let sub = tokio::spawn(async move { c2.channel("denied").subscribe(cb).await });
    let join = next_event(&mut ws1, "phx_join").await;
    send_json(
        &mut ws1,
        json!({
            "event": "phx_reply", "topic": join["topic"], "ref": join["ref"],
            "join_ref": join["join_ref"],
            "payload": {"status": "error", "response": {"reason": "Unauthorized"}},
        }),
    )
    .await;
    let err = sub.await.unwrap().expect_err("a rejected join must fail");
    assert!(
        matches!(&err, RealtimeError::ServerError(reason) if reason == "Unauthorized"),
        "{err:?}"
    );
    assert_eq!(
        *statuses.lock().unwrap(),
        vec![(
            SubscriptionStatus::ChannelError,
            Some("Server error: Unauthorized".to_string())
        )]
    );
    assert!(client.channels().is_empty());

    // Several backoffs (50 ms) later: nothing was sent for the channel.
    let (msgs, _) = drain(&mut ws1, Duration::from_millis(300), true).await;
    assert!(msgs.is_empty(), "retry after an error reply: {msgs:?}");
    client.disconnect().await.unwrap();
}

/// Replies to the timed-out join that arrive once the retry is in flight are
/// ignored (their `ref` has no waiter and is not the channel's `join_ref`):
/// neither an error nor an `ok` reply changes the channel's status or state,
/// and the retry's own reply completes the join.
#[tokio::test(flavor = "multi_thread")]
async fn stale_reply_to_timed_out_join_is_ignored() {
    let (l, client) = setup(Duration::from_secs(30)).await;
    let (r, mut ws1) = tokio::join!(client.connect(), accept(&l));
    r.unwrap();

    let timeout = Duration::from_millis(100);
    let (statuses, cb) = recorder();
    let (result, join) = tokio::join!(
        client.channel("slow").timeout(timeout).subscribe(cb),
        next_event(&mut ws1, "phx_join")
    );
    let ch = result.expect("a timed-out subscribe returns the channel");
    let retry = next_event(&mut ws1, "phx_join").await;
    assert_ne!(retry["join_ref"], join["join_ref"]);
    assert_eq!(ch.state().await, ChannelState::Joining);

    // Stale error reply: accepted, it would show up as `ChannelError`.
    send_json(
        &mut ws1,
        json!({
            "event": "phx_reply", "topic": join["topic"], "ref": join["ref"],
            "join_ref": join["join_ref"],
            "payload": {"status": "error", "response": {"reason": "stale"}},
        }),
    )
    .await;
    // Stale ok reply: accepted, it would show up as an extra `Subscribed`.
    reply(&mut ws1, &join, json!({})).await;
    // The reader handles frames in order, so the retry's reply is only seen
    // after both stale ones were processed.
    reply(&mut ws1, &retry, json!({})).await;
    wait_for("Subscribed after the retry", || async {
        status_list(&statuses).len() >= 2
    })
    .await;
    assert_eq!(ch.state().await, ChannelState::Joined);
    ch.send_broadcast("e", json!({})).await.unwrap();
    let b = next_event(&mut ws1, "broadcast").await;
    assert_eq!(b["join_ref"], retry["join_ref"]);
    assert_eq!(
        status_list(&statuses),
        vec![SubscriptionStatus::TimedOut, SubscriptionStatus::Subscribed]
    );
    client.disconnect().await.unwrap();
}

/// Reconnect attempts follow `reconnect.intervals` then `fallback`, and stop
/// after `max_attempts`. Measured on real sockets (paused time would also
/// stall the I/O timeouts): every gap is at least the configured delay (the
/// client only sleeps after the previous attempt failed, which is after the
/// server recorded it) and at most the delay plus a generous margin.
#[tokio::test(flavor = "multi_thread")]
async fn reconnect_follows_backoff_schedule_then_gives_up() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let mut cfg = RealtimeConfig::new(format!("http://127.0.0.1:{port}"), "anon-key");
    cfg.heartbeat_interval = Duration::from_secs(30);
    cfg.subscribe_timeout = Duration::from_secs(3);
    cfg.connect_timeout = Duration::from_secs(2);
    let schedule = [
        Duration::from_millis(100),
        Duration::from_millis(300),
        Duration::from_millis(600),
    ];
    cfg.reconnect = ReconnectConfig::default()
        .with_intervals(schedule[..2].to_vec())
        .with_fallback(schedule[2])
        .with_max_attempts(Some(3));
    let client = RealtimeClient::with_config(cfg).unwrap();
    let (r, mut ws1) = tokio::join!(client.connect(), accept(&l));
    r.unwrap();
    let (ch, statuses, _) = join_room(&client, &mut ws1, "room").await;

    // Every reconnect attempt is accepted at TCP level and dropped, so the
    // WebSocket handshake fails at once.
    let stamps: Arc<Mutex<Vec<Instant>>> = Arc::new(Mutex::new(Vec::new()));
    let rejecter = {
        let stamps = stamps.clone();
        tokio::spawn(async move {
            loop {
                let (s, _) = l.accept().await.unwrap();
                stamps.lock().unwrap().push(Instant::now());
                drop(s);
            }
        })
    };
    let lost_at = Instant::now();
    drop(ws1);
    wait_for("the give-up ChannelError", || async {
        status_list(&statuses).len() >= 2
    })
    .await;
    rejecter.abort();
    let _ = rejecter.await;

    let stamps = stamps.lock().unwrap().clone();
    assert_eq!(stamps.len(), 3, "attempts before giving up");
    let gaps = [
        stamps[0] - lost_at,
        stamps[1] - stamps[0],
        stamps[2] - stamps[1],
    ];
    for (n, (gap, delay)) in gaps.iter().zip(schedule).enumerate() {
        assert!(
            *gap >= delay && *gap < delay + Duration::from_millis(500),
            "attempt {}: gap {gap:?}, configured {delay:?} (all gaps {gaps:?})",
            n + 1
        );
    }
    assert_eq!(ch.state().await, ChannelState::Errored);
    assert!(!client.is_connected());
    let statuses = statuses.lock().unwrap().clone();
    assert_eq!(
        statuses,
        vec![
            (SubscriptionStatus::Subscribed, None),
            (
                SubscriptionStatus::ChannelError,
                Some(RealtimeError::ConnectionClosed.to_string())
            ),
        ]
    );
}

/// postgres_changes routing matrix: three bindings with different events,
/// schemas and filters; the server tags each change with the ids of the
/// subscriptions it matched, and only those bindings fire (and only for
/// their event type). Counts and payloads are exact.
#[tokio::test(flavor = "multi_thread")]
async fn postgres_changes_filter_matrix() {
    let (l, client) = setup(Duration::from_secs(30)).await;
    let (r, mut ws1) = tokio::join!(client.connect(), accept(&l));
    r.unwrap();

    type Hits = Arc<Mutex<Vec<(String, String, Value)>>>;
    let hits: [Hits; 3] = Default::default();
    let record = |h: &Hits| {
        let h = h.clone();
        move |p: supabase_client_realtime::PostgresChangePayload| {
            h.lock().unwrap().push((
                format!("{}.{}", p.schema, p.table),
                p.change_type,
                p.record.unwrap_or(Value::Null)["n"].clone(),
            ));
        }
    };
    let (h0, h1, h2) = (record(&hits[0]), record(&hits[1]), record(&hits[2]));
    let c2 = client.clone();
    let sub = tokio::spawn(async move {
        c2.channel("db")
            .on_postgres_changes(
                PostgresChangesEvent::Insert,
                PostgresChangesFilter::new("public", "a"),
                h0,
            )
            .on_postgres_changes(
                PostgresChangesEvent::All,
                PostgresChangesFilter::new("public", "b").with_filter("id=eq.1"),
                h1,
            )
            .on_postgres_changes(
                PostgresChangesEvent::Update,
                PostgresChangesFilter::new("other_schema", "c"),
                h2,
            )
            .subscribe(|_, _| {})
            .await
    });
    let join = next_event(&mut ws1, "phx_join").await;
    assert_eq!(
        join["payload"]["config"]["postgres_changes"],
        json!([
            {"event": "INSERT", "schema": "public", "table": "a"},
            {"event": "*", "schema": "public", "table": "b", "filter": "id=eq.1"},
            {"event": "UPDATE", "schema": "other_schema", "table": "c"},
        ])
    );
    reply(
        &mut ws1,
        &join,
        json!({"postgres_changes": [
            {"id": 101, "event": "INSERT", "schema": "public", "table": "a"},
            {"id": 102, "event": "*", "schema": "public", "table": "b", "filter": "id=eq.1"},
            {"id": 103, "event": "UPDATE", "schema": "other_schema", "table": "c"},
        ]}),
    )
    .await;
    sub.await.unwrap().unwrap();

    let change = |ids: Value, schema: &str, table: &str, kind: &str, n: u32| {
        let mut payload = json!({
            "data": {
                "schema": schema, "table": table, "type": kind, "columns": [],
                "commit_timestamp": "2024-01-01T00:00:00Z", "record": {"id": 1, "n": n},
                "old_record": null, "errors": null
            }
        });
        if !ids.is_null() {
            payload["ids"] = ids;
        }
        json!({"event": "postgres_changes", "topic": "realtime:db", "ref": null,
               "join_ref": join["join_ref"], "payload": payload})
    };
    let frames = [
        change(json!([101]), "public", "a", "INSERT", 1), // -> 0
        change(json!([102]), "public", "b", "UPDATE", 2), // -> 1
        change(json!([102]), "public", "b", "DELETE", 3), // -> 1
        change(json!([103]), "other_schema", "c", "UPDATE", 4), // -> 2
        change(json!([102, 103]), "public", "b", "UPDATE", 5), // -> 1 and 2
        change(json!([999]), "public", "a", "INSERT", 6), // unknown id: none
        change(Value::Null, "public", "a", "INSERT", 7),  // no ids: none
        change(json!([101]), "public", "a", "UPDATE", 8), // INSERT-only binding: none
        change(json!([103]), "other_schema", "c", "DELETE", 9), // UPDATE-only binding: none
        change(json!([]), "public", "b", "INSERT", 10),   // empty ids: none
        change(json!([103]), "other_schema", "c", "UPDATE", 11), // -> 2 (last)
    ];
    for frame in frames {
        send_json(&mut ws1, frame).await;
    }
    // Frames are dispatched in order: the last one reaching binding 2 means
    // every earlier frame was handled.
    wait_for("the last change", || async {
        hits[2]
            .lock()
            .unwrap()
            .last()
            .is_some_and(|(_, _, n)| *n == 11)
    })
    .await;

    let got = |i: usize| hits[i].lock().unwrap().clone();
    assert_eq!(got(0), vec![("public.a".into(), "INSERT".into(), json!(1))]);
    assert_eq!(
        got(1),
        vec![
            ("public.b".into(), "UPDATE".into(), json!(2)),
            ("public.b".into(), "DELETE".into(), json!(3)),
            ("public.b".into(), "UPDATE".into(), json!(5)),
        ]
    );
    assert_eq!(
        got(2),
        vec![
            ("other_schema.c".into(), "UPDATE".into(), json!(4)),
            ("public.b".into(), "UPDATE".into(), json!(5)),
            ("other_schema.c".into(), "UPDATE".into(), json!(11)),
        ]
    );
    client.disconnect().await.unwrap();
}
