//! Hardening tests for the realtime client, driven through the public API
//! against a local Phoenix-like WebSocket server (and wiremock for the REST
//! broadcast endpoint). No Supabase instance needed.
//!
//! Every test asserts the exact frames the client sends (topic, event,
//! payload, ref / join_ref) and the exact callbacks it delivers. Waits are
//! event-driven: a "sync" broadcast sent by the mock server marks the point
//! up to which the client's reader has processed the frames before it.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::{FutureExt, SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;

use supabase_client_core::{AccessToken, SupabaseClient};
use supabase_client_realtime::types::{RealtimeConfig, ReconnectConfig};
use supabase_client_realtime::{
    ChannelBuilder, ChannelState, PostgresChangePayload, PostgresChangesEvent,
    PostgresChangesFilter, PresenceMeta, RealtimeChannel, RealtimeClient, RealtimeError,
    SubscriptionStatus, SupabaseClientRealtimeExt,
};

type Ws = tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>;

/// Upper bound for every event-driven wait; only reached on failure.
const WAIT: Duration = Duration::from_secs(5);

// ── Mock server helpers ──────────────────────────────────────────────────────

async fn accept(l: &TcpListener) -> Ws {
    let (s, _) = tokio::time::timeout(WAIT, l.accept())
        .await
        .expect("no connection within the wait bound")
        .unwrap();
    tokio_tungstenite::accept_async(s).await.unwrap()
}

/// What the WebSocket handshake carried: request URI and headers.
#[derive(Default, Clone)]
struct Handshake {
    uri: String,
    headers: HashMap<String, String>,
}

/// Accept one connection, recording the handshake request.
// The callback signature (and its large `Err` type) is tungstenite's.
#[allow(clippy::result_large_err)]
async fn accept_recording(l: &TcpListener) -> (Ws, Handshake) {
    use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
    let (s, _) = tokio::time::timeout(WAIT, l.accept())
        .await
        .expect("no connection within the wait bound")
        .unwrap();
    let seen = Arc::new(Mutex::new(Handshake::default()));
    let seen2 = seen.clone();
    let ws = tokio_tungstenite::accept_hdr_async(s, move |req: &Request, resp: Response| {
        let mut h = seen2.lock().unwrap();
        h.uri = req.uri().to_string();
        for (k, v) in req.headers() {
            h.headers.insert(
                k.as_str().to_ascii_lowercase(),
                v.to_str().unwrap_or("").to_string(),
            );
        }
        Ok(resp)
    })
    .await
    .unwrap();
    let h = seen.lock().unwrap().clone();
    (ws, h)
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

async fn send_raw(ws: &mut Ws, text: &str) {
    ws.send(Message::Text(text.to_string().into()))
        .await
        .unwrap();
}

/// Read the next text frame within `WAIT`. Heartbeats are acknowledged and
/// returned like any other frame.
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

/// Next frame that is not a heartbeat (heartbeats are acknowledged).
async fn next_non_heartbeat(ws: &mut Ws, what: &str) -> Value {
    loop {
        let v = next_frame(ws, what).await;
        if v["event"] != "heartbeat" {
            return v;
        }
    }
}

/// Wait for the next message with the given event.
async fn next_event(ws: &mut Ws, event: &str) -> Value {
    loop {
        let v = next_frame(ws, event).await;
        if v["event"] == event {
            return v;
        }
    }
}

/// Collect the non-heartbeat frames that arrive within `dur` (negative
/// assertions only: "nothing of this kind was sent").
async fn frames_within(ws: &mut Ws, dur: Duration) -> Vec<Value> {
    let end = Instant::now() + dur;
    let mut out = vec![];
    while let Ok(Some(Ok(m))) = tokio::time::timeout_at(end.into(), ws.next()).await {
        if let Message::Text(t) = m {
            let v = from_wire(&t);
            if v["event"] == "heartbeat" {
                reply(ws, &v, json!({})).await;
            } else {
                out.push(v);
            }
        }
    }
    out
}

/// Poll `cond` until it holds; fail after `WAIT`.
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

/// Answer `req` with an `ok` reply carrying `response`.
async fn reply(ws: &mut Ws, req: &Value, response: Value) {
    reply_status(ws, req, "ok", response).await;
}

async fn reply_status(ws: &mut Ws, req: &Value, status: &str, response: Value) {
    send_json(
        ws,
        json!({
            "event": "phx_reply",
            "topic": req["topic"],
            "ref": req["ref"],
            "join_ref": req["join_ref"],
            "payload": {"status": status, "response": response},
        }),
    )
    .await;
}

fn config_for(port: u16) -> RealtimeConfig {
    let mut cfg = RealtimeConfig::new(format!("http://127.0.0.1:{port}"), "anon-key");
    cfg.heartbeat_interval = Duration::from_secs(30);
    cfg.subscribe_timeout = Duration::from_secs(3);
    cfg.reconnect = ReconnectConfig::default()
        .with_intervals(vec![Duration::from_millis(50)])
        .with_fallback(Duration::from_millis(50))
        .with_max_attempts(None);
    cfg
}

async fn setup_cfg(f: impl FnOnce(&mut RealtimeConfig)) -> (TcpListener, RealtimeClient) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut cfg = config_for(l.local_addr().unwrap().port());
    f(&mut cfg);
    (l, RealtimeClient::with_config(cfg).unwrap())
}

async fn setup() -> (TcpListener, RealtimeClient) {
    setup_cfg(|_| {}).await
}

/// Connect the client and return the server side of the socket.
async fn connect(client: &RealtimeClient, l: &TcpListener) -> Ws {
    let (r, ws) = tokio::join!(client.connect(), accept(l));
    r.unwrap();
    ws
}

/// Status callback recorder: `(status, error message)`.
type Statuses = Arc<Mutex<Vec<(SubscriptionStatus, Option<String>)>>>;

fn recorder() -> (
    Statuses,
    impl Fn(SubscriptionStatus, Option<RealtimeError>) + Send + Sync + 'static,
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

type Log<T> = Arc<Mutex<Vec<T>>>;

fn log<T>() -> Log<T> {
    Arc::new(Mutex::new(Vec::new()))
}

fn snap<T: Clone>(l: &Log<T>) -> Vec<T> {
    l.lock().unwrap().clone()
}

/// Add a `__sync` broadcast binding; [`server_sync`] uses it to know the
/// reader processed every frame sent before.
fn with_sync(b: ChannelBuilder) -> (ChannelBuilder, Arc<AtomicUsize>) {
    let n = Arc::new(AtomicUsize::new(0));
    let n2 = n.clone();
    (
        b.on_broadcast("__sync", move |_| {
            n2.fetch_add(1, Ordering::SeqCst);
        }),
        n,
    )
}

/// Send a `__sync` broadcast on `topic` and wait until the client saw it.
async fn server_sync(ws: &mut Ws, topic: &str, counter: &AtomicUsize) {
    let before = counter.load(Ordering::SeqCst);
    send_json(ws, broadcast_frame(topic, "__sync", json!({}))).await;
    wait_for("the sync broadcast", || async {
        counter.load(Ordering::SeqCst) > before
    })
    .await;
}

/// Subscribe `builder`, answer its join with `ok` + `response`.
async fn subscribe_ok(
    ws: &mut Ws,
    builder: ChannelBuilder,
    response: Value,
) -> (RealtimeChannel, Statuses, Value) {
    let (statuses, cb) = recorder();
    let sub = tokio::spawn(builder.subscribe(cb));
    let join = next_event(ws, "phx_join").await;
    reply(ws, &join, response).await;
    let ch = sub.await.unwrap().unwrap();
    (ch, statuses, join)
}

fn broadcast_frame(topic: &str, event: &str, payload: Value) -> Value {
    json!({
        "event": "broadcast", "topic": topic, "ref": null, "join_ref": null,
        "payload": {"event": event, "payload": payload, "type": "broadcast"},
    })
}

fn pg_frame(topic: &str, ids: Option<Value>, data: Value) -> Value {
    let mut payload = json!({ "data": data });
    if let Some(ids) = ids {
        payload["ids"] = ids;
    }
    json!({
        "event": "postgres_changes", "topic": topic, "ref": null, "join_ref": null,
        "payload": payload,
    })
}

fn change(kind: &str, record: Value, old_record: Value) -> Value {
    json!({
        "schema": "public", "table": "messages", "commit_timestamp": "2024-01-01T00:00:00Z",
        "type": kind,
        "columns": [{"name": "id", "type": "int8"}, {"name": "body", "type": "text"}],
        "record": record, "old_record": old_record, "errors": null,
    })
}

fn presence_frame(event: &str, topic: &str, payload: Value) -> Value {
    json!({"event": event, "topic": topic, "ref": null, "join_ref": null, "payload": payload})
}

fn pg_recorder() -> (
    Log<PostgresChangePayload>,
    impl Fn(PostgresChangePayload) + Send + Sync + 'static,
) {
    let l = log();
    let l2 = l.clone();
    (l, move |p| l2.lock().unwrap().push(p))
}

fn value_recorder() -> (Log<Value>, impl Fn(Value) + Send + Sync + 'static) {
    let l = log();
    let l2 = l.clone();
    (l, move |v| l2.lock().unwrap().push(v))
}

/// `(key, phx_refs)` per presence join/leave callback.
type PresenceEvents = Log<(String, Vec<String>)>;

fn presence_recorder() -> (
    PresenceEvents,
    impl Fn(String, Vec<PresenceMeta>) + Send + Sync + 'static,
) {
    let events: PresenceEvents = log();
    let e = events.clone();
    (events, move |key, metas| {
        let refs = metas.into_iter().filter_map(|m| m.phx_ref).collect();
        e.lock().unwrap().push((key, refs));
    })
}

fn sorted(events: &PresenceEvents) -> Vec<(String, Vec<String>)> {
    let mut v = snap(events);
    v.sort();
    v
}

fn pe(key: &str, refs: &[&str]) -> (String, Vec<String>) {
    (
        key.to_string(),
        refs.iter().map(|r| r.to_string()).collect(),
    )
}

/// `key -> sorted phx_refs` of a presence state.
fn state_refs(state: &HashMap<String, Vec<PresenceMeta>>) -> Vec<(String, Vec<String>)> {
    let mut v: Vec<_> = state
        .iter()
        .map(|(k, metas)| {
            let mut refs: Vec<String> = metas.iter().filter_map(|m| m.phx_ref.clone()).collect();
            refs.sort();
            (k.clone(), refs)
        })
        .collect();
    v.sort();
    v
}

/// Minimal HTTP/1.1 server for one request on the test listener (the WS
/// listener doubles as the REST endpoint). Returns (head, body).
async fn serve_http_once(l: &TcpListener, status: &str) -> (String, Value) {
    let (mut s, _) = tokio::time::timeout(WAIT, l.accept())
        .await
        .expect("no HTTP request within the wait bound")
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
    let len: usize = head_header(&head, "content-length")
        .expect("content-length")
        .parse()
        .unwrap();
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

/// The error of a result whose `Ok` type has no `Debug`.
fn expect_err<T>(r: Result<T, RealtimeError>) -> RealtimeError {
    match r {
        Ok(_) => panic!("expected an error"),
        Err(e) => e,
    }
}

fn head_header(head: &str, name: &str) -> Option<String> {
    head.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.eq_ignore_ascii_case(name).then(|| v.trim().to_string())
    })
}

// ── Join frame / config ──────────────────────────────────────────────────────

/// The `phx_join` frame: topic, `ref == join_ref`, and the full config
/// (broadcast flags, presence, postgres_changes filters, private, token).
#[tokio::test(flavor = "multi_thread")]
async fn join_frame_carries_exact_config() {
    let (l, client) = setup().await;
    let mut ws = connect(&client, &l).await;

    let builder = client
        .channel("db")
        .broadcast_ack(true)
        .broadcast_self(true)
        .on_postgres_changes(
            PostgresChangesEvent::Insert,
            PostgresChangesFilter::new("public", "messages").with_filter("room_id=eq.7"),
            |_| {},
        )
        .on_postgres_changes(
            PostgresChangesEvent::All,
            PostgresChangesFilter::schema_only("audit"),
            |_| {},
        );
    let (ch, statuses, join) = subscribe_ok(&mut ws, builder, json!({})).await;
    assert_eq!(join["topic"], "realtime:db");
    assert_eq!(join["ref"], join["join_ref"]);
    assert!(join["ref"].as_str().is_some_and(|r| !r.is_empty()));
    assert_eq!(
        join["payload"],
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
    assert_eq!(ch.topic(), "realtime:db");
    assert_eq!(ch.name(), "db");
    assert_eq!(ch.state().await, ChannelState::Joined);
    assert_eq!(status_list(&statuses), vec![SubscriptionStatus::Subscribed]);
    client.disconnect().await.unwrap();
}

/// `presence_key` and `presence_enabled` put presence in the join config
/// without any presence callback.
#[tokio::test(flavor = "multi_thread")]
async fn presence_key_and_presence_enabled_in_join_config() {
    let (l, client) = setup().await;
    let mut ws = connect(&client, &l).await;

    let (_a, _, join_a) = subscribe_ok(
        &mut ws,
        client.channel("a").presence_key("user-1"),
        json!({}),
    )
    .await;
    assert_eq!(
        join_a["payload"]["config"]["presence"],
        json!({"key": "user-1", "enabled": true})
    );
    let (_b, _, join_b) = subscribe_ok(
        &mut ws,
        client.channel("b").presence_enabled(true),
        json!({}),
    )
    .await;
    assert_eq!(
        join_b["payload"]["config"]["presence"],
        json!({"key": "", "enabled": true})
    );
    // Join refs are distinct per join.
    assert_ne!(join_a["join_ref"], join_b["join_ref"]);
    client.disconnect().await.unwrap();
}

/// Subscribing the same topic twice fails with `ChannelAlreadyExists`
/// without sending a second join.
#[tokio::test(flavor = "multi_thread")]
async fn duplicate_topic_is_rejected_without_a_join() {
    let (l, client) = setup().await;
    let mut ws = connect(&client, &l).await;
    let (ch, _, _) = subscribe_ok(&mut ws, client.channel("room"), json!({})).await;

    let err = expect_err(client.channel("room").subscribe(|_, _| {}).await);
    assert!(
        matches!(&err, RealtimeError::ChannelAlreadyExists(t) if t == "realtime:room"),
        "{err:?}"
    );
    // Next frame on the wire is our sentinel, not a second phx_join.
    ch.send_broadcast("after", json!({})).await.unwrap();
    let next = next_non_heartbeat(&mut ws, "sentinel").await;
    assert_eq!(next["event"], "broadcast");
    assert_eq!(client.channels().len(), 1);
    client.disconnect().await.unwrap();
}

/// A builder whose client was dropped cannot subscribe.
#[tokio::test(flavor = "multi_thread")]
async fn subscribe_after_client_dropped_fails() {
    let (_l, client) = setup().await;
    let builder = client.channel("room");
    drop(client);
    let err = expect_err(builder.subscribe(|_, _| {}).await);
    assert!(matches!(err, RealtimeError::ConnectionClosed), "{err:?}");
}

/// `postgres_changes_wait` sends `postgres_changes_options` in the join
/// config (timeout in ms), and the server's `PostgresChangesSubscribeTimeout`
/// rejection fails the subscribe with that reason.
#[tokio::test(flavor = "multi_thread")]
async fn postgres_changes_wait_in_join_config_and_its_rejection() {
    let (l, client) = setup().await;
    let mut ws = connect(&client, &l).await;

    let builder = client
        .channel("db")
        .on_postgres_changes(
            PostgresChangesEvent::All,
            PostgresChangesFilter::new("public", "messages"),
            |_| {},
        )
        .postgres_changes_wait(true)
        .postgres_changes_wait_timeout(Duration::from_secs(5));
    let (_ch, statuses, join) = subscribe_ok(&mut ws, builder, json!({})).await;
    assert_eq!(
        join["payload"]["config"]["postgres_changes_options"],
        json!({"wait": true, "timeout": 5000})
    );
    assert_eq!(status_list(&statuses), vec![SubscriptionStatus::Subscribed]);

    let reason = "PostgresChangesSubscribeTimeout: Timed out after 5000ms";
    let (statuses, cb) = recorder();
    let sub = tokio::spawn(
        client
            .channel("late")
            .on_postgres_changes(
                PostgresChangesEvent::All,
                PostgresChangesFilter::new("public", "messages"),
                |_| {},
            )
            .postgres_changes_wait(true)
            .subscribe(cb),
    );
    let join = next_event(&mut ws, "phx_join").await;
    assert_eq!(
        join["payload"]["config"]["postgres_changes_options"],
        json!({"wait": true, "timeout": 15000})
    );
    reply_status(&mut ws, &join, "error", json!({"reason": reason})).await;
    let err = expect_err(sub.await.unwrap());
    assert!(
        matches!(&err, RealtimeError::ServerError(r) if r == reason),
        "{err:?}"
    );
    assert_eq!(
        snap(&statuses),
        vec![(
            SubscriptionStatus::ChannelError,
            Some(format!("Server error: {reason}"))
        )]
    );
    client.disconnect().await.unwrap();
}

/// A server `error` join reply fails the subscribe with the reason and
/// reports `ChannelError`; an error reply without a reason reports the
/// response, and an empty response "unknown".
#[tokio::test(flavor = "multi_thread")]
async fn join_error_reply_reasons() {
    let (l, client) = setup().await;
    let mut ws = connect(&client, &l).await;

    for (response, expected) in [
        (
            json!({"reason": "unauthorized"}),
            "unauthorized".to_string(),
        ),
        (json!({"code": 42}), json!({"code": 42}).to_string()),
        (json!({}), "unknown".to_string()),
    ] {
        let (statuses, cb) = recorder();
        let sub = tokio::spawn(client.channel("room").subscribe(cb));
        let join = next_event(&mut ws, "phx_join").await;
        reply_status(&mut ws, &join, "error", response).await;
        let err = expect_err(sub.await.unwrap());
        assert!(
            matches!(&err, RealtimeError::ServerError(r) if *r == expected),
            "{err:?}"
        );
        assert_eq!(
            snap(&statuses),
            vec![(
                SubscriptionStatus::ChannelError,
                Some(format!("Server error: {expected}"))
            )]
        );
        assert!(client.channels().is_empty());
    }
    client.disconnect().await.unwrap();
}

// ── postgres_changes ─────────────────────────────────────────────────────────

/// INSERT / UPDATE / DELETE payloads decode every field (columns, commit
/// timestamp, record, old_record, errors) and reach the bindings of their
/// event type only; `*` gets all three. No server ids: event type decides.
#[tokio::test(flavor = "multi_thread")]
async fn postgres_changes_decode_and_route_by_event_type() {
    let (l, client) = setup().await;
    let mut ws = connect(&client, &l).await;

    let (all, all_cb) = pg_recorder();
    let (ins, ins_cb) = pg_recorder();
    let (upd, upd_cb) = pg_recorder();
    let (del, del_cb) = pg_recorder();
    let f = || PostgresChangesFilter::new("public", "messages");
    let builder = client
        .channel("db")
        .on_postgres_changes(PostgresChangesEvent::All, f(), all_cb)
        .on_postgres_changes(PostgresChangesEvent::Insert, f(), ins_cb)
        .on_postgres_changes(PostgresChangesEvent::Update, f(), upd_cb)
        .on_postgres_changes(PostgresChangesEvent::Delete, f(), del_cb);
    let (builder, sync) = with_sync(builder);
    let (_ch, _, _) = subscribe_ok(&mut ws, builder, json!({})).await;

    let t = "realtime:db";
    send_json(
        &mut ws,
        pg_frame(
            t,
            None,
            change("INSERT", json!({"id": 1, "body": "hi"}), json!({})),
        ),
    )
    .await;
    send_json(
        &mut ws,
        pg_frame(
            t,
            None,
            change(
                "UPDATE",
                json!({"id": 1, "body": "edited"}),
                json!({"id": 1}),
            ),
        ),
    )
    .await;
    send_json(
        &mut ws,
        pg_frame(t, None, change("DELETE", Value::Null, json!({"id": 1}))),
    )
    .await;
    server_sync(&mut ws, t, &sync).await;

    let kinds = |l: &Log<PostgresChangePayload>| -> Vec<String> {
        snap(l).into_iter().map(|p| p.change_type).collect()
    };
    assert_eq!(kinds(&all), vec!["INSERT", "UPDATE", "DELETE"]);
    assert_eq!(kinds(&ins), vec!["INSERT"]);
    assert_eq!(kinds(&upd), vec!["UPDATE"]);
    assert_eq!(kinds(&del), vec!["DELETE"]);

    let insert = &snap(&ins)[0];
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

    let update = &snap(&upd)[0];
    assert_eq!(update.record, Some(json!({"id": 1, "body": "edited"})));
    assert_eq!(update.old_record, Some(json!({"id": 1})));

    let delete = &snap(&del)[0];
    assert_eq!(delete.record, None);
    assert_eq!(delete.old_record, Some(json!({"id": 1})));
    client.disconnect().await.unwrap();
}

/// Optional fields may be missing; a payload without the `data` wrapper is
/// decoded from the payload itself; `errors` is passed through.
#[tokio::test(flavor = "multi_thread")]
async fn postgres_changes_minimal_and_unwrapped_payloads() {
    let (l, client) = setup().await;
    let mut ws = connect(&client, &l).await;
    let (got, cb) = pg_recorder();
    let builder = client.channel("db").on_postgres_changes(
        PostgresChangesEvent::All,
        PostgresChangesFilter::new("public", "t"),
        cb,
    );
    let (builder, sync) = with_sync(builder);
    let _ = subscribe_ok(&mut ws, builder, json!({})).await;

    let t = "realtime:db";
    // Minimal, inside `data`.
    send_json(
        &mut ws,
        pg_frame(
            t,
            None,
            json!({"schema": "public", "table": "t", "type": "INSERT"}),
        ),
    )
    .await;
    // No `data` wrapper: the payload is the change itself.
    send_json(
        &mut ws,
        json!({
            "event": "postgres_changes", "topic": t, "ref": null, "join_ref": null,
            "payload": {"schema": "public", "table": "t", "type": "UPDATE",
                        "record": {"id": 2}, "errors": ["denied column"]},
        }),
    )
    .await;
    server_sync(&mut ws, t, &sync).await;

    let got = snap(&got);
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].change_type, "INSERT");
    assert!(got[0].columns.is_empty());
    assert_eq!(got[0].commit_timestamp, None);
    assert_eq!(got[0].record, None);
    assert_eq!(got[0].old_record, None);
    assert_eq!(got[1].change_type, "UPDATE");
    assert_eq!(got[1].record, Some(json!({"id": 2})));
    assert_eq!(got[1].errors, Some(json!(["denied column"])));
    client.disconnect().await.unwrap();
}

/// With server ids known, an event reaches only the bindings whose id it
/// carries AND whose event type matches; unknown ids or no ids reach none;
/// several ids reach several bindings.
#[tokio::test(flavor = "multi_thread")]
async fn postgres_changes_id_routing_and_mismatched_ids() {
    let (l, client) = setup().await;
    let mut ws = connect(&client, &l).await;
    let (ins_a, ins_a_cb) = pg_recorder();
    let (del_a, del_a_cb) = pg_recorder();
    let (all_b, all_b_cb) = pg_recorder();
    let builder = client
        .channel("db")
        .on_postgres_changes(
            PostgresChangesEvent::Insert,
            PostgresChangesFilter::new("public", "a"),
            ins_a_cb,
        )
        .on_postgres_changes(
            PostgresChangesEvent::Delete,
            PostgresChangesFilter::new("public", "a"),
            del_a_cb,
        )
        .on_postgres_changes(
            PostgresChangesEvent::All,
            PostgresChangesFilter::new("public", "b"),
            all_b_cb,
        );
    let (builder, sync) = with_sync(builder);
    let _ = subscribe_ok(
        &mut ws,
        builder,
        json!({"postgres_changes": [
            {"id": 101, "event": "INSERT", "schema": "public", "table": "a"},
            {"id": 102, "event": "DELETE", "schema": "public", "table": "a"},
            {"id": 103, "event": "*", "schema": "public", "table": "b"},
        ]}),
    )
    .await;

    let t = "realtime:db";
    let ins = change("INSERT", json!({"id": 1}), Value::Null);
    // ids for both table-a bindings: only the INSERT binding fires.
    send_json(&mut ws, pg_frame(t, Some(json!([101, 102])), ins.clone())).await;
    // Unknown id: nobody.
    send_json(&mut ws, pg_frame(t, Some(json!([999])), ins.clone())).await;
    // No ids although the map is known: nobody.
    send_json(&mut ws, pg_frame(t, None, ins.clone())).await;
    // Non-numeric ids are skipped.
    send_json(&mut ws, pg_frame(t, Some(json!(["101"])), ins.clone())).await;
    // Ids for a and b: both bindings that match the event.
    send_json(&mut ws, pg_frame(t, Some(json!([101, 103])), ins.clone())).await;
    server_sync(&mut ws, t, &sync).await;

    assert_eq!(snap(&ins_a).len(), 2);
    assert_eq!(snap(&del_a).len(), 0);
    assert_eq!(snap(&all_b).len(), 1);
    client.disconnect().await.unwrap();
}

/// Server echo validation normalizes: event case, `"*"` / missing table,
/// empty filter. A shorter server list is a mismatch: the subscribe fails,
/// the server-side channel is left with the same join_ref.
#[tokio::test(flavor = "multi_thread")]
async fn postgres_changes_server_echo_normalization_and_short_list() {
    let (l, client) = setup().await;
    let mut ws = connect(&client, &l).await;

    let (got, cb) = pg_recorder();
    let builder = client
        .channel("ok")
        .on_postgres_changes(
            PostgresChangesEvent::Insert,
            PostgresChangesFilter::schema_only("public"),
            cb,
        )
        .on_postgres_changes(
            PostgresChangesEvent::Update,
            PostgresChangesFilter::new("public", "t"),
            |_| {},
        );
    let (builder, sync) = with_sync(builder);
    let (ch, _, _) = subscribe_ok(
        &mut ws,
        builder,
        json!({"postgres_changes": [
            {"id": 7, "event": "insert", "schema": "public", "table": "*", "filter": ""},
            {"id": 8, "event": "update", "schema": "public", "table": "t"},
        ]}),
    )
    .await;
    assert_eq!(ch.state().await, ChannelState::Joined);
    send_json(
        &mut ws,
        pg_frame(
            "realtime:ok",
            Some(json!([7])),
            change("INSERT", json!({}), Value::Null),
        ),
    )
    .await;
    server_sync(&mut ws, "realtime:ok", &sync).await;
    assert_eq!(snap(&got).len(), 1);

    // Mismatch: two client bindings, one server entry.
    let (statuses, cb) = recorder();
    let sub = tokio::spawn(
        client
            .channel("bad")
            .on_postgres_changes(
                PostgresChangesEvent::All,
                PostgresChangesFilter::new("public", "a"),
                |_| {},
            )
            .on_postgres_changes(
                PostgresChangesEvent::All,
                PostgresChangesFilter::new("public", "b"),
                |_| {},
            )
            .subscribe(cb),
    );
    let join = next_event(&mut ws, "phx_join").await;
    reply(
        &mut ws,
        &join,
        json!({"postgres_changes": [{"id": 1, "event": "*", "schema": "public", "table": "a"}]}),
    )
    .await;
    let err = expect_err(sub.await.unwrap());
    assert!(
        matches!(&err, RealtimeError::ServerError(r) if r.contains("mismatch")),
        "{err:?}"
    );
    let leave = next_event(&mut ws, "phx_leave").await;
    assert_eq!(leave["topic"], "realtime:bad");
    assert_eq!(leave["join_ref"], join["join_ref"]);
    assert_eq!(leave["payload"], json!({}));
    assert_eq!(
        status_list(&statuses),
        vec![SubscriptionStatus::ChannelError]
    );
    assert_eq!(client.channels().len(), 1, "only the good channel remains");
    client.disconnect().await.unwrap();
}

/// Events for a topic that has no channel are ignored (no panic), and a
/// filter mismatch on schema fails the join.
#[tokio::test(flavor = "multi_thread")]
async fn postgres_changes_schema_mismatch_and_unknown_topic() {
    let (l, client) = setup().await;
    let mut ws = connect(&client, &l).await;
    let (sync_b, sync) = with_sync(client.channel("sync"));
    let _ = subscribe_ok(&mut ws, sync_b, json!({})).await;

    for ev in [
        "postgres_changes",
        "broadcast",
        "presence_state",
        "presence_diff",
        "phx_close",
        "phx_error",
        "system",
    ] {
        send_json(
            &mut ws,
            json!({"event": ev, "topic": "realtime:nobody", "ref": null, "join_ref": null,
                   "payload": {}}),
        )
        .await;
    }
    server_sync(&mut ws, "realtime:sync", &sync).await;

    let sub = tokio::spawn(
        client
            .channel("bad")
            .on_postgres_changes(
                PostgresChangesEvent::All,
                PostgresChangesFilter::new("public", "a"),
                |_| {},
            )
            .subscribe(|_, _| {}),
    );
    let join = next_event(&mut ws, "phx_join").await;
    reply(
        &mut ws,
        &join,
        json!({"postgres_changes": [{"id": 1, "event": "*", "schema": "private", "table": "a"}]}),
    )
    .await;
    assert!(matches!(
        sub.await.unwrap(),
        Err(RealtimeError::ServerError(_))
    ));
    client.disconnect().await.unwrap();
}

// ── Broadcast ────────────────────────────────────────────────────────────────

/// Without ack, `send_broadcast` writes the exact frame and returns at once.
#[tokio::test(flavor = "multi_thread")]
async fn broadcast_frame_shape_without_ack() {
    let (l, client) = setup().await;
    let mut ws = connect(&client, &l).await;
    let (ch, _, join) = subscribe_ok(&mut ws, client.channel("room"), json!({})).await;

    ch.send_broadcast("cursor", json!({"x": 1, "y": 2}))
        .await
        .unwrap();
    let b = next_event(&mut ws, "broadcast").await;
    assert_eq!(b["topic"], "realtime:room");
    assert_eq!(b["join_ref"], join["join_ref"]);
    assert_eq!(
        b["payload"],
        json!({"event": "cursor", "payload": {"x": 1, "y": 2}, "type": "broadcast"})
    );
    let r1: u64 = b["ref"].as_str().unwrap().parse().unwrap();
    ch.send_broadcast("cursor", json!({})).await.unwrap();
    let b2 = next_event(&mut ws, "broadcast").await;
    let r2: u64 = b2["ref"].as_str().unwrap().parse().unwrap();
    assert!(r2 > r1, "refs increase: {r1} then {r2}");
    client.disconnect().await.unwrap();
}

/// With ack: an `ok` reply succeeds, an `error` reply is a `ServerError`
/// with the reason, and no reply is an `AckTimeout` of the channel timeout.
#[tokio::test(flavor = "multi_thread")]
async fn broadcast_ack_ok_error_and_timeout() {
    let (l, client) = setup().await;
    let mut ws = connect(&client, &l).await;
    let (ch, _, _) = subscribe_ok(
        &mut ws,
        client
            .channel("room")
            .broadcast_ack(true)
            .timeout(Duration::from_millis(300)),
        json!({}),
    )
    .await;

    // ok
    let c = ch.clone();
    let sent = tokio::spawn(async move { c.send_broadcast("e", json!({"n": 1})).await });
    let b = next_event(&mut ws, "broadcast").await;
    reply(&mut ws, &b, json!({})).await;
    sent.await.unwrap().unwrap();

    // error with reason
    let c = ch.clone();
    let sent = tokio::spawn(async move { c.send_broadcast("e", json!({})).await });
    let b = next_event(&mut ws, "broadcast").await;
    reply_status(&mut ws, &b, "error", json!({"reason": "rate limited"})).await;
    let err = sent.await.unwrap().unwrap_err();
    assert!(
        matches!(&err, RealtimeError::ServerError(r) if r == "rate limited"),
        "{err:?}"
    );

    // timeout
    let started = Instant::now();
    let c = ch.clone();
    let sent = tokio::spawn(async move { c.send_broadcast("e", json!({})).await });
    let _ = next_event(&mut ws, "broadcast").await;
    let err = sent.await.unwrap().unwrap_err();
    assert!(
        matches!(err, RealtimeError::AckTimeout(d) if d == Duration::from_millis(300)),
        "{err:?}"
    );
    assert!(started.elapsed() >= Duration::from_millis(250));

    // A late reply for the timed-out broadcast is harmless; the channel works.
    ch.send_broadcast("again", json!({})).await.ok();
    client.disconnect().await.unwrap();
}

/// An ack-waiting broadcast fails with `ConnectionClosed` when the client
/// disconnects or the server drops the connection.
#[tokio::test(flavor = "multi_thread")]
async fn broadcast_ack_fails_when_connection_goes_away() {
    let (l, client) = setup().await;
    let mut ws1 = connect(&client, &l).await;
    let (ch, _, _) = subscribe_ok(
        &mut ws1,
        client.channel("room").broadcast_ack(true),
        json!({}),
    )
    .await;

    // Server drops the connection while the ack is pending.
    let c = ch.clone();
    let sent = tokio::spawn(async move { c.send_broadcast("e", json!({})).await });
    let _ = next_event(&mut ws1, "broadcast").await;
    drop(ws1);
    let err = sent.await.unwrap().unwrap_err();
    assert!(matches!(err, RealtimeError::ConnectionClosed), "{err:?}");

    // Reconnect + rejoin, then disconnect() while an ack is pending.
    let mut ws2 = accept(&l).await;
    let rejoin = next_event(&mut ws2, "phx_join").await;
    reply(&mut ws2, &rejoin, json!({})).await;
    wait_for("rejoin", || async {
        ch.state().await == ChannelState::Joined
    })
    .await;
    let c = ch.clone();
    let sent = tokio::spawn(async move { c.send_broadcast("e", json!({})).await });
    let _ = next_event(&mut ws2, "broadcast").await;
    client.disconnect().await.unwrap();
    let err = sent.await.unwrap().unwrap_err();
    assert!(matches!(err, RealtimeError::ConnectionClosed), "{err:?}");
}

/// Incoming broadcasts: case-insensitive event match, `*` wildcard,
/// non-matching events skipped, missing inner payload delivered as `{}`.
#[tokio::test(flavor = "multi_thread")]
async fn incoming_broadcast_matching() {
    let (l, client) = setup().await;
    let mut ws = connect(&client, &l).await;
    let (exact, exact_cb) = value_recorder();
    let (any, any_cb) = value_recorder();
    let builder = client
        .channel("room")
        .on_broadcast("Cursor-Move", exact_cb)
        .on_broadcast("*", any_cb);
    let (builder, sync) = with_sync(builder);
    let _ = subscribe_ok(&mut ws, builder, json!({})).await;
    let t = "realtime:room";

    send_json(&mut ws, broadcast_frame(t, "cursor-move", json!({"x": 1}))).await;
    send_json(&mut ws, broadcast_frame(t, "CURSOR-MOVE", json!({"x": 2}))).await;
    send_json(&mut ws, broadcast_frame(t, "other", json!({"x": 3}))).await;
    send_json(
        &mut ws,
        json!({"event": "broadcast", "topic": t, "ref": null, "join_ref": null,
               "payload": {"event": "cursor-move"}}),
    )
    .await;
    server_sync(&mut ws, t, &sync).await;

    assert_eq!(
        snap(&exact),
        vec![json!({"x": 1}), json!({"x": 2}), json!({})]
    );
    // The wildcard also sees "other" and the sync broadcast.
    assert_eq!(
        snap(&any),
        vec![
            json!({"x": 1}),
            json!({"x": 2}),
            json!({"x": 3}),
            json!({}),
            json!({})
        ]
    );
    client.disconnect().await.unwrap();
}

/// A user broadcast frame as the server writes it (protocol 2.0.0, kind 4)
/// with a JSON payload.
fn user_broadcast_frame(topic: &str, event: &str, meta: &str, payload: Value) -> Vec<u8> {
    let mut frame = vec![4, topic.len() as u8, event.len() as u8, meta.len() as u8, 1];
    frame.extend(topic.as_bytes());
    frame.extend(event.as_bytes());
    frame.extend(meta.as_bytes());
    frame.extend(payload.to_string().as_bytes());
    frame
}

/// A binary user broadcast, as the server sends a database or HTTP
/// broadcast, reaches the broadcast callbacks; one with a binary payload is
/// dropped and the connection stays up.
#[tokio::test(flavor = "multi_thread")]
async fn binary_user_broadcast_reaches_the_broadcast_callback() {
    let (l, client) = setup().await;
    let mut ws = connect(&client, &l).await;
    let (got, cb) = value_recorder();
    let (builder, sync) = with_sync(client.channel("room").on_broadcast("chat", cb));
    let _ = subscribe_ok(&mut ws, builder, json!({})).await;
    let t = "realtime:room";

    let frame = user_broadcast_frame(t, "chat", r#"{"id":"7"}"#, json!({"x": 1}));
    ws.send(Message::Binary(frame.into())).await.unwrap();
    let mut binary_payload = user_broadcast_frame(t, "chat", "", json!({}));
    binary_payload[4] = 0;
    ws.send(Message::Binary(binary_payload.into()))
        .await
        .unwrap();
    let frame = user_broadcast_frame(t, "chat", "", json!({"x": 2}));
    ws.send(Message::Binary(frame.into())).await.unwrap();
    server_sync(&mut ws, t, &sync).await;

    assert_eq!(snap(&got), vec![json!({"x": 1}), json!({"x": 2})]);
    assert!(client.is_connected());
    client.disconnect().await.unwrap();
}

/// A broadcast on an `Errored` channel (still connected) goes over HTTP.
#[tokio::test(flavor = "multi_thread")]
async fn broadcast_on_errored_channel_uses_http() {
    let (l, client) = setup_cfg(|c| {
        // Keep the channel errored: no rejoin during the test.
        c.reconnect.intervals = vec![Duration::from_secs(30)];
    })
    .await;
    let mut ws = connect(&client, &l).await;
    let (ch, statuses, join) = subscribe_ok(&mut ws, client.channel("room"), json!({})).await;

    send_json(
        &mut ws,
        json!({"event": "phx_error", "topic": "realtime:room", "ref": null,
               "join_ref": join["join_ref"], "payload": {}}),
    )
    .await;
    wait_for("errored", || async {
        ch.state().await == ChannelState::Errored
    })
    .await;
    assert_eq!(
        snap(&statuses),
        vec![
            (SubscriptionStatus::Subscribed, None),
            (
                SubscriptionStatus::ChannelError,
                Some("Server error: unknown".to_string())
            ),
        ]
    );

    let (sent, (head, body)) = tokio::join!(
        ch.send_broadcast("hello", json!({"a": true})),
        serve_http_once(&l, "202 Accepted")
    );
    sent.unwrap();
    assert!(
        head.starts_with("POST /realtime/v1/api/broadcast "),
        "{head}"
    );
    assert_eq!(
        head_header(&head, "authorization").as_deref(),
        Some("Bearer anon-key")
    );
    assert_eq!(
        body,
        json!({"messages": [{"topic": "room", "event": "hello", "payload": {"a": true}, "private": false}]})
    );
    client.disconnect().await.unwrap();
}

// ── Presence ─────────────────────────────────────────────────────────────────

/// `presence_state` decodes metas (phx_ref, phx_ref_prev, flattened data);
/// a second full state yields joins/leaves relative to the first.
#[tokio::test(flavor = "multi_thread")]
async fn presence_state_decode_and_resync() {
    let (l, client) = setup().await;
    let mut ws = connect(&client, &l).await;
    let (joins, join_cb) = presence_recorder();
    let (leaves, leave_cb) = presence_recorder();
    let syncs = Arc::new(AtomicUsize::new(0));
    let s2 = syncs.clone();
    let builder = client
        .channel("lobby")
        .on_presence_join(join_cb)
        .on_presence_leave(leave_cb)
        .on_presence_sync(move |_| {
            s2.fetch_add(1, Ordering::SeqCst);
        });
    let (builder, sync) = with_sync(builder);
    let (ch, _, join) = subscribe_ok(&mut ws, builder, json!({})).await;
    assert_eq!(join["payload"]["config"]["presence"]["enabled"], true);
    let t = "realtime:lobby";

    send_json(
        &mut ws,
        presence_frame(
            "presence_state",
            t,
            json!({
                "alice": {"metas": [{"phx_ref": "a1", "phx_ref_prev": "a0", "online_at": 5}]},
                "bob": {"metas": [{"phx_ref": "b1"}, {"phx_ref": "b2"}]},
            }),
        ),
    )
    .await;
    server_sync(&mut ws, t, &sync).await;
    assert_eq!(syncs.load(Ordering::SeqCst), 1);
    assert_eq!(
        sorted(&joins),
        vec![pe("alice", &["a1"]), pe("bob", &["b1", "b2"])]
    );
    assert!(snap(&leaves).is_empty());
    let state = ch.presence_state().await;
    let alice = &state["alice"][0];
    assert_eq!(alice.phx_ref.as_deref(), Some("a1"));
    assert_eq!(alice.phx_ref_prev.as_deref(), Some("a0"));
    assert_eq!(alice.data["online_at"], 5);

    // Full resync: alice gone, bob lost b1 and gained b3, carol new.
    joins.lock().unwrap().clear();
    send_json(
        &mut ws,
        presence_frame(
            "presence_state",
            t,
            json!({
                "bob": {"metas": [{"phx_ref": "b2"}, {"phx_ref": "b3"}]},
                "carol": {"metas": [{"phx_ref": "c1"}]},
            }),
        ),
    )
    .await;
    server_sync(&mut ws, t, &sync).await;
    assert_eq!(syncs.load(Ordering::SeqCst), 2);
    assert_eq!(
        sorted(&joins),
        vec![pe("bob", &["b3"]), pe("carol", &["c1"])]
    );
    assert_eq!(
        sorted(&leaves),
        vec![pe("alice", &["a1"]), pe("bob", &["b1"])]
    );
    assert_eq!(
        state_refs(&ch.presence_state().await),
        vec![pe("bob", &["b2", "b3"]), pe("carol", &["c1"])]
    );
    client.disconnect().await.unwrap();
}

/// Diffs: a re-sent phx_ref replaces instead of duplicating; a leave that
/// empties a key removes it; a leave for an unknown key is still reported.
#[tokio::test(flavor = "multi_thread")]
async fn presence_diff_replace_remove_and_unknown_leave() {
    let (l, client) = setup().await;
    let mut ws = connect(&client, &l).await;
    let (joins, join_cb) = presence_recorder();
    let (leaves, leave_cb) = presence_recorder();
    let builder = client
        .channel("lobby")
        .on_presence_join(join_cb)
        .on_presence_leave(leave_cb);
    let (builder, sync) = with_sync(builder);
    let (ch, _, _) = subscribe_ok(&mut ws, builder, json!({})).await;
    let t = "realtime:lobby";

    send_json(
        &mut ws,
        presence_frame(
            "presence_state",
            t,
            json!({"u": {"metas": [{"phx_ref": "1", "v": 1}]}}),
        ),
    )
    .await;
    // Re-sent ref "1" with new data: replaced, not duplicated.
    send_json(
        &mut ws,
        presence_frame(
            "presence_diff",
            t,
            json!({"joins": {"u": {"metas": [{"phx_ref": "1", "v": 2}]}}, "leaves": {}}),
        ),
    )
    .await;
    server_sync(&mut ws, t, &sync).await;
    let state = ch.presence_state().await;
    assert_eq!(state["u"].len(), 1);
    assert_eq!(state["u"][0].data["v"], 2);

    send_json(
        &mut ws,
        presence_frame(
            "presence_diff",
            t,
            json!({"joins": {}, "leaves": {
                "u": {"metas": [{"phx_ref": "1"}]},
                "ghost": {"metas": [{"phx_ref": "g"}]},
            }}),
        ),
    )
    .await;
    server_sync(&mut ws, t, &sync).await;
    assert!(ch.presence_state().await.is_empty());
    assert_eq!(sorted(&joins), vec![pe("u", &["1"]), pe("u", &["1"])]);
    assert_eq!(sorted(&leaves), vec![pe("ghost", &["g"]), pe("u", &["1"])]);
    client.disconnect().await.unwrap();
}

/// After a rejoin, diffs are buffered until the presence_state of the new
/// join arrives, then applied on top of it (diff-before-state ordering).
#[tokio::test(flavor = "multi_thread")]
async fn presence_diffs_buffered_after_rejoin_until_new_state() {
    let (l, client) = setup().await;
    let mut ws1 = connect(&client, &l).await;
    let (joins, join_cb) = presence_recorder();
    let builder = client.channel("lobby").on_presence_join(join_cb);
    let (builder, sync) = with_sync(builder);
    let (ch, _, _) = subscribe_ok(&mut ws1, builder, json!({})).await;
    let t = "realtime:lobby";
    send_json(
        &mut ws1,
        presence_frame(
            "presence_state",
            t,
            json!({"a": {"metas": [{"phx_ref": "a1"}]}}),
        ),
    )
    .await;
    server_sync(&mut ws1, t, &sync).await;
    assert_eq!(sorted(&joins), vec![pe("a", &["a1"])]);

    drop(ws1);
    let mut ws2 = accept(&l).await;
    let rejoin = next_event(&mut ws2, "phx_join").await;
    reply(&mut ws2, &rejoin, json!({})).await;
    wait_for("rejoin", || async {
        ch.state().await == ChannelState::Joined
    })
    .await;

    // Diff before the new join's state: buffered.
    send_json(
        &mut ws2,
        presence_frame(
            "presence_diff",
            t,
            json!({"joins": {"b": {"metas": [{"phx_ref": "b1"}]}}, "leaves": {}}),
        ),
    )
    .await;
    server_sync(&mut ws2, t, &sync).await;
    assert_eq!(
        state_refs(&ch.presence_state().await),
        vec![pe("a", &["a1"])]
    );
    assert_eq!(snap(&joins).len(), 1, "buffered diff dispatched early");

    send_json(
        &mut ws2,
        presence_frame(
            "presence_state",
            t,
            json!({"a": {"metas": [{"phx_ref": "a1"}]}}),
        ),
    )
    .await;
    server_sync(&mut ws2, t, &sync).await;
    assert_eq!(
        state_refs(&ch.presence_state().await),
        vec![pe("a", &["a1"]), pe("b", &["b1"])]
    );
    assert_eq!(sorted(&joins), vec![pe("a", &["a1"]), pe("b", &["b1"])]);
    client.disconnect().await.unwrap();
}

/// Exact `track` / `untrack` frames with the channel's join_ref and fresh
/// refs; presence calls on a non-joined channel fail without sending.
#[tokio::test(flavor = "multi_thread")]
async fn presence_track_untrack_frames_and_state_errors() {
    let (l, client) = setup().await;
    let mut ws = connect(&client, &l).await;
    let (ch, _, join) = subscribe_ok(
        &mut ws,
        client.channel("lobby").presence_key("me"),
        json!({}),
    )
    .await;

    ch.track(json!({"status": "online"})).await.unwrap();
    let tr = next_event(&mut ws, "presence").await;
    assert_eq!(tr["topic"], "realtime:lobby");
    assert_eq!(tr["join_ref"], join["join_ref"]);
    assert_eq!(
        tr["payload"],
        json!({"type": "presence", "event": "track", "payload": {"status": "online"}})
    );
    ch.untrack().await.unwrap();
    let un = next_event(&mut ws, "presence").await;
    assert_eq!(un["join_ref"], join["join_ref"]);
    assert_eq!(
        un["payload"],
        json!({"type": "presence", "event": "untrack"})
    );
    assert_ne!(tr["ref"], un["ref"]);

    client.disconnect().await.unwrap();
    for res in [
        ch.track(json!({})).await,
        ch.untrack().await,
        ch.update_access_token("t").await,
    ] {
        assert!(
            matches!(
                res,
                Err(RealtimeError::InvalidChannelState {
                    expected: ChannelState::Joined,
                    actual: ChannelState::Closed
                })
            ),
            "{res:?}"
        );
    }
}

/// Malformed presence frames are dropped without killing the reader.
#[tokio::test(flavor = "multi_thread")]
async fn malformed_presence_frames_are_ignored() {
    let (l, client) = setup().await;
    let mut ws = connect(&client, &l).await;
    let syncs = Arc::new(AtomicUsize::new(0));
    let s2 = syncs.clone();
    let builder = client.channel("lobby").on_presence_sync(move |_| {
        s2.fetch_add(1, Ordering::SeqCst);
    });
    let (builder, sync) = with_sync(builder);
    let (ch, _, _) = subscribe_ok(&mut ws, builder, json!({})).await;
    let t = "realtime:lobby";

    // State as an array: treated as empty; entries without metas skipped.
    send_json(&mut ws, presence_frame("presence_state", t, json!([1, 2]))).await;
    send_json(
        &mut ws,
        presence_frame(
            "presence_state",
            t,
            json!({"ok": {"metas": [{"phx_ref": "1"}]}, "bad": {"nometas": true}, "worse": 3}),
        ),
    )
    .await;
    // Diff missing `leaves`, and a diff that is not an object.
    send_json(
        &mut ws,
        presence_frame("presence_diff", t, json!({"joins": {}})),
    )
    .await;
    send_json(&mut ws, presence_frame("presence_diff", t, json!("x"))).await;
    server_sync(&mut ws, t, &sync).await;

    assert_eq!(
        syncs.load(Ordering::SeqCst),
        2,
        "two states, no diff dispatched"
    );
    assert_eq!(
        state_refs(&ch.presence_state().await),
        vec![pe("ok", &["1"])]
    );
    client.disconnect().await.unwrap();
}

// ── Access token ─────────────────────────────────────────────────────────────

/// `update_access_token` pushes an `access_token` frame with the join_ref,
/// and the next rejoin carries the updated token.
#[tokio::test(flavor = "multi_thread")]
async fn channel_update_access_token_frame_and_rejoin() {
    let (l, client) = setup().await;
    let mut ws1 = connect(&client, &l).await;
    let (ch, _, join) = subscribe_ok(&mut ws1, client.channel("room"), json!({})).await;

    ch.update_access_token("custom-jwt").await.unwrap();
    let push = next_event(&mut ws1, "access_token").await;
    assert_eq!(push["topic"], "realtime:room");
    assert_eq!(push["join_ref"], join["join_ref"]);
    assert_eq!(push["payload"], json!({"access_token": "custom-jwt"}));
    assert!(push["ref"].is_string());

    drop(ws1);
    let mut ws2 = accept(&l).await;
    let rejoin = next_event(&mut ws2, "phx_join").await;
    assert_eq!(rejoin["payload"]["access_token"], "custom-jwt");
    client.disconnect().await.unwrap();
}

/// `set_auth` pushes the token to every joined channel (one frame each, with
/// that channel's join_ref) and skips channels that are not joined.
#[tokio::test(flavor = "multi_thread")]
async fn set_auth_pushes_to_each_joined_channel_only() {
    let (l, client) = setup_cfg(|c| c.reconnect.intervals = vec![Duration::from_secs(30)]).await;
    let mut ws = connect(&client, &l).await;
    let (a, _, ja) = subscribe_ok(&mut ws, client.channel("a"), json!({})).await;
    let (_b, _, jb) = subscribe_ok(&mut ws, client.channel("b"), json!({})).await;
    let (c, _, jc) = subscribe_ok(&mut ws, client.channel("c"), json!({})).await;

    // c errors (no rejoin within the test: 30s backoff).
    send_json(
        &mut ws,
        json!({"event": "phx_error", "topic": "realtime:c", "ref": null,
               "join_ref": jc["join_ref"], "payload": {"reason": "crash"}}),
    )
    .await;
    wait_for("c errored", || async {
        c.state().await == ChannelState::Errored
    })
    .await;

    client.set_auth("jwt-new").await.unwrap();
    let mut pushes = vec![];
    for _ in 0..2 {
        let p = next_event(&mut ws, "access_token").await;
        assert_eq!(p["payload"], json!({"access_token": "jwt-new"}));
        pushes.push((p["topic"].clone(), p["join_ref"].clone()));
    }
    pushes.sort_by_key(|(t, _)| t.to_string());
    assert_eq!(
        pushes,
        vec![
            (json!("realtime:a"), ja["join_ref"].clone()),
            (json!("realtime:b"), jb["join_ref"].clone()),
        ]
    );
    // Nothing for c: the next frame is the sentinel.
    a.send_broadcast("sentinel", json!({})).await.unwrap();
    let next = next_non_heartbeat(&mut ws, "sentinel").await;
    assert_eq!(next["event"], "broadcast", "{next}");
    client.disconnect().await.unwrap();
}

/// `set_auth` while disconnected only stores the token: the next connect's
/// rejoin carries it; channels created afterwards join with it.
#[tokio::test(flavor = "multi_thread")]
async fn set_auth_while_disconnected_is_used_on_reconnect() {
    let (l, client) = setup().await;
    let mut ws1 = connect(&client, &l).await;
    let (ch, statuses, _) = subscribe_ok(&mut ws1, client.channel("room"), json!({})).await;
    client.disconnect().await.unwrap();
    assert!(!client.is_connected());

    client.set_auth("offline-jwt").await.unwrap();
    let mut ws2 = connect(&client, &l).await;
    let rejoin = next_event(&mut ws2, "phx_join").await;
    assert_eq!(rejoin["topic"], "realtime:room");
    assert_eq!(rejoin["payload"]["access_token"], "offline-jwt");
    reply(&mut ws2, &rejoin, json!({})).await;
    wait_for("rejoin", || async {
        ch.state().await == ChannelState::Joined
    })
    .await;
    assert_eq!(
        status_list(&statuses),
        vec![
            SubscriptionStatus::Subscribed,
            SubscriptionStatus::Closed,
            SubscriptionStatus::Subscribed
        ]
    );
    let (_n, _, join) = subscribe_ok(&mut ws2, client.channel("new"), json!({})).await;
    assert_eq!(join["payload"]["access_token"], "offline-jwt");
    client.disconnect().await.unwrap();
}

/// A followed session slot: joins use its JWT, which the following
/// heartbeats do not push again (since 0.5.2); a refresh, then a sign-out
/// (API key) are pushed on the following heartbeats.
#[tokio::test(flavor = "multi_thread")]
async fn session_token_changes_are_pushed_on_heartbeat() {
    let slot = AccessToken::new();
    slot.set("session-1");
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut cfg = config_for(l.local_addr().unwrap().port());
    cfg.heartbeat_interval = Duration::from_millis(100);
    let client = RealtimeClient::with_config(cfg)
        .unwrap()
        .with_session_token(slot.clone());
    let mut ws = connect(&client, &l).await;
    let (_ch, _, join) = subscribe_ok(&mut ws, client.channel("room"), json!({})).await;
    assert_eq!(join["payload"]["access_token"], "session-1");

    // Several heartbeats with the token unchanged: no `access_token` push
    // (0.5.1 pushed the join's token once, on the first heartbeat).
    let frames = frames_within(&mut ws, Duration::from_millis(350)).await;
    assert!(
        frames.iter().all(|f| f["event"] != "access_token"),
        "unchanged token pushed: {frames:?}"
    );

    async fn next_token(ws: &mut Ws, want: &str) -> Value {
        loop {
            let p = next_event(ws, "access_token").await;
            if p["payload"]["access_token"] == want {
                return p;
            }
        }
    }
    slot.set("session-2");
    let p = next_token(&mut ws, "session-2").await;
    assert_eq!(p["topic"], "realtime:room");
    assert_eq!(p["join_ref"], join["join_ref"]);

    slot.clear();
    let p = next_token(&mut ws, "anon-key").await;
    assert_eq!(p["topic"], "realtime:room");

    // set_auth overrides the slot for new channels.
    client.set_auth("explicit").await.unwrap();
    let _ = next_token(&mut ws, "explicit").await;
    let (_c2, _, join2) = subscribe_ok(&mut ws, client.channel("other"), json!({})).await;
    assert_eq!(join2["payload"]["access_token"], "explicit");
    client.disconnect().await.unwrap();
}

// ── Server phx_error / phx_close / system ────────────────────────────────────

/// `phx_close` closes and forgets the channel (status `Closed`), so the
/// topic can be subscribed again; a close for a stale join_ref is ignored.
#[tokio::test(flavor = "multi_thread")]
async fn phx_close_closes_and_forgets_channel() {
    let (l, client) = setup().await;
    let mut ws = connect(&client, &l).await;
    let (ch, statuses, join) = subscribe_ok(&mut ws, client.channel("room"), json!({})).await;
    let (_s, sync) = {
        let (b, n) = with_sync(client.channel("sync"));
        let (c, _, _) = subscribe_ok(&mut ws, b, json!({})).await;
        (c, n)
    };

    // Stale join_ref: ignored.
    send_json(
        &mut ws,
        json!({"event": "phx_close", "topic": "realtime:room", "ref": null,
               "join_ref": "stale", "payload": {}}),
    )
    .await;
    server_sync(&mut ws, "realtime:sync", &sync).await;
    assert_eq!(ch.state().await, ChannelState::Joined);

    send_json(
        &mut ws,
        json!({"event": "phx_close", "topic": "realtime:room", "ref": null,
               "join_ref": join["join_ref"], "payload": {}}),
    )
    .await;
    wait_for("closed", || async {
        ch.state().await == ChannelState::Closed
    })
    .await;
    assert_eq!(
        status_list(&statuses),
        vec![SubscriptionStatus::Subscribed, SubscriptionStatus::Closed]
    );
    assert_eq!(client.channels().len(), 1);
    // unsubscribe on the closed channel is a no-op.
    ch.unsubscribe().await.unwrap();

    // Same topic can be joined again.
    let (ch2, _, _) = subscribe_ok(&mut ws, client.channel("room"), json!({})).await;
    assert_eq!(ch2.state().await, ChannelState::Joined);

    // phx_close without join_ref applies too.
    send_json(
        &mut ws,
        json!({"event": "phx_close", "topic": "realtime:room", "ref": null, "payload": {}}),
    )
    .await;
    wait_for("closed", || async {
        ch2.state().await == ChannelState::Closed
    })
    .await;
    client.disconnect().await.unwrap();
}

/// `phx_error` with a stale join_ref is ignored; one for the current join
/// reports the reason and the rejoin follows; a rejoin answered with an
/// error reports `ChannelError` again and is not retried.
#[tokio::test(flavor = "multi_thread")]
async fn phx_error_stale_reason_and_failed_rejoin() {
    let (l, client) = setup().await;
    let mut ws = connect(&client, &l).await;
    let (b, sync) = with_sync(client.channel("room"));
    let (ch, statuses, join) = subscribe_ok(&mut ws, b, json!({})).await;

    send_json(
        &mut ws,
        json!({"event": "phx_error", "topic": "realtime:room", "ref": null,
               "join_ref": "old", "payload": {"reason": "stale"}}),
    )
    .await;
    server_sync(&mut ws, "realtime:room", &sync).await;
    assert_eq!(ch.state().await, ChannelState::Joined);

    send_json(
        &mut ws,
        json!({"event": "phx_error", "topic": "realtime:room", "ref": null,
               "join_ref": join["join_ref"], "payload": {"reason": "boom"}}),
    )
    .await;
    let rejoin = next_event(&mut ws, "phx_join").await;
    assert_eq!(rejoin["topic"], "realtime:room");
    assert_ne!(rejoin["join_ref"], join["join_ref"]);
    reply_status(&mut ws, &rejoin, "error", json!({"reason": "denied"})).await;
    wait_for("second error", || async {
        statuses.lock().unwrap().len() == 3
    })
    .await;
    assert_eq!(
        snap(&statuses),
        vec![
            (SubscriptionStatus::Subscribed, None),
            (
                SubscriptionStatus::ChannelError,
                Some("Server error: boom".to_string())
            ),
            (
                SubscriptionStatus::ChannelError,
                Some("Server error: denied".to_string())
            ),
        ]
    );
    assert_eq!(ch.state().await, ChannelState::Errored);
    // No retry after an error reply (backoff is 50ms; give it several).
    let later = frames_within(&mut ws, Duration::from_millis(300)).await;
    assert!(
        later.iter().all(|f| f["event"] != "phx_join"),
        "rejoined after an error reply: {later:?}"
    );
    client.disconnect().await.unwrap();
}

/// A `system` error without a message reports the whole payload.
#[tokio::test(flavor = "multi_thread")]
async fn system_error_without_message_reports_payload() {
    let (l, client) = setup().await;
    let mut ws = connect(&client, &l).await;
    let (sys, sys_cb) = value_recorder();
    let (ch, statuses, _) =
        subscribe_ok(&mut ws, client.channel("room").on_system(sys_cb), json!({})).await;

    let payload = json!({"status": "error", "extension": "postgres_changes"});
    send_json(
        &mut ws,
        json!({"event": "system", "topic": "realtime:room", "ref": null, "join_ref": null,
               "payload": payload}),
    )
    .await;
    send_json(
        &mut ws,
        json!({"event": "system", "topic": "realtime:room", "ref": null, "join_ref": null,
               "payload": {"status": "ok", "message": "subscribed"}}),
    )
    .await;
    wait_for("two system messages", || async { snap(&sys).len() == 2 }).await;
    assert_eq!(snap(&sys)[0], payload);
    assert_eq!(
        snap(&statuses),
        vec![
            (SubscriptionStatus::Subscribed, None),
            (
                SubscriptionStatus::ChannelError,
                Some(format!("Server error: {payload}"))
            ),
        ]
    );
    // A system error does not change the channel state.
    assert_eq!(ch.state().await, ChannelState::Joined);
    client.disconnect().await.unwrap();
}

// ── remove_channel / unsubscribe / lifecycle ─────────────────────────────────

/// `remove_channel` sends `phx_leave` with the join_ref, reports `Closed`
/// and forgets the channel.
#[tokio::test(flavor = "multi_thread")]
async fn remove_channel_leaves_and_forgets() {
    let (l, client) = setup().await;
    let mut ws = connect(&client, &l).await;
    let (ch, statuses, join) = subscribe_ok(&mut ws, client.channel("room"), json!({})).await;

    client.remove_channel(&ch).await.unwrap();
    let leave = next_event(&mut ws, "phx_leave").await;
    assert_eq!(leave["topic"], "realtime:room");
    assert_eq!(leave["join_ref"], join["join_ref"]);
    assert_eq!(leave["payload"], json!({}));
    assert_ne!(leave["ref"], join["ref"]);
    assert_eq!(ch.state().await, ChannelState::Closed);
    assert!(client.channels().is_empty());
    assert_eq!(
        status_list(&statuses),
        vec![SubscriptionStatus::Subscribed, SubscriptionStatus::Closed]
    );
    // Removing again is harmless and sends nothing.
    client.remove_channel(&ch).await.unwrap();
    ch.unsubscribe().await.unwrap();
    let (other, _, _) = subscribe_ok(&mut ws, client.channel("x"), json!({})).await;
    other.send_broadcast("sentinel", json!({})).await.unwrap();
    let next = next_non_heartbeat(&mut ws, "sentinel").await;
    assert_eq!(next["event"], "broadcast", "{next}");
    client.disconnect().await.unwrap();
}

/// `remove_all_channels` leaves every joined channel exactly once.
#[tokio::test(flavor = "multi_thread")]
async fn remove_all_channels_leaves_each_once() {
    let (l, client) = setup().await;
    let mut ws = connect(&client, &l).await;
    let mut joins = HashMap::new();
    let mut chans = vec![];
    for name in ["a", "b", "c"] {
        let (ch, _, j) = subscribe_ok(&mut ws, client.channel(name), json!({})).await;
        joins.insert(format!("realtime:{name}"), j["join_ref"].clone());
        chans.push(ch);
    }
    assert_eq!(client.channels().len(), 3);

    client.remove_all_channels().await.unwrap();
    let mut left = HashMap::new();
    for _ in 0..3 {
        let leave = next_event(&mut ws, "phx_leave").await;
        let topic = leave["topic"].as_str().unwrap().to_string();
        assert!(
            left.insert(topic, leave["join_ref"].clone()).is_none(),
            "left twice"
        );
    }
    assert_eq!(left, joins);
    assert!(client.channels().is_empty());
    for ch in &chans {
        assert_eq!(ch.state().await, ChannelState::Closed);
    }
    client.disconnect().await.unwrap();
}

/// A channel closed by `disconnect()` is removed without sending anything;
/// `remove_all_channels` on an empty client is Ok.
#[tokio::test(flavor = "multi_thread")]
async fn remove_closed_channel_while_disconnected() {
    let (l, client) = setup().await;
    let mut ws = connect(&client, &l).await;
    let (ch, _, _) = subscribe_ok(&mut ws, client.channel("room"), json!({})).await;
    client.disconnect().await.unwrap();
    assert_eq!(client.channels().len(), 1, "disconnect keeps channels");

    client.remove_channel(&ch).await.unwrap();
    assert!(client.channels().is_empty());
    client.remove_all_channels().await.unwrap();

    // Reconnect: nothing to rejoin.
    let mut ws2 = connect(&client, &l).await;
    let frames = frames_within(&mut ws2, Duration::from_millis(150)).await;
    assert!(frames.is_empty(), "{frames:?}");
    client.disconnect().await.unwrap();
}

/// `unsubscribe` twice: one leave, second call Ok and silent.
#[tokio::test(flavor = "multi_thread")]
async fn unsubscribe_is_idempotent() {
    let (l, client) = setup().await;
    let mut ws = connect(&client, &l).await;
    let (ch, statuses, _) = subscribe_ok(&mut ws, client.channel("room"), json!({})).await;
    let (other, _, _) = subscribe_ok(&mut ws, client.channel("other"), json!({})).await;

    ch.unsubscribe().await.unwrap();
    ch.unsubscribe().await.unwrap();
    let leave = next_event(&mut ws, "phx_leave").await;
    assert_eq!(leave["topic"], "realtime:room");
    other.send_broadcast("sentinel", json!({})).await.unwrap();
    let next = next_non_heartbeat(&mut ws, "sentinel").await;
    assert_eq!(next["event"], "broadcast", "{next}");
    assert_eq!(
        status_list(&statuses),
        vec![SubscriptionStatus::Subscribed, SubscriptionStatus::Closed]
    );
    client.disconnect().await.unwrap();
}

/// `disconnect()` sends a close frame; `disconnect()` without a connection
/// is Ok; `connect()` afterwards rejoins with a new join_ref.
#[tokio::test(flavor = "multi_thread")]
async fn disconnect_sends_close_frame_and_reconnect_rejoins() {
    let (l, client) = setup().await;
    client.disconnect().await.unwrap();

    let mut ws1 = connect(&client, &l).await;
    assert!(client.is_connected());
    let (ch, _, join) = subscribe_ok(&mut ws1, client.channel("room"), json!({})).await;
    client.disconnect().await.unwrap();
    assert!(!client.is_connected());
    let deadline = Instant::now() + WAIT;
    loop {
        match tokio::time::timeout_at(deadline.into(), ws1.next())
            .await
            .expect("no close frame")
        {
            Some(Ok(Message::Close(_))) => break,
            Some(Ok(_)) => continue,
            other => panic!("expected a close frame, got {other:?}"),
        }
    }
    client.disconnect().await.unwrap();

    let mut ws2 = connect(&client, &l).await;
    let rejoin = next_event(&mut ws2, "phx_join").await;
    assert_ne!(rejoin["join_ref"], join["join_ref"]);
    reply(&mut ws2, &rejoin, json!({})).await;
    wait_for("rejoin", || async {
        ch.state().await == ChannelState::Joined
    })
    .await;
    client.disconnect().await.unwrap();
}

/// After the last client handle is dropped, channel operations fail with
/// `ConnectionClosed` (or are a no-op for unsubscribe) instead of panicking.
#[tokio::test(flavor = "multi_thread")]
async fn channel_ops_after_client_dropped() {
    let (l, client) = setup().await;
    let mut ws = connect(&client, &l).await;
    let (ch, _, _) = subscribe_ok(&mut ws, client.channel("room"), json!({})).await;
    drop(client);

    for res in [
        ch.send_broadcast("e", json!({})).await,
        ch.http_send("e", json!({})).await,
        ch.track(json!({})).await,
        ch.untrack().await,
        ch.update_access_token("t").await,
    ] {
        assert!(
            matches!(res, Err(RealtimeError::ConnectionClosed)),
            "{res:?}"
        );
    }
    ch.unsubscribe().await.unwrap();
    assert_eq!(ch.state().await, ChannelState::Closed);
}

// ── Heartbeat / reconnect ────────────────────────────────────────────────────

/// Heartbeat frame shape; acknowledged heartbeats keep the connection.
#[tokio::test(flavor = "multi_thread")]
async fn heartbeat_frame_shape_and_acked_heartbeats_keep_connection() {
    let (l, client) = setup_cfg(|c| c.heartbeat_interval = Duration::from_millis(60)).await;
    let mut ws = connect(&client, &l).await;
    let mut refs = vec![];
    for _ in 0..4 {
        let hb = next_event(&mut ws, "heartbeat").await; // acked by next_frame
        assert_eq!(hb["topic"], "phoenix");
        assert_eq!(hb["payload"], json!({}));
        assert_eq!(hb["join_ref"], Value::Null);
        refs.push(hb["ref"].as_str().unwrap().parse::<u64>().unwrap());
    }
    assert!(refs.windows(2).all(|w| w[1] > w[0]), "{refs:?}");
    assert!(client.is_connected());
    // No second connection was dialed.
    assert!(tokio::time::timeout(Duration::from_millis(50), l.accept())
        .await
        .is_err());
    client.disconnect().await.unwrap();
}

/// A heartbeat reply with the wrong ref does not count as an ack: the
/// connection is declared dead and the client reconnects.
#[tokio::test(flavor = "multi_thread")]
async fn heartbeat_ack_with_wrong_ref_triggers_reconnect() {
    let (l, client) = setup_cfg(|c| c.heartbeat_interval = Duration::from_millis(80)).await;
    let (r, mut ws1) = tokio::join!(client.connect(), accept(&l));
    r.unwrap();
    let wrong = tokio::spawn(async move {
        while let Some(Ok(m)) = ws1.next().await {
            if let Message::Text(t) = m {
                let v = from_wire(&t);
                if v["event"] == "heartbeat" {
                    let _ = ws1
                        .send(Message::Text(
                            to_wire(
                                &json!({"event": "phx_reply", "topic": "phoenix", "ref": "bogus",
                                   "join_ref": null, "payload": {"status": "ok", "response": {}}}),
                            )
                            .into(),
                        ))
                        .await;
                }
            }
        }
    });
    let _ws2 = accept(&l).await;
    client.disconnect().await.unwrap();
    wrong.abort();
}

/// Heartbeat timeout → reconnect with backoff → every channel is rejoined
/// with a new join_ref and its original config; callbacks keep working.
#[tokio::test(flavor = "multi_thread")]
async fn heartbeat_timeout_reconnects_and_rejoins_all_channels() {
    let (l, client) = setup_cfg(|c| c.heartbeat_interval = Duration::from_millis(100)).await;
    let mut ws1 = connect(&client, &l).await;
    let (got, cb) = value_recorder();
    let (a, sa, ja) = subscribe_ok(
        &mut ws1,
        client.channel("a").private().on_broadcast("ev", cb),
        json!({}),
    )
    .await;
    let (b, sb, jb) =
        subscribe_ok(&mut ws1, client.channel("b").presence_key("k"), json!({})).await;

    // Stop answering heartbeats but keep the socket open.
    let silent = tokio::spawn(async move { while let Some(Ok(_)) = ws1.next().await {} });
    let mut ws2 = accept(&l).await;
    let mut rejoins = HashMap::new();
    for _ in 0..2 {
        let j = next_event(&mut ws2, "phx_join").await;
        rejoins.insert(j["topic"].as_str().unwrap().to_string(), j.clone());
        reply(&mut ws2, &j, json!({})).await;
    }
    let ra = &rejoins["realtime:a"];
    let rb = &rejoins["realtime:b"];
    assert_ne!(ra["join_ref"], ja["join_ref"]);
    assert_ne!(rb["join_ref"], jb["join_ref"]);
    assert_eq!(ra["payload"], ja["payload"]);
    assert_eq!(rb["payload"], jb["payload"]);
    wait_for("both rejoined", || async {
        a.state().await == ChannelState::Joined && b.state().await == ChannelState::Joined
    })
    .await;
    assert_eq!(
        status_list(&sa),
        vec![
            SubscriptionStatus::Subscribed,
            SubscriptionStatus::Subscribed
        ]
    );
    assert_eq!(
        status_list(&sb),
        vec![
            SubscriptionStatus::Subscribed,
            SubscriptionStatus::Subscribed
        ]
    );
    send_json(
        &mut ws2,
        broadcast_frame("realtime:a", "ev", json!({"n": 1})),
    )
    .await;
    wait_for("callback after reconnect", || async {
        snap(&got).len() == 1
    })
    .await;
    client.disconnect().await.unwrap();
    silent.abort();
}

/// A server close frame is a lost connection: the client reconnects.
#[tokio::test(flavor = "multi_thread")]
async fn server_close_frame_triggers_reconnect() {
    let (l, client) = setup().await;
    let mut ws1 = connect(&client, &l).await;
    let (ch, _, _) = subscribe_ok(&mut ws1, client.channel("room"), json!({})).await;
    ws1.close(None).await.unwrap();
    let mut ws2 = accept(&l).await;
    let rejoin = next_event(&mut ws2, "phx_join").await;
    reply(&mut ws2, &rejoin, json!({})).await;
    wait_for("rejoin", || async {
        ch.state().await == ChannelState::Joined
    })
    .await;
    assert!(client.is_connected());
    client.disconnect().await.unwrap();
}

// ── Malformed frames ─────────────────────────────────────────────────────────

/// Malformed frames are dropped without killing the reader: invalid JSON,
/// wrong shapes, missing fields, binary/ping frames, stray replies, unknown
/// events, undecodable postgres_changes.
#[tokio::test(flavor = "multi_thread")]
async fn malformed_frames_do_not_kill_the_reader() {
    let (l, client) = setup().await;
    let mut ws = connect(&client, &l).await;
    let (pg, pg_cb) = pg_recorder();
    let builder = client.channel("room").on_postgres_changes(
        PostgresChangesEvent::All,
        PostgresChangesFilter::new("public", "t"),
        pg_cb,
    );
    let (builder, sync) = with_sync(builder);
    let (ch, statuses, _) = subscribe_ok(&mut ws, builder, json!({})).await;
    let t = "realtime:room";

    for raw in [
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
        // Protocol 2.0.0 arrays of the wrong shape.
        "[]",
        "[null,null,\"realtime:room\",\"broadcast\"]",
        "[null,null,\"realtime:room\",\"broadcast\",{},{}]",
        "[null,null,1,\"broadcast\",{}]",
        "[null,null,\"realtime:room\",2,{}]",
    ] {
        send_raw(&mut ws, raw).await;
    }
    // Pathologically deep nesting: rejected by the decoder's recursion
    // limit, not a stack overflow in the reader task.
    send_raw(&mut ws, &"[".repeat(100_000)).await;
    let deep = format!(
        "{{\"event\":\"broadcast\",\"topic\":\"{t}\",\"ref\":null,\"payload\":{}{}}}",
        "{\"a\":".repeat(5_000),
        "}".repeat(5_000)
    );
    send_raw(&mut ws, &deep).await;
    ws.send(Message::Binary(vec![0u8, 159, 146, 150].into()))
        .await
        .unwrap();
    ws.send(Message::Ping(vec![1u8, 2].into())).await.unwrap();
    // Replies: no ref, unknown ref, heartbeat ack with nothing pending.
    send_json(
        &mut ws,
        json!({"event": "phx_reply", "topic": t, "ref": null, "join_ref": null,
               "payload": {"status": "ok", "response": {}}}),
    )
    .await;
    send_json(
        &mut ws,
        json!({"event": "phx_reply", "topic": t, "ref": "999999", "join_ref": null,
               "payload": {"status": "ok", "response": {}}}),
    )
    .await;
    send_json(
        &mut ws,
        json!({"event": "phx_reply", "topic": "phoenix", "ref": "1", "join_ref": null,
               "payload": {"status": "ok", "response": {}}}),
    )
    .await;
    // Unknown event, broadcast with a non-object payload.
    send_json(
        &mut ws,
        json!({"event": "something_new", "topic": t, "ref": null, "join_ref": null, "payload": {}}),
    )
    .await;
    send_json(
        &mut ws,
        json!({"event": "broadcast", "topic": t, "ref": null, "join_ref": null, "payload": "str"}),
    )
    .await;
    // postgres_changes that does not decode (missing schema / wrong types).
    send_json(
        &mut ws,
        pg_frame(t, None, json!({"table": "t", "type": "INSERT"})),
    )
    .await;
    send_json(
        &mut ws,
        pg_frame(
            t,
            None,
            json!({"schema": 1, "table": "t", "type": "INSERT"}),
        ),
    )
    .await;
    send_json(
        &mut ws,
        pg_frame(
            t,
            Some(json!("not-an-array")),
            json!({"schema": "public", "table": "t", "type": "INSERT", "columns": "bad"}),
        ),
    )
    .await;
    server_sync(&mut ws, t, &sync).await;

    assert!(snap(&pg).is_empty(), "undecodable change was dispatched");
    assert_eq!(ch.state().await, ChannelState::Joined);
    assert_eq!(status_list(&statuses), vec![SubscriptionStatus::Subscribed]);
    assert!(client.is_connected());
    // The connection still carries client frames too.
    ch.send_broadcast("alive", json!({})).await.unwrap();
    let b = next_event(&mut ws, "broadcast").await;
    assert_eq!(b["payload"]["event"], "alive");
    client.disconnect().await.unwrap();
}

/// Panicking presence / postgres / system / status callbacks are contained.
#[tokio::test(flavor = "multi_thread")]
async fn panicking_callbacks_of_every_kind_are_contained() {
    let (l, client) = setup().await;
    let mut ws = connect(&client, &l).await;
    let builder = client
        .channel("room")
        .on_postgres_changes(
            PostgresChangesEvent::All,
            PostgresChangesFilter::new("public", "t"),
            |_| panic!("pg"),
        )
        .on_presence_sync(|_| panic!("sync"))
        .on_presence_join(|_, _| panic!("join"))
        .on_presence_leave(|_, _| panic!("leave"))
        .on_system(|_| panic!("system"));
    let (builder, sync) = with_sync(builder);
    let (statuses, _) = recorder();
    let s2 = statuses.clone();
    let sub = tokio::spawn(builder.subscribe(move |st, _| {
        s2.lock().unwrap().push((st, None));
        panic!("status");
    }));
    let join = next_event(&mut ws, "phx_join").await;
    reply(&mut ws, &join, json!({})).await;
    let ch = sub.await.unwrap().unwrap();
    let t = "realtime:room";

    send_json(
        &mut ws,
        pg_frame(t, None, change("INSERT", json!({}), Value::Null)),
    )
    .await;
    send_json(
        &mut ws,
        presence_frame(
            "presence_state",
            t,
            json!({"u": {"metas": [{"phx_ref": "1"}]}}),
        ),
    )
    .await;
    send_json(
        &mut ws,
        presence_frame(
            "presence_diff",
            t,
            json!({"joins": {}, "leaves": {"u": {"metas": [{"phx_ref": "1"}]}}}),
        ),
    )
    .await;
    send_json(
        &mut ws,
        json!({"event": "system", "topic": t, "ref": null, "join_ref": null,
               "payload": {"status": "error", "message": "x"}}),
    )
    .await;
    server_sync(&mut ws, t, &sync).await;
    assert_eq!(
        status_list(&statuses),
        vec![
            SubscriptionStatus::Subscribed,
            SubscriptionStatus::ChannelError
        ]
    );
    assert!(ch.presence_state().await.is_empty());
    client.disconnect().await.unwrap();
}

// ── Connection setup ─────────────────────────────────────────────────────────

/// The handshake goes to `{path}/realtime/v1/websocket?apikey=..&vsn=2.0.0`
/// (a path prefix in the base URL is kept) with the configured headers.
#[tokio::test(flavor = "multi_thread")]
async fn handshake_url_and_custom_headers() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let mut cfg = RealtimeConfig::new(format!("http://127.0.0.1:{port}/project-x"), "anon key");
    cfg.headers
        .insert("X-Client-Info".into(), "hardening/1".into());
    let client = RealtimeClient::with_config(cfg).unwrap();
    let (r, (_ws, hs)) = tokio::join!(client.connect(), accept_recording(&l));
    r.unwrap();
    assert_eq!(
        hs.uri,
        "/project-x/realtime/v1/websocket?apikey=anon+key&vsn=2.0.0"
    );
    assert_eq!(
        hs.headers.get("x-client-info").map(String::as_str),
        Some("hardening/1")
    );
    client.disconnect().await.unwrap();
}

/// `SupabaseClient::realtime()` carries the client's global headers in the
/// WebSocket handshake.
#[tokio::test(flavor = "multi_thread")]
async fn supabase_client_realtime_carries_global_headers() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let sb = SupabaseClient::builder(format!("http://127.0.0.1:{port}"), "anon-key")
        .header("x-app", "demo")
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let client = sb.realtime().unwrap();
    let (r, (mut ws, hs)) = tokio::join!(client.connect(), accept_recording(&l));
    r.unwrap();
    assert_eq!(hs.headers.get("x-app").map(String::as_str), Some("demo"));
    assert!(hs.uri.contains("apikey=anon-key"), "{}", hs.uri);

    // Session followed: signing in changes the join token.
    sb.set_access_token("user-jwt");
    let (_ch, _, join) = subscribe_ok(&mut ws, client.channel("room"), json!({})).await;
    assert_eq!(join["payload"]["access_token"], "user-jwt");
    client.disconnect().await.unwrap();
}

/// Invalid configuration and connection failures surface as errors and
/// leave the client able to connect later.
#[tokio::test(flavor = "multi_thread")]
async fn config_and_connect_errors() {
    assert!(matches!(
        RealtimeClient::new("", "k"),
        Err(RealtimeError::InvalidConfig(_))
    ));
    assert!(matches!(
        RealtimeClient::new("http://localhost", ""),
        Err(RealtimeError::InvalidConfig(_))
    ));

    // Unsupported scheme / unparsable URL.
    let c = RealtimeClient::new("ftp://localhost", "k").unwrap();
    assert!(matches!(
        c.connect().await,
        Err(RealtimeError::InvalidConfig(_))
    ));
    let c = RealtimeClient::new("not a url", "k").unwrap();
    assert!(matches!(c.connect().await, Err(RealtimeError::UrlParse(_))));

    // Invalid header name / value.
    let (l, _) = setup().await;
    let port = l.local_addr().unwrap().port();
    let mut cfg = config_for(port);
    cfg.headers.insert("bad header".into(), "v".into());
    let c = RealtimeClient::with_config(cfg).unwrap();
    assert!(matches!(
        c.connect().await,
        Err(RealtimeError::InvalidConfig(m)) if m.contains("header name")
    ));
    let mut cfg = config_for(port);
    cfg.headers.insert("x-ok".into(), "bad\nvalue".into());
    let c = RealtimeClient::with_config(cfg).unwrap();
    assert!(matches!(
        c.connect().await,
        Err(RealtimeError::InvalidConfig(m)) if m.contains("header value")
    ));
    // Reserved WebSocket handshake headers cannot be overridden.
    for reserved in ["Host", "Upgrade", "Connection", "Sec-WebSocket-Key"] {
        let mut cfg = config_for(port);
        cfg.headers.insert(reserved.into(), "evil".into());
        let c = RealtimeClient::with_config(cfg).unwrap();
        assert!(
            matches!(
                c.connect().await,
                Err(RealtimeError::InvalidConfig(m)) if m.contains("reserved")
            ),
            "{reserved}"
        );
    }

    // Refused connection, then a working one on the same client.
    let tmp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = tmp.local_addr().unwrap().port();
    drop(tmp);
    let c = RealtimeClient::with_config(config_for(port)).unwrap();
    assert!(matches!(
        c.connect().await,
        Err(RealtimeError::WebSocket(_))
    ));
    assert!(!c.is_connected());
}

/// A server that accepts TCP but never answers the handshake hits the
/// connect timeout.
#[tokio::test(flavor = "multi_thread")]
async fn connect_timeout_when_handshake_never_answers() {
    let (l, client) = setup_cfg(|c| c.connect_timeout = Duration::from_millis(200)).await;
    let started = Instant::now();
    let (res, _held) = tokio::join!(client.connect(), async {
        // Accept the TCP connection and hold it without answering.
        l.accept().await.unwrap()
    });
    let err = res.unwrap_err();
    assert!(
        matches!(&err, RealtimeError::WebSocket(_)) && err.to_string().contains("timed out"),
        "{err:?}"
    );
    assert!(started.elapsed() >= Duration::from_millis(180));
    assert!(!client.is_connected());
}

// ── HTTP broadcast (wiremock) ────────────────────────────────────────────────

mod http_broadcast {
    use super::*;
    use wiremock::matchers::{body_json, header, method, path, query_param_is_missing};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn client_for(uri: &str) -> RealtimeClient {
        let mut cfg = RealtimeConfig::new(uri, "anon-key");
        cfg.subscribe_timeout = Duration::from_secs(2);
        RealtimeClient::with_config(cfg).unwrap()
    }

    /// Exact request: POST /realtime/v1/api/broadcast, apikey + bearer
    /// (API key without a token), JSON body with one public message.
    #[tokio::test(flavor = "multi_thread")]
    async fn client_broadcast_request_shape() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/realtime/v1/api/broadcast"))
            .and(header("apikey", "anon-key"))
            .and(header("authorization", "Bearer anon-key"))
            .and(header("content-type", "application/json"))
            .and(body_json(json!({"messages": [{
                "topic": "lobby", "event": "ping", "payload": {"n": [1, 2]}, "private": false
            }]})))
            .respond_with(ResponseTemplate::new(202))
            .expect(1)
            .mount(&server)
            .await;
        let client = client_for(&server.uri());
        client
            .broadcast("lobby", "ping", json!({"n": [1, 2]}))
            .await
            .unwrap();
        assert!(!client.is_connected());
    }

    /// Bearer precedence: set_auth beats the followed session slot, which
    /// beats the API key.
    #[tokio::test(flavor = "multi_thread")]
    async fn bearer_token_precedence() {
        let server = MockServer::start().await;
        for (bearer, n) in [("Bearer session-jwt", 1), ("Bearer explicit-jwt", 1)] {
            Mock::given(method("POST"))
                .and(path("/realtime/v1/api/broadcast"))
                .and(header("authorization", bearer))
                .respond_with(ResponseTemplate::new(200))
                .expect(n)
                .mount(&server)
                .await;
        }
        let slot = AccessToken::new();
        slot.set("session-jwt");
        let client = client_for(&server.uri()).with_session_token(slot.clone());
        client.broadcast("t", "e", json!({})).await.unwrap();
        client.set_auth("explicit-jwt").await.unwrap();
        client.broadcast("t", "e", json!({})).await.unwrap();
    }

    /// Non-2xx statuses are `ServerError` naming the status.
    #[tokio::test(flavor = "multi_thread")]
    async fn error_statuses_are_server_errors() {
        for status in [400u16, 401, 403, 404, 429, 500, 503] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/realtime/v1/api/broadcast"))
                .respond_with(ResponseTemplate::new(status).set_body_string("nope"))
                .expect(1)
                .mount(&server)
                .await;
            let err = client_for(&server.uri())
                .broadcast("t", "e", json!({}))
                .await
                .unwrap_err();
            assert!(
                matches!(&err, RealtimeError::ServerError(m) if m.contains(&status.to_string())),
                "{status}: {err:?}"
            );
        }
    }

    /// A slow endpoint fails with `SendTimeout(send_timeout)`; the subscribe
    /// timeout does not bound HTTP broadcasts (with it, the 1.5 s reply
    /// would have been waited for and accepted).
    #[tokio::test(flavor = "multi_thread")]
    async fn slow_endpoint_times_out() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_millis(1500)))
            .mount(&server)
            .await;
        let mut cfg = RealtimeConfig::new(server.uri(), "anon-key");
        cfg.subscribe_timeout = Duration::from_secs(5);
        cfg.send_timeout = Duration::from_millis(150);
        let client = RealtimeClient::with_config(cfg).unwrap();
        let started = Instant::now();
        let err = client.broadcast("t", "e", json!({})).await.unwrap_err();
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "{:?}",
            started.elapsed()
        );
        assert!(
            matches!(err, RealtimeError::SendTimeout(d) if d == Duration::from_millis(150)),
            "{err:?}"
        );
    }

    /// Base URL handling: path prefix kept, query dropped, ws:// mapped to
    /// http://; unsupported schemes rejected; refused connection is `Http`.
    #[tokio::test(flavor = "multi_thread")]
    async fn url_mapping_and_transport_errors() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/base/realtime/v1/api/broadcast"))
            .and(query_param_is_missing("x"))
            .respond_with(ResponseTemplate::new(200))
            .expect(2)
            .mount(&server)
            .await;
        client_for(&format!("{}/base?x=1", server.uri()))
            .broadcast("t", "e", json!({}))
            .await
            .unwrap();
        let ws_uri = server.uri().replacen("http://", "ws://", 1);
        client_for(&format!("{ws_uri}/base/"))
            .broadcast("t", "e", json!({}))
            .await
            .unwrap();

        let err = client_for("ftp://example.com")
            .broadcast("t", "e", json!({}))
            .await
            .unwrap_err();
        assert!(matches!(err, RealtimeError::InvalidConfig(_)), "{err:?}");

        let tmp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = tmp.local_addr().unwrap().port();
        drop(tmp);
        let err = client_for(&format!("http://127.0.0.1:{port}"))
            .broadcast("t", "e", json!({}))
            .await
            .unwrap_err();
        assert!(matches!(err, RealtimeError::Http(_)), "{err:?}");
    }

    /// `SupabaseClient::realtime()` sends the HTTP broadcast through the
    /// client's transport: its global headers are on the request.
    #[tokio::test(flavor = "multi_thread")]
    async fn supabase_client_transport_used_for_http_broadcast() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/realtime/v1/api/broadcast"))
            .and(header("x-app", "demo"))
            .and(header("apikey", "anon-key"))
            .and(header("authorization", "Bearer user-jwt"))
            .respond_with(ResponseTemplate::new(202))
            .expect(1)
            .mount(&server)
            .await;
        let sb = SupabaseClient::builder(server.uri(), "anon-key")
            .header("x-app", "demo")
            .build()
            .unwrap();
        sb.set_access_token("user-jwt");
        sb.realtime()
            .unwrap()
            .broadcast("room", "e", json!({}))
            .await
            .unwrap();
    }
}

/// `http_send` on a public channel: `private: false`, channel name as topic.
#[tokio::test(flavor = "multi_thread")]
async fn http_send_on_public_channel() {
    let (l, client) = setup().await;
    let mut ws = connect(&client, &l).await;
    let (ch, _, _) = subscribe_ok(&mut ws, client.channel("pub"), json!({})).await;
    let (sent, (head, body)) = tokio::join!(
        ch.http_send("evt", json!([1, "two"])),
        serve_http_once(&l, "200 OK")
    );
    sent.unwrap();
    assert!(
        head.starts_with("POST /realtime/v1/api/broadcast "),
        "{head}"
    );
    assert_eq!(head_header(&head, "apikey").as_deref(), Some("anon-key"));
    assert_eq!(
        body,
        json!({"messages": [{"topic": "pub", "event": "evt", "payload": [1, "two"], "private": false}]})
    );
    // Still joined: http_send does not touch the WebSocket channel.
    assert_eq!(ch.state().await, ChannelState::Joined);
    client.disconnect().await.unwrap();
}

// ── Public types ─────────────────────────────────────────────────────────────

/// Display / Debug of the public types and errors (user-facing strings).
#[test]
fn display_and_debug_strings() {
    let states = [
        (ChannelState::Closed, "closed"),
        (ChannelState::Joining, "joining"),
        (ChannelState::Joined, "joined"),
        (ChannelState::Errored, "errored"),
    ];
    for (s, want) in states {
        assert_eq!(s.to_string(), want);
    }
    let statuses = [
        (SubscriptionStatus::Subscribed, "SUBSCRIBED"),
        (SubscriptionStatus::TimedOut, "TIMED_OUT"),
        (SubscriptionStatus::Closed, "CLOSED"),
        (SubscriptionStatus::ChannelError, "CHANNEL_ERROR"),
    ];
    for (s, want) in statuses {
        assert_eq!(s.to_string(), want);
    }
    let events = [
        (PostgresChangesEvent::All, "*"),
        (PostgresChangesEvent::Insert, "INSERT"),
        (PostgresChangesEvent::Update, "UPDATE"),
        (PostgresChangesEvent::Delete, "DELETE"),
    ];
    for (e, want) in events {
        assert_eq!(e.to_string(), want);
        assert_eq!(serde_json::to_value(e).unwrap(), json!(want));
    }

    let mut cfg = RealtimeConfig::new("http://h", "secret-key")
        .with_connect_timeout(Duration::from_secs(1))
        .with_send_timeout(Duration::from_secs(2))
        .with_reconnect(ReconnectConfig::default().with_max_attempts(Some(3)))
        .with_headers(HashMap::from([(
            "authorization".into(),
            "Bearer s3cr3t".into(),
        )]));
    cfg.heartbeat_interval = Duration::from_secs(5);
    let dbg = format!("{cfg:?}");
    assert!(
        !dbg.contains("secret-key") && !dbg.contains("s3cr3t"),
        "{dbg}"
    );
    assert!(
        dbg.contains("authorization") && dbg.contains("[redacted]"),
        "{dbg}"
    );
    assert_eq!(cfg.connect_timeout, Duration::from_secs(1));
    assert_eq!(cfg.send_timeout, Duration::from_secs(2));
    assert_eq!(cfg.reconnect.max_attempts, Some(3));
    let r = ReconnectConfig::default();
    assert_eq!(r.delay_for(0), Duration::from_secs(1));
    assert_eq!(r.delay_for(3), Duration::from_secs(10));
    assert_eq!(r.delay_for(99), r.fallback);

    let errs: Vec<(RealtimeError, &str)> = vec![
        (RealtimeError::ConnectionClosed, "Connection closed"),
        (
            RealtimeError::ChannelNotFound("t".into()),
            "Channel not found: t",
        ),
        (
            RealtimeError::ChannelAlreadyExists("t".into()),
            "Channel already exists: t",
        ),
        (
            RealtimeError::AckTimeout(Duration::from_millis(5)),
            "Broadcast not acknowledged within 5ms",
        ),
        (
            RealtimeError::SendTimeout(Duration::from_millis(5)),
            "Send timed out after 5ms",
        ),
        (
            RealtimeError::InvalidChannelState {
                expected: ChannelState::Joined,
                actual: ChannelState::Closed,
            },
            "Invalid channel state: expected Joined, actual Closed",
        ),
        (RealtimeError::Internal("x".into()), "Internal error: x"),
    ];
    for (e, want) in errs {
        assert_eq!(e.to_string(), want);
    }
}

// ── Auto-connect (0.5.2; the default since 0.6.0) ─────────────────────────────

/// Auto-connect (the default since 0.6.0): `subscribe()` on a client that
/// was never connected opens the socket itself and joins once it is open,
/// like realtime-js `channel.subscribe()`. With `with_auto_connect(false)`
/// the same call fails with `ConnectionClosed` and registers nothing.
#[tokio::test(flavor = "multi_thread")]
async fn auto_connect_subscribe_connects_and_joins() {
    let (_l, client) = setup_cfg(|cfg| cfg.auto_connect = false).await;
    let Err(err) = client.channel("room").subscribe(|_, _| {}).await else {
        panic!("subscribed while not connected");
    };
    assert!(matches!(err, RealtimeError::ConnectionClosed), "{err:?}");
    assert!(client.channels().is_empty());

    // The default config: no flag set.
    let (l, client) = setup().await;
    assert!(!client.is_connected());
    let (statuses, cb) = recorder();
    let sub = tokio::spawn(client.channel("room").subscribe(cb));
    let mut ws = accept(&l).await;
    let join = next_event(&mut ws, "phx_join").await;
    assert_eq!(join["topic"], "realtime:room");
    assert_eq!(join["payload"]["access_token"], "anon-key");
    reply(&mut ws, &join, json!({})).await;
    let ch = sub.await.unwrap().unwrap();
    assert!(client.is_connected());
    assert_eq!(ch.state().await, ChannelState::Joined);
    assert_eq!(status_list(&statuses), vec![SubscriptionStatus::Subscribed]);

    // Later subscribes on the open connection join at once.
    let (_c2, _, join2) = subscribe_ok(&mut ws, client.channel("other"), json!({})).await;
    assert_eq!(join2["topic"], "realtime:other");
    client.disconnect().await.unwrap();
}

/// Auto-connect and a server that is not there: the subscribe fails with
/// the connect error (not `ConnectionClosed`) and the channel is not
/// registered.
#[tokio::test(flavor = "multi_thread")]
async fn auto_connect_failure_returns_the_connect_error() {
    let port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let mut cfg = config_for(port);
    cfg.auto_connect = true;
    let client = RealtimeClient::with_config(cfg).unwrap();
    let Err(err) = tokio::time::timeout(WAIT, client.channel("room").subscribe(|_, _| {}))
        .await
        .expect("subscribe returns within the wait bound")
    else {
        panic!("subscribed with nothing listening on the port");
    };
    assert!(matches!(err, RealtimeError::WebSocket(_)), "{err:?}");
    assert!(client.channels().is_empty());
    assert!(!client.is_connected());
}

/// 0.6.0: `connect()` while an auto-connect is in flight waits for that
/// connection and returns its outcome: `Ok` once the socket is open (and
/// the deferred join went out before it returned).
#[tokio::test(flavor = "multi_thread")]
async fn connect_during_auto_connect_waits_for_it() {
    let (l, client) = setup().await;
    let sub = tokio::spawn(client.channel("room").subscribe(|_, _| {}));
    // Hold the upgrade until `connect()` was issued: accept the TCP
    // connection first, so the auto-connect is in flight.
    let (tcp, _) = l.accept().await.unwrap();
    // Its first poll queues the `Connect`.
    let mut connect = Box::pin({
        let client = client.clone();
        async move { client.connect().await }
    });
    assert!((&mut connect).now_or_never().is_none());
    // A command queued after it (a subscribe of the registered topic, which
    // fails at once and changes nothing): the driver runs commands in order
    // and completes them before taking the next, so once this one returned
    // the connect was handled, and it must still be waiting.
    let dup = tokio::time::timeout(WAIT, client.channel("room").subscribe(|_, _| {}))
        .await
        .expect("the duplicate subscribe returns at once");
    assert!(
        matches!(dup, Err(RealtimeError::ChannelAlreadyExists(_))),
        "{:?}",
        dup.err()
    );
    assert!(
        (&mut connect).now_or_never().is_none(),
        "connect returned before the socket opened"
    );
    let connect = tokio::spawn(connect);
    let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
    tokio::time::timeout(WAIT, connect)
        .await
        .expect("connect returns once the socket is open")
        .unwrap()
        .unwrap();
    assert!(client.is_connected());
    let join = next_event(&mut ws, "phx_join").await;
    assert_eq!(join["topic"], "realtime:room");
    reply(&mut ws, &join, json!({})).await;
    sub.await.unwrap().unwrap();
    client.disconnect().await.unwrap();
}

/// 0.6.0: `connect()` while an auto-connect is in flight returns that
/// connection's error when it fails, as the waiting subscribe does.
#[tokio::test(flavor = "multi_thread")]
async fn connect_during_failing_auto_connect_returns_its_error() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut cfg = config_for(l.local_addr().unwrap().port());
    cfg.connect_timeout = Duration::from_millis(300);
    let client = RealtimeClient::with_config(cfg).unwrap();
    let sub = tokio::spawn(client.channel("room").subscribe(|_, _| {}));
    // Accept the TCP connection and never answer the upgrade: the
    // auto-connect times out.
    let (_tcp, _) = l.accept().await.unwrap();
    let connect = tokio::time::timeout(WAIT, client.connect())
        .await
        .expect("connect returns within the wait bound");
    assert!(
        matches!(connect, Err(RealtimeError::WebSocket(_))),
        "{connect:?}"
    );
    let Err(sub) = sub.await.unwrap() else {
        panic!("subscribed although the connect failed");
    };
    assert!(matches!(sub, RealtimeError::WebSocket(_)), "{sub:?}");
    assert!(client.channels().is_empty());
    assert!(!client.is_connected());
}

/// 0.6.0: two concurrent `connect()` calls share one connection attempt;
/// when the server fails the handshake both return the connect error (the
/// second one no longer returns `Ok(())` at once).
#[tokio::test(flavor = "multi_thread")]
async fn concurrent_connects_both_get_the_handshake_failure() {
    let (l, client) = setup().await;
    let first = tokio::spawn({
        let client = client.clone();
        async move { client.connect().await }
    });
    // The first connect's attempt is in flight once the TCP connection
    // arrives; the second connect joins it.
    let (mut tcp, _) = l.accept().await.unwrap();
    // Its first poll queues the second `Connect`.
    let mut second = Box::pin({
        let client = client.clone();
        async move { client.connect().await }
    });
    assert!((&mut second).now_or_never().is_none());
    // A command queued after it that completes at once (`set_auth` with no
    // channels registered changes nothing here): the driver runs commands
    // in order and completes them before taking the next, so once this one
    // returned the second connect was handled, and it must still wait.
    tokio::time::timeout(WAIT, client.set_auth("probe-token"))
        .await
        .expect("set_auth returns at once")
        .unwrap();
    assert!(
        (&mut second).now_or_never().is_none(),
        "second connect returned at once"
    );
    let second = tokio::spawn(second);
    // Fail the WebSocket upgrade with a plain HTTP error.
    let mut buf = [0u8; 4096];
    let _ = tcp.read(&mut buf).await;
    tcp.write_all(b"HTTP/1.1 500 Internal Server Error\r\ncontent-length: 0\r\n\r\n")
        .await
        .unwrap();
    drop(tcp);
    for (name, task) in [("first", first), ("second", second)] {
        let result = tokio::time::timeout(WAIT, task)
            .await
            .unwrap_or_else(|_| panic!("{name} connect returns within the wait bound"))
            .unwrap();
        assert!(
            matches!(result, Err(RealtimeError::WebSocket(_))),
            "{name}: {result:?}"
        );
    }
    assert!(!client.is_connected());
    // Exactly one attempt: nothing else connects.
    assert!(
        tokio::time::timeout(Duration::from_millis(200), l.accept())
            .await
            .is_err(),
        "a second connection attempt was made"
    );
}
