//! The real `RealtimeClient` over the wasm transport (`web_sys::WebSocket`,
//! here Node's global `WebSocket`) against a working Phoenix server: the
//! mock in `tests/wasm-node/phoenix-mock-server.js`, run outside this
//! process by `make wasm-test-realtime-transport`, which bakes its URL in at
//! compile time as `REALTIME_MOCK_URL` (wasm cannot read the environment at
//! run time).
//!
//! The test cannot call the server, so server pushes are triggered with the
//! mock's magic broadcast events: `mock:echo` (push the payload back as
//! `mock:echoed`), `mock:binary` (the same, as a binary user broadcast),
//! `mock:frames` (push back what this connection received),
//! `mock:heartbeats` (the same, once n heartbeats arrived) and `mock:close`
//! (close the socket). Every wait is on an event, bounded
//! by `WAIT`.

#![cfg(target_arch = "wasm32")]

use std::time::Duration;

use serde_json::{json, Value};
use supabase_client_core::platform::timeout;
use supabase_client_realtime::{
    ChannelState, PresenceState, RealtimeChannel, RealtimeClient, RealtimeConfig, RealtimeError,
    ReconnectConfig, SubscriptionStatus,
};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};
use wasm_bindgen_test::wasm_bindgen_test;

const API_KEY: &str = "test-anon-key";
/// Upper bound of every wait (each normally takes milliseconds).
const WAIT: Duration = Duration::from_secs(5);

fn mock_url() -> &'static str {
    match option_env!("REALTIME_MOCK_URL") {
        Some(url) => url,
        None => panic!(
            "REALTIME_MOCK_URL is not set at compile time; run `make wasm-test-realtime-transport`"
        ),
    }
}

/// A client on the mock with a short reconnect backoff and the given
/// heartbeat interval.
fn client(heartbeat: Duration) -> RealtimeClient {
    let config = RealtimeConfig::new(mock_url(), API_KEY)
        .with_heartbeat_interval(heartbeat)
        .with_reconnect(
            ReconnectConfig::default()
                .with_intervals(vec![Duration::from_millis(50)])
                .with_fallback(Duration::from_millis(200)),
        );
    RealtimeClient::with_config(config).expect("client")
}

async fn recv<T>(rx: &mut UnboundedReceiver<T>, what: &str) -> T {
    timeout(WAIT, rx.recv())
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {what}"))
        .unwrap_or_else(|| panic!("channel closed waiting for {what}"))
}

/// Skip statuses until `want` arrives.
async fn wait_status(
    rx: &mut UnboundedReceiver<(SubscriptionStatus, Option<String>)>,
    want: SubscriptionStatus,
) -> Vec<SubscriptionStatus> {
    let mut seen = Vec::new();
    loop {
        let (status, _err) = recv(rx, &format!("status {want:?} (seen {seen:?})")).await;
        seen.push(status);
        if status == want {
            return seen;
        }
    }
}

type StatusRx = UnboundedReceiver<(SubscriptionStatus, Option<String>)>;

fn status_channel() -> (
    impl Fn(SubscriptionStatus, Option<RealtimeError>) + Send + Sync + 'static,
    StatusRx,
) {
    let (tx, rx) = unbounded_channel();
    let cb = move |status, err: Option<RealtimeError>| {
        let _ = tx.send((status, err.map(|e| e.to_string())));
    };
    (cb, rx)
}

fn value_sink(tx: UnboundedSender<Value>) -> impl Fn(Value) + Send + Sync + 'static {
    move |v| {
        let _ = tx.send(v);
    }
}

/// Ask the mock what this channel's connection has received
/// (`mock:frames`); the reply arrives on `frames_rx`.
async fn mock_frames(channel: &RealtimeChannel, frames_rx: &mut UnboundedReceiver<Value>) -> Value {
    channel
        .send_broadcast("mock:frames", json!({}))
        .await
        .expect("mock:frames broadcast");
    recv(frames_rx, "mock:frames reply").await
}

fn saw(frames: &Value, topic: &str, event: &str) -> bool {
    frames["events"]
        .as_array()
        .expect("events")
        .iter()
        .any(|f| f["topic"] == topic && f["event"] == event)
}

#[wasm_bindgen_test]
async fn subscribe_broadcast_ack_and_server_push() {
    let client = client(Duration::from_secs(25));
    client.connect().await.expect("connect");
    assert!(client.is_connected());

    let (status_cb, mut status_rx) = status_channel();
    let (echo_tx, mut echo_rx) = unbounded_channel();
    let (frames_tx, mut frames_rx) = unbounded_channel();
    let channel = client
        .channel("room-broadcast")
        .broadcast_ack(true)
        .on_broadcast("mock:echoed", value_sink(echo_tx))
        .on_broadcast("mock:frames", value_sink(frames_tx))
        .subscribe(status_cb)
        .await
        .expect("subscribe");

    assert_eq!(
        wait_status(&mut status_rx, SubscriptionStatus::Subscribed).await,
        vec![SubscriptionStatus::Subscribed]
    );
    assert_eq!(channel.state().await, ChannelState::Joined);
    assert_eq!(channel.topic(), "realtime:room-broadcast");

    // With acks on, send_broadcast resolves only on the server's phx_reply.
    channel
        .send_broadcast("hello", json!({ "text": "hi" }))
        .await
        .expect("acked broadcast");

    // A server-pushed broadcast reaches the binding with its inner payload.
    channel
        .send_broadcast("mock:echo", json!({ "n": 42 }))
        .await
        .expect("acked echo request");
    assert_eq!(recv(&mut echo_rx, "mock:echoed").await, json!({ "n": 42 }));

    // A binary user broadcast (protocol 2.0.0, as the server sends a
    // database or HTTP broadcast) reaches the same binding.
    channel
        .send_broadcast("mock:binary", json!({ "n": 43 }))
        .await
        .expect("acked binary request");
    assert_eq!(recv(&mut echo_rx, "mock:echoed").await, json!({ "n": 43 }));

    // The server saw the join and both broadcasts on this topic.
    let frames = mock_frames(&channel, &mut frames_rx).await;
    assert!(
        saw(&frames, "realtime:room-broadcast", "phx_join"),
        "{frames}"
    );
    assert!(
        saw(&frames, "realtime:room-broadcast", "broadcast"),
        "{frames}"
    );

    client.disconnect().await.expect("disconnect");
    assert!(!client.is_connected());
    assert_eq!(
        wait_status(&mut status_rx, SubscriptionStatus::Closed).await,
        vec![SubscriptionStatus::Closed]
    );
}

#[wasm_bindgen_test]
async fn presence_sync_on_join_and_track() {
    let client = client(Duration::from_secs(25));
    client.connect().await.expect("connect");

    let (status_cb, mut status_rx) = status_channel();
    let (sync_tx, mut sync_rx) = unbounded_channel::<PresenceState>();
    let channel = client
        .channel("room-presence")
        .presence_key("me")
        .on_presence_sync(move |state: &PresenceState| {
            let _ = sync_tx.send(state.clone());
        })
        .subscribe(status_cb)
        .await
        .expect("subscribe");
    wait_status(&mut status_rx, SubscriptionStatus::Subscribed).await;

    // The join's presence_state: the mock's peer only.
    let state = recv(&mut sync_rx, "presence sync (state)").await;
    let mut keys: Vec<_> = state.keys().cloned().collect();
    keys.sort();
    assert_eq!(keys, vec!["mock-peer".to_string()]);
    assert_eq!(state["mock-peer"][0].phx_ref.as_deref(), Some("peer-ref-1"));

    // track -> the server's presence_diff joins our key.
    channel.track(json!({ "name": "me" })).await.expect("track");
    let state = recv(&mut sync_rx, "presence sync (track diff)").await;
    let mut keys: Vec<_> = state.keys().cloned().collect();
    keys.sort();
    assert_eq!(keys, vec!["me".to_string(), "mock-peer".to_string()]);
    assert_eq!(channel.presence_state().await.len(), 2);

    // untrack -> the diff leaves it again.
    channel.untrack().await.expect("untrack");
    let state = recv(&mut sync_rx, "presence sync (untrack diff)").await;
    assert!(!state.contains_key("me"), "{state:?}");
    assert!(state.contains_key("mock-peer"), "{state:?}");

    client.disconnect().await.expect("disconnect");
}

#[wasm_bindgen_test]
async fn unsubscribe_sends_phx_leave_and_disconnect_closes() {
    // A short heartbeat: the mock answers each one, so the connection must
    // survive several heartbeat intervals without a reconnect.
    let client = client(Duration::from_millis(30));
    client.connect().await.expect("connect");

    let (probe_status, mut probe_status_rx) = status_channel();
    let (frames_tx, mut frames_rx) = unbounded_channel();
    let probe = client
        .channel("room-probe")
        .broadcast_ack(true)
        .on_broadcast("mock:frames", value_sink(frames_tx))
        .subscribe(probe_status)
        .await
        .expect("subscribe probe");
    wait_status(&mut probe_status_rx, SubscriptionStatus::Subscribed).await;

    let (status_cb, mut status_rx) = status_channel();
    let leaving = client
        .channel("room-leave")
        .subscribe(status_cb)
        .await
        .expect("subscribe");
    wait_status(&mut status_rx, SubscriptionStatus::Subscribed).await;
    assert_eq!(client.channels().len(), 2);

    leaving.unsubscribe().await.expect("unsubscribe");
    assert_eq!(
        wait_status(&mut status_rx, SubscriptionStatus::Closed).await,
        vec![SubscriptionStatus::Closed]
    );
    assert_eq!(leaving.state().await, ChannelState::Closed);
    assert_eq!(client.channels().len(), 1);

    // Frames on one socket arrive in order: the probe's request comes after
    // the phx_leave.
    let frames = mock_frames(&probe, &mut frames_rx).await;
    assert!(saw(&frames, "realtime:room-leave", "phx_join"), "{frames}");
    assert!(saw(&frames, "realtime:room-leave", "phx_leave"), "{frames}");
    let connection = frames["connection"].clone();

    // Heartbeats flow and are acknowledged: the mock answers once three
    // arrived, still on the same socket (an unacked heartbeat would
    // reconnect).
    probe
        .send_broadcast("mock:heartbeats", json!({ "count": 3 }))
        .await
        .expect("mock:heartbeats broadcast");
    let frames = recv(&mut frames_rx, "three heartbeats").await;
    assert!(frames["heartbeats"].as_u64().unwrap_or(0) >= 3, "{frames}");
    assert_eq!(frames["connection"], connection, "{frames}");
    assert!(client.is_connected());

    client.disconnect().await.expect("disconnect");
    assert!(!client.is_connected());
    assert_eq!(probe.state().await, ChannelState::Closed);
}

#[wasm_bindgen_test]
async fn server_close_reconnects_and_rejoins() {
    let client = client(Duration::from_secs(25));
    client.connect().await.expect("connect");

    let (status_cb, mut status_rx) = status_channel();
    let (echo_tx, mut echo_rx) = unbounded_channel();
    let (frames_tx, mut frames_rx) = unbounded_channel();
    let channel = client
        .channel("room-reconnect")
        .broadcast_ack(true)
        .on_broadcast("mock:echoed", value_sink(echo_tx))
        .on_broadcast("mock:frames", value_sink(frames_tx))
        .subscribe(status_cb)
        .await
        .expect("subscribe");
    wait_status(&mut status_rx, SubscriptionStatus::Subscribed).await;
    let before = mock_frames(&channel, &mut frames_rx).await;
    let first = before["connection"].as_u64().expect("connection");

    // The server acks, then closes the socket.
    channel
        .send_broadcast("mock:close", json!({}))
        .await
        .expect("acked close request");

    // The client reconnects after the backoff and rejoins the channel.
    let seen = wait_status(&mut status_rx, SubscriptionStatus::Subscribed).await;
    assert_eq!(seen.last(), Some(&SubscriptionStatus::Subscribed));
    assert_eq!(channel.state().await, ChannelState::Joined);
    assert!(client.is_connected());

    let after = mock_frames(&channel, &mut frames_rx).await;
    let second = after["connection"].as_u64().expect("connection");
    assert!(second > first, "a new socket: {before} -> {after}");
    assert!(
        saw(&after, "realtime:room-reconnect", "phx_join"),
        "{after}"
    );

    // The rejoined channel works both ways on the new socket.
    channel
        .send_broadcast("mock:echo", json!({ "after": "reconnect" }))
        .await
        .expect("acked echo after reconnect");
    assert_eq!(
        recv(&mut echo_rx, "mock:echoed after reconnect").await,
        json!({ "after": "reconnect" })
    );

    client.disconnect().await.expect("disconnect");
    assert!(!client.is_connected());
}
