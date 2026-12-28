//! The I/O driver: one task per [`RealtimeClient`](crate::RealtimeClient)
//! that owns the Sans-IO [`Machine`], the WebSocket halves, the user
//! callbacks and the callers' pending results, and does everything the
//! machine asks for, in order (design: `docs/design/realtime-sans-io-*.md`,
//! §7).
//!
//! Each loop iteration waits for one event, a caller's command, a frame
//! from the socket, the outcome of an in-flight socket open, or the
//! machine's next deadline, stamps it with `now`, feeds it to the machine
//! and drains the outputs:
//! - `Send` encodes and writes the frame, bounded by `send_timeout`; a
//!   failed or timed-out write is reported back as `connection_lost` once
//!   the drain is over;
//! - `OpenSocket` starts `connect_ws` (which enforces `connect_timeout`)
//!   as the in-flight open, `CloseSocket` sends the close frame, drops the
//!   halves and abandons an open in flight;
//! - `Snapshot` updates the state behind the sync getters, `Complete`
//!   resolves the caller's oneshot (after the snapshots that precede it,
//!   brief §5), and `Dispatch` / `Status` run the user callbacks under
//!   [`guarded`], on this task, in order.
//!
//! The session token slot (`RealtimeClient::with_session_token`) is read
//! before every input, which reproduces the old client's live reads at join
//! time and the heartbeat-time sync. The driver holds the client weakly:
//! when the last `RealtimeClient` handle is dropped the command channel
//! closes and the driver closes the socket and exits.

mod clock;

use std::collections::HashMap;
use std::future::{pending, poll_fn, Future};
use std::panic::{self, AssertUnwindSafe};
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::task::Poll;
use std::time::Duration;

use futures_util::pin_mut;
use supabase_client_core::platform;
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, error, trace, warn};

use crate::callback::{Binding, StatusCallback};
use crate::channel::{ChannelShared, RealtimeChannel};
use crate::client::{build_ws_url, redact_url_query, Shared};
use crate::error::RealtimeError;
use crate::machine::{ChannelId, Command, LostReason, Machine, OpId, OpOk, Output, SnapshotDelta};
use crate::protocol;
use crate::transport::{self, WsMessage, WsRead, WsSink};
use crate::types::{PhoenixMessage, RealtimeConfig};

use clock::Clock;

// ── Requests and results ──────────────────────────────────────────────────────

/// What a `Subscribe` command carries besides the machine's `Command`: the
/// user callbacks (in `BindingId` order) and what the channel handle needs.
pub(crate) struct SubscribeExtras {
    /// Channel name (topic without the `realtime:` prefix).
    pub name: String,
    /// The channel's `private` flag (for the HTTP broadcast fallback).
    pub private: bool,
    /// The status callback.
    pub status: StatusCallback,
    /// The bindings, aligned with the command's `BindingSpec` list.
    pub bindings: Vec<Binding>,
}

/// A caller's request to the driver.
pub(crate) struct Request {
    /// The machine command.
    pub cmd: Command,
    /// Callbacks and handle data of a `Subscribe`; `None` otherwise.
    pub subscribe: Option<SubscribeExtras>,
    /// Where the outcome goes.
    pub done: oneshot::Sender<Result<Done, RealtimeError>>,
}

/// The outcome of a request, as the handles consume it.
pub(crate) enum Done {
    /// Nothing to return.
    Unit,
    /// `Subscribe` registered this channel (joined, or timed out and
    /// retrying).
    Subscribed(RealtimeChannel),
    /// `Broadcast` could not go over the WebSocket: send it over HTTP.
    UseHttp,
}

/// Run a user callback, containing a panic so the driver task survives it.
pub(crate) fn guarded<F: FnOnce()>(topic: &str, callback: &str, f: F) {
    if panic::catch_unwind(AssertUnwindSafe(f)).is_err() {
        error!(
            topic,
            callback,
            "Realtime callback panicked; the panic was caught and the driver keeps running"
        );
    }
}

/// Decode one text frame. Malformed frames are dropped with a warning, as
/// the old reader did.
pub(crate) fn decode(text: &str) -> Option<PhoenixMessage> {
    match protocol::decode_text(text) {
        Ok(msg) => Some(msg),
        Err(e) => {
            warn!(error = %e, "Failed to parse Phoenix message");
            None
        }
    }
}

/// Decode one binary frame. Frames that are malformed, or that carry a
/// payload the callbacks cannot take, are dropped with a warning.
pub(crate) fn decode_binary(frame: &[u8]) -> Option<PhoenixMessage> {
    match protocol::decode_binary(frame) {
        Ok(msg) => Some(msg),
        Err(e) => {
            warn!(error = %e, "Failed to decode a binary frame");
            None
        }
    }
}

// ── Driver ────────────────────────────────────────────────────────────────────

type OpenResult = Result<(WsSink, WsRead), RealtimeError>;

/// The in-flight `OpenSocket`. Native tasks must be `Send`; wasm runs on
/// one thread and its socket halves are not.
#[cfg(not(target_arch = "wasm32"))]
type ConnectFuture = Pin<Box<dyn Future<Output = OpenResult> + Send>>;
#[cfg(target_arch = "wasm32")]
type ConnectFuture = Pin<Box<dyn Future<Output = OpenResult>>>;

/// One registered channel, as the driver sees it.
struct ChannelEntry {
    /// The handle's shared state and status callback.
    shared: Arc<ChannelShared>,
    /// Callbacks in `BindingId` order.
    bindings: Vec<Binding>,
}

/// What woke the loop.
enum Event {
    /// A request, or `None` once every client handle is gone. Boxed: a
    /// `Subscribe` request is much larger than the other events.
    Command(Option<Box<Request>>),
    /// A frame (or the end) of the socket stream.
    Frame(Option<Result<WsMessage, RealtimeError>>),
    /// The in-flight open finished.
    Opened(OpenResult),
    /// The machine's next deadline passed.
    Timeout,
}

/// The driver task's state.
pub(crate) struct Driver {
    /// The client, weakly: the driver must not keep it alive.
    shared: Weak<Shared>,
    config: RealtimeConfig,
    machine: Machine,
    clock: Clock,
    cmd_rx: mpsc::UnboundedReceiver<Request>,
    sink: Option<WsSink>,
    read: Option<WsRead>,
    connecting: Option<ConnectFuture>,
    /// Callers waiting for a `Complete`.
    ops: HashMap<OpId, oneshot::Sender<Result<Done, RealtimeError>>>,
    channels: HashMap<ChannelId, ChannelEntry>,
    /// The `Subscribe` being handled: the machine's `ChannelRegistered`
    /// output of the same step takes it.
    registering: Option<(OpId, SubscribeExtras)>,
    /// The handle a pending `Subscribe` completes with.
    subscribes: HashMap<OpId, Arc<ChannelShared>>,
    /// Channels unregistered during the current drain; their entries go
    /// once the drain is over, so a `Status` that follows the
    /// `ChannelUnregistered` in the same step still finds its callback.
    retired: Vec<ChannelId>,
    /// A write failed during the current drain: reported to the machine
    /// once the drain is over.
    lost: Option<LostReason>,
    /// Whether the socket has been opened at least once (used to trigger a
    /// non-blocking `access_token_provider` refresh on reconnects without
    /// duplicating the initial `connect()` refresh).
    has_connected_once: bool,
}

impl Driver {
    pub(crate) fn new(
        shared: Weak<Shared>,
        config: RealtimeConfig,
        cmd_rx: mpsc::UnboundedReceiver<Request>,
    ) -> Self {
        Self {
            shared,
            machine: Machine::new(&config),
            config,
            clock: Clock::start(),
            cmd_rx,
            sink: None,
            read: None,
            connecting: None,
            ops: HashMap::new(),
            channels: HashMap::new(),
            registering: None,
            subscribes: HashMap::new(),
            retired: Vec::new(),
            lost: None,
            has_connected_once: false,
        }
    }

    /// The task body: runs until the last client handle is dropped.
    pub(crate) async fn run(mut self) {
        loop {
            match self.next_event().await {
                Event::Command(None) => {
                    debug!("Last client handle dropped; closing the socket");
                    self.close_socket().await;
                    return;
                }
                Event::Command(Some(request)) => {
                    let now = self.observe();
                    let op = request.cmd.op();
                    self.ops.insert(op, request.done);
                    if let Some(extras) = request.subscribe {
                        self.registering = Some((op, extras));
                    }
                    let cmd = request.cmd;
                    self.step(|m| m.handle_command(now, cmd)).await;
                    self.registering = None;
                }
                Event::Frame(frame) => {
                    let now = self.observe();
                    match frame {
                        Some(Ok(WsMessage::Text(text))) => {
                            if let Some(msg) = decode(&text) {
                                self.step(|m| m.handle_frame(now, msg)).await;
                            }
                        }
                        Some(Ok(WsMessage::Binary(frame))) => {
                            if let Some(msg) = decode_binary(&frame) {
                                self.step(|m| m.handle_frame(now, msg)).await;
                            }
                        }
                        Some(Ok(WsMessage::Close)) => {
                            debug!("WebSocket closed by server");
                            self.drop_read();
                            self.step(|m| m.handle_connection_lost(now, LostReason::ServerClose))
                                .await;
                        }
                        Some(Err(e)) => {
                            warn!(error = %e, "WebSocket read error");
                            self.drop_read();
                            let reason = LostReason::Error(e.to_string());
                            self.step(|m| m.handle_connection_lost(now, reason)).await;
                        }
                        None => {
                            debug!("WebSocket stream ended");
                            self.drop_read();
                            self.step(|m| m.handle_connection_lost(now, LostReason::Eof))
                                .await;
                        }
                    }
                }
                Event::Opened(result) => {
                    let now = self.observe();
                    self.connecting = None;
                    match result {
                        Ok((sink, read)) => {
                            self.sink = Some(sink);
                            self.read = Some(read);
                            let is_reconnect = self.has_connected_once;
                            self.has_connected_once = true;
                            self.step(|m| m.handle_connected(now)).await;
                            if is_reconnect {
                                self.spawn_provider_refresh();
                            }
                        }
                        Err(e) => self.step(|m| m.handle_connect_failed(now, e)).await,
                    }
                }
                Event::Timeout => {
                    let now = self.observe();
                    self.step(|m| m.handle_timeout(now)).await;
                }
            }
        }
    }

    /// Wait for the next event. Commands are polled first, then the open
    /// in flight, then the socket, then the deadline.
    async fn next_event(&mut self) -> Event {
        // A spurious wake-up is harmless (the machine fires nothing that is
        // not due), so a sleep is capped for `gloo-timers`' `u32` millis.
        let wait = self.machine.poll_timeout().map(|at| {
            at.saturating_sub(self.clock.now())
                .min(Duration::from_secs(3600))
        });
        let Self {
            cmd_rx,
            read,
            connecting,
            ..
        } = self;
        let recv = async {
            match read {
                Some(read) => transport::recv_message(read).await,
                None => pending().await,
            }
        };
        let sleep = async {
            match wait {
                Some(d) => platform::sleep(d).await,
                None => pending().await,
            }
        };
        pin_mut!(recv);
        pin_mut!(sleep);
        poll_fn(|cx| {
            if let Poll::Ready(cmd) = cmd_rx.poll_recv(cx) {
                return Poll::Ready(Event::Command(cmd.map(Box::new)));
            }
            if let Some(open) = connecting.as_mut() {
                if let Poll::Ready(result) = open.as_mut().poll(cx) {
                    return Poll::Ready(Event::Opened(result));
                }
            }
            if let Poll::Ready(frame) = recv.as_mut().poll(cx) {
                return Poll::Ready(Event::Frame(frame));
            }
            if sleep.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Event::Timeout);
            }
            Poll::Pending
        })
        .await
    }

    /// Read the clock and, when the client follows a session slot, let the
    /// machine observe it (before every input, like the old client's live
    /// reads of the slot).
    fn observe(&mut self) -> Duration {
        let now = self.clock.now();
        if let Some(slot) = self.shared.upgrade().and_then(|s| s.session_slot()) {
            self.machine.observe_session_token(now, slot.get());
        }
        now
    }

    /// Feed one input and drain the outputs it produced; then report a
    /// write failure the drain ran into, and drain again.
    async fn step(&mut self, input: impl FnOnce(&mut Machine)) {
        input(&mut self.machine);
        self.drain().await;
        while let Some(reason) = self.lost.take() {
            let now = self.clock.now();
            self.machine.handle_connection_lost(now, reason);
            self.drain().await;
        }
    }

    /// Execute every queued output, in order.
    async fn drain(&mut self) {
        let mut send_err: Option<RealtimeError> = None;
        while let Some(output) = self.machine.poll_output() {
            self.execute(output, &mut send_err).await;
        }
        for id in std::mem::take(&mut self.retired) {
            self.channels.remove(&id);
        }
    }

    async fn execute(&mut self, output: Output, send_err: &mut Option<RealtimeError>) {
        match output {
            Output::Send(msg) => {
                let is_heartbeat = msg.event == "heartbeat" && msg.topic == "phoenix";
                if let Err(err) = self.send(msg).await {
                    send_err.get_or_insert(err);
                } else if is_heartbeat {
                    self.spawn_provider_refresh();
                }
            }
            Output::OpenSocket => self.open_socket(),
            Output::CloseSocket => self.close_socket().await,
            Output::Snapshot(delta) => self.apply(delta),
            Output::Complete { op, result } => {
                let result = match (result, send_err.as_ref()) {
                    (Ok(OpOk::Unit), Some(err)) => Err(err.duplicate()),
                    (res, _) => res,
                };
                self.complete(op, result);
            }
            Output::Dispatch {
                channel,
                binding,
                event,
            } => {
                let Some(entry) = self.channels.get(&channel) else {
                    error!(?channel, "Dispatch for an unknown channel");
                    return;
                };
                let Some(target) = entry.bindings.get(binding.0 as usize) else {
                    error!(?channel, ?binding, "Dispatch for an unknown binding");
                    return;
                };
                let topic = entry.shared.topic();
                let mut mismatch = None;
                guarded(topic, target.kind(), || {
                    mismatch = target.call(event).err();
                });
                if let Some(event) = mismatch {
                    error!(?channel, ?binding, ?event, "Dispatch of the wrong kind");
                }
            }
            Output::Status {
                channel,
                status,
                error,
            } => {
                let Some(entry) = self.channels.get(&channel) else {
                    error!(?channel, "Status for an unknown channel");
                    return;
                };
                entry.shared.notify_status(status, error);
            }
        }
    }

    /// Spawn a non-blocking refresh of the dynamic `access_token_provider`
    /// callback (if configured). Latest-call-wins ordering is enforced inside
    /// `Shared::refresh_access_token_from_provider`.
    fn spawn_provider_refresh(&self) {
        if self.config.access_token_provider.is_none() {
            return;
        }
        if let Some(shared) = self.shared.upgrade() {
            platform::spawn(async move {
                let _ = shared.refresh_access_token_from_provider().await;
            });
        }
    }

    /// Encode and write a frame, bounded by `send_timeout`. A failure
    /// drops the sink (later frames of this drain are dropped too, as the
    /// old client's writes would have failed) and is reported once the
    /// drain is over.
    async fn send(&mut self, msg: PhoenixMessage) -> Result<(), RealtimeError> {
        let Some(sink) = self.sink.as_mut() else {
            debug!(topic = %msg.topic, event = %msg.event, "No socket; frame dropped");
            return Err(RealtimeError::ConnectionClosed);
        };
        let text = protocol::encode_text(&msg);
        trace!(topic = %msg.topic, event = %msg.event, "Sending WS message");
        let send_timeout = self.config.send_timeout;
        match platform::timeout(send_timeout, transport::send_text(sink, text)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => {
                warn!(topic = %msg.topic, event = %msg.event, error = %e, "WebSocket send failed");
                self.sink = None;
                self.lost.get_or_insert(LostReason::Error(e.to_string()));
                Err(e)
            }
            Err(_) => {
                warn!(
                    topic = %msg.topic,
                    event = %msg.event,
                    "WebSocket send timed out; dropping connection to reconnect"
                );
                self.sink = None;
                self.lost.get_or_insert(LostReason::SendTimeout);
                Err(RealtimeError::SendTimeout(send_timeout))
            }
        }
    }

    /// Start the socket open; `connect_ws` enforces `connect_timeout`. A URL
    /// that does not build fails the open like a connect error.
    fn open_socket(&mut self) {
        let config = self.config.clone();
        self.connecting = Some(match build_ws_url(&config.url, &config.api_key) {
            Ok(url) => {
                debug!(url = %redact_url_query(&url), "Connecting to Supabase Realtime");
                Box::pin(async move { transport::connect_ws(&config, &url).await })
            }
            Err(e) => Box::pin(futures_util::future::ready(Err(e))),
        });
    }

    /// Send the close frame (bounded by `send_timeout`), drop both halves
    /// and abandon an open in flight.
    async fn close_socket(&mut self) {
        self.connecting = None;
        self.read = None;
        if let Some(mut sink) = self.sink.take() {
            let _ =
                platform::timeout(self.config.send_timeout, transport::send_close(&mut sink)).await;
        }
    }

    /// The stream ended or errored: stop reading it. The sink stays until
    /// the machine's `CloseSocket` sends the close frame (best effort, as
    /// the old reader did on a lost connection).
    fn drop_read(&mut self) {
        self.read = None;
    }

    fn apply(&mut self, delta: SnapshotDelta) {
        match delta {
            SnapshotDelta::Connected(connected) => {
                if let Some(shared) = self.shared.upgrade() {
                    shared.set_connected(connected);
                }
            }
            SnapshotDelta::ChannelRegistered { channel, topic } => {
                let Some((op, extras)) = self.registering.take() else {
                    error!(?channel, %topic, "Channel registered outside a Subscribe");
                    return;
                };
                let shared = Arc::new(ChannelShared::new(
                    channel,
                    extras.name,
                    topic,
                    extras.private,
                    extras.status,
                    self.shared.clone(),
                ));
                self.subscribes.insert(op, Arc::clone(&shared));
                self.channels.insert(
                    channel,
                    ChannelEntry {
                        shared: Arc::clone(&shared),
                        bindings: extras.bindings,
                    },
                );
                if let Some(client) = self.shared.upgrade() {
                    client.register_channel(shared);
                }
            }
            SnapshotDelta::Channel { channel, state } => {
                if let Some(entry) = self.channels.get(&channel) {
                    entry.shared.set_state(state);
                }
            }
            SnapshotDelta::ChannelUnregistered { channel } => {
                if let Some(client) = self.shared.upgrade() {
                    client.unregister_channel(channel);
                }
                self.retired.push(channel);
            }
            SnapshotDelta::Presence { channel, state } => {
                if let Some(entry) = self.channels.get(&channel) {
                    entry.shared.set_presence(state);
                }
            }
        }
    }

    fn complete(&mut self, op: OpId, result: Result<OpOk, RealtimeError>) {
        let handle = self.subscribes.remove(&op);
        let done = match result {
            Ok(OpOk::Unit) => Ok(Done::Unit),
            Ok(OpOk::UseHttp) => Ok(Done::UseHttp),
            Ok(OpOk::Subscribed(channel)) => match handle {
                Some(shared) => Ok(Done::Subscribed(RealtimeChannel::from_shared(shared))),
                None => {
                    error!(
                        ?channel,
                        ?op,
                        "Subscribe completed without a channel handle"
                    );
                    Err(RealtimeError::Internal(
                        "subscribe completed without a channel handle".to_string(),
                    ))
                }
            },
            Err(e) => Err(e),
        };
        match self.ops.remove(&op) {
            // The caller may have gone away; nothing to do then.
            Some(tx) => {
                let _ = tx.send(done);
            }
            None => error!(?op, "Complete for an unknown operation"),
        }
    }
}

/// The driver's decode-and-route path never panics, whatever the server
/// sends (the old reader's `reader_fuzz`, on the machine).
#[cfg(all(test, not(target_arch = "wasm32")))]
mod fuzz {
    use std::time::Duration;

    use proptest::prelude::*;
    use serde_json::{json, Value};

    use super::decode;
    use crate::machine::{BindingSpec, Command, JoinSpec, Machine, OpId, Output};
    use crate::protocol::tests::arb_json;
    use crate::types::{
        BroadcastConfig, PhoenixMessage, PostgresChangesEvent, PostgresChangesFilter,
        PresenceConfig, RealtimeConfig,
    };

    /// An open machine with one joined channel `realtime:room` that has
    /// every kind of binding and a postgres_changes id map ({1 → 0}).
    fn machine_with_channel() -> Machine {
        let now = Duration::ZERO;
        let mut m = Machine::new(&RealtimeConfig::new("http://localhost:54321", "key"));
        m.handle_command(now, Command::Connect { op: OpId(1) });
        m.handle_connected(now);
        m.handle_command(
            now,
            Command::Subscribe {
                op: OpId(2),
                topic: "realtime:room".into(),
                join: JoinSpec {
                    broadcast: BroadcastConfig::default(),
                    presence: PresenceConfig::default(),
                    postgres_changes: vec![PostgresChangesFilter::new("public", "a")],
                    private: false,
                    access_token: None,
                    postgres_changes_wait: None,
                },
                bindings: vec![
                    BindingSpec::PostgresChanges {
                        filter_index: 0,
                        event: PostgresChangesEvent::All,
                    },
                    BindingSpec::Broadcast { event: "*".into() },
                    BindingSpec::PresenceSync,
                    BindingSpec::PresenceJoin,
                    BindingSpec::PresenceLeave,
                    BindingSpec::System,
                ],
                timeout: Duration::from_secs(1),
            },
        );
        let join = loop {
            match m.poll_output() {
                Some(Output::Send(msg)) if msg.event == "phx_join" => break msg,
                Some(_) => {}
                None => panic!("no join sent"),
            }
        };
        m.handle_frame(
            now,
            PhoenixMessage {
                event: "phx_reply".into(),
                topic: "realtime:room".into(),
                payload: json!({"status": "ok", "response": {"postgres_changes": [
                    {"id": 1, "event": "*", "schema": "public", "table": "a"}
                ]}}),
                msg_ref: join.msg_ref.clone(),
                join_ref: join.join_ref.clone(),
            },
        );
        while m.poll_output().is_some() {}
        m.check_invariants().unwrap();
        m
    }

    fn feed(texts: &[String]) {
        let mut m = machine_with_channel();
        for (i, text) in texts.iter().enumerate() {
            if let Some(msg) = decode(text) {
                m.handle_frame(Duration::from_millis(i as u64), msg);
            }
            while m.poll_output().is_some() {}
            m.check_invariants().unwrap();
        }
    }

    /// Payloads shaped like the ones the handlers look into, with arbitrary
    /// values in every slot, next to fully arbitrary JSON.
    fn arb_payload() -> impl Strategy<Value = Value> {
        prop_oneof![
            arb_json(),
            (arb_json(), arb_json(), arb_json(), arb_json()).prop_map(|(a, b, c, d)| json!({
                "joins": a, "leaves": b, "ids": c, "data": d,
                "status": "ok", "response": {"postgres_changes": []},
            })),
            (arb_json(), arb_json()).prop_map(|(a, b)| json!({
                "joins": {"u": {"metas": [a]}}, "leaves": {"u": {"metas": [b]}},
            })),
            (arb_json(), arb_json()).prop_map(|(ids, record)| json!({
                "ids": ids,
                "data": {"schema": "public", "table": "a", "type": "INSERT", "record": record},
            })),
            arb_json().prop_map(|p| json!({"type": "broadcast", "event": "e", "payload": p})),
            arb_json().prop_map(|r| json!({"status": "error", "message": r, "reason": r})),
        ]
    }

    fn arb_frame() -> impl Strategy<Value = String> {
        let event = prop_oneof![
            Just("phx_reply".to_string()),
            Just("postgres_changes".to_string()),
            Just("broadcast".to_string()),
            Just("presence_state".to_string()),
            Just("presence_diff".to_string()),
            Just("phx_close".to_string()),
            Just("phx_error".to_string()),
            Just("system".to_string()),
            any::<String>(),
        ];
        let topic = prop_oneof![
            3 => Just(Value::from("realtime:room")),
            1 => Just(Value::from("phoenix")),
            1 => arb_json(),
        ];
        let reference = prop_oneof![
            Just(Value::Null),
            Just(Value::from("1")),
            Just(Value::from("2")),
            any::<String>().prop_map(Value::from),
            arb_json(),
        ];
        (event, topic, arb_payload(), reference.clone(), reference).prop_map(
            |(event, topic, payload, msg_ref, join_ref)| {
                json!({
                    "event": event, "topic": topic, "payload": payload,
                    "ref": msg_ref, "join_ref": join_ref,
                })
                .to_string()
            },
        )
    }

    proptest! {
        #[test]
        fn driver_never_panics_on_arbitrary_text(texts in prop::collection::vec(any::<String>(), 1..4)) {
            feed(&texts);
        }

        #[test]
        fn driver_never_panics_on_arbitrary_frames(frames in prop::collection::vec(arb_frame(), 1..6)) {
            feed(&frames);
        }
    }
}
