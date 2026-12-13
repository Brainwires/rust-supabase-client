# Phase 0 brief: Sans-IO realtime machine, type design

Companion to `realtime-sans-io-plan.md`. This fixes the types and the rules that phases 1–5 build
on. Everything here is `pub(crate)`, so none of it changes the public API.

## 0. Ground rules
- `src/machine/` has no `async`, no `tokio`/`futures`, no locks, no `Arc<dyn Fn>`, no `std::time::Instant`,
  no `cfg(target_arch)`, no logging side effects beyond `tracing` events. It is plain owned state and is
  `Send`.
- Deterministic: the same inputs and `now` values always give the same outputs. No `HashMap` iteration
  order leaks into outputs; use `BTreeMap` or insertion-ordered `Vec`s wherever order can reach an
  output.
- No panics on any input (fuzzed). Malformed frames are dropped, with a `tracing::debug!`.

## 1. Time
```rust
/// Monotonic time since the driver's epoch. The machine never reads a clock.
pub(crate) type Now = std::time::Duration;
```
- Every entry point takes `now: Now`. The machine stores **deadlines** (`Now`), never durations-in-flight.
- `fn poll_timeout(&self) -> Option<Now>` returns the earliest pending deadline (heartbeat, join timeout,
  ack timeout, reconnect backoff, rejoin backoff).
- `fn handle_timeout(&mut self, now: Now)` fires **every** deadline `<= now`, in deadline order, ties
  broken by creation order.
- The driver may call `handle_timeout` late (with `now` well past the deadline). The machine must behave
  as if each timer fired at its deadline: backoff for the next attempt is computed from `now`, not from
  the missed deadline.

## 2. Identities
```rust
pub(crate) struct ChannelId(u64);   // allocated by the machine on Subscribe; never reused
pub(crate) struct OpId(u64);        // allocated by the driver/handle; the machine echoes it back in Complete
pub(crate) struct BindingId(u32);   // index within one channel's bindings
```
- The topic string is **not** the identity: a topic can be removed and re-subscribed, and the old
  channel's late frames must not reach the new one. Frames route by topic to the **current**
  `ChannelId` for that topic, then by `join_ref` to its current join.

## 3. Commands (the API surface → machine)
```rust
pub(crate) enum Command {
    Connect { op: OpId },
    Disconnect { op: OpId },
    Subscribe { op: OpId, topic: String, join: JoinSpec, bindings: Vec<BindingSpec>, timeout: Duration },
    Unsubscribe { op: OpId, channel: ChannelId },     // also used by remove_channel / remove_all
    Broadcast { op: OpId, channel: ChannelId, event: String, payload: Value }, // ack per JoinSpec
    Track { op: OpId, channel: ChannelId, payload: Value },
    Untrack { op: OpId, channel: ChannelId },
    SetAuth { op: OpId, token: Option<String> },
    UpdateChannelToken { op: OpId, channel: ChannelId, token: String },
}
```
- `JoinSpec` is the machine-side twin of today's private `JoinConfig`: broadcast `{ack, self}`,
  presence `{key, enabled}`, `postgres_changes: Vec<PostgresChangesFilter>`, `private`, and an
  explicit per-channel access token if one was given.
- `BindingSpec` is what the machine needs for routing, with **no callback**:
  ```rust
  pub(crate) enum BindingSpec {
      PostgresChanges { filter_index: usize, event: PostgresChangesEvent },
      Broadcast { event: String },     // "*" = all, case-insensitive
      PresenceSync, PresenceJoin, PresenceLeave,
      System,
  }
  ```
  The driver keeps `ChannelId → Vec<callback>` with the same indices, so a `BindingId` maps straight to a
  callback.
- Subscribing to a topic that is already registered completes with `ChannelAlreadyExists` and sends
  nothing (current behaviour).
- `Subscribe` while Connecting/Backoff registers the channel (Closed) and joins on the next
  `connected`; it fails with `ConnectionClosed` and unregisters if that connect fails, gives up or is
  disconnected. While Disconnected/GaveUp it completes `Err(ConnectionClosed)` at once and registers
  nothing (today's behaviour, pinned by `channel_lifecycle_and_double_connect`).
  Since 0.5.2, with `RealtimeConfig::with_auto_connect(true)` a Subscribe while Disconnected/GaveUp
  registers the channel and starts a connection (`ConnectKind::Auto`, no user op); the join goes out
  on `connected`; a failed auto-connect completes the deferred subscribes with the real connect error.
  Since 0.6.0 `auto_connect` is the default (`with_auto_connect(false)` restores the refusal above),
  and a `Connect` while an auto-connect is in flight attaches to it (`ConnectKind::Auto { waiters }`)
  instead of completing Ok at once: on `connected` the waiters complete Ok (after the joins went out,
  like an `Initial` op); on `connect_failed` they complete first with copies of the error and the
  original goes to the last deferred subscribe (or to the last waiter when no subscribe is left); on
  `Disconnect` they complete with `ConnectionClosed`. Likewise a `Connect` while a caller's `Initial`
  connect is in flight attaches to it (`ConnectKind::Initial { op, waiters }`): the waiters complete
  after `op` with the same outcome (Ok, a copy of the connect error, or `ConnectionClosed`). A
  `Connect` during a reconnect attempt or a Backoff stays the Ok no-op.
  Since 0.5.2 the synced token is seeded when a join with the managed token leaves every Joined channel
  holding it, so the first heartbeat sync no longer re-pushes an unchanged token.

## 4. Inputs from the driver
```rust
fn handle_command(&mut self, now: Now, cmd: Command);
fn handle_connected(&mut self, now: Now);                 // socket open succeeded
fn handle_connect_failed(&mut self, now: Now, err: RealtimeError);
fn handle_connection_lost(&mut self, now: Now, reason: LostReason); // close/error/EOF/send-timeout
fn handle_frame(&mut self, now: Now, msg: PhoenixMessage);          // already decoded
fn handle_timeout(&mut self, now: Now);
fn observe_session_token(&mut self, now: Now, token: Option<String>); // slot polled by the driver
```
- `LostReason`: `ServerClose`, `Error(String)`, `Eof`, `SendTimeout`.
- Decoding stays in the driver, so the codec is not part of the machine's fuzz surface. A separate
  codec fuzz test already exists (`reader_fuzz`, protocol proptests).

## 5. Outputs (machine → driver)
```rust
fn poll_output(&mut self) -> Option<Output>;   // FIFO; the driver drains until None after each input

pub(crate) enum Output {
    OpenSocket,                                  // driver runs connect_ws(connect_timeout)
    CloseSocket,                                 // driver sends close + drops sink
    Send(PhoenixMessage),                        // driver encodes + writes (send_timeout)
    Complete { op: OpId, result: Result<OpOk, RealtimeError> },
    Dispatch { channel: ChannelId, binding: BindingId, event: DispatchEvent },
    Status { channel: ChannelId, status: SubscriptionStatus, error: Option<RealtimeError> },
    Snapshot(SnapshotDelta),                     // conn state / channel state / presence for sync getters
}
pub(crate) enum OpOk { Unit, Subscribed(ChannelId) }
pub(crate) enum DispatchEvent {
    PostgresChange(PostgresChangePayload), Broadcast(Value),
    PresenceSync(PresenceState), PresenceJoin(String, Vec<PresenceMeta>), PresenceLeave(String, Vec<PresenceMeta>),
    System(Value),
}
```
- **Ordering contract:** outputs come out in causal order. The driver must execute them in order, and
  must apply `Snapshot` before running the `Complete` that follows it. That is how `state()` after
  `subscribe().await` stays correct.
- **No callback is called by the machine.** That is the whole point: tests assert on `Dispatch` and
  `Status` values.

## 6. Semantics carried over exactly (from today's code; cite the test that pins each)
Connection:
- `Connect` while not Disconnected or GaveUp completes Ok as a no-op (since 0.6.0 except during an
  initial connect, caller's or auto, which it waits for, see §3).
- After `connected`, a heartbeat deadline is armed at `now + heartbeat_interval`. When it fires:
  - if the previous heartbeat is still unacked → `connection_lost(heartbeat timeout)` path;
  - otherwise → `Send(heartbeat)` and record its ref, then re-check the session token (sync it to
    joined channels if it changed), then re-arm.
- Lost connection (not intentional):
  - fail every pending join/ack with `ConnectionClosed`;
  - enter `Backoff { attempt, until: now + delay_for(attempt) }`;
  - when the deadline fires → `OpenSocket`;
  - `connect_failed` → next attempt; `max_attempts` reached → GaveUp: all Joined/Joining channels
    become Errored, with `ChannelError` status.
- `Disconnect`:
  - `CloseSocket`;
  - all non-Closed channels → Closed, with `Closed` status; they **stay registered**, and the
    next `Connect` rejoins them;
  - pending ops fail with `ConnectionClosed`;
  - cancel all deadlines.
- On (re)connect, rejoin every registered channel whose last join belonged to an
  older connection. That replaces `conn_gen`/`join_gen`: the machine keeps a connection counter
  internally.

Channel:
- Join:
  - send `phx_join` with the latest token. Today's precedence is kept for parity: the managed token
    (`set_auth` > observed session token > api key once a session slot exists) wins; the channel's own
    token (`JoinSpec.access_token` / `UpdateChannelToken`) is used only when nothing is managed, and
    `SetAuth` / heartbeat sync overwrite it; with neither, the api key;
  - arm a deadline at `now + timeout`.
- Join reply `ok` with matching bindings → Joined, cancel rejoin, reset attempt, `Status(Subscribed)`.
  If the token changed since the join was sent → `Send(access_token)` immediately (0.4.1 fix).
- Join reply error / binding mismatch:
  - Errored, `Status(ChannelError)`;
  - on mismatch also `Send(phx_leave)`;
  - first subscribe: `Complete(Err)` and **unregister**;
  - rejoin: no retry.
- Join timeout:
  - Errored, `Status(TimedOut)`;
  - schedule a rejoin deadline at `delay_for(attempt++)`;
  - first subscribe: `Complete(Ok(Subscribed))`, and the channel stays registered (0.4.1 behaviour).
- `phx_error` (current join_ref, not Closed) → Errored, `Status(ChannelError)`, schedule rejoin.
- `phx_close` (current join_ref) → Closed, unregister, `Status(Closed)`.
- `Unsubscribe` from any state:
  - cancel rejoin;
  - if a join_ref exists and Open → `Send(phx_leave)`;
  - Closed, unregister, `Status(Closed)` unless already Closed;
  - `Complete(Ok)`; idempotent.
- Stale anything (reply, close, error or presence for an old `join_ref` or a removed channel) → ignored.
- Rejoin deadline fires: skip unless registered, Open and Errored.

Routing:
- **postgres_changes:** via the server id → filter index map from the join reply, plus the event filter.
- **broadcast:** event match is case-insensitive, `*` matches all; a missing payload becomes `{}`.
- **presence:**
  - `presence_state` replaces the state and emits joins/leaves/sync;
  - diffs arriving before the state of the current join are buffered;
  - uses the existing `presence::*` functions.
- **system** messages with status `error` → `Status(ChannelError)` and no state change; every system
  message also dispatches to the System bindings.

Broadcast send:
- Joined and Open → `Send(broadcast)`:
  - with ack: pending ack plus deadline (`channel timeout`); `ok` → `Complete(Ok)`, `error` →
    `Complete(Err(ServerError))`, deadline → `Complete(Err(AckTimeout))`;
  - without ack: `Complete(Ok)` right after the Send is queued.
- Not joined → the machine does **not** do HTTP: it emits `Complete(Err(NotJoinedUseHttp))` (internal
  marker) and the handle falls back to `send_broadcast_http`, as today. HTTP stays outside the machine.

## 7. Driver contract (phase 4, listed here so phase 1–3 tests can use a fake driver)
- `Harness` in `machine/tests` is a fake driver:
  - it owns `now`;
  - `advance(d)` calls `handle_timeout` for each deadline crossed;
  - helpers: `connect()`, `server_reply_ok(ref)`, `server_frame(json)`, `drop_connection(reason)`;
  - it collects outputs into a log;
  - assertions: `expect_sent(event, topic)`, `expect_status(...)`, `expect_complete(op, ...)`,
    `expect_nothing()`.
- The real driver executes outputs in order. Socket write errors and timeouts become
  `handle_connection_lost(SendTimeout)`.

## 8. Invariants (checked by `Machine::check_invariants()` in debug and tests; proptest calls it after every step)
1. At most one join in flight per channel. No join in flight for a channel that is Closed or
   unregistered.
2. Every `Send(phx_join | access_token)` carries the token the precedence rule yields at that moment.
3. No `Send` while the connection is not Open.
4. Every `OpId` given in a command produces exactly one `Complete`.
5. Every pending reply ref belongs to an Open connection; after `connection_lost`, `pending` is empty.
6. Deadlines exist only for live things: the heartbeat only when Open; join/ack only for pending refs;
   a rejoin only for registered Errored channels; backoff only in Backoff.
7. Channel state transitions are edges of the documented graph only.
8. `poll_timeout()` is `None` iff no deadlines are armed. It is never earlier than the last `now` for a
   deadline that was already handled.

## 8b. Decisions recorded during phase 2
- `ChannelState::Leaving` is never entered: a leave is one synchronous machine step (straight to
  Closed). The public enum kept the variant (deprecated in 0.5.2) until 0.6.0 removed it.
- `SnapshotDelta` has `ChannelRegistered { channel, topic }`, `Channel { channel, state }`,
  `ChannelUnregistered { channel }` and `Connected(bool)`.
- `phx_error` during an in-flight first join behaves like a join timeout (withdraw, ChannelError,
  rejoin backoff, subscribe completes Ok).
- A machine `Send` cannot fail synchronously; write failures surface as `connection_lost`, after which
  rejoins carry the current token (replaces the old failed-push `synced_token` reset).

## 8c. Decisions recorded during phase 4 (driver and handles)
- One driver task per client (`src/driver/`), started lazily by the first request, so
  `RealtimeClient::new` stays synchronous and needs no runtime. The task holds the client weakly;
  when the last `RealtimeClient` handle is dropped the command channel closes, the driver sends the
  close frame and exits (natively); on wasm the task is aborted with the client and the transport's
  `Drop` closes the socket.
- The session slot is read before **every** machine input (not only at heartbeat deadlines): that is
  what reproduces the old client's live reads at join time and on the join reply, and the heartbeat
  sync still happens only in `on_heartbeat_deadline`.
- The handles (`RealtimeClient`, `RealtimeChannel`) hold no JS object any more, so they are
  `Send + Sync` on wasm too (their docs said "neither" before; now additive).
- A write that fails or times out drops the sink at once (later frames of the same drain are
  dropped, as the old writes would have failed) and is reported as `connection_lost` after the
  drain; the machine's `CloseSocket` then finds no sink, so no close frame is attempted on a socket
  that just refused a write. A stream that ends or errors keeps the sink until `CloseSocket`, which
  sends the close frame bounded by `send_timeout` (the old loss path did the same, unbounded).
- `ChannelId → callbacks` entries are retired at the end of the drain, not at
  `ChannelUnregistered`, because a `Status(Closed)` may follow the unregistration in the same step.
- `RealtimeChannel::unsubscribe` on a channel whose client is gone closes the handle locally and
  runs its status callback with `Closed`, as the old channel-owned state did.
- `track` / `untrack` / `update_access_token` check the handle's snapshot state before reaching the
  client (so a non-joined channel of a dropped client still reports `InvalidChannelState`), then
  the machine checks again.
- `RealtimeClient::remove_channel` is `channel.unsubscribe()`: channel ids belong to the client
  that registered them, so the channel's own (weak) client handle is the only valid route.
- `protocol::RefCounter` is gone; the machine's `&mut u64` is the only `RefSource`.

## 9. File layout
```
src/machine/mod.rs        Machine struct, entry points, poll_output/poll_timeout, invariants
src/machine/conn.rs       ConnState, heartbeat, backoff
src/machine/channel.rs    ChannelSm, join/rejoin/leave, token sync
src/machine/route.rs      frame routing: replies, broadcast, postgres_changes, presence, system
src/machine/timers.rs     deadline set (BTreeMap<(Now, seq), TimerKind>)
src/machine/tests/        harness.rs, scenarios_*.rs, proptest_model.rs
```

## 10. Out of scope for the machine
WebSocket I/O and the codec, HTTP broadcast, callback execution and panic guarding, URL/header building,
TLS, `connect_timeout`/`send_timeout` enforcement (the driver enforces those and reports failures), and
the session slot itself (the driver polls it).
