# Plan: Sans-IO core for supabase-client-realtime

Status: draft, written while the 0.5.0 checks run. Starts after 0.5.0 is published.
Target release: 0.5.1 (no public API change; internal rewrite + tests).

## Why

Every realtime bug found in the 0.4.1 hardening was about timing or ordering:
- a token changed mid-join was lost;
- a stale join reply could arrive after a timeout;
- `remove_channel` misbehaved on an `Errored` channel;
- the first subscribe didn't retry after a timeout.

Today the state is spread over ~25 lock-guarded fields and 4 generation counters
(`conn_gen`, `join_gen`, `rejoin_gen`, `reader_gen`). It is mutated from 6 kinds of tasks
(reader, heartbeat, reconnect, rejoin timers, joiners, callers). All tests run on real time
against a mock TCP server, with 50–400 ms windows.

A Sans-IO core makes the protocol a plain, single-owner state machine:
- tests drive it with explicit inputs and a virtual clock (no sleeps, no races);
- property tests can explore random interleavings and check protocol invariants;
- native and wasm share all the logic; only the I/O driver differs.

## Architecture

```
            commands (mpsc, + oneshot for results)
RealtimeClient / RealtimeChannel ─────────────────┐
  (public API unchanged; thin handles)            ▼
                                     ┌─────────────────────────┐
  WebSocket ── frames ─────────────► │  Driver (one task)      │
            ◄── frames to send ───── │  tokio | wasm           │
  clock ───── deadline fired ──────► │  owns Machine           │
                                     └──────────┬──────────────┘
                                                │ handle_*(input, now) / poll_output()
                                     ┌──────────▼──────────────┐
                                     │ Machine (pure, sync)    │
                                     │ no I/O, no clock, no    │
                                     │ async, no locks         │
                                     └─────────────────────────┘
```

### Machine (`src/machine/`, `pub(crate)`)
- **Time:** the machine never reads a clock. Every input carries `now: Duration`, measured since the
  driver's epoch. Timers are deadlines the machine owns: `next_deadline() -> Option<Duration>` and
  `handle_timeout(now)`. This is the str0m / quinn-proto style.
- **Inputs:**
  - `connected(now)`
  - `connection_lost(now, reason)`
  - `frame(now, PhoenixMessage)`, decoded by the driver with the existing `protocol` codec
  - `timeout(now)`
  - `command(now, Command)`
  - `token_observed(now, Option<String>)`, when the driver notices that the session slot changed
- **Commands:**
  - `Connect`, `Disconnect`
  - `Subscribe { channel_id, join_config, op }`, `Unsubscribe { channel_id, op }`, `Remove { channel_id, op }`
  - `Broadcast { channel_id, event, payload, ack, op }`
  - `Track { .. }`, `Untrack { .. }`
  - `SetAuth { token, op }`

  Here `op: OpId` names the caller's pending result.
- **Outputs** (drained with `poll_output()`):
  - `Send(PhoenixMessage)`
  - `OpenSocket`, `CloseSocket`
  - `Complete { op, Result<OpOk, RealtimeError> }`, which resolves the caller's oneshot
  - `Event { channel_id, ChannelEvent }`: Status, Broadcast, PostgresChange, PresenceSync / Join / Leave, System
- **State:**
  - `conn: ConnState`, an enum: Disconnected, Connecting, Open { heartbeat }, Backoff { attempt, until }, GaveUp.
    It replaces `connected`, `reader_gen`, `intentional_disconnect` and `pending_heartbeat`.
  - `channels: Map<ChannelId, ChannelSm>`. Each `ChannelSm` holds:
    - state, join_ref, payload
    - presence state, pending diffs, pg id map
    - rejoin attempt and deadline
  - `pending: Map<Ref, Pending>` for join, ack and heartbeat replies
  - ref counter, tokens (`set_auth`, observed session token, last synced)
  - All four generation counters go away: stale work is detected by `join_ref` and channel identity
    inside one owner.
- **Reuse as-is:** the `protocol::build_*` codecs, `presence::{apply_state, sync_state, apply_diff}`,
  `match_server_bindings`, `reply_error_reason`, `ReconnectConfig::delay_for`.

### Driver (`src/driver/{native,wasm}.rs`)
- One task owns the Machine, the WS sink and stream (the existing `transport` module), and a command
  receiver. Each loop iteration selects over:
  - a received frame,
  - a command,
  - `sleep_until(machine.next_deadline())`,
  - shutdown.

  It feeds the input to the machine, then drains the outputs.
- **Outputs are executed by the driver:**
  - socket writes are bounded by `send_timeout`; a timeout is fed back as `connection_lost`;
  - `OpenSocket` runs `connect_ws` with `connect_timeout`, then feeds `connected` or a connect failure;
  - `Complete` sends to the caller's oneshot;
  - `Event` runs the user callbacks under `guarded`, on the driver task, in order. That matches
    today's ordering: callbacks run on the reader task.
- **Session token:** the slot is polled on each heartbeat deadline, as today, and fed as `token_observed`.
- **HTTP broadcast** stays outside the machine. It is stateless; it reads the current token from a
  `watch` snapshot that the driver publishes.
- **Read-only snapshots for sync getters:** `channels()`, `is_connected()`, `state()` and `presence_state()`
  read a `watch` / `ArcSwap`-style snapshot the driver updates after each step. That keeps the public
  sync and async signatures unchanged.
- **Re-entrancy:** a callback that calls client methods only enqueues a command, so it can't deadlock.
  Callbacks are sync, so they can't await a result on the driver task.

## Public API
Unchanged: `RealtimeClient`, `RealtimeChannel`, `ChannelBuilder` and every method signature. The
existing suites are the acceptance test; they must pass **unmodified*:
- `tests/protocol_regressions.rs`
- `tests/hardening.rs`
- the live `tests/integration.rs`
- the wasm-node tests
- the lib tests that only touch pure parts

Only the white-box lib tests of internals (the `reader_fuzz` setup) may be ported.

## Testing (the point of the exercise)
1. **Deterministic scenario tests** (`src/machine/tests/`): a `Harness` with a virtual clock (`advance(d)`),
   `server_reply(..)`, `expect_sent(..)` and `expect_event(..)`. Port every scenario from
   `protocol_regressions` / `hardening` that involves timing, so each runs in microseconds.
2. **Model-based property tests** (proptest): random sequences of commands, server frames (valid, stale
   and malformed), connection drops and clock advances. Check these invariants after every step:
   - At most one in-flight join per channel; never a join for a Closed / removed channel.
   - Every `phx_join` and `access_token` frame carries the latest token (`set_auth` > session > api key).
   - Nothing is sent while not Open, except the `OpenSocket` / `CloseSocket` outputs.
   - Every `OpId` completes exactly once (no lost or double completions); disconnect completes every pending op.
   - An unacked heartbeat at the next heartbeat deadline leads to `connection_lost` / reconnect.
   - Backoff deadlines follow `delay_for(attempt)`; the attempt resets on success.
   - Channel state transitions only follow the documented graph (Closed→Joining→Joined/Errored→…).
   - A stale reply, close or error (wrong `join_ref`) never changes state or emits events.
3. **Differential check (optional):** run the same input trace through the old implementation behind
   the mock server and through the new machine, and compare the outbound frame sequences. This only
   lasts the duration of the migration.
4. **cargo-mutants:** add `src/machine/**` to the nightly matrix with the fast deterministic suite. With
   no network involved it becomes cheap enough to run per mutant.
5. **wasm:** the machine is plain Rust, so its tests also run under `wasm-bindgen-test` in node. That
   gives the first real wasm execution of realtime logic; today wasm is compile-only.

## Phases (fable-lite routing; cargo serialized through the train)
| # | Phase | Who | Gate |
|---|---|---|---|
| 0 | Final design brief: types for `Input`, `Command`, `Output`, `ChannelSm`, `ConnState`, and the time model | Opus (me) | reviewed with the user |
| 1 | Machine: connection, heartbeat, refs, pending replies, backoff | fable-implementer | unit and harness tests |
| 2 | Machine: channel lifecycle (join, rejoin, leave, errors, close, token sync) | fable-implementer | harness tests, including the 4 bug scenarios above |
| 3 | Machine: routing (broadcast plus ack, postgres_changes, presence, system) | opus-implementer | harness tests |
| 4 | Drivers (tokio, wasm); public handles moved onto commands and snapshots; delete the old tasks, locks and gens | fable-implementer | existing suites pass unmodified |
| 5 | Property tests, scenario ports, mutants matrix, wasm-bindgen-test run | opus-implementer | proptest invariants hold (high case count in CI) |
| 6 | Full train, live suite, flake ×5, changelog, release 0.5.1 | verifier + me | CI green including live |
| 7 (optional) | Auth session scheduler as a pure machine (refresh timing, single-flight, spent tokens) | separate plan | — |

## Risks
- **Callback ordering and timing.** Callbacks stay on one task, in the same order. The existing tests
  assert ordering, so they will catch regressions.
- **Snapshot staleness for sync getters.** `state()` could lag by one step. The tests that check state
  right after an `await` need the snapshot published before the op completes, so the driver publishes
  before resolving `Complete`.
- **Unbounded command queue.** Same as today's unbounded sends; document it.
- **wasm `!Send` transport.** The driver is generic over the transport; the machine is `Send`.
- **Size.** About 2.3k lines of `client.rs` get rewritten. Keep the old module until phase 4 passes,
  then delete it in one commit.

## Follow-ups after the swap (decided 2026-12-12)
The rewrite keeps today's behaviour exactly, so the old suites prove equivalence. Deliberate behaviour
changes come afterwards as normal changes. They use runtime options, never Cargo feature flags:
Cargo features unify across the dependency graph and must be purely additive.

1. **Auto-connect on subscribe (realtime-js parity).** **Done:** opt-in in 0.5.2, the default in 0.6.0.
   - Next minor release: an opt-in `RealtimeConfig::with_auto_connect(true)`. `subscribe()` while
     Disconnected registers the channel, starts a connect, and joins once connected (the spec's
     original §3 semantics).
   - 0.6.0: make it the default. **Done in 0.6.0** (`RealtimeConfig::new` / `default` set
     `auto_connect = true`; `with_auto_connect(false)` opts out).
2. **Token precedence: no change.** Client-wide (`set_auth` / session) beats per-channel, as realtime-js
   `setAuth` does. Document on `RealtimeChannel::update_access_token` that a client-wide token
   overwrites it at the next sync.
3. **`ChannelState::Leaving`.** It is never observable after the rewrite. Deprecate it in the next minor
   release; remove it in 0.6.0. **Done:** deprecated in 0.5.2, removed in 0.6.0.
4. **Redundant first token push.** The first heartbeat sync after a session slot is observed re-pushes the
   token that every channel already joined with (the old `synced_token` starts empty). Seed the synced
   token when joins go out. This changes observable frames, so update the hardening test that pins it.
5. ~~Consider dropping data frames (broadcast/postgres_changes/system) whose join_ref belongs to a previous join.~~ **Decided 2026-12-12: no.** realtime-js delivers them (its `isMember` filters only lifecycle events), and dropping them could silently lose server events in flight across a rejoin. Items 1–4 shipped in 0.5.2.
6. 0.6.0: when auto-connect becomes the default, let `connect()` called during an in-flight auto-connect wait for and return that connection's real outcome (today it returns Ok immediately, the usual connect-in-progress no-op). **Done in 0.6.0:** `ConnectKind::Auto { waiters }` holds those `Connect` ops; they complete Ok on `connected`, with the connect error on `connect_failed`, and with `ConnectionClosed` on `Disconnect`. The same holds for `connect()` during another caller's in-flight `connect()` (`ConnectKind::Initial { op, waiters }`). `connect()` during a reconnect backoff (or attempt) stays the Ok no-op: the client is already reconnecting on its own.
