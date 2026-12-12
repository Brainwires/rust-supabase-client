//! Fake driver for the machine (brief §7): owns the virtual clock, feeds
//! inputs, drains outputs into a log, fires deadlines as the clock
//! advances, checks the machine's invariants after every step and tracks
//! that every operation completes exactly once.

use std::collections::{BTreeMap, VecDeque};
use std::time::Duration;

use serde_json::{json, Value};

use crate::error::RealtimeError;
use crate::machine::{Command, LostReason, Machine, Now, OpId, OpOk, Output, SnapshotDelta};
use crate::types::{PhoenixMessage, RealtimeConfig};

/// `Duration::from_secs`, shorter.
pub(super) const fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// `Duration::from_millis`, shorter.
pub(super) const fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// The fake driver.
pub(super) struct Harness {
    /// The machine under test.
    pub machine: Machine,
    /// Virtual clock: the `now` passed to the next input.
    pub now: Now,
    /// Outputs drained from the machine and not yet consumed by an
    /// `expect_*` assertion, in order.
    pub log: VecDeque<Output>,
    next_op: u64,
    /// Every operation issued, with the `Debug` text of each completion it
    /// received.
    pub completions: BTreeMap<OpId, Vec<String>>,
}

impl Harness {
    /// A machine with `config`, at `now = 0`.
    pub fn new(config: &RealtimeConfig) -> Self {
        Self {
            machine: Machine::new(config),
            now: Duration::ZERO,
            log: VecDeque::new(),
            next_op: 1,
            completions: BTreeMap::new(),
        }
    }

    /// The default test configuration: 25 s heartbeat, the default
    /// reconnect schedule (1 s, 2 s, 5 s, 10 s, then 10 s), no attempt limit.
    pub fn default_config() -> RealtimeConfig {
        RealtimeConfig::new("http://localhost:54321", "anon-key")
    }

    /// A machine with [`Self::default_config`].
    pub fn with_defaults() -> Self {
        Self::new(&Self::default_config())
    }

    // ── Stepping ──────────────────────────────────────────────────────────

    /// Feed one input at the current `now`, drain the outputs and check the
    /// invariants.
    pub fn step(&mut self, input: impl FnOnce(&mut Machine, Now)) {
        input(&mut self.machine, self.now);
        self.drain();
        if let Err(violation) = self.machine.check_invariants() {
            panic!(
                "invariant violated: {violation}\n  now = {:?}\n  state = {:?}\n  log = {:#?}",
                self.now,
                self.machine.conn(),
                self.log
            );
        }
    }

    fn drain(&mut self) {
        while let Some(output) = self.machine.poll_output() {
            if let Output::Complete { op, result } = &output {
                self.completions
                    .entry(*op)
                    .or_default()
                    .push(format!("{result:?}"));
            }
            self.log.push_back(output);
        }
    }

    /// Allocate an operation id and start tracking its completions.
    pub fn alloc_op(&mut self) -> OpId {
        let op = OpId(self.next_op);
        self.next_op += 1;
        self.completions.insert(op, Vec::new());
        op
    }

    /// Issue a command built around a fresh operation id.
    pub fn command(&mut self, make: impl FnOnce(OpId) -> Command) -> OpId {
        let op = self.alloc_op();
        let cmd = make(op);
        self.step(|m, now| m.handle_command(now, cmd));
        op
    }

    /// `Connect`.
    pub fn connect(&mut self) -> OpId {
        self.command(|op| Command::Connect { op })
    }

    /// `Disconnect`.
    pub fn disconnect(&mut self) -> OpId {
        self.command(|op| Command::Disconnect { op })
    }

    /// The socket opened.
    pub fn connected(&mut self) {
        self.step(|m, now| m.handle_connected(now));
    }

    /// The open failed with `err`.
    pub fn connect_failed(&mut self, err: RealtimeError) {
        self.step(|m, now| m.handle_connect_failed(now, err));
    }

    /// The open failed with a generic error.
    pub fn connect_refused(&mut self) {
        self.connect_failed(RealtimeError::Internal("connection refused".to_string()));
    }

    /// The driver lost the socket.
    pub fn drop_connection(&mut self, reason: LostReason) {
        self.step(|m, now| m.handle_connection_lost(now, reason));
    }

    /// A decoded frame arrived.
    pub fn frame(&mut self, msg: PhoenixMessage) {
        self.step(|m, now| m.handle_frame(now, msg));
    }

    /// A frame built from its parts.
    pub fn server_frame(
        &mut self,
        event: &str,
        topic: &str,
        payload: Value,
        msg_ref: Option<&str>,
        join_ref: Option<&str>,
    ) {
        self.frame(PhoenixMessage {
            event: event.to_string(),
            topic: topic.to_string(),
            payload,
            msg_ref: msg_ref.map(str::to_owned),
            join_ref: join_ref.map(str::to_owned),
        });
    }

    /// An `ok` `phx_reply` with `response` on `topic` for `msg_ref`.
    pub fn server_reply_ok(&mut self, topic: &str, msg_ref: &str, response: Value) {
        self.server_frame(
            "phx_reply",
            topic,
            json!({"status": "ok", "response": response}),
            Some(msg_ref),
            None,
        );
    }

    /// The server acknowledges heartbeat `msg_ref`.
    pub fn ack_heartbeat(&mut self, msg_ref: &str) {
        self.server_reply_ok("phoenix", msg_ref, json!({}));
    }

    /// The driver polled the session slot.
    pub fn observe_token(&mut self, token: Option<&str>) {
        let token = token.map(str::to_owned);
        self.step(|m, now| m.observe_session_token(now, token));
    }

    /// Connect and have the socket open; asserts the exact outputs.
    pub fn connect_ok(&mut self) -> OpId {
        let op = self.connect();
        self.expect_open_socket();
        self.expect_nothing();
        self.connected();
        self.expect_snapshot_connected(true);
        self.expect_complete_ok(op);
        self.expect_nothing();
        op
    }

    // ── Clock ─────────────────────────────────────────────────────────────

    /// Move the clock forward by `by`, calling `handle_timeout` at every
    /// deadline crossed (each with that deadline as `now`).
    pub fn advance(&mut self, by: Duration) {
        self.advance_to(self.now + by);
    }

    /// Like [`Self::advance`], to an absolute time.
    pub fn advance_to(&mut self, target: Now) {
        assert!(target >= self.now, "clock cannot go back");
        let mut fired = 0;
        while let Some(at) = self.machine.poll_timeout() {
            if at > target {
                break;
            }
            self.now = at.max(self.now);
            self.step(|m, now| m.handle_timeout(now));
            fired += 1;
            assert!(fired < 10_000, "deadline storm: {:?}", self.machine.conn());
        }
        self.now = target;
    }

    /// A late driver: jump the clock by `by` without firing anything on the
    /// way, then call `handle_timeout` once at the new `now`.
    pub fn jump_and_timeout(&mut self, by: Duration) {
        self.now += by;
        self.step(|m, now| m.handle_timeout(now));
    }

    // ── Assertions on the output log ──────────────────────────────────────

    fn pop(&mut self, what: &str) -> Output {
        match self.log.pop_front() {
            Some(output) => output,
            None => panic!(
                "expected {what}, but no output is pending (now = {:?}, state = {:?})",
                self.now,
                self.machine.conn()
            ),
        }
    }

    fn unexpected(&self, what: &str, got: &Output) -> ! {
        panic!(
            "expected {what}, got {got:?}\n  now = {:?}\n  state = {:?}\n  rest of log = {:#?}",
            self.now,
            self.machine.conn(),
            self.log
        )
    }

    /// The next output is `OpenSocket`.
    pub fn expect_open_socket(&mut self) {
        match self.pop("OpenSocket") {
            Output::OpenSocket => {}
            other => self.unexpected("OpenSocket", &other),
        }
    }

    /// The next output is `CloseSocket`.
    pub fn expect_close_socket(&mut self) {
        match self.pop("CloseSocket") {
            Output::CloseSocket => {}
            other => self.unexpected("CloseSocket", &other),
        }
    }

    /// The next output is `Send` of a frame with this event and topic.
    pub fn expect_sent(&mut self, event: &str, topic: &str) -> PhoenixMessage {
        let what = format!("Send({event} on {topic})");
        match self.pop(&what) {
            Output::Send(msg) if msg.event == event && msg.topic == topic => msg,
            other => self.unexpected(&what, &other),
        }
    }

    /// The next output is a heartbeat; returns its ref.
    pub fn expect_heartbeat(&mut self) -> String {
        let hb = self.expect_sent("heartbeat", "phoenix");
        assert_eq!(hb.payload, json!({}));
        assert_eq!(hb.join_ref, None);
        hb.msg_ref.expect("heartbeat without a ref")
    }

    /// The next output completes `op` successfully.
    pub fn expect_complete_ok(&mut self, op: OpId) -> OpOk {
        let what = format!("Complete({op:?}, Ok)");
        match self.pop(&what) {
            Output::Complete {
                op: got,
                result: Ok(ok),
            } if got == op => ok,
            other => self.unexpected(&what, &other),
        }
    }

    /// The next output completes `op` with an error; returns it.
    pub fn expect_complete_err(&mut self, op: OpId) -> RealtimeError {
        let what = format!("Complete({op:?}, Err)");
        match self.pop(&what) {
            Output::Complete {
                op: got,
                result: Err(err),
            } if got == op => err,
            other => self.unexpected(&what, &other),
        }
    }

    /// The next output is `Snapshot(Connected(connected))`.
    pub fn expect_snapshot_connected(&mut self, connected: bool) {
        let what = format!("Snapshot(Connected({connected}))");
        match self.pop(&what) {
            Output::Snapshot(SnapshotDelta::Connected(got)) if got == connected => {}
            other => self.unexpected(&what, &other),
        }
    }

    /// No output is pending.
    pub fn expect_nothing(&mut self) {
        if let Some(output) = self.log.front() {
            panic!(
                "expected no output, got {output:?}\n  now = {:?}\n  state = {:?}\n  log = {:#?}",
                self.now,
                self.machine.conn(),
                self.log
            );
        }
    }

    // ── Operation accounting ──────────────────────────────────────────────

    /// How many times `op` completed.
    pub fn completions_of(&self, op: OpId) -> usize {
        self.completions.get(&op).map_or(0, Vec::len)
    }

    /// Every operation issued so far completed exactly once.
    pub fn assert_all_ops_completed_once(&self) {
        self.assert_ops_completed_once_except(&[]);
    }

    /// Every operation issued so far completed exactly once, except the
    /// listed ones, which must not have completed at all.
    pub fn assert_ops_completed_once_except(&self, still_pending: &[OpId]) {
        for (op, results) in &self.completions {
            let expected = usize::from(!still_pending.contains(op));
            assert_eq!(
                results.len(),
                expected,
                "{op:?} completed {} times: {results:?}",
                results.len()
            );
        }
    }
}
