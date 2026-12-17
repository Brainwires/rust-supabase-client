//! Fake driver for the machine (brief §7): owns the virtual clock, feeds
//! inputs, drains outputs into a log, fires deadlines as the clock
//! advances, checks the machine's invariants after every step and tracks
//! that every operation completes exactly once.
//!
//! Channel snapshot deltas (`SnapshotDelta::Channel*`, `Presence`) are bookkeeping for
//! the driver's sync getters; the `expect_*` assertions skip over them and
//! collect them in [`Harness::channel_snapshots`], so scenarios assert on
//! frames, statuses and completions. `log` itself keeps the raw order.
//!
//! Invariant 2 of the brief (every `phx_join` / `access_token` frame carries
//! the token the precedence rule yields) is checked here on every step, from
//! the machine's token state before the input: the join token is the managed
//! token (`set_auth` > session > API key with a slot), else the channel's own
//! token, else the API key; an `access_token` push carries the managed token
//! (or the token of an `UpdateChannelToken` command).

use std::collections::{BTreeMap, VecDeque};
use std::time::Duration;

use serde_json::{json, Value};

use crate::error::RealtimeError;
use crate::machine::{
    BindingSpec, ChannelId, Command, DispatchEvent, JoinSpec, LostReason, Machine, Now, OpId, OpOk,
    Output, SnapshotDelta,
};
use crate::types::{
    BroadcastConfig, ChannelState, PhoenixMessage, PresenceConfig, RealtimeConfig,
    SubscriptionStatus,
};

/// `Duration::from_secs`, shorter.
pub(super) const fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// `Duration::from_millis`, shorter.
pub(super) const fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// The join timeout the scenarios use unless they say otherwise (the old
/// suites' `subscribe_timeout = 3 s`).
pub(super) const JOIN_TIMEOUT: Duration = secs(3);

/// A `JoinSpec` with everything off and no explicit token.
pub(super) fn spec() -> JoinSpec {
    JoinSpec {
        broadcast: BroadcastConfig::default(),
        presence: PresenceConfig::default(),
        postgres_changes: vec![],
        private: false,
        access_token: None,
        postgres_changes_wait: None,
    }
}

/// The fake driver.
pub(super) struct Harness {
    /// The machine under test.
    pub machine: Machine,
    /// Virtual clock: the `now` passed to the next input.
    pub now: Now,
    /// Outputs drained from the machine and not yet consumed by an
    /// `expect_*` assertion, in order (channel snapshots included until an
    /// assertion skips past them).
    pub log: VecDeque<Output>,
    /// Channel snapshot deltas the assertions skipped, in order.
    pub channel_snapshots: Vec<SnapshotDelta>,
    next_op: u64,
    /// Every operation issued, with the `Debug` text of each completion it
    /// received.
    pub completions: BTreeMap<OpId, Vec<String>>,
    /// The API key, for the token check.
    api_key: String,
    /// Whether the config has an `access_token_provider` (allows `phx_join`
    /// to omit `access_token` when no token is stored, and clearing to push
    /// `api_key`).
    has_token_provider: bool,
    /// Set by `command` for a `Subscribe`: the topic and the spec's token.
    subscribing: Option<(String, Option<String>)>,
    /// Set by `command` for an `UpdateChannelToken`: the channel and token.
    updating_token: Option<(ChannelId, String)>,
}

impl Harness {
    /// A machine with `config`, at `now = 0`.
    pub fn new(config: &RealtimeConfig) -> Self {
        Self {
            machine: Machine::new(config),
            now: Duration::ZERO,
            log: VecDeque::new(),
            channel_snapshots: Vec::new(),
            next_op: 1,
            completions: BTreeMap::new(),
            api_key: config.api_key.clone(),
            has_token_provider: config.access_token_provider.is_some(),
            subscribing: None,
            updating_token: None,
        }
    }

    /// The default test configuration: 25 s heartbeat, the default
    /// reconnect schedule (1 s, 2 s, 5 s, 10 s, then 10 s), no attempt
    /// limit, and `auto_connect` off (the default before 0.6.0, which the
    /// scenarios were written against: a subscribe while Disconnected is
    /// refused). The auto-connect scenarios turn it on explicitly.
    pub fn default_config() -> RealtimeConfig {
        RealtimeConfig::new("http://localhost:54321", "anon-key").with_auto_connect(false)
    }

    /// A machine with [`Self::default_config`].
    pub fn with_defaults() -> Self {
        Self::new(&Self::default_config())
    }

    // ── Stepping ──────────────────────────────────────────────────────────

    /// Feed one input at the current `now`, drain the outputs, check the
    /// token invariant on the frames it produced and the machine's
    /// structural invariants.
    pub fn step(&mut self, input: impl FnOnce(&mut Machine, Now)) {
        let managed_before = self.machine.managed_token().map(str::to_owned);
        let mut tokens_before: BTreeMap<String, Option<String>> = self
            .machine
            .channels()
            .values()
            .map(|sm| (sm.topic.clone(), sm.token.clone()))
            .collect();
        if let Some((topic, token)) = self.subscribing.take() {
            tokens_before.entry(topic).or_insert(token);
        }
        let updating = self.updating_token.take();

        input(&mut self.machine, self.now);
        let fresh = self.drain();
        self.check_token_frames(&fresh, managed_before.as_deref(), &tokens_before, updating);
        if let Err(violation) = self.machine.check_invariants() {
            panic!(
                "invariant violated: {violation}\n  now = {:?}\n  state = {:?}\n  channels = {:#?}\n  log = {:#?}",
                self.now,
                self.machine.conn(),
                self.machine.channels(),
                self.log
            );
        }
    }

    /// Drain the machine into the log; returns the frames it sent.
    fn drain(&mut self) -> Vec<PhoenixMessage> {
        let mut sent = Vec::new();
        while let Some(output) = self.machine.poll_output() {
            match &output {
                Output::Complete { op, result } => {
                    self.completions
                        .entry(*op)
                        .or_default()
                        .push(format!("{result:?}"));
                }
                Output::Send(msg) => sent.push(msg.clone()),
                _ => {}
            }
            self.log.push_back(output);
        }
        sent
    }

    /// Invariant 2: the token on every `phx_join` and `access_token` frame.
    fn check_token_frames(
        &self,
        sent: &[PhoenixMessage],
        managed_before: Option<&str>,
        tokens_before: &BTreeMap<String, Option<String>>,
        updating: Option<(ChannelId, String)>,
    ) {
        for msg in sent {
            match msg.event.as_str() {
                "phx_join" => {
                    let expected = match managed_before
                        .map(str::to_owned)
                        .or_else(|| tokens_before.get(&msg.topic).cloned().flatten())
                    {
                        Some(tok) => Some(tok),
                        None if self.has_token_provider => None,
                        None => Some(self.api_key.clone()),
                    };
                    assert_eq!(
                        msg.payload.get("access_token").and_then(Value::as_str),
                        expected.as_deref(),
                        "join token on {}: managed {managed_before:?}, channel {:?}",
                        msg.topic,
                        tokens_before.get(&msg.topic)
                    );
                    assert_eq!(msg.msg_ref, msg.join_ref, "a join's ref is its join_ref");
                    let sm = self
                        .machine
                        .channel_by_topic(&msg.topic)
                        .unwrap_or_else(|| panic!("join sent for unregistered {}", msg.topic));
                    assert_eq!(
                        sm.join_ref.map(|r| r.to_string()),
                        msg.join_ref,
                        "the channel holds the join_ref it sent"
                    );
                    assert_eq!(
                        sm.token.as_deref(),
                        expected.as_deref(),
                        "the channel stores the token it joined with"
                    );
                }
                "access_token" => {
                    let got = msg.payload.get("access_token").and_then(Value::as_str);
                    let sm = self
                        .machine
                        .channel_by_topic(&msg.topic)
                        .unwrap_or_else(|| {
                            panic!("access_token sent for unregistered {}", msg.topic)
                        });
                    let from_update = updating
                        .as_ref()
                        .filter(|(id, _)| *id == sm.id)
                        .map(|(_, token)| token.as_str());
                    let managed_after = self.machine.managed_token();
                    let provider_cleared_to_key = self.has_token_provider
                        && managed_after.is_none()
                        && got == Some(self.api_key.as_str());
                    assert!(
                        got.is_some()
                            && (got == managed_after
                                || got == from_update
                                || provider_cleared_to_key),
                        "access_token push on {} carries {got:?}; managed {managed_after:?}, update {from_update:?}",
                        msg.topic
                    );
                    assert_eq!(
                        msg.join_ref,
                        sm.join_ref.map(|r| r.to_string()),
                        "access_token push uses the current join_ref"
                    );
                    let expected_stored = if provider_cleared_to_key { None } else { got };
                    assert_eq!(
                        sm.token.as_deref(),
                        expected_stored,
                        "the channel stores the pushed token (or None when provider cleared it)"
                    );
                }
                _ => {}
            }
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
        match &cmd {
            Command::Subscribe { topic, join, .. } => {
                self.subscribing = Some((topic.clone(), join.access_token.clone()));
            }
            Command::UpdateChannelToken { channel, token, .. } => {
                self.updating_token = Some((*channel, token.clone()));
            }
            _ => {}
        }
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

    /// `Subscribe` with every detail given.
    pub fn subscribe_with(
        &mut self,
        topic: &str,
        join: JoinSpec,
        bindings: Vec<BindingSpec>,
        timeout: Duration,
    ) -> OpId {
        let topic = topic.to_string();
        self.command(|op| Command::Subscribe {
            op,
            topic,
            join,
            bindings,
            timeout,
        })
    }

    /// `Subscribe` to `realtime:<name>` with the default spec, no bindings
    /// and [`JOIN_TIMEOUT`].
    pub fn subscribe(&mut self, name: &str) -> OpId {
        self.subscribe_with(&format!("realtime:{name}"), spec(), vec![], JOIN_TIMEOUT)
    }

    /// `Unsubscribe`.
    pub fn unsubscribe(&mut self, channel: ChannelId) -> OpId {
        self.command(|op| Command::Unsubscribe { op, channel })
    }

    /// `SetAuth`.
    pub fn set_auth(&mut self, token: Option<&str>) -> OpId {
        let token = token.map(str::to_owned);
        self.command(|op| Command::SetAuth { op, token })
    }

    /// `UpdateChannelToken`.
    pub fn update_channel_token(&mut self, channel: ChannelId, token: &str) -> OpId {
        let token = token.to_string();
        self.command(|op| Command::UpdateChannelToken { op, channel, token })
    }

    /// `Track`.
    pub fn track(&mut self, channel: ChannelId, payload: Value) -> OpId {
        self.command(|op| Command::Track {
            op,
            channel,
            payload,
        })
    }

    /// `Untrack`.
    pub fn untrack(&mut self, channel: ChannelId) -> OpId {
        self.command(|op| Command::Untrack { op, channel })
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

    /// The server answers the join (or any request) `req` with `status`
    /// and `response`, echoing its topic, ref and join_ref like the old
    /// mock servers did.
    pub fn reply_status(&mut self, req: &PhoenixMessage, status: &str, response: Value) {
        self.frame(PhoenixMessage {
            event: "phx_reply".to_string(),
            topic: req.topic.clone(),
            payload: json!({"status": status, "response": response}),
            msg_ref: req.msg_ref.clone(),
            join_ref: req.join_ref.clone(),
        });
    }

    /// The server answers `req` with `ok` and `response`.
    pub fn reply_ok(&mut self, req: &PhoenixMessage, response: Value) {
        self.reply_status(req, "ok", response);
    }

    /// The server answers `req` with `error` and `response`.
    pub fn reply_error(&mut self, req: &PhoenixMessage, response: Value) {
        self.reply_status(req, "error", response);
    }

    /// The server acknowledges heartbeat `msg_ref`.
    pub fn ack_heartbeat(&mut self, msg_ref: &str) {
        self.server_reply_ok("phoenix", msg_ref, json!({}));
    }

    /// A `phx_error` on `topic` for `join_ref` with `reason`.
    pub fn phx_error(&mut self, topic: &str, join_ref: Option<&str>, reason: &str) {
        self.server_frame(
            "phx_error",
            topic,
            json!({"reason": reason}),
            None,
            join_ref,
        );
    }

    /// A `phx_close` on `topic` for `join_ref`.
    pub fn phx_close(&mut self, topic: &str, join_ref: Option<&str>) {
        self.server_frame("phx_close", topic, json!({}), None, join_ref);
    }

    /// The driver polled the session slot.
    pub fn observe_token(&mut self, token: Option<&str>) {
        let token = token.map(str::to_owned);
        self.step(|m, now| m.observe_session_token(now, token));
    }

    /// Connect and have the socket open; asserts the exact outputs (no
    /// channels registered, so nothing is rejoined).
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

    /// Subscribe to `realtime:<name>` while Open and have the server accept
    /// the join with an empty response; asserts the exact outputs. Returns
    /// the channel and the join frame.
    pub fn join_ok(&mut self, name: &str) -> (ChannelId, PhoenixMessage) {
        let topic = format!("realtime:{name}");
        let op = self.subscribe(name);
        let join = self.expect_join(&topic);
        self.expect_nothing();
        let id = self.channel_id(&topic).expect("registered");
        self.reply_ok(&join, json!({}));
        self.expect_status(id, SubscriptionStatus::Subscribed);
        assert_eq!(self.expect_subscribed(op), id);
        self.expect_nothing();
        assert_eq!(self.channel_state(id), Some(ChannelState::Joined));
        (id, join)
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

    // ── Read-only channel state ───────────────────────────────────────────

    /// The channel currently registered under `topic`.
    pub fn channel_id(&self, topic: &str) -> Option<ChannelId> {
        self.machine.channel_by_topic(topic).map(|sm| sm.id)
    }

    /// The state of a registered channel; `None` once unregistered.
    pub fn channel_state(&self, id: ChannelId) -> Option<ChannelState> {
        self.machine.channel(id).map(|sm| sm.state)
    }

    /// The registered topics, in subscription order.
    pub fn topics(&self) -> Vec<String> {
        self.machine
            .channels()
            .values()
            .map(|sm| sm.topic.clone())
            .collect()
    }

    // ── Assertions on the output log ──────────────────────────────────────

    /// Move leading channel snapshots out of the log.
    fn skip_channel_snapshots(&mut self) {
        while let Some(Output::Snapshot(delta)) = self.log.front() {
            if matches!(delta, SnapshotDelta::Connected(_)) {
                break;
            }
            let Some(Output::Snapshot(delta)) = self.log.pop_front() else {
                unreachable!()
            };
            self.channel_snapshots.push(delta);
        }
    }

    fn pop(&mut self, what: &str) -> Output {
        self.skip_channel_snapshots();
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

    /// The next output is a `phx_join` on `topic`; returns the frame.
    pub fn expect_join(&mut self, topic: &str) -> PhoenixMessage {
        let join = self.expect_sent("phx_join", topic);
        assert!(join.msg_ref.is_some(), "join without a ref: {join:?}");
        assert_eq!(join.msg_ref, join.join_ref, "a join's ref is its join_ref");
        join
    }

    /// The next output is a `phx_leave` on `topic` for `join_ref`.
    pub fn expect_leave(&mut self, topic: &str, join_ref: &str) -> PhoenixMessage {
        let leave = self.expect_sent("phx_leave", topic);
        assert_eq!(leave.join_ref.as_deref(), Some(join_ref), "{leave:?}");
        assert_eq!(leave.payload, json!({}));
        assert!(leave.msg_ref.is_some());
        leave
    }

    /// The next output is an `access_token` push on `topic` for `join_ref`
    /// carrying `token`.
    pub fn expect_access_token(
        &mut self,
        topic: &str,
        join_ref: &str,
        token: &str,
    ) -> PhoenixMessage {
        let push = self.expect_sent("access_token", topic);
        assert_eq!(push.join_ref.as_deref(), Some(join_ref), "{push:?}");
        assert_eq!(push.payload, json!({"access_token": token}));
        assert!(push.msg_ref.is_some());
        push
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

    /// The next output completes `op` with `Subscribed`; returns the channel.
    pub fn expect_subscribed(&mut self, op: OpId) -> ChannelId {
        match self.expect_complete_ok(op) {
            OpOk::Subscribed(id) => id,
            other => panic!("{op:?} completed with {other:?}, expected Subscribed"),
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

    /// The next output is `Status(channel, status)`; returns its error.
    pub fn expect_status(
        &mut self,
        channel: ChannelId,
        status: SubscriptionStatus,
    ) -> Option<RealtimeError> {
        let what = format!("Status({channel:?}, {status:?})");
        match self.pop(&what) {
            Output::Status {
                channel: got,
                status: got_status,
                error,
            } if got == channel && got_status == status => error,
            other => self.unexpected(&what, &other),
        }
    }

    /// The next output is `Status(channel, status)` with an error whose
    /// `Display` is `message`.
    pub fn expect_status_error(
        &mut self,
        channel: ChannelId,
        status: SubscriptionStatus,
        message: &str,
    ) {
        let error = self.expect_status(channel, status);
        assert_eq!(
            error.as_ref().map(ToString::to_string).as_deref(),
            Some(message),
            "{status:?} error on {channel:?}"
        );
    }

    /// The next output is `Snapshot(Connected(connected))`.
    pub fn expect_snapshot_connected(&mut self, connected: bool) {
        let what = format!("Snapshot(Connected({connected}))");
        match self.pop(&what) {
            Output::Snapshot(SnapshotDelta::Connected(got)) if got == connected => {}
            other => self.unexpected(&what, &other),
        }
    }

    /// The next output is a dispatch to binding `binding` of `channel`;
    /// returns its event.
    pub fn expect_dispatch(&mut self, channel: ChannelId, binding: u32) -> DispatchEvent {
        let what = format!("Dispatch({channel:?}, binding {binding})");
        match self.pop(&what) {
            Output::Dispatch {
                channel: got,
                binding: got_binding,
                event,
            } if got == channel && got_binding.0 == binding => event,
            other => self.unexpected(&what, &other),
        }
    }

    /// Take the dispatches at the front of the log (channel and presence
    /// snapshots skipped), as `(channel, binding, event)`.
    pub fn take_dispatches(&mut self) -> Vec<(ChannelId, u32, DispatchEvent)> {
        let mut taken = Vec::new();
        loop {
            self.skip_channel_snapshots();
            if !matches!(self.log.front(), Some(Output::Dispatch { .. })) {
                return taken;
            }
            if let Some(Output::Dispatch {
                channel,
                binding,
                event,
            }) = self.log.pop_front()
            {
                taken.push((channel, binding.0, event));
            }
        }
    }

    /// No output is pending (channel snapshots do not count).
    pub fn expect_nothing(&mut self) {
        self.skip_channel_snapshots();
        if let Some(output) = self.log.front() {
            panic!(
                "expected no output, got {output:?}\n  now = {:?}\n  state = {:?}\n  log = {:#?}",
                self.now,
                self.machine.conn(),
                self.log
            );
        }
    }

    /// Take the channel snapshots collected so far (after moving any that
    /// lead the log).
    pub fn take_channel_snapshots(&mut self) -> Vec<SnapshotDelta> {
        self.skip_channel_snapshots();
        std::mem::take(&mut self.channel_snapshots)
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
