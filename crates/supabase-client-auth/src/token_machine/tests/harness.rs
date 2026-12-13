//! Fake driver for the token machine: owns the virtual wall clock, feeds
//! inputs, executes the outputs against fake storage / HTTP / token-slot
//! state, fires the auto-refresh deadline as the clock advances, checks the
//! machine's invariants after every step and tracks that every operation
//! completes exactly once.
//!
//! The output-stream invariants of brief §8 are checked here on every step:
//!
//! 1. at most one `Refresh` is in flight (none is emitted before the
//!    previous one's `refresh_done`);
//! 2. a `Refresh` spends the stored chain's current token or the token of a
//!    pending `RefreshWith` (the unknown arm), and never a spent one;
//! 3. no `Refresh` while the stored tokens are unknown (`NotLoaded` /
//!    `Loading`), and none spontaneously re-sends a token that had a
//!    terminal outcome (only a caller supplying it again can);
//! 4. no operation completes twice, nothing completes that was never issued
//!    (the final exactly-once check is `assert_all_ops_completed_once`);
//! 5. an `Emit` that reports a commit follows that commit's `Persist` in the
//!    same step (or, for a grant refresh, the `persisted(Ok)` input that
//!    completed it), and reports exactly what it wrote: the session (the
//!    grant record) of the event equals the value of the most recent
//!    `Persist` before it in the step (sessions and grants have one storage
//!    key each), a `SignedOut` / `GrantRevoked` follows a `Persist(None)` as
//!    the most recent one, and a `SignedOut` follows `RemoveCodeVerifier`;
//!    `SyncTokenSink` and `RemoveCodeVerifier` are session-only. The
//!    documented exceptions are spelled out in [`Harness::check_outputs`].
//!
//! `TokenMachine::check_invariants` covers the rest (lock / queue
//! consistency, spent history bounds, grant-only state, init waiters, the
//! auto-refresh deadline).

// Some helpers (`store_spending`, `persist_all_ok`, `clear_log`, ...) are
// for scenarios the grant phases add.
#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Duration;

use serde_json::json;

use crate::error::{AuthError, AuthErrorCode};
use crate::token_machine::{
    classify_refresh_error, AttemptId, AuthChangeEvent, AutoRefreshConfig, Change, ClearReason,
    Command, GrantPayload, Init, MachineConfig, Now, OpId, OpOk, Output, PersistId, RefreshError,
    RevokedReason, Session, TokenKind, TokenMachine, TokenSet, User,
};

/// `Duration::from_secs`, shorter.
pub(super) const fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// `Duration::from_millis`, shorter.
pub(super) const fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// The wall clock the scenarios start at (a plausible 2023 timestamp, so
/// `expires_at` values read like real ones).
pub(super) const EPOCH: Now = secs(1_700_000_000);

/// An `expires_at` far in the future (the old tests' `9999999999`).
pub(super) const FAR_FUTURE: i64 = 9_999_999_999;

/// The old tests' `fast_refresh()`: 20 ms ticks, 60 s margin, back off
/// after 3 failures.
pub(super) fn fast_refresh() -> AutoRefreshConfig {
    AutoRefreshConfig {
        check_interval: ms(20),
        refresh_margin: secs(60),
        max_retries: 3,
    }
}

/// `AutoRefreshConfig` from its parts.
pub(super) fn auto_config(
    interval: Duration,
    margin: Duration,
    max_retries: u32,
) -> AutoRefreshConfig {
    AutoRefreshConfig {
        check_interval: interval,
        refresh_margin: margin,
        max_retries,
    }
}

/// The old tests' `poc_session`: `expires_in` 3600, user `u1`.
pub(super) fn session(access: &str, refresh: &str, expires_at: Option<i64>) -> TokenSet {
    let mut v = json!({
        "access_token": access, "refresh_token": refresh, "expires_in": 3600,
        "token_type": "bearer", "user": {"id": "u1"}
    });
    if let Some(e) = expires_at {
        v["expires_at"] = json!(e);
    }
    let session: Session = serde_json::from_value(v).unwrap();
    TokenSet::from_session(session)
}

/// A grant's tokens (`expires_in` 3600, scope `openid`).
pub(super) fn grant(access: &str, refresh: &str, expires_at: Option<i64>) -> TokenSet {
    TokenSet::grant(
        access,
        refresh,
        3600,
        expires_at,
        GrantPayload {
            token_type: "bearer".to_string(),
            scope: Some("openid".to_string()),
            id_token: None,
        },
    )
}

/// A `User` with `id` and `email`.
pub(super) fn user(id: &str, email: Option<&str>) -> User {
    let mut v = json!({"id": id});
    if let Some(email) = email {
        v["email"] = json!(email);
    }
    serde_json::from_value(v).unwrap()
}

/// An `Api` error.
pub(super) fn api_error(status: u16, code: Option<&str>, message: &str) -> AuthError {
    AuthError::api(status, message, code.map(AuthErrorCode::from))
}

/// GoTrue's `refresh_token_not_found` rejection (terminal).
pub(super) fn invalid_refresh_token() -> AuthError {
    api_error(
        400,
        Some("refresh_token_not_found"),
        "Invalid Refresh Token: Refresh Token Not Found",
    )
}

/// A 503 (transient).
pub(super) fn transient_503() -> AuthError {
    AuthError::api(503, "HTTP 503", None)
}

/// The access token of a completion's tokens, for assertions.
pub(super) fn access_of(set: &TokenSet) -> &str {
    &set.access_token
}

/// The fake driver.
pub(super) struct Harness {
    /// The machine under test.
    pub m: TokenMachine,
    /// Virtual wall clock: the `now` passed to the next input.
    pub now: Now,
    /// Outputs drained from the machine and not yet consumed by an
    /// `expect_*` assertion, in order.
    pub log: VecDeque<Output>,
    next_op: u64,
    /// Every operation issued, with the `Debug` text of each completion it
    /// received.
    pub completions: BTreeMap<OpId, Vec<String>>,
    /// The `Refresh` not yet answered: its attempt and token.
    pub in_flight: Option<(AttemptId, String)>,
    /// Every refresh token sent, in order (the old `refresh_tokens_sent`).
    pub refreshes: Vec<String>,
    /// A `LoadStored` is out.
    pub load_pending: bool,
    /// The fake store's value under the session key.
    pub storage: Option<String>,
    /// Whether a PKCE verifier is in the fake store.
    pub verifier: bool,
    /// `RemoveCodeVerifier` outputs seen.
    pub verifier_removals: usize,
    /// `Persist` outputs not yet answered with `persisted`, in order.
    pub pending_persists: VecDeque<(PersistId, Option<String>)>,
    /// The last `SyncTokenSink`, if any.
    pub sink: Option<Option<String>>,
    /// Every `Emit`, as `Debug` text, in order.
    pub events: Vec<String>,
    /// Tokens with a terminal outcome that no caller supplied again since.
    terminal: BTreeSet<String>,
    /// `RefreshWith` operations not yet completed and their tokens.
    pending_with: BTreeMap<OpId, String>,
    /// The input of this step was a `persisted(Ok)` of this `Persist` (a
    /// grant's `GrantRefreshed` may then follow without a `Persist` in the
    /// step: it reports that one).
    persisted_ok_input: Option<PersistId>,
    /// The value of every `Persist` ever emitted, by id.
    persist_values: BTreeMap<PersistId, Option<String>>,
    /// The most recent `Persist` emitted, in any step.
    last_persist: Option<PersistId>,
    /// Storage loads that failed so far (each let one caller run
    /// uninitialized, as `ensure_initialized` does after logging).
    pub load_failures: usize,
    kind: TokenKind,
}

impl Harness {
    /// A machine with `config`, at [`EPOCH`].
    pub fn new(config: &MachineConfig) -> Self {
        Self {
            m: TokenMachine::new(config),
            now: EPOCH,
            log: VecDeque::new(),
            next_op: 1,
            completions: BTreeMap::new(),
            in_flight: None,
            refreshes: Vec::new(),
            load_pending: false,
            storage: None,
            verifier: false,
            verifier_removals: 0,
            pending_persists: VecDeque::new(),
            sink: None,
            events: Vec::new(),
            terminal: BTreeSet::new(),
            pending_with: BTreeMap::new(),
            persisted_ok_input: None,
            persist_values: BTreeMap::new(),
            last_persist: None,
            load_failures: 0,
            kind: config.kind,
        }
    }

    /// A session machine (`DEFAULT_REFRESH_MARGIN`).
    pub fn sessions() -> Self {
        Self::new(&MachineConfig::user_session())
    }

    /// A session machine in cross-tab mode (the commit guard is on).
    pub fn cross_tab_sessions() -> Self {
        Self::new(&MachineConfig::user_session().cross_tab(true))
    }

    /// A grant machine with a 60 s margin.
    pub fn grants() -> Self {
        Self::new(&MachineConfig::oauth_grant(secs(60)))
    }

    /// `now` in whole seconds.
    pub fn now_secs(&self) -> i64 {
        i64::try_from(self.now.as_secs()).unwrap()
    }

    // ── Stepping ──────────────────────────────────────────────────────────

    /// Feed one input at the current `now`, drain the outputs into the log
    /// (executing them against the fake driver state) and check every
    /// invariant.
    pub fn step(&mut self, input: impl FnOnce(&mut TokenMachine, Now)) {
        let init_before = self.m.init().name();
        input(&mut self.m, self.now);
        let fresh = self.drain();
        self.check_outputs(fresh, init_before);
        if let Err(violation) = self.m.check_invariants() {
            panic!(
                "invariant violated: {violation}\n  now = {:?}\n  machine = {:#?}\n  log = {:#?}",
                self.now, self.m, self.log
            );
        }
        assert_eq!(
            self.m.load_outstanding(),
            self.load_pending,
            "a LoadStored is out iff the machine says so"
        );
        if self.m.init().is_loading() {
            assert!(self.load_pending, "Loading with no LoadStored out");
        }
    }

    /// Drain the machine into the log, executing each output; returns how
    /// many outputs this step produced.
    fn drain(&mut self) -> usize {
        let mut fresh = 0;
        while let Some(output) = self.m.poll_output() {
            match &output {
                Output::Refresh {
                    attempt,
                    refresh_token,
                } => {
                    assert!(
                        self.in_flight.is_none(),
                        "invariant 1: Refresh({refresh_token}) while {:?} is in flight",
                        self.in_flight
                    );
                    self.in_flight = Some((*attempt, refresh_token.clone()));
                    self.refreshes.push(refresh_token.clone());
                }
                Output::LoadStored => {
                    assert!(!self.load_pending, "two LoadStored outstanding");
                    self.load_pending = true;
                }
                Output::Persist { id, value } => {
                    self.storage = value.clone();
                    self.pending_persists.push_back((*id, value.clone()));
                    self.persist_values.insert(*id, value.clone());
                }
                Output::RemoveCodeVerifier => {
                    assert_eq!(self.kind, TokenKind::UserSession, "verifier on a grant");
                    self.verifier = false;
                    self.verifier_removals += 1;
                }
                Output::SyncTokenSink(token) => {
                    assert_eq!(self.kind, TokenKind::UserSession, "token sink on a grant");
                    self.sink = Some(token.clone());
                }
                Output::Emit(change) => self.events.push(canon_change(change)),
                Output::Complete { op, result } => {
                    let results = self
                        .completions
                        .get_mut(op)
                        .unwrap_or_else(|| panic!("invariant 4: {op:?} was never issued"));
                    assert!(
                        results.is_empty(),
                        "invariant 4: {op:?} completed twice: {results:?} then {result:?}"
                    );
                    results.push(format!("{result:?}"));
                    self.pending_with.remove(op);
                }
            }
            fresh += 1;
            self.log.push_back(output);
        }
        fresh
    }

    /// Invariants 2, 3 and 5 on this step's last `fresh` outputs.
    fn check_outputs(&mut self, fresh: usize, init_before: &str) {
        // The most recent `Persist` of this step, before the output at
        // hand: `None` while there was none, `Some(value)` after one.
        let mut last_persist: Option<Option<String>> = None;
        let mut verifier_removed = false;
        // A grant refresh's `persisted(Ok)` reports the `Persist` it
        // answered, which must still be the last write of the key.
        let answered = self.persisted_ok_input.take();
        let allowed_unknown: BTreeSet<&String> = self.pending_with.values().collect();
        let start = self.log.len() - fresh;
        for output in self.log.iter().skip(start) {
            match output {
                Output::Refresh { refresh_token, .. } => {
                    // Before the storage load completes nothing is sent,
                    // except: the auto-refresh loop never waited for the
                    // load (it read the in-memory session), so tokens
                    // stored meanwhile may be refreshed; and a caller whose
                    // load failed runs uninitialized (`ensure_initialized`
                    // logs and goes on), so its `refresh_session` token may
                    // be sent while another caller's retry is out.
                    let uninitialized = matches!(self.m.init(), Init::NotLoaded | Init::Loading(_));
                    assert!(
                        !uninitialized
                            || self.m.tokens().is_some()
                            || (self.load_failures > 0 && allowed_unknown.contains(refresh_token)),
                        "invariant 3: Refresh while {} with no tokens (was {init_before})",
                        self.m.init().name()
                    );
                    // A token with a terminal outcome is only ever sent again
                    // when a caller supplied it (a `refresh_session` issued
                    // before or after that outcome).
                    assert!(
                        !self.terminal.contains(refresh_token)
                            || allowed_unknown.contains(refresh_token),
                        "invariant 3: Refresh re-sends {refresh_token}, which had a terminal outcome"
                    );
                    assert!(
                        !self.m.is_spent(refresh_token),
                        "invariant 2: Refresh spends {refresh_token}, which is spent"
                    );
                    let stored = self.m.tokens().map(|s| s.refresh_token.as_str());
                    assert!(
                        stored == Some(refresh_token.as_str())
                            || allowed_unknown.contains(refresh_token),
                        "invariant 2: Refresh({refresh_token}) is neither the stored token {stored:?} nor a pending refresh_session token {allowed_unknown:?}"
                    );
                }
                Output::Persist { id, value } => {
                    last_persist = Some(value.clone());
                    self.last_persist = Some(*id);
                }
                Output::RemoveCodeVerifier => verifier_removed = true,
                Output::Emit(change) => match change {
                    Change::Session(c) => match c.event {
                        AuthChangeEvent::SignedOut => {
                            assert_eq!(
                                last_persist,
                                Some(None),
                                "invariant 5: SignedOut, but the last Persist of the step is not Persist(None)"
                            );
                            assert!(
                                verifier_removed,
                                "invariant 5: SignedOut without RemoveCodeVerifier"
                            );
                        }
                        // Exception: a `ReplaceUser` for an access token no
                        // longer held commits nothing (store.rs
                        // `cmd_replace_user`) and reports "no session";
                        // there is nothing it could follow.
                        AuthChangeEvent::UserUpdated if c.session.is_none() => {}
                        AuthChangeEvent::InitialSession => {
                            panic!("the machine never emits InitialSession")
                        }
                        _ => {
                            let Some(written) = &last_persist else {
                                panic!(
                                    "invariant 5: {} emitted without a Persist in the same step",
                                    c.event
                                );
                            };
                            let reported = c
                                .session
                                .as_ref()
                                .map(|s| serde_json::to_value(s).expect("a session serializes"));
                            assert_eq!(
                                reported,
                                stored_value(written.as_deref()),
                                "invariant 5: {} reports another session than the last Persist of the step wrote",
                                c.event
                            );
                        }
                    },
                    // Exception: mirrors state another client wrote (another
                    // tab's broadcast, or storage read back on reload /
                    // visibility, sync.rs `adopt`): storage already holds
                    // it, so nothing is persisted for it here, by design
                    // (auth plan, cross-tab: "adopt another tab's state, no
                    // persist").
                    Change::Adopted(_) => {}
                    Change::GrantRefreshed(set) => {
                        // Exception: a grant refresh persists its result
                        // before committing it (refresh.rs
                        // `Stage::Persisting`) and reports it on the
                        // `persisted(Ok)` input, a later step: it then
                        // follows that `Persist`, the last write of the key.
                        let written = match (&last_persist, answered) {
                            (Some(written), _) => written,
                            (None, Some(id)) => {
                                let last = self.last_persist.expect("answered a Persist");
                                assert_eq!(
                                    &self.persist_values[&last],
                                    &self.persist_values[&id],
                                    "invariant 5: GrantRefreshed on persisted(Ok) of {:?}, but {:?} overwrote it since",
                                    id,
                                    last
                                );
                                &self.persist_values[&id]
                            }
                            (None, None) => panic!(
                                "invariant 5: GrantRefreshed without a Persist (or a persisted(Ok) input)"
                            ),
                        };
                        let reported: serde_json::Value = serde_json::from_str(
                            &set.stored_json().expect("a grant record serializes"),
                        )
                        .expect("stored_json is JSON");
                        assert_eq!(
                            Some(reported),
                            stored_value(written.as_deref()),
                            "invariant 5: GrantRefreshed reports another grant than the Persist it follows wrote"
                        );
                    }
                    Change::GrantRevoked(_) => {
                        assert_eq!(
                            last_persist,
                            Some(None),
                            "invariant 5: GrantRevoked, but the last Persist of the step is not Persist(None)"
                        )
                    }
                },
                _ => {}
            }
        }
    }

    /// Bookkeeping for a `RefreshWith` fed outside [`Self::command`]: the
    /// caller supplies `token`, so its earlier terminal outcome no longer
    /// forbids sending it, and it is an allowed unknown-arm token.
    pub fn note_refresh_with(&mut self, op: OpId, token: &str) {
        self.terminal.remove(token);
        self.pending_with.insert(op, token.to_string());
    }

    /// Bookkeeping for a `Store` fed outside [`Self::command`].
    pub fn note_store(&mut self, set: &TokenSet) {
        self.terminal.remove(&set.refresh_token);
    }

    /// Bookkeeping for a terminal `refresh_done` fed outside
    /// [`Self::refresh_done`].
    pub fn note_terminal(&mut self, token: &str) {
        self.terminal.insert(token.to_string());
    }

    /// Bookkeeping for a `persisted` fed outside [`Self::persisted`].
    pub fn note_persisted(&mut self, id: PersistId, ok: bool) {
        self.persisted_ok_input = ok.then_some(id);
    }

    /// Bookkeeping for a `storage_loaded` fed outside [`Self::loaded`]: a
    /// failed load lets the caller it failed for run uninitialized.
    pub fn note_load_result(&mut self, ok: bool) {
        if !ok {
            self.load_failures += 1;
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
            Command::RefreshWith { token, .. } => {
                // The caller supplies the token: a terminal outcome it had
                // before no longer forbids sending it.
                self.terminal.remove(token);
                self.pending_with.insert(op, token.clone());
            }
            Command::Store { set, .. } => {
                self.terminal.remove(&set.refresh_token);
            }
            _ => {}
        }
        self.step(|m, now| m.handle_command(now, cmd));
        op
    }

    /// `Store` with `event` and no spent token.
    pub fn store(&mut self, set: TokenSet, event: AuthChangeEvent) -> OpId {
        self.command(|op| Command::Store {
            op,
            set,
            event,
            spent: None,
        })
    }

    /// `Store` with `SignedIn` (the old `set_session_unchecked`).
    pub fn sign_in(&mut self, set: TokenSet) -> OpId {
        self.store(set, AuthChangeEvent::SignedIn)
    }

    /// `Store` with a spent token.
    pub fn store_spending(&mut self, set: TokenSet, event: AuthChangeEvent, spent: &str) -> OpId {
        let spent = Some(spent.to_string());
        self.command(|op| Command::Store {
            op,
            set,
            event,
            spent,
        })
    }

    /// `ReplaceUser`.
    pub fn replace_user(&mut self, access_token: &str, user: User) -> OpId {
        let access_token = access_token.to_string();
        self.command(|op| Command::ReplaceUser {
            op,
            access_token,
            user: Box::new(user),
        })
    }

    /// `GetSession`.
    pub fn get_session(&mut self) -> OpId {
        self.command(|op| Command::GetSession { op })
    }

    /// `Stored`.
    pub fn stored(&mut self) -> OpId {
        self.command(|op| Command::Stored { op })
    }

    /// `InitialSession`.
    pub fn initial_session(&mut self) -> OpId {
        self.command(|op| Command::InitialSession { op })
    }

    /// `RefreshCurrent`.
    pub fn refresh_current(&mut self) -> OpId {
        self.command(|op| Command::RefreshCurrent { op })
    }

    /// `RefreshWith`.
    pub fn refresh_with(&mut self, token: &str) -> OpId {
        let token = token.to_string();
        self.command(|op| Command::RefreshWith { op, token })
    }

    /// `Clear { Explicit }` (`clear_session()`).
    pub fn clear(&mut self) -> OpId {
        self.command(|op| Command::Clear {
            op,
            reason: ClearReason::Explicit,
        })
    }

    /// `Clear { SignedOut }` (a successful `sign_out(access_token)`).
    pub fn sign_out(&mut self, access_token: &str) -> OpId {
        let access_token = access_token.to_string();
        self.command(|op| Command::Clear {
            op,
            reason: ClearReason::SignedOut { access_token },
        })
    }

    /// `Initialize`.
    pub fn initialize(&mut self) -> OpId {
        self.command(|op| Command::Initialize { op })
    }

    /// `Reload`.
    pub fn reload(&mut self) -> OpId {
        self.command(|op| Command::Reload { op })
    }

    /// Another tab reported `event` with `session`
    /// (`TokenMachine::external_change`).
    pub fn external(&mut self, event: AuthChangeEvent, session: Option<TokenSet>) {
        if let Some(set) = &session {
            self.terminal.remove(&set.refresh_token);
        }
        self.step(|m, now| m.external_change(now, event, session));
    }

    /// The tab became visible or hidden (`TokenMachine::visibility`).
    pub fn visibility(&mut self, visible: bool) {
        self.step(|m, now| m.visibility(now, visible));
    }

    /// Another tab wrote `set` to storage (or cleared it) behind this
    /// machine's back.
    pub fn storage_written_elsewhere(&mut self, set: Option<&TokenSet>) {
        self.storage = set.map(|set| set.stored_json().unwrap());
    }

    /// `StartAutoRefresh`.
    pub fn start_auto(&mut self, config: AutoRefreshConfig) -> OpId {
        self.command(|op| Command::StartAutoRefresh { op, config })
    }

    /// `StopAutoRefresh`.
    pub fn stop_auto(&mut self) -> OpId {
        self.command(|op| Command::StopAutoRefresh { op })
    }

    /// `Invalidate`.
    pub fn invalidate(&mut self) -> OpId {
        self.command(|op| Command::Invalidate { op })
    }

    /// `AccessToken`.
    pub fn access_token(&mut self) -> OpId {
        self.command(|op| Command::AccessToken { op })
    }

    // ── Driver results ────────────────────────────────────────────────────

    /// The in-flight refresh's attempt and token.
    pub fn in_flight(&self) -> (AttemptId, String) {
        self.in_flight
            .clone()
            .unwrap_or_else(|| panic!("no refresh in flight (log = {:#?})", self.log))
    }

    /// Answer the in-flight refresh with `result` (already classified).
    pub fn refresh_done(&mut self, result: Result<TokenSet, RefreshError>) {
        let (attempt, token) = self.in_flight();
        self.in_flight = None;
        if matches!(result, Err(RefreshError::Terminal(_))) {
            self.terminal.insert(token);
        }
        self.step(|m, now| m.refresh_done(now, attempt, result));
    }

    /// A refresh result for `attempt`, whatever is in flight (a stale or
    /// duplicate result).
    pub fn refresh_done_raw(&mut self, attempt: AttemptId, result: Result<TokenSet, RefreshError>) {
        self.step(|m, now| m.refresh_done(now, attempt, result));
    }

    /// The in-flight refresh succeeded with `set`.
    pub fn refresh_ok(&mut self, set: TokenSet) {
        self.refresh_done(Ok(set));
    }

    /// The in-flight refresh failed with `err`, classified like the driver
    /// does.
    pub fn refresh_err(&mut self, err: AuthError) {
        let classified = classify_refresh_error(self.kind, err);
        self.refresh_done(Err(classified));
    }

    /// The in-flight refresh failed with GoTrue's invalid-refresh-token
    /// rejection.
    pub fn refresh_invalid(&mut self) {
        self.refresh_err(invalid_refresh_token());
    }

    /// The in-flight refresh failed with a 503.
    pub fn refresh_transient(&mut self) {
        self.refresh_err(transient_503());
    }

    /// The outstanding `LoadStored` returned `result`.
    pub fn loaded(&mut self, result: Result<Option<String>, AuthError>) {
        assert!(self.load_pending, "no LoadStored outstanding");
        self.load_pending = false;
        self.note_load_result(result.is_ok());
        self.step(|m, now| m.storage_loaded(now, result));
    }

    /// The outstanding `LoadStored` returned the fake store's value.
    pub fn loaded_from_storage(&mut self) {
        let value = self.storage.clone();
        self.loaded(Ok(value));
    }

    /// A storage result with no load outstanding.
    pub fn loaded_raw(&mut self, result: Result<Option<String>, AuthError>) {
        self.step(|m, now| m.storage_loaded(now, result));
    }

    /// The `Persist` the machine waits for (a grant's refresh result), or
    /// else the oldest unanswered one, completed with `result`.
    pub fn persisted(&mut self, result: Result<(), AuthError>) {
        let awaited = self.m.flight().and_then(|f| f.persist());
        let position = awaited
            .and_then(|id| self.pending_persists.iter().position(|(p, _)| *p == id))
            .unwrap_or(0);
        let (id, _) = self
            .pending_persists
            .remove(position)
            .unwrap_or_else(|| panic!("no Persist outstanding (log = {:#?})", self.log));
        self.persisted_ok_input = result.is_ok().then_some(id);
        self.step(|m, now| m.persisted(now, id, result));
    }

    /// A persist result for `id`, whatever is outstanding.
    pub fn persisted_raw(&mut self, id: PersistId, result: Result<(), AuthError>) {
        self.persisted_ok_input = result.is_ok().then_some(id);
        self.step(|m, now| m.persisted(now, id, result));
    }

    /// Answer every unanswered `Persist` with `Ok`.
    pub fn persist_all_ok(&mut self) {
        while !self.pending_persists.is_empty() {
            self.persisted(Ok(()));
        }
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
        while let Some(at) = self.m.poll_timeout() {
            if at > target {
                break;
            }
            self.now = at.max(self.now);
            self.step(|m, now| m.handle_timeout(now));
            fired += 1;
            assert!(fired < 10_000, "deadline storm: {:?}", self.m.auto());
        }
        self.now = target;
    }

    /// A late driver: jump the clock by `by` without firing anything on the
    /// way, then call `handle_timeout` once at the new `now`.
    pub fn jump_and_timeout(&mut self, by: Duration) {
        self.now += by;
        self.step(|m, now| m.handle_timeout(now));
    }

    /// Fire the next deadline (asserting one is armed) at its time.
    pub fn tick(&mut self) {
        let at = self.m.poll_timeout().expect("a deadline is armed");
        self.advance_to(at.max(self.now));
    }

    // ── Read-only state ───────────────────────────────────────────────────

    /// The stored access token.
    pub fn stored_access(&self) -> Option<String> {
        self.m.tokens().map(|s| s.access_token.clone())
    }

    /// The stored refresh token.
    pub fn stored_refresh(&self) -> Option<String> {
        self.m.tokens().map(|s| s.refresh_token.clone())
    }

    // ── Assertions on the output log ──────────────────────────────────────

    fn pop(&mut self, what: &str) -> Output {
        match self.log.pop_front() {
            Some(output) => output,
            None => panic!(
                "expected {what}, but no output is pending (now = {:?}, machine = {:#?})",
                self.now, self.m
            ),
        }
    }

    fn unexpected(&self, what: &str, got: &Output) -> ! {
        panic!(
            "expected {what}, got {got:?}\n  now = {:?}\n  machine = {:#?}\n  rest of log = {:#?}",
            self.now, self.m, self.log
        )
    }

    /// The next output is `Refresh`; returns its attempt and token.
    pub fn expect_refresh(&mut self, token: &str) -> AttemptId {
        let what = format!("Refresh({token})");
        match self.pop(&what) {
            Output::Refresh {
                attempt,
                refresh_token,
            } if refresh_token == token => attempt,
            other => self.unexpected(&what, &other),
        }
    }

    /// The next output is `LoadStored`.
    pub fn expect_load(&mut self) {
        match self.pop("LoadStored") {
            Output::LoadStored => {}
            other => self.unexpected("LoadStored", &other),
        }
    }

    /// The next output is `Persist`; returns its value.
    pub fn expect_persist(&mut self) -> Option<String> {
        match self.pop("Persist") {
            Output::Persist { value, .. } => value,
            other => self.unexpected("Persist", &other),
        }
    }

    /// The next output is `Persist(Some(json))` whose `access_token` is
    /// `access`; returns the JSON.
    pub fn expect_persist_some(&mut self, access: &str) -> String {
        let json = self
            .expect_persist()
            .unwrap_or_else(|| panic!("Persist(None), expected the tokens of {access}"));
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["access_token"], access, "{json}");
        json
    }

    /// The next output is `Persist(None)`.
    pub fn expect_persist_none(&mut self) {
        if let Some(json) = self.expect_persist() {
            panic!("expected Persist(None), got Persist(Some({json}))");
        }
    }

    /// The next output is `RemoveCodeVerifier`.
    pub fn expect_remove_verifier(&mut self) {
        match self.pop("RemoveCodeVerifier") {
            Output::RemoveCodeVerifier => {}
            other => self.unexpected("RemoveCodeVerifier", &other),
        }
    }

    /// The next output is `SyncTokenSink(token)`.
    pub fn expect_sync(&mut self, token: Option<&str>) {
        let what = format!("SyncTokenSink({token:?})");
        match self.pop(&what) {
            Output::SyncTokenSink(got) if got.as_deref() == token => {}
            other => self.unexpected(&what, &other),
        }
    }

    /// The next output is `Emit(Session(event))`; returns its session.
    pub fn expect_event(&mut self, event: AuthChangeEvent) -> Option<Session> {
        let what = format!("Emit({event})");
        match self.pop(&what) {
            Output::Emit(Change::Session(change)) if change.event == event => change.session,
            other => self.unexpected(&what, &other),
        }
    }

    /// The next output is `Emit(Session(event))` with a session whose access
    /// token is `access`.
    pub fn expect_event_with(&mut self, event: AuthChangeEvent, access: &str) -> Session {
        let session = self
            .expect_event(event.clone())
            .unwrap_or_else(|| panic!("{event} without a session"));
        assert_eq!(session.access_token, access, "{event}");
        session
    }

    /// The next output is `Emit(Adopted(event))`; returns its session.
    pub fn expect_adopted(&mut self, event: AuthChangeEvent) -> Option<Session> {
        let what = format!("Emit(Adopted({event}))");
        match self.pop(&what) {
            Output::Emit(Change::Adopted(change)) if change.event == event => change.session,
            other => self.unexpected(&what, &other),
        }
    }

    /// The next output is `Emit(Adopted(event))` with a session whose
    /// access token is `access`.
    pub fn expect_adopted_with(&mut self, event: AuthChangeEvent, access: &str) -> Session {
        let session = self
            .expect_adopted(event.clone())
            .unwrap_or_else(|| panic!("Adopted({event}) without a session"));
        assert_eq!(session.access_token, access, "Adopted({event})");
        session
    }

    /// The next output is `Emit(GrantRefreshed)`; returns the set.
    pub fn expect_grant_refreshed(&mut self, access: &str) -> TokenSet {
        match self.pop("Emit(GrantRefreshed)") {
            Output::Emit(Change::GrantRefreshed(set)) if set.access_token == access => *set,
            other => self.unexpected(&format!("Emit(GrantRefreshed({access}))"), &other),
        }
    }

    /// The next output is `Emit(GrantRevoked)`; returns the reason.
    pub fn expect_grant_revoked(&mut self) -> RevokedReason {
        match self.pop("Emit(GrantRevoked)") {
            Output::Emit(Change::GrantRevoked(reason)) => reason,
            other => self.unexpected("Emit(GrantRevoked)", &other),
        }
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

    /// The next output completes `op` with `Tokens`; returns them.
    pub fn expect_tokens(&mut self, op: OpId) -> TokenSet {
        match self.expect_complete_ok(op) {
            OpOk::Tokens(set) => set,
            other => panic!("{op:?} completed with {other:?}, expected Tokens"),
        }
    }

    /// The next output completes `op` with `Current`; returns it.
    pub fn expect_current(&mut self, op: OpId) -> Option<TokenSet> {
        match self.expect_complete_ok(op) {
            OpOk::Current(set) => set,
            other => panic!("{op:?} completed with {other:?}, expected Current"),
        }
    }

    /// The next output completes `op` with `Current(Some)` of `access`.
    pub fn expect_current_access(&mut self, op: OpId, access: &str) -> TokenSet {
        let set = self
            .expect_current(op)
            .unwrap_or_else(|| panic!("{op:?} completed with Current(None), expected {access}"));
        assert_eq!(set.access_token, access, "{op:?}");
        set
    }

    /// The next output completes `op` with `AccessToken`; returns it.
    pub fn expect_access_token(&mut self, op: OpId) -> String {
        match self.expect_complete_ok(op) {
            OpOk::AccessToken(token) => token,
            other => panic!("{op:?} completed with {other:?}, expected AccessToken"),
        }
    }

    /// The next output completes `op` with `Cleared`; returns it.
    pub fn expect_cleared(&mut self, op: OpId) -> bool {
        match self.expect_complete_ok(op) {
            OpOk::Cleared(cleared) => cleared,
            other => panic!("{op:?} completed with {other:?}, expected Cleared"),
        }
    }

    /// The next output completes `op` with `Unit`.
    pub fn expect_unit(&mut self, op: OpId) {
        match self.expect_complete_ok(op) {
            OpOk::Unit => {}
            other => panic!("{op:?} completed with {other:?}, expected Unit"),
        }
    }

    /// The next output completes `op` with an error; returns it.
    pub fn expect_complete_err(&mut self, op: OpId) -> AuthError {
        let what = format!("Complete({op:?}, Err)");
        match self.pop(&what) {
            Output::Complete {
                op: got,
                result: Err(err),
            } if got == op => err,
            other => self.unexpected(&what, &other),
        }
    }

    /// No output is pending.
    pub fn expect_nothing(&mut self) {
        if let Some(output) = self.log.front() {
            panic!(
                "expected no output, got {output:?}\n  now = {:?}\n  machine = {:#?}\n  log = {:#?}",
                self.now, self.m, self.log
            );
        }
    }

    /// Drop whatever is in the log.
    pub fn clear_log(&mut self) {
        self.log.clear();
    }

    // ── Composite expectations ────────────────────────────────────────────

    /// The commit of a session `Store` / refresh: `SyncTokenSink(access)`,
    /// `Persist(Some)`, `Emit(event)` with that session.
    pub fn expect_commit(&mut self, event: AuthChangeEvent, access: &str) -> Session {
        self.expect_sync(Some(access));
        self.expect_persist_some(access);
        self.expect_event_with(event, access)
    }

    /// The sign-out sequence: `SyncTokenSink(None)`, `Persist(None)`,
    /// `RemoveCodeVerifier`, `Emit(SignedOut)`.
    pub fn expect_signed_out(&mut self) {
        self.expect_sync(None);
        self.expect_persist_none();
        self.expect_remove_verifier();
        let session = self.expect_event(AuthChangeEvent::SignedOut);
        assert!(session.is_none(), "SignedOut with a session");
    }

    /// `Store` with `SignedIn` and assert the exact outputs; returns the
    /// stored (filled-in) set.
    pub fn sign_in_ok(&mut self, set: TokenSet) -> TokenSet {
        let access = set.access_token.clone();
        let op = self.sign_in(set);
        self.expect_commit(AuthChangeEvent::SignedIn, &access);
        let stored = self.expect_tokens(op);
        self.expect_nothing();
        stored
    }

    /// A `Store` on a grant machine and its exact outputs.
    pub fn grant_store_ok(&mut self, set: TokenSet) -> TokenSet {
        let access = set.access_token.clone();
        let op = self.store(set, AuthChangeEvent::SignedIn);
        self.expect_persist_some(&access);
        self.expect_grant_refreshed(&access);
        let stored = self.expect_tokens(op);
        self.expect_nothing();
        stored
    }

    /// Answer the in-flight refresh with `set` and assert the stored chain
    /// committed it (`SyncTokenSink`, `Persist`, `TokenRefreshed`).
    pub fn refresh_committed(&mut self, set: TokenSet) {
        let access = set.access_token.clone();
        self.refresh_ok(set);
        self.expect_commit(AuthChangeEvent::TokenRefreshed, &access);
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

/// A stored value as JSON (`None` for a removal), to compare with what an
/// event reports.
fn stored_value(raw: Option<&str>) -> Option<serde_json::Value> {
    raw.map(|raw| serde_json::from_str(raw).expect("a Persist writes JSON"))
}

/// A `Change` as text: the event and the access token it carries.
pub(super) fn canon_change(change: &Change) -> String {
    match change {
        Change::Session(c) => format!(
            "{}({:?})",
            c.event,
            c.session.as_ref().map(|s| s.access_token.as_str())
        ),
        Change::Adopted(c) => format!(
            "Adopted({}({:?}))",
            c.event,
            c.session.as_ref().map(|s| s.access_token.as_str())
        ),
        Change::GrantRefreshed(set) => format!("GrantRefreshed({})", set.access_token),
        Change::GrantRevoked(RevokedReason::Explicit) => "GrantRevoked(Explicit)".to_string(),
        Change::GrantRevoked(RevokedReason::Terminal(err)) => format!("GrantRevoked({err})"),
    }
}

/// An `Output` as text, tokens included (for determinism comparisons).
pub(super) fn canon_output(output: &Output) -> String {
    match output {
        Output::Refresh {
            attempt,
            refresh_token,
        } => format!("Refresh({attempt:?}, {refresh_token})"),
        Output::LoadStored => "LoadStored".to_string(),
        Output::Persist { id, value } => format!("Persist({id:?}, {value:?})"),
        Output::RemoveCodeVerifier => "RemoveCodeVerifier".to_string(),
        Output::SyncTokenSink(token) => format!("SyncTokenSink({token:?})"),
        Output::Emit(change) => format!("Emit({})", canon_change(change)),
        Output::Complete { op, result } => format!("Complete({op:?}, {})", canon_result(result)),
    }
}

/// A completion result as text, tokens included.
pub(super) fn canon_result(result: &Result<OpOk, AuthError>) -> String {
    match result {
        Ok(OpOk::Unit) => "Ok(Unit)".to_string(),
        Ok(OpOk::Tokens(set)) => format!(
            "Ok(Tokens({}, {}, {:?}))",
            set.access_token, set.refresh_token, set.expires_at
        ),
        Ok(OpOk::Current(None)) => "Ok(Current(None))".to_string(),
        Ok(OpOk::Current(Some(set))) => format!(
            "Ok(Current({}, {}, {:?}))",
            set.access_token, set.refresh_token, set.expires_at
        ),
        Ok(OpOk::Cleared(cleared)) => format!("Ok(Cleared({cleared}))"),
        Ok(OpOk::AccessToken(token)) => format!("Ok(AccessToken({token}))"),
        Err(err) => format!("Err({err})"),
    }
}
