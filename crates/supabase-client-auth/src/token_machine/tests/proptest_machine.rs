//! Whole-machine model-based property test (plan, "Testing"; brief §8):
//! every kind of input interleaved on one machine, session or grant.
//! Commands (store with every expiry shape and spent token, user updates
//! matching or not, `get_session`, `stored`, the `InitialSession` read,
//! `refresh_current`, `refresh_session` with the stored / a spent / an
//! unknown / a rejected token, clear, sign-out matching or not,
//! `initialize`, auto-refresh start / stop with random configurations,
//! `invalidate`, `access_token`), refresh outcomes (ok with every expiry
//! shape, transient, each terminal code, a stale attempt), storage outcomes
//! (empty, a valid record, garbage, an error, a stray result), persist
//! outcomes (ok, error, a bogus id), and clock movements (deadline by
//! deadline, a late driver, a clock that moves without firing).
//!
//! After every input the harness checks invariants 1–5 of brief §8 on the
//! output stream and `TokenMachine::check_invariants` the rest (see
//! `harness.rs`). This test adds:
//!
//! - a stale refresh result, a stray storage result and a bogus persist
//!   result emit nothing and change nothing;
//! - a `Refresh` only ever spends the token the oracle expects: the stored
//!   chain's current token or a pending `refresh_session` token;
//! - the stored tokens never change except through a commit the output
//!   stream reports (a `Persist` of them, or for a grant a `persisted(Ok)`);
//! - an independent model of the spent history (brief §7: a refresh of the
//!   stored chain records the token it spent; a store, a clear, a load and
//!   an unknown-token refresh start a new chain; a store's `spent` is
//!   recorded; 16 entries, deduplicated) never sees one of its tokens in a
//!   `Refresh`;
//! - once a grant is revoked no refresh of a stored chain is sent until new
//!   tokens are stored;
//! - a grant never emits `Persist(Some)` for a stored-chain refresh result
//!   whose token is no longer the stored one when the result arrives
//!   (cleared or replaced under the request): storage never resurrects a
//!   signed-out grant;
//! - an unknown-token `refresh_session` result is discarded (never held,
//!   never persisted, for the rest of the run) when a `Clear` ran while
//!   the request, its persist or its guard read was out, or when the chain
//!   held at the start was cleared or replaced meanwhile (auth-js's commit
//!   guard); with nothing held at the start and no clear it is installed.
//!
//! Cross-tab sync (0.6.0, `sync.rs`) is in the mix: session machines run in
//! cross-tab mode at random; another tab's events arrive
//! (`external_change` with a fresh, the held, the stored or no session),
//! `Reload` and visibility changes are issued, storage changes behind the
//! machine's back, and a storage read answers with its real content or with
//! something else. Checked on top:
//!
//! - in cross-tab mode a refresh result (and a terminal rejection of the
//!   stored chain, including one of an unknown-arm token that became the
//!   stored chain's while the request was out) never commits or clears in
//!   the step it arrives: the flight waits for a storage read
//!   (`Stage::Verifying`);
//! - **the hazard**: a terminal rejection whose storage read finds another
//!   chain (or nothing) never emits `Persist(None)` / `SignedOut` /
//!   `RemoveCodeVerifier`; the read's chain is adopted instead;
//! - a hidden tab runs no auto-refresh loop; a visible one with a
//!   configuration does;
//! - tokens adopted from another tab or from storage are reported with
//!   `Change::Adopted`, and a chain change through adoption clears the
//!   spent history like a store.
//!
//! At the end every outstanding request is answered until the machine is
//! idle, auto-refresh is stopped, and then every operation completed exactly
//! once and nothing is live. Last, the recorded input trace is replayed on a
//! fresh machine: its output log (with `poll_timeout()` after every input)
//! must be byte-identical (determinism, invariant 7).

use std::collections::VecDeque;
use std::time::Duration;

use proptest::prelude::*;

use super::harness::*;
use crate::error::AuthError;
use crate::token_machine::{
    classify_refresh_error, AttemptId, AuthChangeEvent, AutoRefreshConfig, Change, ClearReason,
    Command, Holder, MachineConfig, Now, OpId, Output, Pending, PersistId, RefreshError,
    RevokedReason, TokenKind, TokenMachine, TokenSet,
};

const fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

// ── Inputs ────────────────────────────────────────────────────────────────────

/// The shape of a generated set's `expires_at`.
#[derive(Debug, Clone, Copy)]
enum Expiry {
    /// In the past.
    Expired,
    /// Within every margin.
    Soon,
    /// Far in the future.
    Fresh,
    /// Absent (filled in from `expires_in`).
    Missing,
}

/// Which token a `refresh_session` call supplies.
#[derive(Debug, Clone, Copy)]
enum Tok {
    /// The stored chain's current token.
    Stored,
    /// One of the tokens sent so far (spent, if the chain is unchanged).
    Sent(prop::sample::Index),
    /// One of four tokens the machine never issued (repeats make the second
    /// call take the spent arm).
    Unknown(u8),
    /// The last token that had a terminal outcome.
    Terminal,
}

/// The server's answer to the refresh in flight.
#[derive(Debug, Clone, Copy)]
enum Answer {
    Ok(Expiry),
    Transient,
    /// One of the terminal codes.
    Terminal(u8),
    /// A client-authentication rejection (`invalid_credentials`): its own
    /// outcome for grants, transient for sessions.
    ClientAuth,
    /// For an attempt that is not in flight.
    Stale,
}

/// The store's answer to the load.
#[derive(Debug, Clone, Copy)]
enum Load {
    /// What the fake store holds (what a real store would answer).
    FromStorage,
    Empty,
    Valid(Expiry),
    Garbage,
    Err,
}

/// The session another tab reports with its event.
#[derive(Debug, Clone, Copy)]
enum Ext {
    /// Signed out there.
    None,
    /// A chain this machine never saw.
    Fresh(Expiry),
    /// The tokens held here (a re-announcement).
    Held,
    /// What the fake store holds.
    Stored,
}

const EXTERNAL_EVENTS: [AuthChangeEvent; 4] = [
    AuthChangeEvent::SignedIn,
    AuthChangeEvent::TokenRefreshed,
    AuthChangeEvent::SignedOut,
    AuthChangeEvent::UserUpdated,
];

#[derive(Debug, Clone)]
enum Step {
    Store {
        expiry: Expiry,
        event: u8,
        spent: Option<Tok>,
    },
    ReplaceUser {
        matching: bool,
    },
    GetSession,
    Stored,
    InitialSession,
    RefreshCurrent,
    RefreshWith(Tok),
    Clear,
    SignOut {
        matching: bool,
    },
    Initialize,
    StartAuto {
        interval_ms: u64,
        margin_s: u64,
        max_retries: u32,
    },
    StopAuto,
    Invalidate,
    AccessToken,
    RefreshDone(Answer),
    Loaded(Load),
    Persisted {
        ok: bool,
        bogus: bool,
    },
    /// Move the clock, firing every deadline crossed, one at a time.
    Advance(u64),
    /// Jump the clock and call `handle_timeout` once (a late driver).
    LateTimeout(u64),
    /// Move the clock without firing anything.
    Skew(u64),
    /// The wall clock jumps back `ms` (NTP / sleep-wake correction) with
    /// no input in between: the next input rebases the deadlines.
    SkewBack(u64),
    /// Answer whatever is outstanding (refresh ok, load empty, persist ok),
    /// so runs get past the first in-flight request.
    Progress,
    /// Another tab reported an event (`external_change`).
    External {
        event: u8,
        session: Ext,
    },
    /// `reload_session()`.
    Reload,
    /// The tab became visible / hidden.
    Visibility(bool),
    /// Another tab wrote storage behind this machine's back (a fresh
    /// session, or cleared it). Not a machine input.
    StorageChanged(Option<Expiry>),
}

const TERMINAL_CODES: [&str; 6] = [
    "refresh_token_not_found",
    "refresh_token_already_used",
    "session_not_found",
    "session_expired",
    "invalid_grant",
    "user_banned",
];

const EVENTS: [AuthChangeEvent; 4] = [
    AuthChangeEvent::SignedIn,
    AuthChangeEvent::TokenRefreshed,
    AuthChangeEvent::PasswordRecovery,
    AuthChangeEvent::MfaChallengeVerified,
];

fn arb_expiry() -> impl Strategy<Value = Expiry> {
    prop_oneof![
        Just(Expiry::Expired),
        Just(Expiry::Soon),
        Just(Expiry::Fresh),
        Just(Expiry::Missing),
    ]
}

fn arb_tok() -> impl Strategy<Value = Tok> {
    prop_oneof![
        Just(Tok::Stored),
        any::<prop::sample::Index>().prop_map(Tok::Sent),
        (0u8..4).prop_map(Tok::Unknown),
        Just(Tok::Terminal),
    ]
}

fn arb_answer() -> impl Strategy<Value = Answer> {
    prop_oneof![
        4 => arb_expiry().prop_map(Answer::Ok),
        2 => Just(Answer::Transient),
        2 => (0u8..TERMINAL_CODES.len() as u8).prop_map(Answer::Terminal),
        1 => Just(Answer::ClientAuth),
        1 => Just(Answer::Stale),
    ]
}

fn arb_load() -> impl Strategy<Value = Load> {
    prop_oneof![
        4 => Just(Load::FromStorage),
        1 => Just(Load::Empty),
        2 => arb_expiry().prop_map(Load::Valid),
        1 => Just(Load::Garbage),
        1 => Just(Load::Err),
    ]
}

fn arb_ext() -> impl Strategy<Value = Ext> {
    prop_oneof![
        Just(Ext::None),
        arb_expiry().prop_map(Ext::Fresh),
        Just(Ext::Held),
        Just(Ext::Stored),
    ]
}

fn arb_step() -> impl Strategy<Value = Step> {
    prop_oneof![
        3 => (arb_expiry(), 0u8..4, prop::option::of(arb_tok()))
            .prop_map(|(expiry, event, spent)| Step::Store { expiry, event, spent }),
        1 => any::<bool>().prop_map(|matching| Step::ReplaceUser { matching }),
        3 => Just(Step::GetSession),
        1 => Just(Step::Stored),
        1 => Just(Step::InitialSession),
        2 => Just(Step::RefreshCurrent),
        2 => arb_tok().prop_map(Step::RefreshWith),
        1 => Just(Step::Clear),
        1 => any::<bool>().prop_map(|matching| Step::SignOut { matching }),
        1 => Just(Step::Initialize),
        1 => (1u64..200, 0u64..200, 0u32..4)
            .prop_map(|(interval_ms, margin_s, max_retries)| Step::StartAuto { interval_ms, margin_s, max_retries }),
        1 => Just(Step::StopAuto),
        1 => Just(Step::Invalidate),
        2 => Just(Step::AccessToken),
        4 => arb_answer().prop_map(Step::RefreshDone),
        2 => arb_load().prop_map(Step::Loaded),
        2 => (any::<bool>(), prop::bool::weighted(0.2))
            .prop_map(|(ok, bogus)| Step::Persisted { ok, bogus }),
        2 => (0u64..5_000).prop_map(Step::Advance),
        1 => (0u64..5_000).prop_map(Step::LateTimeout),
        1 => (0u64..5_000).prop_map(Step::Skew),
        1 => (0u64..5_000_000).prop_map(Step::SkewBack),
        3 => Just(Step::Progress),
        2 => (0u8..4, arb_ext()).prop_map(|(event, session)| Step::External { event, session }),
        1 => Just(Step::Reload),
        1 => any::<bool>().prop_map(Step::Visibility),
        2 => prop::option::of(arb_expiry()).prop_map(Step::StorageChanged),
    ]
}

fn arb_config() -> impl Strategy<Value = MachineConfig> {
    prop_oneof![
        2 => any::<bool>().prop_map(|cross_tab| MachineConfig::user_session().cross_tab(cross_tab)),
        1 => (1u64..120).prop_map(|margin| MachineConfig::oauth_grant(Duration::from_secs(margin))),
    ]
}

// ── Replay record ─────────────────────────────────────────────────────────────

/// A refresh result, clonable (errors as their parts).
#[derive(Clone)]
enum RecAnswer {
    Ok(TokenSet),
    Transient,
    Terminal(&'static str),
    ClientAuth,
}

impl RecAnswer {
    fn build(&self, kind: TokenKind) -> Result<TokenSet, RefreshError> {
        match self {
            RecAnswer::Ok(set) => Ok(set.clone()),
            RecAnswer::Transient => Err(classify_refresh_error(kind, transient_503())),
            RecAnswer::Terminal(code) => Err(classify_refresh_error(
                kind,
                api_error(400, Some(code), &format!("Invalid Refresh Token: {code}")),
            )),
            RecAnswer::ClientAuth => Err(classify_refresh_error(
                kind,
                api_error(
                    400,
                    Some("invalid_credentials"),
                    "invalid client credentials",
                ),
            )),
        }
    }
}

/// A machine input as fed, for the determinism replay (`Command` is not
/// `Clone`, so commands are rebuilt from their parts).
#[derive(Clone)]
enum Rec {
    Store(OpId, TokenSet, AuthChangeEvent, Option<String>),
    ReplaceUser(OpId, String),
    GetSession(OpId),
    Stored(OpId),
    InitialSession(OpId),
    RefreshCurrent(OpId),
    RefreshWith(OpId, String),
    Clear(OpId),
    SignOut(OpId, String),
    Initialize(OpId),
    StartAuto(OpId, AutoRefreshConfig),
    StopAuto(OpId),
    Invalidate(OpId),
    AccessToken(OpId),
    RefreshDone(AttemptId, RecAnswer),
    Loaded(Result<Option<String>, String>),
    Persisted(PersistId, bool),
    Timeout,
    External(AuthChangeEvent, Option<TokenSet>),
    Reload(OpId),
    Visibility(bool),
}

fn apply(m: &mut TokenMachine, now: Now, rec: &Rec) {
    let kind = m.kind();
    match rec.clone() {
        Rec::Store(op, set, event, spent) => m.handle_command(
            now,
            Command::Store {
                op,
                set,
                event,
                spent,
            },
        ),
        Rec::ReplaceUser(op, access_token) => m.handle_command(
            now,
            Command::ReplaceUser {
                op,
                access_token,
                user: Box::new(user("u1", Some("p@b.c"))),
            },
        ),
        Rec::GetSession(op) => m.handle_command(now, Command::GetSession { op }),
        Rec::Stored(op) => m.handle_command(now, Command::Stored { op }),
        Rec::InitialSession(op) => m.handle_command(now, Command::InitialSession { op }),
        Rec::RefreshCurrent(op) => m.handle_command(now, Command::RefreshCurrent { op }),
        Rec::RefreshWith(op, token) => m.handle_command(now, Command::RefreshWith { op, token }),
        Rec::Clear(op) => m.handle_command(
            now,
            Command::Clear {
                op,
                reason: ClearReason::Explicit,
            },
        ),
        Rec::SignOut(op, access_token) => m.handle_command(
            now,
            Command::Clear {
                op,
                reason: ClearReason::SignedOut { access_token },
            },
        ),
        Rec::Initialize(op) => m.handle_command(now, Command::Initialize { op }),
        Rec::StartAuto(op, config) => {
            m.handle_command(now, Command::StartAutoRefresh { op, config })
        }
        Rec::StopAuto(op) => m.handle_command(now, Command::StopAutoRefresh { op }),
        Rec::Invalidate(op) => m.handle_command(now, Command::Invalidate { op }),
        Rec::AccessToken(op) => m.handle_command(now, Command::AccessToken { op }),
        Rec::RefreshDone(attempt, answer) => m.refresh_done(now, attempt, answer.build(kind)),
        Rec::Loaded(result) => {
            m.storage_loaded(now, result.map_err(AuthError::Storage));
        }
        Rec::Persisted(id, ok) => m.persisted(
            now,
            id,
            if ok {
                Ok(())
            } else {
                Err(AuthError::Storage("persist failed".to_string()))
            },
        ),
        Rec::Timeout => m.handle_timeout(now),
        Rec::External(event, session) => m.external_change(now, event, session),
        Rec::Reload(op) => m.handle_command(now, Command::Reload { op }),
        Rec::Visibility(visible) => m.visibility(now, visible),
    }
}

// ── Oracle ────────────────────────────────────────────────────────────────────

/// What the oracle snapshots before an input that must be silent.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Snapshot {
    tokens: Option<(String, String, Option<i64>)>,
    init: &'static str,
    in_flight: bool,
    queue: usize,
    spent: usize,
    held: bool,
    revoked: bool,
    invalidated: bool,
    client_auth_failed: bool,
    auto_running: bool,
    deadline: Option<Now>,
    load_out: bool,
    reload: bool,
    hidden: bool,
}

fn snapshot(h: &Harness) -> Snapshot {
    Snapshot {
        tokens: h.m.tokens().map(|s| {
            (
                s.access_token.clone(),
                s.refresh_token.clone(),
                s.expires_at,
            )
        }),
        init: h.m.init().name(),
        in_flight: h.m.flight().is_some(),
        queue: h.m.queue().len(),
        spent: h.m.spent().len(),
        held: h.m.held().is_some(),
        revoked: h.m.revoked().is_some(),
        invalidated: h.m.is_invalidated(),
        client_auth_failed: h.m.client_auth_failed(),
        auto_running: h.m.is_auto_refresh_running(),
        deadline: h.m.poll_timeout(),
        load_out: h.m.load_outstanding(),
        reload: h.m.reload().is_some(),
        hidden: h.m.auto().is_hidden(),
    }
}

struct Run {
    h: Harness,
    kind: TokenKind,
    /// Next token number.
    n: u64,
    /// Every input, with its `now`.
    trace: Vec<(Now, Rec)>,
    /// Every output (and `poll_timeout`) as text, in order.
    log: Vec<String>,
    /// Tokens that had a terminal outcome.
    terminal: Vec<String>,
    /// The oracle's spent history (brief §7), oldest first.
    model_spent: VecDeque<String>,
    /// The token of the last refresh that returned `Ok` (the one a later
    /// commit spent).
    last_ok_token: Option<String>,
    /// The refresh token that refresh returned (what a commit of it holds).
    last_ok_rt: Option<String>,
    /// A grant was revoked and no tokens were stored since.
    revoked: bool,
    /// The machine runs in cross-tab mode (the commit guard is on).
    cross_tab: bool,
    /// The unknown-arm request in flight, for the discard rule (auth-js's
    /// commit guard in `_callRefreshToken`: a result whose chain held at
    /// the start was cleared or replaced, or during which a `Clear` ran, is
    /// never installed).
    unknown: Option<UnknownFlight>,
    /// Refresh tokens of discarded unknown-arm results: never held, never
    /// persisted, for the rest of the run.
    banned: Vec<String>,
}

/// What the guard holds when a storage read is answered, for the hazard
/// check: a terminal rejection of `snapshot`.
struct GuardedTerminal {
    snapshot: String,
}

/// The oracle's view of an unknown-arm request (`Holder::Unknown`).
struct UnknownFlight {
    /// Its caller (identifies the flight).
    op: OpId,
    /// The stored chain's refresh token when it was sent.
    start: Option<String>,
    /// A `Clear` ran while it was out.
    cleared: bool,
    /// The refresh token of its `Ok` result, once answered and not yet
    /// decided (a grant's persist or the cross-tab guard read is out).
    result: Option<String>,
}

impl Run {
    /// The caller of the unknown-arm request in flight, if the flight is one.
    fn unknown_holder(&self) -> Option<OpId> {
        self.h.m.flight().and_then(|f| match &f.holder {
            Holder::Unknown { op, .. } => Some(*op),
            Holder::Stored { .. } => None,
        })
    }

    /// Whether the unknown-arm result in flight (or about to arrive) must be
    /// discarded, decided against `decision_rt`, the chain held at the
    /// moment the machine decides.
    fn unknown_discards_against(&self, decision_rt: &Option<String>) -> bool {
        let Some(u) = &self.unknown else {
            return false;
        };
        if Some(u.op) != self.unknown_holder() {
            return false;
        }
        u.cleared || (u.start.is_some() && u.start != *decision_rt)
    }

    /// Whether the unknown-arm result must be discarded, decided against
    /// the tokens held now (a result arriving, a grant's `persisted`).
    fn unknown_discards(&self) -> bool {
        self.unknown_discards_against(&self.h.stored_refresh())
    }

    /// An unknown-arm result awaiting its persist / guard read is decided
    /// by this input: ban it if the rule says discard.
    fn decide_unknown(&mut self, decision_rt: &Option<String>) {
        if !self.unknown_discards_against(decision_rt) {
            return;
        }
        if let Some(rt) = self.unknown.as_ref().and_then(|u| u.result.clone()) {
            self.ban(rt);
        }
    }

    /// The storage read `result` answers a fresh guard read for an
    /// unknown-arm result: a reload served by the same read adopts what
    /// storage holds first, so the guard decides against that chain.
    fn decide_unknown_on_load(&mut self, result: &Result<Option<String>, String>) {
        let fresh_ok = self
            .h
            .m
            .flight()
            .and_then(|f| f.verify())
            .is_some_and(|v| v.fresh && matches!(v.pending, Pending::Ok(_)));
        if !fresh_ok {
            return;
        }
        let decision_rt = if self.h.m.reload().is_some() {
            match result {
                // Adopted (an unreadable value is removed, with the tokens).
                Ok(raw) => self.rt_of(raw.as_deref()),
                // A failed read fails the reload callers and adopts nothing.
                Err(_) => self.h.stored_refresh(),
            }
        } else {
            self.h.stored_refresh()
        };
        self.decide_unknown(&decision_rt);
    }

    fn ban(&mut self, refresh_token: String) {
        if !self.banned.contains(&refresh_token) {
            self.banned.push(refresh_token);
        }
    }

    /// Nothing discarded is held or was persisted since `outputs_before`.
    fn check_banned(&self, outputs_before: usize) -> Result<(), TestCaseError> {
        for rt in &self.banned {
            prop_assert!(
                self.h.stored_refresh().as_deref() != Some(rt.as_str()),
                "a discarded refresh_session result ({}) was installed",
                rt
            );
            for output in self.h.log.iter().skip(outputs_before) {
                if let Output::Persist {
                    value: Some(json), ..
                } = output
                {
                    prop_assert!(
                        self.rt_of(Some(json)).as_deref() != Some(rt.as_str()),
                        "a discarded refresh_session result ({}) was persisted",
                        rt
                    );
                }
            }
        }
        Ok(())
    }

    /// Follow the unknown-arm flight across a step: a new one starts with
    /// the chain held now, a finished one is forgotten.
    fn track_unknown(&mut self) {
        match self.unknown_holder() {
            Some(op) if self.unknown.as_ref().is_some_and(|u| u.op == op) => {}
            Some(op) => {
                self.unknown = Some(UnknownFlight {
                    op,
                    start: self.h.stored_refresh(),
                    cleared: false,
                    result: None,
                });
            }
            None => self.unknown = None,
        }
    }

    /// A `Clear` ran (and cleared) in this step: an unknown-arm flight out
    /// since before it discards its result.
    fn note_cleared(&mut self) {
        let Some(u) = &mut self.unknown else {
            return;
        };
        u.cleared = true;
        if let Some(rt) = u.result.clone() {
            self.ban(rt);
        }
    }
    /// The fake store's content as tokens, if it holds a readable session.
    fn stored_set(&self) -> Option<TokenSet> {
        let raw = self.h.storage.as_deref()?;
        TokenSet::from_stored_json(self.kind, raw).ok()
    }

    /// The refresh token of `raw`, if it is a readable session.
    fn rt_of(&self, raw: Option<&str>) -> Option<String> {
        TokenSet::from_stored_json(self.kind, raw?)
            .ok()
            .map(|set| set.refresh_token)
    }

    /// `remember_spent_refresh_token` of the model.
    fn model_remember(&mut self, token: &str) {
        if self.model_spent.iter().any(|t| t == token) {
            return;
        }
        while self.model_spent.len() >= crate::token_machine::SPENT_REFRESH_TOKEN_HISTORY {
            self.model_spent.pop_front();
        }
        self.model_spent.push_back(token.to_string());
    }

    /// The in-flight refresh succeeded with a fresh set. Returns whether it
    /// is an unknown-arm result the machine must discard (never install).
    fn answer_ok(
        &mut self,
        attempt: AttemptId,
        token: String,
        expiry: Expiry,
    ) -> Result<bool, TestCaseError> {
        let set = self.fresh_set(expiry);
        // An unknown-arm result: discarded if its chain was cleared or
        // replaced (decided now, or later if a persist / guard read is out).
        let unknown = self.unknown_holder().is_some();
        let discarded = self.unknown_discards();
        if unknown {
            if discarded {
                self.ban(set.refresh_token.clone());
            } else if let Some(u) = &mut self.unknown {
                u.result = Some(set.refresh_token.clone());
            }
        }
        // A grant persists a stored-chain result only while that chain is
        // still the stored one: cleared or replaced under the request, the
        // result is written nowhere (storage must never resurrect a
        // signed-out grant).
        let stale_chain = self.kind == TokenKind::OAuthGrant
            && self
                .h
                .m
                .flight()
                .is_some_and(|f| matches!(f.holder, Holder::Stored { .. }))
            && self.h.stored_refresh().as_deref() != Some(token.as_str());
        let outputs = self.h.log.len();
        self.h.in_flight = None;
        self.last_ok_token = Some(token);
        self.last_ok_rt = Some(set.refresh_token.clone());
        self.feed(Rec::RefreshDone(attempt, RecAnswer::Ok(set)))?;
        if stale_chain {
            let persisted = self
                .h
                .log
                .iter()
                .skip(outputs)
                .any(|o| matches!(o, Output::Persist { value: Some(_), .. }));
            prop_assert!(
                !persisted,
                "a grant persisted a refresh result of a chain that is no longer stored"
            );
        }
        Ok(discarded)
    }

    fn fresh_set(&mut self, expiry: Expiry) -> TokenSet {
        self.n += 1;
        let n = self.n;
        let now = self.h.now_secs();
        let expires_at = match expiry {
            Expiry::Expired => Some(now - 10),
            Expiry::Soon => Some(now + 10),
            Expiry::Fresh => Some(now + 100_000),
            Expiry::Missing => None,
        };
        match self.kind {
            TokenKind::UserSession => session(&format!("AT{n}"), &format!("RT{n}"), expires_at),
            TokenKind::OAuthGrant => grant(&format!("A{n}"), &format!("R{n}"), expires_at),
        }
    }

    fn token_for(&self, tok: Tok) -> String {
        match tok {
            Tok::Stored => self
                .h
                .stored_refresh()
                .unwrap_or_else(|| "RT-none".to_string()),
            Tok::Sent(index) => {
                if self.h.refreshes.is_empty() {
                    "RT-never-sent".to_string()
                } else {
                    self.h.refreshes[index.index(self.h.refreshes.len())].clone()
                }
            }
            Tok::Unknown(k) => format!("RT-U{k}"),
            Tok::Terminal => self
                .terminal
                .last()
                .cloned()
                .unwrap_or_else(|| "RT-no-terminal".to_string()),
        }
    }

    /// Feed `rec` through the harness (which checks the invariants) and
    /// record it with its outputs.
    fn feed(&mut self, rec: Rec) -> Result<(), TestCaseError> {
        let before = self.h.log.len();
        let now = self.h.now;
        let paused = self.h.m.client_auth_failed();
        let chain = self.h.m.tokens().map(|t| t.refresh_token.clone());
        let r = rec.clone();
        self.h.step(move |m, now| apply(m, now, &r));
        // After a client-authentication rejection of the stored chain no
        // refresh of it is sent (not by auto-refresh, a queued caller, a
        // storage load or any other read) while the pause lasts: until a
        // store, `Invalidate` or an `AccessToken` (possibly one that waited
        // for the storage load and runs now) lifts it. `RefreshWith` of
        // another token is sent as before.
        if paused
            && self.h.m.client_auth_failed()
            && !matches!(
                rec,
                Rec::Store(..) | Rec::Invalidate(_) | Rec::AccessToken(_)
            )
        {
            let refreshed = self.h.log.iter().skip(before).any(|o| {
                matches!(o, Output::Refresh { refresh_token, .. } if Some(refresh_token) == chain.as_ref())
            });
            prop_assert!(
                !refreshed,
                "the paused chain was refreshed (input {:?})",
                rec_name(&rec)
            );
        }
        self.trace.push((now, rec));
        for output in self.h.log.iter().skip(before) {
            self.log.push(canon_output(output));
        }
        self.log
            .push(format!("poll_timeout {:?}", self.h.m.poll_timeout()));
        Ok(())
    }

    fn command(&mut self, make: impl FnOnce(OpId) -> Rec) -> Result<OpId, TestCaseError> {
        let op = self.h.alloc_op();
        let rec = make(op);
        // The harness's own bookkeeping for the commands it tracks.
        match &rec {
            Rec::RefreshWith(_, token) => self.h.note_refresh_with(op, token),
            Rec::Store(_, set, _, _) => self.h.note_store(set),
            _ => {}
        }
        self.feed(rec)?;
        Ok(op)
    }

    /// An input that must be silent: no output, no state change, except
    /// that an input with an earlier `now` than the last one (a backward
    /// clock jump) moves the armed deadline back by the same amount.
    fn silent(&mut self, rec: Rec, what: &str) -> Result<(), TestCaseError> {
        let mut before = snapshot(&self.h);
        let last_now = self.trace.last().map_or(Duration::ZERO, |(now, _)| *now);
        let back = last_now.saturating_sub(self.h.now);
        before.deadline = before.deadline.map(|at| at.saturating_sub(back));
        let outputs = self.h.log.len();
        self.feed(rec)?;
        prop_assert_eq!(self.h.log.len(), outputs, "{} produced outputs", what);
        prop_assert_eq!(snapshot(&self.h), before, "{} changed the state", what);
        Ok(())
    }

    fn step(&mut self, step: Step) -> Result<(), TestCaseError> {
        let tokens_before = snapshot(&self.h).tokens;
        let rt_before = tokens_before.as_ref().map(|(_, rt, _)| rt.clone());
        let persists_before = self.h.pending_persists.len();
        let outputs_before = self.h.log.len();
        let mut persisted_ok = false;
        // What this step does to the model's chain.
        let mut store: Option<(String, Option<String>)> = None;
        let mut refresh_commit = false;
        // The guard's state before a storage read is answered: only a read
        // issued for the guard (`fresh`) decides it; an older read out
        // already passes it by and a new one goes out.
        let guarded_ok = self
            .h
            .m
            .flight()
            .and_then(|f| f.verify())
            .is_some_and(|v| v.fresh && matches!(v.pending, Pending::Ok(_)));
        let guarded_terminal = self.h.m.flight().and_then(|f| {
            let verify = f.verify()?;
            match (&verify.pending, &verify.snapshot, verify.fresh) {
                (Pending::Terminal(_), Some(snapshot), true) => Some(GuardedTerminal {
                    snapshot: snapshot.clone(),
                }),
                _ => None,
            }
        });
        // A rejection of the stored chain: the holder refreshes it, or is
        // an unknown-arm request whose token has become the stored chain's
        // meanwhile (`holder_of_rejection`).
        let holder_stored = self.h.m.flight().is_some_and(|f| match &f.holder {
            Holder::Stored { .. } => true,
            Holder::Unknown { token, .. } => {
                self.h.stored_refresh().as_deref() == Some(token.as_str())
            }
        });
        match step {
            Step::Store {
                expiry,
                event,
                spent,
            } => {
                let set = self.fresh_set(expiry);
                let spent = spent.map(|t| self.token_for(t));
                let event = EVENTS[event as usize % EVENTS.len()].clone();
                store = Some((set.refresh_token.clone(), spent.clone()));
                self.command(|op| Rec::Store(op, set, event, spent))?;
            }
            Step::ReplaceUser { matching } => {
                let access = if matching {
                    self.h
                        .stored_access()
                        .unwrap_or_else(|| "AT-none".to_string())
                } else {
                    "AT-other".to_string()
                };
                self.command(|op| Rec::ReplaceUser(op, access))?;
            }
            Step::GetSession => {
                self.command(Rec::GetSession)?;
            }
            Step::Stored => {
                self.command(Rec::Stored)?;
            }
            Step::InitialSession => {
                self.command(Rec::InitialSession)?;
            }
            Step::RefreshCurrent => {
                self.command(Rec::RefreshCurrent)?;
            }
            Step::RefreshWith(tok) => {
                let token = self.token_for(tok);
                self.command(|op| Rec::RefreshWith(op, token))?;
            }
            Step::Clear => {
                self.command(Rec::Clear)?;
                prop_assert!(self.h.m.tokens().is_none());
                prop_assert!(!self.h.m.is_auto_refresh_running());
                self.note_cleared();
            }
            Step::SignOut { matching } => {
                let access = if matching {
                    self.h
                        .stored_access()
                        .unwrap_or_else(|| "AT-none".to_string())
                } else {
                    "AT-other".to_string()
                };
                let had = self.h.m.tokens().is_some();
                self.command(|op| Rec::SignOut(op, access))?;
                if matching && had {
                    prop_assert!(self.h.m.tokens().is_none());
                    self.note_cleared();
                }
            }
            Step::Initialize => {
                self.command(Rec::Initialize)?;
            }
            Step::StartAuto {
                interval_ms,
                margin_s,
                max_retries,
            } => {
                let config =
                    auto_config(ms(interval_ms), Duration::from_secs(margin_s), max_retries);
                let now = self.h.now;
                self.command(|op| Rec::StartAuto(op, config))?;
                if self.h.m.auto().is_hidden() {
                    // A hidden tab runs no loop until it is visible.
                    prop_assert!(!self.h.m.is_auto_refresh_running());
                    prop_assert_eq!(self.h.m.poll_timeout(), None);
                } else {
                    prop_assert!(self.h.m.is_auto_refresh_running());
                    prop_assert_eq!(self.h.m.poll_timeout(), Some(now + ms(interval_ms)));
                }
            }
            Step::StopAuto => {
                self.command(Rec::StopAuto)?;
                prop_assert!(!self.h.m.is_auto_refresh_running());
                prop_assert_eq!(self.h.m.poll_timeout(), None);
            }
            Step::Invalidate => {
                self.command(Rec::Invalidate)?;
            }
            Step::AccessToken => {
                self.command(Rec::AccessToken)?;
            }
            Step::RefreshDone(answer) => match (self.h.in_flight.clone(), answer) {
                (Some((attempt, _)), Answer::Stale) => {
                    let set = self.fresh_set(Expiry::Fresh);
                    self.silent(
                        Rec::RefreshDone(AttemptId(attempt.0 + 1000), RecAnswer::Ok(set)),
                        "a stale refresh result",
                    )?;
                }
                (Some((attempt, token)), Answer::Ok(expiry)) => {
                    refresh_commit = true;
                    let discarded = self.answer_ok(attempt, token, expiry)?;
                    if self.cross_tab && !discarded {
                        // Committed only after a storage read (a discarded
                        // unknown-arm result commits nothing: no read).
                        self.assert_guarded(outputs_before, "a refresh result")?;
                    }
                }
                (Some((attempt, token)), answer) => {
                    let terminal = matches!(answer, Answer::Terminal(_));
                    let rec = match answer {
                        Answer::Transient => RecAnswer::Transient,
                        Answer::ClientAuth => RecAnswer::ClientAuth,
                        Answer::Terminal(i) => {
                            self.terminal.push(token.clone());
                            self.h.note_terminal(&token);
                            RecAnswer::Terminal(TERMINAL_CODES[i as usize % TERMINAL_CODES.len()])
                        }
                        Answer::Ok(_) | Answer::Stale => unreachable!(),
                    };
                    self.h.in_flight = None;
                    self.feed(Rec::RefreshDone(attempt, rec))?;
                    if self.cross_tab && terminal && holder_stored {
                        // Cleared only after a storage read.
                        self.assert_guarded(outputs_before, "a terminal rejection")?;
                    }
                }
                (None, _) => {
                    let set = self.fresh_set(Expiry::Fresh);
                    self.silent(
                        Rec::RefreshDone(AttemptId(u64::MAX), RecAnswer::Ok(set)),
                        "a refresh result with nothing in flight",
                    )?;
                }
            },
            Step::Loaded(load) => {
                let result = match load {
                    Load::FromStorage => Ok(self.h.storage.clone()),
                    Load::Empty => Ok(None),
                    Load::Valid(expiry) => {
                        let set = self.fresh_set(expiry);
                        Ok(Some(set.stored_json().unwrap()))
                    }
                    Load::Garbage => Ok(Some("{not json".to_string())),
                    Load::Err => Err("get failed".to_string()),
                };
                if self.h.load_pending {
                    refresh_commit |=
                        self.answer_load(result, outputs_before, guarded_ok, guarded_terminal)?;
                } else {
                    self.silent(Rec::Loaded(result), "a stray storage result")?;
                }
            }
            Step::External { event, session } => {
                let event = EXTERNAL_EVENTS[event as usize % EXTERNAL_EVENTS.len()].clone();
                let session = match session {
                    Ext::None => None,
                    Ext::Fresh(expiry) => Some(self.fresh_set(expiry)),
                    Ext::Held => self.h.m.tokens().cloned(),
                    Ext::Stored => self.stored_set(),
                };
                if let Some(set) = &session {
                    self.h.note_store(set);
                }
                let had = self.h.m.tokens().is_some();
                let outputs = self.h.log.len();
                self.feed(Rec::External(event, session.clone()))?;
                if self.kind == TokenKind::UserSession {
                    // Adopted: held now, never persisted here, reported.
                    prop_assert_eq!(
                        self.h.stored_refresh(),
                        session.as_ref().map(|s| s.refresh_token.clone()),
                        "an external change was not adopted"
                    );
                    prop_assert_eq!(self.h.pending_persists.len(), persists_before);
                    let adopted = self
                        .h
                        .log
                        .iter()
                        .skip(outputs)
                        .any(|o| matches!(o, Output::Emit(Change::Adopted(_))));
                    prop_assert!(adopted, "an external change was not reported");
                } else {
                    prop_assert_eq!(
                        self.h.m.tokens().is_some(),
                        had,
                        "a grant adopted a session"
                    );
                }
            }
            Step::Reload => {
                self.command(Rec::Reload)?;
            }
            Step::Visibility(visible) => {
                self.feed(Rec::Visibility(visible))?;
                prop_assert_eq!(self.h.m.auto().is_hidden(), !visible);
                if !visible {
                    prop_assert!(!self.h.m.is_auto_refresh_running());
                    prop_assert_eq!(self.h.m.poll_timeout(), None);
                } else if self.h.m.auto().margin().is_some() {
                    prop_assert!(
                        self.h.m.is_auto_refresh_running(),
                        "visible with a configuration: the loop runs"
                    );
                }
            }
            Step::StorageChanged(change) => {
                let set = change.map(|expiry| self.fresh_set(expiry));
                self.h.storage_written_elsewhere(set.as_ref());
            }
            Step::Persisted { ok, bogus } => {
                if bogus || self.h.pending_persists.is_empty() {
                    self.silent(
                        Rec::Persisted(PersistId(u64::MAX - 1), ok),
                        "a bogus persist result",
                    )?;
                } else {
                    let (id, _) = self.h.pending_persists.pop_front().unwrap();
                    let awaited = self.h.m.flight().and_then(|f| f.persist()) == Some(id);
                    self.h.note_persisted(id, ok);
                    persisted_ok = ok && awaited;
                    refresh_commit = persisted_ok;
                    if awaited {
                        let current = self.h.stored_refresh();
                        self.decide_unknown(&current);
                        self.feed(Rec::Persisted(id, ok))?;
                    } else {
                        // A session persist, or a grant store's: fire-and-forget.
                        self.silent(Rec::Persisted(id, ok), "a fire-and-forget persist result")?;
                    }
                }
            }
            Step::Advance(by) => {
                let target = self.h.now + ms(by);
                let mut fired = 0;
                while let Some(at) = self.h.m.poll_timeout() {
                    if at > target {
                        break;
                    }
                    self.h.now = at.max(self.h.now);
                    self.feed(Rec::Timeout)?;
                    fired += 1;
                    prop_assert!(fired < 10_000, "deadline storm");
                }
                self.h.now = target;
            }
            Step::LateTimeout(by) => {
                self.h.now += ms(by);
                self.feed(Rec::Timeout)?;
                if let Some(at) = self.h.m.poll_timeout() {
                    prop_assert!(
                        at > self.h.now,
                        "a deadline is still due after handle_timeout"
                    );
                }
            }
            Step::Skew(by) => {
                self.h.now += ms(by);
            }
            Step::SkewBack(by) => {
                self.h.now = self.h.now.saturating_sub(ms(by));
            }
            Step::Progress => {
                if let Some((attempt, token)) = self.h.in_flight.clone() {
                    refresh_commit = true;
                    self.answer_ok(attempt, token, Expiry::Fresh)?;
                } else if self.h.load_pending {
                    // What the store holds (a real store's answer).
                    let raw = self.h.storage.clone();
                    refresh_commit |=
                        self.answer_load(Ok(raw), outputs_before, guarded_ok, guarded_terminal)?;
                } else if let Some(id) = self.h.m.flight().and_then(|f| f.persist()) {
                    self.h.pending_persists.retain(|(p, _)| *p != id);
                    self.h.note_persisted(id, true);
                    persisted_ok = true;
                    refresh_commit = true;
                    let current = self.h.stored_refresh();
                    self.decide_unknown(&current);
                    self.feed(Rec::Persisted(id, true))?;
                }
            }
        }
        self.track_unknown();
        self.check_banned(outputs_before)?;

        // Tokens adopted from another tab / from storage are reported as
        // such (an adoption that changes the tokens always is).
        let adopted_now = self
            .h
            .log
            .iter()
            .skip(outputs_before)
            .any(|o| matches!(o, Output::Emit(Change::Adopted(_))));
        self.update_model(
            rt_before,
            store,
            refresh_commit,
            adopted_now,
            outputs_before,
        )?;

        // The stored tokens change only through a reported commit: a
        // `Persist` of them (sessions, and grant stores), the awaited
        // `persisted(Ok)` of a grant refresh, or a reported adoption.
        let tokens_after = snapshot(&self.h).tokens;
        if tokens_after != tokens_before {
            let persisted_now = self.h.pending_persists.len() > persists_before;
            let loaded = self.h.m.init().name() != "NotLoaded" && tokens_before.is_none();
            prop_assert!(
                persisted_now || persisted_ok || loaded || adopted_now,
                "tokens changed from {:?} to {:?} without a commit",
                tokens_before,
                tokens_after
            );
        }
        Ok(())
    }

    /// In cross-tab mode a refresh outcome of the stored chain commits or
    /// clears nothing in the step it arrives: the flight waits for a
    /// storage read (which this step must have asked for, unless one was
    /// already out).
    fn assert_guarded(&self, outputs_before: usize, what: &str) -> Result<(), TestCaseError> {
        for output in self.h.log.iter().skip(outputs_before) {
            prop_assert!(
                !matches!(output, Output::Persist { .. } | Output::Emit(_)),
                "{} committed before the storage read: {:?}",
                what,
                output
            );
        }
        prop_assert!(
            self.h.m.flight().and_then(|f| f.verify()).is_some(),
            "{} is not waiting for the storage read",
            what
        );
        prop_assert!(self.h.load_pending, "no storage read out for {}", what);
        Ok(())
    }

    /// Answer the outstanding storage read with `result` and check what the
    /// guard (if one waited for it) did with it. The read reflects storage:
    /// whatever it returns is what the store holds from now on (another
    /// tab wrote it). Returns whether a guarded refresh result was decided
    /// (committed or discarded) by this read.
    fn answer_load(
        &mut self,
        result: Result<Option<String>, String>,
        outputs_before: usize,
        guarded_ok: bool,
        guarded_terminal: Option<GuardedTerminal>,
    ) -> Result<bool, TestCaseError> {
        if let Ok(raw) = &result {
            self.h.storage = raw.clone();
            if let Some(set) = self.stored_set() {
                // Storage supplied it: like a caller's token, it may be
                // sent again even after a terminal outcome.
                self.h.note_store(&set);
            }
        }
        let read_rt = result
            .as_ref()
            .ok()
            .and_then(|raw| self.rt_of(raw.as_deref()));
        let read_valid = read_rt.is_some() || matches!(result, Ok(None));
        self.h.load_pending = false;
        self.h.note_load_result(result.is_ok());
        self.decide_unknown_on_load(&result);
        self.feed(Rec::Loaded(result))?;
        if let Some(guard) = guarded_terminal {
            // The hazard: with another chain (or nothing) in storage,
            // nothing is cleared and storage wins.
            let changed = read_valid && read_rt.as_deref() != Some(guard.snapshot.as_str());
            if changed {
                for output in self.h.log.iter().skip(outputs_before) {
                    match output {
                        Output::Persist { value: None, .. } => {
                            prop_assert!(false, "hazard: Persist(None) after a terminal rejection while storage holds another chain");
                        }
                        Output::RemoveCodeVerifier => {
                            prop_assert!(false, "hazard: RemoveCodeVerifier after a terminal rejection while storage holds another chain");
                        }
                        Output::Emit(Change::Session(c))
                            if c.event == AuthChangeEvent::SignedOut =>
                        {
                            prop_assert!(false, "hazard: SignedOut after a terminal rejection while storage holds another chain");
                        }
                        _ => {}
                    }
                }
                prop_assert_eq!(
                    self.h.stored_refresh(),
                    read_rt,
                    "the stored chain was not adopted"
                );
            }
        }
        Ok(guarded_ok)
    }
}

impl Run {
    /// Apply this step's effect on the model's chain (brief §7) and check
    /// the `Refresh` outputs it produced against the model.
    fn update_model(
        &mut self,
        rt_before: Option<String>,
        store: Option<(String, Option<String>)>,
        refresh_commit: bool,
        adopted: bool,
        outputs_before: usize,
    ) -> Result<(), TestCaseError> {
        let rt_after = self.h.stored_refresh();
        let changed = rt_after != rt_before;
        if let Some((new_rt, spent)) = store {
            // `commit_session` + `store_session_spending`.
            if rt_before.as_deref() != Some(new_rt.as_str()) {
                self.model_spent.clear();
            }
            if let Some(spent) = spent.filter(|spent| *spent != new_rt) {
                self.model_remember(&spent);
            }
            self.revoked = false;
        } else if changed && rt_after.is_none() {
            // A clear, a sign-out or a terminal rejection.
            self.model_spent.clear();
        } else if changed && adopted && rt_after != self.last_ok_rt {
            // Adopted from another tab or from storage: a new chain, like
            // a store (nothing of it was spent here). (A read that served
            // a reload *and* let a guarded result through ends with the
            // committed tokens: the commit rule below applies.)
            self.model_spent.clear();
        } else if refresh_commit && rt_after.is_some() && rt_after == self.last_ok_rt {
            // The commit of a refresh result: of the stored chain (the token
            // it spent is remembered) or of an unknown token (a new chain,
            // with that token spent). The tokens may already be held when a
            // grant's result is committed: the lazy load can read the
            // persisted result back before `persisted(Ok)` arrives.
            let spent = self.last_ok_token.clone().expect("a refresh returned Ok");
            let new_rt = rt_after.clone().expect("tokens stored");
            if rt_before.as_deref() != Some(spent.as_str()) {
                self.model_spent.clear();
            }
            if spent != new_rt {
                self.model_remember(&spent);
            }
        } else if changed && rt_before.is_none() {
            // Installed from storage (`recover_session`): a new chain.
            self.model_spent.clear();
        }
        // The machine agrees with the model, entry for entry.
        let machine_spent: Vec<bool> = self
            .model_spent
            .iter()
            .map(|t| self.h.m.is_spent(t))
            .collect();
        prop_assert!(
            machine_spent.iter().all(|known| *known),
            "the machine forgot a spent token: model {:?}, known {:?}",
            self.model_spent,
            machine_spent
        );
        prop_assert_eq!(
            self.h.m.spent().len(),
            self.model_spent.len(),
            "spent history size differs from the model's {:?}",
            self.model_spent
        );

        // Revoked by a terminal rejection (the event says so) until tokens
        // are stored again, by whichever path.
        if rt_before.is_none() && rt_after.is_some() {
            self.revoked = false;
        }
        for output in self.h.log.iter().skip(outputs_before) {
            match output {
                Output::Emit(Change::GrantRevoked(RevokedReason::Terminal(_))) => {
                    self.revoked = true;
                }
                Output::Refresh { refresh_token, .. } => {
                    prop_assert!(
                        !self.model_spent.contains(refresh_token),
                        "Refresh({}) spends a token the model knows as spent: {:?}",
                        refresh_token,
                        self.model_spent
                    );
                }
                _ => {}
            }
        }
        if self.revoked {
            prop_assert!(
                rt_after.is_none(),
                "a revoked grant holds tokens ({:?}) without a store",
                rt_after
            );
            prop_assert!(
                self.h.m.revoked().is_some(),
                "the machine forgot the grant was revoked"
            );
        }
        Ok(())
    }
}

/// The variant name of a recorded input, for failure messages.
fn rec_name(rec: &Rec) -> &'static str {
    match rec {
        Rec::Store(..) => "Store",
        Rec::ReplaceUser(..) => "ReplaceUser",
        Rec::GetSession(_) => "GetSession",
        Rec::Stored(_) => "Stored",
        Rec::InitialSession(_) => "InitialSession",
        Rec::RefreshCurrent(_) => "RefreshCurrent",
        Rec::RefreshWith(..) => "RefreshWith",
        Rec::Clear(_) => "Clear",
        Rec::SignOut(..) => "SignOut",
        Rec::Initialize(_) => "Initialize",
        Rec::StartAuto(..) => "StartAuto",
        Rec::StopAuto(_) => "StopAuto",
        Rec::Invalidate(_) => "Invalidate",
        Rec::AccessToken(_) => "AccessToken",
        Rec::RefreshDone(..) => "RefreshDone",
        Rec::Loaded(_) => "Loaded",
        Rec::Persisted(..) => "Persisted",
        Rec::Timeout => "Timeout",
        Rec::External(..) => "External",
        Rec::Reload(_) => "Reload",
        Rec::Visibility(_) => "Visibility",
    }
}

/// Replay `trace` on a fresh machine; returns its canonical output log.
fn replay(config: &MachineConfig, trace: &[(Now, Rec)]) -> Vec<String> {
    let mut m = TokenMachine::new(config);
    let mut log = Vec::new();
    for (now, rec) in trace {
        apply(&mut m, *now, rec);
        while let Some(output) = m.poll_output() {
            log.push(canon_output(&output));
        }
        log.push(format!("poll_timeout {:?}", m.poll_timeout()));
    }
    log
}

fn run(config: MachineConfig, steps: Vec<Step>) -> Result<(), TestCaseError> {
    let mut r = Run {
        h: Harness::new(&config),
        kind: config.kind,
        n: 0,
        trace: Vec::new(),
        log: Vec::new(),
        terminal: Vec::new(),
        model_spent: VecDeque::new(),
        last_ok_token: None,
        last_ok_rt: None,
        revoked: false,
        cross_tab: config.cross_tab,
        unknown: None,
        banned: Vec::new(),
    };
    for step in steps {
        r.step(step)?;
    }

    // Flush: answer whatever is outstanding until the machine is idle. Each
    // answer resolves at least one waiter, so this ends. Storage reads are
    // answered with what the store holds (a real store's answer).
    let flush_outputs = r.h.log.len();
    let mut rounds = 0;
    loop {
        rounds += 1;
        prop_assert!(rounds < 10_000, "flush does not converge");
        if let Some((attempt, token)) = r.h.in_flight.clone() {
            r.answer_ok(attempt, token, Expiry::Fresh)?;
        } else if r.h.load_pending {
            r.h.load_pending = false;
            r.h.note_load_result(true);
            if let Some(set) = r.stored_set() {
                r.h.note_store(&set);
            }
            let raw = Ok(r.h.storage.clone());
            r.decide_unknown_on_load(&raw);
            r.feed(Rec::Loaded(raw))?;
        } else if let Some(id) = r.h.m.flight().and_then(|f| f.persist()) {
            r.h.pending_persists.retain(|(p, _)| *p != id);
            r.h.note_persisted(id, true);
            let current = r.h.stored_refresh();
            r.decide_unknown(&current);
            r.feed(Rec::Persisted(id, true))?;
        } else {
            break;
        }
        r.track_unknown();
    }
    r.check_banned(flush_outputs)?;
    r.command(Rec::StopAuto)?;
    prop_assert!(r.h.m.flight().is_none());
    prop_assert!(r.h.m.queue().is_empty());
    prop_assert!(r.h.m.reload().is_none());
    prop_assert!(!r.h.m.load_outstanding());
    prop_assert_eq!(r.h.m.poll_timeout(), None);
    prop_assert!(!matches!(r.h.m.init().name(), "Loading" | "Recovering"));
    for (op, results) in &r.h.completions {
        prop_assert_eq!(results.len(), 1, "{:?} completed {:?}", op, results);
    }

    // Determinism: the same inputs give byte-identical outputs.
    let again = replay(&config, &r.trace);
    prop_assert_eq!(again.len(), r.log.len(), "replay output count");
    for (i, (a, b)) in r.log.iter().zip(&again).enumerate() {
        prop_assert_eq!(a, b, "replay diverged at output {}", i);
    }
    Ok(())
}

proptest! {
    #![proptest_config(super::proptest_config(256))]

    /// Every input kind interleaved on one machine keeps every invariant,
    /// completes every operation exactly once and is deterministic (see
    /// the module docs).
    #[test]
    fn whole_machine_invariants(
        config in arb_config(),
        steps in prop::collection::vec(arb_step(), 1..120),
    ) {
        run(config, steps)?;
    }
}
