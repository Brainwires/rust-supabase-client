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
//!   tokens are stored.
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
    Command, MachineConfig, Now, OpId, Output, PersistId, RefreshError, RevokedReason, TokenKind,
    TokenMachine, TokenSet,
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
    Empty,
    Valid(Expiry),
    Garbage,
    Err,
}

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
        Just(Load::Empty),
        arb_expiry().prop_map(Load::Valid),
        Just(Load::Garbage),
        Just(Load::Err),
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
    ]
}

fn arb_config() -> impl Strategy<Value = MachineConfig> {
    prop_oneof![
        Just(MachineConfig::user_session()),
        (1u64..120).prop_map(|margin| MachineConfig::oauth_grant(Duration::from_secs(margin))),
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
    /// A grant was revoked and no tokens were stored since.
    revoked: bool,
}

impl Run {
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

    /// The in-flight refresh succeeded with a fresh set.
    fn answer_ok(
        &mut self,
        attempt: AttemptId,
        token: String,
        expiry: Expiry,
    ) -> Result<(), TestCaseError> {
        let set = self.fresh_set(expiry);
        self.h.in_flight = None;
        self.last_ok_token = Some(token);
        self.feed(Rec::RefreshDone(attempt, RecAnswer::Ok(set)))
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
                prop_assert!(self.h.m.is_auto_refresh_running());
                prop_assert_eq!(self.h.m.poll_timeout(), Some(now + ms(interval_ms)));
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
                    self.answer_ok(attempt, token, expiry)?;
                }
                (Some((attempt, token)), answer) => {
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
                    Load::Empty => Ok(None),
                    Load::Valid(expiry) => {
                        let set = self.fresh_set(expiry);
                        Ok(Some(set.stored_json().unwrap()))
                    }
                    Load::Garbage => Ok(Some("{not json".to_string())),
                    Load::Err => Err("get failed".to_string()),
                };
                if self.h.load_pending {
                    self.h.load_pending = false;
                    self.h.note_load_result(result.is_ok());
                    self.feed(Rec::Loaded(result))?;
                } else {
                    self.silent(Rec::Loaded(result), "a stray storage result")?;
                }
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
                    self.h.note_persisted(ok);
                    persisted_ok = ok && awaited;
                    refresh_commit = persisted_ok;
                    if awaited {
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
                    self.h.load_pending = false;
                    self.h.note_load_result(true);
                    self.feed(Rec::Loaded(Ok(None)))?;
                } else if let Some(id) = self.h.m.flight().and_then(|f| f.persist()) {
                    self.h.pending_persists.retain(|(p, _)| *p != id);
                    self.h.note_persisted(true);
                    persisted_ok = true;
                    refresh_commit = true;
                    self.feed(Rec::Persisted(id, true))?;
                }
            }
        }
        self.update_model(rt_before, store, refresh_commit, outputs_before)?;

        // The stored tokens change only through a reported commit: a
        // `Persist` of them (sessions, and grant stores), or the awaited
        // `persisted(Ok)` of a grant refresh.
        let tokens_after = snapshot(&self.h).tokens;
        if tokens_after != tokens_before {
            let persisted_now = self.h.pending_persists.len() > persists_before;
            let loaded = self.h.m.init().name() != "NotLoaded" && tokens_before.is_none();
            prop_assert!(
                persisted_now || persisted_ok || loaded,
                "tokens changed from {:?} to {:?} without a commit",
                tokens_before,
                tokens_after
            );
        }
        Ok(())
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
        } else if changed && refresh_commit {
            // The commit of a refresh result: of the stored chain (the token
            // it spent is remembered) or of an unknown token (a new chain,
            // with that token spent).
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
        revoked: false,
    };
    for step in steps {
        r.step(step)?;
    }

    // Flush: answer whatever is outstanding until the machine is idle. Each
    // answer resolves at least one waiter, so this ends.
    let mut rounds = 0;
    loop {
        rounds += 1;
        prop_assert!(rounds < 10_000, "flush does not converge");
        if let Some((attempt, token)) = r.h.in_flight.clone() {
            r.answer_ok(attempt, token, Expiry::Fresh)?;
        } else if r.h.load_pending {
            r.h.load_pending = false;
            r.h.note_load_result(true);
            r.feed(Rec::Loaded(Ok(None)))?;
        } else if let Some(id) = r.h.m.flight().and_then(|f| f.persist()) {
            r.h.pending_persists.retain(|(p, _)| *p != id);
            r.h.note_persisted(true);
            r.feed(Rec::Persisted(id, true))?;
        } else {
            break;
        }
    }
    r.command(Rec::StopAuto)?;
    prop_assert!(r.h.m.flight().is_none());
    prop_assert!(r.h.m.queue().is_empty());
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
