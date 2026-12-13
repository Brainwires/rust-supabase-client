//! The single-flight refresh.
//!
//! The old client serialized refreshes on a fair tokio `Mutex`
//! (`refresh_lock`): one caller at a time held it across its HTTP request,
//! and every other caller waited in arrival order and then ran *its own*
//! decision against the state the previous holder had committed
//! (`refresh_stored_session_locked`, `refresh_session`'s three arms). This
//! module is that lock as data: [`Flight`] is the holder, [`Waiter`]s are the
//! queue, and [`TokenMachine::drain`] is the handover. On a successful
//! refresh every waiter of the stored chain finds the token rotated and gets
//! the new tokens without a request; after a transient failure the next
//! waiter sends its own request, as before.
//!
//! For grants the lock is also held while the refresh result is persisted
//! (`Stage::Persisting`): the new tokens become visible, and are handed
//! out, only once the driver reports the persist succeeded (brief §4).

use std::fmt;

use tracing::{debug, info, warn};

use super::{
    fill_expires_at, is_expired, should_refresh, AttemptId, AuthChangeEvent, AuthError, Held, Now,
    OpId, OpOk, Output, PersistId, RefreshError, TokenKind, TokenMachine, TokenSet,
};
use crate::error::AuthErrorCode;

/// Who asked for a refresh of the stored chain, and so how its outcome is
/// turned into a completion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Path {
    /// `get_session()`: `NoSession` is `Ok(None)`; another error returns the
    /// stored tokens if they have not expired.
    GetSession(OpId),
    /// `refresh_current_session()`: errors as they are.
    RefreshCurrent(OpId),
    /// `refresh_session(token)` on the stored or a spent token: errors as
    /// they are.
    RefreshWith(OpId),
    /// The `InitialSession` read: never fails, falls back to the stored
    /// tokens.
    InitialSession(OpId),
    /// `OAuthGrant::access_token()`: the stored token is returned on a
    /// transient failure while it has not expired and was not invalidated.
    AccessToken(OpId),
    /// `recover_session`'s refresh of the loaded tokens: the outcome is
    /// logged and initialization completes.
    Recover,
    /// A reload (`Command::Reload` / tab visibility) found the re-read
    /// tokens due: like `Recover`, the outcome is logged, and the `Reload`
    /// callers waiting in `reload_ops` complete with the current tokens.
    Reload,
    /// The auto-refresh loop (this generation of it): the outcome drives
    /// the backoff counters.
    Auto(u64),
}

impl Path {
    /// The caller's operation, if a caller is waiting.
    pub(crate) fn op(&self) -> Option<OpId> {
        match self {
            Path::GetSession(op)
            | Path::RefreshCurrent(op)
            | Path::RefreshWith(op)
            | Path::InitialSession(op)
            | Path::AccessToken(op) => Some(*op),
            Path::Recover | Path::Reload | Path::Auto(_) => None,
        }
    }
}

/// A caller waiting for the single-flight lock.
#[derive(Clone)]
pub(crate) enum Waiter {
    /// `refresh_stored_session_locked(used)`: refresh the stored chain if
    /// its token is still `used`; if it was rotated meanwhile, the stored
    /// tokens are the answer; if it is gone, `NoSession`.
    Stored {
        /// The refresh token the caller saw.
        used: String,
        /// Who is asking.
        path: Path,
    },
    /// `refresh_session(token)`'s decision, made once the lock is held.
    With {
        /// The caller.
        op: OpId,
        /// The token the caller holds.
        token: String,
    },
}

impl fmt::Debug for Waiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Waiter::Stored { path, .. } => f
                .debug_struct("Stored")
                .field("used", &"[redacted]")
                .field("path", path)
                .finish(),
            Waiter::With { op, .. } => f
                .debug_struct("With")
                .field("op", op)
                .field("token", &"[redacted]")
                .finish(),
        }
    }
}

/// The holder of the lock: what the in-flight request is for.
#[derive(Clone)]
pub(crate) enum Holder {
    /// A refresh of the stored chain's `used` token.
    Stored {
        /// The token sent.
        used: String,
        /// Who asked.
        path: Path,
    },
    /// `refresh_session`'s unknown-token arm: `token` was not the stored
    /// chain's when it was sent. Its result replaces the stored tokens,
    /// unless the chain held when it was sent (`start`) was cleared or
    /// replaced meanwhile, or a `Clear` ran while it was out
    /// (`Flight::cleared`): then it is discarded (`discarded_unknown`).
    /// Errors are returned as they are and clear nothing, unless the token
    /// has become the stored chain's meanwhile (`holder_of_rejection`).
    Unknown {
        /// The caller.
        op: OpId,
        /// The token sent.
        token: String,
        /// The stored chain's refresh token when the request was sent
        /// (auth-js's pre-fetch storage snapshot in `_callRefreshToken`):
        /// the result is committed only while the chain is still this one.
        /// `None` when nothing was held: no guard, as auth-js's `null`
        /// snapshot never fires.
        start: Option<String>,
    },
}

impl Holder {
    /// The refresh token this request spends.
    pub(crate) fn token(&self) -> &str {
        match self {
            Holder::Stored { used, .. } => used,
            Holder::Unknown { token, .. } => token,
        }
    }

    /// Who is waiting on this request.
    pub(crate) fn path(&self) -> Path {
        match self {
            Holder::Stored { path, .. } => *path,
            Holder::Unknown { op, .. } => Path::RefreshWith(*op),
        }
    }
}

impl fmt::Debug for Holder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Holder::Stored { path, .. } => f
                .debug_struct("Stored")
                .field("used", &"[redacted]")
                .field("path", path)
                .finish(),
            Holder::Unknown { op, start, .. } => f
                .debug_struct("Unknown")
                .field("op", op)
                .field("token", &"[redacted]")
                .field("start", &start.as_ref().map(|_| "[redacted]"))
                .finish(),
        }
    }
}

/// What the commit guard holds back until storage has been read again
/// (cross-tab mode, sessions): the refresh result, or the terminal
/// rejection of the stored chain.
pub(crate) enum Pending {
    /// The server issued `set` for the holder's token.
    Ok(TokenSet),
    /// The server rejected the holder's token for good.
    Terminal(AuthError),
}

impl fmt::Debug for Pending {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Pending::Ok(set) => f.debug_tuple("Ok").field(set).finish(),
            Pending::Terminal(err) => f.debug_tuple("Terminal").field(&err.to_string()).finish(),
        }
    }
}

/// The commit guard (auth-js `_callRefreshToken`: snapshot storage before
/// the request, read it again after; a changed slot discards the rotated
/// tokens). Here the snapshot is what the machine knew it had written:
/// the token the stored chain's request spent, or, for the unknown-token
/// arm, the chain held when the result arrived.
pub(crate) struct Verify {
    /// The refresh token storage is expected to hold; `None` when nothing
    /// was held (no guard, as in auth-js: a `null` snapshot never fires).
    pub snapshot: Option<String>,
    /// What is decided once storage has been read.
    pub pending: Pending,
    /// The `LoadStored` out was issued for this verify (or after it was
    /// registered). A read issued earlier may predate the refresh, so its
    /// result is not used: a new read goes out instead.
    pub fresh: bool,
}

impl fmt::Debug for Verify {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Verify")
            .field("snapshot", &self.snapshot.as_ref().map(|_| "[redacted]"))
            .field("pending", &self.pending)
            .field("fresh", &self.fresh)
            .finish()
    }
}

/// Where the in-flight work stands.
pub(crate) enum Stage {
    /// The `Refresh` is out.
    Requesting {
        /// Its attempt.
        attempt: AttemptId,
        /// The token it spends (the holder's); `check_invariants` compares
        /// it with the holder's.
        #[cfg_attr(not(test), allow(dead_code))]
        token: String,
    },
    /// Grants: the refresh produced `set`, whose `Persist` is out.
    Persisting {
        /// The persist. `set` is committed only while it is still the last
        /// storage write the machine emitted (`on_persisted`): any `Persist`
        /// allocated after it (a store, a clear, a load's removal of an
        /// unreadable value) supersedes it.
        id: PersistId,
        /// The new tokens, invisible until it succeeds.
        set: TokenSet,
    },
    /// Cross-tab mode: the result is in and storage is being read again
    /// before it is committed (or clears anything).
    Verifying(Verify),
}

impl fmt::Debug for Stage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Stage::Requesting { attempt, .. } => f
                .debug_struct("Requesting")
                .field("attempt", attempt)
                .field("token", &"[redacted]")
                .finish(),
            Stage::Persisting { id, set } => f
                .debug_struct("Persisting")
                .field("id", id)
                .field("set", set)
                .finish(),
            Stage::Verifying(verify) => f.debug_tuple("Verifying").field(verify).finish(),
        }
    }
}

/// The single-flight lock, held.
#[derive(Debug)]
pub(crate) struct Flight {
    /// What the request is for.
    pub holder: Holder,
    /// Request out, (grants) persist out, or (cross-tab) storage read out.
    pub stage: Stage,
    /// A `Clear` ran while this flight was out (auth-js's
    /// `_sessionRemovalEpoch`): an unknown-arm result is then discarded
    /// instead of resurrecting the cleared session. The stored arm needs no
    /// flag: its "still current" check sees the chain gone.
    pub cleared: bool,
}

impl Flight {
    /// The attempt of the request in flight, if the request is still out.
    pub(crate) fn attempt(&self) -> Option<AttemptId> {
        match &self.stage {
            Stage::Requesting { attempt, .. } => Some(*attempt),
            Stage::Persisting { .. } | Stage::Verifying(_) => None,
        }
    }

    /// The persist in flight, if the refresh result is being persisted.
    pub(crate) fn persist(&self) -> Option<PersistId> {
        match &self.stage {
            Stage::Requesting { .. } | Stage::Verifying(_) => None,
            Stage::Persisting { id, .. } => Some(*id),
        }
    }

    /// The commit guard, if the result waits for a storage read.
    #[cfg(test)]
    pub(crate) fn verify(&self) -> Option<&Verify> {
        match &self.stage {
            Stage::Verifying(verify) => Some(verify),
            Stage::Requesting { .. } | Stage::Persisting { .. } => None,
        }
    }
}

/// How a refresh of the stored chain ended, for the path that asked.
pub(crate) enum Outcome {
    /// The new tokens, or the newer stored tokens when the chain was rotated
    /// or replaced meanwhile (both `Ok(session)` in the old code).
    Tokens(TokenSet),
    /// The tokens are gone (signed out before or during the request).
    NoSession,
    /// The request failed; `terminal` says whether the token was rejected
    /// for good (for a grant whose chain was revoked by it, `err` is already
    /// the `GrantRevoked` error).
    Failed {
        /// The error.
        err: AuthError,
        /// Terminal or transient.
        terminal: bool,
    },
    /// Grants: the refresh succeeded but its persist failed; the new tokens
    /// are held back and the op fails with the persist error.
    PersistFailed(AuthError),
    /// Grants: the client's authentication was rejected
    /// (`AuthError::OAuthClientAuthFailed`); the tokens are kept, the op
    /// fails at once (no stale fallback).
    ClientAuth(AuthError),
}

/// Classify a refresh error the way the old `is_invalid_refresh_token` did
/// (a 400 / 401 / 403 / 404 whose code or message says the refresh token is
/// no good), with the grant-specific rules: `unauthorized_client` is
/// terminal too, and a rejected client authentication (`invalid_client`,
/// GoTrue's `invalid_credentials`, or any other 401 from `/oauth/token`) is
/// [`RefreshError::ClientAuth`]. Everything else is transient.
pub(crate) fn classify_refresh_error(kind: TokenKind, err: AuthError) -> RefreshError {
    if crate::client::is_invalid_refresh_token(&err) {
        return RefreshError::Terminal(err);
    }
    if kind != TokenKind::OAuthGrant {
        return RefreshError::Transient(err);
    }
    let code = match &err {
        AuthError::Api {
            error_code: Some(AuthErrorCode::Unknown(code)),
            ..
        } => Some(code.as_str()),
        AuthError::Api {
            error_code: Some(AuthErrorCode::InvalidCredentials),
            ..
        } => Some("invalid_credentials"),
        _ => None,
    };
    match (err.status(), code) {
        (Some(400 | 401 | 403 | 404), Some("unauthorized_client")) => RefreshError::Terminal(err),
        (Some(400 | 401), Some("invalid_client" | "invalid_credentials")) | (Some(401), _) => {
            RefreshError::ClientAuth(err)
        }
        _ => RefreshError::Transient(err),
    }
}

impl TokenMachine {
    /// Allocate an `AttemptId`.
    fn next_attempt_id(&mut self) -> AttemptId {
        let id = AttemptId(self.next_attempt);
        self.next_attempt = self.next_attempt.wrapping_add(1);
        id
    }

    /// Allocate a `PersistId`.
    pub(crate) fn next_persist_id(&mut self) -> PersistId {
        let id = PersistId(self.next_persist);
        self.next_persist = self.next_persist.wrapping_add(1);
        id
    }

    /// Queue a caller behind the lock and run as many decisions as the lock
    /// allows (`refresh_lock.lock().await`).
    pub(crate) fn enqueue(&mut self, now: Now, waiter: Waiter) {
        self.queue.push_back(waiter);
        self.drain(now);
    }

    /// While the lock is free, let the next waiter decide; the first one
    /// that sends a request takes the lock.
    pub(super) fn drain(&mut self, now: Now) {
        while self.flight.is_none() {
            let Some(waiter) = self.queue.pop_front() else {
                break;
            };
            match waiter {
                Waiter::Stored { used, path } => self.decide_stored(now, used, path),
                Waiter::With { op, token } => self.decide_with(now, op, token),
            }
        }
    }

    /// `refresh_stored_session_locked(used)`, lock held.
    fn decide_stored(&mut self, now: Now, used: String, path: Path) {
        let outcome = match &self.tokens {
            None => Some(Outcome::NoSession),
            Some(set) if set.refresh_token != used => Some(Outcome::Tokens(set.clone())),
            Some(_) => None,
        };
        if let Some(outcome) = outcome {
            self.resolve(now, path, outcome);
            return;
        }
        // Grants: after a client-authentication failure nobody re-sends the
        // request until it is reset (a store, `Invalidate`, a new
        // `AccessToken`): the callers queued on it fail as it did.
        if let Some(info) = &self.client_auth_failed {
            let err = info.to_client_auth_error();
            self.resolve(now, path, Outcome::ClientAuth(err));
            return;
        }
        // Grants: a successor whose persist failed is persisted again
        // instead of spending the (already rotated) token once more.
        if let Some(held) = self.held.take_if(|held| held.spent == used) {
            self.start_persist(now, Holder::Stored { used, path }, held.set);
            return;
        }
        self.start_refresh(Holder::Stored { used, path });
    }

    /// `refresh_session(token)`'s decision, lock held: the stored token
    /// refreshes the chain; a spent one returns the stored tokens
    /// (refreshing them with their own token if due); any other token is
    /// sent.
    fn decide_with(&mut self, now: Now, op: OpId, token: String) {
        let spent = self.tokens.is_some() && self.is_spent(&token);
        let margin = self.margin();
        match &self.tokens {
            Some(set) if set.refresh_token == token => {
                self.decide_stored(now, token, Path::RefreshWith(op));
            }
            Some(set) if spent => {
                if should_refresh(set, margin, now) {
                    let used = set.refresh_token.clone();
                    self.decide_stored(now, used, Path::RefreshWith(op));
                } else {
                    let current = set.clone();
                    self.complete(op, Ok(OpOk::Tokens(current)));
                }
            }
            _ => {
                let start = self.tokens.as_ref().map(|s| s.refresh_token.clone());
                if let Some(held) = self.held.take_if(|held| held.spent == token) {
                    self.start_persist(now, Holder::Unknown { op, token, start }, held.set);
                    return;
                }
                self.start_refresh(Holder::Unknown { op, token, start });
            }
        }
    }

    /// Take the lock and send the request.
    fn start_refresh(&mut self, holder: Holder) {
        let attempt = self.next_attempt_id();
        let token = holder.token().to_string();
        self.flight = Some(Flight {
            holder,
            stage: Stage::Requesting {
                attempt,
                token: token.clone(),
            },
            cleared: false,
        });
        self.emit(Output::Refresh {
            attempt,
            refresh_token: token,
        });
    }

    /// Grants: keep the lock while `set` is persisted. A set that cannot be
    /// serialized fails the holder at once (the tokens are held).
    fn start_persist(&mut self, now: Now, holder: Holder, set: TokenSet) {
        let value = match set.stored_json() {
            Ok(json) => json,
            Err(err) => {
                self.held = Some(Held {
                    spent: holder.token().to_string(),
                    set,
                });
                self.resolve(
                    now,
                    holder.path(),
                    Outcome::PersistFailed(AuthError::Serialization(err)),
                );
                return;
            }
        };
        let id = self.next_persist_id();
        self.flight = Some(Flight {
            holder,
            stage: Stage::Persisting { id, set },
            cleared: false,
        });
        self.emit(Output::Persist {
            id,
            value: Some(value),
        });
    }

    /// The outcome of the request in flight.
    pub(crate) fn on_refresh_done(
        &mut self,
        now: Now,
        attempt: AttemptId,
        result: Result<TokenSet, RefreshError>,
    ) {
        if self.flight.as_ref().and_then(Flight::attempt) != Some(attempt) {
            debug!(
                ?attempt,
                "refresh result for an attempt nobody waits for; dropped"
            );
            return;
        }
        let Some(flight) = self.flight.take() else {
            return;
        };
        match result {
            Ok(mut set) => {
                fill_expires_at(&mut set, now);
                if let Some(op) = self.discarded_unknown(&flight) {
                    self.complete_discarded(op);
                } else if self.kind == TokenKind::OAuthGrant {
                    match flight.holder {
                        // The chain the request was for is gone (cleared,
                        // revoked) or replaced: its result is written
                        // nowhere, so storage never resurrects a signed-out
                        // grant, and the caller gets what the in-memory
                        // checks give it (the newer tokens, or nothing).
                        Holder::Stored { used, path }
                            if !self
                                .tokens
                                .as_ref()
                                .is_some_and(|s| s.refresh_token == used) =>
                        {
                            let outcome = match &self.tokens {
                                Some(s) => Outcome::Tokens(s.clone()),
                                None => Outcome::NoSession,
                            };
                            self.resolve(now, path, outcome);
                        }
                        // Visible only once persisted.
                        holder => self.start_persist(now, holder, set),
                    }
                } else if self.cross_tab {
                    // Committed only once storage has been read again.
                    self.start_verify(flight.holder, Pending::Ok(set));
                } else {
                    self.commit_result(now, flight.holder, set);
                }
            }
            Err(err) if err.is_client_auth() => {
                let info = super::RevokedInfo::of(&err.into_inner());
                match self.holder_of_rejection(flight.holder) {
                    Holder::Stored { used, path } => {
                        // Remembered only while the rejected chain is the
                        // stored one.
                        if self
                            .tokens
                            .as_ref()
                            .is_some_and(|s| s.refresh_token == used)
                        {
                            self.client_auth_failed = Some(info.clone());
                        }
                        self.resolve(now, path, Outcome::ClientAuth(info.to_client_auth_error()));
                    }
                    Holder::Unknown { op, .. } => {
                        self.complete(op, Err(info.to_client_auth_error()))
                    }
                }
            }
            Err(err) => {
                let terminal = err.is_terminal();
                let err = err.into_inner();
                match self.holder_of_rejection(flight.holder) {
                    Holder::Stored { used, path } if terminal && self.cross_tab => {
                        // Cleared only if storage still holds the rejected
                        // chain (another tab may have rotated it).
                        self.start_verify(Holder::Stored { used, path }, Pending::Terminal(err));
                    }
                    Holder::Stored { used, path } => {
                        // Terminal: the chain is cleared (session) or
                        // revoked (grant) if it is still the one rejected.
                        let err = if terminal {
                            self.clear_terminal(&used, err)
                        } else {
                            err
                        };
                        self.resolve(now, path, Outcome::Failed { err, terminal });
                    }
                    // The token is not the stored chain's: nothing to clear.
                    Holder::Unknown { op, .. } => self.complete(op, Err(err)),
                }
            }
        }
        self.drain(now);
    }

    /// The holder of a rejected request, settled against the tokens held
    /// now. The unknown arm's token may have become the stored chain's
    /// while the request was out (a store, or an adoption from another tab,
    /// of the same tokens): the rejection is then the stored chain's and is
    /// handled as one, exactly as `refresh_session(token)` would have been
    /// had the tokens been stored before the call (`decide_with`). A
    /// terminal error so clears the session / revokes the grant (under the
    /// commit guard in cross-tab mode) instead of leaving the dead token
    /// stored for the next waiter to send again (invariant 3), and a
    /// client-authentication failure pauses the chain. Any other holder is
    /// returned as it is.
    fn holder_of_rejection(&self, holder: Holder) -> Holder {
        match holder {
            Holder::Unknown { op, token, .. }
                if self
                    .tokens
                    .as_ref()
                    .is_some_and(|s| s.refresh_token == token) =>
            {
                Holder::Stored {
                    used: token,
                    path: Path::RefreshWith(op),
                }
            }
            holder => holder,
        }
    }

    /// Whether `flight`'s result, if it is an unknown-arm request's, must be
    /// discarded instead of committed: a `Clear` ran while the request (or
    /// its persist / guard read) was out, or the chain held when it was
    /// sent is gone or replaced (auth-js's commit guard in
    /// `_callRefreshToken`: a non-null pre-fetch snapshot that was cleared
    /// or rotated under the request discards the rotated tokens; its
    /// `_sessionRemovalEpoch` catches a removal during the save). Nothing
    /// held at the start and no clear: the result is installed, as auth-js
    /// does with a `null` snapshot. Returns the caller to complete.
    ///
    /// The null-snapshot rule covers the request window only. A grant's
    /// persist window is stricter (`on_persisted`): a result whose `Persist`
    /// was superseded by a later storage write (a store, a clear, a load's
    /// removal of an unreadable value) is discarded there even with a
    /// `None` start, or memory would hold it while storage holds the newer
    /// write.
    pub(super) fn discarded_unknown(&self, flight: &Flight) -> Option<OpId> {
        let Holder::Unknown { op, start, .. } = &flight.holder else {
            return None;
        };
        let current = self.tokens.as_ref().map(|s| s.refresh_token.as_str());
        let replaced = start.is_some() && current != start.as_deref();
        (flight.cleared || replaced).then_some(*op)
    }

    /// Complete the caller of a discarded unknown-arm result with what the
    /// stored arm gives a caller whose chain was replaced or cleared under
    /// its request: the tokens held now, or `NoSession` (`GrantRevoked` for
    /// a revoked grant). The result is written nowhere, and the spent
    /// history is left as the clear or store left it.
    pub(super) fn complete_discarded(&mut self, op: OpId) {
        debug!("discarding the result of refresh_session(token): the session was cleared or replaced while the request was out");
        let result = match &self.tokens {
            Some(set) => Ok(OpOk::Tokens(set.clone())),
            None => Err(self.no_tokens_error()),
        };
        self.complete(op, result);
    }

    /// Cross-tab mode: keep the lock while storage is read again, then
    /// decide `pending` against what it holds (`on_verify_loaded`).
    fn start_verify(&mut self, holder: Holder, pending: Pending) {
        let snapshot = match &holder {
            // The request spent the stored chain's token: storage held it.
            Holder::Stored { used, .. } => Some(used.clone()),
            // The unknown-token arm: storage is expected to hold what the
            // machine holds (its own last write), if anything.
            Holder::Unknown { .. } => self.tokens.as_ref().map(|t| t.refresh_token.clone()),
        };
        // A read already out may predate the refresh: it is not used.
        let fresh = self.request_load();
        self.flight = Some(Flight {
            holder,
            stage: Stage::Verifying(Verify {
                snapshot,
                pending,
                fresh,
            }),
            cleared: false,
        });
    }

    /// The outcome of a grant's refresh-result persist.
    ///
    /// The last-write rule: the result is committed only if its `Persist`
    /// is still the last storage write the machine emitted when
    /// `persisted(Ok)` arrives. A `Persist` emitted after it (a store, a
    /// clear, a load's removal of an unreadable value) landed in storage
    /// after it, so committing would leave memory and storage holding
    /// different tokens. A superseded result is
    /// - for the unknown arm, discarded (`complete_discarded`), even when
    ///   nothing was held when the request was sent (the null-snapshot rule
    ///   is for the request window only);
    /// - for the stored chain, not committed (`resolve_superseded`).
    ///
    /// A lazy load that reads the result back from storage emits no
    /// `Persist`, so it does not supersede it: the result is committed.
    /// Independently of the persist outcome, an unknown-arm result is
    /// discarded when `discarded_unknown` says so. A failed persist that
    /// is not discarded holds the result for a retry, as before.
    pub(crate) fn on_persisted(&mut self, now: Now, id: PersistId, result: Result<(), AuthError>) {
        if self.flight.as_ref().and_then(Flight::persist) != Some(id) {
            // A session persist (fire-and-forget), or an unknown id.
            return;
        }
        let Some(flight) = self.flight.take() else {
            return;
        };
        // Some `Persist` was allocated after this one.
        let superseded = self.next_persist != id.0.wrapping_add(1);
        // Cleared or replaced while the persist was out: the result is
        // dropped (not held for a retry either), whatever the persist did.
        let discarded = self.discarded_unknown(&flight).or(match &flight.holder {
            Holder::Unknown { op, .. } if superseded && result.is_ok() => Some(*op),
            _ => None,
        });
        let Flight {
            holder,
            stage: Stage::Persisting { set, .. },
            ..
        } = flight
        else {
            return;
        };
        match (discarded, result) {
            (Some(op), _) => self.complete_discarded(op),
            (None, Ok(())) if superseded => self.resolve_superseded(now, holder, set),
            (None, Ok(())) => self.commit_result(now, holder, set),
            (None, Err(err)) => {
                self.held = Some(Held {
                    spent: holder.token().to_string(),
                    set,
                });
                self.resolve(now, holder.path(), Outcome::PersistFailed(err));
            }
        }
        self.drain(now);
    }

    /// A stored-chain result whose `Persist` was superseded by a later
    /// storage write: it is not committed, and the caller gets what
    /// `commit_result` gives when the chain was replaced or cleared under
    /// the request (the tokens held now, or `NoSession`). If the chain held
    /// is still `used`, the later write kept its refresh token (a store of
    /// the same chain): the server has rotated `used`, so it is remembered
    /// as spent and `set` is held as its successor, exactly as after a
    /// failed persist, so the next refresh of the chain persists `set`
    /// again instead of sending the dead `used` (GoTrue's reuse detection
    /// would revoke the chain). If the result itself is held (read back by
    /// the lazy load, then written again), the chain goes on from `used` as
    /// in `commit_result`.
    fn resolve_superseded(&mut self, now: Now, holder: Holder, set: TokenSet) {
        let Holder::Stored { used, path } = holder else {
            // The unknown arm is discarded by the caller.
            return;
        };
        debug!("refresh result superseded by a later storage write while its persist was out; not committed");
        let outcome = match &self.tokens {
            Some(s) if s.refresh_token == set.refresh_token => {
                let held = s.clone();
                self.remember_spent(&used);
                Outcome::Tokens(held)
            }
            Some(s) if s.refresh_token == used => {
                let current = s.clone();
                self.remember_spent(&used);
                self.held = Some(Held { spent: used, set });
                Outcome::Tokens(current)
            }
            Some(s) => Outcome::Tokens(s.clone()),
            None => Outcome::NoSession,
        };
        self.resolve(now, path, outcome);
    }

    /// Commit a refresh result (already persisted for grants) under the
    /// "still current" checks, then resolve the holder.
    pub(super) fn commit_result(&mut self, now: Now, holder: Holder, set: TokenSet) {
        let persist = self.kind != TokenKind::OAuthGrant;
        match holder {
            Holder::Stored { used, path } => {
                let outcome = match &self.tokens {
                    Some(s) if s.refresh_token == used => {
                        self.commit_refresh(set.clone(), &used, persist);
                        Outcome::Tokens(set)
                    }
                    // The result itself is already held: a grant persists
                    // it before it is visible, and the lazy load (out since
                    // before the chain was stored, then cleared under the
                    // request) read it back from storage as a new chain.
                    // The chain goes on from `used`, which is remembered as
                    // spent like any rotation, so it is never sent again
                    // (a `refresh_session(used)` gets these tokens).
                    Some(s) if s.refresh_token == set.refresh_token => {
                        let held = s.clone();
                        self.remember_spent(&used);
                        Outcome::Tokens(held)
                    }
                    // Replaced while the request was in flight: keep the
                    // newer one.
                    Some(s) => Outcome::Tokens(s.clone()),
                    // Signed out while the request was in flight: do not
                    // resurrect.
                    None => Outcome::NoSession,
                };
                self.resolve(now, path, outcome);
            }
            Holder::Unknown { op, token, .. } => {
                let set = if persist {
                    self.store_spending(now, set, AuthChangeEvent::TokenRefreshed, Some(&token))
                } else {
                    self.store_spending_persisted(now, set, &token)
                };
                self.complete(op, Ok(OpOk::Tokens(set)));
            }
        }
    }

    /// Turn a refresh outcome into the completion (or bookkeeping) of the
    /// path that asked.
    pub(super) fn resolve(&mut self, now: Now, path: Path, outcome: Outcome) {
        match path {
            Path::GetSession(op) => {
                let result = match outcome {
                    Outcome::Tokens(set) => Ok(OpOk::Current(Some(set))),
                    Outcome::NoSession => Ok(OpOk::Current(None)),
                    Outcome::ClientAuth(err) => Err(err),
                    Outcome::Failed { err, .. } | Outcome::PersistFailed(err) => {
                        match &self.tokens {
                            // The stored tokens still work while they have
                            // not actually expired (and were not invalidated).
                            Some(stored) if !is_expired(stored, now) && !self.invalidated => {
                                Ok(OpOk::Current(Some(stored.clone())))
                            }
                            _ => Err(err),
                        }
                    }
                };
                self.complete(op, result);
            }
            Path::InitialSession(op) => {
                let result = match outcome {
                    Outcome::Tokens(set) => Some(set),
                    Outcome::NoSession => None,
                    // Refresh failed (network, ...): report what is stored.
                    Outcome::Failed { .. } | Outcome::PersistFailed(_) | Outcome::ClientAuth(_) => {
                        self.tokens.clone()
                    }
                };
                self.complete(op, Ok(OpOk::Current(result)));
            }
            Path::RefreshCurrent(op) | Path::RefreshWith(op) => {
                let result = match outcome {
                    Outcome::Tokens(set) => Ok(OpOk::Tokens(set)),
                    Outcome::NoSession => Err(self.no_tokens_error()),
                    Outcome::Failed { err, .. }
                    | Outcome::PersistFailed(err)
                    | Outcome::ClientAuth(err) => Err(err),
                };
                self.complete(op, result);
            }
            Path::AccessToken(op) => {
                let result = match outcome {
                    Outcome::Tokens(set) => Ok(OpOk::AccessToken(set.access_token)),
                    Outcome::NoSession => Err(self.no_tokens_error()),
                    Outcome::Failed {
                        err,
                        terminal: false,
                    } => match &self.tokens {
                        // Transient: the stored token still works while it
                        // has not expired (and was not invalidated).
                        Some(s) if !is_expired(s, now) && !self.invalidated => {
                            Ok(OpOk::AccessToken(s.access_token.clone()))
                        }
                        _ => Err(err),
                    },
                    Outcome::Failed { err, .. }
                    | Outcome::PersistFailed(err)
                    | Outcome::ClientAuth(err) => Err(err),
                };
                self.complete(op, result);
            }
            Path::Recover => {
                match &outcome {
                    Outcome::Tokens(_) | Outcome::NoSession => {}
                    Outcome::Failed {
                        err,
                        terminal: true,
                    } => {
                        info!(error = %err, "stored auth session can no longer be refreshed");
                    }
                    Outcome::Failed { err, .. }
                    | Outcome::PersistFailed(err)
                    | Outcome::ClientAuth(err) => {
                        warn!(error = %err, "could not refresh the stored auth session; keeping it for a later retry");
                    }
                }
                self.finish_recover(now);
            }
            Path::Reload => {
                match &outcome {
                    Outcome::Tokens(_) | Outcome::NoSession => {}
                    Outcome::Failed {
                        err,
                        terminal: true,
                    } => {
                        info!(error = %err, "re-read auth session can no longer be refreshed");
                    }
                    Outcome::Failed { err, .. }
                    | Outcome::PersistFailed(err)
                    | Outcome::ClientAuth(err) => {
                        warn!(error = %err, "could not refresh the re-read auth session; keeping it for a later retry");
                    }
                }
                // Like `Initialize`: the callers get what is held now.
                let current = self.tokens.clone();
                for op in std::mem::take(&mut self.reload_ops) {
                    self.complete(op, Ok(OpOk::Current(current.clone())));
                }
            }
            Path::Auto(generation) => self.on_auto_outcome(now, generation, &outcome),
        }
    }
}
