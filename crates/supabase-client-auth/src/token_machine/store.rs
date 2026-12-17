//! The stored tokens: conversions, expiry arithmetic, the spent refresh-token
//! history, the commit primitives (`commit_session`,
//! `commit_refreshed_session`, `store_session_spending`, `clear_session_if`,
//! `emit_signed_out` of the old client) and the lazy storage load
//! (`initialize` / `recover_session`).

use std::collections::VecDeque;
use std::fmt;
use std::time::Duration;

use serde::Deserialize;
use sha2::{Digest, Sha256};
use tracing::{debug, warn};

use super::{
    unix_secs, AuthChangeEvent, AuthError, AuthStateChange, Change, ClearReason, Command,
    GrantPayload, Init, Now, OpId, OpOk, Output, Path, PersistId, RevokedReason, Session,
    TokenKind, TokenMachine, TokenPayload, TokenSet, UnixTime, Waiter,
};

/// How many spent refresh tokens of the current chain are remembered.
pub(crate) const SPENT_REFRESH_TOKEN_HISTORY: usize = 16;

/// SHA-256 digest of a refresh token; the history keeps these, never the
/// tokens themselves.
pub(crate) type RefreshTokenDigest = [u8; 32];

/// Digest `token`.
pub(crate) fn refresh_token_digest(token: &str) -> RefreshTokenDigest {
    Sha256::digest(token.as_bytes()).into()
}

/// Grants: tokens a refresh produced whose `Persist` failed. They are the
/// successor of the stored tokens (`spent` is the stored refresh token they
/// were obtained with), kept until a persist of them succeeds.
#[derive(Clone)]
pub(crate) struct Held {
    /// The tokens.
    pub set: TokenSet,
    /// The refresh token they were obtained with.
    pub spent: String,
}

impl fmt::Debug for Held {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Held")
            .field("set", &self.set)
            .field("spent", &"[redacted]")
            .finish()
    }
}

/// The `Clear`s issued while a storage load was in flight. The load's
/// result is decided against them when it arrives: an explicit clear
/// discards whatever was loaded (the clear already removed it from storage),
/// and a sign-out discards the loaded tokens if they are the signed-out
/// token's (and removes them from storage, which the sign-out found nothing
/// to remove). Before this (0.5.2 and earlier) the loaded session was
/// installed after the clear and resurrected it.
#[derive(Debug, Default)]
pub(crate) struct LoadClears {
    /// `Clear { Explicit }` happened.
    pub explicit: bool,
    /// The access tokens of the `Clear { SignedOut }`s that found nothing
    /// stored.
    pub signed_out: Vec<String>,
}

impl LoadClears {
    /// Whether the loaded `set` must be discarded.
    fn discards(&self, set: &TokenSet) -> bool {
        self.explicit || self.signed_out.contains(&set.access_token)
    }
}

/// The persisted shape of a grant's tokens.
#[derive(Deserialize)]
struct StoredGrant {
    access_token: String,
    refresh_token: String,
    #[serde(default)]
    expires_in: i64,
    #[serde(default)]
    expires_at: Option<UnixTime>,
    #[serde(default = "bearer")]
    token_type: String,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    id_token: Option<String>,
}

fn bearer() -> String {
    "bearer".to_string()
}

// ── Expiry arithmetic (exact parity with the old free functions) ──────────────

/// GoTrue does not always send `expires_at`; derive it from `expires_in`
/// (`fill_expires_at`). Saturating, so a huge `expires_in` cannot panic.
pub(crate) fn fill_expires_at(set: &mut TokenSet, now: Now) {
    if set.expires_at.is_none() {
        set.expires_at = Some(unix_secs(now).saturating_add(set.expires_in.max(0)));
    }
}

/// Whether the tokens expire within `margin` of `now` (or already have).
/// Tokens without `expires_at` never do, as before.
pub(crate) fn should_refresh(set: &TokenSet, margin: Duration, now: Now) -> bool {
    let margin = i64::try_from(margin.as_secs()).unwrap_or(i64::MAX);
    set.expires_at
        .is_some_and(|exp| exp.saturating_sub(unix_secs(now)) < margin)
}

/// Whether the access token has expired (no margin).
pub(crate) fn is_expired(set: &TokenSet, now: Now) -> bool {
    set.expires_at.is_some_and(|exp| exp <= unix_secs(now))
}

// ── TokenSet ──────────────────────────────────────────────────────────────────

impl TokenSet {
    /// A session's tokens.
    pub(crate) fn from_session(session: Session) -> Self {
        Self {
            access_token: session.access_token.clone(),
            refresh_token: session.refresh_token.clone(),
            expires_in: session.expires_in,
            expires_at: session.expires_at,
            payload: TokenPayload::UserSession(Box::new(session)),
        }
    }

    /// A grant's tokens.
    pub(crate) fn grant(
        access_token: impl Into<String>,
        refresh_token: impl Into<String>,
        expires_in: i64,
        expires_at: Option<UnixTime>,
        payload: GrantPayload,
    ) -> Self {
        Self {
            access_token: access_token.into(),
            refresh_token: refresh_token.into(),
            expires_in,
            expires_at,
            payload: TokenPayload::OAuthGrant(payload),
        }
    }

    /// Which kind of tokens these are.
    #[allow(dead_code)] // phase 3: `OAuthGrant`
    pub(crate) fn kind(&self) -> TokenKind {
        match self.payload {
            TokenPayload::UserSession(_) => TokenKind::UserSession,
            TokenPayload::OAuthGrant(_) => TokenKind::OAuthGrant,
        }
    }

    /// The `Session` these tokens are (user and token type from the
    /// payload, token fields from the set), or `None` for a grant.
    pub(crate) fn to_session(&self) -> Option<Session> {
        match &self.payload {
            TokenPayload::UserSession(session) => {
                let mut session = (**session).clone();
                session.access_token = self.access_token.clone();
                session.refresh_token = self.refresh_token.clone();
                session.expires_in = self.expires_in;
                session.expires_at = self.expires_at;
                Some(session)
            }
            TokenPayload::OAuthGrant(_) => None,
        }
    }

    /// What `Persist` writes: the `Session` JSON (exactly as the old
    /// `persist` wrote it), or the grant record.
    pub(crate) fn stored_json(&self) -> Result<String, serde_json::Error> {
        match &self.payload {
            TokenPayload::UserSession(_) => {
                let session = self.to_session().expect("a session payload");
                serde_json::to_string(&session)
            }
            TokenPayload::OAuthGrant(payload) => serde_json::to_string(&serde_json::json!({
                "access_token": self.access_token,
                "refresh_token": self.refresh_token,
                "expires_in": self.expires_in,
                "expires_at": self.expires_at,
                "token_type": payload.token_type,
                "scope": payload.scope,
                "id_token": payload.id_token,
            })),
        }
    }

    /// Parse what `LoadStored` returned.
    pub(crate) fn from_stored_json(kind: TokenKind, raw: &str) -> Result<Self, serde_json::Error> {
        match kind {
            TokenKind::UserSession => {
                let session: Session = serde_json::from_str(raw)?;
                Ok(Self::from_session(session))
            }
            TokenKind::OAuthGrant => {
                let stored: StoredGrant = serde_json::from_str(raw)?;
                Ok(Self::grant(
                    stored.access_token,
                    stored.refresh_token,
                    stored.expires_in,
                    stored.expires_at,
                    GrantPayload {
                        token_type: stored.token_type,
                        scope: stored.scope,
                        id_token: stored.id_token,
                    },
                ))
            }
        }
    }
}

// ── Commit primitives ─────────────────────────────────────────────────────────

impl TokenMachine {
    /// Remember `token` as rotated away from, dropping the oldest entry
    /// once the history is full (`remember_spent_refresh_token`).
    pub(crate) fn remember_spent(&mut self, token: &str) {
        let digest = refresh_token_digest(token);
        if self.spent.contains(&digest) {
            return;
        }
        while self.spent.len() >= SPENT_REFRESH_TOKEN_HISTORY {
            self.spent.pop_front();
        }
        self.spent.push_back(digest);
    }

    /// `commit_session`: replace the tokens. Unless `set` keeps the stored
    /// refresh token (a user update), a new chain starts and the spent
    /// history is cleared.
    pub(super) fn commit_tokens(&mut self, set: Option<TokenSet>) {
        let same_chain = matches!(
            (self.tokens.as_ref(), set.as_ref()),
            (Some(old), Some(new)) if old.refresh_token == new.refresh_token
        );
        if !same_chain {
            self.spent.clear();
        }
        self.write_tokens(set, true);
    }

    /// `commit_refreshed_session`: `set` was issued for the stored chain's
    /// `spent`; the chain continues and `spent` is remembered.
    fn commit_refreshed(&mut self, set: TokenSet, spent: &str, persist: bool) {
        if set.refresh_token != spent {
            self.remember_spent(spent);
        }
        self.write_tokens(Some(set), persist);
    }

    /// `write_session`: sync the token slot (sessions), persist (unless the
    /// caller already did), then change memory. A commit of tokens also
    /// clears `invalidated` and, for grants, `revoked` and `held`.
    pub(super) fn write_tokens(&mut self, set: Option<TokenSet>, persist: bool) {
        if self.kind == TokenKind::UserSession {
            let token = set.as_ref().map(|s| s.access_token.clone());
            self.emit(Output::SyncTokenSink(token));
        }
        if persist {
            self.persist(set.as_ref());
        }
        self.invalidated = false;
        self.client_auth_failed = None;
        self.held = None;
        if set.is_some() {
            self.revoked = None;
        }
        self.tokens = set;
    }

    /// `persist`: write `set` (or remove the stored value). A set that
    /// cannot be serialized is logged and not written, as before.
    pub(super) fn persist(&mut self, set: Option<&TokenSet>) -> Option<PersistId> {
        let value = match set {
            Some(set) => match set.stored_json() {
                Ok(json) => Some(json),
                Err(err) => {
                    warn!(error = %err, "failed to serialize auth tokens for storage");
                    return None;
                }
            },
            None => None,
        };
        let id = self.next_persist_id();
        self.emit(Output::Persist { id, value });
        Some(id)
    }

    /// Emit the change a commit of `set` with `event` produces.
    fn emit_committed(&mut self, event: AuthChangeEvent, set: Option<&TokenSet>) {
        match self.kind {
            TokenKind::UserSession => {
                self.emit(Output::Emit(Change::Session(Box::new(AuthStateChange {
                    event,
                    session: set.and_then(TokenSet::to_session),
                    sign_out_reason: None,
                }))))
            }
            TokenKind::OAuthGrant => {
                if let Some(set) = set {
                    self.emit(Output::Emit(Change::GrantRefreshed(Box::new(set.clone()))));
                }
            }
        }
    }

    /// `store_session_spending`: fill `expires_at`, commit (new chain),
    /// record `spent`, emit `event`, resume auto-refresh. Returns the
    /// filled-in set.
    pub(crate) fn store_spending(
        &mut self,
        now: Now,
        mut set: TokenSet,
        event: AuthChangeEvent,
        spent: Option<&str>,
    ) -> TokenSet {
        fill_expires_at(&mut set, now);
        self.commit_tokens(Some(set.clone()));
        if let Some(spent) = spent.filter(|spent| *spent != set.refresh_token) {
            self.remember_spent(spent);
        }
        self.emit_committed(event, Some(&set));
        self.resume_auto_refresh(now);
        set
    }

    /// `commit_refreshed_session` + `TokenRefreshed`: the refresh of the
    /// stored chain's `spent` produced `set`. `persist` is `false` when the
    /// grant persist already happened.
    pub(crate) fn commit_refresh(&mut self, set: TokenSet, spent: &str, persist: bool) {
        self.commit_refreshed(set.clone(), spent, persist);
        self.emit_committed(AuthChangeEvent::TokenRefreshed, Some(&set));
    }

    /// Like [`Self::store_spending`] for a grant whose persist already
    /// happened (the unknown-token arm after `persisted(Ok)`).
    pub(crate) fn store_spending_persisted(
        &mut self,
        now: Now,
        set: TokenSet,
        spent: &str,
    ) -> TokenSet {
        let same_chain = self
            .tokens
            .as_ref()
            .is_some_and(|old| old.refresh_token == set.refresh_token);
        if !same_chain {
            self.spent.clear();
        }
        self.write_tokens(Some(set.clone()), false);
        if spent != set.refresh_token {
            self.remember_spent(spent);
        }
        self.emit_committed(AuthChangeEvent::TokenRefreshed, Some(&set));
        self.resume_auto_refresh(now);
        set
    }

    /// The sign-out tail after the commit: the PKCE verifier goes
    /// (sessions), then `SignedOut` / `GrantRevoked(reason)`.
    pub(super) fn emit_cleared(&mut self, reason: RevokedReason) {
        match self.kind {
            TokenKind::UserSession => {
                let sign_out_reason = match &reason {
                    RevokedReason::Explicit => crate::types::SignOutReason::UserInitiated,
                    RevokedReason::Terminal(_) => crate::types::SignOutReason::SessionExpired,
                };
                self.emit(Output::RemoveCodeVerifier);
                self.emit(Output::Emit(Change::Session(Box::new(AuthStateChange {
                    event: AuthChangeEvent::SignedOut,
                    session: None,
                    sign_out_reason: Some(sign_out_reason),
                }))));
            }
            TokenKind::OAuthGrant => self.emit(Output::Emit(Change::GrantRevoked(reason))),
        }
    }

    /// `clear_session_if`: drop the tokens if they satisfy `pred` and emit
    /// `SignedOut`. Returns whether they did. Does not touch the
    /// auto-refresh task (the caller decides).
    pub(crate) fn clear_if(
        &mut self,
        pred: impl FnOnce(&TokenSet) -> bool,
        reason: RevokedReason,
    ) -> bool {
        if !self.tokens.as_ref().is_some_and(pred) {
            return false;
        }
        self.commit_tokens(None);
        self.emit_cleared(reason);
        true
    }

    /// A terminal refresh outcome `err` for the stored chain's `used` token:
    /// if the chain is still the one rejected, the session is cleared
    /// (`SignedOut`) or the grant revoked (`GrantRevoked(err)`, and every
    /// later call fails with `AuthError::GrantRevoked`). Returns the error
    /// the caller gets: `err` itself, or `GrantRevoked` for a grant that was
    /// just revoked (the original went into the event).
    pub(crate) fn clear_terminal(&mut self, used: &str, err: AuthError) -> AuthError {
        let current = self
            .tokens
            .as_ref()
            .is_some_and(|s| s.refresh_token == used);
        if !current {
            return err;
        }
        match self.kind {
            TokenKind::UserSession => {
                self.commit_tokens(None);
                self.emit(Output::RemoveCodeVerifier);
                self.emit(Output::Emit(Change::Session(Box::new(AuthStateChange {
                    event: AuthChangeEvent::SignedOut,
                    session: None,
                    sign_out_reason: Some(crate::types::SignOutReason::SessionExpired),
                }))));
                err
            }
            TokenKind::OAuthGrant => {
                let info = super::RevokedInfo::of(&err);
                self.commit_tokens(None);
                self.emit_cleared(RevokedReason::Terminal(err));
                self.revoked = Some(info.clone());
                info.to_error()
            }
        }
    }

    /// `emit_signed_out` / `clear_session_if` + cancel: the `Clear` command.
    pub(crate) fn cmd_clear(&mut self, now: Now, op: OpId, reason: ClearReason) {
        let _ = now;
        let loading = self.init.is_loading();
        let cleared = match reason {
            ClearReason::Explicit => {
                // Stop the task first; an in-flight refresh finishes but
                // cannot write back (its refresh token is gone).
                self.cancel_auto_refresh_task();
                self.commit_tokens(None);
                // A grant revoked by a terminal error stays revoked (the
                // plan: every call fails with `GrantRevoked` until new tokens
                // are set); only a store clears it.
                self.emit_cleared(RevokedReason::Explicit);
                if loading {
                    // Whatever the load returns is discarded (see
                    // `LoadClears`).
                    self.load_clears.explicit = true;
                }
                true
            }
            ClearReason::SignedOut { access_token } => {
                let cleared =
                    self.clear_if(|s| s.access_token == access_token, RevokedReason::Explicit);
                if cleared {
                    self.cancel_auto_refresh_task();
                } else if loading {
                    // Nothing stored yet; the load may still bring exactly
                    // this token's session.
                    self.load_clears.signed_out.push(access_token);
                }
                cleared
            }
        };
        if cleared {
            // A refresh in flight finishes, but an unknown-token result must
            // not resurrect what was just cleared (`Flight::cleared`).
            if let Some(flight) = &mut self.flight {
                flight.cleared = true;
            }
        }
        self.complete(op, Ok(OpOk::Cleared(cleared)));
    }

    /// Install `set` as the current tokens before the machine has run
    /// anything (`ManagedOAuthGrant`'s initial tokens): no persist, no event,
    /// a new chain. The first command then skips the storage load, as after
    /// any store. Ignored once tokens are stored or a command has run.
    pub(crate) fn seed(&mut self, now: Now, mut set: TokenSet) {
        if self.tokens.is_some() || !matches!(self.init, Init::NotLoaded) {
            return;
        }
        fill_expires_at(&mut set, now);
        self.spent.clear();
        self.tokens = Some(set);
    }

    /// The `Store` command.
    pub(crate) fn cmd_store(
        &mut self,
        now: Now,
        op: OpId,
        set: TokenSet,
        event: AuthChangeEvent,
        spent: Option<String>,
    ) {
        let set = self.store_spending(now, set, event, spent.as_deref());
        self.complete(op, Ok(OpOk::Tokens(set)));
    }

    /// The `ReplaceUser` command (`update_user_with_options`' session part).
    pub(crate) fn cmd_replace_user(&mut self, op: OpId, access_token: &str, user: super::User) {
        let updated = match &self.tokens {
            Some(set) if set.access_token == access_token => match &set.payload {
                TokenPayload::UserSession(session) => {
                    let mut session = (**session).clone();
                    session.user = user;
                    let mut updated = set.clone();
                    updated.payload = TokenPayload::UserSession(Box::new(session));
                    Some(updated)
                }
                TokenPayload::OAuthGrant(_) => None,
            },
            _ => None,
        };
        if let Some(updated) = &updated {
            // Same refresh token: the chain (and its spent history) goes on.
            self.commit_tokens(Some(updated.clone()));
        }
        if self.kind == TokenKind::UserSession {
            self.emit_committed(AuthChangeEvent::UserUpdated, updated.as_ref());
        }
        self.complete(op, Ok(OpOk::Current(updated)));
    }

    // ── Initialization (`initialize` / `recover_session`) ─────────────────

    /// Let `cmd` through the initialization gate, or queue it behind the
    /// storage load (started now if it never ran). Tokens stored before the
    /// first load make the load unnecessary: that session wins.
    pub(crate) fn gate_init(&mut self, cmd: Command) -> Option<Command> {
        match &mut self.init {
            Init::Loaded => Some(cmd),
            Init::NotLoaded => {
                if self.tokens.is_some() {
                    self.init = Init::Loaded;
                    return Some(cmd);
                }
                self.init = Init::Loading(VecDeque::from([cmd]));
                // A read already out (a commit guard's) serves the first
                // load too: any read of storage is the first look at it.
                self.request_load();
                None
            }
            Init::Loading(waiters) | Init::Recovering(waiters) => {
                waiters.push_back(cmd);
                None
            }
        }
    }

    /// The outcome of the lazy load (`on_storage_loaded` dispatches here
    /// while `Init::Loading`).
    pub(super) fn on_init_loaded(&mut self, now: Now, result: Result<Option<String>, AuthError>) {
        let Init::Loading(mut waiters) = std::mem::replace(&mut self.init, Init::NotLoaded) else {
            return;
        };
        // The clears issued while this load was out decide its result.
        let clears = std::mem::take(&mut self.load_clears);
        let raw = match result {
            Ok(raw) => raw,
            Err(err) => {
                // The caller whose load this was fails (or, if it merely
                // ensured initialization, logs and goes on); the next
                // waiter retries the load, as with `OnceCell::get_or_try_init`.
                if let Some(cmd) = waiters.pop_front() {
                    self.run_uninitialized(now, cmd, err);
                }
                return self.retry_or_finish(now, waiters);
            }
        };
        let Some(raw) = raw else {
            return self.finish_init(now, waiters);
        };
        let mut set = match TokenSet::from_stored_json(self.kind, &raw) {
            Ok(set) => set,
            Err(err) => {
                warn!(error = %err, "discarding unreadable stored auth session");
                // Tokens stored (or refreshed) while the load was out were
                // written by their own later `Persist`, and the unreadable
                // value may predate it: removing it now would wipe that
                // write. Only with nothing held is the value removed.
                if self.tokens.is_none() {
                    self.persist(None);
                }
                return self.finish_init(now, waiters);
            }
        };
        fill_expires_at(&mut set, now);
        if self.tokens.is_some() {
            // Signed in (or set_session) while the load ran: that session
            // wins and has already been written to storage.
            return self.finish_init(now, waiters);
        }
        if clears.discards(&set) {
            // Cleared or signed out while the load ran: the clear wins. An
            // explicit clear already removed the stored value; a sign-out
            // found nothing to remove, so the loaded value goes now.
            debug!("discarding the stored auth session: cleared while it was being loaded");
            if !clears.explicit {
                self.persist(None);
            }
            return self.finish_init(now, waiters);
        }
        // Came from storage, so no need to write it back. A new chain: no
        // refresh token has been spent on it yet, and like any store it
        // lifts what the previous chain left behind (`write_tokens`): a
        // grant's revocation (a terminal rejection of the chain this load
        // was racing with), an `Invalidate` and a client-authentication
        // pause. `held` stays: tokens whose persist failed may be these.
        self.spent.clear();
        self.revoked = None;
        self.invalidated = false;
        self.client_auth_failed = None;
        if self.kind == TokenKind::UserSession {
            self.emit(Output::SyncTokenSink(Some(set.access_token.clone())));
        }
        self.tokens = Some(set.clone());
        if should_refresh(&set, self.margin(), now) {
            self.init = Init::Recovering(waiters);
            self.enqueue(
                now,
                Waiter::Stored {
                    used: set.refresh_token,
                    path: Path::Recover,
                },
            );
        } else {
            self.finish_init(now, waiters);
        }
    }

    /// The caller whose storage load failed with `err`: `initialize()`
    /// returns the error; the others (`ensure_initialized`) log it and run
    /// on the in-memory state.
    fn run_uninitialized(&mut self, now: Now, cmd: Command, err: AuthError) {
        match cmd {
            Command::Initialize { op } => self.complete(op, Err(err)),
            other => {
                warn!(error = %err, "failed to load the auth session from storage");
                self.run(now, other);
            }
        }
    }

    /// After a failed load: nobody waiting leaves the machine uninitialized
    /// for the next call; tokens stored meanwhile make the next waiter's
    /// retry a no-op; otherwise the next waiter's load goes out.
    fn retry_or_finish(&mut self, now: Now, waiters: VecDeque<Command>) {
        if waiters.is_empty() {
            self.init = Init::NotLoaded;
        } else if self.tokens.is_some() {
            self.finish_init(now, waiters);
        } else {
            self.init = Init::Loading(waiters);
            self.request_load();
        }
    }

    /// Initialization is complete: run the waiting commands in order.
    pub(crate) fn finish_init(&mut self, now: Now, waiters: VecDeque<Command>) {
        self.init = Init::Loaded;
        for cmd in waiters {
            self.run(now, cmd);
        }
    }

    /// The recover refresh resolved (whatever its outcome): initialization
    /// is complete.
    pub(crate) fn finish_recover(&mut self, now: Now) {
        if let Init::Recovering(waiters) = std::mem::replace(&mut self.init, Init::Loaded) {
            self.finish_init(now, waiters);
        }
    }
}
