//! Cross-tab / cross-process session sync (0.6.0).
//!
//! auth-js keeps no session in memory: every operation reads storage, so
//! two tabs on the same `localStorage` key always agree, and since v2.107.0
//! it coordinates refreshes without a lock (`migrations/lockless-coordination.md`):
//! in-tab single-flight, cross-tab races resolved by GoTrue (a revoked
//! parent of the active refresh token returns the active session), plus a
//! *commit guard* in `_callRefreshToken` that snapshots storage before the
//! request and reads it again after; if the slot was cleared or its
//! refresh token changed meanwhile, the rotated tokens are discarded and
//! storage wins. Tabs tell each other about events on a `BroadcastChannel`
//! named after the storage key, and a tab that becomes visible re-reads
//! storage (`_recoverAndRefresh`). No `storage` event listener, no Web
//! Locks. This module gives the machine the same behaviour:
//!
//! - [`TokenMachine::external_change`]: another tab's `{event, session}`
//!   is adopted into memory without a persist (it is already in storage)
//!   and reported to the subscribers as [`Change::Adopted`], which the
//!   driver never posts back. A different chain clears the spent history
//!   like a store; a refresh in flight keeps the usual "replaced → keep
//!   the newer / cleared → do not resurrect" rules.
//! - Re-loadable storage: [`Command::Reload`] (and a tab becoming visible)
//!   reads storage again after the lazy load, adopts what differs, and
//!   refreshes if due (`Path::Reload`).
//! - The commit guard (`MachineConfig::cross_tab`): a refresh result, or a
//!   terminal rejection of the stored chain, is held in
//!   `Stage::Verifying` until storage has been read again. If storage was
//!   cleared or holds another chain than the one the request spent, the
//!   result is discarded and storage is adopted; a terminal error then
//!   clears nothing. This is the fix for the 0.5.x hazard where a tab two
//!   rotations behind got `refresh_token_already_used` and removed the
//!   session another tab had just stored.
//! - [`TokenMachine::visibility`]: a hidden tab runs no auto-refresh loop; a
//!   visible one resumes it and re-reads storage, announcing the stored
//!   session as `SignedIn` like auth-js (as `Change::Adopted`: the other
//!   tabs already hold it, so it is not posted).
//!
//! At most one `LoadStored` is out at a time. A read already out serves the
//! lazy load and a reload registered meanwhile (any look at storage is
//! fine for them), but the commit guard needs a read issued *after* the
//! refresh result arrived, so a guard registered while a read was out lets
//! that result pass and gets a new read.

use tracing::{debug, warn};

use super::refresh::{Holder, Outcome, Pending, Stage};
use super::{
    fill_expires_at, should_refresh, AuthChangeEvent, AuthError, AuthStateChange, Change, Command,
    Init, Now, OpId, OpOk, Output, Path, RevokedReason, TokenKind, TokenMachine, TokenSet, Waiter,
};

/// A reload waiting for the storage read.
#[derive(Debug, Default)]
pub(crate) struct Reload {
    /// `Command::Reload` callers; completed with the current tokens once
    /// the read (and the refresh it finds due, if any) is done.
    pub ops: Vec<OpId>,
    /// The tab became visible: the re-read session is announced as
    /// `SignedIn` even if nothing changed (auth-js `_recoverAndRefresh`).
    pub announce: bool,
}

impl TokenMachine {
    /// Ask the driver to read storage, unless a read is already out (its
    /// result serves every consumer registered meanwhile). Returns whether
    /// a new read was issued.
    pub(super) fn request_load(&mut self) -> bool {
        if self.load_out {
            return false;
        }
        self.load_out = true;
        self.emit(Output::LoadStored);
        true
    }

    /// The outcome of `LoadStored`. One read serves, in this order: a
    /// reload (it compares the read with what is held, so it must see
    /// memory as it was when the read was issued, before the guard commits
    /// anything), the commit guard, and the lazy load (which finds the
    /// tokens the guard committed and completes). Dropped when no read is
    /// out.
    pub(crate) fn on_storage_loaded(
        &mut self,
        now: Now,
        result: Result<Option<String>, AuthError>,
    ) {
        if !self.load_out {
            debug!(
                state = self.init.name(),
                "storage result with no read outstanding; dropped"
            );
            return;
        }
        self.load_out = false;
        // A guard registered while this read was already out needs a read
        // issued after its refresh result: this one passes it by.
        let (verify_waits, stale_verify) = match self.flight.as_mut().map(|f| &mut f.stage) {
            Some(Stage::Verifying(verify)) if verify.fresh => (true, false),
            Some(Stage::Verifying(verify)) => {
                verify.fresh = true;
                (false, true)
            }
            _ => (false, false),
        };
        let init_waits = self.init.is_loading();
        let reload = self.reload.take();
        {
            let view: Result<Option<&str>, &AuthError> = result.as_ref().map(Option::as_deref);
            if let Some(reload) = reload {
                self.on_reload_loaded(now, reload, view);
            }
            if verify_waits {
                self.on_verify_loaded(now, view);
            }
        }
        if init_waits {
            self.on_init_loaded(now, result);
        }
        if stale_verify {
            self.request_load();
        }
    }

    /// Parse a stored value for the guard / a reload: `Ok(None)` for
    /// nothing stored, `Err` for an unreadable value.
    fn parse_stored(
        &self,
        raw: Option<&str>,
        now: Now,
    ) -> Result<Option<TokenSet>, serde_json::Error> {
        match raw {
            None => Ok(None),
            Some(raw) => {
                let mut set = TokenSet::from_stored_json(self.kind, raw)?;
                fill_expires_at(&mut set, now);
                Ok(Some(set))
            }
        }
    }

    /// Adopt `incoming` as the current tokens (no persist: storage already
    /// holds it) and tell the subscribers with `Change::Adopted(event)`.
    /// When `incoming` has the tokens already held only its payload is
    /// taken (a user updated elsewhere), silently; the event is then
    /// emitted only if `always_emit`. Returns whether the tokens changed.
    fn adopt(
        &mut self,
        now: Now,
        incoming: Option<TokenSet>,
        event: AuthChangeEvent,
        always_emit: bool,
    ) -> bool {
        let same = match (&self.tokens, &incoming) {
            (None, None) => true,
            (Some(held), Some(new)) => {
                held.refresh_token == new.refresh_token && held.access_token == new.access_token
            }
            _ => false,
        };
        if !same {
            // A different chain: nothing of it has been spent here.
            let new_chain = match (&self.tokens, &incoming) {
                (Some(held), Some(new)) => held.refresh_token != new.refresh_token,
                _ => true,
            };
            if new_chain {
                self.spent.clear();
            }
            self.write_tokens(incoming.clone(), false);
            if incoming.is_some() {
                // Another client could refresh: a back-off here is stale,
                // and if a prior sign-out cancelled the auto-refresh loop we
                // must resume it now that a session is held again.
                self.auto.reset_backoff();
                self.resume_auto_refresh(now);
            }
        } else if let (Some(held), Some(new)) = (self.tokens.as_mut(), incoming) {
            // The same tokens: take the payload (a user updated elsewhere)
            // and keep the expiry held, which was derived closer to issue
            // time if the stored record has none.
            held.payload = new.payload;
        }
        if !same || always_emit {
            let session = self.tokens.as_ref().and_then(TokenSet::to_session);
            let sign_out_reason = if event == AuthChangeEvent::SignedOut {
                Some(crate::types::SignOutReason::RemoteSync)
            } else {
                None
            };
            self.emit(Output::Emit(Change::Adopted(Box::new(AuthStateChange {
                event,
                session,
                sign_out_reason,
            }))));
        }
        !same
    }

    // ── The commit guard ──────────────────────────────────────────────────

    /// Storage has been read for the guard: commit (or clear) if it still
    /// holds the snapshot, else discard the result and adopt storage.
    fn on_verify_loaded(&mut self, now: Now, view: Result<Option<&str>, &AuthError>) {
        if !matches!(
            self.flight.as_ref().map(|f| &f.stage),
            Some(Stage::Verifying(_))
        ) {
            return;
        }
        let Some(flight) = self.flight.take() else {
            return;
        };
        // An unknown-arm result whose session was cleared while the read
        // was out is dropped before storage gets a say.
        if let Some(op) = self.discarded_unknown(&flight) {
            self.complete_discarded(op);
            self.drain(now);
            return;
        }
        let Stage::Verifying(verify) = flight.stage else {
            return;
        };
        let holder = flight.holder;
        // Unreadable storage cannot veto anything: the result is committed
        // as it was before cross-tab mode existed.
        let stored = match view {
            Ok(raw) => match self.parse_stored(raw, now) {
                Ok(stored) => Some(stored),
                Err(err) => {
                    warn!(error = %err, "commit guard: unreadable stored auth session; committing unverified");
                    None
                }
            },
            Err(err) => {
                warn!(error = %err, "commit guard: could not read the stored auth session; committing unverified");
                None
            }
        };
        let changed = match (&verify.snapshot, &stored) {
            (Some(snapshot), Some(stored)) => {
                stored.as_ref().map(|t| t.refresh_token.as_str()) != Some(snapshot.as_str())
            }
            _ => false,
        };
        if !changed {
            match (verify.pending, holder) {
                (Pending::Ok(set), holder) => self.commit_result(now, holder, set),
                (Pending::Terminal(err), Holder::Stored { used, path }) => {
                    let err = self.clear_terminal(&used, err);
                    self.resolve(
                        now,
                        path,
                        Outcome::Failed {
                            err,
                            terminal: true,
                        },
                    );
                }
                // Never built (`start_verify` guards the stored chain
                // only), kept total: the unknown arm clears nothing.
                (Pending::Terminal(err), Holder::Unknown { op, .. }) => {
                    self.complete(op, Err(err));
                }
            }
        } else {
            debug!(
                now_holds = if stored.as_ref().is_some_and(Option::is_some) { "another chain" } else { "nothing" },
                "commit guard: storage changed since the refresh started; discarding its result and adopting storage"
            );
            let stored = stored.flatten();
            let event = if stored.is_some() {
                AuthChangeEvent::SignedIn
            } else {
                AuthChangeEvent::SignedOut
            };
            self.adopt(now, stored, event, false);
            // What the stored chain's callers got when the chain was
            // replaced or cleared under a request: the newer tokens, or
            // `NoSession`.
            let outcome = match &self.tokens {
                Some(set) => Outcome::Tokens(set.clone()),
                None => Outcome::NoSession,
            };
            match holder {
                Holder::Stored { path, .. } => self.resolve(now, path, outcome),
                Holder::Unknown { op, .. } => {
                    let result = match outcome {
                        Outcome::Tokens(set) => Ok(OpOk::Tokens(set)),
                        _ => Err(self.no_tokens_error()),
                    };
                    self.complete(op, result);
                }
            }
        }
        self.drain(now);
    }

    // ── Reload ────────────────────────────────────────────────────────────

    /// The `Reload` command.
    pub(super) fn cmd_reload(&mut self, now: Now, op: OpId) {
        if self.kind != TokenKind::UserSession {
            let current = self.tokens.clone();
            self.complete(op, Ok(OpOk::Current(current)));
            return;
        }
        match &mut self.init {
            // Before the first load, the reload is that load.
            Init::NotLoaded if self.tokens.is_none() => {
                if let Some(cmd) = self.gate_init(Command::Initialize { op }) {
                    self.run(now, cmd);
                }
            }
            // A load is happening: its result is as fresh as a reload's.
            Init::Loading(waiters) | Init::Recovering(waiters) => {
                waiters.push_back(Command::Initialize { op });
            }
            // Tokens stored before any read (the lazy load would skip
            // storage: that session wins) still get the read they asked
            // for.
            Init::NotLoaded | Init::Loaded => {
                self.init = Init::Loaded;
                self.start_reload(Reload {
                    ops: vec![op],
                    announce: false,
                });
            }
        }
    }

    /// Register `reload` and read storage (a read already out serves it).
    fn start_reload(&mut self, reload: Reload) {
        match &mut self.reload {
            Some(pending) => {
                pending.ops.extend(reload.ops);
                pending.announce |= reload.announce;
            }
            None => {
                self.reload = Some(reload);
                self.request_load();
            }
        }
    }

    /// Storage has been read for a reload: adopt what differs, then
    /// refresh if due; the callers complete with the current tokens
    /// (after that refresh, like `Initialize`).
    fn on_reload_loaded(
        &mut self,
        now: Now,
        reload: Reload,
        view: Result<Option<&str>, &AuthError>,
    ) {
        let raw = match view {
            Ok(raw) => raw,
            Err(err) => {
                warn!(error = %err, "failed to re-read the auth session from storage");
                for op in reload.ops {
                    self.complete(op, Err(AuthError::Storage(err.to_string())));
                }
                return;
            }
        };
        match self.parse_stored(raw, now) {
            Ok(None) => {
                // Signed out elsewhere (auth-js: a `null` slot is simply
                // what every later read returns; the subscribers here are
                // told, since memory had a session).
                if self.tokens.is_some() {
                    self.adopt(now, None, AuthChangeEvent::SignedOut, false);
                }
            }
            Ok(Some(set)) => {
                self.adopt(now, Some(set), AuthChangeEvent::SignedIn, reload.announce);
                let due = self
                    .tokens
                    .as_ref()
                    .filter(|set| should_refresh(set, self.margin(), now))
                    .map(|set| set.refresh_token.clone());
                if let Some(used) = due {
                    self.reload_ops.extend(reload.ops);
                    self.enqueue(
                        now,
                        Waiter::Stored {
                            used,
                            path: Path::Reload,
                        },
                    );
                    return;
                }
            }
            Err(err) => {
                // An unreadable value is removed, as the lazy load does
                // (auth-js `_recoverAndRefresh`: an invalid session is
                // removed). A session held in memory goes with it: this is
                // this client's own clear, with the usual sign-out tail.
                warn!(error = %err, "discarding unreadable stored auth session");
                if self.tokens.is_some() {
                    self.cancel_auto_refresh_task();
                    self.commit_tokens(None);
                    self.emit_cleared(RevokedReason::Explicit);
                } else {
                    self.persist(None);
                }
            }
        }
        let current = self.tokens.clone();
        for op in reload.ops {
            self.complete(op, Ok(OpOk::Current(current.clone())));
        }
    }

    // ── External changes and visibility ───────────────────────────────────

    /// Another tab reported `event` with `session`.
    pub(super) fn on_external_change(
        &mut self,
        now: Now,
        event: AuthChangeEvent,
        mut session: Option<TokenSet>,
    ) {
        if self.kind != TokenKind::UserSession {
            debug!("external session change on a grant machine; dropped");
            return;
        }
        if let Some(set) = &mut session {
            fill_expires_at(set, now);
        }
        if session.is_none() && self.init.is_loading() {
            // Signed out elsewhere while the first load is out: whatever
            // that read brings is stale and already gone from storage.
            self.load_clears.explicit = true;
        }
        self.adopt(now, session, event, true);
    }

    /// The tab was hidden or shown.
    pub(super) fn on_visibility(&mut self, now: Now, visible: bool) {
        self.set_hidden(now, !visible);
        if !visible || self.kind != TokenKind::UserSession {
            return;
        }
        // auth-js `_recoverAndRefresh` on hidden → visible. A tab that has
        // read nothing and holds nothing leaves that to the lazy load; one
        // that holds tokens it never read back checks storage like any
        // other.
        let loaded = match self.init {
            Init::Loaded => true,
            Init::NotLoaded => self.tokens.is_some(),
            Init::Loading(_) | Init::Recovering(_) => false,
        };
        if loaded {
            self.init = Init::Loaded;
            self.start_reload(Reload {
                ops: Vec::new(),
                announce: true,
            });
        }
    }
}
