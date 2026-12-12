//! Sans-IO core of the session subsystem: the token lifecycle of an
//! `AuthClient` session and of a `ManagedOAuthGrant` as a plain,
//! single-owner state machine (see `docs/design/auth-sans-io-plan.md` and
//! `auth-sans-io-types.md`).
//!
//! The machine never does I/O, never reads a clock, never runs a callback
//! and never panics on an input. A driver feeds it commands and the results
//! of the work it asked for (`handle_command`, `refresh_done`,
//! `storage_loaded`, `persisted`, `handle_timeout`), each stamped with the
//! wall-clock time `now` (a `Duration` since the UNIX epoch), and drains what
//! the machine wants done with [`TokenMachine::poll_output`]. The one
//! deadline the machine owns (the auto-refresh tick) is exposed through
//! [`TokenMachine::poll_timeout`]. Everything is deterministic: the same
//! inputs with the same `now` values give the same outputs.
//!
//! It reproduces the 0.5.2 `AuthClient` session behaviour exactly: the
//! single-flight refresh (one request in flight, later callers queue on it
//! and decide again once it has committed, as they did on the fair
//! `refresh_lock`), the spent refresh-token history, `get_session`'s
//! refresh-on-margin and stale fallback, `refresh_session`'s three arms,
//! the "replaced / signed out while in flight" discards, the lazy storage
//! load with retry on error, the polling auto-refresh loop with its
//! skip-based backoff, and the output ordering `SyncTokenSink` → `Persist`
//! → memory commit → `Emit` → `Complete`.
//!
//! `store.rs` holds the token set, the commit primitives and the storage
//! load, `refresh.rs` the single-flight refresh (queue, decisions,
//! outcomes), `auto.rs` the auto-refresh loop model, `sync.rs` the
//! cross-tab / cross-process session sync (0.6.0: adopting what another
//! client wrote, re-reading storage, the commit guard, tab visibility).
//! `crate::token_driver` runs it for `AuthClient`.
//!
//! The grant half (`TokenKind::OAuthGrant`: `AccessToken`, `Invalidate`,
//! the persist-before-visible refresh, `Revoked`) runs the public
//! `ManagedOAuthGrant` (`crate::oauth_grant`) on the same driver.

mod auto;
mod refresh;
mod store;
mod sync;

#[cfg(test)]
mod tests;

use std::collections::VecDeque;
use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::{AuthError, AuthErrorCode};
use crate::types::{AuthChangeEvent, AuthStateChange, AutoRefreshConfig, Session, User};

pub(crate) use auto::AutoRefresh;
pub(crate) use refresh::{classify_refresh_error, Flight, Path, Waiter};
#[cfg(test)]
pub(crate) use refresh::{Holder, Stage};
// The proptest (native-only) inspects the commit guard's pending result.
#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) use refresh::Pending;
#[cfg(test)]
pub(crate) use store::SPENT_REFRESH_TOKEN_HISTORY;
pub(crate) use store::{
    fill_expires_at, is_expired, refresh_token_digest, should_refresh, Held, LoadClears,
    RefreshTokenDigest,
};
pub(crate) use sync::Reload;

// ── Time ──────────────────────────────────────────────────────────────────────

/// Wall-clock time since the UNIX epoch, as the driver observed it when it
/// produced an input. Expiry is absolute (`expires_at` is unix seconds), so
/// the machine works in the same clock; sub-second resolution is kept for the
/// auto-refresh tick (`check_interval` may be milliseconds).
pub(crate) type Now = Duration;

/// Seconds since the UNIX epoch, the unit of `Session::expires_at`.
pub(crate) type UnixTime = i64;

/// `now` in whole seconds, truncated exactly like the old `now_secs()`
/// (`OffsetDateTime::unix_timestamp()`), so `should_refresh` and
/// `is_expired` compare the same numbers they did.
pub(crate) fn unix_secs(now: Now) -> UnixTime {
    i64::try_from(now.as_secs()).unwrap_or(i64::MAX)
}

/// `now + after`, saturating instead of panicking at the end of time.
pub(crate) fn deadline(now: Now, after: Duration) -> Now {
    now.checked_add(after).unwrap_or(Duration::MAX)
}

// ── Identities ────────────────────────────────────────────────────────────────

/// Identity of a caller's pending operation, allocated by the driver; the
/// machine echoes it back in exactly one [`Output::Complete`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct OpId(pub(crate) u64);

/// Identity of one refresh request the machine asked for. The driver echoes
/// it in `refresh_done`; a result for any other attempt is dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct AttemptId(pub(crate) u64);

/// Identity of one `Persist` the machine asked for, echoed in `persisted`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct PersistId(pub(crate) u64);

// ── Token kinds ───────────────────────────────────────────────────────────────

/// What the machine manages: an `AuthClient` user session or a managed
/// third-party `OAuthGrant`. The two differ only where the brief says they
/// do (token sink and PKCE verifier are session-only; grants persist before
/// the new tokens become visible and become `Revoked` on a terminal error).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TokenKind {
    /// An `AuthClient` session: the payload is the `Session` (user, token
    /// type) and events are `AuthStateChange`s.
    UserSession,
    /// A managed OAuth grant: the payload is scope / id_token.
    OAuthGrant,
}

/// Static configuration of a machine.
#[derive(Debug, Clone)]
pub(crate) struct MachineConfig {
    /// What is managed.
    pub kind: TokenKind,
    /// The margin `GetSession` / `AccessToken` refresh within while no
    /// auto-refresh configuration is set (`DEFAULT_REFRESH_MARGIN` for
    /// sessions; the `OAuthGrant` builder's `refresh_margin`). With an
    /// auto-refresh configuration its `refresh_margin` is used instead, as
    /// the old `refresh_margin()` did.
    pub refresh_margin: Duration,
    /// Cross-tab mode (sessions only): the storage is shared with other
    /// clients (browser tabs on `localStorage`, processes on a file), so
    /// every refresh result and every terminal rejection of the stored
    /// chain is checked against a fresh storage read before it is
    /// committed or clears anything (the commit guard, see `sync.rs`). Off
    /// by default: native behaviour is unchanged.
    pub cross_tab: bool,
    /// The tab is hidden when the machine starts (sampled from
    /// `document.visibilityState` by the browser setup, as auth-js samples
    /// it in `initialize()`): the auto-refresh loop stays paused until a
    /// `visibility(true)` input. Never set without cross-tab mode, which
    /// is what feeds visibility inputs.
    pub hidden: bool,
}

impl MachineConfig {
    /// The `AuthClient` session machine.
    pub(crate) fn user_session() -> Self {
        Self {
            kind: TokenKind::UserSession,
            refresh_margin: crate::types::DEFAULT_REFRESH_MARGIN,
            cross_tab: false,
            hidden: false,
        }
    }

    /// A managed OAuth grant refreshing within `refresh_margin` of expiry.
    pub(crate) fn oauth_grant(refresh_margin: Duration) -> Self {
        Self {
            kind: TokenKind::OAuthGrant,
            refresh_margin,
            cross_tab: false,
            hidden: false,
        }
    }

    /// Turn cross-tab mode on or off (sessions only; ignored for grants).
    pub(crate) fn cross_tab(mut self, on: bool) -> Self {
        self.cross_tab = on && self.kind == TokenKind::UserSession;
        self
    }

    /// Start with the tab hidden (only meaningful in cross-tab mode).
    pub(crate) fn hidden(mut self, hidden: bool) -> Self {
        self.hidden = hidden && self.cross_tab;
        self
    }
}

/// The grant-specific part of a token set (`OAuthTokens` minus the shared
/// fields). Phase 3's public `OAuthTokens` maps onto this.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub(crate) struct GrantPayload {
    /// Token type, normally `bearer`.
    pub token_type: String,
    /// Granted scopes, space separated, if the server sent them.
    pub scope: Option<String>,
    /// OpenID Connect ID token, if any.
    pub id_token: Option<String>,
}

/// What a [`TokenSet`] carries besides the shared fields. The machine never
/// looks inside it except to build the `Session` it emits and persists.
#[derive(Clone)]
pub(crate) enum TokenPayload {
    /// The session as GoTrue sent it (user, token type kept verbatim). Its
    /// token fields are a copy; the [`TokenSet`]'s are canonical and are
    /// written back by [`TokenSet::to_session`].
    UserSession(Box<Session>),
    /// A grant's scope / id_token.
    OAuthGrant(GrantPayload),
}

impl fmt::Debug for TokenPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UserSession(session) => f.debug_tuple("UserSession").field(session).finish(),
            Self::OAuthGrant(payload) => f
                .debug_struct("OAuthGrant")
                .field("token_type", &payload.token_type)
                .field("scope", &payload.scope)
                .field("id_token", &payload.id_token.as_ref().map(|_| "[redacted]"))
                .finish(),
        }
    }
}

/// The token set the machine stores: the fields every refresh touches plus
/// the opaque payload. A commit replaces the whole set.
///
/// `Debug` redacts the tokens, like `Session`'s.
#[derive(Clone)]
pub(crate) struct TokenSet {
    /// Bearer token.
    pub access_token: String,
    /// Token the next refresh spends.
    pub refresh_token: String,
    /// Seconds until the access token expires, as of when it was issued.
    pub expires_in: i64,
    /// Expiry of the access token in unix seconds; filled in from
    /// `expires_in` on commit when the server did not send it.
    pub expires_at: Option<UnixTime>,
    /// Everything else.
    pub payload: TokenPayload,
}

impl fmt::Debug for TokenSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenSet")
            .field("access_token", &"[redacted]")
            .field("refresh_token", &"[redacted]")
            .field("expires_in", &self.expires_in)
            .field("expires_at", &self.expires_at)
            .field("payload", &self.payload)
            .finish()
    }
}

// ── Commands (API surface → machine) ──────────────────────────────────────────

/// Why a `Clear` happens; mirrors `emit_signed_out` vs `clear_session_if`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ClearReason {
    /// `clear_session()`: unconditional, stops the auto-refresh task, emits
    /// `SignedOut` even with nothing stored.
    Explicit,
    /// `sign_out` succeeded (or GoTrue answered 401 / 403 / 404) for
    /// `access_token`: clear only if it is the stored access token, and
    /// stop the auto-refresh task only then.
    SignedOut {
        /// The token that was signed out.
        access_token: String,
    },
}

/// A caller's request. `op` names the result the caller is waiting for; the
/// machine completes it exactly once.
#[derive(Debug)]
pub(crate) enum Command {
    /// Store `set` as the current tokens and emit `event` with it: every
    /// sign-in / verify / exchange / MFA / `set_session_unchecked` path
    /// (`store_session`), or `store_session_spending` with `spent`, the
    /// refresh token `set` was obtained from (recorded as spent after the
    /// commit). Resumes the auto-refresh task if it was stopped by a
    /// sign-out. Never waits for initialization, like today.
    Store {
        /// Pending result; completes with `OpOk::Tokens` (the set with
        /// `expires_at` filled in).
        op: OpId,
        /// The tokens.
        set: TokenSet,
        /// The event to emit (`SignedIn`, `TokenRefreshed`,
        /// `PasswordRecovery`, `MfaChallengeVerified`, ...).
        event: AuthChangeEvent,
        /// Refresh token `set` descends from, if the caller spent one.
        spent: Option<String>,
    },
    /// `update_user`'s session part: replace the stored session's user if
    /// `access_token` is the stored access token, then emit `UserUpdated`
    /// with the updated session (or `None`).
    ReplaceUser {
        /// Pending result; completes with `OpOk::Current` (the updated set,
        /// or `None` when the token did not match).
        op: OpId,
        /// The token the update was made with.
        access_token: String,
        /// The user GoTrue returned.
        user: Box<User>,
    },
    /// `get_session()`: refresh first if expired or within the margin (or
    /// invalidated); on a failed refresh return the stored tokens if they
    /// have not actually expired, else the error.
    GetSession {
        /// Pending result; `OpOk::Current`.
        op: OpId,
    },
    /// `stored_session()`: the current tokens after initialization, without
    /// refreshing.
    Stored {
        /// Pending result; `OpOk::Current`.
        op: OpId,
    },
    /// What a new subscription's first `next()` reports as
    /// `InitialSession`: `GetSession`, falling back to the stored tokens if
    /// the refresh fails. Never fails.
    InitialSession {
        /// Pending result; `OpOk::Current`.
        op: OpId,
    },
    /// `refresh_current_session()`.
    RefreshCurrent {
        /// Pending result; `OpOk::Tokens`.
        op: OpId,
    },
    /// `refresh_session(token)`: the stored token refreshes the stored
    /// chain; a spent token waits for any refresh in flight and returns the
    /// stored tokens (refreshing them with *their* token if due); any other
    /// token is sent and its result replaces the stored tokens, starting a
    /// new chain with `token` recorded as spent, unless the tokens held when
    /// it was sent were cleared or replaced meanwhile or a `Clear` ran
    /// during the request: the result is then discarded (auth-js's commit
    /// guard) and the caller gets the current tokens or `NoSession`.
    RefreshWith {
        /// Pending result; `OpOk::Tokens`.
        op: OpId,
        /// The refresh token the caller holds.
        token: String,
    },
    /// Drop the tokens: `clear_session()` or a successful `sign_out`.
    Clear {
        /// Pending result; `OpOk::Cleared(whether anything was cleared)`.
        op: OpId,
        /// Which of the two.
        reason: ClearReason,
    },
    /// `initialize()`: load the tokens from storage once, refreshing them if
    /// due, then report the current tokens. A storage error fails the op and
    /// leaves the machine uninitialized (the next call retries).
    Initialize {
        /// Pending result; `OpOk::Current`.
        op: OpId,
    },
    /// `reload_session()`: read storage again (after the first load) and
    /// adopt what another client wrote there, if it differs from the
    /// tokens held (no persist, no re-broadcast; `SignedIn` / `SignedOut`
    /// as `Change::Adopted`), then refresh the tokens if they are due and
    /// report the current tokens, like `Initialize`. Before the first load
    /// it *is* the first load. Sessions only: a grant completes with its
    /// current tokens.
    Reload {
        /// Pending result; `OpOk::Current`.
        op: OpId,
    },
    /// `start_auto_refresh_with(config)`: (re)start the periodic check.
    StartAutoRefresh {
        /// Pending result; `OpOk::Unit`.
        op: OpId,
        /// Tick interval, margin, backoff threshold.
        config: AutoRefreshConfig,
    },
    /// `stop_auto_refresh()`.
    StopAutoRefresh {
        /// Pending result; `OpOk::Unit`.
        op: OpId,
    },
    /// `OAuthGrant::invalidate()`: the next `AccessToken` / `GetSession`
    /// refreshes even if the tokens look fresh (a 401 was seen).
    Invalidate {
        /// Pending result; `OpOk::Unit`.
        op: OpId,
    },
    /// `OAuthGrant::access_token()`: a fresh access token, refreshing
    /// single-flight when within the margin or invalidated. On a transient
    /// failure the stored token is returned while it has not expired (and
    /// was not invalidated). After a terminal failure every call fails with
    /// `AuthError::GrantRevoked` until new tokens are stored.
    AccessToken {
        /// Pending result; `OpOk::AccessToken`.
        op: OpId,
    },
}

impl Command {
    /// The pending result this command names.
    pub(crate) fn op(&self) -> OpId {
        match self {
            Command::Store { op, .. }
            | Command::ReplaceUser { op, .. }
            | Command::GetSession { op }
            | Command::Stored { op }
            | Command::InitialSession { op }
            | Command::RefreshCurrent { op }
            | Command::RefreshWith { op, .. }
            | Command::Clear { op, .. }
            | Command::Initialize { op }
            | Command::Reload { op }
            | Command::StartAutoRefresh { op, .. }
            | Command::StopAutoRefresh { op }
            | Command::Invalidate { op }
            | Command::AccessToken { op } => *op,
        }
    }

    /// Whether the command runs `ensure_initialized()` first, like its
    /// `AuthClient` method does. `Store`, `ReplaceUser`, `Clear` and the
    /// auto-refresh commands act on the in-memory state at once; `Reload`
    /// decides for itself (before the first load it is that load).
    pub(crate) fn needs_init(&self) -> bool {
        matches!(
            self,
            Command::GetSession { .. }
                | Command::Stored { .. }
                | Command::InitialSession { .. }
                | Command::RefreshCurrent { .. }
                | Command::RefreshWith { .. }
                | Command::Initialize { .. }
                | Command::AccessToken { .. }
        )
    }
}

// ── Inputs from the driver ────────────────────────────────────────────────────

/// Why a refresh failed, as the driver classified it (today's
/// `is_invalid_refresh_token`, extended for grants; see
/// [`classify_refresh_error`]).
#[derive(Debug)]
pub(crate) enum RefreshError {
    /// The refresh token itself is no good: retrying cannot help. The
    /// session is cleared (`SignedOut`) / the grant is revoked, if the
    /// token is still the stored one.
    Terminal(AuthError),
    /// Network, 5xx, timeout, ...: the tokens are kept and retried later.
    Transient(AuthError),
    /// Grants: the server rejected the *client's* authentication
    /// (`invalid_credentials`, `invalid_client`, a 401 from `/oauth/token`):
    /// the refresh token may be fine, but retrying with the same client
    /// credentials cannot help. The tokens are kept (not revoked); the op
    /// (and every caller queued on that request) fails with
    /// `AuthError::OAuthClientAuthFailed`, and no request is sent again
    /// (not by auto-refresh, not by queued callers) until new tokens are
    /// stored, `Invalidate`, or a new `AccessToken` call.
    ClientAuth(AuthError),
}

impl RefreshError {
    /// The error itself.
    pub(crate) fn into_inner(self) -> AuthError {
        match self {
            Self::Terminal(err) | Self::Transient(err) | Self::ClientAuth(err) => err,
        }
    }

    /// Whether this is [`RefreshError::ClientAuth`].
    pub(crate) fn is_client_auth(&self) -> bool {
        matches!(self, Self::ClientAuth(_))
    }

    /// Whether this is [`RefreshError::Terminal`].
    pub(crate) fn is_terminal(&self) -> bool {
        matches!(self, Self::Terminal(_))
    }
}

// ── Outputs (machine → driver) ────────────────────────────────────────────────

/// Successful completion of a command.
#[derive(Debug, Clone)]
pub(crate) enum OpOk {
    /// Nothing to return.
    Unit,
    /// A refresh or store produced these tokens.
    Tokens(TokenSet),
    /// The current tokens (a read), or the updated ones (`ReplaceUser`).
    Current(Option<TokenSet>),
    /// Whether `Clear` dropped anything.
    Cleared(bool),
    /// A fresh access token (`AccessToken`).
    AccessToken(String),
}

/// What made a grant `Revoked`.
#[derive(Debug)]
pub(crate) enum RevokedReason {
    /// `Clear` on a grant (`OAuthGrant::revoke()` / explicit clear).
    Explicit,
    /// The refresh was rejected for good.
    Terminal(AuthError),
}

/// The terminal error a grant was revoked by, kept to build the
/// `AuthError::GrantRevoked` every later call fails with (`AuthError` is not
/// `Clone`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RevokedInfo {
    /// HTTP status of the rejection, if it was an API error.
    pub status: Option<u16>,
    /// The error's message.
    pub message: String,
    /// GoTrue's error code, if it sent one.
    pub error_code: Option<AuthErrorCode>,
}

impl RevokedInfo {
    /// Describe `err`.
    pub(crate) fn of(err: &AuthError) -> Self {
        Self {
            status: err.status(),
            message: err.to_string(),
            error_code: err.error_code().cloned(),
        }
    }

    /// The error of a client-authentication failure
    /// ([`RefreshError::ClientAuth`]).
    pub(crate) fn to_client_auth_error(&self) -> AuthError {
        AuthError::OAuthClientAuthFailed {
            status: self.status,
            message: self.message.clone(),
            error_code: self.error_code.clone(),
        }
    }

    /// The error every later call fails with.
    pub(crate) fn to_error(&self) -> AuthError {
        AuthError::GrantRevoked {
            status: self.status,
            message: self.message.clone(),
            error_code: self.error_code.clone(),
        }
    }
}

/// A state change for the subscribers, run by the driver after the commit
/// it reports (and after that commit's `Persist`).
#[derive(Debug)]
pub(crate) enum Change {
    /// A user-session event, exactly as `AuthClient` broadcasts it (boxed:
    /// a `Session` is large and an event is moved once). In cross-tab mode
    /// the driver also posts it to the other tabs.
    Session(Box<AuthStateChange>),
    /// A user-session event that mirrors state *another* client wrote
    /// (received from another tab, or read back from the shared storage):
    /// the subscribers are told, but nothing was persisted for it and the
    /// driver never posts it to other tabs (they already have it).
    Adopted(Box<AuthStateChange>),
    /// A grant's tokens were stored or refreshed (the new set).
    GrantRefreshed(Box<TokenSet>),
    /// A grant was revoked: by a terminal refresh error, or explicitly.
    GrantRevoked(RevokedReason),
}

/// What the driver must do next, in causal order.
#[derive(Debug)]
pub(crate) enum Output {
    /// `POST /token?grant_type=refresh_token` (or `/oauth/token`) with
    /// `refresh_token`; report the outcome with `refresh_done(attempt, ..)`.
    /// At most one is in flight at a time.
    Refresh {
        /// Echoed in `refresh_done`.
        attempt: AttemptId,
        /// The token to spend.
        refresh_token: String,
    },
    /// `storage.get_item(storage_key)`; report with `storage_loaded`.
    LoadStored,
    /// `storage.set_item(storage_key, value)` (or `remove_item` for
    /// `None`); report with `persisted(id, ..)`. For sessions the result is
    /// logged and ignored (the in-memory session keeps working); for grants
    /// the machine waits for it before the new tokens become visible.
    Persist {
        /// Echoed in `persisted`.
        id: PersistId,
        /// JSON of the tokens, or `None` to remove them.
        value: Option<String>,
    },
    /// Remove the stored PKCE code verifier (sessions, on sign-out).
    RemoveCodeVerifier,
    /// Write the access token (or `None`) to the shared `AccessToken` slot
    /// (sessions only).
    SyncTokenSink(Option<String>),
    /// Notify the subscribers.
    Emit(Change),
    /// Resolve a caller's pending result.
    Complete {
        /// The operation.
        op: OpId,
        /// Its outcome.
        result: Result<OpOk, AuthError>,
    },
}

// ── Initialization state ──────────────────────────────────────────────────────

/// Where the lazy storage load stands (the old `OnceCell<()>` plus the
/// in-progress `recover_session`).
#[derive(Debug)]
pub(crate) enum Init {
    /// Never loaded. The first command that needs it starts the load, unless
    /// tokens were stored before (then that session wins and nothing is
    /// read).
    NotLoaded,
    /// `LoadStored` is out; these commands wait for it, in order.
    Loading(VecDeque<Command>),
    /// The stored tokens are installed and their refresh (they were due) is
    /// queued or in flight; these commands wait for it, in order.
    Recovering(VecDeque<Command>),
    /// Done (for good: the *lazy* load never runs twice; `Reload` and the
    /// cross-tab reads of `sync.rs` read storage again without going back
    /// through this state).
    Loaded,
}

impl Init {
    /// A short name, for test output.
    pub(crate) fn name(&self) -> &'static str {
        match self {
            Init::NotLoaded => "NotLoaded",
            Init::Loading(_) => "Loading",
            Init::Recovering(_) => "Recovering",
            Init::Loaded => "Loaded",
        }
    }

    /// Whether a `LoadStored` is outstanding.
    pub(crate) fn is_loading(&self) -> bool {
        matches!(self, Init::Loading(_))
    }
}

// ── Machine ───────────────────────────────────────────────────────────────────

/// The token state machine. One owner, no I/O, no clock, no locks.
pub(crate) struct TokenMachine {
    /// Session or grant.
    kind: TokenKind,
    /// `MachineConfig::refresh_margin`.
    default_margin: Duration,
    /// `MachineConfig::cross_tab`: the commit guard is on.
    cross_tab: bool,
    /// Lazy storage load.
    init: Init,
    /// The `Clear`s issued while the load is out (they decide its result).
    load_clears: LoadClears,
    /// A `LoadStored` is out (for the lazy load, a reload, or the commit
    /// guard; never more than one at a time, see `sync.rs`).
    load_out: bool,
    /// A reload (`Reload` / tab visibility) waits for the storage read.
    reload: Option<Reload>,
    /// `Reload` callers waiting for the refresh their reload found due
    /// (`Path::Reload`); completed when it resolves.
    reload_ops: Vec<OpId>,
    /// The current tokens (`RwLock<Option<Session>>`).
    tokens: Option<TokenSet>,
    /// Digests of the refresh tokens the stored chain rotated away from,
    /// oldest first, at most [`SPENT_REFRESH_TOKEN_HISTORY`].
    spent: VecDeque<RefreshTokenDigest>,
    /// The refresh (or, for grants, the persist of its result) in flight:
    /// the holder of the single-flight lock.
    flight: Option<Flight>,
    /// Callers waiting for the lock, in arrival order. Empty whenever
    /// `flight` is `None`.
    queue: VecDeque<Waiter>,
    /// Grants: tokens a refresh produced whose persist failed. Kept out of
    /// sight until a later persist succeeds, so the rotated refresh token is
    /// never lost and the spent one is never sent again.
    held: Option<Held>,
    /// `Invalidate` was called and no new tokens have been committed since.
    invalidated: bool,
    /// Grants: the last refresh of the stored chain failed client
    /// authentication ([`RefreshError::ClientAuth`]). While set, nothing
    /// sends a refresh (auto-refresh skips, queued callers fail at once);
    /// cleared by a commit, `Invalidate` and a new `AccessToken`.
    client_auth_failed: Option<RevokedInfo>,
    /// Grants: the terminal error the chain was revoked by; `Some` only
    /// while no tokens are stored.
    revoked: Option<RevokedInfo>,
    /// The auto-refresh configuration and loop.
    auto: AutoRefresh,
    /// Outputs not yet drained by the driver, in causal order.
    outputs: VecDeque<Output>,
    /// The next `AttemptId`.
    next_attempt: u64,
    /// The next `PersistId`.
    next_persist: u64,
    /// `now` of the last `handle_timeout` call (invariant 8 of realtime,
    /// kept here: a deadline is never earlier than it). Rebased with the
    /// deadlines when the clock jumps back.
    last_timeout_now: Now,
    /// `now` of the last input of any kind. An input with an earlier `now`
    /// is a backward wall-clock jump (NTP, sleep/wake): every armed deadline
    /// is moved back by the same amount, so the remaining wait is kept and
    /// the auto-refresh loop keeps ticking as the old monotonic sleep did.
    /// Expiry decisions still compare the raw wall clock with `expires_at`.
    last_now: Now,
}

impl fmt::Debug for TokenMachine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenMachine")
            .field("kind", &self.kind)
            .field("cross_tab", &self.cross_tab)
            .field("init", &self.init.name())
            .field("load_out", &self.load_out)
            .field("reload", &self.reload)
            .field("reload_ops", &self.reload_ops)
            .field("tokens", &self.tokens)
            .field("spent", &format_args!("{} digest(s)", self.spent.len()))
            .field("flight", &self.flight)
            .field("queue", &self.queue)
            .field("held", &self.held.is_some())
            .field("invalidated", &self.invalidated)
            .field("client_auth_failed", &self.client_auth_failed)
            .field("revoked", &self.revoked)
            .field("auto", &self.auto)
            .field("outputs", &self.outputs.len())
            .finish()
    }
}

impl TokenMachine {
    /// An empty, uninitialized machine.
    pub(crate) fn new(config: &MachineConfig) -> Self {
        Self {
            kind: config.kind,
            default_margin: config.refresh_margin,
            cross_tab: config.cross_tab && config.kind == TokenKind::UserSession,
            init: Init::NotLoaded,
            load_clears: LoadClears::default(),
            load_out: false,
            reload: None,
            reload_ops: Vec::new(),
            tokens: None,
            spent: VecDeque::new(),
            flight: None,
            queue: VecDeque::new(),
            held: None,
            invalidated: false,
            client_auth_failed: None,
            revoked: None,
            auto: AutoRefresh::new(config.hidden && config.cross_tab),
            outputs: VecDeque::new(),
            next_attempt: 1,
            next_persist: 1,
            last_timeout_now: Duration::ZERO,
            last_now: Duration::ZERO,
        }
    }

    // ── Inputs ────────────────────────────────────────────────────────────

    /// A caller's command. Commands that `ensure_initialized()` wait for the
    /// storage load (started here if it never ran); the rest run at once.
    pub(crate) fn handle_command(&mut self, now: Now, cmd: Command) {
        self.observe(now);
        if cmd.needs_init() {
            if let Some(cmd) = self.gate_init(cmd) {
                self.run(now, cmd);
            }
        } else {
            self.run(now, cmd);
        }
    }

    /// Fire the auto-refresh tick if it is due. A late call (with `now`
    /// well past the deadline) behaves as if the tick fired at `now`.
    pub(crate) fn handle_timeout(&mut self, now: Now) {
        self.observe(now);
        self.last_timeout_now = self.last_timeout_now.max(now);
        if self.auto.take_due(now) {
            self.auto_tick(now);
        }
    }

    /// The outcome of the `Refresh` with `attempt`. Results for any other
    /// attempt (a duplicate, or one the machine no longer waits for) are
    /// dropped.
    pub(crate) fn refresh_done(
        &mut self,
        now: Now,
        attempt: AttemptId,
        result: Result<TokenSet, RefreshError>,
    ) {
        self.observe(now);
        self.on_refresh_done(now, attempt, result);
    }

    /// The outcome of `LoadStored`. Dropped when no load is outstanding.
    pub(crate) fn storage_loaded(&mut self, now: Now, result: Result<Option<String>, AuthError>) {
        self.observe(now);
        self.on_storage_loaded(now, result);
    }

    /// Another client of the same storage (a browser tab) reported `event`
    /// with `session` (`None` for a sign-out): adopt that state without
    /// persisting it (it is already in storage) and tell the subscribers
    /// with `Change::Adopted` (never re-broadcast). Sessions only; a grant
    /// drops it. See `sync.rs`.
    ///
    /// Fed by the wasm32 cross-tab component (`crate::cross_tab`); no
    /// native driver produces it yet.
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    pub(crate) fn external_change(
        &mut self,
        now: Now,
        event: AuthChangeEvent,
        session: Option<TokenSet>,
    ) {
        self.observe(now);
        self.on_external_change(now, event, session);
    }

    /// The tab became visible (`true`) or hidden (`false`). Hidden pauses
    /// the auto-refresh loop; visible resumes it, reads storage again and
    /// refreshes if due, as auth-js does on `visibilitychange`. See
    /// `sync.rs`.
    ///
    /// Fed by the wasm32 cross-tab component (`crate::cross_tab`); no
    /// native driver produces it yet.
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    pub(crate) fn visibility(&mut self, now: Now, visible: bool) {
        self.observe(now);
        self.on_visibility(now, visible);
    }

    /// The outcome of the `Persist` with `id`. Only a grant's
    /// refresh-result persist changes anything; the rest (session persists,
    /// unknown ids) are logged by the driver and dropped here.
    pub(crate) fn persisted(&mut self, now: Now, id: PersistId, result: Result<(), AuthError>) {
        self.observe(now);
        self.on_persisted(now, id, result);
    }

    /// Note the wall clock of an input. If it went backwards since the last
    /// input, keep every armed deadline's remaining wait by moving it back
    /// by the same amount (see `last_now`). A forward jump needs nothing: a
    /// deadline that is now in the past fires on the next `handle_timeout`,
    /// like a late tick.
    fn observe(&mut self, now: Now) {
        if now < self.last_now {
            let back = self.last_now - now;
            self.auto.rebase(back);
            self.last_timeout_now = self.last_timeout_now.saturating_sub(back);
        }
        self.last_now = now;
    }

    // ── Outputs ───────────────────────────────────────────────────────────

    /// The next output, in causal order. The driver drains until `None`
    /// after every input.
    pub(crate) fn poll_output(&mut self) -> Option<Output> {
        self.outputs.pop_front()
    }

    /// The auto-refresh tick's deadline, if the loop is sleeping.
    pub(crate) fn poll_timeout(&self) -> Option<Now> {
        self.auto.deadline()
    }

    // ── Read-only state ───────────────────────────────────────────────────

    /// Session or grant.
    pub(crate) fn kind(&self) -> TokenKind {
        self.kind
    }

    /// `is_auto_refresh_running()`: a loop exists (sleeping or refreshing).
    pub(crate) fn is_auto_refresh_running(&self) -> bool {
        self.auto.is_running()
    }

    /// Whether `refresh_token` is one the stored chain rotated away from.
    pub(crate) fn is_spent(&self, refresh_token: &str) -> bool {
        self.spent.contains(&refresh_token_digest(refresh_token))
    }

    // ── White-box views for the tests ─────────────────────────────────────
    // (the driver reads the machine only through its outputs)

    /// The current tokens (`OAuthGrant`'s refresh reads the stored scope /
    /// id_token to carry them over a refresh response that omits them).
    pub(crate) fn tokens(&self) -> Option<&TokenSet> {
        self.tokens.as_ref()
    }

    /// Where the storage load stands.
    #[cfg(test)]
    pub(crate) fn init(&self) -> &Init {
        &self.init
    }

    /// Whether the storage load has completed (for good).
    #[cfg(test)]
    pub(crate) fn is_initialized(&self) -> bool {
        matches!(self.init, Init::Loaded)
    }

    /// Whether a `LoadStored` is outstanding (for any purpose).
    #[cfg(test)]
    pub(crate) fn load_outstanding(&self) -> bool {
        self.load_out
    }

    /// Whether the commit guard is on.
    #[cfg(test)]
    pub(crate) fn is_cross_tab(&self) -> bool {
        self.cross_tab
    }

    /// The reload waiting for the storage read, if any.
    #[cfg(test)]
    pub(crate) fn reload(&self) -> Option<&Reload> {
        self.reload.as_ref()
    }

    /// The refresh (or grant persist) in flight.
    #[cfg(test)]
    pub(crate) fn flight(&self) -> Option<&Flight> {
        self.flight.as_ref()
    }

    /// Callers waiting for the single-flight lock, in order.
    #[cfg(test)]
    pub(crate) fn queue(&self) -> &VecDeque<Waiter> {
        &self.queue
    }

    /// The spent digests, oldest first.
    #[cfg(test)]
    pub(crate) fn spent(&self) -> &VecDeque<RefreshTokenDigest> {
        &self.spent
    }

    /// Grants: tokens whose persist failed, waiting for a retry.
    #[cfg(test)]
    pub(crate) fn held(&self) -> Option<&Held> {
        self.held.as_ref()
    }

    /// `Invalidate` was called and nothing was committed since.
    #[cfg(test)]
    pub(crate) fn is_invalidated(&self) -> bool {
        self.invalidated
    }

    /// Grants: why the chain was revoked, if it was.
    #[cfg(test)]
    pub(crate) fn revoked(&self) -> Option<&RevokedInfo> {
        self.revoked.as_ref()
    }

    /// Grants: whether the last refresh failed client authentication and
    /// nothing (a store, `Invalidate`, `AccessToken`) has reset it.
    #[cfg(test)]
    pub(crate) fn client_auth_failed(&self) -> bool {
        self.client_auth_failed.is_some()
    }

    /// Grants: whether a terminal refresh error revoked the chain (and no
    /// new tokens were stored since).
    pub(crate) fn is_revoked(&self) -> bool {
        self.revoked.is_some()
    }

    /// The auto-refresh state.
    #[cfg(test)]
    pub(crate) fn auto(&self) -> &AutoRefresh {
        &self.auto
    }

    /// The margin `GetSession` / `AccessToken` refresh within: the
    /// auto-refresh configuration's if one is set, else the machine's.
    pub(crate) fn margin(&self) -> Duration {
        self.auto.margin().unwrap_or(self.default_margin)
    }

    // ── Helpers ───────────────────────────────────────────────────────────

    /// Queue an output.
    fn emit(&mut self, output: Output) {
        self.outputs.push_back(output);
    }

    /// Complete a caller's operation.
    fn complete(&mut self, op: OpId, result: Result<OpOk, AuthError>) {
        self.emit(Output::Complete { op, result });
    }

    /// The error a read of missing tokens gets: `GrantRevoked` while a grant
    /// is revoked, else `NoSession`.
    fn no_tokens_error(&self) -> AuthError {
        match &self.revoked {
            Some(info) => info.to_error(),
            None => AuthError::NoSession,
        }
    }

    /// Run a command that is past the initialization gate.
    fn run(&mut self, now: Now, cmd: Command) {
        match cmd {
            Command::Store {
                op,
                set,
                event,
                spent,
            } => self.cmd_store(now, op, set, event, spent),
            Command::ReplaceUser {
                op,
                access_token,
                user,
            } => self.cmd_replace_user(op, &access_token, *user),
            Command::GetSession { op } => self.cmd_read_refreshing(now, Path::GetSession(op)),
            Command::Stored { op } => {
                let current = self.tokens.clone();
                self.complete(op, Ok(OpOk::Current(current)));
            }
            Command::InitialSession { op } => {
                self.cmd_read_refreshing(now, Path::InitialSession(op))
            }
            Command::RefreshCurrent { op } => self.cmd_refresh_current(now, op),
            Command::RefreshWith { op, token } => self.enqueue(now, Waiter::With { op, token }),
            Command::Clear { op, reason } => self.cmd_clear(now, op, reason),
            Command::Initialize { op } => {
                let current = self.tokens.clone();
                self.complete(op, Ok(OpOk::Current(current)));
            }
            Command::Reload { op } => self.cmd_reload(now, op),
            Command::StartAutoRefresh { op, config } => {
                self.start_auto_refresh(now, config);
                self.complete(op, Ok(OpOk::Unit));
            }
            Command::StopAutoRefresh { op } => {
                self.stop_auto_refresh();
                self.complete(op, Ok(OpOk::Unit));
            }
            Command::Invalidate { op } => {
                self.invalidated = true;
                self.client_auth_failed = None;
                self.complete(op, Ok(OpOk::Unit));
            }
            Command::AccessToken { op } => self.cmd_access_token(now, op),
        }
    }

    /// `get_session()` / the `InitialSession` read: refresh first when the
    /// tokens are expired, within the margin or invalidated.
    fn cmd_read_refreshing(&mut self, now: Now, path: Path) {
        let op = path.op().unwrap_or(OpId(0));
        let Some(set) = &self.tokens else {
            self.complete(op, Ok(OpOk::Current(None)));
            return;
        };
        if !self.invalidated && !should_refresh(set, self.margin(), now) {
            let current = Some(set.clone());
            self.complete(op, Ok(OpOk::Current(current)));
            return;
        }
        let used = set.refresh_token.clone();
        self.enqueue(now, Waiter::Stored { used, path });
    }

    /// `refresh_current_session()`.
    fn cmd_refresh_current(&mut self, now: Now, op: OpId) {
        let Some(set) = &self.tokens else {
            let err = self.no_tokens_error();
            self.complete(op, Err(err));
            return;
        };
        let used = set.refresh_token.clone();
        self.enqueue(
            now,
            Waiter::Stored {
                used,
                path: Path::RefreshCurrent(op),
            },
        );
    }

    /// `OAuthGrant::access_token()`.
    fn cmd_access_token(&mut self, now: Now, op: OpId) {
        // An explicit call retries after a client-authentication failure.
        self.client_auth_failed = None;
        let Some(set) = &self.tokens else {
            let err = self.no_tokens_error();
            self.complete(op, Err(err));
            return;
        };
        if !self.invalidated && !should_refresh(set, self.margin(), now) {
            let token = set.access_token.clone();
            self.complete(op, Ok(OpOk::AccessToken(token)));
            return;
        }
        let used = set.refresh_token.clone();
        self.enqueue(
            now,
            Waiter::Stored {
                used,
                path: Path::AccessToken(op),
            },
        );
    }

    // ── Invariants (brief §8; checked by the tests after every step) ──────

    #[cfg(test)]
    /// Check the structural invariants the machine can see on its own
    /// (1, 6 and the internal consistency behind 2, 3 and 4). The output
    /// stream properties (the token on every `Refresh`, exactly-once
    /// completion, `Persist` before `Emit`, no `Refresh` while the stored
    /// tokens are unknown or after a terminal outcome) are checked by the
    /// test harness. Returns a description of the first violation.
    pub(crate) fn check_invariants(&self) -> Result<(), String> {
        // 1: at most one refresh in flight is the type; the queue is drained
        // whenever the lock is free.
        if self.flight.is_none() && !self.queue.is_empty() {
            return Err(format!(
                "{} waiters queued with no refresh in flight",
                self.queue.len()
            ));
        }
        if let Some(flight) = &self.flight {
            // The request carries the holder's token.
            let expected = match &flight.holder {
                Holder::Stored { used, .. } => used,
                Holder::Unknown { token, .. } => token,
            };
            match &flight.stage {
                Stage::Requesting { token, .. } if token != expected => {
                    return Err("in-flight refresh token differs from its holder's".to_string());
                }
                Stage::Persisting { .. } if self.kind != TokenKind::OAuthGrant => {
                    return Err("a session machine is waiting for a persist".to_string());
                }
                Stage::Verifying(_) if !self.cross_tab => {
                    return Err("a commit guard read outside cross-tab mode".to_string());
                }
                // A fresh verify read is out, or one is awaited.
                Stage::Verifying(verify) if verify.fresh && !self.load_out => {
                    return Err("a fresh commit guard read with no LoadStored out".to_string());
                }
                _ => {}
            }
        }
        if self.cross_tab && self.kind != TokenKind::UserSession {
            return Err("cross-tab mode on a grant machine".to_string());
        }

        // Storage reads: a reload waits only while a read is out; the lazy
        // load is a read.
        if self.reload.is_some() && !self.load_out {
            return Err("a reload waiting with no LoadStored out".to_string());
        }
        if self.init.is_loading() && !self.load_out {
            return Err("Loading with no LoadStored out".to_string());
        }
        // Reload callers wait only for a `Path::Reload` refresh.
        if !self.reload_ops.is_empty() {
            let reloads = self
                .queue
                .iter()
                .filter(|w| {
                    matches!(
                        w,
                        Waiter::Stored {
                            path: Path::Reload,
                            ..
                        }
                    )
                })
                .count()
                + usize::from(matches!(
                    self.flight.as_ref().map(|f| &f.holder),
                    Some(Holder::Stored {
                        path: Path::Reload,
                        ..
                    })
                ));
            if reloads == 0 {
                return Err(format!(
                    "{} reload callers waiting with no reload refresh",
                    self.reload_ops.len()
                ));
            }
        }

        // Spent history: bounded, deduplicated.
        if self.spent.len() > SPENT_REFRESH_TOKEN_HISTORY {
            return Err(format!("{} spent digests", self.spent.len()));
        }
        for (i, digest) in self.spent.iter().enumerate() {
            if self.spent.iter().skip(i + 1).any(|d| d == digest) {
                return Err("duplicate spent digest".to_string());
            }
        }

        // Grant-only state.
        if self.kind != TokenKind::OAuthGrant {
            if self.held.is_some() {
                return Err("held tokens on a session machine".to_string());
            }
            if self.revoked.is_some() {
                return Err("revoked session machine".to_string());
            }
        }
        if self.kind != TokenKind::OAuthGrant && self.client_auth_failed.is_some() {
            return Err("client-auth failure on a session machine".to_string());
        }
        if self.revoked.is_some() && self.tokens.is_some() {
            return Err("revoked with tokens stored".to_string());
        }

        // Clears are remembered only while a load is out.
        if !self.init.is_loading()
            && (self.load_clears.explicit || !self.load_clears.signed_out.is_empty())
        {
            return Err("clears recorded with no storage load outstanding".to_string());
        }

        // Initialization: exactly one Recover waiter while Recovering, none
        // otherwise; nothing waits while NotLoaded or Loaded.
        let recovers = self
            .queue
            .iter()
            .filter(|w| {
                matches!(
                    w,
                    Waiter::Stored {
                        path: Path::Recover,
                        ..
                    }
                )
            })
            .count()
            + usize::from(matches!(
                self.flight.as_ref().map(|f| &f.holder),
                Some(Holder::Stored {
                    path: Path::Recover,
                    ..
                })
            ));
        let expected = usize::from(matches!(self.init, Init::Recovering(_)));
        if recovers != expected {
            return Err(format!(
                "{recovers} recover waiters while {}",
                self.init.name()
            ));
        }

        // 6: a deadline only while a loop sleeps; a running loop has a
        // configuration; a refreshing loop has exactly one Auto waiter.
        self.auto.check_consistency()?;
        if let Some(generation) = self.auto.refreshing_generation() {
            let autos = self
                .queue
                .iter()
                .filter(
                    |w| matches!(w, Waiter::Stored { path: Path::Auto(g), .. } if *g == generation),
                )
                .count()
                + usize::from(matches!(
                    self.flight.as_ref().map(|f| &f.holder),
                    Some(Holder::Stored { path: Path::Auto(g), .. }) if *g == generation
                ));
            if autos != 1 {
                return Err(format!(
                    "{autos} auto waiters for the refreshing loop (generation {generation})"
                ));
            }
        } else if let Some(generation) = self.auto.generation() {
            let autos = self
                .queue
                .iter()
                .filter(
                    |w| matches!(w, Waiter::Stored { path: Path::Auto(g), .. } if *g == generation),
                )
                .count();
            if autos != 0 {
                return Err(format!(
                    "{autos} auto waiters for a sleeping loop (generation {generation})"
                ));
            }
        }
        if let Some(at) = self.poll_timeout() {
            if at < self.last_timeout_now {
                return Err(format!(
                    "deadline {at:?} earlier than the last handled now {:?}",
                    self.last_timeout_now
                ));
            }
        }
        Ok(())
    }
}
