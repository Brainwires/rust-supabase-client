# Phase 0 brief: auth `TokenMachine` type design

Companion to `auth-sans-io-plan.md`. Everything here is `pub(crate)` unless it says otherwise. The rules
match `realtime-sans-io-types.md` §0: no async, tokio, locks, clock reads, `cfg(target_arch)` or callbacks
inside the machine. It is deterministic and `Send`, and never panics on any input.

## 1. Time
- `type UnixTime = i64`: seconds since the epoch, wall clock, the same unit as `Session::expires_at`.
- Every entry point takes `now: UnixTime`.
- `poll_timeout() -> Option<UnixTime>`; `handle_timeout(now)` fires every due deadline in order (as in
  realtime).
- Sub-second timing (`check_interval` may be 20 ms in tests) needs a finer unit. Use
  **`Now = std::time::Duration` since the UNIX epoch**. It converts to seconds for `expires_at` comparisons with
  exactly the arithmetic the current code uses (`now_secs()` truncates), so `should_refresh` and `is_expired` keep
  their exact semantics.

## 2. Token kinds
```rust
enum TokenKind { UserSession, OAuthGrant }
struct TokenSet {           // what the machine stores
    access_token: String,
    refresh_token: String,
    expires_at: Option<i64>,
    expires_in: i64,
    payload: TokenPayload,  // UserSession: Box<Session> (keeps user/token_type verbatim); OAuthGrant: OAuthTokens
}
```
The machine never inspects the payload beyond the shared fields. Commits replace the whole `TokenSet`.

## 3. Commands (API → machine)
Each command carries `op: OpId`.
- **Store** `{ set: TokenSet, event: ChangeEvent, spent: Option<String> }`: covers every sign-in/verify/
  exchange/mfa/set_session path, plus `refresh_session`'s unknown-token arm (with `spent`).
- **ReplaceUser** `{ access_token, user }`: the `update_user` path. The commit happens only if
  `access_token` matches the stored one. It emits `UserUpdated` with `Some(session)` or `None`, exactly as
  today.
- **GetSession**: the `get_session` semantics, including refresh-on-margin and the stale fallback.
- **RefreshCurrent**: `refresh_current_session`.
- **RefreshWith** `{ token }`: the three arms of `refresh_session` (stored / spent / unknown). Keep the
  unknown-arm lock-hold semantics: concurrent unknown calls with the same token produce one request.
- **Clear** `{ reason: ClearReason }`: `clear_session` (unconditional, cancels the auto-refresh task) and
  `sign_out` success (conditional on `access_token`, also cancels the task). Mirror `emit_signed_out` vs
  `clear_session_if` precisely: the code verifier is discarded and `SignedOut` is emitted in both.
- **Initialize**: lazy, once. A storage error fails the op and leaves the machine uninitialized (retried on
  the next call). A corrupt value is removed, and the result is Ok(empty).
- **StartAutoRefresh** `{ config }`, **StopAutoRefresh**, and the implicit resume after a store
  (`resume_auto_refresh`).
- **Invalidate** (OAuthGrant): force the next `GetSession`/`AccessToken` to refresh.
- **AccessToken** (OAuthGrant): a fresh access token, refreshing single-flight if it is within the margin or
  invalidated.

## 4. Inputs from the driver
- `refresh_done(now, attempt: AttemptId, Result<TokenSet, RefreshError>)`, where
  `RefreshError = Terminal(AuthError) | Transient(AuthError)`. The driver classifies with today's
  `is_invalid_refresh_token`, extended for grants with the codes in the plan.
- `storage_loaded(now, Result<Option<String>, AuthError>)`
- `persisted(now, PersistId, Result<(), AuthError>)`
  - Sessions: errors are logged and ignored, exactly as today, so the machine may treat persist as
    fire-and-forget.
  - OAuthGrant: the persist **must** complete before the new tokens become visible or are returned. A failed
    persist leaves the new tokens held but not handed out, and the op fails with the persist error. Document
    this.
- `handle_timeout(now)`

## 5. Outputs
- `Refresh { attempt, refresh_token }`
- `LoadStored`
- `Persist { id, value: Option<String> }`
- `RemoveCodeVerifier`
- `SyncTokenSink(Option<String>)`
- `Emit(AuthStateChange)`
- `Complete { op, result }`

Ordering contract: for any commit the order is `SyncTokenSink` → `Persist` → memory commit (internal) →
`Emit` → `Complete`, which matches today. Sign-out emits `RemoveCodeVerifier` before `Emit(SignedOut)`.

## 6. Auto-refresh (parity)
- Today it polls every `check_interval`. With no session or not `should_refresh(margin)`: failures = 0.
- Skip-based backoff: after N consecutive transient failures, with `backoff = max_retries.max(1)`, only every
  Nth tick attempts a refresh. Terminal / NoSession / Ok reset `failures`.
- Model it as a periodic deadline owned by the machine, with the same counters.
- A cancel only takes effect at the next tick. An in-flight refresh is never aborted; its result still commits
  under the usual "still current" checks.

## 7. Spent history
- SHA-256 digests, capped at 16, deduplicated.
- Cleared on any commit whose refresh token differs from the stored one, **except**
  `commit_refreshed_session` (records the spent token and keeps the chain).
- `store_session_spending` records `spent` after the commit.
- `recover_session` clears.
- Exact parity with the 0.4.1 rules (see the `client.rs` doc comments and the `spent_refresh_token*` tests).

## 8. Invariants (`check_invariants()`, run after every step in tests)
1. At most one refresh in flight per machine.
2. A `Refresh` output's token is never in the spent history and equals the stored chain's current token, or the
   explicit unknown-arm token.
3. No `Refresh` while uninitialized or after a terminal outcome for that token.
4. Every OpId completes exactly once; waiters on a single flight each get one completion.
5. An `Emit` for a commit is always preceded by that commit's `Persist`, and a `SignedOut` by
   `RemoveCodeVerifier`.
6. Deadlines exist only for live things (the auto-refresh tick only while auto-refresh is configured and
   running).
7. Replay determinism.

## 9. Layout
```
src/token_machine/{mod.rs, refresh.rs, store.rs, auto.rs, tests/{harness.rs, scenarios_*.rs, proptest_*.rs}}
src/token_driver/  (phase 2)
```

## 10. Decisions recorded in phase 1 (corrections to §3–§8)
- **Waiters.** After the flight commits, each waiter decides again against the committed state. This is
  fair-mutex handover parity: on success they see the new tokens; after a *transient* failure the next waiter
  sends its own request (`waiters_after_a_transient_failure_send_their_own_request`). "Every waiter gets that
  flight's outcome" holds only for grants' `AccessToken` on success.
- **Invariant 3 is precise, not absolute.** Today the auto-refresh loop never waited for init, and a caller
  whose storage load failed proceeds uninitialized. A spent/terminal token may be sent again only when a caller
  supplies it explicitly (`refresh_session` / store).
- **`Output::Emit` carries `Change`** = `Session(AuthStateChange)` | `GrantRefreshed(TokenSet)` |
  `GrantRevoked(reason)`. The session case is byte-identical to today's broadcast.
- **Extra commands.** `Stored` (the `stored_session()` read) and `InitialSession` (`GetSession` that falls back
  to the stored tokens and never fails; the subscription's first `next()` uses it).
- **Grants:**
  - only refresh results are persist-before-visible, and only while their chain is still the stored one (a result for a cleared, revoked or replaced chain is never persisted, since 0.6.0); a failed persist holds the tokens and the next decision
    re-persists rather than re-sending the rotated token;
  - a `Store` of new tokens is what clears `revoked`, not `Clear`;
  - the op that hits a terminal error gets `AuthError::GrantRevoked`;
  - an unknown-arm terminal never clears or revokes, unless its token has become the stored chain's while the
    request was out (a store, or a cross-tab adoption, of the same tokens): the rejection is then the stored
    chain's and is handled as one, as `refresh_session` would have if the tokens had been stored before the call
    (cleared / revoked under the usual "still current" check, guarded in cross-tab mode; a client-authentication
    rejection pauses the chain). Since 0.6.1: before, the dead token stayed stored and the next waiter sent it
    again, against invariant 3 (sessions and grants alike).
- **Unknown-arm result under a clear or a store (0.6.1, auth-js `_callRefreshToken` parity).** The unknown arm
  records the chain held when its request was sent (`Holder::Unknown::start`, auth-js's pre-fetch storage
  snapshot) and every flight notes a `Clear` that ran while it was out (`Flight::cleared`, auth-js's
  `_sessionRemovalEpoch`). When the result would commit (on arrival; for grants on `persisted`; in cross-tab
  mode on the guard read) it is discarded if a `Clear` ran (any `ClearReason` that cleared, even with nothing
  held) or if `start` was `Some` and the chain held now differs (cleared, or replaced by a store / adoption):
  nothing is installed, persisted, held or emitted, the spent history is left as the clear or store left it, and
  the caller gets the current tokens if a store followed, else `NoSession` / `GrantRevoked`. `start == None` with
  only a store during the request installs the result as before (auth-js: a `null` snapshot never fires the
  guard). The discard needs no storage read in cross-tab mode: nothing is committed. Before 0.6.1 the result
  always replaced the stored tokens and resurrected an explicitly cleared session (sessions and grants).
- **Bug fix scheduled for phase 2 (deliberate behaviour change).** A `Clear` while the first storage load is in
  flight must win, so the loaded session is discarded, as a `Store` during the load already does. Today the
  loaded session is installed after the clear and resurrects it.
- **Phase 2 decisions.** (a) A `Clear { SignedOut { access_token } }` during the load (nothing stored, so
  nothing cleared) is remembered with its token; if the load then brings *that* token's session it is
  discarded and removed from storage (no event: nobody was told about it), while another token's session
  is installed as usual. `Clear { Explicit }` discards whatever the load brings. (b) Every input records
  `now`; an input with an earlier `now` (NTP / sleep-wake correction) moves every armed deadline back by
  the same delta, so the remaining wait is kept and auto-refresh keeps ticking as the old monotonic sleep
  did. Forward jumps need nothing (a past deadline fires on the next input, like a late tick). Expiry
  decisions still use the raw wall clock. The driver sleeps `min(deadline − now, 3600 s)`.

## 11. 0.6.0: cross-tab sync (`sync.rs`)
- **Config.** `MachineConfig::cross_tab: bool` (sessions only). Off: every existing output trace is unchanged.
  `MachineConfig::hidden: bool` (cross-tab only): the tab is hidden at construction (the browser setup samples
  `document.visibilityState`, as auth-js does in `initialize()`), so the auto-refresh loop stays paused until
  `visibility(true)`.
- **Inputs.** `external_change(now, event, Option<TokenSet>)`: adopt another client's state (no `Persist`;
  `SyncTokenSink`; `Emit(Change::Adopted(event))`, which the driver never posts; a different chain clears the
  spent history; same tokens take only the payload; a `None` while `Init::Loading` marks the load's result
  stale like `Clear { Explicit }`). `visibility(now, visible)`: hidden cancels the auto-refresh task and
  suppresses `spawn` (`AutoRefresh::hidden`; a store does not resume it); visible resumes and, once tokens
  have been read or stored, reloads with `announce` (the stored session is emitted as `Adopted(SignedIn)`
  even if unchanged, auth-js `_recoverAndRefresh`). `Command::Reload { op }`: before the first load with
  nothing held it is `Initialize`; while loading it joins the load; otherwise `LoadStored`, adopt what
  differs (`SignedIn` / `SignedOut` as `Adopted`; an unreadable value is removed with the full sign-out
  tail), refresh if due (`Path::Reload`, callers in `reload_ops` complete with the current tokens like
  `Initialize`).
- **Output `Change::Adopted(AuthStateChange)`.** Subscribers are told; nothing was persisted for it (invariant
  5 exempts it); never posted to other tabs.
- **One `LoadStored` at a time** (`load_out`). A read already out serves the lazy load and a reload registered
  meanwhile; the commit guard needs a read issued after its result arrived (`Verify::fresh`), so a guard
  registered while a read was out lets that result pass and gets a new read. Consumption order per read:
  reload, guard, lazy load.
- **Commit guard** (`Stage::Verifying { snapshot, pending: Ok(set) | Terminal(err), fresh }`, cross-tab only).
  `snapshot` is the refresh token storage is expected to hold: the token a stored-chain request spent, or
  the chain held when an unknown-token result arrived (`None` → no guard, as auth-js's null snapshot).
  Unchanged (or unreadable storage) → `commit_result` / `clear_terminal` as before. Changed → discard the
  result, adopt storage (`Adopted(SignedIn | SignedOut)` if it differs), resolve the holder with
  `Tokens(stored)` / `NoSession` (the unknown arm completes `Ok(Tokens(stored))` / `Err(NoSession)`), never
  `Persist(None)` for a terminal error. The lock is held across the read: waiters queue behind it.
- **Invariants added.** `Verifying ⇒ cross_tab ∧ load_out`; `reload.is_some() ⇒ load_out`;
  `Loading ⇒ load_out`; `reload_ops` non-empty ⇒ a `Path::Reload` waiter or holder exists. Proptest: in
  cross-tab mode a refresh result / terminal rejection of the stored chain emits no `Persist` / `Emit`
  before the storage read; a terminal rejection whose fresh read finds another chain (or nothing) emits no
  `Persist(None)`, `RemoveCodeVerifier` or `SignedOut` and the read's chain is held afterwards.
