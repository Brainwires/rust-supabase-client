# Plan: Sans-IO token core for supabase-client-auth (+ managed `OAuthGrant`)

Status: shipped in 0.5.3 (cross-tab session sync followed in 0.6.0). It followed the realtime rewrite (`realtime-sans-io-plan.md`, shipped in 0.5.1).
Target was 0.5.3, an additive release: the `AuthClient` API is unchanged; `OAuthGrant` is new.

## Why
- **The session subsystem is concurrent state spread across locks.** The `AuthClientInner` state is:
  - a tokio `RwLock<Option<Session>>`
  - a tokio single-flight `Mutex`
  - a std `Mutex` holding the spent-token history
  - the auto-refresh task state (`Notify` / `AtomicBool`)
  - a lazy `OnceCell` for initialization
  - a broadcast event channel

  It is mutated from about 12 session-writing paths and a polling refresh loop.
- **Nothing controls time.** Tests use real timestamps, 20 ms check intervals and 300 ms negative waits.
- **The bugs fixed in 0.4.1 were ordering bugs:** spent refresh-token reuse, concurrent refreshes, and
  sign-out racing a refresh.
- **Third-party OAuth grants have the same refresh problem with no help at all.** Our stateless
  `oauth_token_refresh` re-sends whatever token it is given. GoTrue's `/oauth/token` shares
  `tokens.Service.RefreshTokenGrant` with `/token` (`internal/api/oauthserver/handlers.go:506` →
  `internal/tokens/service.go:194`). Replaying a rotated token outside the reuse interval therefore
  **terminates the grant's session** (`LogoutSession` / `RevokeTokenFamily`, error
  `refresh_token_already_used`). supabase-js offers nothing here: the docs say OAuth-client flows
  "require custom implementation and are not available in supabase-js".

## Prior art (researched 2026-12-12, sources in the PR)
| Library | Auto-refresh | Single-flight | Persistence | Margin |
|---|---|---|---|---|
| Go `x/oauth2` `ReuseTokenSource` | yes | yes (mutex across the refresh) | none | 10 s |
| AppAuth `AuthState.performActionWithFreshTokens` | yes | yes (pending-action queue) | app serializes | 60 s |
| Authlib `OAuth2Session` | yes | **no** (races) | `update_token` callback | 60 s |
| Rust `oauth2`, `openidconnect`, `oauth4webapi`, `openid-client` | no (stateless) | — | — | — |

Our `OAuthGrant` takes:
- single-flight from Go and AppAuth;
- the persistence callback from Authlib, but awaited **before** the new tokens are used, so a crash can't lose
  a rotated token;
- an expiry margin of 60 s by default;
- terminal-error classification that matches GoTrue's real error shape.

## Architecture
```
AuthClient (unchanged API) ─┐                         ┌─ OAuthGrant (new, managed third-party grant)
                            ▼                         ▼
                  Driver (one task per token holder: HTTP refresh, storage, events, timers)
                            │ handle_*(input, now) / poll_output()
                            ▼
                  TokenMachine (pure, sync, Send; no I/O, no clock, no async, no locks)
```
- **`TokenMachine`** owns:
  - the current token set (`access`, `refresh`, `expires_at`, plus an opaque payload: the `User` for sessions,
    `scope` / `id_token` for grants);
  - init state (not loaded / loading / loaded);
  - single-flight refresh: one refresh in flight, waiters queued, and every waiter gets that refresh's result;
  - the spent refresh-token digests (bounded, cleared on chain change);
  - auto-refresh scheduling and backoff;
  - the classification of refresh outcomes (success / transient / terminal);
  - events and their ordering.
- **Time:** wall-clock unix seconds are injected (`now: UnixTime`), because expiry is absolute
  (`expires_at`). Deadlines are in the same clock. The driver reads `OffsetDateTime::now_utc()` (or `Date.now()`
  on wasm). Clock jumps are handled by re-deciding at each input; nothing assumes monotonicity beyond
  "deadline ≤ now ⇒ fire".
- **Driver:** executes `Refresh { token }` (HTTP via a pluggable endpoint: the GoTrue `/token` for sessions,
  `/oauth/token` with client auth for grants), `Persist(Option<String>)` (`SessionStore` or callback; the
  awaited result is fed back), `LoadStored`, `Emit(event)`, `Complete { op, .. }`, and timers.
- **Parity first** (as with realtime). Every current session behaviour is reproduced exactly, including
  `get_session`'s refresh-on-expiry and stale fallback, `refresh_session`'s three arms, sign-out vs in-flight
  refresh, the "replaced/cleared while refreshing" discards, lazy init with retry-on-storage-error, event
  ordering (after the storage write and memory commit, before the call returns), `InitialSession`
  synthesis, and the polling auto-refresh loop with its skip-based backoff.

## `OAuthGrant` (new public API, additive)
```rust
let grant = OAuthGrant::builder(project_url, client_id)
    .client_secret(secret)                 // optional (public clients use PKCE only)
    .tokens(initial)                       // or ::from_code_exchange(..) helper
    .persist(|tokens: &OAuthTokens| async { save(tokens).await })   // awaited before new tokens are used
    .refresh_margin(Duration::from_secs(60))
    .auto_refresh(true)                    // background refresh; default false (on-demand only)
    .build()?;
let token = grant.access_token().await?;   // fresh token; single-flight refresh if within margin
grant.invalidate();                        // after a 401: next access_token() refreshes (AppAuth setNeedsTokenRefresh)
let mut events = grant.on_change();        // TokenRefreshed / Revoked(reason)
grant.revoke().await?;                     // optional: POST /oauth/revoke if GoTrue exposes it, then Revoked
```
- **Terminal errors** (`refresh_token_already_used`, `refresh_token_not_found`, `session_not_found`,
  `session_expired`, `user_banned`, `invalid_client`, `invalid_grant`, `unauthorized_client`) put the grant into
  `Revoked`. Every later `access_token()` returns `AuthError::GrantRevoked { reason }` until new tokens are set.
- **Transient errors** (network, 5xx, timeouts) retry with backoff. The current tokens stay usable while
  unexpired.
- **The stateless `oauth_token_refresh` keeps its signature.** A client-wide spent-digest guard makes it fail
  fast with a local error, without a request, when given a refresh token this client already rotated.

## Testing
- **Deterministic scenarios on a virtual wall clock** for the machine: every session test from
  `client.rs` (spent tokens, single-flight, invalid refresh token, transient failures, sign-out races,
  missing `expires_at`, storage init/retry, event order) ported, plus `OAuthGrant` scenarios.
- **Model-based proptest** over random interleavings of commands (sign-in/store, refresh(token), get_session,
  access_token, sign-out, set_session, invalidate), refresh outcomes (ok / transient / each terminal code /
  replaced), storage outcomes (ok / error / corrupt), and clock jumps. Invariants:
  - at most one refresh in flight;
  - a spent token is never sent;
  - a token is never sent after the chain was cleared;
  - every op completes exactly once;
  - events follow their state changes and never precede the persist that they report;
  - once Revoked, no refresh is sent until new tokens are set;
  - output is deterministic on replay.
- **Acceptance:** `tests/hardening.rs` and `tests/integration.rs` (`session_management`) pass **unmodified**.
  In-crate white-box tests that poke internals may be ported. The live suite runs in CI.
- **Coverage:** mutants nightly on `src/token_machine/**`, and scenarios also on wasm32 in Node.

## Phases (fable-lite routing, cargo serialized via the train)
| # | Phase | Who |
|---|---|---|
| 0 | This plan + type brief (`auth-sans-io-types.md`) | Opus (me) |
| 1 | `TokenMachine`: token state, single-flight refresh, spent history, outcome classification, events, init/storage, auto-refresh schedule; harness + scenarios + proptest | fable-implementer |
| 2 | Driver + move `AuthClient`'s session subsystem onto it; delete the locks, `OnceCell`, loop and `Notify`; acceptance suites unmodified | fable-implementer |
| 3 | `OAuthGrant` on the same machine/driver + the stateless-refresh guard; wiremock + live tests against GoTrue's `/oauth/token` | opus-implementer |
| 4 | Whole-machine proptest at 20k in CI, mutants entry, wasm scenario runs, docs/README/CHANGELOG | opus-implementer |
| 5 | Full train, PR, CI incl. live, release 0.5.3 | verifier + me |

## Follow-ups (decide after parity lands)
- **Decided 2026-12-12: no.** auth-js also polls (a 30 s tick; browsers throttle long timers), our machine already handles clock jumps, and a single deadline would trade supabase-js parity for little gain. ~~Replace the polling auto-refresh (a `check_interval` tick) with a single deadline at `expires_at − margin`
  (exact, fewer wakeups).~~
- **Done in 0.6.0: cross-tab / cross-process session sync** (`src/token_machine/sync.rs`, `src/cross_tab.rs`,
  `LocalStorageStore`). Researched against auth-js HEAD 2026-12-11: since v2.107.0 auth-js is **lockless**
  (`migrations/lockless-coordination.md`): in-tab single-flight, cross-tab races left to GoTrue's
  parent-of-active rule, a *commit guard* in `_callRefreshToken` (snapshot storage before the request,
  re-read after; a cleared or replaced slot discards the rotated tokens), a `BroadcastChannel` named
  `storageKey` posting `{event, session}` for every event but `INITIAL_SESSION` (receivers notify with
  `broadcast = false`), and `visibilitychange` (hidden stops the ticker; visible starts it and re-reads
  storage, `_recoverAndRefresh`). **No `storage` event listener and no Web Locks: we match that, and
  implement no Web Locks either.** The machine gained `external_change` (adopt another tab's state, no
  persist, `Change::Adopted` is never re-posted), `Command::Reload` / `AuthClient::reload_session()`
  (re-read storage after the lazy load), `visibility`, and `MachineConfig::cross_tab` (the commit guard as
  `Stage::Verifying`: a refresh result or a terminal rejection of the stored chain waits for a fresh storage
  read; a changed slot discards the result and adopts storage, so a terminal error never clears a chain
  another tab replaced — the 0.5.x hazard where a stale tab's `refresh_token_already_used` persisted `None`
  over the other tab's session). Cross-tab mode follows `SessionStore::is_shared()` (on for
  `LocalStorageStore` and `FileStore`: several processes on one session file have the same stale-writer
  hazard; native has no broadcast, so the guard and `reload_session()` are the sync there) unless
  `AuthClientOptions::cross_tab` says otherwise; `MemoryStore` behaviour is unchanged. A client created in a
  hidden tab starts with auto-refresh paused (`MachineConfig::hidden`, sampled at construction).
  Deliberate differences from auth-js: adopted events are never re-posted (auth-js posts the `SIGNED_IN` of
  a visibility recovery; the other tabs already hold that session), a cleared slot found on reload is
  reported locally as `SignedOut` (auth-js, having no memory, reports nothing), and events emitted during
  the lazy load are posted at once (auth-js queues them only to avoid its own `initializePromise`
  deadlock, which our driver does not have).
- ~~0.6.0: remove the deprecated `AuthClient::oauth_revoke_token`~~: done in 0.6.0.
- `ManagedOAuthGrant` does not wrap a revoke: GoTrue has no RFC 7009 endpoint. Revoking is the user's `oauth_revoke_grant`, after which the grant reports `Revoked` on its next refresh.
