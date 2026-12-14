//! `OAuthGrant` scenarios (plan, "Testing"): the grant-only commands and the
//! grant-only semantics on the same machine: single-flight `access_token`,
//! refresh within the margin, `invalidate`, terminal codes revoking the
//! grant, transient failures backing off while the old token is served,
//! and persist-before-visible, including a failed persist.

// On wasm32 these scenarios run under `wasm-bindgen-test` in Node
// (`make wasm-test-machine`); the import shadows the built-in `#[test]`.
#[cfg(target_arch = "wasm32")]
use wasm_bindgen_test::wasm_bindgen_test as test;

use super::harness::*;
use crate::error::{AuthError, AuthErrorCode};
use crate::token_machine::{classify_refresh_error, RefreshError, RevokedReason, TokenKind};

/// Five `access_token()` callers on an expired grant: one `Refresh`, one
/// persist, one `GrantRefreshed`, and every caller gets the new token.
#[test]
fn access_token_single_flight_with_n_waiters_makes_one_refresh() {
    let mut h = Harness::grants();
    h.grant_store_ok(grant("A1", "R1", Some(0)));
    let first = h.access_token();
    h.expect_refresh("R1");
    let rest: Vec<_> = (0..4).map(|_| h.access_token()).collect();
    h.expect_nothing();
    assert_eq!(h.m.queue().len(), 4);
    h.refresh_ok(grant("A2", "R2", Some(FAR_FUTURE)));
    h.expect_persist_some("A2");
    h.expect_nothing();
    h.persisted(Ok(()));
    h.expect_grant_refreshed("A2");
    assert_eq!(h.expect_access_token(first), "A2");
    for op in rest {
        assert_eq!(h.expect_access_token(op), "A2");
    }
    h.expect_nothing();
    assert_eq!(h.refreshes, ["R1"]);
    assert!(h.m.is_spent("R1"));
    assert_eq!(h.events, ["GrantRefreshed(A1)", "GrantRefreshed(A2)"]);
    h.assert_all_ops_completed_once();
}

/// A grant expiring within the margin (60 s) is refreshed; a fresh one is
/// handed out as is.
#[test]
fn access_token_within_the_margin_refreshes_and_fresh_does_not() {
    let mut h = Harness::grants();
    let soon = h.now_secs() + 30;
    h.grant_store_ok(grant("A1", "R1", Some(soon)));
    let op = h.access_token();
    h.expect_refresh("R1");
    h.refresh_ok(grant("A2", "R2", Some(FAR_FUTURE)));
    h.expect_persist_some("A2");
    h.persisted(Ok(()));
    h.expect_grant_refreshed("A2");
    assert_eq!(h.expect_access_token(op), "A2");
    h.expect_nothing();
    let op = h.access_token();
    assert_eq!(h.expect_access_token(op), "A2");
    h.expect_nothing();
    assert_eq!(h.refreshes, ["R1"]);
}

/// `invalidate()` makes the next `access_token()` refresh a fresh-looking
/// token; the flag clears with the commit.
#[test]
fn invalidate_forces_a_refresh() {
    let mut h = Harness::grants();
    h.grant_store_ok(grant("A1", "R1", Some(FAR_FUTURE)));
    let op = h.invalidate();
    h.expect_unit(op);
    assert!(h.m.is_invalidated());
    let op = h.access_token();
    h.expect_refresh("R1");
    h.refresh_ok(grant("A2", "R2", Some(FAR_FUTURE)));
    h.expect_persist_some("A2");
    h.persisted(Ok(()));
    h.expect_grant_refreshed("A2");
    assert_eq!(h.expect_access_token(op), "A2");
    h.expect_nothing();
    assert!(!h.m.is_invalidated());
    let op = h.access_token();
    assert_eq!(h.expect_access_token(op), "A2");
    h.expect_nothing();

    // Invalidated and the refresh fails transiently: the old token is not
    // served (it was rejected), the error is.
    let op = h.invalidate();
    h.expect_unit(op);
    let op = h.access_token();
    h.expect_refresh("R2");
    h.refresh_transient();
    assert_eq!(h.expect_complete_err(op).status(), Some(503));
    h.expect_nothing();
    assert!(h.m.is_invalidated());
}

/// A terminal rejection revokes the grant: the stored tokens are removed,
/// `GrantRevoked(reason)` is emitted, the caller and every later caller get
/// `AuthError::GrantRevoked`, no refresh is sent (not even by auto-refresh)
/// until new tokens are stored.
#[test]
fn terminal_error_revokes_the_grant_and_stops_refreshing() {
    let mut h = Harness::grants();
    h.grant_store_ok(grant("A1", "R1", Some(0)));
    let start = h.start_auto(auto_config(ms(10), secs(60), 3));
    h.expect_unit(start);
    let op = h.access_token();
    h.expect_refresh("R1");
    h.refresh_err(api_error(
        400,
        Some("refresh_token_already_used"),
        "Invalid Refresh Token: Already Used",
    ));
    h.expect_persist_none();
    match h.expect_grant_revoked() {
        RevokedReason::Terminal(err) => {
            assert_eq!(err.status(), Some(400));
            assert_eq!(
                err.error_code(),
                Some(&AuthErrorCode::Unknown(
                    "refresh_token_already_used".to_string()
                ))
            );
        }
        RevokedReason::Explicit => panic!("explicit"),
    }
    match h.expect_complete_err(op) {
        AuthError::GrantRevoked {
            status,
            message,
            error_code,
            ..
        } => {
            assert_eq!(status, Some(400));
            assert!(message.contains("Already Used"), "{message}");
            assert_eq!(
                error_code,
                Some(AuthErrorCode::Unknown(
                    "refresh_token_already_used".to_string()
                ))
            );
        }
        other => panic!("{other:?}"),
    }
    h.expect_nothing();
    assert!(h.m.tokens().is_none());
    assert!(h.m.revoked().is_some());
    assert_eq!(h.storage, None);

    // Every later call fails with GrantRevoked, without a request.
    let op = h.access_token();
    assert!(matches!(
        h.expect_complete_err(op),
        AuthError::GrantRevoked { .. }
    ));
    let op = h.refresh_current();
    assert!(matches!(
        h.expect_complete_err(op),
        AuthError::GrantRevoked { .. }
    ));
    h.expect_nothing();
    h.advance(ms(100));
    h.expect_nothing();
    assert_eq!(h.refreshes, ["R1"]);

    // New tokens: the grant works again.
    h.grant_store_ok(grant("B1", "S1", Some(FAR_FUTURE)));
    assert!(h.m.revoked().is_none());
    let op = h.access_token();
    assert_eq!(h.expect_access_token(op), "B1");
    h.expect_nothing();
    h.assert_all_ops_completed_once();
}

/// Transient failures back off (`max_retries` = 2: attempts at ticks 1, 2,
/// 4, 6), and `access_token()` keeps serving the stored token while it has
/// not expired; once it has, the error surfaces.
#[test]
fn transient_failures_back_off_and_the_old_token_is_served_while_unexpired() {
    let mut h = Harness::grants();
    let soon = h.now_secs() + 30;
    h.grant_store_ok(grant("A1", "R1", Some(soon)));
    let start = h.start_auto(auto_config(ms(10), secs(60), 2));
    h.expect_unit(start);
    let mut attempts_by_tick = Vec::new();
    for tick in 1..=6 {
        h.tick();
        if h.in_flight.is_some() {
            h.expect_refresh("R1");
            h.refresh_transient();
            attempts_by_tick.push(tick);
        }
        h.expect_nothing();
    }
    assert_eq!(attempts_by_tick, [1, 2, 4, 6]);
    assert_eq!(h.m.auto().task().unwrap().failures, 4);

    // Still unexpired: a caller's own attempt fails, the old token is served.
    let op = h.access_token();
    h.expect_refresh("R1");
    h.refresh_transient();
    assert_eq!(h.expect_access_token(op), "A1");
    h.expect_nothing();

    // A caller queued behind the tick's request gets the same treatment.
    h.tick();
    h.expect_nothing(); // backoff: skipped
    h.tick();
    h.expect_refresh("R1");
    let op = h.access_token();
    h.expect_nothing();
    h.refresh_transient();
    h.expect_refresh("R1");
    h.refresh_transient();
    assert_eq!(h.expect_access_token(op), "A1");
    h.expect_nothing();

    // Expired: the error surfaces.
    let stop = h.stop_auto();
    h.expect_unit(stop);
    h.advance(secs(31));
    let op = h.access_token();
    h.expect_refresh("R1");
    h.refresh_transient();
    assert_eq!(h.expect_complete_err(op).status(), Some(503));
    h.expect_nothing();
    assert_eq!(h.stored_access().as_deref(), Some("A1"), "never signed out");
    h.assert_all_ops_completed_once();
}

/// Persist-before-visible: after the refresh succeeds the tokens are
/// persisted first; until the driver confirms, the old tokens stay current,
/// nothing is emitted or handed out, and new callers queue.
#[test]
fn new_tokens_are_visible_only_after_the_persist_succeeds() {
    let mut h = Harness::grants();
    h.grant_store_ok(grant("A1", "R1", Some(0)));
    let a = h.access_token();
    h.expect_refresh("R1");
    h.refresh_ok(grant("A2", "R2", Some(FAR_FUTURE)));
    let json = h.expect_persist_some("A2");
    h.expect_nothing();
    assert_eq!(h.stored_access().as_deref(), Some("A1"), "not visible yet");
    assert!(
        h.m.flight().is_some(),
        "the lock is held through the persist"
    );
    let b = h.access_token();
    h.expect_nothing();
    assert_eq!(h.m.queue().len(), 1);
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["refresh_token"], "R2");
    assert_eq!(v["scope"], "openid");
    h.persisted(Ok(()));
    h.expect_grant_refreshed("A2");
    assert_eq!(h.expect_access_token(a), "A2");
    assert_eq!(h.expect_access_token(b), "A2");
    h.expect_nothing();
    assert_eq!(h.stored_access().as_deref(), Some("A2"));
    assert!(h.m.flight().is_none());
    h.assert_all_ops_completed_once();
}

/// A failed persist holds the new tokens back: the caller fails with the
/// persist error, the old tokens stay current, nothing is emitted, and the
/// next caller retries the persist (never the refresh: the old token is
/// spent). Once it succeeds the tokens are committed and handed out.
#[test]
fn a_failed_persist_holds_the_tokens_and_retries_the_persist_not_the_refresh() {
    let mut h = Harness::grants();
    h.grant_store_ok(grant("A1", "R1", Some(0)));
    let a = h.access_token();
    h.expect_refresh("R1");
    // A2 is due again an hour from now (the auto-refresh part below).
    let later = h.now_secs() + 3630;
    h.refresh_ok(grant("A2", "R2", Some(later)));
    h.expect_persist_some("A2");
    h.persisted(Err(AuthError::Storage("disk full".to_string())));
    match h.expect_complete_err(a) {
        AuthError::Storage(msg) => assert_eq!(msg, "disk full"),
        other => panic!("{other:?}"),
    }
    h.expect_nothing();
    assert_eq!(h.stored_access().as_deref(), Some("A1"));
    assert!(h.m.held().is_some());
    assert!(h.m.flight().is_none());
    assert_eq!(h.events, ["GrantRefreshed(A1)"]);

    // The retry persists the held tokens; no second refresh.
    let b = h.access_token();
    h.expect_persist_some("A2");
    h.expect_nothing();
    assert_eq!(h.refreshes, ["R1"]);
    h.persisted(Ok(()));
    h.expect_grant_refreshed("A2");
    assert_eq!(h.expect_access_token(b), "A2");
    h.expect_nothing();
    assert!(h.m.held().is_none());
    assert!(h.m.is_spent("R1"));
    assert_eq!(h.stored_access().as_deref(), Some("A2"));

    // The auto-refresh loop counts a failed persist as a transient failure
    // and retries the persist on its tick too.
    h.advance(secs(3600));
    let start = h.start_auto(auto_config(ms(10), secs(60), 3));
    h.expect_unit(start);
    h.tick();
    h.expect_refresh("R2");
    h.refresh_ok(grant("A3", "R3", Some(FAR_FUTURE)));
    h.expect_persist_some("A3");
    h.persisted(Err(AuthError::Storage("still full".to_string())));
    h.expect_nothing();
    assert_eq!(h.m.auto().task().unwrap().failures, 1);
    h.tick();
    h.expect_persist_some("A3");
    h.persisted(Ok(()));
    h.expect_grant_refreshed("A3");
    h.expect_nothing();
    assert_eq!(h.m.auto().task().unwrap().failures, 0);
    assert_eq!(h.refreshes, ["R1", "R2"]);
    h.assert_all_ops_completed_once();
}

/// A store while the persist is out replaces the chain: the persisted
/// result is discarded (the newer tokens are the answer), the held tokens
/// are dropped.
#[test]
fn store_during_the_persist_discards_the_refresh_result() {
    let mut h = Harness::grants();
    h.grant_store_ok(grant("A1", "R1", Some(0)));
    let a = h.access_token();
    h.expect_refresh("R1");
    h.refresh_ok(grant("A2", "R2", Some(FAR_FUTURE)));
    h.expect_persist_some("A2");
    h.grant_store_ok(grant("B1", "S1", Some(FAR_FUTURE)));
    h.persisted(Ok(()));
    assert_eq!(h.expect_access_token(a), "B1");
    h.expect_nothing();
    assert_eq!(h.stored_access().as_deref(), Some("B1"));
    assert!(!h.m.is_spent("R1"), "a new chain");
}

/// Proptest regression (seed `3f2144fc…`): a refresh result that the lazy
/// load reads back from storage keeps its spent token. The result
/// `A2`/`R2` of the chain `R1` is persisted first (persist-before-visible);
/// the chain is signed out under that persist, and the first storage load,
/// out since before the store, then answers with the persisted record (the
/// store applied the write after the removal, or the read raced it) and
/// installs it. When `persisted(Ok)` arrives the result is already held:
/// the chain goes on from `R1`, so `R1` is remembered as spent (and
/// `refresh_session(R1)` returns the current tokens instead of sending `R1`
/// into GoTrue's reuse detection), exactly as if the commit had installed
/// it.
#[test]
fn a_refresh_result_read_back_by_the_lazy_load_keeps_its_spent_token() {
    let mut h = Harness::grants();
    let get = h.get_session();
    h.expect_load();
    let start = h.start_auto(auto_config(ms(1), secs(8), 0));
    h.expect_unit(start);
    // Stored while the load is out; expired, so the first tick refreshes.
    h.grant_store_ok(grant("A1", "R1", Some(0)));
    h.tick();
    h.expect_refresh("R1");

    // The chain is current: its result is persisted before it is visible.
    h.refresh_ok(grant("A2", "R2", Some(FAR_FUTURE)));
    let record = h.expect_persist_some("A2");
    h.expect_nothing();
    assert_eq!(h.stored_access().as_deref(), Some("A1"), "not visible yet");

    // Signed out under the persist: cleared, storage removed.
    let out = h.sign_out("A1");
    h.expect_persist_none();
    assert!(matches!(h.expect_grant_revoked(), RevokedReason::Explicit));
    assert!(h.expect_cleared(out));
    h.expect_nothing();
    assert_eq!(h.storage, None);
    assert!(h.m.tokens().is_none());

    // The lazy load answers with the record anyway and installs it.
    h.loaded(Ok(Some(record)));
    let current = h.expect_current(get).expect("the loaded tokens");
    assert_eq!(current.access_token, "A2");
    h.expect_nothing();
    assert_eq!(h.stored_refresh().as_deref(), Some("R2"));
    assert!(!h.m.is_spent("R1"), "a chain installed from storage");

    // The persist completes: the result is what is held, so the token it
    // spent belongs to this chain.
    h.persisted(Ok(()));
    h.expect_nothing();
    assert_eq!(h.stored_refresh().as_deref(), Some("R2"));
    assert!(h.m.flight().is_none());
    assert!(h.m.is_spent("R1"), "R1 was rotated into the held R2");
    assert_eq!(h.m.spent().len(), 1);

    // A caller still holding R1 gets the current tokens; R1 is never sent
    // again.
    let op = h.refresh_with("R1");
    assert_eq!(h.expect_tokens(op).access_token, "A2");
    h.expect_nothing();
    assert_eq!(h.refreshes, ["R1"]);
    h.assert_all_ops_completed_once();
}

/// The lazy load installs another chain while the grant is revoked: the
/// terminal rejection of `R1` revoked it during the load, and storage then
/// turned out to hold tokens of its own (written by another client). Like
/// any store, the tokens lift the revocation: `access_token()` works again
/// and nothing fails with `GrantRevoked`.
#[test]
fn tokens_loaded_from_storage_lift_a_revocation() {
    let mut h = Harness::grants();
    let get = h.get_session();
    h.expect_load();
    let start = h.start_auto(auto_config(ms(1), secs(8), 0));
    h.expect_unit(start);
    h.grant_store_ok(grant("A1", "R1", Some(0)));
    h.tick();
    h.expect_refresh("R1");
    h.refresh_invalid();
    h.expect_persist_none();
    assert!(matches!(
        h.expect_grant_revoked(),
        RevokedReason::Terminal(_)
    ));
    h.expect_nothing();
    assert!(h.m.is_revoked());

    // Storage holds another client's tokens.
    h.loaded(Ok(Some(
        grant("B1", "S1", Some(FAR_FUTURE)).stored_json().unwrap(),
    )));
    let current = h.expect_current(get).expect("the loaded tokens");
    assert_eq!(current.access_token, "B1");
    h.expect_nothing();
    assert!(!h.m.is_revoked(), "tokens were stored, by the load");
    let op = h.access_token();
    assert_eq!(h.expect_access_token(op), "B1");
    h.expect_nothing();
    assert_eq!(h.refreshes, ["R1"]);
    h.assert_all_ops_completed_once();
}

/// A refresh result arriving after the chain was cleared is written
/// nowhere: no `Persist`, storage stays empty (a later load, here or in
/// another process, cannot resurrect the signed-out grant), the caller gets
/// `NoSession`, and nothing is held. (A terminal rejection cannot precede
/// such a result: it *is* the single in-flight request's outcome.)
#[test]
fn a_refresh_result_after_a_clear_is_not_persisted() {
    let mut h = Harness::grants();
    h.grant_store_ok(grant("A1", "R1", Some(0)));
    let op = h.access_token();
    h.expect_refresh("R1");
    let clear = h.clear();
    h.expect_persist_none();
    assert!(matches!(h.expect_grant_revoked(), RevokedReason::Explicit));
    assert!(h.expect_cleared(clear));
    h.expect_nothing();
    let persists = h.pending_persists.len();

    h.refresh_ok(grant("A2", "R2", Some(FAR_FUTURE)));
    assert!(matches!(h.expect_complete_err(op), AuthError::NoSession));
    h.expect_nothing();
    assert_eq!(h.storage, None, "storage never saw the result");
    assert_eq!(
        h.pending_persists.len(),
        persists,
        "no Persist for the result"
    );
    assert!(h.m.tokens().is_none());
    assert!(h.m.flight().is_none());
    assert!(h.m.held().is_none());

    // The sign-out sticks: no tokens, no request.
    let op = h.access_token();
    assert!(matches!(h.expect_complete_err(op), AuthError::NoSession));
    h.expect_nothing();
    assert_eq!(h.refreshes, ["R1"]);
    h.assert_all_ops_completed_once();
}

/// A refresh result arriving after a `Store` replaced the chain is written
/// nowhere either: storage keeps the newer tokens, which the caller gets.
#[test]
fn a_refresh_result_after_a_store_replaced_the_chain_is_not_persisted() {
    let mut h = Harness::grants();
    h.grant_store_ok(grant("A1", "R1", Some(0)));
    let op = h.access_token();
    h.expect_refresh("R1");
    h.grant_store_ok(grant("B1", "S1", Some(FAR_FUTURE)));

    h.refresh_ok(grant("A2", "R2", Some(FAR_FUTURE)));
    assert_eq!(h.expect_access_token(op), "B1");
    h.expect_nothing();
    let stored: serde_json::Value =
        serde_json::from_str(h.storage.as_deref().expect("the store's tokens")).unwrap();
    assert_eq!(stored["access_token"], "B1");
    assert_eq!(h.stored_access().as_deref(), Some("B1"));
    assert!(!h.m.is_spent("R1"), "a new chain");
    assert!(h.m.flight().is_none());
    assert_eq!(h.refreshes, ["R1"]);
    h.assert_all_ops_completed_once();
}

/// `Clear` on a grant: the stored tokens are removed, `GrantRevoked
/// (Explicit)` is emitted, and `access_token()` is `NoSession`.
#[test]
fn explicit_clear_revokes_and_access_token_is_no_session() {
    let mut h = Harness::grants();
    h.grant_store_ok(grant("A1", "R1", Some(FAR_FUTURE)));
    let clear = h.clear();
    h.expect_persist_none();
    assert!(matches!(h.expect_grant_revoked(), RevokedReason::Explicit));
    assert!(h.expect_cleared(clear));
    h.expect_nothing();
    let op = h.access_token();
    h.expect_load();
    h.loaded_from_storage();
    assert!(matches!(h.expect_complete_err(op), AuthError::NoSession));
    h.expect_nothing();
    assert_eq!(h.sink, None, "grants have no token sink");
    assert_eq!(h.verifier_removals, 0, "grants have no PKCE verifier");
}

/// The driver's classification: the session rules, plus `invalid_client` /
/// `unauthorized_client` for grants.
#[test]
fn classify_refresh_error_adds_the_grant_codes() {
    // Client authentication: its own outcome for grants, transient for
    // sessions (which never authenticate a client).
    let client_auth = [
        api_error(401, Some("invalid_client"), "client auth failed"),
        api_error(400, Some("invalid_client"), "client auth failed"),
        api_error(
            400,
            Some("invalid_credentials"),
            "invalid client credentials",
        ),
        api_error(401, None, "HTTP 401"),
    ];
    for err in client_auth {
        let msg = err.to_string();
        let session = api_error(err.status().unwrap(), None, &msg);
        assert!(
            matches!(
                classify_refresh_error(TokenKind::OAuthGrant, err),
                RefreshError::ClientAuth(_)
            ),
            "{msg}"
        );
        assert!(matches!(
            classify_refresh_error(TokenKind::UserSession, session),
            RefreshError::Transient(_)
        ));
    }
    assert!(matches!(
        classify_refresh_error(
            TokenKind::UserSession,
            api_error(400, Some("invalid_credentials"), "x")
        ),
        RefreshError::Transient(_)
    ));
    assert!(matches!(
        classify_refresh_error(
            TokenKind::OAuthGrant,
            api_error(400, Some("unauthorized_client"), "x")
        ),
        RefreshError::Terminal(_)
    ));
    // A token rejection in a 401 stays terminal.
    assert!(matches!(
        classify_refresh_error(
            TokenKind::OAuthGrant,
            api_error(401, Some("refresh_token_not_found"), "x")
        ),
        RefreshError::Terminal(_)
    ));
    for kind in [TokenKind::UserSession, TokenKind::OAuthGrant] {
        assert!(matches!(
            classify_refresh_error(kind, invalid_refresh_token()),
            RefreshError::Terminal(_)
        ));
        assert!(matches!(
            classify_refresh_error(
                kind,
                api_error(400, Some("refresh_token_already_used"), "used")
            ),
            RefreshError::Terminal(_)
        ));
        assert!(matches!(
            classify_refresh_error(kind, transient_503()),
            RefreshError::Transient(_)
        ));
        assert!(matches!(
            classify_refresh_error(kind, AuthError::Storage("x".to_string())),
            RefreshError::Transient(_)
        ));
        // A 500 with a terminal-looking code is still transient (status).
        assert!(matches!(
            classify_refresh_error(kind, api_error(500, Some("refresh_token_not_found"), "odd")),
            RefreshError::Transient(_)
        ));
    }
}

/// `ManagedOAuthGrant`'s initial tokens: `seed` installs them with no
/// output (no persist, no event); the first command skips the storage load
/// and works on them, and the refresh chain starts there.
#[test]
fn seeded_tokens_skip_the_load_and_are_neither_persisted_nor_emitted() {
    let mut h = Harness::grants();
    let mut set = grant("A1", "R1", None);
    set.expires_in = 30;
    h.step(|m, now| m.seed(now, set));
    h.expect_nothing();
    assert!(h.events.is_empty());
    // `expires_at` was filled in from `expires_in` (30 s: within the margin).
    let expires_at = h.m.tokens().unwrap().expires_at;
    assert_eq!(expires_at, Some(h.now_secs() + 30));

    let op = h.access_token();
    h.expect_refresh("R1");
    assert!(!h.load_pending, "a seeded grant does not load from storage");
    h.refresh_ok(grant("A2", "R2", Some(FAR_FUTURE)));
    h.expect_persist_some("A2");
    h.persisted(Ok(()));
    h.expect_grant_refreshed("A2");
    assert_eq!(h.expect_access_token(op), "A2");
    h.expect_nothing();
    assert!(h.m.is_spent("R1"));
    h.assert_all_ops_completed_once();
}

/// `seed` never overrides: once tokens are stored, or once a command has
/// started the storage load, it is ignored.
#[test]
fn seed_is_ignored_after_a_store_or_a_load() {
    let mut h = Harness::grants();
    h.grant_store_ok(grant("A1", "R1", Some(FAR_FUTURE)));
    h.step(|m, now| m.seed(now, grant("X", "Y", Some(FAR_FUTURE))));
    h.expect_nothing();
    assert_eq!(h.m.tokens().unwrap().access_token, "A1");

    let mut h = Harness::grants();
    let op = h.access_token();
    h.expect_load();
    h.step(|m, now| m.seed(now, grant("X", "Y", Some(FAR_FUTURE))));
    h.expect_nothing();
    assert!(h.m.tokens().is_none());
    h.loaded_from_storage();
    assert!(matches!(h.expect_complete_err(op), AuthError::NoSession));
}

/// `is_revoked` (what `ManagedOAuthGrant::is_revoked` reads) follows the
/// terminal outcome and clears with the next store.
#[test]
fn is_revoked_follows_a_terminal_outcome_until_the_next_store() {
    let mut h = Harness::grants();
    h.grant_store_ok(grant("A1", "R1", Some(0)));
    let op = h.access_token();
    h.expect_refresh("R1");
    assert!(!h.m.is_revoked());
    h.refresh_invalid();
    h.expect_persist_none();
    assert!(matches!(
        h.expect_grant_revoked(),
        RevokedReason::Terminal(_)
    ));
    assert!(matches!(
        h.expect_complete_err(op),
        AuthError::GrantRevoked { .. }
    ));
    assert!(h.m.is_revoked());
    h.grant_store_ok(grant("A2", "R2", Some(FAR_FUTURE)));
    assert!(!h.m.is_revoked());
}

fn client_auth_error() -> AuthError {
    api_error(
        400,
        Some("invalid_credentials"),
        "invalid client credentials",
    )
}

/// A client-authentication rejection: the caller and every caller queued on
/// that request fail with `OAuthClientAuthFailed` (no stale fallback, no
/// second request), the tokens are kept and the grant is not revoked; the
/// auto-refresh loop then ticks without refreshing; an explicit
/// `access_token()` retries.
#[test]
fn client_auth_failure_fails_the_waiters_and_pauses_auto_refresh() {
    let mut h = Harness::grants();
    let soon = h.now_secs() + 30;
    h.grant_store_ok(grant("A1", "R1", Some(soon)));
    let start = h.start_auto(fast_refresh());
    h.expect_unit(start);
    let first = h.access_token();
    h.expect_refresh("R1");
    let second = h.access_token();
    h.expect_nothing();
    h.refresh_err(client_auth_error());
    for op in [first, second] {
        assert!(matches!(
            h.expect_complete_err(op),
            AuthError::OAuthClientAuthFailed {
                status: Some(400),
                ..
            }
        ));
    }
    h.expect_nothing();
    assert!(h.m.client_auth_failed());
    assert!(!h.m.is_revoked());
    assert_eq!(h.m.tokens().unwrap().refresh_token, "R1");

    // Several ticks: no refresh.
    for _ in 0..5 {
        h.tick();
        h.expect_nothing();
    }
    assert_eq!(h.refreshes, ["R1"]);

    // An explicit call retries; success clears the pause.
    let op = h.access_token();
    h.expect_refresh("R1");
    h.refresh_ok(grant("A2", "R2", Some(FAR_FUTURE)));
    h.expect_persist_some("A2");
    h.persisted(Ok(()));
    h.expect_grant_refreshed("A2");
    assert_eq!(h.expect_access_token(op), "A2");
    assert!(!h.m.client_auth_failed());
    h.assert_all_ops_completed_once();
}

/// `invalidate()` and a store also lift the pause; a stale `access_token`
/// arriving after the failure is the explicit retry.
#[test]
fn invalidate_and_store_lift_the_client_auth_pause() {
    let mut h = Harness::grants();
    h.grant_store_ok(grant("A1", "R1", Some(0)));
    let op = h.access_token();
    h.expect_refresh("R1");
    h.refresh_err(client_auth_error());
    assert!(matches!(
        h.expect_complete_err(op),
        AuthError::OAuthClientAuthFailed { .. }
    ));
    let inv = h.invalidate();
    h.expect_unit(inv);
    assert!(!h.m.client_auth_failed());

    let op = h.access_token();
    h.expect_refresh("R1");
    h.refresh_err(client_auth_error());
    assert!(h
        .expect_complete_err(op)
        .to_string()
        .contains("client authentication"));
    assert!(h.m.client_auth_failed());
    h.grant_store_ok(grant("A3", "R3", Some(FAR_FUTURE)));
    assert!(!h.m.client_auth_failed());
    let op = h.access_token();
    assert_eq!(h.expect_access_token(op), "A3");
}

/// `refresh_session(R1)` takes the unknown arm (nothing held), a store of
/// the same tokens lands under the request, and the server then rejects R1
/// for good: the rejection is the stored chain's and revokes the grant. The
/// caller and the `access_token()` queued behind the request get
/// `GrantRevoked`, and the dead token is not sent again. 0.6.0 kept the
/// tokens, so the queued caller sent R1 once more (invariant 3).
#[test]
fn terminal_error_for_an_unknown_token_that_became_the_stored_one_revokes_the_grant() {
    let mut h = Harness::grants();
    h.grant_store_ok(grant("A0", "R0", Some(FAR_FUTURE)));
    let op = h.access_token();
    assert_eq!(h.expect_access_token(op), "A0");
    let clear = h.clear();
    h.expect_persist_none();
    assert!(matches!(h.expect_grant_revoked(), RevokedReason::Explicit));
    assert!(h.expect_cleared(clear));
    h.expect_nothing();

    let r = h.refresh_with("R1");
    h.expect_refresh("R1");
    h.grant_store_ok(grant("A1", "R1", Some(0)));
    let access = h.access_token();
    h.expect_nothing();
    assert_eq!(h.m.queue().len(), 1);

    h.refresh_invalid();
    h.expect_persist_none();
    assert!(matches!(
        h.expect_grant_revoked(),
        RevokedReason::Terminal(_)
    ));
    assert!(matches!(
        h.expect_complete_err(r),
        AuthError::GrantRevoked { .. }
    ));
    assert!(matches!(
        h.expect_complete_err(access),
        AuthError::GrantRevoked { .. }
    ));
    h.expect_nothing();
    assert!(h.m.is_revoked());
    assert!(h.m.tokens().is_none());
    assert!(h.m.flight().is_none());
    assert_eq!(h.refreshes, ["R1"], "the dead token is not sent again");
    h.assert_all_ops_completed_once();
}

/// The same request rejected on the client's authentication pauses the
/// stored chain, as a rejection of one of its own requests does: the
/// auto-refresh loop ticks without refreshing until an explicit
/// `access_token()` retries.
#[test]
fn client_auth_failure_for_an_unknown_token_that_became_the_stored_one_pauses_the_chain() {
    let mut h = Harness::grants();
    h.grant_store_ok(grant("A0", "R0", Some(FAR_FUTURE)));
    let start = h.start_auto(fast_refresh());
    h.expect_unit(start);
    let op = h.access_token();
    assert_eq!(h.expect_access_token(op), "A0");
    let clear = h.clear();
    h.expect_persist_none();
    assert!(matches!(h.expect_grant_revoked(), RevokedReason::Explicit));
    assert!(h.expect_cleared(clear));
    h.expect_nothing();

    let r = h.refresh_with("R1");
    h.expect_refresh("R1");
    h.grant_store_ok(grant("A1", "R1", Some(0)));
    h.refresh_err(client_auth_error());
    assert!(matches!(
        h.expect_complete_err(r),
        AuthError::OAuthClientAuthFailed { .. }
    ));
    h.expect_nothing();
    assert!(h.m.client_auth_failed());
    assert!(!h.m.is_revoked());
    assert_eq!(h.m.tokens().unwrap().refresh_token, "R1");

    for _ in 0..5 {
        h.tick();
        h.expect_nothing();
    }
    assert_eq!(h.refreshes, ["R1"]);

    let op = h.access_token();
    h.expect_refresh("R1");
    h.refresh_ok(grant("A2", "R2", Some(FAR_FUTURE)));
    h.expect_persist_some("A2");
    h.persisted(Ok(()));
    h.expect_grant_refreshed("A2");
    assert_eq!(h.expect_access_token(op), "A2");
    assert!(!h.m.client_auth_failed());
    h.assert_all_ops_completed_once();
}

/// `Clear` while an unknown-token result is being persisted: when the
/// persist completes the result is discarded (not made visible, nothing
/// held), the caller gets `NoSession`, and storage ends empty (the clear's
/// `Persist(None)` followed the result's `Persist`). 0.6.0 installed the
/// result over the clear.
#[test]
fn clear_during_the_persist_of_an_unknown_token_result_discards_it() {
    let mut h = Harness::grants();
    h.grant_store_ok(grant("A0", "R0", Some(FAR_FUTURE)));
    let op = h.access_token();
    assert_eq!(h.expect_access_token(op), "A0");
    let r = h.refresh_with("R-OLD");
    h.expect_refresh("R-OLD");
    h.refresh_ok(grant("A2", "R2", Some(FAR_FUTURE)));
    h.expect_persist_some("A2");
    h.expect_nothing();
    let clear = h.clear();
    h.expect_persist_none();
    assert!(matches!(h.expect_grant_revoked(), RevokedReason::Explicit));
    assert!(h.expect_cleared(clear));
    h.expect_nothing();
    assert!(h.storage.is_none());

    h.persisted(Ok(()));
    assert!(matches!(h.expect_complete_err(r), AuthError::NoSession));
    h.expect_nothing();
    assert!(h.m.tokens().is_none(), "not resurrected");
    assert!(h.m.held().is_none());
    assert!(h.m.flight().is_none());
    let op = h.access_token();
    assert!(matches!(h.expect_complete_err(op), AuthError::NoSession));
    h.expect_nothing();
    assert_eq!(h.refreshes, ["R-OLD"]);
    h.assert_all_ops_completed_once();
}

/// The same when that persist fails: the result is not held for a retry
/// either (a later `refresh_session(R-OLD)` sends the token, it does not
/// re-persist the discarded tokens).
#[test]
fn clear_during_the_persist_of_an_unknown_token_result_does_not_hold_it() {
    let mut h = Harness::grants();
    h.grant_store_ok(grant("A0", "R0", Some(FAR_FUTURE)));
    let op = h.access_token();
    assert_eq!(h.expect_access_token(op), "A0");
    let r = h.refresh_with("R-OLD");
    h.expect_refresh("R-OLD");
    h.refresh_ok(grant("A2", "R2", Some(FAR_FUTURE)));
    h.expect_persist_some("A2");
    let clear = h.clear();
    h.expect_persist_none();
    h.expect_grant_revoked();
    assert!(h.expect_cleared(clear));
    h.persisted(Err(AuthError::Storage("disk full".to_string())));
    assert!(matches!(h.expect_complete_err(r), AuthError::NoSession));
    h.expect_nothing();
    assert!(h.m.held().is_none(), "a discarded result is not held");
    let again = h.refresh_with("R-OLD");
    h.expect_refresh("R-OLD");
    h.expect_nothing();
    assert_eq!(h.refreshes, ["R-OLD", "R-OLD"]);
    h.refresh_ok(grant("A3", "R3", Some(FAR_FUTURE)));
    h.expect_persist_some("A3");
    h.persisted(Ok(()));
    h.expect_grant_refreshed("A3");
    assert_eq!(h.expect_tokens(again).access_token, "A3");
    h.assert_all_ops_completed_once();
}

/// A revoked grant: the discarded result's caller gets `GrantRevoked`, like
/// every other read of a revoked grant.
#[test]
fn clear_during_an_unknown_token_refresh_of_a_revoked_grant_fails_with_grant_revoked() {
    let mut h = Harness::grants();
    h.grant_store_ok(grant("A1", "R1", Some(0)));
    let op = h.access_token();
    h.expect_refresh("R1");
    h.refresh_invalid();
    h.expect_persist_none();
    h.expect_grant_revoked();
    assert!(matches!(
        h.expect_complete_err(op),
        AuthError::GrantRevoked { .. }
    ));
    assert!(h.m.is_revoked());

    let r = h.refresh_with("R-OLD");
    h.expect_refresh("R-OLD");
    let clear = h.clear();
    h.expect_persist_none();
    h.expect_grant_revoked();
    assert!(h.expect_cleared(clear));
    h.refresh_ok(grant("A2", "R2", Some(FAR_FUTURE)));
    assert!(matches!(
        h.expect_complete_err(r),
        AuthError::GrantRevoked { .. }
    ));
    h.expect_nothing();
    assert!(h.m.tokens().is_none());
    assert!(h.m.is_revoked());
    h.assert_all_ops_completed_once();
}

/// Proptest regression (seed `e4e04d70…`): `refresh_session(RX)` with
/// nothing held takes the unknown arm with a `None` start (auth-js's `null`
/// snapshot: no guard for the request window). Its result `A2`/`R2` is
/// persisted first; a store of `A3`/`R3` lands while that persist is out,
/// and its `Persist` is the last write of the key. When `persisted(Ok)` of
/// `A2` arrives the result is discarded: memory keeps `A3`, as storage
/// does, and no `GrantRefreshed(A2)` is reported. Before, the result was
/// installed over the store, so memory held `A2` while storage held `A3`.
#[test]
fn store_during_the_persist_of_an_unknown_token_result_with_nothing_held_discards_it() {
    let mut h = Harness::grants();
    let r = h.refresh_with("RX");
    h.expect_load();
    h.loaded(Ok(None));
    h.expect_refresh("RX");
    h.expect_nothing();
    h.refresh_ok(grant("A2", "R2", Some(FAR_FUTURE)));
    h.expect_persist_some("A2");
    h.expect_nothing();
    h.grant_store_ok(grant("A3", "R3", Some(FAR_FUTURE)));
    assert_eq!(storage_access(&h).as_deref(), Some("A3"));

    h.persisted(Ok(()));
    assert_eq!(h.expect_tokens(r).access_token, "A3");
    h.expect_nothing();
    assert_eq!(h.stored_access().as_deref(), Some("A3"));
    assert_eq!(storage_access(&h).as_deref(), Some("A3"));
    assert!(h.m.held().is_none(), "a discarded result is not held");
    assert!(h.m.flight().is_none());
    assert!(
        !h.events.iter().any(|e| e == "GrantRefreshed(A2)"),
        "the discarded result is not reported: {:?}",
        h.events
    );
    assert!(!h.m.is_spent("RX"), "the store started a new chain");
    assert_eq!(h.refreshes, ["RX"]);
    h.assert_all_ops_completed_once();
}

/// The stored-chain analogue: `refresh_session(R1)` on the stored chain,
/// a store of `A3`/`R3` while the result's persist is out. `commit_result`
/// finds `R1` replaced and keeps the newer tokens: memory and storage both
/// hold `A3`, and no `GrantRefreshed(A2)` is reported.
#[test]
fn store_during_the_persist_of_a_stored_chain_result_keeps_the_store() {
    let mut h = Harness::grants();
    h.grant_store_ok(grant("A1", "R1", Some(0)));
    let r = h.refresh_with("R1");
    h.expect_refresh("R1");
    h.refresh_ok(grant("A2", "R2", Some(FAR_FUTURE)));
    h.expect_persist_some("A2");
    h.expect_nothing();
    h.grant_store_ok(grant("A3", "R3", Some(FAR_FUTURE)));

    h.persisted(Ok(()));
    assert_eq!(h.expect_tokens(r).access_token, "A3");
    h.expect_nothing();
    assert_eq!(h.stored_access().as_deref(), Some("A3"));
    assert_eq!(storage_access(&h).as_deref(), Some("A3"));
    assert!(h.m.held().is_none());
    assert!(
        !h.events.iter().any(|e| e == "GrantRefreshed(A2)"),
        "the replaced chain's result is not reported: {:?}",
        h.events
    );
    assert_eq!(h.refreshes, ["R1"]);
    h.assert_all_ops_completed_once();
}

/// The null-snapshot rule still holds for the request window: with nothing
/// held when `refresh_session(RX)` was sent, a store during the request
/// does not discard the result. The store happened before the result's
/// `Persist`, so that persist is the last write and the result is
/// installed (memory and storage both hold `A2`).
#[test]
fn store_during_an_unknown_token_request_with_nothing_held_installs_the_result() {
    let mut h = Harness::grants();
    let r = h.refresh_with("RX");
    h.expect_load();
    h.loaded(Ok(None));
    h.expect_refresh("RX");
    h.grant_store_ok(grant("A3", "R3", Some(FAR_FUTURE)));
    h.refresh_ok(grant("A2", "R2", Some(FAR_FUTURE)));
    h.expect_persist_some("A2");
    h.expect_nothing();

    h.persisted(Ok(()));
    h.expect_grant_refreshed("A2");
    assert_eq!(h.expect_tokens(r).access_token, "A2");
    h.expect_nothing();
    assert_eq!(h.stored_access().as_deref(), Some("A2"));
    assert_eq!(storage_access(&h).as_deref(), Some("A2"));
    assert!(h.m.is_spent("RX"));
    h.assert_all_ops_completed_once();
}

/// Proptest regression (seed `cc6dbb5d…`): the unknown arm's result
/// `A2`/`R2` (nothing held, the first load failed) is persisted, and a lazy
/// load issued while that persist is out reads the record back and
/// installs it. The load emits no `Persist`, so the result's persist is
/// still the last write: `persisted(Ok)` commits it and remembers `RX` as
/// spent.
#[test]
fn an_unknown_token_result_read_back_by_the_lazy_load_is_committed() {
    let mut h = Harness::grants();
    let r = h.refresh_with("RX");
    h.expect_load();
    h.loaded(Err(AuthError::Storage("unavailable".to_string())));
    h.expect_refresh("RX");
    h.refresh_ok(grant("A2", "R2", Some(FAR_FUTURE)));
    let record = h.expect_persist_some("A2");
    h.expect_nothing();

    let get = h.get_session();
    h.expect_load();
    h.loaded(Ok(Some(record)));
    assert_eq!(
        h.expect_current(get)
            .expect("the loaded tokens")
            .access_token,
        "A2"
    );
    h.expect_nothing();
    assert!(!h.m.is_spent("RX"));

    h.persisted(Ok(()));
    h.expect_grant_refreshed("A2");
    assert_eq!(h.expect_tokens(r).access_token, "A2");
    h.expect_nothing();
    assert_eq!(h.stored_access().as_deref(), Some("A2"));
    assert_eq!(storage_access(&h).as_deref(), Some("A2"));
    assert!(h.m.is_spent("RX"), "RX was rotated into the held R2");
    h.assert_all_ops_completed_once();
}

/// Proptest regression (seed `344ece2a…`): the unknown arm's result
/// `A2`/`R2` (nothing held, the first load failed) is persisted; a lazy
/// load issued under that persist finds an unreadable value (read before
/// the persist landed) and, with nothing held, removes it. That
/// `Persist(None)` is the last write: `persisted(Ok)` of `A2` is
/// superseded and the result discarded. Memory and storage both hold
/// nothing, and no `GrantRefreshed(A2)` is reported.
#[test]
fn a_removal_of_unreadable_storage_during_the_persist_of_an_unknown_token_result_discards_it() {
    let mut h = Harness::grants();
    let r = h.refresh_with("RX");
    h.expect_load();
    h.loaded(Err(AuthError::Storage("unavailable".to_string())));
    h.expect_refresh("RX");
    h.refresh_ok(grant("A2", "R2", Some(FAR_FUTURE)));
    h.expect_persist_some("A2");
    h.expect_nothing();

    let get = h.get_session();
    h.expect_load();
    h.loaded(Ok(Some("{not json".to_string())));
    h.expect_persist_none();
    assert!(h.expect_current(get).is_none());
    h.expect_nothing();
    assert!(h.storage.is_none());

    h.persisted(Ok(()));
    assert!(matches!(h.expect_complete_err(r), AuthError::NoSession));
    h.expect_nothing();
    assert!(h.m.tokens().is_none(), "not installed over the removal");
    assert!(h.m.held().is_none());
    assert!(h.storage.is_none());
    assert!(
        !h.events.iter().any(|e| e == "GrantRefreshed(A2)"),
        "the superseded result is not reported: {:?}",
        h.events
    );
    h.assert_all_ops_completed_once();
}

/// A store that keeps the chain's refresh token (`A1b`/`R1`) lands while
/// the stored chain's result `A2`/`R2` is being persisted: the store's
/// `Persist` supersedes the result's, so the result is not committed (the
/// caller gets `A1b`, which memory and storage hold). The server has
/// rotated `R1`, so it is remembered as spent and `A2`/`R2` is held as its
/// successor: the next refresh of the chain persists `A2` again instead of
/// sending the dead `R1`.
#[test]
fn a_same_chain_store_during_the_persist_of_a_stored_chain_result_holds_the_result() {
    let mut h = Harness::grants();
    h.grant_store_ok(grant("A1", "R1", Some(0)));
    let a = h.access_token();
    h.expect_refresh("R1");
    h.refresh_ok(grant("A2", "R2", Some(FAR_FUTURE)));
    h.expect_persist_some("A2");
    h.expect_nothing();
    h.grant_store_ok(grant("A1b", "R1", Some(FAR_FUTURE)));

    h.persisted(Ok(()));
    assert_eq!(h.expect_access_token(a), "A1b");
    h.expect_nothing();
    assert_eq!(h.stored_access().as_deref(), Some("A1b"));
    assert_eq!(storage_access(&h).as_deref(), Some("A1b"));
    assert!(
        !h.events.iter().any(|e| e == "GrantRefreshed(A2)"),
        "the superseded result is not reported: {:?}",
        h.events
    );
    assert!(h.m.is_spent("R1"));
    assert_eq!(
        h.m.held()
            .map(|held| held.set.access_token.clone())
            .as_deref(),
        Some("A2")
    );

    // The next refresh of the chain persists the held successor; `R1` is
    // never sent again.
    let r = h.refresh_current();
    h.expect_persist_some("A2");
    h.expect_nothing();
    h.persisted(Ok(()));
    h.expect_grant_refreshed("A2");
    assert_eq!(h.expect_tokens(r).access_token, "A2");
    h.expect_nothing();
    assert_eq!(h.stored_access().as_deref(), Some("A2"));
    assert_eq!(storage_access(&h).as_deref(), Some("A2"));
    assert!(h.m.held().is_none());
    assert_eq!(h.refreshes, ["R1"]);
    h.assert_all_ops_completed_once();
}

/// Proptest regression (seed `ceae4cc9…`): tokens stored while the first
/// load is out are written by their own `Persist`, which the unreadable
/// value the load then returns may predate. The value is not removed (no
/// `Persist(None)` wiping the store's write): a refresh result persisted
/// meanwhile stays the last write and is committed.
#[test]
fn an_unreadable_load_with_a_grant_held_removes_nothing() {
    let mut h = Harness::grants();
    let get = h.get_session();
    h.expect_load();
    let start = h.start_auto(auto_config(ms(1), secs(8), 0));
    h.expect_unit(start);
    // Stored while the load is out; expired, so the first tick refreshes.
    h.grant_store_ok(grant("A1", "R1", Some(0)));
    h.tick();
    h.expect_refresh("R1");
    h.refresh_ok(grant("A2", "R2", Some(FAR_FUTURE)));
    h.expect_persist_some("A2");
    h.expect_nothing();

    // No `Persist(None)`; the `get_session()` waits behind the refresh of
    // the (expired) held grant.
    h.loaded(Ok(Some("{not json".to_string())));
    h.expect_nothing();
    assert_eq!(h.stored_access().as_deref(), Some("A1"));
    assert_eq!(storage_access(&h).as_deref(), Some("A2"));

    h.persisted(Ok(()));
    h.expect_grant_refreshed("A2");
    h.expect_current_access(get, "A2");
    h.expect_nothing();
    assert_eq!(h.stored_access().as_deref(), Some("A2"));
    assert_eq!(storage_access(&h).as_deref(), Some("A2"));
    assert!(h.m.is_spent("R1"));
    h.assert_all_ops_completed_once();
}

/// The access token of the grant the fake store holds (the last `Persist`).
fn storage_access(h: &Harness) -> Option<String> {
    let raw = h.storage.as_deref()?;
    let set = crate::token_machine::TokenSet::from_stored_json(TokenKind::OAuthGrant, raw)
        .expect("a readable grant record");
    Some(set.access_token)
}
