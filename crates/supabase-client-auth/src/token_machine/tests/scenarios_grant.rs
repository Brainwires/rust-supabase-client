//! `OAuthGrant` scenarios (plan, "Testing"): the grant-only commands and the
//! grant-only semantics on the same machine: single-flight `access_token`,
//! refresh within the margin, `invalidate`, terminal codes revoking the
//! grant, transient failures backing off while the old token is served,
//! and persist-before-visible, including a failed persist.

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
    let invalid_client = || api_error(401, Some("invalid_client"), "client auth failed");
    assert!(matches!(
        classify_refresh_error(TokenKind::OAuthGrant, invalid_client()),
        RefreshError::Terminal(_)
    ));
    assert!(matches!(
        classify_refresh_error(TokenKind::UserSession, invalid_client()),
        RefreshError::Transient(_)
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
