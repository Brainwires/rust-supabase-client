//! Ports of the `AuthClient` session tests (the `client.rs` test module and
//! `tests/hardening.rs`) onto the machine: the same sequences of calls and
//! server answers, on a virtual clock, asserting the exact outputs. Each
//! test names the test it ports in its doc comment.

// On wasm32 these scenarios run under `wasm-bindgen-test` in Node
// (`make wasm-test-machine`); the import shadows the built-in `#[test]`.
#[cfg(target_arch = "wasm32")]
use wasm_bindgen_test::wasm_bindgen_test as test;

use std::time::Duration;

use super::harness::*;
use crate::error::{AuthError, AuthErrorCode};
use crate::token_machine::{
    refresh_token_digest, AttemptId, AuthChangeEvent, RefreshError, SPENT_REFRESH_TOKEN_HISTORY,
};

// ─── Regressions (client.rs :3966-4857) ───────────────────────────────────────

/// `regression_signup_autoconfirm_session_is_stored`: a sign-in's session is
/// stored and `get_session` returns it without a request.
#[test]
fn store_then_get_session_returns_it() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT", "RT", Some(FAR_FUTURE)));
    let op = h.get_session();
    h.expect_current_access(op, "AT");
    h.expect_nothing();
    assert!(h.refreshes.is_empty());
    h.assert_all_ops_completed_once();
}

/// `regression_signup_confirm_required_returns_user`: nothing stored, so
/// `get_session` is `None` (after the storage load finds nothing).
#[test]
fn get_session_without_tokens_is_none() {
    let mut h = Harness::sessions();
    let op = h.get_session();
    h.expect_load();
    h.expect_nothing();
    h.loaded(Ok(None));
    assert!(h.expect_current(op).is_none());
    h.expect_nothing();
    assert!(h.m.is_initialized());
}

/// `regression_auto_refresh_does_not_resurrect_after_sign_out`: a sign-out
/// while the auto-refresh tick's request is in flight stops the loop, and
/// the request's result is not written back.
#[test]
fn auto_refresh_does_not_resurrect_after_sign_out() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(0)));
    let op = h.start_auto(auto_config(ms(50), secs(60), 3));
    h.expect_unit(op);
    h.tick();
    h.expect_refresh("RT1");
    h.expect_nothing();
    assert!(h.m.is_auto_refresh_running());

    // `sign_out_current()`: the stored token, then the logout, then Clear.
    let stored = h.stored();
    let at = h.expect_current_access(stored, "AT1").access_token;
    let out = h.sign_out(&at);
    h.expect_signed_out();
    assert!(h.expect_cleared(out));
    h.expect_nothing();
    assert!(!h.m.is_auto_refresh_running());
    assert_eq!(h.m.poll_timeout(), None);

    let get = h.get_session();
    assert!(h.expect_current(get).is_none());

    // The cancelled loop's refresh finishes: nothing is resurrected.
    h.refresh_ok(session("AT2", "RT2", Some(FAR_FUTURE)));
    h.expect_nothing();
    let get = h.get_session();
    assert!(
        h.expect_current(get).is_none(),
        "session resurrected after sign-out"
    );
    assert_eq!(h.m.poll_timeout(), None, "the retired loop does not re-arm");
    h.assert_all_ops_completed_once();
}

/// `regression_manual_refresh_does_not_resurrect_after_sign_out`: a
/// `clear_session` during `refresh_current_session` makes the refresh
/// `NoSession` and nothing is written back.
#[test]
fn manual_refresh_does_not_resurrect_after_sign_out() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));
    let refresh = h.refresh_current();
    h.expect_refresh("RT1");
    h.expect_nothing();
    let clear = h.clear();
    h.expect_signed_out();
    h.expect_cleared(clear);
    h.refresh_ok(session("AT2", "RT2", Some(FAR_FUTURE)));
    assert!(matches!(
        h.expect_complete_err(refresh),
        AuthError::NoSession
    ));
    h.expect_nothing();
    let get = h.get_session();
    assert!(h.expect_current(get).is_none());
    h.assert_all_ops_completed_once();
}

/// `concurrent_refreshes_are_single_flight`: two `refresh_current_session`
/// and a `refresh_session(RT1)` make one request and all get its result.
#[test]
fn concurrent_refreshes_are_single_flight() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));
    let r1 = h.refresh_current();
    h.expect_refresh("RT1");
    let r2 = h.refresh_current();
    let r3 = h.refresh_with("RT1");
    h.expect_nothing();
    assert_eq!(h.m.queue().len(), 2);
    h.refresh_committed(session("AT2", "RT2", Some(FAR_FUTURE)));
    assert_eq!(h.expect_tokens(r1).access_token, "AT2");
    assert_eq!(h.expect_tokens(r2).access_token, "AT2");
    assert_eq!(h.expect_tokens(r3).access_token, "AT2");
    h.expect_nothing();
    assert_eq!(h.refreshes, ["RT1"]);
    h.assert_all_ops_completed_once();
}

/// `invalid_refresh_token_clears_session_without_retrying`: GoTrue's
/// rejection surfaces as is, clears the session, and the auto-refresh loop
/// does not retry it either.
#[test]
fn invalid_refresh_token_clears_session_without_retrying() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));
    let r = h.refresh_current();
    h.expect_refresh("RT1");
    h.refresh_invalid();
    h.expect_signed_out();
    match h.expect_complete_err(r) {
        AuthError::Api {
            status,
            message,
            error_code,
            ..
        } => {
            assert_eq!(status, 400);
            assert!(message.contains("Refresh Token Not Found"), "{message}");
            assert_eq!(error_code, Some(AuthErrorCode::RefreshTokenNotFound));
        }
        other => panic!("{other:?}"),
    }
    h.expect_nothing();
    let get = h.get_session();
    assert!(h.expect_current(get).is_none());

    // The auto-refresh loop does not retry an invalid token either.
    h.sign_in_ok(session("AT1", "RT1", Some(0)));
    let start = h.start_auto(auto_config(ms(20), secs(60), 100));
    h.expect_unit(start);
    h.tick();
    h.expect_refresh("RT1");
    h.refresh_invalid();
    h.expect_signed_out();
    h.expect_nothing();
    assert!(h.m.tokens().is_none());
    // Cleared by the first failure: later ticks have nothing to retry with.
    h.advance(ms(200));
    h.expect_nothing();
    let get = h.get_session();
    assert!(h.expect_current(get).is_none());
    assert_eq!(h.refreshes, ["RT1", "RT1"]);
    assert!(
        h.m.is_auto_refresh_running(),
        "the loop keeps ticking, like today"
    );
    h.assert_all_ops_completed_once();
}

/// `transient_failures_do_not_wipe_newer_session`: a sign-in while the
/// auto-refresh's failing request is in flight is kept; the failure of the
/// old token does not touch it, and it is not refreshed (not due).
#[test]
fn transient_failures_do_not_wipe_newer_session() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(0)));
    let start = h.start_auto(auto_config(ms(10), secs(60), 3));
    h.expect_unit(start);
    h.tick();
    h.expect_refresh("RT1");
    // A new sign-in replaces the session while refreshes keep failing.
    h.sign_in_ok(session("NEW", "NEW-RT", Some(FAR_FUTURE)));
    h.refresh_transient();
    h.expect_nothing();
    assert_eq!(h.stored_access().as_deref(), Some("NEW"));
    h.advance(ms(100));
    h.expect_nothing();
    let get = h.get_session();
    h.expect_current_access(get, "NEW");
    assert_eq!(h.refreshes, ["RT1"]);
    h.assert_all_ops_completed_once();
}

/// `transient_failures_never_sign_out`: 5xx answers keep the session and
/// the loop keeps retrying past `max_retries`, backing off to every
/// `max_retries`-th tick; `get_session()` cannot hand out the expired
/// session it failed to refresh.
#[test]
fn transient_failures_never_sign_out() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(0)));
    let start = h.start_auto(auto_config(ms(10), secs(60), 2));
    h.expect_unit(start);
    // Attempts at ticks 1, 2, then (backoff = 2) every other tick: 4, 6, 8.
    let mut attempts_by_tick = Vec::new();
    for tick in 1..=8 {
        h.tick();
        if h.in_flight.is_some() {
            h.expect_refresh("RT1");
            h.refresh_transient();
            attempts_by_tick.push(tick);
        }
        h.expect_nothing();
    }
    assert_eq!(attempts_by_tick, [1, 2, 4, 6, 8]);
    assert!(h.refreshes.len() > 4);
    assert_eq!(h.stored_refresh().as_deref(), Some("RT1"));
    assert_eq!(h.m.auto().task().unwrap().failures, 5);

    // get_session() cannot hand out an expired session it failed to refresh.
    let get = h.get_session();
    h.expect_refresh("RT1");
    h.refresh_transient();
    assert!(matches!(
        h.expect_complete_err(get),
        AuthError::Api { status: 503, .. }
    ));
    h.expect_nothing();
    assert!(h.m.tokens().is_some(), "transient errors never sign out");
    let stop = h.stop_auto();
    h.expect_unit(stop);
    assert_eq!(h.m.poll_timeout(), None);
    h.assert_all_ops_completed_once();
}

/// `regression_sign_out_401_clears_stale_session` (the session part: the
/// driver treats 401 / 403 / 404 as success and sends `Clear`): the stale
/// session goes, and a subscription sees `SignedIn` then `SignedOut`.
#[test]
fn sign_out_clears_stale_session_and_events_are_ordered() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT", "RT", Some(0)));
    let out = h.sign_out("AT");
    h.expect_signed_out();
    assert!(h.expect_cleared(out));
    // Nothing was ever loaded: the first read after the sign-out reads the
    // (now empty) store, as the old `OnceCell` did.
    let get = h.get_session();
    h.expect_load();
    h.loaded_from_storage();
    assert!(h.expect_current(get).is_none());
    h.expect_nothing();
    assert_eq!(h.events, ["SIGNED_IN(Some(\"AT\"))", "SIGNED_OUT(None)"]);
}

/// `regression_missing_expires_at_still_refreshes`: a session without
/// `expires_at` gets one from `expires_in`, so auto-refresh sees it expire.
#[test]
fn missing_expires_at_still_refreshes() {
    let mut h = Harness::sessions();
    let mut set = session("AT", "RT", None);
    set.expires_in = 0;
    let stored = h.sign_in_ok(set);
    assert_eq!(stored.expires_at, Some(h.now_secs()));
    assert_eq!(h.m.tokens().unwrap().expires_at, Some(h.now_secs()));
    let start = h.start_auto(fast_refresh());
    h.expect_unit(start);
    h.tick();
    h.expect_refresh("RT");
    h.expect_nothing();
}

/// `auto_refresh_resumes_after_sign_in`: a sign-out stops the loop, the
/// next store restarts it with the kept configuration; after
/// `stop_auto_refresh` it stays off.
#[test]
fn auto_refresh_resumes_after_sign_in() {
    let mut h = Harness::sessions();
    let start = h.start_auto(fast_refresh());
    h.expect_unit(start);
    assert!(h.m.is_auto_refresh_running());
    let clear = h.clear();
    h.expect_signed_out();
    h.expect_cleared(clear);
    assert!(!h.m.is_auto_refresh_running());
    assert_eq!(h.m.poll_timeout(), None);
    h.sign_in_ok(session("AT", "RT", Some(FAR_FUTURE)));
    assert!(h.m.is_auto_refresh_running());
    assert_eq!(h.m.poll_timeout(), Some(h.now + ms(20)));
    let stop = h.stop_auto();
    h.expect_unit(stop);
    let clear = h.clear();
    h.expect_signed_out();
    h.expect_cleared(clear);
    h.sign_in_ok(session("AT", "RT", Some(FAR_FUTURE)));
    assert!(!h.m.is_auto_refresh_running());
    assert_eq!(h.m.poll_timeout(), None);
    h.assert_all_ops_completed_once();
}

/// `token_sink_follows_session`: the shared slot gets the access token on
/// sign-in and `None` on sign-out, before the persist.
#[test]
fn token_sink_follows_session() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("mock-access-token", "RT", Some(FAR_FUTURE)));
    assert_eq!(h.sink, Some(Some("mock-access-token".to_string())));
    let out = h.sign_out("mock-access-token");
    h.expect_signed_out();
    h.expect_cleared(out);
    assert_eq!(h.sink, Some(None));
}

// ─── Session store / initialize / get_session ─────────────────────────────────

/// `session_is_persisted_in_the_store_and_restored_by_another_client`: the
/// persisted JSON is a `Session`; a second machine loads it lazily on
/// `get_session`, its `InitialSession` carries it, and sign-out removes it.
/// Restoring makes no request.
#[test]
fn session_is_persisted_and_restored_by_another_machine() {
    let mut a = Harness::sessions();
    a.sign_in_ok(session("mock-access-token", "RT", Some(FAR_FUTURE)));
    let raw = a.storage.clone().expect("persisted");
    let stored: crate::types::Session = serde_json::from_str(&raw).unwrap();
    assert_eq!(stored.access_token, "mock-access-token");

    // A second client (a restarted process) picks it up lazily.
    let mut b = Harness::sessions();
    b.storage = Some(raw);
    let get = b.get_session();
    b.expect_load();
    b.loaded_from_storage();
    b.expect_sync(Some("mock-access-token"));
    b.expect_current_access(get, "mock-access-token");
    b.expect_nothing();
    let initial = b.initial_session();
    b.expect_current_access(initial, "mock-access-token");
    b.expect_nothing();
    assert!(b.refreshes.is_empty(), "restoring is local");

    let out = a.sign_out("mock-access-token");
    a.expect_signed_out();
    a.expect_cleared(out);
    assert_eq!(a.storage, None);
}

/// `initialize_refreshes_an_expired_stored_session`: the loaded session is
/// due, so `initialize()` refreshes it with its token, writes the result
/// back and returns it; a second `initialize()` is a no-op.
#[test]
fn initialize_refreshes_an_expired_stored_session() {
    let mut h = Harness::sessions();
    h.storage = Some(session("AT1", "RT1", Some(0)).stored_json().unwrap());
    let init = h.initialize();
    h.expect_load();
    h.loaded_from_storage();
    h.expect_sync(Some("AT1"));
    h.expect_refresh("RT1");
    h.expect_nothing();
    assert!(!h.m.is_initialized());
    h.refresh_committed(session("AT2", "RT2", Some(FAR_FUTURE)));
    h.expect_current_access(init, "AT2");
    h.expect_nothing();
    assert!(h.m.is_initialized());
    // Runs once: a second call is a no-op.
    let again = h.initialize();
    h.expect_current_access(again, "AT2");
    h.expect_nothing();
    assert_eq!(h.refreshes, ["RT1"]);
    // The refreshed session was written back.
    assert!(h.storage.as_deref().unwrap().contains("AT2"));
    h.assert_all_ops_completed_once();
}

/// `initialize_keeps_an_expired_session_on_transient_failure_and_clears_on_invalid`.
#[test]
fn initialize_keeps_an_expired_session_on_transient_failure_and_clears_on_invalid() {
    let raw = session("AT1", "RT1", Some(0)).stored_json().unwrap();
    let mut a = Harness::sessions();
    a.storage = Some(raw.clone());
    let init = a.initialize();
    a.expect_load();
    a.loaded_from_storage();
    a.expect_sync(Some("AT1"));
    a.expect_refresh("RT1");
    a.refresh_transient();
    // Transient: kept for a later retry, surfaced by get_session as an error.
    a.expect_current_access(init, "AT1");
    a.expect_nothing();
    let get = a.get_session();
    a.expect_refresh("RT1");
    a.refresh_transient();
    assert!(a.expect_complete_err(get).status() == Some(503));
    a.expect_nothing();
    assert!(a.storage.is_some());

    let mut b = Harness::sessions();
    b.storage = Some(raw);
    let init = b.initialize();
    b.expect_load();
    b.loaded_from_storage();
    b.expect_sync(Some("AT1"));
    b.expect_refresh("RT1");
    b.refresh_invalid();
    b.expect_signed_out();
    assert!(b.expect_current(init).is_none());
    b.expect_nothing();
    assert_eq!(b.storage, None);
    let initial = b.initial_session();
    assert!(b.expect_current(initial).is_none());
    b.expect_nothing();
}

/// `initialize_discards_an_unreadable_stored_session`: corrupt storage is
/// removed, the result is empty, and no request is made.
#[test]
fn initialize_discards_an_unreadable_stored_session() {
    let mut h = Harness::sessions();
    h.storage = Some("not json".to_string());
    let init = h.initialize();
    h.expect_load();
    h.loaded_from_storage();
    h.expect_persist_none();
    assert!(h.expect_current(init).is_none());
    h.expect_nothing();
    assert_eq!(h.storage, None);
    assert!(h.refreshes.is_empty());
    assert!(h.m.is_initialized());
}

/// An unreadable value returned by a load that was out while a session
/// was signed in is not removed: the session's own `Persist` came later
/// and the value may predate it, so a `Persist(None)` would wipe the
/// signed-in session from storage. Nothing is emitted (no `SignedOut`) and
/// the session stays held and stored.
#[test]
fn an_unreadable_load_with_a_session_held_removes_nothing() {
    let mut h = Harness::sessions();
    let get = h.get_session();
    h.expect_load();
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));
    h.loaded(Ok(Some("not json".to_string())));
    h.expect_current_access(get, "AT1");
    h.expect_nothing();
    assert_eq!(h.stored_access().as_deref(), Some("AT1"));
    assert!(h.storage.as_deref().unwrap().contains("RT1"));
    assert!(h.m.is_initialized());
    assert!(h.events.iter().all(|e| !e.contains("SignedOut")));
    h.assert_all_ops_completed_once();
}

/// `session_set_before_initialize_wins_over_storage`: a session stored
/// before the first load makes the load unnecessary; one stored while the
/// load runs wins over what it returns.
#[test]
fn session_set_before_initialize_wins_over_storage() {
    let mut h = Harness::sessions();
    h.storage = Some(
        session("OLD", "OLD-RT", Some(FAR_FUTURE))
            .stored_json()
            .unwrap(),
    );
    h.sign_in_ok(session("NEW", "NEW-RT", Some(FAR_FUTURE)));
    let init = h.initialize();
    h.expect_current_access(init, "NEW");
    h.expect_nothing();
    assert!(!h.load_pending, "no storage read");
    let get = h.get_session();
    h.expect_current_access(get, "NEW");
    assert!(h.storage.as_deref().unwrap().contains("NEW-RT"));

    // Stored while the load is out: the loaded session is discarded.
    let mut h = Harness::sessions();
    let old = session("OLD", "OLD-RT", Some(FAR_FUTURE))
        .stored_json()
        .unwrap();
    let get = h.get_session();
    h.expect_load();
    h.sign_in_ok(session("NEW", "NEW-RT", Some(FAR_FUTURE)));
    h.loaded(Ok(Some(old)));
    h.expect_current_access(get, "NEW");
    h.expect_nothing();
    assert_eq!(h.stored_access().as_deref(), Some("NEW"));
    h.assert_all_ops_completed_once();
}

/// `get_session_refreshes_within_the_margin`: a session expiring in 30 s
/// (inside the 90 s default margin) is refreshed once; the second call makes
/// no request; the events are `SignedIn`, `TokenRefreshed`.
#[test]
fn get_session_refreshes_within_the_margin() {
    let mut h = Harness::sessions();
    let soon = h.now_secs() + 30;
    h.sign_in_ok(session("AT1", "RT1", Some(soon)));
    let get = h.get_session();
    h.expect_refresh("RT1");
    h.refresh_committed(session("AT2", "RT2", Some(FAR_FUTURE)));
    h.expect_current_access(get, "AT2");
    h.expect_nothing();
    // Fresh now: no second request.
    let get = h.get_session();
    h.expect_current_access(get, "AT2");
    h.expect_nothing();
    assert_eq!(h.refreshes, ["RT1"]);
    assert_eq!(
        h.events,
        ["SIGNED_IN(Some(\"AT1\"))", "TOKEN_REFRESHED(Some(\"AT2\"))"]
    );
}

/// `get_session_returns_unexpired_session_when_refresh_fails`: within the
/// margin but valid, a failed refresh returns the stored session; actually
/// expired, the error surfaces and nothing is signed out.
#[test]
fn get_session_returns_unexpired_session_when_refresh_fails() {
    let mut h = Harness::sessions();
    let soon = h.now_secs() + 30;
    h.sign_in_ok(session("AT1", "RT1", Some(soon)));
    let get = h.get_session();
    h.expect_refresh("RT1");
    h.refresh_transient();
    h.expect_current_access(get, "AT1");
    h.expect_nothing();
    // Actually expired: the error surfaces.
    h.sign_in_ok(session("AT1", "RT1", Some(0)));
    let get = h.get_session();
    h.expect_refresh("RT1");
    h.refresh_transient();
    assert!(matches!(
        h.expect_complete_err(get),
        AuthError::Api { status: 503, .. }
    ));
    h.expect_nothing();
    assert!(h.m.tokens().is_some(), "transient errors never sign out");
}

/// `set_session_validates_with_get_user_or_refreshes` (the session part):
/// a valid token is stored with `SignedIn`; an expired one goes through
/// `refresh_session`'s unknown arm, which sends it and emits `TokenRefreshed`.
#[test]
fn set_session_with_an_expired_token_refreshes_through_the_unknown_arm() {
    let mut h = Harness::sessions();
    let initial = h.initial_session();
    h.expect_load();
    h.loaded(Ok(None));
    assert!(h.expect_current(initial).is_none());
    h.sign_in_ok(session("VALID", "RT-VALID", Some(h.now_secs() + 3600)));

    let r = h.refresh_with("RT-OLD");
    h.expect_refresh("RT-OLD");
    h.refresh_ok(session("AT2", "RT2", Some(FAR_FUTURE)));
    h.expect_commit(AuthChangeEvent::TokenRefreshed, "AT2");
    assert_eq!(h.expect_tokens(r).access_token, "AT2");
    h.expect_nothing();
    assert_eq!(h.refreshes, ["RT-OLD"]);
    assert!(h.m.is_spent("RT-OLD"));
    assert_eq!(
        h.events,
        [
            "SIGNED_IN(Some(\"VALID\"))",
            "TOKEN_REFRESHED(Some(\"AT2\"))"
        ]
    );
}

/// `verify_otp_recovery_and_mfa_verify_emit_their_own_events`: the event a
/// store asks for is emitted verbatim, with the session.
#[test]
fn store_events_pass_through_verbatim() {
    let mut h = Harness::sessions();
    for event in [
        AuthChangeEvent::PasswordRecovery,
        AuthChangeEvent::SignedIn,
        AuthChangeEvent::MfaChallengeVerified,
        AuthChangeEvent::MfaChallengeVerified,
    ] {
        let op = h.store(session("AT", "RT", Some(FAR_FUTURE)), event.clone());
        let emitted = h.expect_commit(event, "AT");
        assert_eq!(emitted.access_token, "AT");
        h.expect_tokens(op);
        h.expect_nothing();
    }
    assert_eq!(h.events.len(), 4);
    assert!(h.events[0].starts_with("PASSWORD_RECOVERY"));
    assert!(h.events[2].starts_with("MFA_CHALLENGE_VERIFIED"));
}

/// `update_user_and_sign_out_only_touch_the_matching_session`.
#[test]
fn update_user_and_sign_out_only_touch_the_matching_session() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT", "RT", Some(FAR_FUTURE)));

    // Some other user's token: the stored session is left alone.
    let up = h.replace_user("OTHER", user("u1", Some("new@b.c")));
    assert!(h.expect_event(AuthChangeEvent::UserUpdated).is_none());
    assert!(h.expect_current(up).is_none());
    h.expect_nothing();
    assert!(h
        .m
        .tokens()
        .unwrap()
        .to_session()
        .unwrap()
        .user
        .email
        .is_none());
    let out = h.sign_out("OTHER");
    assert!(!h.expect_cleared(out));
    h.expect_nothing();
    assert_eq!(h.stored_access().as_deref(), Some("AT"));

    // The session's own token updates / clears it.
    let up = h.replace_user("AT", user("u1", Some("new@b.c")));
    let updated = h.expect_commit(AuthChangeEvent::UserUpdated, "AT");
    assert_eq!(updated.user.email.as_deref(), Some("new@b.c"));
    h.expect_current_access(up, "AT");
    h.expect_nothing();
    assert_eq!(
        h.m.tokens()
            .unwrap()
            .to_session()
            .unwrap()
            .user
            .email
            .as_deref(),
        Some("new@b.c")
    );
    let out = h.sign_out("AT");
    h.expect_signed_out();
    assert!(h.expect_cleared(out));
    h.expect_nothing();
    assert!(h.m.tokens().is_none());
    h.assert_all_ops_completed_once();
}

/// `restarting_auto_refresh_does_not_abort_an_in_flight_refresh`: restarts
/// and a stop / start while the tick's request is in flight leave it alone;
/// its rotated token lands and the token was spent exactly once.
#[test]
fn restarting_auto_refresh_does_not_abort_an_in_flight_refresh() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(0)));
    let start = h.start_auto(fast_refresh());
    h.expect_unit(start);
    h.tick();
    h.expect_refresh("RT1");
    // Restart (new config) and an explicit stop/start while it is in flight.
    let start = h.start_auto(fast_refresh());
    h.expect_unit(start);
    let stop = h.stop_auto();
    h.expect_unit(stop);
    assert!(!h.m.is_auto_refresh_running());
    let start = h.start_auto(fast_refresh());
    h.expect_unit(start);
    assert!(h.m.is_auto_refresh_running());
    h.expect_nothing();
    assert!(h.in_flight.is_some(), "the request is still out");
    // The new loop ticks while the old request is out: it waits on the lock.
    h.tick();
    h.expect_nothing();
    assert_eq!(h.m.queue().len(), 1);
    // The rotated token lands (an aborted request would have lost it)...
    h.refresh_committed(session("AT2", "RT2", Some(FAR_FUTURE)));
    h.expect_nothing();
    assert_eq!(h.stored_refresh().as_deref(), Some("RT2"));
    // ...and the queued tick finds it rotated: spent exactly once.
    assert_eq!(h.refreshes, ["RT1"]);
    assert!(h.m.queue().is_empty());
    assert!(h.m.poll_timeout().is_some(), "the new loop re-armed");
    let stop = h.stop_auto();
    h.expect_unit(stop);
    assert_eq!(h.m.poll_timeout(), None);
    h.assert_all_ops_completed_once();
}

/// `stop_auto_refresh_wakes_the_sleeping_loop`: a stop under an hour-long
/// tick ends the loop at once (no deadline is left).
#[test]
fn stop_auto_refresh_cancels_the_sleeping_loop() {
    let mut h = Harness::sessions();
    let start = h.start_auto(auto_config(secs(3600), secs(90), 3));
    h.expect_unit(start);
    assert_eq!(h.m.poll_timeout(), Some(EPOCH + secs(3600)));
    let stop = h.stop_auto();
    h.expect_unit(stop);
    assert_eq!(h.m.poll_timeout(), None);
    assert!(!h.m.is_auto_refresh_running());
    h.advance(secs(7200));
    h.expect_nothing();
}

/// `auth_handles_from_one_supabase_client_share_one_refresh`: `get_session`,
/// `refresh_current_session` and `refresh_session(RT1)` at once on an
/// expired session make one request and all see RT2; the slot follows.
#[test]
fn concurrent_get_session_refresh_current_and_refresh_with_share_one_refresh() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(0)));
    let ra = h.get_session();
    h.expect_refresh("RT1");
    let rb = h.refresh_current();
    let rc = h.refresh_with("RT1");
    h.expect_nothing();
    h.refresh_committed(session("AT2", "RT2", Some(FAR_FUTURE)));
    assert_eq!(h.expect_current_access(ra, "AT2").refresh_token, "RT2");
    assert_eq!(h.expect_tokens(rb).refresh_token, "RT2");
    assert_eq!(h.expect_tokens(rc).refresh_token, "RT2");
    h.expect_nothing();
    assert_eq!(h.stored_access().as_deref(), Some("AT2"));
    assert_eq!(h.sink, Some(Some("AT2".to_string())));
    assert_eq!(h.refreshes, ["RT1"]);
    h.assert_all_ops_completed_once();
}

/// `manual_refresh_racing_the_auto_refresh_tick_spends_the_token_once`:
/// manual refreshes queued behind the tick's request get its result; the
/// `InitialSession` read sees RT2; one `TokenRefreshed`.
#[test]
fn manual_refresh_racing_the_auto_refresh_tick_spends_the_token_once() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(0)));
    let start = h.start_auto(fast_refresh());
    h.expect_unit(start);
    h.tick();
    h.expect_refresh("RT1");
    let r1 = h.refresh_current();
    let r2 = h.refresh_with("RT1");
    let initial = h.initial_session();
    h.expect_nothing();
    h.refresh_committed(session("AT2", "RT2", Some(FAR_FUTURE)));
    assert_eq!(h.expect_tokens(r1).refresh_token, "RT2");
    assert_eq!(h.expect_tokens(r2).refresh_token, "RT2");
    assert_eq!(h.expect_current_access(initial, "AT2").refresh_token, "RT2");
    h.expect_nothing();
    assert_eq!(
        h.events,
        ["SIGNED_IN(Some(\"AT1\"))", "TOKEN_REFRESHED(Some(\"AT2\"))"]
    );
    let stop = h.stop_auto();
    h.expect_unit(stop);
    assert_eq!(h.stored_access().as_deref(), Some("AT2"));
    assert_eq!(h.refreshes, ["RT1"]);
    h.assert_all_ops_completed_once();
}

// ─── Spent refresh tokens (client.rs :7213-7751) ──────────────────────────────

/// `refresh_session_with_a_spent_token_returns_the_current_session`: once
/// RT1 was rotated away, `refresh_session(RT1)` returns the stored session
/// without a request or an event.
#[test]
fn refresh_session_with_a_spent_token_returns_the_current_session() {
    let mut h = Harness::sessions();
    let initial = h.initial_session();
    h.expect_load();
    h.loaded(Ok(None));
    assert!(h.expect_current(initial).is_none());
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));
    let r = h.refresh_current();
    h.expect_refresh("RT1");
    h.refresh_committed(session("AT2", "RT2", Some(FAR_FUTURE)));
    assert_eq!(h.expect_tokens(r).refresh_token, "RT2");
    h.expect_nothing();

    // A caller still holding RT1: GoTrue never sees it again.
    let r = h.refresh_with("RT1");
    let set = h.expect_tokens(r);
    assert_eq!(
        (set.access_token.as_str(), set.refresh_token.as_str()),
        ("AT2", "RT2")
    );
    h.expect_nothing();
    let r = h.refresh_with("RT1");
    assert_eq!(h.expect_tokens(r).refresh_token, "RT2");
    h.expect_nothing();
    assert_eq!(h.refreshes, ["RT1"]);
    assert_eq!(h.stored_refresh().as_deref(), Some("RT2"));
    assert_eq!(h.events.len(), 2, "no event for the spent-token calls");
}

/// `refresh_session_with_a_spent_token_waits_for_the_refresh_in_flight`.
#[test]
fn refresh_session_with_a_spent_token_waits_for_the_refresh_in_flight() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));

    // RT1 is being spent right now: wait for that refresh, do not send RT1
    // again.
    let refresh = h.refresh_current();
    h.expect_refresh("RT1");
    let r = h.refresh_with("RT1");
    h.expect_nothing();
    h.refresh_committed(session("AT2", "RT2", Some(FAR_FUTURE)));
    assert_eq!(h.expect_tokens(refresh).refresh_token, "RT2");
    assert_eq!(h.expect_tokens(r).refresh_token, "RT2");
    h.expect_nothing();
    assert_eq!(h.refreshes, ["RT1"]);

    // RT1 is long spent and RT2 is being spent: the result of the in-flight
    // refresh (RT3) comes back, still without a request for RT1.
    let refresh = h.refresh_current();
    h.expect_refresh("RT2");
    let r = h.refresh_with("RT1");
    h.expect_nothing();
    h.refresh_committed(session("AT3", "RT3", Some(FAR_FUTURE)));
    assert_eq!(h.expect_tokens(refresh).refresh_token, "RT3");
    assert_eq!(h.expect_tokens(r).refresh_token, "RT3");
    h.expect_nothing();
    assert_eq!(h.refreshes, ["RT1", "RT2"]);
    assert_eq!(h.stored_access().as_deref(), Some("AT3"));
    h.assert_all_ops_completed_once();
}

/// `refresh_session_with_a_spent_token_refreshes_an_expired_stored_session`:
/// RT1's successor is already expired, so `refresh_session(RT1)` refreshes
/// the stored session with *its* token (RT2) and emits `TokenRefreshed`.
#[test]
fn refresh_session_with_a_spent_token_refreshes_an_expired_stored_session() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));
    let r = h.refresh_current();
    h.expect_refresh("RT1");
    h.refresh_committed(session("AT2", "RT2", Some(0)));
    assert_eq!(h.expect_tokens(r).refresh_token, "RT2");
    h.expect_nothing();

    // The stored session has expired: it is refreshed with its own token.
    let r = h.refresh_with("RT1");
    h.expect_refresh("RT2");
    h.refresh_committed(session("AT3", "RT3", Some(FAR_FUTURE)));
    let set = h.expect_tokens(r);
    assert_eq!(
        (set.access_token.as_str(), set.refresh_token.as_str()),
        ("AT3", "RT3")
    );
    h.expect_nothing();
    assert_eq!(h.refreshes, ["RT1", "RT2"]);
    assert_eq!(
        h.events,
        [
            "SIGNED_IN(Some(\"AT1\"))",
            "TOKEN_REFRESHED(Some(\"AT2\"))",
            "TOKEN_REFRESHED(Some(\"AT3\"))"
        ]
    );
    // Both RT1 and RT2 are spent now.
    let r = h.refresh_with("RT2");
    assert_eq!(h.expect_tokens(r).refresh_token, "RT3");
    let r = h.refresh_with("RT1");
    assert_eq!(h.expect_tokens(r).refresh_token, "RT3");
    h.expect_nothing();
    assert_eq!(h.refreshes.len(), 2);
}

/// `sign_out_then_sign_in_forgets_spent_refresh_tokens`: a sign-out clears
/// the history; after the next sign-in RT1 is unknown again and is sent.
#[test]
fn sign_out_then_sign_in_forgets_spent_refresh_tokens() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));
    let r = h.refresh_current();
    h.expect_refresh("RT1");
    h.refresh_committed(session("AT2", "RT2", Some(FAR_FUTURE)));
    assert_eq!(h.expect_tokens(r).refresh_token, "RT2");
    assert!(h.m.is_spent("RT1"));
    let out = h.sign_out("AT2");
    h.expect_signed_out();
    h.expect_cleared(out);
    assert!(h.m.spent().is_empty());
    h.sign_in_ok(session("AT10", "RT10", Some(FAR_FUTURE)));

    // RT1 belongs to a session this client no longer knows: it is sent.
    let r = h.refresh_with("RT1");
    h.expect_refresh("RT1");
    h.refresh_ok(session("AT2", "RT2", Some(FAR_FUTURE)));
    h.expect_commit(AuthChangeEvent::TokenRefreshed, "AT2");
    assert_eq!(h.expect_tokens(r).refresh_token, "RT2");
    h.expect_nothing();
    assert_eq!(h.refreshes, ["RT1", "RT1"]);
}

/// `refresh_session_with_an_unknown_token_is_sent_and_starts_a_new_chain`.
#[test]
fn refresh_session_with_an_unknown_token_is_sent_and_starts_a_new_chain() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));
    let r = h.refresh_current();
    h.expect_refresh("RT1");
    h.refresh_committed(session("AT2", "RT2", Some(FAR_FUTURE)));
    h.expect_tokens(r);
    assert!(h.m.is_spent("RT1"));

    // Unknown token: sent as before, and its session replaces the stored one.
    let r = h.refresh_with("RT-OTHER");
    h.expect_refresh("RT-OTHER");
    h.refresh_ok(session("AT9", "RT9", Some(FAR_FUTURE)));
    h.expect_commit(AuthChangeEvent::TokenRefreshed, "AT9");
    assert_eq!(h.expect_tokens(r).refresh_token, "RT9");
    h.expect_nothing();
    assert_eq!(h.stored_access().as_deref(), Some("AT9"));
    assert_eq!(h.refreshes, ["RT1", "RT-OTHER"]);
    // That started a new chain: RT1 is unknown again, RT-OTHER is spent.
    assert!(!h.m.is_spent("RT1"));
    assert!(h.m.is_spent("RT-OTHER"));
    let r = h.refresh_with("RT1");
    h.expect_refresh("RT1");
    h.refresh_ok(session("AT2", "RT2", Some(FAR_FUTURE)));
    h.expect_commit(AuthChangeEvent::TokenRefreshed, "AT2");
    assert_eq!(h.expect_tokens(r).refresh_token, "RT2");
    assert_eq!(h.refreshes.len(), 3);
}

/// `refresh_session_with_an_unknown_token_twice_makes_one_request`: nothing
/// stored, RT-X is sent and stored; the second call gets that session and
/// no event.
#[test]
fn refresh_session_with_an_unknown_token_twice_makes_one_request() {
    let mut h = Harness::sessions();
    let initial = h.initial_session();
    h.expect_load();
    h.loaded(Ok(None));
    assert!(h.expect_current(initial).is_none());
    let r = h.refresh_with("RT-X");
    h.expect_refresh("RT-X");
    h.refresh_ok(session("AT2", "RT2", Some(FAR_FUTURE)));
    h.expect_commit(AuthChangeEvent::TokenRefreshed, "AT2");
    assert_eq!(h.expect_tokens(r).refresh_token, "RT2");
    h.expect_nothing();
    // Two code paths holding the same token: the second gets the session
    // the first obtained, GoTrue sees RT-X once.
    let r = h.refresh_with("RT-X");
    let again = h.expect_tokens(r);
    assert_eq!(
        (again.access_token.as_str(), again.refresh_token.as_str()),
        ("AT2", "RT2")
    );
    h.expect_nothing();
    assert_eq!(h.refreshes, ["RT-X"]);
    assert_eq!(h.events, ["TOKEN_REFRESHED(Some(\"AT2\"))"]);
}

/// `concurrent_refresh_session_with_an_unknown_token_makes_one_request`:
/// the second call waits for the first's request (the lock is held until
/// the token is recorded as spent) and takes the spent arm.
#[test]
fn concurrent_refresh_session_with_an_unknown_token_makes_one_request() {
    let mut h = Harness::sessions();
    let first = h.refresh_with("RT-X");
    h.expect_load();
    h.loaded(Ok(None));
    h.expect_refresh("RT-X");
    let second = h.refresh_with("RT-X");
    h.expect_nothing();
    h.refresh_ok(session("AT2", "RT2", Some(FAR_FUTURE)));
    h.expect_commit(AuthChangeEvent::TokenRefreshed, "AT2");
    assert_eq!(h.expect_tokens(first).refresh_token, "RT2");
    assert_eq!(h.expect_tokens(second).refresh_token, "RT2");
    h.expect_nothing();
    assert_eq!(h.refreshes, ["RT-X"]);
    h.assert_all_ops_completed_once();
}

/// `user_update_keeps_spent_refresh_tokens`: a user update keeps the
/// refresh token, so the chain and its history go on.
#[test]
fn user_update_keeps_spent_refresh_tokens() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));
    let r = h.refresh_current();
    h.expect_refresh("RT1");
    h.refresh_committed(session("AT2", "RT2", Some(FAR_FUTURE)));
    h.expect_tokens(r);
    // Same refresh token, new user: the chain goes on.
    let up = h.replace_user("AT2", user("u1", Some("n@b.c")));
    h.expect_commit(AuthChangeEvent::UserUpdated, "AT2");
    h.expect_current_access(up, "AT2");
    h.expect_nothing();
    assert_eq!(
        h.m.tokens()
            .unwrap()
            .to_session()
            .unwrap()
            .user
            .email
            .as_deref(),
        Some("n@b.c")
    );
    let r = h.refresh_with("RT1");
    assert_eq!(h.expect_tokens(r).refresh_token, "RT2");
    h.expect_nothing();
    assert_eq!(h.refreshes, ["RT1"]);
}

/// `spent_refresh_tokens_are_digests_and_not_in_debug_output`.
#[test]
fn spent_refresh_tokens_are_digests_and_not_in_debug_output() {
    let mut h = Harness::sessions();
    let rt1 = "refresh-token-one-SECRET";
    let rt2 = "refresh-token-two-SECRET";
    h.sign_in_ok(session("AT1", rt1, Some(FAR_FUTURE)));
    let r = h.refresh_current();
    h.expect_refresh(rt1);
    h.refresh_committed(session("AT2", rt2, Some(FAR_FUTURE)));
    h.expect_tokens(r);
    assert!(h.m.is_spent(rt1));
    assert!(!h.m.is_spent(rt2));

    let digest_hex: String = refresh_token_digest(rt1)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let dbg = format!("{:?}", h.m);
    for secret in [rt1, rt2, "AT1", "AT2", digest_hex.as_str(), "SECRET"] {
        assert!(!dbg.contains(secret), "{secret} in Debug:\n{dbg}");
    }
    // Only the digest is kept.
    assert_eq!(
        h.m.spent().iter().collect::<Vec<_>>(),
        vec![&refresh_token_digest(rt1)]
    );
}

/// `spent_refresh_token_history_is_bounded_and_deduplicated`.
#[test]
fn spent_refresh_token_history_is_bounded_and_deduplicated() {
    let mut h = Harness::sessions();
    for i in 0..(SPENT_REFRESH_TOKEN_HISTORY + 4) {
        h.m.remember_spent(&format!("t{i}"));
    }
    h.m.remember_spent("t19");
    h.m.remember_spent("t5");
    assert_eq!(h.m.spent().len(), SPENT_REFRESH_TOKEN_HISTORY);
    // The oldest four fell out; the rest are still known.
    for i in 0..4 {
        assert!(!h.m.is_spent(&format!("t{i}")), "t{i}");
    }
    for i in 4..(SPENT_REFRESH_TOKEN_HISTORY + 4) {
        assert!(h.m.is_spent(&format!("t{i}")), "t{i}");
    }
    assert!(!h.m.is_spent("t99"));
    h.m.check_invariants().unwrap();
}

// ─── tests/hardening.rs ───────────────────────────────────────────────────────

/// `session_without_expires_at_gets_one_from_expires_in`.
#[test]
fn session_without_expires_at_gets_one_from_expires_in() {
    let mut h = Harness::sessions();
    let stored = h.sign_in_ok(session("e", "rt-e", None));
    assert_eq!(stored.expires_at, Some(h.now_secs() + 3600));
    let persisted: serde_json::Value = serde_json::from_str(h.storage.as_deref().unwrap()).unwrap();
    assert_eq!(persisted["expires_at"], h.now_secs() + 3600);
}

/// `sign_out_current_without_session_is_no_session`: with nothing stored,
/// `stored_session()` is `None` (the driver returns `NoSession` for
/// `sign_out_current` / `get_session_user`) and `refresh_current_session`
/// fails with `NoSession`; no request is made.
#[test]
fn refresh_current_without_session_is_no_session() {
    let mut h = Harness::sessions();
    let stored = h.stored();
    h.expect_load();
    h.loaded(Ok(None));
    assert!(h.expect_current(stored).is_none());
    let r = h.refresh_current();
    assert!(matches!(h.expect_complete_err(r), AuthError::NoSession));
    h.expect_nothing();
    assert!(h.refreshes.is_empty());
}

/// `sign_out_current_local_sends_stored_token_and_clears` and
/// `sign_out_404_session_not_found_still_clears` (the driver sends the same
/// `Clear` after a 2xx or a 401 / 403 / 404): `SignedOut` with no session,
/// then `get_session` is `None`.
#[test]
fn sign_out_with_stored_token_clears_and_emits() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("cur", "rt-cur", Some(FAR_FUTURE)));
    let initial = h.initial_session();
    h.expect_current_access(initial, "cur");
    let out = h.sign_out("cur");
    h.expect_sync(None);
    h.expect_persist_none();
    h.expect_remove_verifier();
    assert!(h.expect_event(AuthChangeEvent::SignedOut).is_none());
    assert!(h.expect_cleared(out));
    h.expect_nothing();
    let get = h.get_session();
    assert!(h.expect_current(get).is_none());
}

/// `storage_read_error_fails_initialize_and_is_retried`.
#[test]
fn storage_read_error_fails_initialize_and_is_retried() {
    let mut h = Harness::sessions();
    h.storage = Some(
        session("persisted", "rt-p", Some(FAR_FUTURE))
            .stored_json()
            .unwrap(),
    );
    let init = h.initialize();
    h.expect_load();
    h.loaded(Err(AuthError::Storage("get failed".to_string())));
    match h.expect_complete_err(init) {
        AuthError::Storage(msg) => assert_eq!(msg, "get failed"),
        other => panic!("{other:?}"),
    }
    h.expect_nothing();
    assert!(!h.m.is_initialized());
    // get_session swallows (logs) the load error and reports no session.
    let get = h.get_session();
    h.expect_load();
    h.loaded(Err(AuthError::Storage("get failed".to_string())));
    assert!(h.expect_current(get).is_none());
    h.expect_nothing();
    // Once the store recovers, the next call loads the session.
    let init = h.initialize();
    h.expect_load();
    h.loaded_from_storage();
    h.expect_sync(Some("persisted"));
    h.expect_current_access(init, "persisted");
    h.expect_nothing();
    let get = h.get_session();
    h.expect_current_access(get, "persisted");
    h.expect_nothing();
    assert!(h.refreshes.is_empty());
    h.assert_all_ops_completed_once();
}

/// `storage_write_error_keeps_the_session_in_memory`: a failed session
/// persist changes nothing.
#[test]
fn storage_write_error_keeps_the_session_in_memory() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("mem", "rt-mem", Some(FAR_FUTURE)));
    h.persisted(Err(AuthError::Storage("set failed".to_string())));
    h.expect_nothing();
    let get = h.get_session();
    h.expect_current_access(get, "mem");
    h.expect_nothing();
}

/// `session_is_persisted_under_the_storage_key_and_removed_on_sign_out`:
/// the persisted value is the session's JSON; a second machine resumes it;
/// sign-out removes it.
#[test]
fn session_is_persisted_as_json_and_removed_on_sign_out() {
    let mut a = Harness::sessions();
    a.sign_in_ok(session("p1", "rt-p1", None));
    let persisted: serde_json::Value = serde_json::from_str(a.storage.as_deref().unwrap()).unwrap();
    assert_eq!(persisted["access_token"], "p1");
    assert_eq!(persisted["refresh_token"], "rt-p1");
    assert!(persisted["expires_at"].is_i64());
    assert_eq!(persisted["user"]["id"], "u1");

    let mut b = Harness::sessions();
    b.storage = a.storage.clone();
    let get = b.get_session();
    b.expect_load();
    b.loaded_from_storage();
    b.expect_sync(Some("p1"));
    b.expect_current_access(get, "p1");

    let out = a.sign_out("p1");
    a.expect_signed_out();
    a.expect_cleared(out);
    assert_eq!(a.storage, None);
}

/// `clear_session_removes_persisted_session_and_verifier`.
#[test]
fn clear_session_removes_persisted_session_and_verifier() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("c", "rt-c", Some(FAR_FUTURE)));
    h.verifier = true;
    let clear = h.clear();
    h.expect_signed_out();
    assert!(h.expect_cleared(clear));
    h.expect_nothing();
    assert_eq!(h.storage, None);
    assert!(!h.verifier);
    assert_eq!(h.verifier_removals, 1);
    assert!(h.refreshes.is_empty());
}

// ─── Machine-level scenarios without an old counterpart ───────────────────────

/// A refresh result for an attempt nobody waits for (a duplicate, or one
/// after a sign-out already resolved the flight) changes nothing.
#[test]
fn stale_refresh_results_are_dropped() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));
    let r = h.refresh_current();
    let attempt = h.expect_refresh("RT1");
    h.refresh_done_raw(
        AttemptId(attempt.0 + 7),
        Ok(session("BOGUS", "BOGUS-RT", Some(FAR_FUTURE))),
    );
    h.expect_nothing();
    assert_eq!(h.stored_access().as_deref(), Some("AT1"));
    h.refresh_committed(session("AT2", "RT2", Some(FAR_FUTURE)));
    h.expect_tokens(r);
    // The same attempt again: dropped.
    h.refresh_done_raw(attempt, Ok(session("AT3", "RT3", Some(FAR_FUTURE))));
    h.expect_nothing();
    h.refresh_done_raw(
        attempt,
        Err(RefreshError::Terminal(invalid_refresh_token())),
    );
    h.expect_nothing();
    assert_eq!(h.stored_access().as_deref(), Some("AT2"));
    h.loaded_raw(Ok(Some("garbage".to_string())));
    h.expect_nothing();
    h.persisted_raw(crate::token_machine::PersistId(999), Ok(()));
    h.expect_nothing();
}

/// Several callers during the storage load wait for one `LoadStored` and
/// then run in order; a storage error fails only the first and the next one
/// retries the load (like `OnceCell::get_or_try_init`).
#[test]
fn concurrent_initializations_share_one_load_and_retry_one_at_a_time() {
    let mut h = Harness::sessions();
    h.storage = Some(
        session("S", "RT-S", Some(FAR_FUTURE))
            .stored_json()
            .unwrap(),
    );
    let a = h.initialize();
    h.expect_load();
    let b = h.get_session();
    let c = h.initialize();
    h.expect_nothing();
    h.loaded(Err(AuthError::Storage("flaky".to_string())));
    assert!(matches!(h.expect_complete_err(a), AuthError::Storage(_)));
    h.expect_load();
    h.expect_nothing();
    h.loaded_from_storage();
    h.expect_sync(Some("S"));
    h.expect_current_access(b, "S");
    h.expect_current_access(c, "S");
    h.expect_nothing();
    h.assert_all_ops_completed_once();
}

/// A session stored while the recover refresh is in flight wins: the
/// refresh's result is discarded, and the waiting callers see the stored
/// session.
#[test]
fn store_during_the_recover_refresh_wins() {
    let mut h = Harness::sessions();
    h.storage = Some(session("OLD", "OLD-RT", Some(0)).stored_json().unwrap());
    let init = h.initialize();
    h.expect_load();
    h.loaded_from_storage();
    h.expect_sync(Some("OLD"));
    h.expect_refresh("OLD-RT");
    let get = h.get_session();
    h.expect_nothing();
    h.sign_in_ok(session("NEW", "NEW-RT", Some(FAR_FUTURE)));
    h.refresh_ok(session("OLD2", "OLD-RT2", Some(FAR_FUTURE)));
    h.expect_current_access(init, "NEW");
    h.expect_current_access(get, "NEW");
    h.expect_nothing();
    assert!(h.m.is_initialized());
    assert_eq!(h.stored_access().as_deref(), Some("NEW"));
    h.assert_all_ops_completed_once();
}

/// A terminal rejection of a token that was replaced in flight clears
/// nothing: the newer session stays, the caller gets the error.
#[test]
fn terminal_error_for_a_replaced_token_keeps_the_newer_session() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));
    let r = h.refresh_current();
    h.expect_refresh("RT1");
    h.sign_in_ok(session("AT9", "RT9", Some(FAR_FUTURE)));
    h.refresh_invalid();
    assert!(matches!(
        h.expect_complete_err(r),
        AuthError::Api { status: 400, .. }
    ));
    h.expect_nothing();
    assert_eq!(h.stored_access().as_deref(), Some("AT9"));
    assert_eq!(h.events.len(), 2, "no SignedOut");
}

/// The mirror image: the token of an unknown-arm `refresh_session` becomes
/// the stored chain's while its request is out (a `set_session` of the
/// same tokens lands meanwhile), and GoTrue then rejects it for good. The
/// rejection is the stored chain's: the session is cleared, the caller gets
/// the error, and the `get_session` queued behind the request gets `None`.
/// 0.6.0 completed the caller and kept the session, so that read sent the
/// dead token once more (invariant 3).
#[test]
fn terminal_error_for_an_unknown_token_that_became_the_stored_one_clears_the_session() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT0", "RT0", Some(FAR_FUTURE)));
    let op = h.get_session();
    h.expect_current_access(op, "AT0");
    let clear = h.clear();
    h.expect_signed_out();
    assert!(h.expect_cleared(clear));
    h.expect_nothing();
    assert!(h.m.is_initialized());

    // Nothing stored: RT1 takes the unknown arm.
    let r = h.refresh_with("RT1");
    h.expect_refresh("RT1");
    // The same tokens are stored under the request; expired, so the read
    // queues behind it.
    h.sign_in_ok(session("AT1", "RT1", Some(0)));
    let get = h.get_session();
    h.expect_nothing();
    assert_eq!(h.m.queue().len(), 1);

    h.refresh_invalid();
    h.expect_signed_out();
    assert!(matches!(
        h.expect_complete_err(r),
        AuthError::Api { status: 400, .. }
    ));
    assert!(h.expect_current(get).is_none());
    h.expect_nothing();
    assert_eq!(h.refreshes, ["RT1"], "the dead token is not sent again");
    assert!(h.m.tokens().is_none());
    assert!(h.m.flight().is_none());
    assert!(h.storage.is_none());
    h.assert_all_ops_completed_once();
}

/// A transient failure of that request is returned as before: the stored
/// chain is kept, and the queued read refreshes it itself.
#[test]
fn transient_error_for_an_unknown_token_that_became_the_stored_one_keeps_the_session() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT0", "RT0", Some(FAR_FUTURE)));
    let op = h.get_session();
    h.expect_current_access(op, "AT0");
    let clear = h.clear();
    h.expect_signed_out();
    assert!(h.expect_cleared(clear));
    h.expect_nothing();

    let r = h.refresh_with("RT1");
    h.expect_refresh("RT1");
    h.sign_in_ok(session("AT1", "RT1", Some(0)));
    let get = h.get_session();
    h.expect_nothing();

    h.refresh_transient();
    assert!(matches!(
        h.expect_complete_err(r),
        AuthError::Api { status: 503, .. }
    ));
    // The waiter sends its own request (brief §10: waiters after a
    // transient failure).
    h.expect_refresh("RT1");
    h.expect_nothing();
    assert_eq!(h.stored_access().as_deref(), Some("AT1"));
    h.refresh_committed(session("AT2", "RT2", Some(FAR_FUTURE)));
    h.expect_current_access(get, "AT2");
    h.expect_nothing();
    assert_eq!(h.refreshes, ["RT1", "RT1"]);
    assert!(h.m.is_spent("RT1"));
    h.assert_all_ops_completed_once();
}

// ─── The unknown arm under a clear or a store (auth-js `_callRefreshToken`'s
// commit guard: a non-null pre-fetch snapshot that was cleared or rotated
// discards the rotated tokens; `_sessionRemovalEpoch` catches a removal
// during the save) ────────────────────────────────────────────────────────────

/// `clear_session()` while `refresh_session(token)` is out with the unknown
/// token: the result is discarded (not installed, not persisted, no
/// `TokenRefreshed`), the caller gets `NoSession`, and the session stays
/// signed out. 0.6.0 installed the result and resurrected the cleared
/// session.
#[test]
fn clear_during_an_unknown_token_refresh_discards_its_result() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT0", "RT0", Some(FAR_FUTURE)));
    let op = h.get_session();
    h.expect_current_access(op, "AT0");
    let r = h.refresh_with("RT-OLD");
    h.expect_refresh("RT-OLD");
    let clear = h.clear();
    h.expect_signed_out();
    assert!(h.expect_cleared(clear));
    h.expect_nothing();
    let persists = h.pending_persists.len();

    h.refresh_ok(session("AT2", "RT2", Some(FAR_FUTURE)));
    assert!(matches!(h.expect_complete_err(r), AuthError::NoSession));
    h.expect_nothing();
    assert!(h.m.tokens().is_none(), "not resurrected");
    assert_eq!(h.pending_persists.len(), persists, "not persisted");
    assert!(h.storage.is_none());
    assert!(!h.events.iter().any(|e| e.starts_with("TOKEN_REFRESHED")));
    assert!(h.m.spent().is_empty(), "nothing to remember it against");
    assert!(h.m.flight().is_none());

    let op = h.get_session();
    assert!(h.expect_current(op).is_none());
    h.expect_nothing();
    assert_eq!(h.refreshes, ["RT-OLD"]);
    h.assert_all_ops_completed_once();
}

/// The same for a `sign_out` of the stored token.
#[test]
fn sign_out_during_an_unknown_token_refresh_discards_its_result() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT0", "RT0", Some(FAR_FUTURE)));
    let op = h.get_session();
    h.expect_current_access(op, "AT0");
    let r = h.refresh_with("RT-OLD");
    h.expect_refresh("RT-OLD");
    let out = h.sign_out("AT0");
    h.expect_signed_out();
    assert!(h.expect_cleared(out));
    h.refresh_ok(session("AT2", "RT2", Some(FAR_FUTURE)));
    assert!(matches!(h.expect_complete_err(r), AuthError::NoSession));
    h.expect_nothing();
    assert!(h.m.tokens().is_none());
    assert!(h.storage.is_none());
    h.assert_all_ops_completed_once();
}

/// A `sign_out` of another token clears nothing, so it changes nothing: the
/// result is installed as before.
#[test]
fn sign_out_of_another_token_during_an_unknown_token_refresh_keeps_the_result() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT0", "RT0", Some(FAR_FUTURE)));
    let op = h.get_session();
    h.expect_current_access(op, "AT0");
    let r = h.refresh_with("RT-OLD");
    h.expect_refresh("RT-OLD");
    let out = h.sign_out("AT-OTHER");
    assert!(!h.expect_cleared(out));
    h.expect_nothing();
    h.refresh_ok(session("AT2", "RT2", Some(FAR_FUTURE)));
    h.expect_commit(AuthChangeEvent::TokenRefreshed, "AT2");
    assert_eq!(access_of(&h.expect_tokens(r)), "AT2");
    h.expect_nothing();
    assert!(h.m.is_spent("RT-OLD"));
    h.assert_all_ops_completed_once();
}

/// A clear with nothing held (auth-js: `_removeSession` bumps the epoch
/// whatever storage holds) still discards the result: the caller asked for
/// a session while the application was signing out.
#[test]
fn clear_with_nothing_held_during_an_unknown_token_refresh_discards_its_result() {
    let mut h = Harness::sessions();
    let op = h.get_session();
    h.expect_load();
    h.loaded(Ok(None));
    assert!(h.expect_current(op).is_none());
    let r = h.refresh_with("RT-OLD");
    h.expect_refresh("RT-OLD");
    let clear = h.clear();
    h.expect_signed_out();
    assert!(h.expect_cleared(clear));
    h.refresh_ok(session("AT2", "RT2", Some(FAR_FUTURE)));
    assert!(matches!(h.expect_complete_err(r), AuthError::NoSession));
    h.expect_nothing();
    assert!(h.m.tokens().is_none());
    assert!(h.storage.is_none());
    h.assert_all_ops_completed_once();
}

/// A store that replaces the chain held when the unknown token was sent
/// (auth-js: the pre-fetch snapshot's refresh token changed) discards the
/// result too: the caller gets the newer session, as a stored-chain caller
/// does when its chain is replaced under the request.
#[test]
fn store_during_an_unknown_token_refresh_keeps_the_stored_session() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT0", "RT0", Some(FAR_FUTURE)));
    let op = h.get_session();
    h.expect_current_access(op, "AT0");
    let r = h.refresh_with("RT-OLD");
    h.expect_refresh("RT-OLD");
    h.sign_in_ok(session("AT9", "RT9", Some(FAR_FUTURE)));
    let persists = h.pending_persists.len();
    h.refresh_ok(session("AT2", "RT2", Some(FAR_FUTURE)));
    assert_eq!(access_of(&h.expect_tokens(r)), "AT9");
    h.expect_nothing();
    assert_eq!(h.stored_access().as_deref(), Some("AT9"));
    assert_eq!(
        h.pending_persists.len(),
        persists,
        "the result was not persisted"
    );
    assert!(
        !h.m.is_spent("RT-OLD"),
        "a new chain, nothing of it spent here"
    );
    assert!(h.storage.as_deref().unwrap().contains("AT9"));
    h.assert_all_ops_completed_once();
}

/// With nothing held when the unknown token was sent (auth-js: a `null`
/// snapshot never fires the guard), a store during the request does not
/// discard the result: it replaces the stored session, as before.
#[test]
fn store_during_an_unknown_token_refresh_with_nothing_held_installs_the_result() {
    let mut h = Harness::sessions();
    let op = h.get_session();
    h.expect_load();
    h.loaded(Ok(None));
    assert!(h.expect_current(op).is_none());
    let r = h.refresh_with("RT-OLD");
    h.expect_refresh("RT-OLD");
    h.sign_in_ok(session("AT9", "RT9", Some(FAR_FUTURE)));
    h.refresh_ok(session("AT2", "RT2", Some(FAR_FUTURE)));
    h.expect_commit(AuthChangeEvent::TokenRefreshed, "AT2");
    assert_eq!(access_of(&h.expect_tokens(r)), "AT2");
    h.expect_nothing();
    assert_eq!(h.stored_access().as_deref(), Some("AT2"));
    assert!(h.m.is_spent("RT-OLD"));
    h.assert_all_ops_completed_once();
}

/// The `InitialSession` read never fails: a failed refresh reports the
/// stored session, a sign-out in flight reports `None`.
#[test]
fn initial_session_falls_back_to_the_stored_session() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(0)));
    let initial = h.initial_session();
    h.expect_refresh("RT1");
    h.refresh_transient();
    h.expect_current_access(initial, "AT1");
    h.expect_nothing();
    let initial = h.initial_session();
    h.expect_refresh("RT1");
    let clear = h.clear();
    h.expect_signed_out();
    h.expect_cleared(clear);
    h.refresh_ok(session("AT2", "RT2", Some(FAR_FUTURE)));
    assert!(h.expect_current(initial).is_none());
    h.expect_nothing();
}

/// After a transient failure the next waiter sends its own request (the
/// lock passes on), as with the old fair mutex.
#[test]
fn waiters_after_a_transient_failure_send_their_own_request() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(0)));
    let r1 = h.refresh_current();
    h.expect_refresh("RT1");
    let r2 = h.refresh_current();
    h.expect_nothing();
    h.refresh_transient();
    assert!(h.expect_complete_err(r1).status() == Some(503));
    h.expect_refresh("RT1");
    h.expect_nothing();
    h.refresh_committed(session("AT2", "RT2", Some(FAR_FUTURE)));
    assert_eq!(h.expect_tokens(r2).access_token, "AT2");
    h.expect_nothing();
    assert_eq!(h.refreshes, ["RT1", "RT1"]);
}

/// A late driver that fires the tick long after its deadline: one tick,
/// re-armed from the late `now`.
#[test]
fn a_late_tick_fires_once_and_re_arms_from_now() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));
    let start = h.start_auto(auto_config(secs(30), secs(90), 3));
    h.expect_unit(start);
    h.jump_and_timeout(secs(500));
    h.expect_nothing();
    assert_eq!(h.m.poll_timeout(), Some(h.now + secs(30)));
    h.jump_and_timeout(Duration::ZERO);
    assert_eq!(
        h.m.poll_timeout(),
        Some(h.now + secs(30)),
        "not due: nothing fired"
    );
}

// ─── Clear during the storage load (plan §10, fixed in phase 2) ───────────────

/// `clear_session()` while the first storage load is out wins: the loaded
/// session is discarded (the clear already removed it from storage), and
/// the callers waiting on the load see no session.
#[test]
fn clear_during_the_first_load_wins() {
    let mut h = Harness::sessions();
    h.storage = Some(
        session("OLD", "OLD-RT", Some(FAR_FUTURE))
            .stored_json()
            .unwrap(),
    );
    let get = h.get_session();
    h.expect_load();
    let clear = h.clear();
    h.expect_signed_out();
    assert!(h.expect_cleared(clear));
    h.expect_nothing();
    assert_eq!(h.storage, None, "the clear removed the stored session");

    // The load (read before the removal) still returns the old session.
    h.loaded(Ok(Some(
        session("OLD", "OLD-RT", Some(FAR_FUTURE))
            .stored_json()
            .unwrap(),
    )));
    assert!(
        h.expect_current(get).is_none(),
        "the cleared session was resurrected by the load"
    );
    h.expect_nothing();
    assert!(h.m.is_initialized());
    assert_eq!(h.stored_access(), None);
    assert_eq!(h.sink, Some(None), "the token slot stays cleared");
    let get = h.get_session();
    assert!(h.expect_current(get).is_none());
    h.expect_nothing();
    assert!(h.refreshes.is_empty());
    h.assert_all_ops_completed_once();
}

/// A session stored and then cleared while the load is out: the clear is
/// the last word, as it would be without a load.
#[test]
fn store_then_clear_during_the_load_leaves_nothing() {
    let mut h = Harness::sessions();
    h.storage = Some(
        session("OLD", "OLD-RT", Some(FAR_FUTURE))
            .stored_json()
            .unwrap(),
    );
    let get = h.get_session();
    h.expect_load();
    h.sign_in_ok(session("NEW", "NEW-RT", Some(FAR_FUTURE)));
    let clear = h.clear();
    h.expect_signed_out();
    assert!(h.expect_cleared(clear));
    h.loaded(Ok(Some(
        session("OLD", "OLD-RT", Some(FAR_FUTURE))
            .stored_json()
            .unwrap(),
    )));
    assert!(h.expect_current(get).is_none());
    h.expect_nothing();
    assert!(h.m.is_initialized());
    h.assert_all_ops_completed_once();
}

/// `sign_out(token)` while the load is out finds nothing to clear; if the
/// load then brings that token's session, it is discarded and removed from
/// storage (no event: nobody was told about it).
#[test]
fn sign_out_of_the_loaded_token_during_the_load_discards_it() {
    let mut h = Harness::sessions();
    h.storage = Some(
        session("OLD", "OLD-RT", Some(FAR_FUTURE))
            .stored_json()
            .unwrap(),
    );
    let get = h.get_session();
    h.expect_load();
    let out = h.sign_out("OLD");
    assert!(!h.expect_cleared(out), "nothing was stored yet");
    h.expect_nothing();
    h.loaded_from_storage();
    h.expect_persist_none();
    assert!(h.expect_current(get).is_none());
    h.expect_nothing();
    assert!(h.m.is_initialized());
    assert_eq!(h.storage, None);
    assert_eq!(h.sink, None, "the token slot was never written");
    assert!(h.events.is_empty());
    h.assert_all_ops_completed_once();
}

/// `sign_out(other)` while the load is out does not touch the loaded
/// session of another token.
#[test]
fn sign_out_of_another_token_during_the_load_keeps_the_loaded_session() {
    let mut h = Harness::sessions();
    h.storage = Some(
        session("OLD", "OLD-RT", Some(FAR_FUTURE))
            .stored_json()
            .unwrap(),
    );
    let get = h.get_session();
    h.expect_load();
    let out = h.sign_out("OTHER");
    assert!(!h.expect_cleared(out));
    h.loaded_from_storage();
    h.expect_sync(Some("OLD"));
    h.expect_current_access(get, "OLD");
    h.expect_nothing();
    assert!(h.storage.is_some());
    h.assert_all_ops_completed_once();
}

/// The clears recorded during a load that fails are forgotten with it: the
/// retry (by the next caller) loads normally.
#[test]
fn clears_during_a_failed_load_do_not_outlive_it() {
    let mut h = Harness::sessions();
    h.storage = Some(
        session("OLD", "OLD-RT", Some(FAR_FUTURE))
            .stored_json()
            .unwrap(),
    );
    let get = h.get_session();
    h.expect_load();
    let out = h.sign_out("OLD");
    assert!(!h.expect_cleared(out));
    h.loaded(Err(AuthError::Storage("flaky".to_string())));
    assert!(h.expect_current(get).is_none());
    h.expect_nothing();
    assert!(!h.m.is_initialized());

    let get = h.get_session();
    h.expect_load();
    h.loaded_from_storage();
    h.expect_sync(Some("OLD"));
    h.expect_current_access(get, "OLD");
    h.expect_nothing();
    h.assert_all_ops_completed_once();
}

// ─── Wall-clock jumps (phase 2: deadlines are rebased on a backward jump) ────

/// The clock jumps back an hour (NTP / sleep-wake) ten seconds into a 30 s
/// tick: the next input moves the deadline back with it, so the tick still
/// fires 20 s later and refreshes the due session, instead of waiting an
/// hour while the server sees the token expire.
#[test]
fn a_backward_clock_jump_keeps_the_remaining_tick_interval() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(0)));
    let start = h.start_auto(auto_config(secs(30), secs(90), 3));
    h.expect_unit(start);
    let armed = h.m.poll_timeout().unwrap();
    assert_eq!(armed, h.now + secs(30));
    // The machine learns the time only from its inputs: a (not due) input
    // 10 s in marks where the interval stands.
    h.jump_and_timeout(secs(10));
    h.expect_nothing();

    h.now -= secs(3600);
    // Any input rebases; a driver's early wake-up is a natural one.
    h.jump_and_timeout(Duration::ZERO);
    h.expect_nothing();
    assert_eq!(
        h.m.poll_timeout(),
        Some(h.now + secs(20)),
        "the deadline kept its remaining 20 s"
    );
    h.tick();
    h.expect_refresh("RT1");
    h.refresh_ok(session("AT2", "RT2", Some(FAR_FUTURE)));
    h.expect_commit(AuthChangeEvent::TokenRefreshed, "AT2");
    h.expect_nothing();
    assert_eq!(h.m.poll_timeout(), Some(h.now + secs(30)));
    // Expiry still reads the raw clock: the refreshed session is fresh.
    h.tick();
    h.expect_nothing();
    assert!(h.refreshes.len() == 1);
}

/// A backward jump while the loop is backing off after transient failures
/// keeps both the remaining interval and the backoff counters.
#[test]
fn a_backward_clock_jump_during_backoff_keeps_the_schedule() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(0)));
    let start = h.start_auto(auto_config(ms(20), secs(60), 2));
    h.expect_unit(start);
    for _ in 0..2 {
        h.tick();
        h.expect_refresh("RT1");
        h.refresh_transient();
        h.expect_nothing();
    }
    assert_eq!(h.refreshes.len(), 2, "two failures: now in back-off");
    h.jump_and_timeout(ms(5));
    h.expect_nothing();

    h.now -= secs(3600);
    h.jump_and_timeout(Duration::ZERO);
    h.expect_nothing();
    assert_eq!(h.m.poll_timeout(), Some(h.now + ms(15)));
    // Back-off: this tick is skipped, the next one retries.
    h.tick();
    h.expect_nothing();
    assert_eq!(h.refreshes.len(), 2);
    h.tick();
    h.expect_refresh("RT1");
    h.refresh_ok(session("AT2", "RT2", Some(FAR_FUTURE)));
    h.expect_commit(AuthChangeEvent::TokenRefreshed, "AT2");
    h.expect_nothing();
    assert_eq!(h.refreshes.len(), 3);
    assert_eq!(h.stored_access().as_deref(), Some("AT2"));
}

/// A forward jump (the driver was asleep) fires the due tick once and
/// re-arms from the new `now`; the refresh it starts is the normal one.
#[test]
fn a_forward_clock_jump_fires_the_due_tick_once() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));
    let start = h.start_auto(auto_config(secs(30), secs(90), 3));
    h.expect_unit(start);
    // The session is due by the time the clock has jumped.
    h.now = Duration::from_secs(FAR_FUTURE as u64 - 60);
    h.step(|m, now| m.handle_timeout(now));
    h.expect_refresh("RT1");
    h.expect_nothing();
    assert_eq!(h.m.poll_timeout(), None, "refreshing, not sleeping");
    h.refresh_ok(session("AT2", "RT2", Some(FAR_FUTURE + 100_000)));
    h.expect_commit(AuthChangeEvent::TokenRefreshed, "AT2");
    h.expect_nothing();
    assert_eq!(h.m.poll_timeout(), Some(h.now + secs(30)));
    h.jump_and_timeout(Duration::ZERO);
    h.expect_nothing();
    assert_eq!(h.refreshes.len(), 1, "the late tick fired once");
}
