//! Cross-tab / cross-process sync scenarios (`sync.rs`, 0.6.0): adopting
//! another tab's events, re-reading storage, tab visibility, and the commit
//! guard of cross-tab mode, including the 0.5.x hazard it fixes (a stale
//! tab's `refresh_token_already_used` deleted the session another tab had
//! stored).

// On wasm32 these scenarios run under `wasm-bindgen-test` in Node
// (`make wasm-test-auth-machine`); the import shadows the built-in `#[test]`.
#[cfg(target_arch = "wasm32")]
use wasm_bindgen_test::wasm_bindgen_test as test;

use super::harness::*;
use crate::error::AuthError;
use crate::token_machine::AuthChangeEvent;

/// GoTrue's rejection of a refresh token that was already rotated.
fn already_used() -> AuthError {
    api_error(
        400,
        Some("refresh_token_already_used"),
        "Invalid Refresh Token: Already Used",
    )
}

// ─── External changes (another tab's BroadcastChannel message) ───────────────

/// A `SIGNED_IN` from another tab is adopted into memory without a
/// `Persist` (it is already in storage), reported as `Adopted`, and serves
/// the next read without a storage load.
#[test]
fn external_sign_in_is_adopted_without_persist() {
    let mut h = Harness::sessions();
    h.external(
        AuthChangeEvent::SignedIn,
        Some(session("AT1", "RT1", Some(FAR_FUTURE))),
    );
    h.expect_sync(Some("AT1"));
    h.expect_adopted_with(AuthChangeEvent::SignedIn, "AT1");
    h.expect_nothing();
    assert!(h.storage.is_none(), "nothing was persisted");

    let op = h.get_session();
    h.expect_current_access(op, "AT1");
    h.expect_nothing();
    assert!(
        h.m.is_initialized(),
        "the adopted session wins over the load"
    );
    assert!(h.refreshes.is_empty());
    h.assert_all_ops_completed_once();
}

/// A `SIGNED_OUT` from another tab clears memory and the token slot, with
/// no `Persist(None)` and no `RemoveCodeVerifier` (the other tab did both).
#[test]
fn external_sign_out_clears_memory_without_persist() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));
    h.external(AuthChangeEvent::SignedOut, None);
    h.expect_sync(None);
    assert!(h.expect_adopted(AuthChangeEvent::SignedOut).is_none());
    h.expect_nothing();
    assert_eq!(h.verifier_removals, 0);
    assert!(h.storage.is_some(), "storage is the other tab's business");

    // Nothing was ever read from storage: the first read still happens,
    // and finds what the other tab left (nothing).
    h.storage_written_elsewhere(None);
    let op = h.get_session();
    h.expect_load();
    h.loaded_from_storage();
    assert!(h.expect_current(op).is_none());
    h.expect_nothing();
    h.assert_all_ops_completed_once();
}

/// The same tokens again (another tab re-announcing them) change nothing
/// and are only reported.
#[test]
fn external_change_with_the_same_tokens_only_emits() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));
    h.external(
        AuthChangeEvent::TokenRefreshed,
        Some(session("AT1", "RT1", Some(FAR_FUTURE))),
    );
    h.expect_adopted_with(AuthChangeEvent::TokenRefreshed, "AT1");
    h.expect_nothing();
    assert_eq!(h.sink, Some(Some("AT1".to_string())));
}

/// A `SIGNED_OUT` from another tab while nothing is held is still reported
/// (auth-js notifies on every received event).
#[test]
fn external_sign_out_with_nothing_held_is_reported() {
    let mut h = Harness::sessions();
    h.external(AuthChangeEvent::SignedOut, None);
    assert!(h.expect_adopted(AuthChangeEvent::SignedOut).is_none());
    h.expect_nothing();
    assert_eq!(h.sink, None, "no slot write for nothing → nothing");
}

/// Another tab's `TOKEN_REFRESHED` of a different chain replaces the
/// tokens and clears the spent history (like a store).
#[test]
fn external_token_refreshed_replaces_the_chain_and_clears_spent() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));
    let op = h.refresh_current();
    h.expect_refresh("RT1");
    h.refresh_committed(session("AT2", "RT2", Some(FAR_FUTURE)));
    h.expect_tokens(op);
    assert!(h.m.is_spent("RT1"));

    h.external(
        AuthChangeEvent::TokenRefreshed,
        Some(session("AT3", "RT3", Some(FAR_FUTURE))),
    );
    h.expect_sync(Some("AT3"));
    h.expect_adopted_with(AuthChangeEvent::TokenRefreshed, "AT3");
    h.expect_nothing();
    assert!(!h.m.is_spent("RT1"), "a new chain: the history is cleared");
    assert_eq!(h.stored_refresh().as_deref(), Some("RT3"));
    h.assert_all_ops_completed_once();
}

/// A chain adopted from another tab while a refresh is in flight wins over
/// the refresh result ("replaced → keep the newer"): the result is not
/// written anywhere and the caller gets the adopted tokens.
#[test]
fn external_change_during_a_refresh_keeps_the_adopted_tokens() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));
    h.persist_all_ok();
    let op = h.refresh_current();
    h.expect_refresh("RT1");
    h.external(
        AuthChangeEvent::TokenRefreshed,
        Some(session("AT2", "RT2", Some(FAR_FUTURE))),
    );
    h.expect_sync(Some("AT2"));
    h.expect_adopted_with(AuthChangeEvent::TokenRefreshed, "AT2");
    h.refresh_ok(session("AT9", "RT9", Some(FAR_FUTURE)));
    assert_eq!(access_of(&h.expect_tokens(op)), "AT2");
    h.expect_nothing();
    assert_eq!(h.stored_access().as_deref(), Some("AT2"));
    assert!(
        !h.storage.as_deref().unwrap_or("").contains("AT9"),
        "the discarded result was not persisted"
    );
    h.assert_all_ops_completed_once();
}

/// A sign-out received from another tab while a refresh is in flight is
/// final: the result does not resurrect the session.
#[test]
fn external_sign_out_during_a_refresh_does_not_resurrect() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));
    let op = h.refresh_current();
    h.expect_refresh("RT1");
    h.external(AuthChangeEvent::SignedOut, None);
    h.expect_sync(None);
    h.expect_adopted(AuthChangeEvent::SignedOut);
    h.refresh_ok(session("AT2", "RT2", Some(FAR_FUTURE)));
    assert!(matches!(h.expect_complete_err(op), AuthError::NoSession));
    h.expect_nothing();
    assert!(h.m.tokens().is_none());
    h.assert_all_ops_completed_once();
}

/// Proptest regression (seed `685c1253…`): the token of an unknown-arm
/// `refresh_session` becomes the stored chain's while its request is out,
/// here because another tab announces the very session it belongs to, and
/// GoTrue then rejects it for good. The rejection is the stored chain's and
/// clears it (the caller gets the error, the `InitialSession` read queued
/// behind the request gets `None`). 0.6.0 completed the caller and kept
/// the session, so that read sent the dead token once more (invariant 3).
#[test]
fn terminal_error_for_an_unknown_token_another_tab_announced_clears_the_session() {
    let mut h = Harness::sessions();
    let stale = session("AT1", "RT1", Some(0));
    h.sign_in_ok(stale.clone());
    let get = h.get_session();
    h.expect_refresh("RT1");
    // Signed out elsewhere while the request is out: memory is cleared,
    // the result then has nothing to commit to.
    h.external(AuthChangeEvent::SignedOut, None);
    h.expect_sync(None);
    assert!(h.expect_adopted(AuthChangeEvent::SignedOut).is_none());
    h.refresh_ok(session("AT2", "RT2", Some(0)));
    assert!(h.expect_current(get).is_none());
    h.expect_nothing();

    // A caller still holding RT1 sends it (nothing is held: the unknown
    // arm), and another tab announces that session meanwhile.
    let r = h.refresh_with("RT1");
    h.expect_refresh("RT1");
    h.external(AuthChangeEvent::SignedIn, Some(stale));
    h.expect_sync(Some("AT1"));
    h.expect_adopted_with(AuthChangeEvent::SignedIn, "AT1");
    let initial = h.initial_session();
    h.expect_nothing();
    assert_eq!(h.m.queue().len(), 1);

    h.refresh_invalid();
    h.expect_signed_out();
    assert!(matches!(
        h.expect_complete_err(r),
        AuthError::Api { status: 400, .. }
    ));
    assert!(h.expect_current(initial).is_none());
    h.expect_nothing();
    assert_eq!(
        h.refreshes,
        ["RT1", "RT1"],
        "the dead token is not sent a third time"
    );
    assert!(h.m.tokens().is_none());
    assert!(h.m.flight().is_none());
    h.assert_all_ops_completed_once();
}

/// A sign-out received while the first storage load is out discards
/// whatever that (stale) read brings; nothing is written to storage.
#[test]
fn external_sign_out_during_the_first_load_discards_the_load() {
    let mut h = Harness::sessions();
    let op = h.get_session();
    h.expect_load();
    h.external(AuthChangeEvent::SignedOut, None);
    h.expect_adopted(AuthChangeEvent::SignedOut);
    h.expect_nothing();
    let stale = session("AT1", "RT1", Some(FAR_FUTURE));
    h.loaded(Ok(Some(stale.stored_json().unwrap())));
    assert!(h.expect_current(op).is_none());
    h.expect_nothing();
    assert!(h.m.tokens().is_none(), "the stale read was discarded");
    assert!(h.pending_persists.is_empty(), "storage was not touched");
    assert!(h.m.is_initialized());
    h.assert_all_ops_completed_once();
}

/// A sign-in received from another tab while the first load is out wins
/// over the load, as an in-process store does.
#[test]
fn external_sign_in_during_the_first_load_wins() {
    let mut h = Harness::sessions();
    let op = h.get_session();
    h.expect_load();
    h.external(
        AuthChangeEvent::SignedIn,
        Some(session("AT2", "RT2", Some(FAR_FUTURE))),
    );
    h.expect_sync(Some("AT2"));
    h.expect_adopted_with(AuthChangeEvent::SignedIn, "AT2");
    h.loaded(Ok(Some(
        session("AT1", "RT1", Some(FAR_FUTURE))
            .stored_json()
            .unwrap(),
    )));
    h.expect_current_access(op, "AT2");
    h.expect_nothing();
    h.assert_all_ops_completed_once();
}

/// A grant machine ignores external session changes.
#[test]
fn external_change_on_a_grant_is_dropped() {
    let mut h = Harness::grants();
    h.grant_store_ok(grant("A1", "R1", Some(FAR_FUTURE)));
    h.external(
        AuthChangeEvent::SignedIn,
        Some(session("AT1", "RT1", Some(FAR_FUTURE))),
    );
    h.expect_nothing();
    assert_eq!(h.stored_access().as_deref(), Some("A1"));
}

// ─── Reload ──────────────────────────────────────────────────────────────────

/// `reload_session()` reads storage again after the first load and adopts
/// what another client stored, without writing it back.
#[test]
fn reload_adopts_a_newer_stored_session() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));
    h.persist_all_ok();
    let other = session("AT2", "RT2", Some(FAR_FUTURE));
    h.storage_written_elsewhere(Some(&other));
    let op = h.reload();
    h.expect_load();
    h.expect_nothing();
    h.loaded_from_storage();
    h.expect_sync(Some("AT2"));
    h.expect_adopted_with(AuthChangeEvent::SignedIn, "AT2");
    h.expect_current_access(op, "AT2");
    h.expect_nothing();
    assert!(h.pending_persists.is_empty(), "not written back");
    h.assert_all_ops_completed_once();
}

/// A reload that finds the tokens already held is silent.
#[test]
fn reload_with_unchanged_storage_is_silent() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));
    let op = h.reload();
    h.expect_load();
    h.loaded_from_storage();
    h.expect_current_access(op, "AT1");
    h.expect_nothing();
    h.assert_all_ops_completed_once();
}

/// A reload that finds storage cleared signs this client out locally (no
/// `Persist(None)`, no verifier removal: the other client did that).
#[test]
fn reload_of_cleared_storage_signs_out_locally() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));
    h.persist_all_ok();
    h.storage_written_elsewhere(None);
    let op = h.reload();
    h.expect_load();
    h.loaded_from_storage();
    h.expect_sync(None);
    assert!(h.expect_adopted(AuthChangeEvent::SignedOut).is_none());
    assert!(h.expect_current(op).is_none());
    h.expect_nothing();
    assert_eq!(h.verifier_removals, 0);
    assert!(h.pending_persists.is_empty());
    h.assert_all_ops_completed_once();
}

/// A reload whose session is due refreshes it before completing, like
/// `Initialize`.
#[test]
fn reload_refreshes_a_due_stored_session() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));
    let due = session("AT2", "RT2", Some(h.now_secs() + 10));
    h.storage_written_elsewhere(Some(&due));
    let op = h.reload();
    h.expect_load();
    h.loaded_from_storage();
    h.expect_sync(Some("AT2"));
    h.expect_adopted_with(AuthChangeEvent::SignedIn, "AT2");
    h.expect_refresh("RT2");
    h.expect_nothing();
    h.refresh_committed(session("AT3", "RT3", Some(FAR_FUTURE)));
    h.expect_current_access(op, "AT3");
    h.expect_nothing();
    assert!(h.m.is_spent("RT2"));
    h.assert_all_ops_completed_once();
}

/// A reload whose due session cannot be refreshed (transient) still
/// completes with the stored tokens, like `Initialize`.
#[test]
fn reload_keeps_a_due_session_its_refresh_could_not_renew() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));
    let due = session("AT2", "RT2", Some(h.now_secs() + 10));
    h.storage_written_elsewhere(Some(&due));
    let op = h.reload();
    h.expect_load();
    h.loaded_from_storage();
    h.expect_sync(Some("AT2"));
    h.expect_adopted_with(AuthChangeEvent::SignedIn, "AT2");
    h.expect_refresh("RT2");
    h.refresh_transient();
    h.expect_current_access(op, "AT2");
    h.expect_nothing();
    h.assert_all_ops_completed_once();
}

/// Before the first load, a reload is that load (no event: nobody held
/// anything).
#[test]
fn reload_before_the_first_load_is_the_first_load() {
    let mut h = Harness::sessions();
    let stored = session("AT1", "RT1", Some(FAR_FUTURE));
    h.storage_written_elsewhere(Some(&stored));
    let op = h.reload();
    h.expect_load();
    h.loaded_from_storage();
    h.expect_sync(Some("AT1"));
    h.expect_current_access(op, "AT1");
    h.expect_nothing();
    assert!(h.m.is_initialized());
    h.assert_all_ops_completed_once();
}

/// A reload while the first load is out joins it: one read, both complete.
#[test]
fn reload_while_loading_joins_the_load() {
    let mut h = Harness::sessions();
    let get = h.get_session();
    h.expect_load();
    let reload = h.reload();
    h.expect_nothing();
    h.loaded(Ok(None));
    assert!(h.expect_current(get).is_none());
    assert!(h.expect_current(reload).is_none());
    h.expect_nothing();
    h.assert_all_ops_completed_once();
}

/// Two reloads while one read is out share it.
#[test]
fn concurrent_reloads_share_one_read() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));
    let a = h.reload();
    h.expect_load();
    let b = h.reload();
    h.expect_nothing();
    assert_eq!(h.m.reload().map(|r| r.ops.len()), Some(2));
    h.loaded_from_storage();
    h.expect_current_access(a, "AT1");
    h.expect_current_access(b, "AT1");
    h.expect_nothing();
    h.assert_all_ops_completed_once();
}

/// An unreadable stored value found by a reload is removed, and a session
/// held in memory goes with it: this client's own sign-out, with the usual
/// tail (auth-js removes an invalid session on `_recoverAndRefresh`).
#[test]
fn reload_of_unreadable_storage_removes_it_and_signs_out() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));
    let auto = h.start_auto(fast_refresh());
    h.expect_unit(auto);
    h.storage = Some("{not json".to_string());
    let op = h.reload();
    h.expect_load();
    h.loaded_from_storage();
    h.expect_signed_out();
    assert!(h.expect_current(op).is_none());
    h.expect_nothing();
    assert!(!h.m.is_auto_refresh_running());
    h.assert_all_ops_completed_once();
}

/// A reload whose storage read fails completes with the error; nothing
/// changes.
#[test]
fn reload_with_a_storage_error_fails_the_caller() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));
    let op = h.reload();
    h.expect_load();
    h.loaded(Err(AuthError::Storage("disk".to_string())));
    assert!(matches!(
        h.expect_complete_err(op),
        AuthError::Storage(m) if m.contains("disk")
    ));
    h.expect_nothing();
    assert_eq!(h.stored_access().as_deref(), Some("AT1"));
    h.assert_all_ops_completed_once();
}

/// A grant's reload is its current tokens (no storage read).
#[test]
fn reload_on_a_grant_returns_the_current_tokens() {
    let mut h = Harness::grants();
    h.grant_store_ok(grant("A1", "R1", Some(FAR_FUTURE)));
    let op = h.reload();
    h.expect_current_access(op, "A1");
    h.expect_nothing();
    assert!(!h.load_pending);
}

// ─── Visibility ──────────────────────────────────────────────────────────────

/// Hidden stops the auto-refresh loop (the configuration stays; a store
/// does not restart it); visible starts it again and re-reads storage,
/// announcing the stored session as `SignedIn` (auth-js
/// `_recoverAndRefresh`).
#[test]
fn hidden_pauses_auto_refresh_and_visible_resumes_and_reloads() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));
    let get = h.get_session();
    h.expect_current_access(get, "AT1");
    let auto = h.start_auto(fast_refresh());
    h.expect_unit(auto);
    assert!(h.m.is_auto_refresh_running());

    h.visibility(false);
    h.expect_nothing();
    assert!(!h.m.is_auto_refresh_running());
    assert_eq!(h.m.poll_timeout(), None);
    assert!(h.m.auto().is_hidden());

    // A store while hidden does not resume the loop.
    h.sign_in_ok(session("AT2", "RT2", Some(FAR_FUTURE)));
    assert!(!h.m.is_auto_refresh_running());

    let now = h.now;
    h.visibility(true);
    assert!(h.m.is_auto_refresh_running());
    assert_eq!(h.m.poll_timeout(), Some(now + ms(20)));
    h.expect_load();
    h.expect_nothing();
    h.loaded_from_storage();
    // Unchanged tokens: announced, not re-synced.
    h.expect_adopted_with(AuthChangeEvent::SignedIn, "AT2");
    h.expect_nothing();
    h.assert_all_ops_completed_once();
}

/// A tab that becomes visible adopts what another tab stored meanwhile.
#[test]
fn visible_tab_adopts_what_another_tab_stored() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));
    h.persist_all_ok();
    let get = h.get_session();
    h.expect_current_access(get, "AT1");
    h.visibility(true);
    h.expect_load();
    let other = session("AT2", "RT2", Some(FAR_FUTURE));
    h.storage_written_elsewhere(Some(&other));
    h.loaded_from_storage();
    h.expect_sync(Some("AT2"));
    h.expect_adopted_with(AuthChangeEvent::SignedIn, "AT2");
    h.expect_nothing();
    assert!(h.pending_persists.is_empty());
}

/// A tab that becomes visible with storage cleared (signed out elsewhere)
/// signs out locally; one that finds nothing anywhere stays quiet.
#[test]
fn visible_tab_with_cleared_storage_signs_out_locally() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));
    let get = h.get_session();
    h.expect_current_access(get, "AT1");
    h.storage_written_elsewhere(None);
    h.visibility(true);
    h.expect_load();
    h.loaded_from_storage();
    h.expect_sync(None);
    assert!(h.expect_adopted(AuthChangeEvent::SignedOut).is_none());
    h.expect_nothing();

    h.visibility(true);
    h.expect_load();
    h.loaded_from_storage();
    h.expect_nothing();
}

/// Visibility changes before the first load do not read storage (the lazy
/// load will), and never fail.
#[test]
fn visibility_before_the_first_load_does_not_read_storage() {
    let mut h = Harness::sessions();
    h.visibility(true);
    h.expect_nothing();
    h.visibility(false);
    h.expect_nothing();
    h.visibility(true);
    h.expect_nothing();
    assert!(!h.load_pending);
}

/// `start_auto_refresh` while hidden takes effect when the tab is visible.
#[test]
fn start_auto_refresh_while_hidden_starts_when_visible() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));
    h.visibility(false);
    let auto = h.start_auto(fast_refresh());
    h.expect_unit(auto);
    assert!(!h.m.is_auto_refresh_running());
    assert_eq!(h.m.poll_timeout(), None);
    h.visibility(true);
    assert!(h.m.is_auto_refresh_running());
    // Tokens are held (never read back): visible re-reads storage.
    h.expect_load();
    h.loaded_from_storage();
    h.expect_adopted_with(AuthChangeEvent::SignedIn, "AT1");
    h.expect_nothing();
}

/// A machine built for a tab that is hidden from the start (sampled
/// visibility) runs no loop until the tab becomes visible; the first
/// visible reads nothing (nothing held, nothing read yet).
#[test]
fn a_machine_that_starts_hidden_pauses_auto_refresh_until_visible() {
    let mut h = Harness::new(
        &crate::token_machine::MachineConfig::user_session()
            .cross_tab(true)
            .hidden(true),
    );
    assert!(h.m.auto().is_hidden());
    let auto = h.start_auto(fast_refresh());
    h.expect_unit(auto);
    assert!(!h.m.is_auto_refresh_running());
    assert_eq!(h.m.poll_timeout(), None);
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));
    assert!(!h.m.is_auto_refresh_running(), "a store does not resume it");

    let now = h.now;
    h.visibility(true);
    assert!(!h.m.auto().is_hidden());
    assert!(h.m.is_auto_refresh_running());
    assert_eq!(h.m.poll_timeout(), Some(now + ms(20)));
    // Tokens are held: visible re-reads storage like any other tab.
    h.expect_load();
    h.loaded_from_storage();
    h.expect_adopted_with(AuthChangeEvent::SignedIn, "AT1");
    h.expect_nothing();
}

/// `hidden` is ignored without cross-tab mode (nothing would ever un-pause
/// the loop) and for grants.
#[test]
fn hidden_start_needs_cross_tab_mode() {
    let h = Harness::new(&crate::token_machine::MachineConfig::user_session().hidden(true));
    assert!(!h.m.auto().is_hidden());
    let h = Harness::new(&crate::token_machine::MachineConfig::oauth_grant(secs(60)).hidden(true));
    assert!(!h.m.auto().is_hidden());
}

/// An auto-refresh in flight when the tab is hidden finishes and commits,
/// but the retired loop does not re-arm.
#[test]
fn hidden_lets_the_refresh_in_flight_finish() {
    let mut h = Harness::sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(0)));
    let auto = h.start_auto(fast_refresh());
    h.expect_unit(auto);
    h.tick();
    h.expect_refresh("RT1");
    h.visibility(false);
    h.expect_nothing();
    h.refresh_committed(session("AT2", "RT2", Some(FAR_FUTURE)));
    h.expect_nothing();
    assert_eq!(h.m.poll_timeout(), None);
    assert!(!h.m.is_auto_refresh_running());
}

// ─── Cross-tab mode: the commit guard ────────────────────────────────────────

/// A refresh result is committed only after storage confirms it still
/// holds the chain the request spent.
#[test]
fn cross_tab_refresh_commits_after_storage_confirms_the_chain() {
    let mut h = Harness::cross_tab_sessions();
    assert!(h.m.is_cross_tab());
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));
    let op = h.refresh_current();
    h.expect_refresh("RT1");
    h.refresh_ok(session("AT2", "RT2", Some(FAR_FUTURE)));
    h.expect_load();
    h.expect_nothing();
    assert!(h.m.flight().and_then(|f| f.verify()).is_some());
    h.loaded_from_storage();
    h.expect_commit(AuthChangeEvent::TokenRefreshed, "AT2");
    assert_eq!(access_of(&h.expect_tokens(op)), "AT2");
    h.expect_nothing();
    assert!(h.m.is_spent("RT1"));
    assert!(h.m.flight().is_none());
    h.assert_all_ops_completed_once();
}

/// **The 0.5.x hazard.** A tab two rotations behind sends its old refresh
/// token and gets `refresh_token_already_used` while storage holds the
/// chain another tab stored: the stored chain is adopted, nothing is
/// cleared, no `SignedOut`, and storage is untouched.
#[test]
fn cross_tab_stale_tab_adopts_the_newer_chain_on_refresh_token_already_used() {
    let mut h = Harness::cross_tab_sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(0)));
    h.persist_all_ok();
    // Another tab refreshed twice meanwhile.
    let newer = session("AT3", "RT3", Some(FAR_FUTURE));
    h.storage_written_elsewhere(Some(&newer));

    let op = h.get_session();
    h.expect_refresh("RT1");
    h.refresh_err(already_used());
    h.expect_load();
    h.expect_nothing();
    assert_eq!(
        h.stored_access().as_deref(),
        Some("AT1"),
        "nothing cleared yet"
    );

    h.loaded_from_storage();
    h.expect_sync(Some("AT3"));
    h.expect_adopted_with(AuthChangeEvent::SignedIn, "AT3");
    h.expect_current_access(op, "AT3");
    h.expect_nothing();
    assert_eq!(h.stored_refresh().as_deref(), Some("RT3"));
    assert!(
        h.storage.as_deref().unwrap().contains("AT3"),
        "the other tab's session is still in storage"
    );
    assert!(h.pending_persists.is_empty(), "no Persist(None)");
    assert_eq!(h.verifier_removals, 0);
    assert!(!h.events.iter().any(|e| e.contains("SIGNED_OUT")));
    assert!(h.m.spent().is_empty(), "a new chain");

    // The adopted chain refreshes normally from here.
    let refresh = h.refresh_current();
    h.expect_refresh("RT3");
    h.refresh_ok(session("AT4", "RT4", Some(FAR_FUTURE)));
    h.expect_load();
    h.loaded_from_storage();
    h.expect_commit(AuthChangeEvent::TokenRefreshed, "AT4");
    h.expect_tokens(refresh);
    h.assert_all_ops_completed_once();
}

/// A terminal rejection with storage unchanged signs out as before (the
/// chain really is dead), after the storage read.
#[test]
fn cross_tab_terminal_with_unchanged_storage_signs_out() {
    let mut h = Harness::cross_tab_sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));
    let op = h.refresh_current();
    h.expect_refresh("RT1");
    h.refresh_invalid();
    h.expect_load();
    h.expect_nothing();
    h.loaded_from_storage();
    h.expect_signed_out();
    assert!(matches!(
        h.expect_complete_err(op),
        AuthError::Api { status: 400, .. }
    ));
    h.expect_nothing();
    assert!(h.storage.is_none());
    h.assert_all_ops_completed_once();
}

/// A terminal rejection with storage cleared meanwhile (signed out in
/// another tab; the broadcast was lost) adopts the sign-out without
/// writing: no `Persist(None)`, no verifier removal, `Adopted(SignedOut)`.
#[test]
fn cross_tab_terminal_with_cleared_storage_adopts_the_sign_out() {
    let mut h = Harness::cross_tab_sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));
    h.persist_all_ok();
    h.storage_written_elsewhere(None);
    let op = h.refresh_current();
    h.expect_refresh("RT1");
    h.refresh_invalid();
    h.expect_load();
    h.loaded_from_storage();
    h.expect_sync(None);
    assert!(h.expect_adopted(AuthChangeEvent::SignedOut).is_none());
    assert!(matches!(h.expect_complete_err(op), AuthError::NoSession));
    h.expect_nothing();
    assert!(h.pending_persists.is_empty());
    assert_eq!(h.verifier_removals, 0);
    h.assert_all_ops_completed_once();
}

/// A refresh result is discarded when another tab rotated first: the
/// stored chain is adopted and returned, the result is never persisted.
#[test]
fn cross_tab_refresh_result_is_discarded_when_another_tab_rotated_first() {
    let mut h = Harness::cross_tab_sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));
    h.persist_all_ok();
    let op = h.refresh_current();
    h.expect_refresh("RT1");
    let other = session("AT2", "RT2", Some(FAR_FUTURE));
    h.storage_written_elsewhere(Some(&other));
    h.refresh_ok(session("AT9", "RT9", Some(FAR_FUTURE)));
    h.expect_load();
    h.loaded_from_storage();
    h.expect_sync(Some("AT2"));
    h.expect_adopted_with(AuthChangeEvent::SignedIn, "AT2");
    assert_eq!(access_of(&h.expect_tokens(op)), "AT2");
    h.expect_nothing();
    assert!(h.pending_persists.is_empty(), "AT9 was never persisted");
    assert_eq!(h.stored_refresh().as_deref(), Some("RT2"));
    h.assert_all_ops_completed_once();
}

/// `get_session` whose refresh lands after another tab signed out: the
/// result is discarded and the read is `None`.
#[test]
fn cross_tab_get_session_discards_the_result_when_storage_was_cleared() {
    let mut h = Harness::cross_tab_sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(0)));
    h.persist_all_ok();
    let op = h.get_session();
    h.expect_refresh("RT1");
    h.storage_written_elsewhere(None);
    h.refresh_ok(session("AT2", "RT2", Some(FAR_FUTURE)));
    h.expect_load();
    h.loaded_from_storage();
    h.expect_sync(None);
    h.expect_adopted(AuthChangeEvent::SignedOut);
    assert!(h.expect_current(op).is_none());
    h.expect_nothing();
    assert!(h.pending_persists.is_empty());
    h.assert_all_ops_completed_once();
}

/// The unknown-token arm commits when storage still holds what this client
/// holds (its own last write).
#[test]
fn cross_tab_unknown_token_refresh_commits_when_storage_matches() {
    let mut h = Harness::cross_tab_sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));
    let op = h.refresh_with("RTX");
    h.expect_refresh("RTX");
    h.refresh_ok(session("AT2", "RT2", Some(FAR_FUTURE)));
    h.expect_load();
    h.loaded_from_storage();
    h.expect_commit(AuthChangeEvent::TokenRefreshed, "AT2");
    assert_eq!(access_of(&h.expect_tokens(op)), "AT2");
    h.expect_nothing();
    assert!(h.m.is_spent("RTX"));
    h.assert_all_ops_completed_once();
}

/// The unknown-token arm is discarded when storage changed under it
/// (auth-js: `refreshSession({ refresh_token })` gets
/// `AuthRefreshDiscardedError`); the caller gets the stored chain.
#[test]
fn cross_tab_unknown_token_refresh_is_discarded_when_storage_changed() {
    let mut h = Harness::cross_tab_sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));
    h.persist_all_ok();
    let op = h.refresh_with("RTX");
    h.expect_refresh("RTX");
    let other = session("AT3", "RT3", Some(FAR_FUTURE));
    h.storage_written_elsewhere(Some(&other));
    h.refresh_ok(session("AT2", "RT2", Some(FAR_FUTURE)));
    h.expect_load();
    h.loaded_from_storage();
    h.expect_sync(Some("AT3"));
    h.expect_adopted_with(AuthChangeEvent::SignedIn, "AT3");
    assert_eq!(access_of(&h.expect_tokens(op)), "AT3");
    h.expect_nothing();
    assert!(h.pending_persists.is_empty());
    h.assert_all_ops_completed_once();
}

/// With nothing held there is no snapshot and the guard never fires (a
/// `null` snapshot in auth-js): the unknown-token result is stored.
#[test]
fn cross_tab_unknown_token_refresh_with_nothing_held_has_no_guard() {
    let mut h = Harness::cross_tab_sessions();
    let get = h.get_session();
    h.expect_load();
    h.loaded(Ok(None));
    assert!(h.expect_current(get).is_none());
    let op = h.refresh_with("RTX");
    h.expect_refresh("RTX");
    let other = session("AT5", "RT5", Some(FAR_FUTURE));
    h.storage_written_elsewhere(Some(&other));
    h.refresh_ok(session("AT2", "RT2", Some(FAR_FUTURE)));
    h.expect_load();
    h.loaded_from_storage();
    h.expect_commit(AuthChangeEvent::TokenRefreshed, "AT2");
    assert_eq!(access_of(&h.expect_tokens(op)), "AT2");
    h.expect_nothing();
    h.assert_all_ops_completed_once();
}

/// An unknown-token request whose token becomes the stored chain's while it
/// is out (the same tokens are stored meanwhile) and is then rejected for
/// good: the rejection is the stored chain's, so it goes through the commit
/// guard like any other, and clears the session once storage confirms it
/// still holds the rejected token.
#[test]
fn cross_tab_terminal_for_an_unknown_token_that_became_the_stored_one_is_guarded() {
    let mut h = Harness::cross_tab_sessions();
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

    h.refresh_invalid();
    h.expect_load();
    h.expect_nothing();
    assert_eq!(
        h.stored_access().as_deref(),
        Some("AT1"),
        "nothing cleared before the read"
    );
    h.loaded_from_storage();
    h.expect_signed_out();
    assert!(matches!(
        h.expect_complete_err(r),
        AuthError::Api { status: 400, .. }
    ));
    assert!(h.expect_current(get).is_none());
    h.expect_nothing();
    assert_eq!(h.refreshes, ["RT1"], "the dead token is not sent again");
    assert!(h.storage.is_none());
    h.assert_all_ops_completed_once();
}

/// The same when storage holds another chain by the time it is read
/// (another tab signed in again): nothing is cleared, that chain is adopted
/// and both callers get it, as for a rejection of the stored chain.
#[test]
fn cross_tab_terminal_for_an_unknown_token_that_became_the_stored_one_adopts_storage() {
    let mut h = Harness::cross_tab_sessions();
    h.sign_in_ok(session("AT0", "RT0", Some(FAR_FUTURE)));
    let op = h.get_session();
    h.expect_current_access(op, "AT0");
    let clear = h.clear();
    h.expect_signed_out();
    assert!(h.expect_cleared(clear));
    h.expect_nothing();
    assert_eq!(h.verifier_removals, 1);

    let r = h.refresh_with("RT1");
    h.expect_refresh("RT1");
    h.sign_in_ok(session("AT1", "RT1", Some(0)));
    let get = h.get_session();
    h.expect_nothing();

    h.refresh_invalid();
    h.expect_load();
    let newer = session("AT9", "RT9", Some(FAR_FUTURE));
    h.storage_written_elsewhere(Some(&newer));
    h.loaded_from_storage();
    h.expect_sync(Some("AT9"));
    h.expect_adopted_with(AuthChangeEvent::SignedIn, "AT9");
    assert_eq!(access_of(&h.expect_tokens(r)), "AT9");
    h.expect_current_access(get, "AT9");
    h.expect_nothing();
    assert_eq!(h.verifier_removals, 1, "nothing cleared");
    assert!(h.storage.as_deref().unwrap().contains("AT9"));
    assert_eq!(h.refreshes, ["RT1"]);
    assert!(h.m.spent().is_empty(), "a new chain");
    h.assert_all_ops_completed_once();
}

/// A `clear_session()` while the guard read for an unknown-token result is
/// out: the result is discarded when the read comes back, whatever storage
/// holds (auth-js's `_sessionRemovalEpoch`: a removal during the save undoes
/// it). 0.6.0 committed it over the sign-out.
#[test]
fn cross_tab_clear_during_the_guard_read_of_an_unknown_token_result_discards_it() {
    let mut h = Harness::cross_tab_sessions();
    let get = h.get_session();
    h.expect_load();
    h.loaded(Ok(None));
    assert!(h.expect_current(get).is_none());
    let r = h.refresh_with("RT-OLD");
    h.expect_refresh("RT-OLD");
    h.refresh_ok(session("AT2", "RT2", Some(FAR_FUTURE)));
    h.expect_load();
    h.expect_nothing();
    let clear = h.clear();
    h.expect_signed_out();
    assert!(h.expect_cleared(clear));
    h.expect_nothing();

    h.loaded_from_storage();
    assert!(matches!(h.expect_complete_err(r), AuthError::NoSession));
    h.expect_nothing();
    assert!(h.m.tokens().is_none(), "not resurrected");
    assert!(h.storage.is_none());
    assert!(h.m.flight().is_none());
    h.assert_all_ops_completed_once();
}

/// A store that replaces the chain held when the unknown token was sent
/// discards the result at once, without a storage read: nothing is
/// committed, so storage has nothing to veto. The caller gets the stored
/// session.
#[test]
fn cross_tab_store_during_an_unknown_token_refresh_discards_the_result_without_a_read() {
    let mut h = Harness::cross_tab_sessions();
    h.sign_in_ok(session("AT0", "RT0", Some(FAR_FUTURE)));
    let op = h.get_session();
    h.expect_current_access(op, "AT0");
    let r = h.refresh_with("RT-OLD");
    h.expect_refresh("RT-OLD");
    h.sign_in_ok(session("AT9", "RT9", Some(FAR_FUTURE)));
    h.refresh_ok(session("AT2", "RT2", Some(FAR_FUTURE)));
    assert_eq!(access_of(&h.expect_tokens(r)), "AT9");
    h.expect_nothing();
    assert!(!h.load_pending, "no guard read");
    assert_eq!(h.stored_access().as_deref(), Some("AT9"));
    h.assert_all_ops_completed_once();
}

/// The guard needs a read issued after the result arrived: a read already
/// out (a reload's) serves the reload and is followed by a new one for
/// the guard.
#[test]
fn cross_tab_guard_waits_for_a_read_issued_after_the_result() {
    let mut h = Harness::cross_tab_sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));
    let get = h.get_session();
    h.expect_current_access(get, "AT1");

    let reload = h.reload();
    h.expect_load();
    let refresh = h.refresh_current();
    h.expect_refresh("RT1");
    h.refresh_ok(session("AT2", "RT2", Some(FAR_FUTURE)));
    // One read is out already: no second one, the guard waits.
    h.expect_nothing();
    assert_eq!(
        h.m.flight().and_then(|f| f.verify()).map(|v| v.fresh),
        Some(false)
    );

    h.loaded_from_storage();
    // The reload consumed it (unchanged: silent) and the guard got its own.
    h.expect_current_access(reload, "AT1");
    h.expect_load();
    h.expect_nothing();
    assert_eq!(
        h.m.flight().and_then(|f| f.verify()).map(|v| v.fresh),
        Some(true)
    );

    h.loaded_from_storage();
    h.expect_commit(AuthChangeEvent::TokenRefreshed, "AT2");
    assert_eq!(access_of(&h.expect_tokens(refresh)), "AT2");
    h.expect_nothing();
    h.assert_all_ops_completed_once();
}

/// A storage read error cannot veto the result: it is committed as it was
/// before cross-tab mode.
#[test]
fn cross_tab_storage_read_error_commits_unverified() {
    let mut h = Harness::cross_tab_sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));
    let op = h.refresh_current();
    h.expect_refresh("RT1");
    h.refresh_ok(session("AT2", "RT2", Some(FAR_FUTURE)));
    h.expect_load();
    h.loaded(Err(AuthError::Storage("disk".to_string())));
    h.expect_commit(AuthChangeEvent::TokenRefreshed, "AT2");
    h.expect_tokens(op);
    h.expect_nothing();
    h.assert_all_ops_completed_once();
}

/// Unreadable storage cannot veto a terminal clear either.
#[test]
fn cross_tab_unreadable_storage_lets_a_terminal_clear_through() {
    let mut h = Harness::cross_tab_sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));
    let op = h.refresh_current();
    h.expect_refresh("RT1");
    h.refresh_invalid();
    h.expect_load();
    h.storage = Some("{not json".to_string());
    h.loaded_from_storage();
    h.expect_signed_out();
    h.expect_complete_err(op);
    h.expect_nothing();
    h.assert_all_ops_completed_once();
}

/// The auto-refresh loop whose rejected chain was replaced in storage
/// adopts the stored chain, resets its back-off and keeps ticking.
#[test]
fn cross_tab_auto_refresh_adopts_the_stored_chain_and_keeps_running() {
    let mut h = Harness::cross_tab_sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(0)));
    let auto = h.start_auto(fast_refresh());
    h.expect_unit(auto);
    h.tick();
    h.expect_refresh("RT1");
    let newer = session("AT2", "RT2", Some(FAR_FUTURE));
    h.storage_written_elsewhere(Some(&newer));
    h.refresh_err(already_used());
    h.expect_load();
    h.loaded_from_storage();
    h.expect_sync(Some("AT2"));
    h.expect_adopted_with(AuthChangeEvent::SignedIn, "AT2");
    h.expect_nothing();
    assert!(h.m.is_auto_refresh_running());
    assert!(h.m.poll_timeout().is_some(), "the loop re-armed");
    assert_eq!(h.m.auto().task().map(|t| t.failures), Some(0));
    // The adopted chain is fresh: the next tick does nothing.
    h.tick();
    h.expect_nothing();
    assert!(h.refreshes.len() == 1);
}

/// Waiters queued behind a guarded refresh decide against the committed
/// state once the guard lets it through (single-flight is kept across the
/// storage read).
#[test]
fn cross_tab_waiters_queue_behind_the_guard() {
    let mut h = Harness::cross_tab_sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));
    let r1 = h.refresh_current();
    h.expect_refresh("RT1");
    h.refresh_ok(session("AT2", "RT2", Some(FAR_FUTURE)));
    h.expect_load();
    let r2 = h.refresh_current();
    h.expect_nothing();
    assert_eq!(h.m.queue().len(), 1);
    h.loaded_from_storage();
    h.expect_commit(AuthChangeEvent::TokenRefreshed, "AT2");
    assert_eq!(access_of(&h.expect_tokens(r1)), "AT2");
    assert_eq!(access_of(&h.expect_tokens(r2)), "AT2");
    h.expect_nothing();
    assert_eq!(h.refreshes.len(), 1);
    h.assert_all_ops_completed_once();
}

/// A stale refresh result arriving during the guard's read is dropped,
/// like any result for an attempt nobody waits for.
#[test]
fn cross_tab_stale_result_during_the_guard_is_dropped() {
    let mut h = Harness::cross_tab_sessions();
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));
    let op = h.refresh_current();
    let attempt = h.expect_refresh("RT1");
    h.refresh_ok(session("AT2", "RT2", Some(FAR_FUTURE)));
    h.expect_load();
    h.refresh_done_raw(attempt, Ok(session("AT9", "RT9", Some(FAR_FUTURE))));
    h.expect_nothing();
    h.loaded_from_storage();
    h.expect_commit(AuthChangeEvent::TokenRefreshed, "AT2");
    h.expect_tokens(op);
    h.assert_all_ops_completed_once();
}

/// The first storage load and the guard share one read when the load is
/// out already; the guard commits first, then the load finds the tokens
/// and completes.
#[test]
fn cross_tab_guard_and_first_load_share_a_read() {
    let mut h = Harness::cross_tab_sessions();
    // Tokens before the first load (no read yet), an auto refresh in flight
    // and a read-needing command queued behind the load.
    h.sign_in_ok(session("AT1", "RT1", Some(0)));
    let auto = h.start_auto(fast_refresh());
    h.expect_unit(auto);
    h.tick();
    h.expect_refresh("RT1");
    h.refresh_ok(session("AT2", "RT2", Some(FAR_FUTURE)));
    h.expect_load();
    assert_eq!(
        h.m.flight().and_then(|f| f.verify()).map(|v| v.fresh),
        Some(true)
    );
    // The read the guard asked for has not come back; init is NotLoaded
    // with tokens, so the command needs no load of its own, but its
    // expired session queues it behind the guarded flight.
    let get = h.get_session();
    h.expect_nothing();
    assert!(h.m.is_initialized());
    h.loaded_from_storage();
    h.expect_commit(AuthChangeEvent::TokenRefreshed, "AT2");
    h.expect_current_access(get, "AT2");
    h.expect_nothing();
    h.assert_all_ops_completed_once();
}

/// Without cross-tab mode nothing changes: a refresh result commits at
/// once, a terminal rejection clears at once (the 0.5.x behaviour, and the
/// native default).
#[test]
fn without_cross_tab_mode_commits_and_clears_are_immediate() {
    let mut h = Harness::sessions();
    assert!(!h.m.is_cross_tab());
    h.sign_in_ok(session("AT1", "RT1", Some(FAR_FUTURE)));
    let op = h.refresh_current();
    h.expect_refresh("RT1");
    h.refresh_committed(session("AT2", "RT2", Some(FAR_FUTURE)));
    h.expect_tokens(op);
    h.expect_nothing();
    assert!(!h.load_pending);

    let op = h.refresh_current();
    h.expect_refresh("RT2");
    h.refresh_invalid();
    h.expect_signed_out();
    h.expect_complete_err(op);
    h.expect_nothing();
    assert!(!h.load_pending);
}
