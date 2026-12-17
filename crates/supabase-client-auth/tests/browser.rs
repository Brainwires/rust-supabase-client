//! The cross-tab browser path in a real (headless) browser:
//! `LocalStorageStore` on `window.localStorage`, two `AuthClient`s of one
//! page sharing a storage key (so one `BroadcastChannel` name), the commit
//! guard against a storage write another tab made without a broadcast,
//! `visibilitychange`, and teardown.
//!
//! wasm32 only, and browser only (`run_in_browser`); a native
//! `cargo test` builds an empty binary. Run it with `make wasm-test-browser`
//! (chromedriver, or geckodriver, plus the `wasm-bindgen-test-runner` of the
//! wasm-bindgen version in Cargo.lock).
//!
//! No server: the clients point at an unreachable URL and `globalThis.fetch`
//! (what reqwest calls on wasm32) is replaced by a mock that records every
//! request and answers with a canned response. Tests that must not send a
//! request assert that the mock saw none. Every test uses its own storage
//! key, so tests never see each other's channel or stored session.

#![cfg(target_arch = "wasm32")]

use std::future::Future;
use std::time::Duration;

use base64::Engine;
use futures_util::future::{select, Either};
use serde_json::{json, Value};
use supabase_client_auth::*;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;
use wasm_bindgen_test::*;

wasm_bindgen_test_configure!(run_in_browser);

#[wasm_bindgen(inline_js = r#"
const calls = [];
let original = null;

// Replace `fetch`: record the request, answer `status` / `body` (JSON).
// `Response.url` is "" for a constructed response, and reqwest parses it
// (`Url::parse(..).expect_throw`), so it is set to the request's URL.
export function mock_fetch(status, body) {
  if (original === null) original = globalThis.fetch;
  calls.length = 0;
  globalThis.fetch = async (input, init) => {
    const req = new Request(input, init);
    calls.push({ method: req.method, url: req.url, body: await req.clone().text() });
    const resp = new Response(body, {
      status,
      headers: { "content-type": "application/json" },
    });
    Object.defineProperty(resp, "url", { value: req.url });
    return resp;
  };
}

export function fetch_calls() {
  return JSON.stringify(calls);
}

export function restore_fetch() {
  if (original !== null) {
    globalThis.fetch = original;
    original = null;
  }
}

export function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

// Pin `document.visibilityState` (null: back to the browser's own value)
// and, if `dispatch`, fire `visibilitychange` as the browser would.
export function set_visibility(state, dispatch) {
  if (state == null) {
    delete document.visibilityState;
  } else {
    Object.defineProperty(document, "visibilityState", {
      configurable: true,
      get: () => state,
    });
  }
  if (dispatch) document.dispatchEvent(new Event("visibilitychange"));
}

export function visibility_state() {
  return document.visibilityState;
}

// Uncaught errors of the page (an event handler that throws, e.g. a freed
// closure called by the browser, is reported here, not to the test).
const errors = [];
let watching = false;
export function watch_errors() {
  if (!watching) {
    watching = true;
    window.addEventListener("error", (e) => errors.push(String(e.message)));
    window.addEventListener("unhandledrejection", (e) => errors.push(String(e.reason)));
  }
  errors.length = 0;
}

export function page_errors() {
  return JSON.stringify(errors);
}

export function raw_get(key) {
  return localStorage.getItem(key);
}

export function raw_set(key, value) {
  localStorage.setItem(key, value);
}

export function raw_remove(key) {
  localStorage.removeItem(key);
}

// A plain BroadcastChannel listener on `name` (what another tab running
// supabase-js would see): collects the messages posted to it.
const listeners = new Map();
export function listen_channel(name) {
  const seen = [];
  const channel = new BroadcastChannel(name);
  channel.onmessage = (e) => seen.push(e.data);
  listeners.set(name, { channel, seen });
}

export function channel_messages(name) {
  const l = listeners.get(name);
  return JSON.stringify(l ? l.seen : []);
}

export function close_channel(name) {
  const l = listeners.get(name);
  if (l) {
    l.channel.close();
    listeners.delete(name);
  }
}
"#)]
extern "C" {
    fn mock_fetch(status: u16, body: &str);
    fn fetch_calls() -> String;
    fn restore_fetch();
    fn sleep(ms: u32) -> js_sys::Promise;
    fn set_visibility(state: Option<String>, dispatch: bool);
    fn visibility_state() -> String;
    fn watch_errors();
    fn page_errors() -> String;
    fn raw_get(key: &str) -> Option<String>;
    fn raw_set(key: &str, value: &str);
    fn raw_remove(key: &str);
    fn listen_channel(name: &str);
    fn channel_messages(name: &str) -> String;
    fn close_channel(name: &str);
}

// ─── Helpers ─────────────────────────────────────────────────

const URL: &str = "http://127.0.0.1:9";
const ANON: &str = "anon-key";
/// How long to wait for an event that should arrive (generous: CI).
const EVENT_TIMEOUT: Duration = Duration::from_secs(5);
/// How long to wait to be sure an event does *not* arrive.
const QUIET: Duration = Duration::from_millis(300);

async fn wait(duration: Duration) {
    let _ = JsFuture::from(sleep(duration.as_millis() as u32)).await;
}

/// `future`'s output, or `None` after `limit`.
async fn within<F: Future>(limit: Duration, future: F) -> Option<F::Output> {
    let future = Box::pin(future);
    let timer = Box::pin(wait(limit));
    match select(future, timer).await {
        Either::Left((out, _)) => Some(out),
        Either::Right(_) => None,
    }
}

/// The next event, or a failure after `EVENT_TIMEOUT`.
async fn next_event(sub: &mut AuthSubscription, what: &str) -> AuthStateChange {
    within(EVENT_TIMEOUT, sub.next())
        .await
        .unwrap_or_else(|| panic!("timed out waiting for {what}"))
        .unwrap_or_else(|| panic!("subscription closed while waiting for {what}"))
}

/// Every event that arrives until the subscription is quiet for `QUIET`.
async fn drain(sub: &mut AuthSubscription) -> Vec<AuthStateChange> {
    let mut events = Vec::new();
    while let Some(Some(change)) = within(QUIET, sub.next()).await {
        events.push(change);
    }
    events
}

/// Poll `cond` every 10 ms until it holds, or fail after `EVENT_TIMEOUT`.
async fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    let mut waited = Duration::ZERO;
    while !cond() {
        assert!(waited < EVENT_TIMEOUT, "timed out waiting until {what}");
        wait(Duration::from_millis(10)).await;
        waited += Duration::from_millis(10);
    }
}

fn now_secs() -> i64 {
    (js_sys::Date::now() / 1000.0) as i64
}

/// A unique storage key per test (and per run, should a profile be reused).
fn unique_key(test: &str) -> String {
    format!(
        "sb-browser-test-{test}-{}",
        (js_sys::Math::random() * 1e12) as u64
    )
}

/// An unsigned JWT-shaped access token for `sub` expiring at `exp`.
fn access_token(sub: &str, exp: i64) -> String {
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    format!(
        "{}.{}.sig",
        b64.encode(r#"{"alg":"HS256","typ":"JWT"}"#),
        b64.encode(json!({ "sub": sub, "exp": exp, "role": "authenticated" }).to_string())
    )
}

/// A session JSON (GoTrue's shape) valid for an hour, with `refresh`.
fn session_json(refresh: &str) -> Value {
    let exp = now_secs() + 3600;
    json!({
        "access_token": access_token("user-1", exp),
        "refresh_token": refresh,
        "expires_in": 3600,
        "expires_at": exp,
        "token_type": "bearer",
        "user": { "id": "user-1", "aud": "authenticated", "email": "u@example.com" }
    })
}

fn session(refresh: &str) -> Session {
    serde_json::from_value(session_json(refresh)).expect("session json")
}

/// A client on `window.localStorage` under `key` (cross-tab mode follows
/// the store: on).
fn client(key: &str) -> AuthClient {
    let store = LocalStorageStore::new().expect("localStorage in a browser");
    let client = AuthClient::with_options(
        URL,
        ANON,
        AuthClientOptions::new().storage(store).storage_key(key),
    )
    .expect("client");
    assert!(client.cross_tab(), "LocalStorageStore turns cross-tab on");
    client
}

/// A subscription whose `InitialSession` has been consumed (so the client
/// has loaded storage and later events are the ones under test).
async fn subscribed(client: &AuthClient) -> AuthSubscription {
    let mut sub = client.on_auth_state_change();
    let first = next_event(&mut sub, "InitialSession").await;
    assert_eq!(first.event, AuthChangeEvent::InitialSession);
    sub
}

/// The requests the fetch mock saw.
fn requests() -> Vec<Value> {
    serde_json::from_str(&fetch_calls()).expect("calls json")
}

/// Any request is a failure: answer 500 and let the test assert none came.
fn forbid_requests() {
    mock_fetch(
        500,
        r#"{"code":500,"msg":"unexpected request in a browser test"}"#,
    );
}

fn stored_refresh_token(key: &str) -> Option<String> {
    raw_get(key).map(|raw| {
        let v: Value = serde_json::from_str(&raw).expect("stored session json");
        v["refresh_token"]
            .as_str()
            .expect("refresh_token")
            .to_string()
    })
}

fn assert_no_page_errors() {
    let errors: Vec<String> = serde_json::from_str(&page_errors()).expect("errors json");
    assert!(errors.is_empty(), "uncaught page errors: {errors:?}");
}

// ─── a) LocalStorageStore ────────────────────────────────────

#[wasm_bindgen_test]
async fn local_storage_store_round_trips_and_isolates_keys() {
    assert!(LocalStorageStore::is_available());
    let store = LocalStorageStore::new().unwrap();
    assert!(store.is_shared());
    let a = unique_key("store-a");
    let b = unique_key("store-b");

    assert_eq!(store.get_item(&a).await.unwrap(), None);
    store.set_item(&a, "value-a").await.unwrap();
    store.set_item(&b, "value-b").await.unwrap();
    assert_eq!(
        store.get_item(&a).await.unwrap().as_deref(),
        Some("value-a")
    );
    assert_eq!(
        store.get_item(&b).await.unwrap().as_deref(),
        Some("value-b")
    );
    // It is the page's real localStorage, both ways.
    assert_eq!(raw_get(&a).as_deref(), Some("value-a"));
    raw_set(&a, "from-js");
    assert_eq!(
        store.get_item(&a).await.unwrap().as_deref(),
        Some("from-js")
    );

    // Replace, then remove one key: the other is untouched.
    store.set_item(&a, "value-a2").await.unwrap();
    assert_eq!(
        store.get_item(&a).await.unwrap().as_deref(),
        Some("value-a2")
    );
    store.remove_item(&a).await.unwrap();
    assert_eq!(store.get_item(&a).await.unwrap(), None);
    assert_eq!(raw_get(&a), None);
    assert_eq!(
        store.get_item(&b).await.unwrap().as_deref(),
        Some("value-b")
    );
    // Removing a missing key is not an error.
    store.remove_item(&a).await.unwrap();

    // A second store instance sees the same data (same origin).
    let other = LocalStorageStore::new().unwrap();
    assert_eq!(
        other.get_item(&b).await.unwrap().as_deref(),
        Some("value-b")
    );
    other.remove_item(&b).await.unwrap();
    assert_eq!(store.get_item(&b).await.unwrap(), None);
}

// ─── b) Two clients, one storage key ─────────────────────────

#[wasm_bindgen_test]
async fn sign_in_and_local_sign_out_reach_the_other_client() {
    watch_errors();
    forbid_requests();
    let key = unique_key("sync");
    listen_channel(&key);
    let a = client(&key);
    let b = client(&key);
    let mut sub_a = subscribed(&a).await;
    let mut sub_b = subscribed(&b).await;
    assert!(b.get_session().await.unwrap().is_none());

    // A signs in: B is told over the channel and holds the session.
    a.set_session_unchecked(session("r-sync-1")).await;
    let change = next_event(&mut sub_b, "SignedIn on B").await;
    assert_eq!(change.event, AuthChangeEvent::SignedIn);
    assert_eq!(
        change.session.as_ref().map(|s| s.refresh_token.as_str()),
        Some("r-sync-1")
    );
    let got = b.get_session().await.unwrap().expect("B has the session");
    assert_eq!(got.refresh_token, "r-sync-1");
    assert_eq!(got.user.id, "user-1");
    assert_eq!(stored_refresh_token(&key).as_deref(), Some("r-sync-1"));
    // A's own subscriber saw its SignedIn once (no echo from B).
    let a_events = drain(&mut sub_a).await;
    assert_eq!(
        a_events.iter().map(|c| c.event.clone()).collect::<Vec<_>>(),
        vec![AuthChangeEvent::SignedIn]
    );

    // The message is auth-js's shape: `{ event: "SIGNED_IN", session }`,
    // posted once (B did not re-post what it received).
    let seen: Vec<Value> = serde_json::from_str(&channel_messages(&key)).unwrap();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0]["event"], "SIGNED_IN");
    assert_eq!(seen[0]["session"]["refresh_token"], "r-sync-1");

    // A signs out locally: B is told and holds nothing.
    a.clear_session().await;
    let change = next_event(&mut sub_b, "SignedOut on B").await;
    assert_eq!(change.event, AuthChangeEvent::SignedOut);
    assert!(change.session.is_none());
    assert!(b.get_session().await.unwrap().is_none());
    assert_eq!(raw_get(&key), None);
    let seen: Vec<Value> = serde_json::from_str(&channel_messages(&key)).unwrap();
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert_eq!(seen[1]["event"], "SIGNED_OUT");
    assert!(seen[1]["session"].is_null());

    // No event beyond those, and not one request.
    assert!(drain(&mut sub_b).await.is_empty());
    assert_eq!(requests(), Vec::<Value>::new());
    assert_no_page_errors();
    close_channel(&key);
    restore_fetch();
}

/// A message from a supabase-js tab (a plain object on the channel) is
/// adopted like one from this crate.
#[wasm_bindgen_test]
async fn a_supabase_js_shaped_message_is_adopted() {
    watch_errors();
    forbid_requests();
    let key = unique_key("js-message");
    let b = client(&key);
    let mut sub_b = subscribed(&b).await;

    let channel = web_sys::BroadcastChannel::new(&key).unwrap();
    let message = json!({ "event": "SIGNED_IN", "session": session_json("r-js-1") });
    let value = js_sys::JSON::parse(&message.to_string()).unwrap();
    channel.post_message(&value).unwrap();
    // Not an auth event: ignored.
    channel
        .post_message(&js_sys::JSON::parse(r#"{"event":"NOPE"}"#).unwrap())
        .unwrap();
    channel.post_message(&JsValue::from_str("junk")).unwrap();

    let change = next_event(&mut sub_b, "SignedIn from the JS tab").await;
    assert_eq!(change.event, AuthChangeEvent::SignedIn);
    assert_eq!(
        b.get_session().await.unwrap().map(|s| s.refresh_token),
        Some("r-js-1".to_string())
    );
    assert!(drain(&mut sub_b).await.is_empty());
    channel.close();
    assert_eq!(requests(), Vec::<Value>::new());
    assert_no_page_errors();
    restore_fetch();
}

// ─── c) The commit guard ─────────────────────────────────────

/// B holds R1; another tab rotated to R2 and wrote storage without a
/// broadcast reaching B. B's refresh of R1 is rejected as already used:
/// B adopts R2 instead of signing out, and storage keeps R2.
#[wasm_bindgen_test]
async fn rejected_refresh_adopts_the_session_another_tab_stored() {
    watch_errors();
    let key = unique_key("guard-reject");
    let b = client(&key);
    let mut sub_b = subscribed(&b).await;
    b.set_session_unchecked(session("r-guard-1")).await;
    assert_eq!(
        next_event(&mut sub_b, "B's own SignedIn").await.event,
        AuthChangeEvent::SignedIn
    );
    assert_eq!(stored_refresh_token(&key).as_deref(), Some("r-guard-1"));

    // The other tab's rotation: storage only, no broadcast.
    raw_set(&key, &session_json("r-guard-2").to_string());
    mock_fetch(
        400,
        r#"{"code":400,"error_code":"refresh_token_already_used","msg":"Invalid Refresh Token: Already Used"}"#,
    );

    let result = b.refresh_current_session().await;
    let got = result.expect("the guard resolves with the stored session");
    assert_eq!(got.refresh_token, "r-guard-2");

    // Exactly one request, for R1.
    let calls = requests();
    assert_eq!(calls.len(), 1, "{calls:?}");
    assert_eq!(calls[0]["method"], "POST");
    let url = calls[0]["url"].as_str().unwrap();
    assert!(
        url.starts_with(&format!("{URL}/auth/v1/token"))
            && url.contains("grant_type=refresh_token"),
        "{url}"
    );
    let body: Value = serde_json::from_str(calls[0]["body"].as_str().unwrap()).unwrap();
    assert_eq!(body["refresh_token"], "r-guard-1");

    // Storage still holds R2, B holds R2, and nobody was signed out.
    assert_eq!(stored_refresh_token(&key).as_deref(), Some("r-guard-2"));
    assert_eq!(
        b.get_session().await.unwrap().map(|s| s.refresh_token),
        Some("r-guard-2".to_string())
    );
    let events = drain(&mut sub_b).await;
    assert!(
        events.iter().all(|c| c.event != AuthChangeEvent::SignedOut),
        "{events:?}"
    );
    assert!(
        events.iter().any(|c| c.event == AuthChangeEvent::SignedIn
            && c.session.as_ref().map(|s| s.refresh_token.as_str()) == Some("r-guard-2")),
        "{events:?}"
    );
    assert_eq!(requests().len(), 1);
    assert_no_page_errors();
    restore_fetch();
}

/// The same race with a *successful* refresh: B's result (R3) is
/// discarded, B adopts R2, and storage keeps R2.
#[wasm_bindgen_test]
async fn successful_refresh_of_a_stale_chain_is_discarded() {
    watch_errors();
    let key = unique_key("guard-ok");
    let b = client(&key);
    let mut sub_b = subscribed(&b).await;
    b.set_session_unchecked(session("r-ok-1")).await;
    let _ = drain(&mut sub_b).await;

    raw_set(&key, &session_json("r-ok-2").to_string());
    mock_fetch(200, &session_json("r-ok-3").to_string());

    let got = b.refresh_current_session().await.expect("stored session");
    assert_eq!(got.refresh_token, "r-ok-2");
    assert_eq!(requests().len(), 1);
    assert_eq!(stored_refresh_token(&key).as_deref(), Some("r-ok-2"));
    assert_eq!(
        b.get_session().await.unwrap().map(|s| s.refresh_token),
        Some("r-ok-2".to_string())
    );
    let events = drain(&mut sub_b).await;
    assert!(
        events.iter().all(|c| c.event != AuthChangeEvent::SignedOut
            && c.session.as_ref().map(|s| s.refresh_token.as_str()) != Some("r-ok-3")),
        "{events:?}"
    );
    assert_no_page_errors();
    restore_fetch();
}

/// Control: with storage unchanged, the same rejection does sign B out
/// (the guard only spares a session another tab stored).
#[wasm_bindgen_test]
async fn rejected_refresh_of_the_stored_chain_signs_out() {
    watch_errors();
    let key = unique_key("guard-control");
    let b = client(&key);
    let mut sub_b = subscribed(&b).await;
    b.set_session_unchecked(session("r-ctl-1")).await;
    let _ = drain(&mut sub_b).await;

    mock_fetch(
        400,
        r#"{"code":400,"error_code":"refresh_token_already_used","msg":"Invalid Refresh Token: Already Used"}"#,
    );
    assert!(b.refresh_current_session().await.is_err());
    assert_eq!(raw_get(&key), None);
    assert!(b.get_session().await.unwrap().is_none());
    let events = drain(&mut sub_b).await;
    assert!(
        events.iter().any(|c| c.event == AuthChangeEvent::SignedOut),
        "{events:?}"
    );
    assert_no_page_errors();
    restore_fetch();
}

// ─── d) visibilitychange ─────────────────────────────────────

/// Hidden pauses auto-refresh; visible resumes it and re-reads storage,
/// adopting what another tab wrote meanwhile (without a broadcast).
#[wasm_bindgen_test]
async fn visibilitychange_pauses_and_resumes_and_reloads_storage() {
    watch_errors();
    forbid_requests();
    set_visibility(Some("visible".into()), false);
    let key = unique_key("visibility");
    let b = client(&key);
    let mut sub_b = subscribed(&b).await;
    b.set_session_unchecked(session("r-vis-1")).await;
    let _ = drain(&mut sub_b).await;

    b.start_auto_refresh();
    wait_until("auto-refresh runs", || b.is_auto_refresh_running()).await;

    // The browser can be made to report `hidden`: the pinned getter is what
    // the listener reads.
    set_visibility(Some("hidden".into()), true);
    assert_eq!(visibility_state(), "hidden");
    wait_until("auto-refresh pauses", || !b.is_auto_refresh_running()).await;

    // Another tab rotates while this one is hidden.
    raw_set(&key, &session_json("r-vis-2").to_string());
    // Hidden: nothing re-reads storage.
    assert!(drain(&mut sub_b).await.is_empty());

    set_visibility(Some("visible".into()), true);
    let change = next_event(&mut sub_b, "SignedIn after becoming visible").await;
    assert_eq!(change.event, AuthChangeEvent::SignedIn);
    assert_eq!(
        change.session.as_ref().map(|s| s.refresh_token.as_str()),
        Some("r-vis-2")
    );
    wait_until("auto-refresh resumes", || b.is_auto_refresh_running()).await;
    assert_eq!(
        b.get_session().await.unwrap().map(|s| s.refresh_token),
        Some("r-vis-2".to_string())
    );

    b.stop_auto_refresh();
    set_visibility(None, false);
    assert_eq!(requests(), Vec::<Value>::new());
    assert_no_page_errors();
    restore_fetch();
}

/// A client built while the document is hidden starts with auto-refresh
/// paused, until the tab becomes visible.
#[wasm_bindgen_test]
async fn a_client_built_hidden_starts_paused() {
    watch_errors();
    forbid_requests();
    set_visibility(Some("hidden".into()), false);
    let key = unique_key("hidden-start");
    let b = client(&key);
    b.set_session_unchecked(session("r-hid-1")).await;
    b.start_auto_refresh();
    wait(QUIET).await;
    assert!(!b.is_auto_refresh_running());

    set_visibility(Some("visible".into()), true);
    wait_until("auto-refresh starts", || b.is_auto_refresh_running()).await;

    b.stop_auto_refresh();
    set_visibility(None, false);
    raw_remove(&key);
    assert_eq!(requests(), Vec::<Value>::new());
    assert_no_page_errors();
    restore_fetch();
}

// ─── e) Teardown ─────────────────────────────────────────────

/// Dropping a client closes its channel and removes its listener: the
/// other client's posts (and a visibilitychange) reach nothing of it and
/// raise no error from a freed closure.
#[wasm_bindgen_test]
async fn a_dropped_client_receives_nothing_and_nothing_throws() {
    watch_errors();
    forbid_requests();
    let key = unique_key("teardown");
    let a = client(&key);
    let b = client(&key);
    let c = client(&key);
    let mut sub_b = subscribed(&b).await;
    let mut sub_c = subscribed(&c).await;

    // Wired up: both receive A's sign-in.
    a.set_session_unchecked(session("r-drop-1")).await;
    assert_eq!(
        next_event(&mut sub_b, "SignedIn on B").await.event,
        AuthChangeEvent::SignedIn
    );
    assert_eq!(
        next_event(&mut sub_c, "SignedIn on C").await.event,
        AuthChangeEvent::SignedIn
    );

    // Drop B (its only handle).
    drop(b);
    // Its subscription ends: the client's sender is gone.
    assert!(
        within(EVENT_TIMEOUT, sub_b.next())
            .await
            .expect("no hang")
            .is_none(),
        "B's subscription ends when B is dropped"
    );

    // A keeps posting; C still receives, B's closures are never called.
    a.set_session_unchecked(session("r-drop-2")).await;
    let change = next_event(&mut sub_c, "second SignedIn on C").await;
    assert_eq!(
        change.session.map(|s| s.refresh_token),
        Some("r-drop-2".to_string())
    );
    a.clear_session().await;
    assert_eq!(
        next_event(&mut sub_c, "SignedOut on C").await.event,
        AuthChangeEvent::SignedOut
    );
    // The document listener is gone too.
    set_visibility(Some("hidden".into()), true);
    set_visibility(Some("visible".into()), true);
    set_visibility(None, false);
    wait(QUIET).await;

    assert_no_page_errors();
    assert_eq!(requests(), Vec::<Value>::new());

    // Dropping the rest is just as quiet.
    drop(a);
    drop(c);
    wait(QUIET).await;
    assert_no_page_errors();
    restore_fetch();
}

// ─── f) BrowserPasskeyAuthenticator (WebAuthn) ───────────────

#[wasm_bindgen(inline_js = r#"
let origCredsDesc = null;
let hadOwnCreds = false;

export function mock_webauthn_credentials(createResultJson, getResultJson, rejectGet) {
  hadOwnCreds = Object.prototype.hasOwnProperty.call(navigator, "credentials");
  origCredsDesc = Object.getOwnPropertyDescriptor(navigator, "credentials");
  Object.defineProperty(navigator, "credentials", {
    configurable: true,
    value: {
      create: async (opts) => {
        if (!opts || !opts.publicKey) throw new Error("missing publicKey");
        return JSON.parse(createResultJson);
      },
      get: async (opts) => {
        if (!opts || !opts.publicKey) throw new Error("missing publicKey");
        if (rejectGet) throw new Error("user cancelled");
        return JSON.parse(getResultJson);
      },
    },
  });
}

export function restore_webauthn_credentials() {
  if (hadOwnCreds && origCredsDesc) {
    Object.defineProperty(navigator, "credentials", origCredsDesc);
  } else {
    delete navigator.credentials;
  }
}
"#)]
extern "C" {
    fn mock_webauthn_credentials(create_json: &str, get_json: &str, reject_get: bool);
    fn restore_webauthn_credentials();
}

#[wasm_bindgen_test]
async fn browser_passkey_authenticator_create_get_and_rejection() {
    watch_errors();
    mock_webauthn_credentials(
        r#"{"id":"cred-1","type":"public-key","response":{"attestationObject":"att"}}"#,
        r#"{"id":"cred-1","type":"public-key","response":{"signature":"sig"}}"#,
        false,
    );

    let authn = BrowserPasskeyAuthenticator;
    let created = authn
        .create_credential(&json!({"challenge": "abc"}))
        .await
        .expect("create_credential should succeed");
    assert_eq!(created["id"], "cred-1");
    assert_eq!(created["response"]["attestationObject"], "att");

    let assertion = authn
        .get_assertion(&json!({"challenge": "xyz"}))
        .await
        .expect("get_assertion should succeed");
    assert_eq!(assertion["id"], "cred-1");
    assert_eq!(assertion["response"]["signature"], "sig");

    // Rejection maps cleanly to AuthError::InvalidConfig without uncaught page errors.
    mock_webauthn_credentials(r#"{}"#, r#"{}"#, true);
    let err = authn
        .get_assertion(&json!({"challenge": "xyz"}))
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("rejected"),
        "expected WebAuthn rejection message, got: {err}"
    );

    restore_webauthn_credentials();
    assert_no_page_errors();
}
