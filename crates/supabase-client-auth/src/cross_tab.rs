//! The browser side of cross-tab mode (wasm32 only; see
//! `token_machine/sync.rs` for the machine's half and
//! `AuthClientOptions::cross_tab` for the user's view).
//!
//! Like `supabase-js` (`GoTrueClient` constructor, auth-js 2.107+), the
//! client opens a `BroadcastChannel` named after the storage key and posts
//! `{ event, session }` for every session event it emits itself (never
//! `INITIAL_SESSION`, never an event it received from another tab). A
//! received message becomes `TokenMachine::external_change`: the session is
//! adopted and the subscribers are told, without posting it again. The
//! message shape is auth-js's, so a `supabase-js` tab and a tab on this
//! crate with the same storage key keep each other in sync.
//!
//! A `visibilitychange` listener on the document feeds
//! `TokenMachine::visibility`: hidden pauses auto-refresh, visible resumes
//! it and re-reads storage (auth-js `_onVisibilityChanged`).
//!
//! Teardown (`Drop`, run when the client's inner value is dropped): the
//! message handler is detached and the channel closed, the listener is
//! removed, and only then are the closures freed, so the browser can never
//! call a freed closure (the same order as the realtime wasm transport).
//! The closures hold the client weakly: a message arriving after the
//! client is gone is dropped.

use std::sync::{Arc, Weak};

use serde::{Deserialize, Serialize};
use tracing::{debug, warn};
use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;

use crate::client::AuthClientInner;
use crate::token_driver;
use crate::token_machine::TokenSet;
use crate::types::{AuthChangeEvent, AuthStateChange, Session};

/// What auth-js posts on the channel: `{ event: "SIGNED_IN", session }`.
#[derive(Serialize, Deserialize)]
struct Message {
    event: String,
    session: Option<Session>,
}

/// `AuthChangeEvent` from its auth-js name (`Display` is the inverse).
fn parse_event(name: &str) -> Option<AuthChangeEvent> {
    Some(match name {
        "INITIAL_SESSION" => AuthChangeEvent::InitialSession,
        "SIGNED_IN" => AuthChangeEvent::SignedIn,
        "SIGNED_OUT" => AuthChangeEvent::SignedOut,
        "TOKEN_REFRESHED" => AuthChangeEvent::TokenRefreshed,
        "USER_UPDATED" => AuthChangeEvent::UserUpdated,
        "PASSWORD_RECOVERY" => AuthChangeEvent::PasswordRecovery,
        "MFA_CHALLENGE_VERIFIED" => AuthChangeEvent::MfaChallengeVerified,
        _ => return None,
    })
}

/// Whether the document is hidden right now (`document.visibilityState`),
/// sampled when a client is built so a tab created in the background starts
/// with auto-refresh paused (auth-js samples it in `initialize()`). `false`
/// without a document (Node.js, a worker): no visibility events will ever
/// arrive there, so nothing may start paused.
pub(crate) fn document_hidden() -> bool {
    web_sys::window()
        .and_then(|w| w.document())
        .is_some_and(|d| d.visibility_state() == web_sys::VisibilityState::Hidden)
}

/// The channel and listener of one client.
pub(crate) struct CrossTab {
    channel: Option<web_sys::BroadcastChannel>,
    on_message: Option<Closure<dyn FnMut(web_sys::MessageEvent)>>,
    document: Option<web_sys::Document>,
    on_visibility: Option<Closure<dyn FnMut()>>,
}

impl CrossTab {
    /// Open the channel `storage_key` and listen for `visibilitychange`.
    /// Returns `None` when neither is available (no `BroadcastChannel`
    /// constructor, no document), after a warning; either half works
    /// without the other.
    pub(crate) fn setup(client: Weak<AuthClientInner>, storage_key: &str) -> Option<Self> {
        let channel = match web_sys::BroadcastChannel::new(storage_key) {
            Ok(channel) => Some(channel),
            Err(err) => {
                warn!(
                    error = ?err,
                    "BroadcastChannel is not available; the auth session is not synced with other tabs"
                );
                None
            }
        };
        let on_message = channel.as_ref().map(|channel| {
            let client = client.clone();
            let closure = Closure::<dyn FnMut(_)>::new(move |event: web_sys::MessageEvent| {
                on_message(&client, &event);
            });
            channel.set_onmessage(Some(closure.as_ref().unchecked_ref()));
            closure
        });

        let document = web_sys::window().and_then(|w| w.document());
        let on_visibility = document.as_ref().and_then(|document| {
            let client = client.clone();
            let doc = document.clone();
            let closure = Closure::<dyn FnMut()>::new(move || {
                let visible = doc.visibility_state() == web_sys::VisibilityState::Visible;
                if let Some(inner) = client.upgrade() {
                    token_driver::input(&inner, |m, now| m.visibility(now, visible));
                }
            });
            match document.add_event_listener_with_callback(
                "visibilitychange",
                closure.as_ref().unchecked_ref(),
            ) {
                Ok(()) => Some(closure),
                Err(err) => {
                    warn!(error = ?err, "could not listen for visibilitychange");
                    None
                }
            }
        });

        if channel.is_none() && on_visibility.is_none() {
            return None;
        }
        Some(Self {
            channel,
            on_message,
            document: on_visibility.as_ref().and(document),
            on_visibility,
        })
    }

    /// Post a session event this client emitted to the other tabs.
    /// `INITIAL_SESSION` is never posted (auth-js posts it to nobody; the
    /// machine never emits it either).
    pub(crate) fn post(&self, change: &AuthStateChange) {
        let Some(channel) = &self.channel else {
            return;
        };
        if change.event == AuthChangeEvent::InitialSession {
            return;
        }
        let message = Message {
            event: change.event.to_string(),
            session: change.session.clone(),
        };
        let json = match serde_json::to_string(&message) {
            Ok(json) => json,
            Err(err) => {
                warn!(error = %err, "could not serialize the auth event for the other tabs");
                return;
            }
        };
        // A plain object, as auth-js posts (structured clone on the way).
        let value = match js_sys::JSON::parse(&json) {
            Ok(value) => value,
            Err(err) => {
                warn!(error = ?err, "could not build the auth event message");
                return;
            }
        };
        if let Err(err) = channel.post_message(&value) {
            // Closed (teardown raced an emit), or the browser refused.
            debug!(error = ?err, "could not post the auth event to the other tabs");
        }
    }

    /// Detach the handlers before the closures go.
    fn teardown(&mut self) {
        if let Some(channel) = self.channel.take() {
            channel.set_onmessage(None);
            channel.close();
        }
        if let (Some(document), Some(closure)) = (self.document.take(), self.on_visibility.as_ref())
        {
            let _ = document.remove_event_listener_with_callback(
                "visibilitychange",
                closure.as_ref().unchecked_ref(),
            );
        }
        self.on_message = None;
        self.on_visibility = None;
    }
}

impl Drop for CrossTab {
    fn drop(&mut self) {
        self.teardown();
    }
}

/// A message from another tab: adopt it.
fn on_message(client: &Weak<AuthClientInner>, event: &web_sys::MessageEvent) {
    let Some(inner) = client.upgrade() else {
        return;
    };
    let json = match js_sys::JSON::stringify(&event.data()) {
        Ok(json) => {
            // `JSON.stringify(undefined)` succeeds and returns JS `undefined`,
            // which would panic `String::from(JsString)`.
            match JsValue::from(json).as_string() {
                Some(s) => s,
                None => {
                    debug!("ignoring a non-stringifiable message from another tab");
                    return;
                }
            }
        }
        Err(err) => {
            debug!(error = ?err, "ignoring an unreadable message from another tab");
            return;
        }
    };
    let message: Message = match serde_json::from_str(&json) {
        Ok(message) => message,
        Err(err) => {
            debug!(error = %err, "ignoring a message from another tab that is not an auth event");
            return;
        }
    };
    let Some(change) = parse_event(&message.event) else {
        debug!(event = %message.event, "ignoring an unknown auth event from another tab");
        return;
    };
    if matches!(change, AuthChangeEvent::InitialSession) {
        debug!("ignoring INITIAL_SESSION broadcast from another tab");
        return;
    }
    if !matches!(change, AuthChangeEvent::SignedOut) && message.session.is_none() {
        debug!(event = %message.event, "ignoring non-signout cross-tab event without a session");
        return;
    }
    let session = message.session.map(TokenSet::from_session);
    feed_external(&inner, change, session);
}

/// Feed an external change to the client's machine.
fn feed_external(inner: &Arc<AuthClientInner>, event: AuthChangeEvent, session: Option<TokenSet>) {
    token_driver::input(inner, |m, now| m.external_change(now, event, session));
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasm_bindgen_test::wasm_bindgen_test;

    /// Every event name round-trips through `Display` / `parse_event`.
    #[wasm_bindgen_test]
    fn event_names_round_trip() {
        for event in [
            AuthChangeEvent::InitialSession,
            AuthChangeEvent::SignedIn,
            AuthChangeEvent::SignedOut,
            AuthChangeEvent::TokenRefreshed,
            AuthChangeEvent::UserUpdated,
            AuthChangeEvent::PasswordRecovery,
            AuthChangeEvent::MfaChallengeVerified,
        ] {
            assert_eq!(parse_event(&event.to_string()), Some(event));
        }
        assert_eq!(parse_event("NOPE"), None);
    }

    /// Without a document nothing is hidden (nothing could un-pause it).
    #[wasm_bindgen_test]
    fn no_document_means_not_hidden() {
        if web_sys::window().is_some() {
            return; // a browser runner: the state depends on the window
        }
        assert!(!document_hidden());
    }

    /// Node has no `window`: `LocalStorageStore::new` fails cleanly and
    /// says why.
    #[wasm_bindgen_test]
    fn local_storage_store_is_unavailable_without_a_window() {
        if web_sys::window().is_some() {
            return; // a browser runner: nothing to check here
        }
        let err = crate::store::LocalStorageStore::new()
            .err()
            .expect("no window");
        assert!(
            matches!(&err, crate::AuthError::Storage(m) if m.contains("no window")),
            "{err}"
        );
        assert!(!crate::store::LocalStorageStore::is_available());
    }
}
