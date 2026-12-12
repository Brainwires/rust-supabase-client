//! The auth driver's sleep on wasm32: `setTimeout`, cancelled on drop, and
//! **unref'd** where the runtime allows it, so the auto-refresh timer never
//! keeps a Node.js or Deno process alive on its own. auth-js does the same
//! for its ticker (`_startAutoRefresh`: `ticker.unref()` when the handle is
//! a Node `Timeout` object, else `Deno.unrefTimer(ticker)`); supabase-js
//! users running tests in Node would otherwise see processes that never
//! exit. Browsers return a plain number from `setTimeout` and have neither
//! API: nothing changes there.
//!
//! Only the auth driver uses this. The realtime client keeps
//! `platform::sleep` (`gloo-timers`): its heartbeat *should* keep a process
//! alive while a socket is open.

use std::time::Duration;

use js_sys::{Function, Reflect};
use tokio::sync::oneshot;
use wasm_bindgen::prelude::*;

/// Sleep for `duration` (at most `i32::MAX` ms, the `setTimeout` limit;
/// the driver never asks for more than an hour). Dropping the future
/// clears the timer.
pub(crate) async fn sleep(duration: Duration) {
    let millis = i32::try_from(duration.as_millis()).unwrap_or(i32::MAX);
    let (tx, rx) = oneshot::channel::<()>();
    let global: JsValue = js_sys::global().into();
    let Some(set_timeout) = function_of(&global, "setTimeout") else {
        // No timers at all (not a JS host we know): never wake, like
        // `pending()`; the driver only ever races this against its wake
        // channel and the I/O in flight.
        let _ = tx;
        let _ = rx.await;
        return;
    };
    let callback = Closure::once(move || {
        let _ = tx.send(());
    });
    let handle = match set_timeout.call2(&global, callback.as_ref(), &JsValue::from(millis)) {
        Ok(handle) => handle,
        Err(_) => {
            let _ = rx.await;
            return;
        }
    };
    unref(&global, &handle);
    let _guard = Timer {
        global,
        handle,
        _callback: callback,
    };
    let _ = rx.await;
}

/// `global[name]`, if it is a function.
fn function_of(global: &JsValue, name: &str) -> Option<Function> {
    Reflect::get(global, &JsValue::from_str(name))
        .ok()
        .filter(|v| v.is_function())
        .map(Function::from)
}

/// Node: the handle is a `Timeout` object with `unref()`. Deno: a number,
/// and `Deno.unrefTimer(id)` exists. Browsers: a number and no `Deno`.
fn unref(global: &JsValue, handle: &JsValue) {
    if handle.is_object() {
        if let Some(unref) = function_of(handle, "unref") {
            let _ = unref.call0(handle);
            return;
        }
    }
    if let Ok(deno) = Reflect::get(global, &JsValue::from_str("Deno")) {
        if deno.is_object() {
            if let Some(unref_timer) = function_of(&deno, "unrefTimer") {
                let _ = unref_timer.call1(&deno, handle);
            }
        }
    }
}

/// The armed timer: cleared on drop, so a cancelled sleep (a wake, the
/// client dropped) leaves nothing behind.
struct Timer {
    global: JsValue,
    handle: JsValue,
    _callback: Closure<dyn FnMut()>,
}

impl Drop for Timer {
    fn drop(&mut self) {
        if let Some(clear_timeout) = function_of(&self.global, "clearTimeout") {
            let _ = clear_timeout.call1(&self.global, &self.handle);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasm_bindgen_test::wasm_bindgen_test;

    /// The sleep wakes, and (in Node) its handle was unref'd without
    /// breaking the timer.
    #[wasm_bindgen_test]
    async fn sleep_wakes_after_the_duration() {
        let start = js_sys::Date::now();
        sleep(Duration::from_millis(20)).await;
        let elapsed = js_sys::Date::now() - start;
        assert!(elapsed >= 15.0, "woke after {elapsed} ms");
    }

    /// In Node, `setTimeout` returns an object with `unref`; this is the
    /// branch the driver relies on there.
    #[wasm_bindgen_test]
    fn node_timers_are_unrefable() {
        let global: JsValue = js_sys::global().into();
        let Some(set_timeout) = function_of(&global, "setTimeout") else {
            return;
        };
        let noop = Closure::<dyn FnMut()>::new(|| {});
        let handle = set_timeout
            .call2(&global, noop.as_ref(), &JsValue::from(0))
            .unwrap();
        let is_node = Reflect::get(&global, &JsValue::from_str("process"))
            .map(|p| p.is_object())
            .unwrap_or(false);
        if is_node {
            assert!(handle.is_object(), "Node returns a Timeout object");
            assert!(function_of(&handle, "unref").is_some(), "with unref()");
        }
        unref(&global, &handle);
        if let Some(clear) = function_of(&global, "clearTimeout") {
            let _ = clear.call1(&global, &handle);
        }
    }
}
