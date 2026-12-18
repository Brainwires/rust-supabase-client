//! WASM WebSocket transport using web_sys::WebSocket.
//!
//! Bridges web_sys callback-based WebSocket API into async channels
//! compatible with the client's message loop.
//!
//! The socket and its JS event handlers are shared by both halves
//! ([`WsSink`] and [`WsRead`]); when the last half is dropped the handlers
//! are cleared *before* the closures are freed, so the browser can never
//! invoke a dropped closure, and the socket is closed. The same owner holds
//! the socket while `connect_ws` waits for it to open, so dropping that
//! future (a `disconnect()` during the connect) tears the half-open socket
//! down the same way.
//!
//! Incoming messages are queued on an unbounded channel: a JS event handler
//! cannot block, so a bounded queue could only drop frames. The reader task
//! drains the queue as fast as it is polled; the queue only grows while the
//! application starves the event loop.

use std::cell::RefCell;
use std::rc::Rc;

use tokio::sync::mpsc;
use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;

use crate::error::RealtimeError;
use crate::types::RealtimeConfig;

/// Write half: holds the web_sys::WebSocket for sending.
pub(crate) struct WsSink {
    shared: Rc<WsShared>,
}

/// Read half: receives messages via an mpsc channel fed by JS callbacks.
pub(crate) struct WsRead {
    rx: mpsc::UnboundedReceiver<Result<WsMessage, RealtimeError>>,
    /// Keeps the socket's handlers alive while messages can still arrive.
    _shared: Rc<WsShared>,
}

/// The socket plus the closures installed as its event handlers.
struct WsShared {
    ws: web_sys::WebSocket,
    /// `None` once the handlers were detached (`send_close`).
    closures: RefCell<Option<WsClosures>>,
}

impl WsShared {
    /// Detach the JS handlers (so no dropped closure can be invoked), free
    /// the closures and close the socket if it is still open.
    fn teardown(&self) {
        self.ws.set_onopen(None);
        self.ws.set_onmessage(None);
        self.ws.set_onerror(None);
        self.ws.set_onclose(None);
        self.closures.borrow_mut().take();
        let state = self.ws.ready_state();
        if state == web_sys::WebSocket::CONNECTING || state == web_sys::WebSocket::OPEN {
            let _ = self.ws.close();
        }
    }
}

impl Drop for WsShared {
    fn drop(&mut self) {
        self.teardown();
    }
}

/// Prevents JS closures from being garbage collected.
struct WsClosures {
    /// Detached once the socket opened; freed with the others.
    _on_open: Closure<dyn FnMut()>,
    _on_message: Closure<dyn FnMut(web_sys::MessageEvent)>,
    _on_error: Closure<dyn FnMut(web_sys::ErrorEvent)>,
    _on_close: Closure<dyn FnMut(web_sys::CloseEvent)>,
}

/// Platform-neutral WebSocket message type.
pub(crate) enum WsMessage {
    Text(String),
    Binary(Vec<u8>),
    Close,
}

/// Connect to a WebSocket URL and return split (sink, read).
pub(crate) async fn connect_ws(
    config: &RealtimeConfig,
    ws_url: &str,
) -> Result<(WsSink, WsRead), RealtimeError> {
    let ws = web_sys::WebSocket::new(ws_url).map_err(|e| {
        // Never echo the full URL (which carries `?apikey=...`) in errors/logs.
        let msg = format!("{:?}", e);
        let scrubbed = if let Some(idx) = msg.find("apikey=") {
            format!("{}apikey=[redacted]", &msg[..idx])
        } else {
            msg
        };
        RealtimeError::WebSocket(format!("Failed to create WebSocket: {scrubbed}"))
    })?;

    ws.set_binary_type(web_sys::BinaryType::Arraybuffer);

    let (tx, rx) = mpsc::unbounded_channel();

    // Resolves the connect wait: Ok on open, Err on an error or close that
    // happens before the socket opened.
    let (open_tx, open_rx) = tokio::sync::oneshot::channel::<Result<(), RealtimeError>>();
    let open_tx = Rc::new(RefCell::new(Some(open_tx)));

    // onmessage callback
    let tx_msg = tx.clone();
    let on_message = Closure::<dyn FnMut(_)>::new(move |event: web_sys::MessageEvent| {
        let data = event.data();
        if let Some(text) = data.as_string() {
            let _ = tx_msg.send(Ok(WsMessage::Text(text)));
        } else if let Ok(buffer) = data.dyn_into::<js_sys::ArrayBuffer>() {
            let bytes = js_sys::Uint8Array::new(&buffer).to_vec();
            let _ = tx_msg.send(Ok(WsMessage::Binary(bytes)));
        }
    });
    ws.set_onmessage(Some(on_message.as_ref().unchecked_ref()));

    // onerror callback
    let tx_err = tx.clone();
    let open_err = Rc::clone(&open_tx);
    let on_error = Closure::<dyn FnMut(_)>::new(move |_event: web_sys::ErrorEvent| {
        if let Some(open) = open_err.borrow_mut().take() {
            let _ = open.send(Err(RealtimeError::WebSocket(
                "WebSocket error while connecting".to_string(),
            )));
        }
        let _ = tx_err.send(Err(RealtimeError::WebSocket("WebSocket error".to_string())));
    });
    ws.set_onerror(Some(on_error.as_ref().unchecked_ref()));

    // onclose callback
    let tx_close = tx;
    let open_close = Rc::clone(&open_tx);
    let on_close = Closure::<dyn FnMut(_)>::new(move |_event: web_sys::CloseEvent| {
        if let Some(open) = open_close.borrow_mut().take() {
            let _ = open.send(Err(RealtimeError::ConnectionClosed));
        }
        let _ = tx_close.send(Ok(WsMessage::Close));
    });
    ws.set_onclose(Some(on_close.as_ref().unchecked_ref()));

    // Wait for connection to open
    let open_ok = Rc::clone(&open_tx);
    let on_open = Closure::<dyn FnMut()>::new(move || {
        if let Some(open) = open_ok.borrow_mut().take() {
            let _ = open.send(Ok(()));
        }
    });
    ws.set_onopen(Some(on_open.as_ref().unchecked_ref()));

    // From here the socket and its closures are owned by `shared`, whose
    // `Drop` detaches the handlers, frees the closures and closes the socket.
    // That makes this future cancel-safe: dropping it mid-connect (the
    // driver abandons an in-flight open on `disconnect()`) tears the
    // half-open socket down instead of leaving the browser to call freed
    // closures. A failed or timed-out open is torn down the same way.
    let shared = Rc::new(WsShared {
        ws,
        closures: RefCell::new(Some(WsClosures {
            _on_open: on_open,
            _on_message: on_message,
            _on_error: on_error,
            _on_close: on_close,
        })),
    });

    // Await open with timeout
    let open_result = supabase_client_core::platform::timeout(config.connect_timeout, async {
        open_rx
            .await
            .unwrap_or(Err(RealtimeError::ConnectionClosed))
    })
    .await;
    shared.ws.set_onopen(None);

    match open_result {
        Ok(Ok(())) => {}
        // Dropping `shared` does not leave a half-open socket behind.
        Ok(Err(e)) => return Err(e),
        Err(_) => {
            return Err(RealtimeError::WebSocket(
                "WebSocket connection timed out".to_string(),
            ))
        }
    }

    Ok((
        WsSink {
            shared: Rc::clone(&shared),
        },
        WsRead {
            rx,
            _shared: shared,
        },
    ))
}

/// Send a text message over the WebSocket.
pub(crate) async fn send_text(sink: &mut WsSink, text: String) -> Result<(), RealtimeError> {
    sink.shared
        .ws
        .send_with_str(&text)
        .map_err(|e| RealtimeError::WebSocket(format!("Send failed: {:?}", e)))?;
    Ok(())
}

/// Close the WebSocket: detaches the JS handlers first, then closes.
pub(crate) async fn send_close(sink: &mut WsSink) -> Result<(), RealtimeError> {
    sink.shared.teardown();
    Ok(())
}

/// Receive the next message from the WebSocket.
pub(crate) async fn recv_message(read: &mut WsRead) -> Option<Result<WsMessage, RealtimeError>> {
    read.rx.recv().await
}
