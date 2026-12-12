//! Realtime client (feature `realtime`).

use wasm_bindgen::prelude::*;

use supabase_client_sdk::prelude::*;

use crate::{get_or_init, js_err, WasmSupabaseClient};

/// Realtime client for WASM/JavaScript usage.
#[wasm_bindgen]
pub struct WasmRealtimeClient {
    inner: RealtimeClient,
}

#[wasm_bindgen]
impl WasmSupabaseClient {
    /// The realtime client. Created on first call; later calls return a
    /// handle to the same client and connection. Channels join with the
    /// signed-in user's access token.
    pub fn realtime(&self) -> Result<WasmRealtimeClient, JsValue> {
        let inner =
            get_or_init(&self.services.realtime, || self.inner.realtime()).map_err(js_err)?;
        Ok(WasmRealtimeClient { inner })
    }
}

#[wasm_bindgen]
impl WasmRealtimeClient {
    /// Connect to the Supabase Realtime server.
    pub async fn connect(&self) -> Result<(), JsValue> {
        self.inner.connect().await.map_err(js_err)
    }

    /// Disconnect from the Realtime server.
    pub async fn disconnect(&self) -> Result<(), JsValue> {
        self.inner.disconnect().await.map_err(js_err)
    }

    /// Whether the WebSocket is connected.
    #[wasm_bindgen(js_name = isConnected)]
    pub fn is_connected(&self) -> bool {
        self.inner.is_connected()
    }

    /// Set the user access token for realtime authorization (private
    /// channels, RLS on postgres changes). Stored for new channels and
    /// rejoins; pushed to joined channels when connected.
    #[wasm_bindgen(js_name = setAuth)]
    pub async fn set_auth(&self, token: &str) -> Result<(), JsValue> {
        self.inner.set_auth(token).await.map_err(js_err)
    }
}
