//! WASM/TypeScript bindings for the Supabase client SDK.
//!
//! Build with `make wasm` (both targets) or individually:
//! - `make wasm-web`  → `pkg/web/`  (ES modules for browsers)
//! - `make wasm-node` → `pkg/node/` (CommonJS for Node.js)
//!
//! ## Cargo features
//!
//! Each service has a feature of the same name, all on by default:
//! `auth`, `realtime`, `storage`, `functions`, `graphql`, `query`. Build with
//! `--no-default-features --features auth,query` (for example) to leave the
//! other services out of the bundle.
//!
//! ## Acting as the signed-in user
//!
//! `client.auth()` returns the same auth client on every call. A sign-in
//! stores the session's access token in the `WasmSupabaseClient`'s shared
//! token slot, and the query methods and the storage, functions, GraphQL and
//! realtime clients send it as `Authorization: Bearer <jwt>`, so row level
//! security applies to that user. Sign-out clears it. `setAccessToken` sets
//! the same slot by hand.
//!
//! ## Errors
//!
//! Failed calls throw (or reject with) a JS `Error` whose `name` names the
//! kind of failure (`AuthApiError`, `StorageApiError`, `FunctionsHttpError`,
//! `PostgrestError`, ...). API errors also carry `status` (HTTP status) and,
//! when the server sent one, `code`.

#![cfg_attr(docsrs, feature(doc_cfg))]
#![warn(missing_docs)]

use std::cell::OnceCell;

use serde::de::DeserializeOwned;
use serde::Serialize;
use wasm_bindgen::prelude::*;

use supabase_client_sdk::prelude::*;

mod error;
pub(crate) use error::{js_err, type_error};

#[cfg(feature = "auth")]
mod auth;
#[cfg(feature = "auth")]
pub use auth::WasmAuthClient;

#[cfg(feature = "functions")]
mod functions;
#[cfg(feature = "functions")]
pub use functions::WasmFunctionsClient;

#[cfg(feature = "graphql")]
mod graphql;
#[cfg(feature = "graphql")]
pub use graphql::WasmGraphqlClient;

#[cfg(feature = "query")]
mod query;

#[cfg(feature = "realtime")]
mod realtime;
#[cfg(feature = "realtime")]
pub use realtime::WasmRealtimeClient;

#[cfg(feature = "storage")]
mod storage;
#[cfg(feature = "storage")]
pub use storage::{WasmStorageBucket, WasmStorageClient};

// ── Value conversion ─────────────────────────────────────────────────────────

/// Convert a Rust value to a plain JS value. `json_compatible()` turns maps
/// into plain objects (not `Map`s), `None` into `null` and 64-bit integers
/// into numbers, so results look like `JSON.parse` output.
#[allow(dead_code)] // unused when every service feature is disabled
pub(crate) fn to_js_value(val: &impl Serialize) -> Result<JsValue, JsValue> {
    val.serialize(&serde_wasm_bindgen::Serializer::json_compatible())
        .map_err(|e| type_error(&e.to_string()))
}

/// Convert a JS value into a Rust value; a failure is a `TypeError`.
#[allow(dead_code)] // unused when every service feature is disabled
pub(crate) fn from_js<T: DeserializeOwned>(val: JsValue) -> Result<T, JsValue> {
    serde_wasm_bindgen::from_value(val).map_err(|e| type_error(&e.to_string()))
}

/// Like [`from_js`], but `null` / `undefined` give `T::default()`.
#[allow(dead_code)] // unused when only some features are enabled
pub(crate) fn from_js_or_default<T: DeserializeOwned + Default>(
    val: JsValue,
) -> Result<T, JsValue> {
    if val.is_null() || val.is_undefined() {
        Ok(T::default())
    } else {
        from_js(val)
    }
}

/// Report Rust panics to the browser console instead of an opaque
/// `unreachable` trap. Called automatically by `new WasmSupabaseClient()`;
/// safe to call more than once.
#[wasm_bindgen(js_name = initPanicHook)]
pub fn init_panic_hook() {
    console_error_panic_hook::set_once();
}

// ── WasmSupabaseClient ───────────────────────────────────────────────────────

/// Service clients, created on first use and then shared, so every
/// `client.auth()` / `client.storage()` / ... call returns a handle to the
/// same underlying client (same session, same realtime connection).
#[derive(Default)]
struct Services {
    #[cfg(feature = "auth")]
    auth: OnceCell<AuthClient>,
    #[cfg(feature = "realtime")]
    realtime: OnceCell<RealtimeClient>,
    #[cfg(feature = "storage")]
    storage: OnceCell<StorageClient>,
    #[cfg(feature = "functions")]
    functions: OnceCell<FunctionsClient>,
    #[cfg(feature = "graphql")]
    graphql: OnceCell<GraphqlClient>,
}

/// Return the cached client in `cell`, creating it with `make` on first use.
#[allow(dead_code)] // unused when every service feature is disabled
pub(crate) fn get_or_init<T: Clone, E>(
    cell: &OnceCell<T>,
    make: impl FnOnce() -> Result<T, E>,
) -> Result<T, E> {
    if let Some(existing) = cell.get() {
        return Ok(existing.clone());
    }
    let created = make()?;
    // Single-threaded and no await in between: nothing can have filled the
    // cell since `get()`.
    let _ = cell.set(created.clone());
    Ok(created)
}

/// Main Supabase client for WASM/JavaScript usage.
#[wasm_bindgen]
pub struct WasmSupabaseClient {
    inner: SupabaseClient,
    #[allow(dead_code)] // empty when every service feature is disabled
    services: Services,
}

#[wasm_bindgen]
impl WasmSupabaseClient {
    /// Create a new Supabase client.
    ///
    /// @param url - The Supabase project URL (e.g., `https://your-project.supabase.co`)
    /// @param key - The Supabase anon key
    #[wasm_bindgen(constructor)]
    pub fn new(url: &str, key: &str) -> Result<WasmSupabaseClient, JsValue> {
        init_panic_hook();
        let config = SupabaseConfig::new(url, key);
        let inner = SupabaseClient::new(config).map_err(js_err)?;
        Ok(WasmSupabaseClient {
            inner,
            services: Services::default(),
        })
    }

    /// Act as a signed-in user: pass the session's access token (JWT), or
    /// `null`/`undefined` to go back to the anon key. Applies to database
    /// queries and to the storage, functions, GraphQL and realtime clients.
    /// Signing in, refreshing or signing out through `auth()` replaces it.
    #[wasm_bindgen(js_name = setAccessToken)]
    pub fn set_access_token(&self, token: Option<String>) {
        match token {
            Some(token) => self.inner.set_access_token(token),
            None => self.inner.clear_access_token(),
        }
    }

    /// The access token requests are currently sent with, or `null` when
    /// they use the anon key.
    #[wasm_bindgen(js_name = getAccessToken)]
    pub fn get_access_token(&self) -> Option<String> {
        self.inner.access_token()
    }
}
