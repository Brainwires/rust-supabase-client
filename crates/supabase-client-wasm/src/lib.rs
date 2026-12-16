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
//! ## Session persistence
//!
//! In a browser the session is persisted in `window.localStorage` under
//! `sb-<project-ref>-auth-token` and kept in sync across the tabs of the
//! origin (a `BroadcastChannel` of the same name, the same key and message
//! shape as `supabase-js`), so a page reload resumes the signed-in user and
//! a sign-in or sign-out in one tab reaches the others. Where there is no
//! `localStorage` (Node.js, workers) the session lives in memory.
//! The session is refreshed in the background before it expires
//! (`autoRefreshToken`, on by default as in supabase-js).
//! `WasmSupabaseClient.withOptions(url, key, { auth: { ... } })` chooses:
//! `persistSession`, `storageKey`, `crossTab`, `autoRefreshToken`,
//! `flowType`.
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
pub use auth::{WasmAuthClient, WasmAuthSubscription};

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
#[cfg(feature = "query")]
pub use query::{WasmFilterBuilder, WasmQueryBuilder};

#[cfg(feature = "realtime")]
mod realtime;
#[cfg(feature = "realtime")]
pub use realtime::{WasmRealtimeChannel, WasmRealtimeChannelBuilder, WasmRealtimeClient};

#[cfg(feature = "storage")]
mod storage;
#[cfg(feature = "storage")]
pub use storage::{WasmStorageBucket, WasmStorageClient};

#[cfg(feature = "ssr")]
mod ssr;
#[cfg(feature = "ssr")]
pub use ssr::{
    decode_cookie_payload_wasm, encode_cookie_payload_wasm, is_safe_relative_path_wasm,
    read_chunked_cookie_wasm, split_cookie_chunks_wasm, validate_next_redirect_wasm, WasmSsrClient,
};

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

#[cfg(any(feature = "auth", feature = "realtime"))]
#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = console, js_name = error)]
    pub(crate) fn log_console_error(val: &JsValue);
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

#[wasm_bindgen(typescript_custom_section)]
const TS_CLIENT_OPTIONS: &'static str = r#"
/** Auth options of `WasmSupabaseClient.withOptions` (the `auth` key of supabase-js `createClient` options). */
export interface AuthOptions {
  /**
   * Persist the session in `window.localStorage` (and share it between the
   * tabs of the origin). Default: `true` in a browser with `localStorage`,
   * `false` elsewhere (Node.js, workers), where the session lives in memory.
   * `true` where there is no `localStorage` throws.
   */
  persistSession?: boolean;
  /** Key the session is stored under. Default: `sb-<project-ref>-auth-token`. */
  storageKey?: string;
  /**
   * Keep the session consistent with other tabs: a `BroadcastChannel` named
   * after the storage key carries sign-in / sign-out / refresh events, a tab
   * that becomes visible re-reads storage, and a refresh is committed only if
   * storage still holds the token it was obtained for. Default: on when the
   * session is persisted in `localStorage`, off otherwise.
   */
  crossTab?: boolean;
  /**
   * Refresh the session in the background before it expires (the same loop
   * `startAutoRefresh()` starts; every 30 s check, 90 s margin). Default:
   * `true`, as in supabase-js; the loop pauses while the tab is hidden and
   * stops with `stopAutoRefresh()` or when the client is freed. Its timer is
   * unref'd in Node.js / Deno (also as in supabase-js), so it never keeps a
   * process alive on its own.
   * `getSession()` refreshes an expiring session on demand either way.
   */
  autoRefreshToken?: boolean;
  /** OAuth flow for `getOAuthUrl`: `"implicit"` (default) or `"pkce"`. */
  flowType?: "implicit" | "pkce";
}

/** Options of `WasmSupabaseClient.withOptions`. */
export interface ClientOptions {
  auth?: AuthOptions;
}
"#;

/// `ClientOptions`, as JS passes it.
#[derive(Default, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClientOptions {
    #[cfg_attr(not(feature = "auth"), allow(dead_code))]
    #[serde(default)]
    auth: AuthOptions,
}

/// `AuthOptions`, as JS passes it.
#[cfg_attr(not(feature = "auth"), allow(dead_code))]
#[derive(Default, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuthOptions {
    persist_session: Option<bool>,
    storage_key: Option<String>,
    cross_tab: Option<bool>,
    auto_refresh_token: Option<bool>,
    flow_type: Option<String>,
}

/// The browser's `localStorage` as a session store, if this environment
/// has one.
#[cfg(all(feature = "auth", target_arch = "wasm32"))]
fn local_storage() -> Result<std::sync::Arc<dyn SessionStore>, AuthError> {
    use supabase_client_sdk::auth::LocalStorageStore;
    LocalStorageStore::new().map(|store| std::sync::Arc::new(store) as _)
}

/// No `localStorage` outside wasm32 (this crate is only built natively for
/// lints and tests).
#[cfg(all(feature = "auth", not(target_arch = "wasm32")))]
fn local_storage() -> Result<std::sync::Arc<dyn SessionStore>, AuthError> {
    Err(AuthError::Storage(
        "window.localStorage is not available: not a browser".to_string(),
    ))
}

/// What `auth()` builds the shared auth client with.
#[cfg(feature = "auth")]
#[derive(Clone)]
pub(crate) struct AuthSetup {
    pub options: AuthClientOptions,
    /// `autoRefreshToken`: start the background refresh when the client is
    /// first created.
    pub auto_refresh: bool,
}

#[cfg(feature = "auth")]
impl AuthSetup {
    /// Resolve the JS options: `persistSession` defaults to whether
    /// `localStorage` exists; `crossTab` follows the store unless given.
    fn resolve(auth: AuthOptions) -> Result<Self, JsValue> {
        let mut options = AuthClientOptions::new();
        match auth.persist_session {
            Some(true) => options.storage = Some(local_storage().map_err(js_err)?),
            Some(false) => {}
            None => options.storage = local_storage().ok(),
        }
        if let Some(key) = auth.storage_key {
            options = options.storage_key(key);
        }
        if let Some(cross_tab) = auth.cross_tab {
            options = options.cross_tab(cross_tab);
        }
        match auth.flow_type.as_deref() {
            None | Some("implicit") => {}
            Some("pkce") => options = options.flow_type(FlowType::Pkce),
            Some(other) => {
                return Err(type_error(&format!(
                    "auth.flowType must be \"implicit\" or \"pkce\", got {other:?}"
                )))
            }
        }
        Ok(Self {
            options,
            auto_refresh: auth.auto_refresh_token.unwrap_or(true),
        })
    }
}

/// Main Supabase client for WASM/JavaScript usage.
#[wasm_bindgen]
pub struct WasmSupabaseClient {
    inner: SupabaseClient,
    #[allow(dead_code)] // empty when every service feature is disabled
    services: Services,
    #[cfg(feature = "auth")]
    auth_setup: AuthSetup,
}

#[wasm_bindgen]
impl WasmSupabaseClient {
    /// Create a new Supabase client with the default options: in a browser
    /// the session is persisted in `localStorage` and synced across tabs,
    /// elsewhere it is kept in memory (see `withOptions`).
    ///
    /// @param url - The Supabase project URL (e.g., `https://your-project.supabase.co`)
    /// @param key - The Supabase anon key
    #[wasm_bindgen(constructor)]
    pub fn new(url: &str, key: &str) -> Result<WasmSupabaseClient, JsValue> {
        Self::build(url, key, ClientOptions::default())
    }

    /// Create a new Supabase client with options (`ClientOptions`): session
    /// persistence, storage key, cross-tab sync, background refresh, OAuth
    /// flow type. `null` / `undefined` and `{}` give the defaults of `new`.
    #[wasm_bindgen(js_name = withOptions)]
    pub fn with_options(
        url: &str,
        key: &str,
        #[wasm_bindgen(unchecked_param_type = "ClientOptions | null | undefined")] options: JsValue,
    ) -> Result<WasmSupabaseClient, JsValue> {
        let options: ClientOptions = from_js_or_default(options)?;
        Self::build(url, key, options)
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

    /// The access token requests are currently sent with, or `undefined` when
    /// they use the anon key.
    #[wasm_bindgen(js_name = getAccessToken)]
    pub fn get_access_token(&self) -> Option<String> {
        self.inner.access_token()
    }
}

/// Synchronously peek a non-expired access token from `localStorage` so that
/// calls made right after `new WasmSupabaseClient()` (before the spawned
/// `auth.initialize()` microtask runs) already carry the persisted user JWT.
#[cfg(all(feature = "auth", target_arch = "wasm32"))]
fn peek_local_storage_token(storage_key: &str) -> Option<String> {
    use wasm_bindgen::JsCast;
    let global = js_sys::global();
    let storage = js_sys::Reflect::get(&global, &JsValue::from_str("localStorage")).ok()?;
    if storage.is_null() || storage.is_undefined() {
        return None;
    }
    let get_item = js_sys::Reflect::get(&storage, &JsValue::from_str("getItem")).ok()?;
    let get_item = get_item.dyn_into::<js_sys::Function>().ok()?;
    let raw = get_item
        .call1(&storage, &JsValue::from_str(storage_key))
        .ok()?
        .as_string()?;
    let session: Session = serde_json::from_str(&raw).ok()?;
    if session.access_token.is_empty() {
        return None;
    }
    let now_secs = (js_sys::Date::now() / 1000.0) as i64;
    if let Some(exp) = session.expires_at {
        if exp <= now_secs {
            return None;
        }
    }
    Some(session.access_token)
}

impl WasmSupabaseClient {
    #[cfg_attr(not(feature = "auth"), allow(unused_variables))]
    fn build(url: &str, key: &str, options: ClientOptions) -> Result<WasmSupabaseClient, JsValue> {
        init_panic_hook();
        #[cfg(feature = "auth")]
        let auth_setup = AuthSetup::resolve(options.auth)?;
        let config = SupabaseConfig::new(url, key);
        let inner = SupabaseClient::new(config).map_err(js_err)?;
        let services = Services::default();

        // Eagerly initialize Auth when persistent browser storage or cross-tab
        // sync is enabled so a page reload (or another tab's sign-in) populates
        // the shared access token slot without requiring an explicit `auth()`
        // call first.
        #[cfg(feature = "auth")]
        if auth_setup.options.storage.is_some() || auth_setup.options.cross_tab == Some(true) {
            let auth = inner
                .auth_with_options(auth_setup.options.clone())
                .map_err(js_err)?;
            if auth_setup.auto_refresh {
                auth.start_auto_refresh();
            }
            #[cfg(target_arch = "wasm32")]
            if auth_setup.options.storage.is_some() {
                if let Some(token) = peek_local_storage_token(auth.storage_key()) {
                    inner.set_access_token(token);
                }
            }
            let _ = services.auth.set(auth.clone());
            if auth_setup.options.storage.is_some() {
                wasm_bindgen_futures::spawn_local(async move {
                    let _ = auth.initialize().await;
                });
            }
        }

        Ok(WasmSupabaseClient {
            inner,
            services,
            #[cfg(feature = "auth")]
            auth_setup,
        })
    }

    #[cfg(feature = "ssr")]
    pub(crate) fn from_server_client(inner: SupabaseClient, auth: AuthClient) -> Self {
        let services = Services::default();
        let _ = services.auth.set(auth);
        Self {
            inner,
            services,
            auth_setup: AuthSetup {
                options: AuthClientOptions::new(),
                auto_refresh: false,
            },
        }
    }
}
