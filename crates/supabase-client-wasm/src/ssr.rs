//! Cookie-based SSR authentication bindings (feature `ssr`), backed by
//! [`supabase_client_ssr`] and wire-compatible with `@supabase/ssr`.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

use supabase_client_sdk::prelude::SupabaseConfig;
use supabase_client_ssr::{
    create_server_client, decode_cookie_payload, encode_cookie_payload, handle_pkce_callback,
    is_safe_relative_path, read_chunked_cookie, split_chunks, validate_next_redirect,
    CallbackQuery, CookieOptions, CookieWrite, InMemoryCookieJar, SameSite, ServerClientOptions,
    ServerSupabaseClient, MAX_CHUNK_SIZE,
};

use crate::{
    from_js, from_js_or_default, init_panic_hook, js_err, to_js_value, type_error, WasmAuthClient,
    WasmSupabaseClient,
};

#[wasm_bindgen(typescript_custom_section)]
const TS_SSR: &'static str = r#"
/** Cookie `SameSite` policy for SSR cookies. */
export type SsrSameSite = "lax" | "strict" | "none";

/** Cookie attributes written by `WasmSsrClient`. */
export interface SsrCookieOptions {
  /** Cookie `Path` attribute (default: `"/"`). */
  path?: string;
  /** Optional `Domain` attribute (default: host-only). */
  domain?: string;
  /** `Max-Age` in seconds (default: 400 days; set `null` for a session cookie). */
  maxAge?: number | null;
  /** `HttpOnly` flag (default: `true`). */
  httpOnly?: boolean;
  /** `Secure` flag (default: `true`; set `false` for `http://localhost`). */
  secure?: boolean;
  /** `SameSite` attribute (default: `"lax"`). */
  sameSite?: SsrSameSite;
}

/** Options for `new WasmSsrClient(url, key, cookieHeader?, options?)`. */
export interface SsrClientOptions {
  /** Cookie attributes applied to written session cookies. */
  cookieOptions?: SsrCookieOptions;
  /** Convenience toggle: sets `cookieOptions.secure = false` for `http://localhost`. */
  devLocalhost?: boolean;
  /** Optional custom cookie storage key (default: `sb-<project-ref>-auth-token`). */
  storageKey?: string;
}

/** A single cookie mutation queued by `WasmSsrClient`. */
export interface SsrCookieWrite {
  name: string;
  value: string;
  options: {
    path: string;
    domain?: string | null;
    maxAge?: number | null;
    httpOnly: boolean;
    secure: boolean;
    sameSite: "Lax" | "Strict" | "None";
  };
}

/** Query parameters received on a PKCE `/auth/callback` route. */
export interface SsrCallbackQuery {
  code?: string | null;
  next?: string | null;
  error?: string | null;
  error_description?: string | null;
}

/** Result of `WasmSsrClient.handlePkceCallback`. */
export interface SsrCallbackOutcome {
  session: Session;
  redirectTo: string;
}

/** Verified JWT claims returned by `WasmSsrClient.verifiedClaims`. */
export interface SsrVerifiedClaims {
  claims: Record<string, unknown>;
  header: { alg?: string | null; kid?: string | null; typ?: string | null };
  signature: number[];
}

/** Safe SSR-to-browser hydration state returned by `WasmSsrClient.hydrationSession`. */
export interface SsrHydrationSession {
  user: User;
  access_token?: string;
  expires_at?: number;
}

/** Name/value cookie pair for chunking helpers. */
export interface SsrCookiePair {
  name: string;
  value: string;
}
"#;

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsCookieOptions {
    path: Option<String>,
    domain: Option<String>,
    #[serde(default)]
    max_age: Option<Option<i64>>,
    http_only: Option<bool>,
    secure: Option<bool>,
    same_site: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsSsrClientOptions {
    cookie_options: Option<JsCookieOptions>,
    dev_localhost: Option<bool>,
    storage_key: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct JsCookieWriteOptions {
    path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_age: Option<i64>,
    http_only: bool,
    secure: bool,
    same_site: &'static str,
}

#[derive(Serialize)]
struct JsCookieWrite {
    name: String,
    value: String,
    options: JsCookieWriteOptions,
}

impl From<CookieWrite> for JsCookieWrite {
    fn from(w: CookieWrite) -> Self {
        Self {
            name: w.name,
            value: w.value,
            options: JsCookieWriteOptions {
                path: w.options.path,
                domain: w.options.domain,
                max_age: w.options.max_age,
                http_only: w.options.http_only,
                secure: w.options.secure,
                same_site: w.options.same_site.as_str(),
            },
        }
    }
}

#[derive(Serialize, Deserialize)]
struct JsCookiePair {
    name: String,
    value: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct JsCallbackOutcome {
    session: supabase_client_sdk::prelude::Session,
    redirect_to: String,
}

#[derive(Serialize)]
struct JsVerifiedClaims {
    claims: serde_json::Value,
    header: supabase_client_sdk::auth::JwtHeader,
    signature: Vec<u8>,
}

fn resolve_ssr_options(raw: JsSsrClientOptions) -> Result<ServerClientOptions, JsValue> {
    let mut cookie_opts = if raw.dev_localhost.unwrap_or(false) {
        CookieOptions::dev_localhost()
    } else {
        CookieOptions::default()
    };

    if let Some(c) = raw.cookie_options {
        if let Some(path) = c.path {
            cookie_opts = cookie_opts.path(path);
        }
        if let Some(domain) = c.domain {
            cookie_opts = cookie_opts.domain(domain);
        }
        if let Some(max_age) = c.max_age {
            cookie_opts = cookie_opts.max_age(max_age);
        }
        if let Some(http_only) = c.http_only {
            cookie_opts = cookie_opts.http_only(http_only);
        }
        if let Some(secure) = c.secure {
            cookie_opts = cookie_opts.secure(secure);
        }
        if let Some(same_site) = c.same_site {
            let parsed = match same_site.to_ascii_lowercase().as_str() {
                "lax" => SameSite::Lax,
                "strict" => SameSite::Strict,
                "none" => SameSite::None,
                other => {
                    return Err(type_error(&format!(
                        "cookieOptions.sameSite must be \"lax\", \"strict\", or \"none\", got {other:?}"
                    )))
                }
            };
            cookie_opts = cookie_opts.same_site(parsed);
        }
    }

    let mut opts = ServerClientOptions::new().cookie_options(cookie_opts);
    if let Some(key) = raw.storage_key {
        opts = opts.storage_key(key);
    }
    Ok(opts)
}

/// Request-scoped cookie-backed SSR Supabase client (`@supabase/ssr`-compatible).
///
/// Construct one per incoming HTTP request, call `initializeSession()` /
/// `verifiedUser()` / `client()`, and flush `setCookieHeaders()` or
/// `cookieWrites()` onto the outgoing response.
#[wasm_bindgen]
pub struct WasmSsrClient {
    server: ServerSupabaseClient,
    jar: Arc<InMemoryCookieJar>,
}

#[wasm_bindgen]
impl WasmSsrClient {
    /// Create a request-scoped SSR client from the incoming `Cookie` header.
    #[wasm_bindgen(constructor)]
    pub fn new(
        url: &str,
        key: &str,
        cookie_header: Option<String>,
        #[wasm_bindgen(unchecked_param_type = "SsrClientOptions | null | undefined")]
        options: JsValue,
    ) -> Result<WasmSsrClient, JsValue> {
        init_panic_hook();
        let js_opts: JsSsrClientOptions = from_js_or_default(options)?;
        let opts = resolve_ssr_options(js_opts)?;
        let jar = Arc::new(InMemoryCookieJar::from_cookie_header(
            cookie_header.as_deref().unwrap_or(""),
        ));
        let config = SupabaseConfig::new(url, key);
        let server = create_server_client(config, Arc::clone(&jar), opts).map_err(js_err)?;
        Ok(Self { server, jar })
    }

    /// Access the underlying `WasmSupabaseClient` sharing this request's
    /// cookie-backed auth session (for `.from()`, `.rpc()`, `.storage()`,
    /// `.functions()`, `.graphql()`, and `.auth()`).
    pub fn client(&self) -> WasmSupabaseClient {
        WasmSupabaseClient::from_server_client(
            self.server.client().clone(),
            self.server.auth().clone(),
        )
    }

    /// Access the request-scoped cookie-backed `WasmAuthClient`.
    pub fn auth(&self) -> WasmAuthClient {
        WasmAuthClient::from_inner(self.server.auth().clone())
    }

    /// Load the session from request cookies, refreshing an expiring token and
    /// writing rotated cookies into this request's cookie jar.
    #[wasm_bindgen(js_name = initializeSession, unchecked_return_type = "Session | null")]
    pub async fn initialize_session(&self) -> Result<JsValue, JsValue> {
        let session = self.server.initialize_session().await.map_err(js_err)?;
        to_js_value(&session)
    }

    /// Server-verify the current session's JWT against GoTrue (`GET /auth/v1/user`).
    #[wasm_bindgen(js_name = verifiedUser, unchecked_return_type = "User")]
    pub async fn verified_user(&self) -> Result<JsValue, JsValue> {
        let user = self.server.verified_user().await.map_err(js_err)?;
        to_js_value(&user)
    }

    /// Verify the current session's JWT via JWKS (falling back to GoTrue for HS256).
    #[wasm_bindgen(js_name = verifiedClaims, unchecked_return_type = "SsrVerifiedClaims")]
    pub async fn verified_claims(&self) -> Result<JsValue, JsValue> {
        let verified = self.server.verified_claims().await.map_err(js_err)?;
        to_js_value(&JsVerifiedClaims {
            claims: verified.claims,
            header: verified.header,
            signature: verified.signature,
        })
    }

    /// Build a safe SSR-to-browser hydration payload (never includes refresh tokens).
    #[wasm_bindgen(js_name = hydrationSession, unchecked_return_type = "SsrHydrationSession | null")]
    pub async fn hydration_session(
        &self,
        include_access_token: Option<bool>,
    ) -> Result<JsValue, JsValue> {
        let state = self
            .server
            .hydration_session(include_access_token.unwrap_or(false))
            .await
            .map_err(js_err)?;
        to_js_value(&state)
    }

    /// Exchange a PKCE `?code=` callback query and validate its `next` redirect path.
    #[wasm_bindgen(js_name = handlePkceCallback, unchecked_return_type = "SsrCallbackOutcome")]
    pub async fn handle_pkce_callback(
        &self,
        #[wasm_bindgen(unchecked_param_type = "SsrCallbackQuery")] query: JsValue,
        default_next: Option<String>,
    ) -> Result<JsValue, JsValue> {
        let parsed: CallbackQuery = from_js(query)?;
        let outcome = handle_pkce_callback(
            self.server.auth(),
            &parsed,
            default_next.as_deref().unwrap_or("/"),
        )
        .await
        .map_err(js_err)?;
        to_js_value(&JsCallbackOutcome {
            session: outcome.session,
            redirect_to: outcome.redirect_to,
        })
    }

    /// Return all pending `Set-Cookie` header strings generated during this request.
    #[wasm_bindgen(js_name = setCookieHeaders, unchecked_return_type = "string[]")]
    pub fn set_cookie_headers(&self) -> Result<JsValue, JsValue> {
        let headers = self.jar.set_cookie_headers().map_err(js_err)?;
        to_js_value(&headers)
    }

    /// Return all pending structured cookie writes generated during this request.
    #[wasm_bindgen(js_name = cookieWrites, unchecked_return_type = "SsrCookieWrite[]")]
    pub fn cookie_writes(&self) -> Result<JsValue, JsValue> {
        let writes: Vec<JsCookieWrite> = self
            .jar
            .pending_writes()
            .into_iter()
            .map(JsCookieWrite::from)
            .collect();
        to_js_value(&writes)
    }
}

/// Validate an untrusted `next` redirect parameter against open-redirect attacks.
///
/// Accepts only safe same-origin relative paths starting with `/` (rejecting
/// `//`, `\`, schemes, and ASCII control bytes), falling back to `defaultNext`
/// (default `"/"`).
#[wasm_bindgen(js_name = validateNextRedirect)]
pub fn validate_next_redirect_wasm(next: Option<String>, default_next: Option<String>) -> String {
    validate_next_redirect(next.as_deref(), default_next.as_deref().unwrap_or("/"))
}

/// Return `true` iff `path` is a safe same-origin relative redirect path.
#[wasm_bindgen(js_name = isSafeRelativePath)]
pub fn is_safe_relative_path_wasm(path: &str) -> bool {
    is_safe_relative_path(path)
}

/// Encode a raw cookie payload using `@supabase/ssr`'s `base64-` URL-safe Base64 format.
#[wasm_bindgen(js_name = encodeCookiePayload)]
pub fn encode_cookie_payload_wasm(raw: &str) -> String {
    encode_cookie_payload(raw)
}

/// Decode a `@supabase/ssr` cookie payload (`base64-` URL-safe Base64 or plain text).
/// Returns `undefined` when a `base64-`-prefixed value is not valid UTF-8/Base64.
#[wasm_bindgen(js_name = decodeCookiePayload)]
pub fn decode_cookie_payload_wasm(encoded: &str) -> Option<String> {
    decode_cookie_payload(encoded)
}

/// Split an encoded cookie value into `<= maxChunkSize` (default 3180) chunk pairs.
#[wasm_bindgen(js_name = splitCookieChunks, unchecked_return_type = "SsrCookiePair[]")]
pub fn split_cookie_chunks_wasm(
    key: &str,
    value: &str,
    max_chunk_size: Option<usize>,
) -> Result<JsValue, JsValue> {
    let chunks = split_chunks(value, max_chunk_size.unwrap_or(MAX_CHUNK_SIZE));
    let pairs: Vec<JsCookiePair> = if chunks.len() == 1 {
        vec![JsCookiePair {
            name: key.to_string(),
            value: chunks.into_iter().next().unwrap_or_default(),
        }]
    } else {
        chunks
            .into_iter()
            .enumerate()
            .map(|(idx, part)| JsCookiePair {
                name: format!("{key}.{idx}"),
                value: part,
            })
            .collect()
    };
    to_js_value(&pairs)
}

/// Reassemble and decode a single or chunked cookie (`key`, `key.0`, `key.1`, ...) from cookie pairs.
#[wasm_bindgen(js_name = readChunkedCookie)]
pub fn read_chunked_cookie_wasm(
    #[wasm_bindgen(unchecked_param_type = "SsrCookiePair[]")] cookies: JsValue,
    key: &str,
) -> Result<Option<String>, JsValue> {
    let pairs: Vec<JsCookiePair> = from_js(cookies)?;
    let tuples: Vec<(String, String)> = pairs.into_iter().map(|p| (p.name, p.value)).collect();
    Ok(read_chunked_cookie(key, &tuples))
}
