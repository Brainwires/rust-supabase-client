//! Rust errors → JS `Error` objects.
//!
//! Every failure crosses into JS as a real `Error` (so `instanceof Error`,
//! `.stack` and `.message` work) with:
//! - `name`: the kind of failure, e.g. `AuthApiError`, `StorageApiError`,
//!   `FunctionsHttpError`, `PostgrestError`, `GraphqlError`, `TypeError`;
//! - `status`: the HTTP status, for errors returned by a Supabase API;
//! - `code`: the machine-readable error code, when the server sent one.

use wasm_bindgen::prelude::*;

use supabase_client_sdk::prelude::*;

#[wasm_bindgen(typescript_custom_section)]
const TS_ERROR: &'static str = r#"
/** Shape of the `Error` objects thrown / rejected by this package. */
export interface SupabaseWasmError extends Error {
  /** e.g. "AuthApiError", "StorageApiError", "FunctionsHttpError", "PostgrestError", "GraphqlError", "TypeError". */
  name: string;
  /** HTTP status, for errors returned by a Supabase API. */
  status?: number;
  /** Machine-readable error code, when the server sent one. */
  code?: string;
}
"#;

/// Build a JS `Error` with `name`, `message` and optional `status` / `code`.
pub(crate) fn js_error(
    name: &str,
    message: &str,
    status: Option<u16>,
    code: Option<&str>,
) -> JsValue {
    let err = js_sys::Error::new(message);
    err.set_name(name);
    if let Some(status) = status {
        let _ = js_sys::Reflect::set(&err, &"status".into(), &JsValue::from(status));
    }
    if let Some(code) = code {
        let _ = js_sys::Reflect::set(&err, &"code".into(), &JsValue::from_str(code));
    }
    err.into()
}

/// A `TypeError`-named `Error`, for arguments that cannot be converted.
pub(crate) fn type_error(message: &str) -> JsValue {
    js_error("TypeError", message, None, None)
}

/// Errors that can be turned into a JS `Error` object.
pub(crate) trait IntoJsError {
    fn into_js_error(self) -> JsValue;
}

/// `map_err` helper: `.map_err(js_err)`.
pub(crate) fn js_err<E: IntoJsError>(err: E) -> JsValue {
    err.into_js_error()
}

impl IntoJsError for SupabaseError {
    fn into_js_error(self) -> JsValue {
        match &self {
            SupabaseError::PostgRest {
                status,
                message,
                code,
                ..
            } => js_error("PostgrestError", message, Some(*status), code.as_deref()),
            SupabaseError::Http { status, .. } => {
                js_error("SupabaseHttpError", &self.to_string(), *status, None)
            }
            _ => js_error("SupabaseError", &self.to_string(), None, None),
        }
    }
}

#[cfg(feature = "auth")]
impl IntoJsError for AuthError {
    fn into_js_error(self) -> JsValue {
        match &self {
            AuthError::Api {
                status,
                message,
                error_code,
                ..
            } => {
                let code = error_code.as_ref().map(|c| c.to_string());
                js_error("AuthApiError", message, Some(*status), code.as_deref())
            }
            AuthError::NoSession => {
                js_error("AuthSessionMissingError", &self.to_string(), None, None)
            }
            AuthError::Http(_) => {
                js_error("AuthRetryableFetchError", &self.to_string(), None, None)
            }
            _ => js_error("AuthError", &self.to_string(), None, None),
        }
    }
}

#[cfg(feature = "storage")]
impl IntoJsError for StorageError {
    fn into_js_error(self) -> JsValue {
        match &self {
            StorageError::Api {
                status,
                message,
                code,
                ..
            } => js_error("StorageApiError", message, Some(*status), code.as_deref()),
            _ => js_error("StorageError", &self.to_string(), None, None),
        }
    }
}

#[cfg(feature = "functions")]
impl IntoJsError for FunctionsError {
    fn into_js_error(self) -> JsValue {
        match &self {
            FunctionsError::HttpError {
                status, message, ..
            } => js_error("FunctionsHttpError", message, Some(*status), None),
            FunctionsError::RelayError {
                status, message, ..
            } => js_error("FunctionsRelayError", message, Some(*status), None),
            FunctionsError::Http(_) => {
                js_error("FunctionsFetchError", &self.to_string(), None, None)
            }
            _ => js_error("FunctionsError", &self.to_string(), None, None),
        }
    }
}

#[cfg(feature = "graphql")]
impl IntoJsError for GraphqlError {
    fn into_js_error(self) -> JsValue {
        match &self {
            GraphqlError::HttpError {
                status, message, ..
            } => js_error("GraphqlError", message, Some(*status), None),
            _ => js_error("GraphqlError", &self.to_string(), None, None),
        }
    }
}

#[cfg(feature = "realtime")]
impl IntoJsError for RealtimeError {
    fn into_js_error(self) -> JsValue {
        js_error("RealtimeError", &self.to_string(), None, None)
    }
}

#[cfg(feature = "ssr")]
impl IntoJsError for supabase_client_ssr::SsrError {
    fn into_js_error(self) -> JsValue {
        match self {
            supabase_client_ssr::SsrError::Auth(err) => err.into_js_error(),
            supabase_client_ssr::SsrError::Core(err) => err.into_js_error(),
            supabase_client_ssr::SsrError::Unauthenticated => js_error(
                "AuthSessionMissingError",
                "unauthenticated",
                Some(401),
                None,
            ),
            supabase_client_ssr::SsrError::InvalidCookie(msg) => {
                js_error("SsrCookieError", &msg, Some(400), None)
            }
            supabase_client_ssr::SsrError::InvalidCallback(msg) => {
                js_error("SsrCallbackError", &msg, Some(400), None)
            }
            other => js_error("SsrError", &other.to_string(), None, None),
        }
    }
}
