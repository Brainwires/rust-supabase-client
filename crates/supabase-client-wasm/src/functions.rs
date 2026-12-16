//! Edge Functions client (feature `functions`).

use std::collections::HashMap;

use serde::Deserialize;
use serde_json::Value as JsonValue;
use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;

use supabase_client_sdk::prelude::*;

use crate::WasmSupabaseClient;
use crate::{from_js, from_js_or_default, get_or_init, js_err, to_js_value, type_error};

#[wasm_bindgen(typescript_custom_section)]
const TS_FUNCTIONS: &'static str = r#"
/** Options for `functions().invoke(name, options)`. */
export interface InvokeOptions {
  /**
   * Request body. A string is sent as `text/plain`, a `Uint8Array` or
   * `ArrayBuffer` as `application/octet-stream`, anything else as JSON.
   * A `Content-Type` in `headers` overrides the default.
   */
  body?: unknown;
  /** Extra request headers; they override the defaults. */
  headers?: Record<string, string>;
  /** HTTP method (default "POST"). */
  method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS" | "HEAD";
  /** Region to run the function in, sent as `x-region` (e.g. "us-east-1"). */
  region?: string;
  /** Per-call total timeout in milliseconds (aborts the fetch via AbortController). */
  timeout?: number;
}
"#;

/// Edge Functions client for WASM/JavaScript usage.
#[wasm_bindgen]
pub struct WasmFunctionsClient {
    inner: FunctionsClient,
}

#[wasm_bindgen]
impl WasmSupabaseClient {
    /// The Edge Functions client. Created on first call; later calls return
    /// a handle to the same client. Invocations carry the signed-in user's
    /// access token.
    pub fn functions(&self) -> Result<WasmFunctionsClient, JsValue> {
        let inner =
            get_or_init(&self.services.functions, || self.inner.functions()).map_err(js_err)?;
        Ok(WasmFunctionsClient { inner })
    }
}

/// The non-body fields of `InvokeOptions`.
#[derive(Default, Deserialize)]
struct JsInvokeOptions {
    #[serde(default)]
    headers: Option<HashMap<String, String>>,
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    region: Option<String>,
    #[serde(default)]
    timeout: Option<u64>,
}

fn parse_method(method: &str) -> Result<HttpMethod, JsValue> {
    Ok(match method.to_ascii_uppercase().as_str() {
        "GET" => HttpMethod::Get,
        "POST" => HttpMethod::Post,
        "PUT" => HttpMethod::Put,
        "PATCH" => HttpMethod::Patch,
        "DELETE" => HttpMethod::Delete,
        "OPTIONS" => HttpMethod::Options,
        "HEAD" => HttpMethod::Head,
        other => return Err(type_error(&format!("unsupported HTTP method: {other}"))),
    })
}

/// Put the JS `body` into `options`: string → text, bytes → binary,
/// `null`/`undefined` → no body, anything else → JSON.
fn apply_body(options: InvokeOptions, body: JsValue) -> Result<InvokeOptions, JsValue> {
    if body.is_null() || body.is_undefined() {
        return Ok(options);
    }
    if let Some(text) = body.as_string() {
        return Ok(options.body_text(text));
    }
    if let Some(bytes) = body.dyn_ref::<js_sys::Uint8Array>() {
        return Ok(options.body_bytes(bytes.to_vec()));
    }
    if let Some(buffer) = body.dyn_ref::<js_sys::ArrayBuffer>() {
        return Ok(options.body_bytes(js_sys::Uint8Array::new(buffer).to_vec()));
    }
    let json: JsonValue = from_js(body)?;
    Ok(options.body(json))
}

/// Turn the response body into a JS value according to its content type:
/// JSON → parsed value, `text/*` → string, anything else → `Uint8Array`.
fn response_to_js(response: FunctionResponse) -> Result<JsValue, JsValue> {
    let content_type = response
        .content_type()
        .map(|ct| ct.to_ascii_lowercase())
        .unwrap_or_default();
    let mime = content_type.split(';').next().unwrap_or("").trim();
    if mime == "application/json" || mime.ends_with("+json") {
        if response.bytes().is_empty() {
            return Ok(JsValue::NULL);
        }
        let json: JsonValue = response.json().map_err(js_err)?;
        to_js_value(&json)
    } else if mime.starts_with("text/") {
        Ok(JsValue::from_str(&String::from_utf8_lossy(
            response.bytes(),
        )))
    } else {
        Ok(js_sys::Uint8Array::from(response.bytes()).into())
    }
}

#[wasm_bindgen]
impl WasmFunctionsClient {
    /// Invoke an edge function.
    ///
    /// Resolves to the response body: a parsed object for JSON responses,
    /// a string for `text/*`, otherwise a `Uint8Array`. A non-2xx response
    /// rejects with a `FunctionsHttpError` (or `FunctionsRelayError`)
    /// carrying `status`.
    ///
    /// @param functionName - The function's name
    /// @param options - Body, headers, method and region
    #[wasm_bindgen(unchecked_return_type = "any")]
    pub async fn invoke(
        &self,
        #[wasm_bindgen(js_name = functionName)] function_name: &str,
        #[wasm_bindgen(unchecked_param_type = "InvokeOptions")] options: JsValue,
    ) -> Result<JsValue, JsValue> {
        let body = if options.is_object() {
            js_sys::Reflect::get(&options, &JsValue::from_str("body"))?
        } else {
            JsValue::UNDEFINED
        };
        let js_options: JsInvokeOptions = from_js_or_default(options)?;

        let mut invoke_options = apply_body(InvokeOptions::new(), body)?;
        if let Some(method) = js_options.method.as_deref() {
            invoke_options = invoke_options.method(parse_method(method)?);
        }
        if let Some(region) = js_options.region {
            invoke_options = invoke_options.region(FunctionRegion::Custom(region));
        }
        if let Some(headers) = js_options.headers {
            invoke_options = invoke_options.headers(headers);
        }
        if let Some(timeout_ms) = js_options.timeout {
            invoke_options = invoke_options.timeout(std::time::Duration::from_millis(timeout_ms));
        }

        let response = self
            .inner
            .invoke(function_name, invoke_options)
            .await
            .map_err(js_err)?;
        response_to_js(response)
    }

    /// Use `token` as the bearer token for this client's invocations
    /// instead of the shared session token.
    #[wasm_bindgen(js_name = setAuth)]
    pub fn set_auth(&self, token: &str) {
        self.inner.set_auth(token);
    }

    /// Remove a token set with `setAuth`.
    #[wasm_bindgen(js_name = clearAuth)]
    pub fn clear_auth(&self) {
        self.inner.clear_auth();
    }
}
