use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION};
use serde::de::DeserializeOwned;
use serde_json::Value as JsonValue;

use supabase_client_core::retry::send_with_retry;
use supabase_client_core::{HttpClient, StatusCode, SupabaseError, SupabaseResponse};

use crate::sql::{CountOption, SqlOperation, SqlParts};

/// Build a header value from a (possibly user-supplied) string, returning a
/// `SupabaseError::Config` instead of panicking when it is not a valid header.
pub(crate) fn header_value(name: &str, value: &str) -> Result<HeaderValue, SupabaseError> {
    HeaderValue::from_str(value)
        .map_err(|e| SupabaseError::Config(format!("Invalid {} header value: {}", name, e)))
}

/// Add the `apikey` and `Authorization` headers, following supabase-js
/// (`fetchWithAuth`): each is set only when the client's global headers
/// (`globals`, the transport's default headers) do not already carry it.
///
/// - `apikey` is the project API key unless a global `apikey` is set.
/// - A global `Authorization` (set with `ClientBuilder::header`, e.g. a
///   third-party auth JWT) is sent as is and wins over both the API-key
///   fallback and a signed-in user's access token, as in supabase-js.
/// - Otherwise `Authorization` carries the user's access token when one is
///   set, so PostgREST evaluates RLS policies as that user, else the API key
///   (the `anon` or `service_role` role).
pub(crate) fn apply_auth_headers(
    headers: &mut HeaderMap,
    globals: &HeaderMap,
    api_key: &str,
    access_token: Option<&str>,
) -> Result<(), SupabaseError> {
    if !globals.contains_key("apikey") {
        headers.insert("apikey", sensitive_header_value("apikey", api_key)?);
    }
    if !globals.contains_key(AUTHORIZATION) {
        let bearer = access_token.unwrap_or(api_key);
        headers.insert(
            AUTHORIZATION,
            sensitive_header_value("Authorization", &format!("Bearer {}", bearer))?,
        );
    }
    Ok(())
}

/// Like [`header_value`], but marks the value sensitive so it is redacted
/// from `Debug` output (API keys and tokens).
fn sensitive_header_value(name: &str, value: &str) -> Result<HeaderValue, SupabaseError> {
    supabase_client_core::http::sensitive_header(value)
        .map_err(|e| SupabaseError::Config(format!("Invalid {} header value: {}", name, e)))
}

/// Maximum number of response-body bytes quoted in an error message.
const MAX_BODY_IN_ERROR: usize = 1024;

/// Truncate a response body for an error message to [`MAX_BODY_IN_ERROR`]
/// bytes (on a character boundary), noting how much was cut.
fn truncate_body(body: &str) -> String {
    if body.len() <= MAX_BODY_IN_ERROR {
        return body.to_string();
    }
    let mut end = MAX_BODY_IN_ERROR;
    while !body.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}... ({} bytes total)", &body[..end], body.len())
}

/// Resolve the effective access token for a PostgREST request.
///
/// An explicit per-query token or a global `Authorization` header wins; else
/// if a third-party `AccessTokenProvider` is attached to `http`, it is invoked
/// and any error propagates out without falling back to the API key.
pub(crate) async fn resolve_rest_access_token(
    http: &HttpClient,
    access_token: Option<&str>,
) -> Result<Option<String>, SupabaseError> {
    if let Some(tok) = access_token {
        return Ok(Some(tok.to_string()));
    }
    if http.default_headers().contains_key(AUTHORIZATION) {
        return Ok(None);
    }
    if let Some(provider) = http.access_token_provider() {
        return provider.get_token().await;
    }
    Ok(None)
}

/// Add `features=typed-api` to `X-Client-Info` when `parts.typed_api` is true.
fn apply_typed_api_client_info(
    headers: &mut HeaderMap,
    globals: &HeaderMap,
    typed_api: bool,
) -> Result<(), SupabaseError> {
    if !typed_api {
        return Ok(());
    }
    let base = headers
        .get(supabase_client_core::http::X_CLIENT_INFO)
        .or_else(|| globals.get(supabase_client_core::http::X_CLIENT_INFO))
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .unwrap_or_else(supabase_client_core::client_info::default_client_info);
    let merged =
        supabase_client_core::client_info::with_client_info_features(&base, &["typed-api"]);
    let val = header_value(supabase_client_core::http::X_CLIENT_INFO, &merged)?;
    headers.insert(supabase_client_core::http::X_CLIENT_INFO, val);
    Ok(())
}

/// Add the auth headers and, when the query does not override the schema and
/// the default schema is not `public`, the schema profile header:
/// `Accept-Profile` for GET/HEAD and `Content-Profile` for every other method
/// (including RPC calls, which are POST).
fn apply_standard_headers(
    headers: &mut HeaderMap,
    globals: &HeaderMap,
    method: &reqwest::Method,
    api_key: &str,
    access_token: Option<&str>,
    schema: &str,
    parts: &SqlParts,
) -> Result<(), SupabaseError> {
    apply_auth_headers(headers, globals, api_key, access_token)?;

    // Set Accept-Profile / Content-Profile for schema if not already set.
    // Honor a non-`public` `parts.schema` (e.g. `#[table(schema = "...")]` on
    // `TypedQueryBuilder`), falling back to the backend's `schema`.
    if let Some(ref override_schema) = parts.schema_override {
        if override_schema.trim().is_empty() {
            return Err(SupabaseError::query_builder("schema must not be empty"));
        }
    } else {
        let effective = if !parts.schema.is_empty() && parts.schema != "public" {
            parts.schema.as_str()
        } else {
            schema
        };
        if effective != "public" {
            let name = if *method == reqwest::Method::GET || *method == reqwest::Method::HEAD {
                "Accept-Profile"
            } else {
                "Content-Profile"
            };
            let value = header_value(name, effective)?;
            headers.entry(name).or_insert(value);
        }
    }

    apply_typed_api_client_info(headers, globals, parts.typed_api)?;

    Ok(())
}

/// Execute a PostgREST request authenticated with the API key only, and
/// parse the response.
///
/// Prefer [`execute_rest_with_token`], which can send a user access token.
#[allow(clippy::too_many_arguments)]
pub async fn execute_rest<T: DeserializeOwned + Send>(
    http: &HttpClient,
    method: reqwest::Method,
    url: &str,
    headers: HeaderMap,
    body: Option<JsonValue>,
    api_key: &str,
    schema: &str,
    parts: &SqlParts,
) -> SupabaseResponse<T> {
    execute_rest_with_token(
        http, method, url, headers, body, api_key, None, schema, parts,
    )
    .await
}

/// Execute a PostgREST request and parse the response.
///
/// `access_token`, when set, is sent as `Authorization: Bearer <token>`
/// (with `apikey: <api_key>`), so the request runs as the signed-in user.
/// A global `apikey` or `Authorization` header on `http` (see
/// `ClientBuilder::header`) is sent instead of the corresponding value, as
/// in supabase-js.
///
/// `GET` and `HEAD` requests are retried according to the transport's
/// [`RetryConfig`](supabase_client_core::RetryConfig) unless the query opted
/// out with `.no_retry()`; other methods are sent once.
#[allow(clippy::too_many_arguments)]
#[tracing::instrument(
    name = "postgrest.request",
    skip_all,
    fields(method = %method, table = %parts.table, status = tracing::field::Empty)
)]
pub async fn execute_rest_with_token<T: DeserializeOwned + Send>(
    http: &HttpClient,
    method: reqwest::Method,
    url: &str,
    mut headers: HeaderMap,
    body: Option<JsonValue>,
    api_key: &str,
    access_token: Option<&str>,
    schema: &str,
    parts: &SqlParts,
) -> SupabaseResponse<T> {
    let resolved_token = match resolve_rest_access_token(http, access_token).await {
        Ok(t) => t,
        Err(e) => return SupabaseResponse::error(e),
    };

    // Add standard auth + schema headers
    if let Err(e) = apply_standard_headers(
        &mut headers,
        http.default_headers(),
        &method,
        api_key,
        resolved_token.as_deref(),
        schema,
        parts,
    ) {
        return SupabaseResponse::error(e);
    }

    // Default Accept to JSON if not already set
    headers
        .entry("Accept")
        .or_insert(HeaderValue::from_static("application/json"));

    let trace_id = http.apply_trace_headers_str(&mut headers, url);

    // The URL carries filter values, so it is not logged.
    tracing::debug!("Executing PostgREST request");

    let mut request = http.request(method.clone(), url).headers(headers);

    if let Some(body) = body {
        request = request.json(&body);
    }

    let response = match send_rest(http, request, parts.retry).await {
        Ok(r) => r,
        Err(e) => {
            let mut err = SupabaseError::from(e);
            if let Some(tid) = trace_id {
                err = err.with_trace_id(tid);
            }
            return SupabaseResponse::error(err);
        }
    };

    let status_code = response.status().as_u16();
    tracing::Span::current().record("status", status_code);
    let resp_headers = response.headers().clone();

    // For HEAD method (head mode), we just need the count from Content-Range
    if method == reqwest::Method::HEAD || parts.head {
        let count = parse_count_from_headers(&resp_headers);
        if (200..300).contains(&status_code) {
            let mut resp = SupabaseResponse::<T>::ok(Vec::new());
            if let Some(c) = count {
                resp.count = Some(c);
            }
            return resp;
        } else {
            let mut err = SupabaseError::postgrest(
                status_code,
                format!("HEAD request failed with status {}", status_code),
                None,
            );
            if let Some(tid) = trace_id {
                err = err.with_trace_id(tid);
            }
            return SupabaseResponse::error(err);
        }
    }

    // Handle error responses with a bounded body read (64 KiB cap) so a huge
    // error payload is never buffered unboundedly in memory.
    if status_code >= 400 {
        let err_bytes = supabase_client_core::http::read_error_body(response).await;
        let err_text = String::from_utf8_lossy(&err_bytes);
        if is_maybe_single_mutation(parts) && is_no_rows_object_error(status_code, &err_text) {
            // maybe_single() on a mutation that matched nothing: nothing was
            // written, so this is an empty result rather than an error.
            return build_response_from_operation(Vec::new(), parts);
        }
        let mut err = parse_error(status_code, &err_text);
        if let Some(tid) = trace_id {
            err = err.with_trace_id(tid);
        }
        return SupabaseResponse::error(err);
    }

    // Read 2xx response body
    let body_text = match response.text().await {
        Ok(t) => t,
        Err(e) => return SupabaseResponse::error(SupabaseError::from(e)),
    };

    // Handle 204 No Content
    if status_code == 204 || body_text.is_empty() {
        let count = parse_count_from_headers(&resp_headers);
        let mut resp = SupabaseResponse::<T>::no_content();
        resp.count = count;
        return resp;
    }

    // Parse count from Content-Range header
    let count = parse_count_from_headers(&resp_headers);

    // Parse response based on whether single was requested (mutations also
    // request a single object for maybe_single)
    if parts.single || is_maybe_single_mutation(parts) {
        // PostgREST returns a single object (not array) when Accept: application/vnd.pgrst.object+json
        match serde_json::from_str::<T>(&body_text) {
            Ok(item) => {
                let mut resp = build_response_from_operation(vec![item], parts);
                resp.count = count;
                resp
            }
            Err(e) => SupabaseResponse::error(SupabaseError::Serialization(format!(
                "Failed to parse single response: {}",
                e
            ))),
        }
    } else {
        // Try to parse as array first (normal case)
        match serde_json::from_str::<Vec<T>>(&body_text) {
            Ok(data) => {
                let mut resp = build_response_from_operation(data, parts);
                resp.count = count;
                // Respect maybe_single
                if parts.maybe_single {
                    match resp.data.len() {
                        0 | 1 => {}
                        n => return SupabaseResponse::error(SupabaseError::MultipleRows(n)),
                    }
                }
                resp
            }
            Err(array_err) => {
                // Maybe it's a single object (e.g., insert with return=representation)
                match serde_json::from_str::<T>(&body_text) {
                    Ok(item) => {
                        let mut resp = build_response_from_operation(vec![item], parts);
                        resp.count = count;
                        resp
                    }
                    Err(single_err) => {
                        // Handle scalar responses from PostgREST (e.g., scalar RPC functions
                        // return bare values like `10` or `"hello"` instead of JSON arrays).
                        // Wrap the scalar in an object keyed by the function/table name.
                        match serde_json::from_str::<JsonValue>(&body_text) {
                            Ok(scalar) if !scalar.is_array() && !scalar.is_object() => {
                                let mut obj = serde_json::Map::new();
                                obj.insert(parts.table.clone(), scalar);
                                let wrapped = JsonValue::Array(vec![JsonValue::Object(obj)]);
                                match serde_json::from_value::<Vec<T>>(wrapped) {
                                    Ok(data) => {
                                        let mut resp = build_response_from_operation(data, parts);
                                        resp.count = count;
                                        resp
                                    }
                                    Err(e) => {
                                        SupabaseResponse::error(SupabaseError::Serialization(
                                            format!("Failed to parse scalar response: {}", e),
                                        ))
                                    }
                                }
                            }
                            // Never embed raw 2xx response rows (which may
                            // hold PII/secrets) in the error string; report the
                            // serde_json diagnostic instead.
                            Ok(JsonValue::Object(_)) => {
                                SupabaseResponse::error(SupabaseError::Serialization(format!(
                                    "Failed to parse response object: {}",
                                    single_err
                                )))
                            }
                            _ => SupabaseResponse::error(SupabaseError::Serialization(format!(
                                "Failed to parse response: {}",
                                array_err
                            ))),
                        }
                    }
                }
            }
        }
    }
}

/// Send a PostgREST request: with the transport's retry policy when `retry`
/// is set (it only ever retries `GET` / `HEAD`), otherwise once.
pub(crate) async fn send_rest(
    http: &HttpClient,
    request: supabase_client_core::http::RequestBuilder,
    retry: bool,
) -> reqwest::Result<reqwest::Response> {
    if retry {
        send_with_retry(request, http.retry()).await
    } else {
        request.send().await
    }
}

/// `maybe_single()` on an INSERT/UPDATE/UPSERT/DELETE, which is sent with the
/// single-object `Accept` header (see `postgrest::build_postgrest_delete`).
fn is_maybe_single_mutation(parts: &SqlParts) -> bool {
    parts.maybe_single && !parts.single && parts.operation != SqlOperation::Select
}

/// Whether an error response is PostgREST's "single object requested, 0 rows
/// returned" error (`406`, code `PGRST116`, details "... 0 rows ...").
fn is_no_rows_object_error(status_code: u16, body: &str) -> bool {
    if status_code != 406 {
        return false;
    }
    let Ok(error_obj) = serde_json::from_str::<JsonValue>(body) else {
        return false;
    };
    if error_obj.get("code").and_then(|v| v.as_str()) != Some("PGRST116") {
        return false;
    }
    let details = error_obj
        .get("details")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let words: Vec<&str> = details.split_whitespace().collect();
    words
        .windows(2)
        .any(|w| w[0] == "0" && w[1].starts_with("rows"))
}

fn build_response_from_operation<T>(data: Vec<T>, parts: &SqlParts) -> SupabaseResponse<T> {
    let status = match parts.operation {
        SqlOperation::Insert | SqlOperation::Upsert => StatusCode::Created,
        _ => StatusCode::Ok,
    };

    let count = if parts.count != CountOption::None {
        Some(data.len() as i64)
    } else {
        None
    };

    let mut resp = SupabaseResponse::ok(data);
    resp.count = count;
    resp.status = status;
    resp
}

fn parse_count_from_headers(headers: &HeaderMap) -> Option<i64> {
    // PostgREST returns count in Content-Range header: "0-9/100" or "*/100"
    headers
        .get("content-range")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            if let Some(slash_pos) = s.rfind('/') {
                let count_str = &s[slash_pos + 1..];
                if count_str == "*" {
                    None
                } else {
                    count_str.parse::<i64>().ok()
                }
            } else {
                None
            }
        })
}

pub(crate) fn parse_error_response<T>(status_code: u16, body: &str) -> SupabaseResponse<T> {
    SupabaseResponse::error(parse_error(status_code, body))
}

/// Turn a PostgREST error response into a [`SupabaseError::PostgRest`],
/// taking `message` / `code` from the JSON error body when there is one.
fn parse_error(status_code: u16, body: &str) -> SupabaseError {
    // PostgREST error format: { "message": "...", "code": "...", "details": "...", "hint": "..." }
    if let Ok(error_obj) = serde_json::from_str::<JsonValue>(body) {
        let message = error_obj
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("Unknown error")
            .to_string();
        let code = error_obj
            .get("code")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        SupabaseError::postgrest(status_code, message, code)
    } else {
        SupabaseError::postgrest(status_code, truncate_body(body), None)
    }
}

/// A PostgREST response read as raw text, for the `.csv()` / `.geojson()`
/// output formats.
pub(crate) struct RawRestResponse {
    /// HTTP status code.
    pub(crate) status: u16,
    /// Total row count from `Content-Range`, when one was requested.
    pub(crate) count: Option<i64>,
    /// Response body (empty in head mode).
    pub(crate) body: String,
}

/// Execute a PostgREST `GET` (or `HEAD` in head mode) and return the raw
/// response body, for the non-JSON output formats.
///
/// Adds the same auth / schema headers, retry policy and error parsing as
/// [`execute_rest_with_token`]. On failure the error is paired with the HTTP
/// status (`0` when no response was received).
#[allow(clippy::too_many_arguments)]
#[tracing::instrument(
    name = "postgrest.request",
    skip_all,
    fields(table = %parts.table, status = tracing::field::Empty)
)]
pub(crate) async fn execute_rest_raw(
    http: &HttpClient,
    url: &str,
    mut headers: HeaderMap,
    api_key: &str,
    access_token: Option<&str>,
    schema: &str,
    parts: &SqlParts,
) -> Result<RawRestResponse, (u16, SupabaseError)> {
    let method = if parts.head {
        reqwest::Method::HEAD
    } else {
        reqwest::Method::GET
    };
    let resolved_token = resolve_rest_access_token(http, access_token)
        .await
        .map_err(|e| (0, e))?;
    apply_standard_headers(
        &mut headers,
        http.default_headers(),
        &method,
        api_key,
        resolved_token.as_deref(),
        schema,
        parts,
    )
    .map_err(|e| (0, e))?;

    tracing::debug!("Executing PostgREST request");

    let request = http.request(method, url).headers(headers);
    let response = send_rest(http, request, parts.retry)
        .await
        .map_err(|e| (0, SupabaseError::from(e)))?;

    let status = response.status().as_u16();
    tracing::Span::current().record("status", status);
    let count = parse_count_from_headers(response.headers());

    if parts.head {
        if (200..300).contains(&status) {
            return Ok(RawRestResponse {
                status,
                count,
                body: String::new(),
            });
        }
        return Err((
            status,
            SupabaseError::postgrest(
                status,
                format!("HEAD request failed with status {}", status),
                None,
            ),
        ));
    }

    if status >= 400 {
        let err_bytes = supabase_client_core::http::read_error_body(response).await;
        let err_text = String::from_utf8_lossy(&err_bytes);
        return Err((status, parse_error(status, &err_text)));
    }
    let body = response
        .text()
        .await
        .map_err(|e| (status, SupabaseError::from(e)))?;
    Ok(RawRestResponse {
        status,
        count,
        body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::{HeaderMap, HeaderValue};
    use serde_json::json;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    // ---- parse_count_from_headers ----

    #[test]
    fn test_parse_count_range_format() {
        let mut headers = HeaderMap::new();
        headers.insert("content-range", HeaderValue::from_static("0-9/100"));
        assert_eq!(parse_count_from_headers(&headers), Some(100));
    }

    #[test]
    fn test_parse_count_star_range_format() {
        let mut headers = HeaderMap::new();
        headers.insert("content-range", HeaderValue::from_static("*/42"));
        assert_eq!(parse_count_from_headers(&headers), Some(42));
    }

    #[test]
    fn test_parse_count_star_count() {
        let mut headers = HeaderMap::new();
        headers.insert("content-range", HeaderValue::from_static("0-9/*"));
        assert_eq!(parse_count_from_headers(&headers), None);
    }

    #[test]
    fn test_parse_count_no_header() {
        let headers = HeaderMap::new();
        assert_eq!(parse_count_from_headers(&headers), None);
    }

    #[test]
    fn test_parse_count_no_slash() {
        let mut headers = HeaderMap::new();
        headers.insert("content-range", HeaderValue::from_static("0-9"));
        assert_eq!(parse_count_from_headers(&headers), None);
    }

    #[test]
    fn test_parse_count_invalid_number() {
        let mut headers = HeaderMap::new();
        headers.insert("content-range", HeaderValue::from_static("0-9/abc"));
        assert_eq!(parse_count_from_headers(&headers), None);
    }

    #[test]
    fn test_parse_count_large_number() {
        let mut headers = HeaderMap::new();
        headers.insert("content-range", HeaderValue::from_static("0-99/1000000"));
        assert_eq!(parse_count_from_headers(&headers), Some(1_000_000));
    }

    // ---- parse_error_response ----

    #[test]
    fn test_parse_error_response_valid_json() {
        let body = r#"{"message":"Row not found","code":"PGRST116","details":null,"hint":null}"#;
        let resp: SupabaseResponse<JsonValue> = parse_error_response(404, body);
        assert!(resp.is_err());
        match resp.error.as_ref().unwrap() {
            SupabaseError::PostgRest {
                status,
                message,
                code,
                ..
            } => {
                assert_eq!(*status, 404);
                assert_eq!(message, "Row not found");
                assert_eq!(code.as_deref(), Some("PGRST116"));
            }
            other => panic!("Expected PostgRest error, got {:?}", other),
        }
    }

    #[test]
    fn test_parse_error_response_valid_json_no_code() {
        let body = r#"{"message":"Something went wrong"}"#;
        let resp: SupabaseResponse<JsonValue> = parse_error_response(500, body);
        assert!(resp.is_err());
        match resp.error.as_ref().unwrap() {
            SupabaseError::PostgRest {
                status,
                message,
                code,
                ..
            } => {
                assert_eq!(*status, 500);
                assert_eq!(message, "Something went wrong");
                assert!(code.is_none());
            }
            other => panic!("Expected PostgRest error, got {:?}", other),
        }
    }

    #[test]
    fn test_parse_error_response_no_message_field() {
        let body = r#"{"error":"some error"}"#;
        let resp: SupabaseResponse<JsonValue> = parse_error_response(400, body);
        assert!(resp.is_err());
        match resp.error.as_ref().unwrap() {
            SupabaseError::PostgRest { message, .. } => {
                assert_eq!(message, "Unknown error");
            }
            other => panic!("Expected PostgRest error, got {:?}", other),
        }
    }

    #[test]
    fn test_parse_error_response_invalid_json() {
        let body = "this is not json";
        let resp: SupabaseResponse<JsonValue> = parse_error_response(500, body);
        assert!(resp.is_err());
        match resp.error.as_ref().unwrap() {
            SupabaseError::PostgRest {
                status,
                message,
                code,
                ..
            } => {
                assert_eq!(*status, 500);
                assert_eq!(message, "this is not json");
                assert!(code.is_none());
            }
            other => panic!("Expected PostgRest error, got {:?}", other),
        }
    }

    // ---- execute_rest via wiremock ----

    fn make_select_parts(table: &str) -> SqlParts {
        SqlParts::new(SqlOperation::Select, "public", table)
    }

    #[tokio::test]
    async fn test_execute_rest_select_json_array() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/rest/v1/users"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!([{"id": 1, "name": "Alice"}, {"id": 2, "name": "Bob"}])),
            )
            .mount(&mock_server)
            .await;

        let http = supabase_client_core::HttpClient::new(reqwest::Client::new());
        let url = format!("{}/rest/v1/users", mock_server.uri());
        let headers = HeaderMap::new();
        let parts = make_select_parts("users");

        let resp: SupabaseResponse<JsonValue> = execute_rest(
            &http,
            reqwest::Method::GET,
            &url,
            headers,
            None,
            "test-key",
            "public",
            &parts,
        )
        .await;

        assert!(resp.is_ok());
        assert_eq!(resp.data.len(), 2);
        assert_eq!(resp.data[0]["id"], 1);
        assert_eq!(resp.data[0]["name"], "Alice");
        assert_eq!(resp.data[1]["id"], 2);
        assert_eq!(resp.data[1]["name"], "Bob");
    }

    #[tokio::test]
    async fn test_execute_rest_select_single_object() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/rest/v1/users"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"id": 1, "name": "Alice"})),
            )
            .mount(&mock_server)
            .await;

        let http = supabase_client_core::HttpClient::new(reqwest::Client::new());
        let url = format!("{}/rest/v1/users", mock_server.uri());
        let headers = HeaderMap::new();
        let mut parts = make_select_parts("users");
        parts.single = true;

        let resp: SupabaseResponse<JsonValue> = execute_rest(
            &http,
            reqwest::Method::GET,
            &url,
            headers,
            None,
            "test-key",
            "public",
            &parts,
        )
        .await;

        assert!(resp.is_ok());
        assert_eq!(resp.data.len(), 1);
        assert_eq!(resp.data[0]["id"], 1);
        assert_eq!(resp.data[0]["name"], "Alice");
    }

    #[tokio::test]
    async fn test_execute_rest_head_with_count() {
        let mock_server = MockServer::start().await;
        Mock::given(method("HEAD"))
            .and(path("/rest/v1/users"))
            .respond_with(ResponseTemplate::new(200).insert_header("content-range", "0-9/42"))
            .mount(&mock_server)
            .await;

        let http = supabase_client_core::HttpClient::new(reqwest::Client::new());
        let url = format!("{}/rest/v1/users", mock_server.uri());
        let headers = HeaderMap::new();
        let mut parts = make_select_parts("users");
        parts.head = true;

        let resp: SupabaseResponse<JsonValue> = execute_rest(
            &http,
            reqwest::Method::HEAD,
            &url,
            headers,
            None,
            "test-key",
            "public",
            &parts,
        )
        .await;

        assert!(resp.is_ok());
        assert!(resp.data.is_empty());
        assert_eq!(resp.count, Some(42));
    }

    #[tokio::test]
    async fn test_execute_rest_head_error_status() {
        let mock_server = MockServer::start().await;
        Mock::given(method("HEAD"))
            .and(path("/rest/v1/users"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&mock_server)
            .await;

        let http = supabase_client_core::HttpClient::new(reqwest::Client::new());
        let url = format!("{}/rest/v1/users", mock_server.uri());
        let headers = HeaderMap::new();
        let mut parts = make_select_parts("users");
        parts.head = true;

        let resp: SupabaseResponse<JsonValue> = execute_rest(
            &http,
            reqwest::Method::HEAD,
            &url,
            headers,
            None,
            "test-key",
            "public",
            &parts,
        )
        .await;

        assert!(resp.is_err());
        match resp.error.as_ref().unwrap() {
            SupabaseError::PostgRest { status, .. } => {
                assert_eq!(*status, 401);
            }
            other => panic!("Expected PostgRest error, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn test_execute_rest_4xx_error_json_body() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/rest/v1/users"))
            .respond_with(
                ResponseTemplate::new(400)
                    .set_body_json(json!({"message": "Bad request", "code": "42703"})),
            )
            .mount(&mock_server)
            .await;

        let http = supabase_client_core::HttpClient::new(reqwest::Client::new());
        let url = format!("{}/rest/v1/users", mock_server.uri());
        let headers = HeaderMap::new();
        let parts = make_select_parts("users");

        let resp: SupabaseResponse<JsonValue> = execute_rest(
            &http,
            reqwest::Method::GET,
            &url,
            headers,
            None,
            "test-key",
            "public",
            &parts,
        )
        .await;

        assert!(resp.is_err());
        match resp.error.as_ref().unwrap() {
            SupabaseError::PostgRest {
                status,
                message,
                code,
                ..
            } => {
                assert_eq!(*status, 400);
                assert_eq!(message, "Bad request");
                assert_eq!(code.as_deref(), Some("42703"));
            }
            other => panic!("Expected PostgRest error, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn test_execute_rest_204_no_content() {
        let mock_server = MockServer::start().await;
        Mock::given(method("DELETE"))
            .and(path("/rest/v1/users"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&mock_server)
            .await;

        let http = supabase_client_core::HttpClient::new(reqwest::Client::new());
        let url = format!("{}/rest/v1/users", mock_server.uri());
        let headers = HeaderMap::new();
        let mut parts = SqlParts::new(SqlOperation::Delete, "public", "users");
        // No returning - expect 204
        parts.returning = None;

        let resp: SupabaseResponse<JsonValue> = execute_rest(
            &http,
            reqwest::Method::DELETE,
            &url,
            headers,
            None,
            "test-key",
            "public",
            &parts,
        )
        .await;

        assert!(resp.is_ok());
        assert!(resp.data.is_empty());
    }

    #[tokio::test]
    async fn test_execute_rest_empty_body_response() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/rest/v1/users"))
            .respond_with(ResponseTemplate::new(200).set_body_string(""))
            .mount(&mock_server)
            .await;

        let http = supabase_client_core::HttpClient::new(reqwest::Client::new());
        let url = format!("{}/rest/v1/users", mock_server.uri());
        let headers = HeaderMap::new();
        let parts = SqlParts::new(SqlOperation::Insert, "public", "users");

        let resp: SupabaseResponse<JsonValue> = execute_rest(
            &http,
            reqwest::Method::POST,
            &url,
            headers,
            None,
            "test-key",
            "public",
            &parts,
        )
        .await;

        assert!(resp.is_ok());
        assert!(resp.data.is_empty());
    }

    #[tokio::test]
    async fn test_execute_rest_insert_returns_created_status() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/rest/v1/users"))
            .respond_with(
                ResponseTemplate::new(201).set_body_json(json!([{"id": 1, "name": "Alice"}])),
            )
            .mount(&mock_server)
            .await;

        let http = supabase_client_core::HttpClient::new(reqwest::Client::new());
        let url = format!("{}/rest/v1/users", mock_server.uri());
        let headers = HeaderMap::new();
        let parts = SqlParts::new(SqlOperation::Insert, "public", "users");

        let resp: SupabaseResponse<JsonValue> = execute_rest(
            &http,
            reqwest::Method::POST,
            &url,
            headers,
            None,
            "test-key",
            "public",
            &parts,
        )
        .await;

        assert!(resp.is_ok());
        assert_eq!(resp.data.len(), 1);
        assert_eq!(resp.status, supabase_client_core::StatusCode::Created);
    }

    #[tokio::test]
    async fn test_execute_rest_with_count_header() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/rest/v1/users"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!([{"id": 1}]))
                    .insert_header("content-range", "0-0/25"),
            )
            .mount(&mock_server)
            .await;

        let http = supabase_client_core::HttpClient::new(reqwest::Client::new());
        let url = format!("{}/rest/v1/users", mock_server.uri());
        let headers = HeaderMap::new();
        let parts = make_select_parts("users");

        let resp: SupabaseResponse<JsonValue> = execute_rest(
            &http,
            reqwest::Method::GET,
            &url,
            headers,
            None,
            "test-key",
            "public",
            &parts,
        )
        .await;

        assert!(resp.is_ok());
        assert_eq!(resp.count, Some(25));
    }

    #[tokio::test]
    async fn test_execute_rest_sets_auth_headers() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/rest/v1/users"))
            .and(wiremock::matchers::header("apikey", "my-secret-key"))
            .and(wiremock::matchers::header(
                "Authorization",
                "Bearer my-secret-key",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
            .mount(&mock_server)
            .await;

        let http = supabase_client_core::HttpClient::new(reqwest::Client::new());
        let url = format!("{}/rest/v1/users", mock_server.uri());
        let headers = HeaderMap::new();
        let parts = make_select_parts("users");

        let resp: SupabaseResponse<JsonValue> = execute_rest(
            &http,
            reqwest::Method::GET,
            &url,
            headers,
            None,
            "my-secret-key",
            "public",
            &parts,
        )
        .await;

        assert!(resp.is_ok());
    }

    #[tokio::test]
    async fn test_execute_rest_non_public_schema_sets_profile() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/rest/v1/users"))
            .and(wiremock::matchers::header(
                "Accept-Profile",
                "custom_schema",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
            .mount(&mock_server)
            .await;

        let http = supabase_client_core::HttpClient::new(reqwest::Client::new());
        let url = format!("{}/rest/v1/users", mock_server.uri());
        let headers = HeaderMap::new();
        let parts = make_select_parts("users");

        let resp: SupabaseResponse<JsonValue> = execute_rest(
            &http,
            reqwest::Method::GET,
            &url,
            headers,
            None,
            "key",
            "custom_schema",
            &parts,
        )
        .await;

        assert!(resp.is_ok());
    }

    #[tokio::test]
    async fn test_execute_rest_with_body() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/rest/v1/users"))
            .and(wiremock::matchers::body_json(json!({"name": "Alice"})))
            .respond_with(
                ResponseTemplate::new(201).set_body_json(json!([{"id": 1, "name": "Alice"}])),
            )
            .mount(&mock_server)
            .await;

        let http = supabase_client_core::HttpClient::new(reqwest::Client::new());
        let url = format!("{}/rest/v1/users", mock_server.uri());
        let headers = HeaderMap::new();
        let parts = SqlParts::new(SqlOperation::Insert, "public", "users");

        let resp: SupabaseResponse<JsonValue> = execute_rest(
            &http,
            reqwest::Method::POST,
            &url,
            headers,
            Some(json!({"name": "Alice"})),
            "key",
            "public",
            &parts,
        )
        .await;

        assert!(resp.is_ok());
        assert_eq!(resp.data.len(), 1);
    }

    #[tokio::test]
    async fn test_execute_rest_maybe_single_with_one_row() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/rest/v1/users"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([{"id": 1}])))
            .mount(&mock_server)
            .await;

        let http = supabase_client_core::HttpClient::new(reqwest::Client::new());
        let url = format!("{}/rest/v1/users", mock_server.uri());
        let headers = HeaderMap::new();
        let mut parts = make_select_parts("users");
        parts.maybe_single = true;

        let resp: SupabaseResponse<JsonValue> = execute_rest(
            &http,
            reqwest::Method::GET,
            &url,
            headers,
            None,
            "key",
            "public",
            &parts,
        )
        .await;

        assert!(resp.is_ok());
        assert_eq!(resp.data.len(), 1);
    }

    #[tokio::test]
    async fn test_execute_rest_maybe_single_with_multiple_rows_errors() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/rest/v1/users"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!([{"id": 1}, {"id": 2}, {"id": 3}])),
            )
            .mount(&mock_server)
            .await;

        let http = supabase_client_core::HttpClient::new(reqwest::Client::new());
        let url = format!("{}/rest/v1/users", mock_server.uri());
        let headers = HeaderMap::new();
        let mut parts = make_select_parts("users");
        parts.maybe_single = true;

        let resp: SupabaseResponse<JsonValue> = execute_rest(
            &http,
            reqwest::Method::GET,
            &url,
            headers,
            None,
            "key",
            "public",
            &parts,
        )
        .await;

        assert!(resp.is_err());
        assert!(matches!(
            resp.error.as_ref().unwrap(),
            SupabaseError::MultipleRows(3)
        ));
    }

    #[tokio::test]
    async fn test_execute_rest_scalar_response() {
        // When PostgREST returns a bare scalar (e.g., from an RPC function),
        // the parser falls through to the single-object parse path since
        // serde_json::Value can parse any valid JSON. The result is a Vec
        // containing the scalar value directly.
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/rest/v1/my_func"))
            .respond_with(ResponseTemplate::new(200).set_body_string("42"))
            .mount(&mock_server)
            .await;

        let http = supabase_client_core::HttpClient::new(reqwest::Client::new());
        let url = format!("{}/rest/v1/my_func", mock_server.uri());
        let headers = HeaderMap::new();
        let parts = make_select_parts("my_func");

        let resp: SupabaseResponse<JsonValue> = execute_rest(
            &http,
            reqwest::Method::GET,
            &url,
            headers,
            None,
            "key",
            "public",
            &parts,
        )
        .await;

        assert!(resp.is_ok());
        assert_eq!(resp.data.len(), 1);
        // serde_json::Value parses "42" as Number(42) in the single-object fallback
        assert_eq!(resp.data[0], serde_json::json!(42));
    }

    // ---- header validation ----

    #[tokio::test]
    async fn test_execute_rest_invalid_api_key_returns_config_error() {
        let http = supabase_client_core::HttpClient::new(reqwest::Client::new());
        let parts = make_select_parts("users");

        let resp: SupabaseResponse<JsonValue> = execute_rest(
            &http,
            reqwest::Method::GET,
            "http://127.0.0.1:1/rest/v1/users",
            HeaderMap::new(),
            None,
            "bad\nkey",
            "public",
            &parts,
        )
        .await;

        assert!(resp.is_err());
        match resp.error {
            Some(SupabaseError::Config(msg)) => assert!(msg.contains("apikey"), "{}", msg),
            other => panic!("expected Config error, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn test_execute_rest_invalid_schema_returns_config_error() {
        let http = supabase_client_core::HttpClient::new(reqwest::Client::new());
        let parts = make_select_parts("users");

        let resp: SupabaseResponse<JsonValue> = execute_rest(
            &http,
            reqwest::Method::GET,
            "http://127.0.0.1:1/rest/v1/users",
            HeaderMap::new(),
            None,
            "test-key",
            "bad\nschema",
            &parts,
        )
        .await;

        assert!(resp.is_err());
        match resp.error {
            Some(SupabaseError::Config(msg)) => assert!(msg.contains("Accept-Profile"), "{}", msg),
            other => panic!("expected Config error, got {:?}", other),
        }
    }
}
