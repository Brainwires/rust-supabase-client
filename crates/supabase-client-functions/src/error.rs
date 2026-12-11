use std::fmt;

use reqwest::header::HeaderMap;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use supabase_client_core::SupabaseError;

/// Error response format from Supabase Edge Functions.
#[derive(Debug, Clone, Deserialize)]
pub struct FunctionsApiErrorResponse {
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
}

impl FunctionsApiErrorResponse {
    /// Extract the most informative error message from the response.
    pub fn error_message(&self) -> String {
        self.message
            .as_deref()
            .or(self.error.as_deref())
            .unwrap_or("Unknown error")
            .to_string()
    }
}

/// The response behind a [`FunctionsError::HttpError`] or
/// [`FunctionsError::RelayError`] (functions-js `error.context`).
///
/// Holds the status, every response header (repeated headers such as
/// `set-cookie` are kept) and the body, truncated to
/// [`MAX_ERROR_BODY_BYTES`](supabase_client_core::http::MAX_ERROR_BODY_BYTES).
///
/// `Debug` output lists header names only, not their values.
#[derive(Clone)]
pub struct FunctionsErrorContext {
    status: u16,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl fmt::Debug for FunctionsErrorContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.headers.keys().map(|k| k.as_str()).collect();
        f.debug_struct("FunctionsErrorContext")
            .field("status", &self.status)
            .field("headers", &names)
            .field("body_len", &self.body.len())
            .finish()
    }
}

impl FunctionsErrorContext {
    pub(crate) fn new(status: u16, headers: HeaderMap, body: Vec<u8>) -> Self {
        Self {
            status,
            headers,
            body,
        }
    }

    /// HTTP status code.
    pub fn status(&self) -> u16 {
        self.status
    }

    /// All response headers, including repeated ones.
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// The first value of a header (case-insensitive), if it is valid UTF-8.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    /// Every value of a header (case-insensitive) that is valid UTF-8.
    pub fn header_all(&self, name: &str) -> Vec<&str> {
        self.headers
            .get_all(name)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect()
    }

    /// The raw (possibly truncated) response body.
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// Deserialize the response body as JSON.
    pub fn json<T: DeserializeOwned>(&self) -> Result<T, FunctionsError> {
        serde_json::from_slice(&self.body).map_err(FunctionsError::from)
    }

    /// The response body as text. Invalid UTF-8 (including a code point cut
    /// by truncation) is replaced with U+FFFD.
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// Edge Functions-specific errors.
#[derive(Debug, thiserror::Error)]
pub enum FunctionsError {
    /// HTTP transport error from reqwest: the request could not be sent or
    /// the response could not be read, including timeouts
    /// (JS: FunctionsFetchError). See [`is_fetch_error`](Self::is_fetch_error).
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),

    /// Function returned non-2xx status (JS: FunctionsHttpError).
    ///
    /// `context` holds the response headers and body.
    #[error("Functions HTTP error ({status}): {message}")]
    HttpError {
        status: u16,
        message: String,
        context: Box<FunctionsErrorContext>,
    },

    /// Relay/infrastructure error, detected via `x-relay-error: true` header (JS: FunctionsRelayError).
    ///
    /// `context` holds the response headers and body.
    #[error("Functions relay error ({status}): {message}")]
    RelayError {
        status: u16,
        message: String,
        context: Box<FunctionsErrorContext>,
    },

    /// Invalid configuration (missing URL or key).
    #[error("Invalid functions configuration: {0}")]
    InvalidConfig(String),

    /// JSON serialization/deserialization error.
    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    /// URL parsing error.
    #[error("URL parse error: {0}")]
    UrlParse(#[from] url::ParseError),

    /// The function name contains an empty, `.` or `..` path segment.
    #[error("Invalid function name: {0:?}")]
    InvalidFunctionName(String),

    /// The response body is larger than the configured limit.
    #[error("Response body exceeds the {limit} byte limit")]
    ResponseTooLarge { limit: u64 },
}

impl FunctionsError {
    /// The response behind an [`HttpError`](Self::HttpError) or
    /// [`RelayError`](Self::RelayError) (functions-js `error.context`).
    pub fn context(&self) -> Option<&FunctionsErrorContext> {
        match self {
            Self::HttpError { context, .. } | Self::RelayError { context, .. } => Some(context),
            _ => None,
        }
    }

    /// The HTTP status of an [`HttpError`](Self::HttpError) or
    /// [`RelayError`](Self::RelayError).
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::HttpError { status, .. } | Self::RelayError { status, .. } => Some(*status),
            _ => None,
        }
    }

    /// `true` if the request failed in transport (could not be sent, or the
    /// response could not be read) rather than with an HTTP status
    /// (functions-js `FunctionsFetchError`).
    pub fn is_fetch_error(&self) -> bool {
        matches!(self, Self::Http(_))
    }

    /// `true` if the request timed out (see [`InvokeOptions::timeout`](crate::InvokeOptions::timeout)).
    pub fn is_timeout(&self) -> bool {
        matches!(self, Self::Http(e) if e.is_timeout())
    }
}

impl From<FunctionsError> for SupabaseError {
    fn from(err: FunctionsError) -> Self {
        SupabaseError::Functions(err.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(status: u16) -> Box<FunctionsErrorContext> {
        Box::new(FunctionsErrorContext::new(
            status,
            HeaderMap::new(),
            Vec::new(),
        ))
    }

    #[test]
    fn error_display_http_error() {
        let err = FunctionsError::HttpError {
            status: 400,
            message: "Bad Request".into(),
            context: ctx(400),
        };
        assert_eq!(err.to_string(), "Functions HTTP error (400): Bad Request");
    }

    #[test]
    fn error_display_relay_error() {
        let err = FunctionsError::RelayError {
            status: 502,
            message: "Function not found".into(),
            context: ctx(502),
        };
        assert_eq!(
            err.to_string(),
            "Functions relay error (502): Function not found"
        );
    }

    #[test]
    fn error_display_invalid_config() {
        let err = FunctionsError::InvalidConfig("missing url".into());
        assert_eq!(
            err.to_string(),
            "Invalid functions configuration: missing url"
        );
    }

    #[test]
    fn error_converts_to_supabase_error() {
        let err = FunctionsError::HttpError {
            status: 500,
            message: "Internal".into(),
            context: ctx(500),
        };
        let supa: SupabaseError = err.into();
        match supa {
            SupabaseError::Functions(msg) => assert!(msg.contains("Internal")),
            other => panic!("Expected Functions variant, got: {:?}", other),
        }
    }

    #[test]
    fn error_context_helpers() {
        let mut headers = HeaderMap::new();
        headers.append("set-cookie", "a=1".parse().unwrap());
        headers.append("set-cookie", "b=2".parse().unwrap());
        headers.insert("content-type", "application/json".parse().unwrap());
        let err = FunctionsError::HttpError {
            status: 422,
            message: "bad".into(),
            context: Box::new(FunctionsErrorContext::new(
                422,
                headers,
                br#"{"code":"E1"}"#.to_vec(),
            )),
        };
        assert_eq!(err.status(), Some(422));
        assert!(!err.is_fetch_error());
        let ctx = err.context().unwrap();
        assert_eq!(ctx.status(), 422);
        assert_eq!(ctx.header("Content-Type"), Some("application/json"));
        assert_eq!(ctx.header_all("set-cookie"), ["a=1", "b=2"]);
        let v: serde_json::Value = ctx.json().unwrap();
        assert_eq!(v["code"], "E1");
        assert_eq!(ctx.text(), r#"{"code":"E1"}"#);
        let dbg = format!("{:?}", ctx);
        assert!(!dbg.contains("a=1"), "{}", dbg);
        assert!(FunctionsError::InvalidConfig("x".into())
            .context()
            .is_none());
    }

    #[test]
    fn api_error_response_deserialization() {
        let json = r#"{"error":"not_found","message":"Function not found"}"#;
        let resp: FunctionsApiErrorResponse = serde_json::from_str(json).unwrap();
        assert_eq!(resp.error.as_deref(), Some("not_found"));
        assert_eq!(resp.message.as_deref(), Some("Function not found"));
        assert_eq!(resp.error_message(), "Function not found");
    }

    #[test]
    fn api_error_response_fallback_to_error() {
        let json = r#"{"error":"Something went wrong"}"#;
        let resp: FunctionsApiErrorResponse = serde_json::from_str(json).unwrap();
        assert_eq!(resp.error_message(), "Something went wrong");
    }

    #[test]
    fn api_error_response_unknown() {
        let json = r#"{}"#;
        let resp: FunctionsApiErrorResponse = serde_json::from_str(json).unwrap();
        assert_eq!(resp.error_message(), "Unknown error");
    }
}
