use serde::Deserialize;
use supabase_client_core::SupabaseError;

/// Error response format from the Supabase Storage API.
#[derive(Debug, Clone, Deserialize)]
pub struct StorageApiErrorResponse {
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
    /// Machine-readable error code (e.g. `"NoSuchKey"`, `"NoSuchBucket"`).
    /// Current storage servers send it alongside `error`; older ones only
    /// send `error`.
    #[serde(default)]
    pub code: Option<String>,
    /// The storage server sends this as a string (`"404"`) or a number,
    /// depending on version, so it is kept as raw JSON.
    #[serde(default, rename = "statusCode")]
    pub status_code: Option<serde_json::Value>,
}

impl StorageApiErrorResponse {
    /// The `statusCode` field as text, whether it was sent as a string or a number.
    pub fn status_code_str(&self) -> Option<String> {
        match self.status_code.as_ref()? {
            serde_json::Value::String(s) => Some(s.clone()),
            serde_json::Value::Null => None,
            other => Some(other.to_string()),
        }
    }

    /// The machine-readable error code: the `code` field, or the `error`
    /// field when the server sent no `code`.
    pub fn error_code(&self) -> Option<String> {
        self.code.clone().or_else(|| self.error.clone())
    }

    /// Extract the most informative error message from the response.
    pub fn error_message(&self) -> String {
        self.message
            .as_deref()
            .or(self.error.as_deref())
            .unwrap_or("Unknown error")
            .to_string()
    }
}

/// Storage-specific errors.
#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    /// HTTP transport error from reqwest.
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),

    /// Storage API returned an error response.
    ///
    /// `status` is the HTTP status. `code` is the server's machine-readable
    /// error code: its `code` field, or its `error` field when there is no
    /// `code` (e.g. `"Duplicate"`, `"NoSuchKey"`, `"not_found"`), and
    /// `status_code` its `statusCode` field (sent as text, e.g. `"409"`),
    /// when the body was a JSON error object.
    #[error("Storage API error ({status}): {message}")]
    Api {
        status: u16,
        message: String,
        code: Option<String>,
        status_code: Option<String>,
    },

    /// Invalid configuration (missing URL or key).
    #[error("Invalid storage configuration: {0}")]
    InvalidConfig(String),

    /// JSON serialization/deserialization error.
    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    /// URL parsing error.
    #[error("URL parse error: {0}")]
    UrlParse(#[from] url::ParseError),

    /// A bucket id or object path is not usable in a URL (empty, `.`/`..`
    /// segments, or a `/` in a bucket id).
    #[error("Invalid storage path: {0}")]
    InvalidPath(String),

    /// Reading a local file for an upload failed.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// The response body is larger than the configured download limit.
    #[error("Response body exceeds the {limit} byte limit")]
    ResponseTooLarge { limit: u64 },
}

impl StorageError {
    /// An [`Api`](StorageError::Api) error with only a status and message.
    pub(crate) fn api(status: u16, message: impl Into<String>) -> Self {
        StorageError::Api {
            status,
            message: message.into(),
            code: None,
            status_code: None,
        }
    }

    /// The server's error code (its `code` field, else its `error` field) for an
    /// [`Api`](StorageError::Api) error.
    pub fn code(&self) -> Option<&str> {
        match self {
            StorageError::Api { code, .. } => code.as_deref(),
            _ => None,
        }
    }

    /// The HTTP status of an [`Api`](StorageError::Api) error.
    pub fn status(&self) -> Option<u16> {
        match self {
            StorageError::Api { status, .. } => Some(*status),
            _ => None,
        }
    }
}

impl From<StorageError> for SupabaseError {
    fn from(err: StorageError) -> Self {
        SupabaseError::Storage(err.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_display_api() {
        let err = StorageError::api(404, "Not found");
        assert_eq!(err.to_string(), "Storage API error (404): Not found");
        assert_eq!(err.status(), Some(404));
        assert_eq!(err.code(), None);
    }

    #[test]
    fn error_display_invalid_config() {
        let err = StorageError::InvalidConfig("missing url".into());
        assert_eq!(
            err.to_string(),
            "Invalid storage configuration: missing url"
        );
    }

    #[test]
    fn error_converts_to_supabase_error() {
        let err = StorageError::api(500, "Internal");
        let supa: SupabaseError = err.into();
        match supa {
            SupabaseError::Storage(msg) => assert!(msg.contains("Internal")),
            other => panic!("Expected Storage variant, got: {:?}", other),
        }
    }

    #[test]
    fn api_error_response_deserialization() {
        let json = r#"{"error":"Bucket not found","message":"The resource was not found","statusCode":"404"}"#;
        let resp: StorageApiErrorResponse = serde_json::from_str(json).unwrap();
        assert_eq!(resp.error.as_deref(), Some("Bucket not found"));
        assert_eq!(resp.message.as_deref(), Some("The resource was not found"));
        assert_eq!(resp.status_code_str().as_deref(), Some("404"));
        // message takes priority
        assert_eq!(resp.error_message(), "The resource was not found");
    }

    #[test]
    fn api_error_response_numeric_status_code() {
        let json = r#"{"error":"not_found","message":"Object not found","statusCode":404}"#;
        let resp: StorageApiErrorResponse = serde_json::from_str(json).unwrap();
        assert_eq!(resp.status_code_str().as_deref(), Some("404"));
        assert_eq!(resp.error_message(), "Object not found");
    }

    #[test]
    fn api_error_response_code_field() {
        let json = r#"{"statusCode":"404","code":"NoSuchKey","error":"not_found","message":"Object not found"}"#;
        let resp: StorageApiErrorResponse = serde_json::from_str(json).unwrap();
        assert_eq!(resp.error_code().as_deref(), Some("NoSuchKey"));
        let old: StorageApiErrorResponse =
            serde_json::from_str(r#"{"error":"not_found","message":"x"}"#).unwrap();
        assert_eq!(old.code, None);
        assert_eq!(old.error_code().as_deref(), Some("not_found"));
    }

    #[test]
    fn api_error_response_fallback_to_error() {
        let json = r#"{"error":"Something went wrong"}"#;
        let resp: StorageApiErrorResponse = serde_json::from_str(json).unwrap();
        assert_eq!(resp.error_message(), "Something went wrong");
    }

    #[test]
    fn api_error_response_unknown() {
        let json = r#"{}"#;
        let resp: StorageApiErrorResponse = serde_json::from_str(json).unwrap();
        assert_eq!(resp.error_message(), "Unknown error");
    }
}
