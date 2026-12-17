use std::error::Error as StdError;
use std::fmt;

/// A boxed error source, as held by [`SupabaseError::Database`] and
/// [`SupabaseError::Http`].
pub type BoxError = Box<dyn StdError + Send + Sync + 'static>;

/// Errors of the core client and the PostgREST query builder.
///
/// Service crates have their own error types (`AuthError`, `StorageError`,
/// ...); `supabase_client_sdk::Error` unifies them. The enum is
/// `#[non_exhaustive]`: match with a wildcard arm.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SupabaseError {
    /// A direct-SQL (sqlx) error. With the `direct-sql` feature the source is
    /// a boxed `sqlx::Error` (downcast it to inspect); without the feature
    /// this variant is never produced.
    #[error("Database error: {0}")]
    Database(#[source] BoxError),

    /// PostgREST answered with an error status.
    #[error("PostgREST error ({status}): {message}")]
    PostgRest {
        /// HTTP status code of the response.
        status: u16,
        /// Error message returned by PostgREST.
        message: String,
        /// PostgREST / PostgreSQL error code (e.g. `PGRST116`, `23505`).
        code: Option<String>,
        /// W3C 32-hex `trace_id` attached to the failed request, if any.
        trace_id: Option<String>,
    },

    /// The HTTP request failed in transport, or the client could not be
    /// built. `status` is set when a response was received.
    #[error("HTTP error{}: {message}", status.map(|s| format!(" ({s})")).unwrap_or_default())]
    Http {
        /// HTTP status code, when a response was received.
        status: Option<u16>,
        /// Description of the failure.
        message: String,
        /// The underlying `reqwest::Error`, when there is one.
        #[source]
        source: Option<BoxError>,
        /// W3C 32-hex `trace_id` attached to the failed request, if any.
        trace_id: Option<String>,
    },

    /// The query builder was used incorrectly (invalid or missing parts).
    #[error("Query builder error: {0}")]
    QueryBuilder(String),

    /// Serializing a request or deserializing a response failed.
    #[error("Serialization error: {0}")]
    Serialization(String),

    /// A single-row query (`single()`) returned no rows.
    #[error("Expected exactly one row, but got none")]
    NoRows,

    /// A single-row query returned more than one row (carries the count).
    #[error("Expected at most one row, but got {0}")]
    MultipleRows(usize),

    /// The client configuration is invalid.
    #[error("Configuration error: {0}")]
    Config(String),
}

impl SupabaseError {
    /// Creates a [`QueryBuilder`](Self::QueryBuilder) error.
    pub fn query_builder(msg: impl Into<String>) -> Self {
        Self::QueryBuilder(msg.into())
    }

    /// Creates a [`Serialization`](Self::Serialization) error.
    pub fn serialization(msg: impl Into<String>) -> Self {
        Self::Serialization(msg.into())
    }

    /// Creates a [`Config`](Self::Config) error.
    pub fn config(msg: impl Into<String>) -> Self {
        Self::Config(msg.into())
    }

    /// Creates a [`PostgRest`](Self::PostgRest) error.
    pub fn postgrest(status: u16, message: impl Into<String>, code: Option<String>) -> Self {
        Self::PostgRest {
            status,
            message: message.into(),
            code,
            trace_id: None,
        }
    }

    /// An [`Http`](Self::Http) error with a message and no source.
    pub fn http(msg: impl Into<String>) -> Self {
        Self::Http {
            status: None,
            message: msg.into(),
            source: None,
            trace_id: None,
        }
    }

    /// Attach a W3C `trace_id` to a [`PostgRest`](Self::PostgRest) or
    /// [`Http`](Self::Http) error.
    pub fn with_trace_id(mut self, id: impl Into<String>) -> Self {
        let id = Some(id.into());
        match &mut self {
            Self::PostgRest { trace_id, .. } | Self::Http { trace_id, .. } => *trace_id = id,
            _ => {}
        }
        self
    }

    /// The W3C 32-hex `trace_id` associated with the failed request, if any.
    pub fn trace_id(&self) -> Option<&str> {
        match self {
            Self::PostgRest { trace_id, .. } | Self::Http { trace_id, .. } => trace_id.as_deref(),
            _ => None,
        }
    }

    /// A [`Database`](Self::Database) error wrapping `err`.
    pub fn database(err: impl StdError + Send + Sync + 'static) -> Self {
        Self::Database(Box::new(err))
    }

    /// The HTTP status behind this error, for [`PostgRest`](Self::PostgRest)
    /// and [`Http`](Self::Http) errors that got a response.
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::PostgRest { status, .. } => Some(*status),
            Self::Http { status, .. } => *status,
            _ => None,
        }
    }

    /// The PostgREST error code of a [`PostgRest`](Self::PostgRest) error.
    pub fn code(&self) -> Option<&str> {
        match self {
            Self::PostgRest { code, .. } => code.as_deref(),
            _ => None,
        }
    }

    /// The `reqwest::Error` behind an [`Http`](Self::Http) error, if any.
    pub fn reqwest_error(&self) -> Option<&reqwest::Error> {
        match self {
            Self::Http {
                source: Some(source),
                ..
            } => source.downcast_ref::<reqwest::Error>(),
            _ => None,
        }
    }

    /// `true` if the request timed out (connect or total timeout).
    pub fn is_timeout(&self) -> bool {
        self.reqwest_error().is_some_and(|e| e.is_timeout())
    }

    /// `true` if a connection to the server could not be established (always
    /// `false` on wasm32, where the browser does not distinguish the cause).
    pub fn is_connect(&self) -> bool {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.reqwest_error().is_some_and(|e| e.is_connect())
        }
        #[cfg(target_arch = "wasm32")]
        {
            false
        }
    }
}

impl From<serde_json::Error> for SupabaseError {
    fn from(e: serde_json::Error) -> Self {
        Self::Serialization(e.to_string())
    }
}

impl From<reqwest::Error> for SupabaseError {
    fn from(e: reqwest::Error) -> Self {
        // The Display of a reqwest::Error includes the URL (which may hold
        // query values) only when the `url` is set; keep the message as the
        // error's own text without it.
        let e = e.without_url();
        Self::Http {
            status: e.status().map(|s| s.as_u16()),
            message: e.to_string(),
            source: Some(Box::new(e)),
            trace_id: None,
        }
    }
}

#[cfg(feature = "direct-sql")]
impl From<sqlx::Error> for SupabaseError {
    fn from(e: sqlx::Error) -> Self {
        Self::Database(Box::new(e))
    }
}

/// Result alias using SupabaseError.
pub type SupabaseResult<T> = Result<T, SupabaseError>;

/// HTTP-like status codes for response metadata.
///
/// The enum is `#[non_exhaustive]`: match with a wildcard arm, as further
/// codes may be added.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StatusCode {
    /// 200 OK.
    Ok = 200,
    /// 201 Created.
    Created = 201,
    /// 204 No Content.
    NoContent = 204,
    /// 404 Not Found.
    NotFound = 404,
    /// 409 Conflict.
    Conflict = 409,
    /// 500 Internal Server Error.
    InternalError = 500,
}

impl fmt::Display for StatusCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ok => write!(f, "200 OK"),
            Self::Created => write!(f, "201 Created"),
            Self::NoContent => write!(f, "204 No Content"),
            Self::NotFound => write!(f, "404 Not Found"),
            Self::Conflict => write!(f, "409 Conflict"),
            Self::InternalError => write!(f, "500 Internal Server Error"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- Constructor tests ---

    #[test]
    fn test_query_builder_constructor() {
        let err = SupabaseError::query_builder("bad query");
        match err {
            SupabaseError::QueryBuilder(msg) => assert_eq!(msg, "bad query"),
            other => panic!("Expected QueryBuilder, got {:?}", other),
        }
    }

    #[test]
    fn test_query_builder_constructor_with_string() {
        let err = SupabaseError::query_builder(String::from("owned message"));
        match err {
            SupabaseError::QueryBuilder(msg) => assert_eq!(msg, "owned message"),
            other => panic!("Expected QueryBuilder, got {:?}", other),
        }
    }

    #[test]
    fn test_serialization_constructor() {
        let err = SupabaseError::serialization("invalid json");
        match err {
            SupabaseError::Serialization(msg) => assert_eq!(msg, "invalid json"),
            other => panic!("Expected Serialization, got {:?}", other),
        }
    }

    #[test]
    fn test_config_constructor() {
        let err = SupabaseError::config("missing url");
        match err {
            SupabaseError::Config(msg) => assert_eq!(msg, "missing url"),
            other => panic!("Expected Config, got {:?}", other),
        }
    }

    #[test]
    fn test_postgrest_constructor_with_code() {
        let err = SupabaseError::postgrest(404, "not found", Some("PGRST116".to_string()));
        assert_eq!(err.status(), Some(404));
        assert_eq!(err.code(), Some("PGRST116"));
        match err {
            SupabaseError::PostgRest {
                status,
                message,
                code,
                ..
            } => {
                assert_eq!(status, 404);
                assert_eq!(message, "not found");
                assert_eq!(code, Some("PGRST116".to_string()));
            }
            other => panic!("Expected PostgRest, got {:?}", other),
        }
    }

    #[test]
    fn test_postgrest_constructor_without_code() {
        let err = SupabaseError::postgrest(500, "server error", None);
        assert_eq!(err.code(), None);
        match err {
            SupabaseError::PostgRest {
                status,
                message,
                code,
                ..
            } => {
                assert_eq!(status, 500);
                assert_eq!(message, "server error");
                assert_eq!(code, None);
            }
            other => panic!("Expected PostgRest, got {:?}", other),
        }
    }

    #[test]
    fn test_http_constructor_has_no_status_or_source() {
        let err = SupabaseError::http("connection refused");
        assert_eq!(err.to_string(), "HTTP error: connection refused");
        assert_eq!(err.status(), None);
        assert!(err.reqwest_error().is_none());
        assert!(!err.is_timeout());
        assert!(!err.is_connect());
        assert!(StdError::source(&err).is_none());
    }

    #[test]
    fn test_database_constructor_boxes_the_source() {
        let io = std::io::Error::other("disk on fire");
        let err = SupabaseError::database(io);
        assert_eq!(err.to_string(), "Database error: disk on fire");
        assert!(StdError::source(&err)
            .unwrap()
            .downcast_ref::<std::io::Error>()
            .is_some());
    }

    #[test]
    fn test_status_and_code_for_every_variant() {
        let cases: Vec<(SupabaseError, Option<u16>, Option<&str>)> = vec![
            (
                SupabaseError::database(std::io::Error::other("x")),
                None,
                None,
            ),
            (
                SupabaseError::postgrest(401, "JWT expired", Some("PGRST301".into())),
                Some(401),
                Some("PGRST301"),
            ),
            (
                SupabaseError::postgrest(403, "denied", None),
                Some(403),
                None,
            ),
            (
                SupabaseError::Http {
                    status: Some(502),
                    message: "bad gateway".into(),
                    source: None,
                    trace_id: None,
                },
                Some(502),
                None,
            ),
            (SupabaseError::http("refused"), None, None),
            (SupabaseError::query_builder("x"), None, None),
            (SupabaseError::serialization("x"), None, None),
            (SupabaseError::NoRows, None, None),
            (SupabaseError::MultipleRows(3), None, None),
            (SupabaseError::config("x"), None, None),
        ];
        for (err, status, code) in cases {
            assert_eq!(err.status(), status, "{err:?}");
            assert_eq!(err.code(), code, "{err:?}");
            assert!(!err.is_timeout(), "{err:?}");
            assert!(!err.is_connect(), "{err:?}");
            assert!(err.reqwest_error().is_none(), "{err:?}");
        }
    }

    // --- From conversion tests ---

    #[test]
    fn test_from_serde_json_error() {
        let json_err = serde_json::from_str::<String>("not valid json").unwrap_err();
        let err: SupabaseError = json_err.into();
        match err {
            SupabaseError::Serialization(msg) => {
                assert!(!msg.is_empty(), "Error message should not be empty");
            }
            other => panic!("Expected Serialization, got {:?}", other),
        }
    }

    #[test]
    fn test_from_reqwest_error_keeps_source() {
        // Create a reqwest error by trying to build a request with an invalid URL
        let reqwest_err = reqwest::Client::new()
            .get("://invalid-url")
            .build()
            .unwrap_err();
        let err: SupabaseError = reqwest_err.into();
        match &err {
            SupabaseError::Http {
                status,
                message,
                source,
                ..
            } => {
                assert!(!message.is_empty(), "Error message should not be empty");
                assert_eq!(*status, None);
                assert!(source.is_some());
            }
            other => panic!("Expected Http, got {:?}", other),
        }
        assert!(err.reqwest_error().is_some());
        assert!(StdError::source(&err).is_some());
        assert!(!err.is_timeout());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn test_connect_and_timeout_detection() {
        // Nothing listens on port 9 (discard) of localhost in practice.
        let client = reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_millis(300))
            .build()
            .unwrap();
        let e = client.get("http://127.0.0.1:9/").send().await.unwrap_err();
        let err: SupabaseError = e.into();
        assert!(err.is_connect() || err.is_timeout(), "{err}");
        assert!(err.to_string().starts_with("HTTP error: "), "{err}");
    }

    // --- StatusCode Display tests ---

    #[test]
    fn test_status_code_display_ok() {
        assert_eq!(StatusCode::Ok.to_string(), "200 OK");
    }

    #[test]
    fn test_status_code_display_created() {
        assert_eq!(StatusCode::Created.to_string(), "201 Created");
    }

    #[test]
    fn test_status_code_display_no_content() {
        assert_eq!(StatusCode::NoContent.to_string(), "204 No Content");
    }

    #[test]
    fn test_status_code_display_not_found() {
        assert_eq!(StatusCode::NotFound.to_string(), "404 Not Found");
    }

    #[test]
    fn test_status_code_display_conflict() {
        assert_eq!(StatusCode::Conflict.to_string(), "409 Conflict");
    }

    #[test]
    fn test_status_code_display_internal_error() {
        assert_eq!(
            StatusCode::InternalError.to_string(),
            "500 Internal Server Error"
        );
    }

    // --- SupabaseError Display tests ---

    #[test]
    fn test_display_no_rows() {
        let err = SupabaseError::NoRows;
        assert_eq!(err.to_string(), "Expected exactly one row, but got none");
    }

    #[test]
    fn test_display_multiple_rows() {
        let err = SupabaseError::MultipleRows(5);
        assert_eq!(err.to_string(), "Expected at most one row, but got 5");
    }

    #[test]
    fn test_display_http_with_status() {
        let err = SupabaseError::Http {
            status: Some(502),
            message: "bad gateway".to_string(),
            source: None,
            trace_id: None,
        };
        assert_eq!(err.to_string(), "HTTP error (502): bad gateway");
        assert_eq!(err.status(), Some(502));
    }

    #[test]
    fn test_display_query_builder() {
        let err = SupabaseError::QueryBuilder("invalid filter".to_string());
        assert_eq!(err.to_string(), "Query builder error: invalid filter");
    }

    #[test]
    fn test_display_serialization() {
        let err = SupabaseError::Serialization("parse failed".to_string());
        assert_eq!(err.to_string(), "Serialization error: parse failed");
    }

    #[test]
    fn test_display_config() {
        let err = SupabaseError::Config("missing key".to_string());
        assert_eq!(err.to_string(), "Configuration error: missing key");
    }

    #[test]
    fn test_display_postgrest() {
        let err = SupabaseError::PostgRest {
            status: 400,
            message: "bad request".to_string(),
            code: Some("PGRST100".to_string()),
            trace_id: Some("4bf92f3577b34da6a3ce929d0e0e4736".to_string()),
        };
        assert_eq!(err.to_string(), "PostgREST error (400): bad request");
        assert_eq!(err.trace_id(), Some("4bf92f3577b34da6a3ce929d0e0e4736"));
    }

    // --- StatusCode equality and copy ---

    #[test]
    fn test_status_code_equality() {
        assert_eq!(StatusCode::Ok, StatusCode::Ok);
        assert_ne!(StatusCode::Ok, StatusCode::Created);
    }

    #[test]
    fn test_status_code_copy() {
        let s = StatusCode::Ok;
        let s2 = s; // copy
        assert_eq!(s, s2);
    }
}
