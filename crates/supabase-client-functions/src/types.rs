use std::collections::HashMap;
use std::fmt;
use std::time::Duration;

use reqwest::header::HeaderMap;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::error::FunctionsError;

/// HTTP methods supported for Edge Function invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    /// HTTP `GET`.
    Get,
    /// HTTP `POST`.
    Post,
    /// HTTP `PUT`.
    Put,
    /// HTTP `PATCH`.
    Patch,
    /// HTTP `DELETE`.
    Delete,
    /// HTTP `OPTIONS`.
    Options,
    /// HTTP `HEAD`.
    Head,
}

impl fmt::Display for HttpMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Get => write!(f, "GET"),
            Self::Post => write!(f, "POST"),
            Self::Put => write!(f, "PUT"),
            Self::Patch => write!(f, "PATCH"),
            Self::Delete => write!(f, "DELETE"),
            Self::Options => write!(f, "OPTIONS"),
            Self::Head => write!(f, "HEAD"),
        }
    }
}

/// Supabase Edge Function deployment regions.
///
/// A region other than [`Any`](Self::Any) is sent as the `x-region` header
/// and the `forceFunctionRegion` query parameter; `Any` sends neither
/// (functions-js behaviour).
///
/// `#[non_exhaustive]`: Supabase adds regions over time; use
/// [`Custom`](Self::Custom) for one this version does not name yet.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FunctionRegion {
    /// `us-east-1`.
    UsEast1,
    /// `us-west-1`.
    UsWest1,
    /// `us-central-1`.
    UsCentral1,
    /// `eu-west-1`.
    EuWest1,
    /// `eu-west-2`.
    EuWest2,
    /// `eu-west-3`.
    EuWest3,
    /// `eu-central-1`.
    EuCentral1,
    /// `eu-central-2`.
    EuCentral2,
    /// `ap-southeast-1`.
    ApSoutheast1,
    /// `ap-southeast-2`.
    ApSoutheast2,
    /// `ap-northeast-1`.
    ApNortheast1,
    /// `ap-northeast-2`.
    ApNortheast2,
    /// `ap-south-1`.
    ApSouth1,
    /// `sa-east-1`.
    SaEast1,
    /// `ca-central-1`.
    CaCentral1,
    /// `me-south-1`.
    MeSouth1,
    /// `af-south-1`.
    AfSouth1,
    /// `any`: no region is forced.
    Any,
    /// A region not covered by the other variants.
    Custom(String),
}

impl fmt::Display for FunctionRegion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UsEast1 => write!(f, "us-east-1"),
            Self::UsWest1 => write!(f, "us-west-1"),
            Self::UsCentral1 => write!(f, "us-central-1"),
            Self::EuWest1 => write!(f, "eu-west-1"),
            Self::EuWest2 => write!(f, "eu-west-2"),
            Self::EuWest3 => write!(f, "eu-west-3"),
            Self::EuCentral1 => write!(f, "eu-central-1"),
            Self::EuCentral2 => write!(f, "eu-central-2"),
            Self::ApSoutheast1 => write!(f, "ap-southeast-1"),
            Self::ApSoutheast2 => write!(f, "ap-southeast-2"),
            Self::ApNortheast1 => write!(f, "ap-northeast-1"),
            Self::ApNortheast2 => write!(f, "ap-northeast-2"),
            Self::ApSouth1 => write!(f, "ap-south-1"),
            Self::SaEast1 => write!(f, "sa-east-1"),
            Self::CaCentral1 => write!(f, "ca-central-1"),
            Self::MeSouth1 => write!(f, "me-south-1"),
            Self::AfSouth1 => write!(f, "af-south-1"),
            Self::Any => write!(f, "any"),
            Self::Custom(s) => write!(f, "{}", s),
        }
    }
}

/// Body types for Edge Function invocation.
///
/// `#[non_exhaustive]`: new body kinds may be added.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum InvokeBody {
    /// A JSON body, sent as `application/json`.
    Json(Value),
    /// A raw bytes body, sent as `application/octet-stream`.
    Bytes(Vec<u8>),
    /// A plain-text body, sent as `text/plain`.
    Text(String),
    /// `multipart/form-data`; the boundary is set automatically.
    Multipart(MultipartForm),
    /// A streamed body (native targets only). See [`StreamBody`].
    #[cfg(not(target_arch = "wasm32"))]
    Stream(StreamBody),
    /// No body.
    None,
}

/// A `multipart/form-data` body (functions-js `FormData`).
///
/// # Example
/// ```
/// use supabase_client_functions::{MultipartForm, MultipartPart};
///
/// let form = MultipartForm::new()
///     .text("name", "avatar")
///     .part(
///         "file",
///         MultipartPart::bytes(vec![0x89, 0x50, 0x4e, 0x47])
///             .file_name("avatar.png")
///             .mime("image/png"),
///     );
/// ```
#[derive(Debug, Clone, Default)]
pub struct MultipartForm {
    pub(crate) parts: Vec<(String, MultipartPart)>,
}

impl MultipartForm {
    /// Create an empty form.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a text field.
    pub fn text(self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.part(name, MultipartPart::text(value))
    }

    /// Add a part.
    pub fn part(mut self, name: impl Into<String>, part: MultipartPart) -> Self {
        self.parts.push((name.into(), part));
        self
    }

    /// Convert to a reqwest form.
    pub(crate) fn into_reqwest(self) -> Result<reqwest::multipart::Form, FunctionsError> {
        let mut form = reqwest::multipart::Form::new();
        for (name, part) in self.parts {
            form = form.part(name, part.into_reqwest()?);
        }
        Ok(form)
    }
}

/// One field of a [`MultipartForm`].
///
/// `Debug` output shows the data length, not the data.
#[derive(Clone)]
pub struct MultipartPart {
    data: Vec<u8>,
    is_text: bool,
    file_name: Option<String>,
    mime: Option<String>,
}

impl fmt::Debug for MultipartPart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MultipartPart")
            .field("len", &self.data.len())
            .field("file_name", &self.file_name)
            .field("mime", &self.mime)
            .finish()
    }
}

impl MultipartPart {
    /// A text part (`text/plain` unless [`mime`](Self::mime) is set).
    pub fn text(value: impl Into<String>) -> Self {
        Self {
            data: value.into().into_bytes(),
            is_text: true,
            file_name: None,
            mime: None,
        }
    }

    /// A binary part.
    pub fn bytes(data: impl Into<Vec<u8>>) -> Self {
        Self {
            data: data.into(),
            is_text: false,
            file_name: None,
            mime: None,
        }
    }

    /// Set the part's file name (makes it a file upload).
    pub fn file_name(mut self, name: impl Into<String>) -> Self {
        self.file_name = Some(name.into());
        self
    }

    /// Set the part's MIME type, e.g. `"image/png"`. An invalid MIME type
    /// fails the invocation with [`FunctionsError::InvalidConfig`].
    pub fn mime(mut self, mime: impl Into<String>) -> Self {
        self.mime = Some(mime.into());
        self
    }

    fn into_reqwest(self) -> Result<reqwest::multipart::Part, FunctionsError> {
        let mut part = if self.is_text {
            // Valid UTF-8: built from a String.
            reqwest::multipart::Part::text(String::from_utf8(self.data).unwrap_or_default())
        } else {
            reqwest::multipart::Part::bytes(self.data)
        };
        if let Some(name) = self.file_name {
            part = part.file_name(name);
        }
        if let Some(mime) = self.mime {
            part = part.mime_str(&mime).map_err(|e| {
                FunctionsError::InvalidConfig(format!("Invalid multipart MIME type: {}", e))
            })?;
        }
        Ok(part)
    }
}

/// A streamed request body (native targets only).
///
/// The stream can be sent once. Cloning shares it: after one invocation
/// sends it, invoking with a clone fails with
/// [`FunctionsError::InvalidConfig`].
#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone)]
pub struct StreamBody(std::sync::Arc<std::sync::Mutex<Option<reqwest::Body>>>);

#[cfg(not(target_arch = "wasm32"))]
impl fmt::Debug for StreamBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StreamBody { .. }")
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl StreamBody {
    /// Wrap a stream of byte chunks.
    pub fn new<S>(stream: S) -> Self
    where
        S: futures_util::TryStream + Send + 'static,
        S::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
        bytes::Bytes: From<S::Ok>,
    {
        Self::from_body(reqwest::Body::wrap_stream(stream))
    }

    /// Wrap an existing reqwest body.
    pub fn from_body(body: reqwest::Body) -> Self {
        Self(std::sync::Arc::new(std::sync::Mutex::new(Some(body))))
    }

    pub(crate) fn take(&self) -> Option<reqwest::Body> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).take()
    }
}

/// Options for invoking an Edge Function.
///
/// # Example
/// ```
/// use supabase_client_functions::InvokeOptions;
/// use serde_json::json;
///
/// let opts = InvokeOptions::new()
///     .body(json!({"name": "World"}))
///     .header("x-custom", "value");
/// ```
///
/// `Debug` output redacts the authorization override and custom header values.
#[derive(Clone)]
pub struct InvokeOptions {
    pub(crate) body: InvokeBody,
    pub(crate) method: HttpMethod,
    pub(crate) headers: HashMap<String, String>,
    pub(crate) region: Option<FunctionRegion>,
    pub(crate) content_type: Option<String>,
    pub(crate) authorization: Option<String>,
    pub(crate) timeout: Option<Duration>,
}

impl std::fmt::Debug for InvokeOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut header_names: Vec<&str> = self.headers.keys().map(String::as_str).collect();
        header_names.sort_unstable();
        f.debug_struct("InvokeOptions")
            .field("body", &self.body)
            .field("method", &self.method)
            .field("headers", &header_names)
            .field("region", &self.region)
            .field("content_type", &self.content_type)
            .field(
                "authorization",
                &self.authorization.as_ref().map(|_| "[redacted]"),
            )
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl Default for InvokeOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl InvokeOptions {
    /// Create new invoke options with defaults (POST, no body).
    pub fn new() -> Self {
        Self {
            body: InvokeBody::None,
            method: HttpMethod::Post,
            headers: HashMap::new(),
            region: None,
            content_type: None,
            authorization: None,
            timeout: None,
        }
    }

    /// Set a JSON body (serialized from a `serde_json::Value`).
    pub fn body(mut self, value: Value) -> Self {
        self.body = InvokeBody::Json(value);
        self
    }

    /// Set a raw binary body.
    pub fn body_bytes(mut self, bytes: Vec<u8>) -> Self {
        self.body = InvokeBody::Bytes(bytes);
        self
    }

    /// Set a text body.
    pub fn body_text(mut self, text: impl Into<String>) -> Self {
        self.body = InvokeBody::Text(text.into());
        self
    }

    /// Set a `multipart/form-data` body. The `Content-Type` (with its
    /// boundary) is set automatically; don't override it.
    pub fn body_multipart(mut self, form: MultipartForm) -> Self {
        self.body = InvokeBody::Multipart(form);
        self
    }

    /// Set a streamed body (native targets only), sent with
    /// `Content-Type: application/octet-stream` unless overridden.
    ///
    /// See [`StreamBody`] for how clones of these options behave.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn body_stream(mut self, body: StreamBody) -> Self {
        self.body = InvokeBody::Stream(body);
        self
    }

    /// Set a total timeout for this invocation, overriding
    /// [`FunctionsClient::with_timeout`](crate::FunctionsClient::with_timeout).
    ///
    /// It covers sending the request and reading the whole response body,
    /// including a streamed response from
    /// [`invoke_stream`](crate::FunctionsClient::invoke_stream). On wasm32 the
    /// request is aborted through an `AbortController`. A timeout fails with
    /// [`FunctionsError::Http`] where
    /// [`is_timeout`](FunctionsError::is_timeout) is `true`.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Set the HTTP method.
    pub fn method(mut self, method: HttpMethod) -> Self {
        self.method = method;
        self
    }

    /// Add a custom header.
    ///
    /// Custom headers replace the client's defaults with the same name
    /// (`Content-Type`, `Authorization`, `apikey`, `x-region`), including the
    /// global headers of a shared `SupabaseClient` transport.
    pub fn header(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.insert(key.into(), value.into());
        self
    }

    /// Add multiple custom headers.
    pub fn headers(mut self, headers: HashMap<String, String>) -> Self {
        self.headers.extend(headers);
        self
    }

    /// Set the deployment region, sent as the `x-region` header and the
    /// `forceFunctionRegion` query parameter.
    ///
    /// Header precedence (functions-js parity): a per-call `x-region`
    /// [`header`](Self::header) wins, then a global `x-region` header of the
    /// `SupabaseClient` transport, then this region. The query parameter
    /// always follows this region.
    pub fn region(mut self, region: FunctionRegion) -> Self {
        self.region = Some(region);
        self
    }

    /// Override the Content-Type header explicitly.
    ///
    /// Precedence (functions-js parity): a per-call Content-Type (this, or a
    /// [`header`](Self::header) named `Content-Type`) wins, then a global
    /// `Content-Type` header of the `SupabaseClient` transport, then the type
    /// computed from the body (`application/json`, `text/plain`,
    /// `application/octet-stream`). A multipart body keeps its own
    /// `multipart/form-data; boundary=...` unless overridden per call.
    pub fn content_type(mut self, ct: impl Into<String>) -> Self {
        self.content_type = Some(ct.into());
        self
    }

    /// Override the Authorization header (e.g., `"Bearer <user-jwt>"`).
    pub fn authorization(mut self, auth: impl Into<String>) -> Self {
        self.authorization = Some(auth.into());
        self
    }
}

/// Response from an Edge Function invocation.
#[derive(Debug, Clone)]
pub struct FunctionResponse {
    status: u16,
    header_map: HeaderMap,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

impl FunctionResponse {
    pub(crate) fn new(status: u16, header_map: HeaderMap, body: Vec<u8>) -> Self {
        let mut headers = HashMap::new();
        for (name, value) in &header_map {
            if let Ok(v) = value.to_str() {
                headers.insert(name.as_str().to_string(), v.to_string());
            }
        }
        Self {
            status,
            header_map,
            headers,
            body,
        }
    }

    /// HTTP status code.
    pub fn status(&self) -> u16 {
        self.status
    }

    /// Response headers as a map with lowercased keys.
    ///
    /// A header sent more than once (e.g. `set-cookie`) keeps only its last
    /// value here, and non-UTF-8 values are left out; use
    /// [`header_map`](Self::header_map) or [`header_all`](Self::header_all)
    /// for every value.
    pub fn headers(&self) -> &HashMap<String, String> {
        &self.headers
    }

    /// All response headers, including repeated ones.
    pub fn header_map(&self) -> &HeaderMap {
        &self.header_map
    }

    /// Every value of a header (case-insensitive) that is valid UTF-8, in
    /// the order received.
    pub fn header_all(&self, name: &str) -> Vec<&str> {
        self.header_map
            .get_all(name)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect()
    }

    /// Get a specific response header (case-insensitive lookup).
    pub fn header(&self, name: &str) -> Option<&str> {
        let lower = name.to_lowercase();
        self.headers.get(&lower).map(|s| s.as_str())
    }

    /// Deserialize the response body as JSON.
    pub fn json<T: DeserializeOwned>(&self) -> Result<T, FunctionsError> {
        serde_json::from_slice(&self.body).map_err(FunctionsError::from)
    }

    /// Get the response body as a UTF-8 string.
    pub fn text(&self) -> Result<String, FunctionsError> {
        String::from_utf8(self.body.clone()).map_err(|e| {
            FunctionsError::InvalidConfig(format!("Response body is not valid UTF-8: {}", e))
        })
    }

    /// Get the raw response body bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.body
    }

    /// Consume the response and return the body bytes.
    pub fn into_bytes(self) -> Vec<u8> {
        self.body
    }

    /// Get the Content-Type header value.
    pub fn content_type(&self) -> Option<&str> {
        self.header("content-type")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_method_display() {
        assert_eq!(HttpMethod::Get.to_string(), "GET");
        assert_eq!(HttpMethod::Post.to_string(), "POST");
        assert_eq!(HttpMethod::Put.to_string(), "PUT");
        assert_eq!(HttpMethod::Patch.to_string(), "PATCH");
        assert_eq!(HttpMethod::Delete.to_string(), "DELETE");
        assert_eq!(HttpMethod::Options.to_string(), "OPTIONS");
        assert_eq!(HttpMethod::Head.to_string(), "HEAD");
    }

    #[test]
    fn function_region_display() {
        assert_eq!(FunctionRegion::UsEast1.to_string(), "us-east-1");
        assert_eq!(FunctionRegion::EuWest1.to_string(), "eu-west-1");
        assert_eq!(FunctionRegion::ApNortheast1.to_string(), "ap-northeast-1");
        assert_eq!(FunctionRegion::Any.to_string(), "any");
        assert_eq!(
            FunctionRegion::Custom("my-region".into()).to_string(),
            "my-region"
        );
    }

    #[test]
    fn invoke_options_defaults() {
        let opts = InvokeOptions::new();
        assert!(matches!(opts.body, InvokeBody::None));
        assert_eq!(opts.method, HttpMethod::Post);
        assert!(opts.headers.is_empty());
        assert!(opts.region.is_none());
        assert!(opts.content_type.is_none());
        assert!(opts.authorization.is_none());
        assert!(opts.timeout.is_none());
    }

    #[test]
    fn invoke_options_builder() {
        let opts = InvokeOptions::new()
            .body(serde_json::json!({"key": "value"}))
            .method(HttpMethod::Put)
            .header("x-custom", "test")
            .region(FunctionRegion::UsEast1)
            .content_type("text/plain")
            .authorization("Bearer token123");

        assert!(matches!(opts.body, InvokeBody::Json(_)));
        assert_eq!(opts.method, HttpMethod::Put);
        assert_eq!(opts.headers.get("x-custom"), Some(&"test".to_string()));
        assert_eq!(opts.region, Some(FunctionRegion::UsEast1));
        assert_eq!(opts.content_type, Some("text/plain".to_string()));
        assert_eq!(opts.authorization, Some("Bearer token123".to_string()));
    }

    #[test]
    fn invoke_options_body_bytes() {
        let opts = InvokeOptions::new().body_bytes(vec![1, 2, 3]);
        assert!(matches!(opts.body, InvokeBody::Bytes(ref b) if b == &[1, 2, 3]));
    }

    #[test]
    fn invoke_options_body_text() {
        let opts = InvokeOptions::new().body_text("hello");
        assert!(matches!(opts.body, InvokeBody::Text(ref s) if s == "hello"));
    }

    #[test]
    fn invoke_options_multiple_headers() {
        let mut extra = HashMap::new();
        extra.insert("a".into(), "1".into());
        extra.insert("b".into(), "2".into());
        let opts = InvokeOptions::new().header("x", "y").headers(extra);
        assert_eq!(opts.headers.len(), 3);
        assert_eq!(opts.headers.get("x"), Some(&"y".to_string()));
        assert_eq!(opts.headers.get("a"), Some(&"1".to_string()));
    }

    #[test]
    fn function_response_json() {
        let resp = FunctionResponse::new(200, HeaderMap::new(), br#"{"message":"hello"}"#.to_vec());
        let val: serde_json::Value = resp.json().unwrap();
        assert_eq!(val["message"], "hello");
    }

    #[test]
    fn function_response_text() {
        let resp = FunctionResponse::new(200, HeaderMap::new(), b"hello world".to_vec());
        assert_eq!(resp.text().unwrap(), "hello world");
    }

    #[test]
    fn function_response_bytes() {
        let data = vec![0, 1, 2, 255];
        let resp = FunctionResponse::new(200, HeaderMap::new(), data.clone());
        assert_eq!(resp.bytes(), &data);
    }

    #[test]
    fn function_response_header_case_insensitive() {
        let mut headers = HeaderMap::new();
        headers.insert("content-type", "application/json".parse().unwrap());
        headers.insert("x-custom", "value".parse().unwrap());
        let resp = FunctionResponse::new(200, headers, vec![]);
        assert_eq!(resp.header("Content-Type"), Some("application/json"));
        assert_eq!(resp.header("X-Custom"), Some("value"));
        assert_eq!(resp.header("missing"), None);
    }

    #[test]
    fn function_response_content_type() {
        let mut headers = HeaderMap::new();
        headers.insert("content-type", "text/plain".parse().unwrap());
        let resp = FunctionResponse::new(200, headers, vec![]);
        assert_eq!(resp.content_type(), Some("text/plain"));
    }

    #[test]
    fn function_response_repeated_headers() {
        let mut headers = HeaderMap::new();
        headers.append("set-cookie", "a=1".parse().unwrap());
        headers.append("set-cookie", "b=2".parse().unwrap());
        let resp = FunctionResponse::new(200, headers, vec![]);
        assert_eq!(resp.header_all("Set-Cookie"), ["a=1", "b=2"]);
        assert_eq!(resp.header_map().get_all("set-cookie").iter().count(), 2);
        // Legacy map keeps the last value.
        assert_eq!(resp.header("set-cookie"), Some("b=2"));
    }

    #[test]
    fn invoke_options_timeout_and_multipart() {
        let opts = InvokeOptions::new()
            .timeout(Duration::from_secs(3))
            .body_multipart(MultipartForm::new().text("a", "1"));
        assert_eq!(opts.timeout, Some(Duration::from_secs(3)));
        assert!(matches!(opts.body, InvokeBody::Multipart(ref f) if f.parts.len() == 1));
        let bad = MultipartForm::new().part("f", MultipartPart::bytes(vec![1]).mime("not a mime"));
        assert!(matches!(
            bad.into_reqwest(),
            Err(FunctionsError::InvalidConfig(_))
        ));
    }

    #[test]
    fn function_response_status() {
        let resp = FunctionResponse::new(201, HeaderMap::new(), vec![]);
        assert_eq!(resp.status(), 201);
    }

    #[test]
    fn function_response_into_bytes() {
        let data = vec![10, 20, 30];
        let resp = FunctionResponse::new(200, HeaderMap::new(), data.clone());
        assert_eq!(resp.into_bytes(), data);
    }
}
