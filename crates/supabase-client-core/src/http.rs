//! HTTP helpers shared by the service clients.

use std::fmt;

/// Largest error body read from a failed response. Anything past this is
/// discarded, so a misbehaving or hostile server cannot make the client buffer
/// an unbounded error message.
pub const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;

/// Error from [`read_body_limited`].
#[derive(Debug)]
pub enum BodyReadError {
    /// The transport failed while reading the body.
    Http(reqwest::Error),
    /// The body is larger than the allowed limit.
    TooLarge {
        /// The configured limit in bytes.
        limit: u64,
    },
}

impl fmt::Display for BodyReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BodyReadError::Http(e) => write!(f, "{}", e),
            BodyReadError::TooLarge { limit } => {
                write!(f, "response body exceeds the {} byte limit", limit)
            }
        }
    }
}

impl std::error::Error for BodyReadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            BodyReadError::Http(e) => Some(e),
            BodyReadError::TooLarge { .. } => None,
        }
    }
}

impl From<reqwest::Error> for BodyReadError {
    fn from(e: reqwest::Error) -> Self {
        BodyReadError::Http(e)
    }
}

/// Read a response body, failing with [`BodyReadError::TooLarge`] once more
/// than `limit` bytes arrive. `None` reads the whole body.
///
/// On native targets the body is streamed and reading stops at the limit. On
/// wasm32 the `Content-Length` header is checked first and the length of the
/// buffered body afterwards.
pub async fn read_body_limited(
    resp: reqwest::Response,
    limit: Option<u64>,
) -> Result<Vec<u8>, BodyReadError> {
    let Some(limit) = limit else {
        return Ok(resp.bytes().await?.to_vec());
    };
    if let Some(len) = resp.content_length() {
        if len > limit {
            return Err(BodyReadError::TooLarge { limit });
        }
    }
    read_capped(resp, limit).await
}

#[cfg(not(target_arch = "wasm32"))]
async fn read_capped(mut resp: reqwest::Response, limit: u64) -> Result<Vec<u8>, BodyReadError> {
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if buf.len() as u64 + chunk.len() as u64 > limit {
            return Err(BodyReadError::TooLarge { limit });
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

#[cfg(target_arch = "wasm32")]
async fn read_capped(resp: reqwest::Response, limit: u64) -> Result<Vec<u8>, BodyReadError> {
    let bytes = resp.bytes().await?;
    if bytes.len() as u64 > limit {
        return Err(BodyReadError::TooLarge { limit });
    }
    Ok(bytes.to_vec())
}

/// Read at most [`MAX_ERROR_BODY_BYTES`] of an error response body.
///
/// Bodies over the limit are truncated rather than rejected, since the caller
/// only wants a message out of them. Transport errors yield an empty body.
pub async fn read_error_body(resp: reqwest::Response) -> Vec<u8> {
    read_truncated(resp, MAX_ERROR_BODY_BYTES).await
}

#[cfg(not(target_arch = "wasm32"))]
async fn read_truncated(mut resp: reqwest::Response, limit: usize) -> Vec<u8> {
    let mut buf = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        let room = limit - buf.len();
        if chunk.len() >= room {
            buf.extend_from_slice(&chunk[..room]);
            break;
        }
        buf.extend_from_slice(&chunk);
    }
    buf
}

#[cfg(target_arch = "wasm32")]
async fn read_truncated(resp: reqwest::Response, limit: usize) -> Vec<u8> {
    match resp.bytes().await {
        Ok(b) => b[..b.len().min(limit)].to_vec(),
        Err(_) => Vec::new(),
    }
}

/// Most redirect hops [`redirect_policy`] follows before failing the request.
#[cfg(not(target_arch = "wasm32"))]
pub const MAX_REDIRECTS: usize = 10;

/// The redirect policy every `reqwest::Client` in this crate family uses.
///
/// reqwest's default policy drops `Authorization` and cookies on a
/// cross-origin redirect but forwards every other header, including the
/// project's `apikey`. This policy follows a redirect only when the target
/// has the same origin (scheme, host and port) as the original request, up
/// to [`MAX_REDIRECTS`] hops (more is an error). A redirect to another origin
/// is not followed: the 3xx response is returned to the caller as is.
///
/// Native targets only. reqwest's wasm32 backend uses the browser's `fetch`,
/// which follows redirects itself and has no redirect policy hook; the
/// browser does not forward custom headers such as `apikey` to another origin
/// unless that origin allows them through CORS.
#[cfg(not(target_arch = "wasm32"))]
pub fn redirect_policy() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() > MAX_REDIRECTS {
            return attempt.error("too many redirects");
        }
        let same_origin = attempt
            .previous()
            .first()
            .is_some_and(|first| same_origin(first, attempt.url()));
        if same_origin {
            attempt.follow()
        } else {
            attempt.stop()
        }
    })
}

#[cfg(not(target_arch = "wasm32"))]
fn same_origin(a: &url::Url, b: &url::Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str() == b.host_str()
        && a.port_or_known_default() == b.port_or_known_default()
}

/// A `reqwest::ClientBuilder` with the crate family's defaults: the
/// same-origin [`redirect_policy`] and a 10 second connect timeout (native
/// only; reqwest's wasm32 backend has neither).
pub fn client_builder() -> reqwest::ClientBuilder {
    let builder = reqwest::Client::builder();
    #[cfg(not(target_arch = "wasm32"))]
    let builder = builder
        .redirect(redirect_policy())
        .connect_timeout(CONNECT_TIMEOUT);
    builder
}

/// Time allowed to establish a TCP connection. Native targets only: reqwest's
/// wasm backend has no connect timeout. No total request timeout is set, since
/// long-running requests (edge functions, large transfers) are legitimate.
#[cfg(not(target_arch = "wasm32"))]
pub const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Mark a header value as sensitive so it is omitted from `Debug` output.
pub fn sensitive_header(
    value: &str,
) -> Result<reqwest::header::HeaderValue, reqwest::header::InvalidHeaderValue> {
    let mut v = reqwest::header::HeaderValue::from_str(value)?;
    v.set_sensitive(true);
    Ok(v)
}

/// Build a sensitive `Authorization: Bearer <token>` header value.
pub fn bearer_header(
    token: &str,
) -> Result<reqwest::header::HeaderValue, reqwest::header::InvalidHeaderValue> {
    sensitive_header(&format!("Bearer {}", token))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensitive_header_is_redacted_in_debug() {
        let v = bearer_header("secret").unwrap();
        assert!(v.is_sensitive());
        assert!(!format!("{:?}", v).contains("secret"));
    }

    #[cfg(not(target_arch = "wasm32"))]
    mod redirects {
        use super::super::client_builder;
        use wiremock::matchers::{any, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        fn client() -> reqwest::Client {
            let mut headers = reqwest::header::HeaderMap::new();
            headers.insert("apikey", super::sensitive_header("secret-key").unwrap());
            client_builder().default_headers(headers).build().unwrap()
        }

        #[tokio::test]
        async fn cross_origin_redirect_is_not_followed() {
            let origin = MockServer::start().await;
            let other = MockServer::start().await;
            Mock::given(path("/start"))
                .respond_with(
                    ResponseTemplate::new(302)
                        .insert_header("location", format!("{}/steal", other.uri())),
                )
                .mount(&origin)
                .await;
            Mock::given(any())
                .respond_with(ResponseTemplate::new(200))
                .mount(&other)
                .await;

            let resp = client()
                .get(format!("{}/start", origin.uri()))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status().as_u16(), 302);
            // Nothing (and so no apikey) reached the other origin.
            assert!(other.received_requests().await.unwrap().is_empty());
        }

        #[tokio::test]
        async fn same_origin_redirect_is_followed() {
            let origin = MockServer::start().await;
            Mock::given(path("/start"))
                .respond_with(
                    ResponseTemplate::new(302)
                        .insert_header("location", format!("{}/next", origin.uri())),
                )
                .mount(&origin)
                .await;
            Mock::given(path("/next"))
                .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
                .mount(&origin)
                .await;

            let resp = client()
                .get(format!("{}/start", origin.uri()))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status().as_u16(), 200);
            assert_eq!(resp.text().await.unwrap(), "ok");
            let requests = origin.received_requests().await.unwrap();
            assert_eq!(requests.len(), 2);
            assert_eq!(requests[1].headers.get("apikey").unwrap(), "secret-key");
        }

        #[tokio::test]
        async fn redirect_loops_stop_after_the_hop_limit() {
            let origin = MockServer::start().await;
            Mock::given(path("/loop"))
                .respond_with(
                    ResponseTemplate::new(302)
                        .insert_header("location", format!("{}/loop", origin.uri())),
                )
                .mount(&origin)
                .await;
            let err = client()
                .get(format!("{}/loop", origin.uri()))
                .send()
                .await
                .unwrap_err();
            assert!(err.is_redirect(), "{err}");
            assert_eq!(
                origin.received_requests().await.unwrap().len(),
                super::super::MAX_REDIRECTS + 1
            );
        }
    }

    #[test]
    fn too_large_display() {
        let e = BodyReadError::TooLarge { limit: 10 };
        assert_eq!(e.to_string(), "response body exceeds the 10 byte limit");
    }
}
