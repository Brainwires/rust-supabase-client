//! Streaming uploads and downloads (native targets only).

use std::pin::Pin;

use bytes::Bytes;
use futures_util::{Stream, StreamExt, TryStream};
use reqwest::Method;

use crate::bucket_api::{header_value, StorageBucketApi};
use crate::error::StorageError;
use crate::types::*;

/// A stream of response body chunks, as returned by
/// [`StorageBucketApi::download_stream`].
pub type ByteStream = Pin<Box<dyn Stream<Item = Result<Bytes, StorageError>> + Send>>;

impl StorageBucketApi {
    /// Upload a file whose body is read from a stream of byte chunks, without
    /// buffering it in memory.
    ///
    /// `content_length` is sent as the `content-length` header when known;
    /// otherwise the body is sent with chunked transfer encoding. The same
    /// `options` as [`upload`](Self::upload) apply. A streamed body cannot be
    /// replayed, so there are no retries; for large files over unreliable
    /// links use [`resumable_upload`](Self::resumable_upload).
    ///
    /// Native targets only.
    pub async fn upload_stream<S>(
        &self,
        path: &str,
        stream: S,
        content_length: Option<u64>,
        options: FileOptions,
    ) -> Result<UploadResponse, StorageError>
    where
        S: TryStream + Send + 'static,
        S::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
        Bytes: From<S::Ok>,
    {
        self.send_stream(Method::POST, path, stream, content_length, options)
            .await
    }

    /// Replace a file with a body read from a stream of byte chunks.
    ///
    /// Like [`upload_stream`](Self::upload_stream) but uses `PUT`, as
    /// [`update`](Self::update) does. Native targets only.
    pub async fn update_stream<S>(
        &self,
        path: &str,
        stream: S,
        content_length: Option<u64>,
        options: FileOptions,
    ) -> Result<UploadResponse, StorageError>
    where
        S: TryStream + Send + 'static,
        S::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
        Bytes: From<S::Ok>,
    {
        self.send_stream(Method::PUT, path, stream, content_length, options)
            .await
    }

    async fn send_stream<S>(
        &self,
        method: Method,
        path: &str,
        stream: S,
        content_length: Option<u64>,
        options: FileOptions,
    ) -> Result<UploadResponse, StorageError>
    where
        S: TryStream + Send + 'static,
        S::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
        Bytes: From<S::Ok>,
    {
        let url = self.object_url(&["object"], path)?;
        let content_type = options
            .content_type
            .as_deref()
            .unwrap_or("application/octet-stream");
        let mut req = self
            .client()
            .request(method, url)?
            .header("content-type", header_value(content_type)?)
            .body(reqwest::Body::wrap_stream(stream));
        if let Some(len) = content_length {
            req = req.header("content-length", len);
        }
        let req = Self::apply_file_options(req, &options)?;
        let resp = req.send().await?;
        self.client().handle_response(resp).await
    }

    /// Download a file as a stream of byte chunks instead of buffering it.
    ///
    /// API errors (4xx/5xx) are returned before any chunk is yielded. When a
    /// limit was set with
    /// [`StorageClient::with_max_download_size`](crate::StorageClient::with_max_download_size),
    /// the stream yields [`StorageError::ResponseTooLarge`] once that many
    /// bytes have been passed and then ends. Native targets only.
    pub async fn download_stream(&self, path: &str) -> Result<ByteStream, StorageError> {
        self.download_stream_with_options(path, &DownloadOptions::default())
            .await
    }

    /// [`download_stream`](Self::download_stream) with a transform and/or
    /// download filename (see [`download_with_options`](Self::download_with_options)).
    pub async fn download_stream_with_options(
        &self,
        path: &str,
        options: &DownloadOptions,
    ) -> Result<ByteStream, StorageError> {
        let url = self.download_url(path, options)?;
        let resp = self.client().request(Method::GET, url)?.send().await?;
        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(self.client().parse_error(status, resp).await);
        }
        let limit = self.client().max_download_bytes();
        if let (Some(limit), Some(len)) = (limit, resp.content_length()) {
            if len > limit {
                return Err(StorageError::ResponseTooLarge { limit });
            }
        }
        let mut seen: u64 = 0;
        let mut done = false;
        let stream = resp.bytes_stream().filter_map(move |chunk| {
            let item = if done {
                None
            } else {
                match chunk {
                    Err(e) => Some(Err(StorageError::Http(e))),
                    Ok(bytes) => {
                        seen = seen.saturating_add(bytes.len() as u64);
                        match limit {
                            Some(limit) if seen > limit => {
                                done = true;
                                Some(Err(StorageError::ResponseTooLarge { limit }))
                            }
                            _ => Some(Ok(bytes)),
                        }
                    }
                }
            };
            std::future::ready(item)
        });
        Ok(Box::pin(stream))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StorageClient;
    use futures_util::TryStreamExt;
    use wiremock::matchers::{body_bytes, header, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn upload_stream_sends_body_and_headers() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/storage/v1/object/b/dir/f.bin"))
            .and(header("content-type", "application/x-test"))
            .and(header("content-length", "6"))
            .and(header("cache-control", "max-age=60"))
            .and(header("x-upsert", "true"))
            .and(body_bytes(b"abcdef".to_vec()))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"Id": "1", "Key": "b/dir/f.bin"})),
            )
            .expect(1)
            .mount(&server)
            .await;
        let st = StorageClient::new(&server.uri(), "k").unwrap();
        let chunks: Vec<Result<Bytes, std::io::Error>> = vec![
            Ok(Bytes::from_static(b"abc")),
            Ok(Bytes::from_static(b"def")),
        ];
        let resp = st
            .from("b")
            .upload_stream(
                "/dir//f.bin",
                futures_util::stream::iter(chunks),
                Some(6),
                FileOptions::new()
                    .content_type("application/x-test")
                    .cache_control("60")
                    .upsert(true),
            )
            .await
            .unwrap();
        assert_eq!(resp.key.as_deref(), Some("b/dir/f.bin"));
    }

    #[tokio::test]
    async fn upload_stream_without_length() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path("/storage/v1/object/b/f"))
            .and(body_bytes(b"xyz".to_vec()))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&server)
            .await;
        let st = StorageClient::new(&server.uri(), "k").unwrap();
        let chunks: Vec<Result<Vec<u8>, std::io::Error>> =
            vec![Ok(b"x".to_vec()), Ok(b"yz".to_vec())];
        st.from("b")
            .update_stream(
                "f",
                futures_util::stream::iter(chunks),
                None,
                FileOptions::new(),
            )
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn download_stream_yields_body() {
        let server = MockServer::start().await;
        let body: Vec<u8> = (0..100_000u32).map(|i| i as u8).collect();
        Mock::given(method("GET"))
            .and(path("/storage/v1/object/b/big.bin"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(body.clone()))
            .mount(&server)
            .await;
        let st = StorageClient::new(&server.uri(), "k").unwrap();
        let stream = st.from("b").download_stream("big.bin").await.unwrap();
        let chunks: Vec<Bytes> = stream.try_collect().await.unwrap();
        assert_eq!(chunks.concat(), body);
    }

    #[tokio::test]
    async fn download_stream_with_transform_and_errors() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/storage/v1/render/image/authenticated/b/p.png"))
            .and(query_param("width", "10"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"img".to_vec()))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/storage/v1/object/b/missing"))
            .respond_with(ResponseTemplate::new(404).set_body_json(
                serde_json::json!({"statusCode": "404", "error": "not_found", "message": "Object not found"}),
            ))
            .mount(&server)
            .await;
        let st = StorageClient::new(&server.uri(), "k").unwrap();
        let opts = DownloadOptions::new().transform(TransformOptions::new().width(10));
        let s = st
            .from("b")
            .download_stream_with_options("p.png", &opts)
            .await
            .unwrap();
        let chunks: Vec<Bytes> = s.try_collect().await.unwrap();
        assert_eq!(chunks.concat(), b"img");

        let err = st.from("b").download_stream("missing").await.err().unwrap();
        assert_eq!(err.status(), Some(404));
        assert_eq!(err.code(), Some("not_found"));
    }

    #[tokio::test]
    async fn download_stream_respects_size_cap() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/storage/v1/object/b/big"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![0u8; 4096]))
            .mount(&server)
            .await;
        let st = StorageClient::new(&server.uri(), "k")
            .unwrap()
            .with_max_download_size(Some(1024));
        let err = match st.from("b").download_stream("big").await {
            Err(e) => e,
            Ok(s) => s.try_collect::<Vec<Bytes>>().await.unwrap_err(),
        };
        assert!(
            matches!(err, StorageError::ResponseTooLarge { limit: 1024 }),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn download_stream_enforces_chunked_size_cap_without_content_length() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let mut req = Vec::new();
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = sock.read(&mut buf).unwrap();
                if n == 0 {
                    return;
                }
                req.extend_from_slice(&buf[..n]);
            }
            let _ = sock.write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            );
            for len in [400usize, 400, 400] {
                let _ = sock.write_all(format!("{len:x}\r\n").as_bytes());
                let _ = sock.write_all(&vec![b'a'; len]);
                let _ = sock.write_all(b"\r\n");
                let _ = sock.flush();
            }
            let _ = sock.write_all(b"0\r\n\r\n");
        });

        let st = StorageClient::new(&format!("http://{addr}"), "k")
            .unwrap()
            .with_max_download_size(Some(1000));
        let stream = st.from("b").download_stream("chunked").await.unwrap();
        let err = stream.try_collect::<Vec<Bytes>>().await.unwrap_err();
        assert!(
            matches!(err, StorageError::ResponseTooLarge { limit: 1000 }),
            "{err:?}"
        );
    }
}
