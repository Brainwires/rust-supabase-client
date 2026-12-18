//! TUS resumable uploads (native targets only).
//!
//! Implements the client side of the [TUS 1.0.0](https://tus.io/protocols/resumable-upload)
//! protocol against Supabase Storage's `/storage/v1/upload/resumable`
//! endpoint, as described in the Supabase "Resumable uploads" guide:
//!
//! 1. `POST /upload/resumable` with `Upload-Length` and `Upload-Metadata`
//!    (`bucketName`, `objectName`, `contentType`, `cacheControl`,
//!    `contentEncoding`, `metadata`) creates the upload; the `Location` header is its URL.
//! 2. `PATCH <upload url>` sends each chunk at `Upload-Offset`.
//! 3. After a transient failure, `HEAD <upload url>` reads the server's
//!    `Upload-Offset` and the upload continues from there.

use std::fmt;
use std::io::SeekFrom;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use bytes::Bytes;
use reqwest::Method;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use url::Url;

use crate::bucket_api::{header_value, StorageBucketApi};
use crate::error::StorageError;
use crate::path::{bucket_segment, normalize_object_path};

/// Chunk size Supabase Storage expects for TUS uploads (6 MiB).
pub const TUS_CHUNK_SIZE: usize = 6 * 1024 * 1024;

const TUS_VERSION: &str = "1.0.0";

type ProgressFn = Arc<dyn Fn(u64, u64) + Send + Sync>;
type UploadUrlFn = Arc<dyn Fn(&str) + Send + Sync>;

enum Source {
    Bytes(Bytes),
    File(PathBuf),
}

/// Builder for a TUS resumable upload. Created with
/// [`StorageBucketApi::resumable_upload`] or
/// [`StorageBucketApi::resumable_upload_file`]; run it with
/// [`send`](Self::send).
///
/// Transient failures (connection errors, timeouts, HTTP 409/423/429/5xx
/// while sending chunks) are retried after each of the
/// [`retry_delays`](Self::retry_delays); before retrying, the server's
/// offset is re-read with `HEAD` so no bytes are re-sent or skipped. The
/// retry budget is reset whenever a chunk is accepted.
///
/// To resume an upload in a later process, persist the upload URL (from
/// [`on_upload_url`](Self::on_upload_url) or
/// [`ResumableUploadResult::upload_url`]) and pass it to
/// [`resume_from`](Self::resume_from).
///
/// # Example
/// ```ignore
/// let result = storage
///     .from("videos")
///     .resumable_upload_file("clips/big.mp4", "/tmp/big.mp4")
///     .content_type("video/mp4")
///     .upsert(true)
///     .on_progress(|sent, total| println!("{sent}/{total}"))
///     .send()
///     .await?;
/// ```
pub struct ResumableUpload {
    api: StorageBucketApi,
    path: String,
    source: Source,
    chunk_size: usize,
    upsert: Option<bool>,
    content_type: Option<String>,
    cache_control: Option<String>,
    content_encoding: Option<String>,
    metadata: Option<serde_json::Value>,
    on_progress: Option<ProgressFn>,
    on_upload_url: Option<UploadUrlFn>,
    resume_url: Option<String>,
    retry_delays: Vec<Duration>,
}

impl fmt::Debug for ResumableUpload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let source = match &self.source {
            Source::Bytes(b) => format!("{} bytes in memory", b.len()),
            Source::File(p) => format!("file {:?}", p),
        };
        f.debug_struct("ResumableUpload")
            .field("bucket_id", &self.api.bucket_id())
            .field("path", &self.path)
            .field("source", &source)
            .field("chunk_size", &self.chunk_size)
            .field("upsert", &self.upsert)
            .field("content_type", &self.content_type)
            .field("cache_control", &self.cache_control)
            .field("content_encoding", &self.content_encoding)
            .field("resume_url", &self.resume_url)
            .field("retry_delays", &self.retry_delays)
            .finish()
    }
}

/// Outcome of a completed [`ResumableUpload`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ResumableUploadResult {
    /// The TUS upload URL (can be used with `resume_from` while the server
    /// keeps the upload).
    pub upload_url: String,
    /// The normalized object path within the bucket.
    pub path: String,
    /// Total number of bytes uploaded.
    pub size: u64,
}

impl StorageBucketApi {
    /// Start building a TUS resumable upload of in-memory data.
    ///
    /// Suited to large files (Supabase recommends it above 6 MB); data is
    /// sent in [`TUS_CHUNK_SIZE`] chunks. Native targets only.
    pub fn resumable_upload(&self, path: &str, data: impl Into<Bytes>) -> ResumableUpload {
        ResumableUpload::new(self.clone(), path, Source::Bytes(data.into()))
    }

    /// Start building a TUS resumable upload that reads chunks from a file,
    /// so the whole file is never held in memory. Native targets only.
    pub fn resumable_upload_file(&self, path: &str, file: impl Into<PathBuf>) -> ResumableUpload {
        ResumableUpload::new(self.clone(), path, Source::File(file.into()))
    }
}

impl ResumableUpload {
    fn new(api: StorageBucketApi, path: &str, source: Source) -> Self {
        Self {
            api,
            path: path.to_string(),
            source,
            chunk_size: TUS_CHUNK_SIZE,
            upsert: None,
            content_type: None,
            cache_control: None,
            content_encoding: None,
            metadata: None,
            on_progress: None,
            on_upload_url: None,
            resume_url: None,
            retry_delays: vec![
                Duration::ZERO,
                Duration::from_secs(3),
                Duration::from_secs(5),
                Duration::from_secs(10),
                Duration::from_secs(20),
            ],
        }
    }

    /// Bytes per `PATCH` request. Defaults to [`TUS_CHUNK_SIZE`] (6 MiB),
    /// which Supabase Storage currently requires; change it only for other
    /// TUS servers or tests.
    pub fn chunk_size(mut self, bytes: usize) -> Self {
        self.chunk_size = bytes;
        self
    }

    /// Overwrite an existing object (`x-upsert`).
    pub fn upsert(mut self, upsert: bool) -> Self {
        self.upsert = Some(upsert);
        self
    }

    /// Object content type (`contentType` upload metadata).
    pub fn content_type(mut self, content_type: &str) -> Self {
        self.content_type = Some(content_type.to_string());
        self
    }

    /// Cache lifetime in seconds (`cacheControl` upload metadata), e.g.
    /// `"3600"`. A `"max-age=<n>"` value is sent as `<n>`.
    ///
    /// The storage server's TUS endpoint only accepts a number of seconds
    /// (it stores `max-age=<n>`); any other value, such as a full
    /// `Cache-Control` header with several directives, is stored as
    /// `no-cache`.
    pub fn cache_control(mut self, cache_control: &str) -> Self {
        self.cache_control = Some(cache_control.to_string());
        self
    }

    /// Content encoding of the uploaded bytes (`contentEncoding` upload
    /// metadata), e.g. `"gzip"` for data that is already gzip-compressed.
    /// The bytes are sent as-is; this only records the encoding, like
    /// [`FileOptions::content_encoding`](crate::FileOptions::content_encoding)
    /// does for regular uploads.
    pub fn content_encoding(mut self, content_encoding: impl Into<String>) -> Self {
        self.content_encoding = Some(content_encoding.into());
        self
    }

    /// User metadata stored with the object (`metadata` upload metadata,
    /// JSON text).
    pub fn metadata(mut self, metadata: serde_json::Value) -> Self {
        self.metadata = Some(metadata);
        self
    }

    /// Called with `(bytes_uploaded, total_bytes)` once the starting offset
    /// is known and after every accepted chunk.
    pub fn on_progress<F>(mut self, f: F) -> Self
    where
        F: Fn(u64, u64) + Send + Sync + 'static,
    {
        self.on_progress = Some(Arc::new(f));
        self
    }

    /// Called with the upload URL as soon as the upload is created (or
    /// resumed), so it can be persisted for [`resume_from`](Self::resume_from).
    pub fn on_upload_url<F>(mut self, f: F) -> Self
    where
        F: Fn(&str) + Send + Sync + 'static,
    {
        self.on_upload_url = Some(Arc::new(f));
        self
    }

    /// Resume an upload created earlier. The server's offset is read with
    /// `HEAD`; if the server no longer knows the upload (404/410), a new
    /// upload is created. The URL must be on this client's storage
    /// endpoint.
    pub fn resume_from(mut self, upload_url: &str) -> Self {
        self.resume_url = Some(upload_url.to_string());
        self
    }

    /// Delays before each retry of a transiently failed request. The number
    /// of entries is the retry budget; an empty list disables retries.
    /// Default: 0 s, 3 s, 5 s, 10 s, 20 s (as in the Supabase guide).
    pub fn retry_delays(mut self, delays: Vec<Duration>) -> Self {
        self.retry_delays = delays;
        self
    }

    /// Run the upload to completion.
    pub async fn send(self) -> Result<ResumableUploadResult, StorageError> {
        let bucket = bucket_segment(self.api.bucket_id())?.to_string();
        let object = normalize_object_path(&self.path)?;
        if self.chunk_size == 0 {
            return Err(StorageError::InvalidConfig(
                "resumable upload chunk size must be greater than 0".into(),
            ));
        }
        let mut reader = Reader::open(&self.source).await?;
        let total = reader.len();
        let mut retries = 0usize;

        // Resume an existing upload, if asked to and the server still has it.
        let mut resumed: Option<(Url, u64)> = None;
        if let Some(raw) = &self.resume_url {
            let url = self.validate_upload_url(raw)?;
            loop {
                match self.head(&url).await {
                    Ok((offset, length)) => {
                        if let Some(length) = length {
                            if length != total {
                                return Err(StorageError::InvalidConfig(format!(
                                    "resumable upload length mismatch: server has {} bytes, source has {}",
                                    length, total
                                )));
                            }
                        }
                        resumed = Some((url, offset));
                        break;
                    }
                    Err(e) if matches!(e.status(), Some(404 | 410)) => break,
                    Err(e) => self.backoff(e, &mut retries, false).await?,
                }
            }
        }

        let (upload_url, mut offset) = match resumed {
            Some(found) => found,
            None => loop {
                match self.create(&bucket, &object, total).await {
                    Ok(url) => break (url, 0),
                    Err(e) => self.backoff(e, &mut retries, false).await?,
                }
            },
        };
        if let Some(cb) = &self.on_upload_url {
            cb(upload_url.as_str());
        }
        if offset > total {
            return Err(StorageError::InvalidConfig(format!(
                "server offset {} exceeds upload length {}",
                offset, total
            )));
        }
        self.progress(offset, total);

        while offset < total {
            let len = (total - offset).min(self.chunk_size as u64) as usize;
            let chunk = reader.read_chunk(offset, len).await?;
            match self.patch(&upload_url, offset, chunk).await {
                Ok(new_offset) => {
                    if new_offset <= offset || new_offset > total {
                        return Err(StorageError::api(
                            500,
                            format!(
                                "invalid Upload-Offset {} after sending from {}",
                                new_offset, offset
                            ),
                        ));
                    }
                    offset = new_offset;
                    retries = 0;
                    self.progress(offset, total);
                }
                Err(e) => {
                    self.backoff(e, &mut retries, true).await?;
                    // Re-sync with the server before sending more.
                    loop {
                        match self.head(&upload_url).await {
                            Ok((server_offset, _)) => {
                                if server_offset > total {
                                    return Err(StorageError::InvalidConfig(format!(
                                        "server offset {} exceeds upload length {}",
                                        server_offset, total
                                    )));
                                }
                                offset = server_offset;
                                break;
                            }
                            Err(e) => self.backoff(e, &mut retries, false).await?,
                        }
                    }
                }
            }
        }

        Ok(ResumableUploadResult {
            upload_url: upload_url.to_string(),
            path: object,
            size: total,
        })
    }

    fn progress(&self, sent: u64, total: u64) {
        if let Some(cb) = &self.on_progress {
            cb(sent, total);
        }
    }

    /// Return `err` if it is not transient or the retry budget is spent;
    /// otherwise wait for the next delay.
    async fn backoff(
        &self,
        err: StorageError,
        retries: &mut usize,
        offset_conflict_is_transient: bool,
    ) -> Result<(), StorageError> {
        if !is_transient(&err, offset_conflict_is_transient) {
            return Err(err);
        }
        let Some(delay) = self.retry_delays.get(*retries).copied() else {
            return Err(err);
        };
        *retries += 1;
        tracing::debug!(
            attempt = *retries,
            ?delay,
            error = %err,
            "retrying resumable upload request"
        );
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        Ok(())
    }

    /// The upload URL must stay on this client's resumable endpoint, since
    /// requests to it carry the API key and user token.
    fn validate_upload_url(&self, raw: &str) -> Result<Url, StorageError> {
        let endpoint = self.api.client().endpoint(&["upload", "resumable"]);
        let url = endpoint
            .join(raw)
            .map_err(|e| StorageError::InvalidConfig(format!("invalid upload URL: {}", e)))?;
        if !url.username().is_empty() || url.password().is_some() {
            return Err(StorageError::InvalidConfig(
                "upload URL must not contain userinfo credentials".to_string(),
            ));
        }
        let prefix = format!("{}/", endpoint.path());
        if url.origin() != endpoint.origin() || !url.path().starts_with(&prefix) {
            return Err(StorageError::InvalidConfig(format!(
                "upload URL {} is not under the storage resumable endpoint",
                url
            )));
        }
        // Reject dot segments that `Url` would have resolved away from the
        // caller's text (e.g. `.../resumable/../../rest`).
        if url.path()[prefix.len()..]
            .split('/')
            .any(|s| s.is_empty() || s == "." || s == "..")
        {
            return Err(StorageError::InvalidConfig(format!(
                "invalid upload URL path {}",
                url.path()
            )));
        }
        Ok(url)
    }

    async fn create(&self, bucket: &str, object: &str, total: u64) -> Result<Url, StorageError> {
        let endpoint = self.api.client().endpoint(&["upload", "resumable"]);
        let mut req = self
            .api
            .client()
            .request(Method::POST, endpoint)
            .await?
            .header("tus-resumable", TUS_VERSION)
            .header("upload-length", total)
            .header(
                "upload-metadata",
                header_value(&self.upload_metadata(bucket, object)?)?,
            )
            .header("content-length", 0u64);
        if let Some(upsert) = self.upsert {
            req = req.header("x-upsert", if upsert { "true" } else { "false" });
        }
        let resp = req.send().await?;
        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(self.api.client().parse_error(status, resp).await);
        }
        let location = resp
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| {
                StorageError::api(status, "resumable upload response has no Location header")
            })?
            .to_string();
        self.validate_upload_url(&location)
    }

    /// `(Upload-Offset, Upload-Length)` of an existing upload.
    async fn head(&self, url: &Url) -> Result<(u64, Option<u64>), StorageError> {
        let resp = self
            .api
            .client()
            .request(Method::HEAD, url.clone())
            .await?
            .header("tus-resumable", TUS_VERSION)
            .header("cache-control", "no-store")
            .send()
            .await?;
        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(self.api.client().parse_error(status, resp).await);
        }
        let offset = header_u64(&resp, "upload-offset").ok_or_else(|| {
            StorageError::api(
                status,
                "resumable upload HEAD response has no Upload-Offset",
            )
        })?;
        Ok((offset, header_u64(&resp, "upload-length")))
    }

    /// Send one chunk; returns the server's new offset.
    async fn patch(&self, url: &Url, offset: u64, chunk: Bytes) -> Result<u64, StorageError> {
        let resp = self
            .api
            .client()
            .request(Method::PATCH, url.clone())
            .await?
            .header("tus-resumable", TUS_VERSION)
            .header("upload-offset", offset)
            .header("content-type", "application/offset+octet-stream")
            .body(chunk)
            .send()
            .await?;
        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(self.api.client().parse_error(status, resp).await);
        }
        header_u64(&resp, "upload-offset").ok_or_else(|| {
            StorageError::api(
                status,
                "resumable upload PATCH response has no Upload-Offset",
            )
        })
    }

    /// The `Upload-Metadata` header: `key base64(value)` pairs joined by `,`.
    fn upload_metadata(&self, bucket: &str, object: &str) -> Result<String, StorageError> {
        let b64 = |v: &str| base64::engine::general_purpose::STANDARD.encode(v);
        let mut pairs = vec![
            format!("bucketName {}", b64(bucket)),
            format!("objectName {}", b64(object)),
        ];
        if let Some(ct) = &self.content_type {
            pairs.push(format!("contentType {}", b64(ct)));
        }
        if let Some(cc) = &self.cache_control {
            let seconds = cc
                .strip_prefix("max-age=")
                .filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
                .unwrap_or(cc);
            pairs.push(format!("cacheControl {}", b64(seconds)));
        }
        if let Some(ce) = &self.content_encoding {
            pairs.push(format!("contentEncoding {}", b64(ce)));
        }
        if let Some(meta) = &self.metadata {
            pairs.push(format!("metadata {}", b64(&serde_json::to_string(meta)?)));
        }
        Ok(pairs.join(","))
    }
}

fn header_u64(resp: &reqwest::Response, name: &str) -> Option<u64> {
    resp.headers().get(name)?.to_str().ok()?.trim().parse().ok()
}

/// Connection problems, timeouts and server-side/temporary statuses.
/// 409 (offset conflict) only counts while sending chunks: on create it
/// means the object already exists.
fn is_transient(err: &StorageError, offset_conflict_is_transient: bool) -> bool {
    match err {
        StorageError::Http(e) => e.is_timeout() || e.is_connect() || e.is_request() || e.is_body(),
        StorageError::Api { status, .. } => {
            matches!(status, 423 | 429 | 500..=599)
                || (offset_conflict_is_transient && *status == 409)
        }
        _ => false,
    }
}

enum Reader {
    Bytes(Bytes),
    File(tokio::fs::File, u64),
}

impl Reader {
    async fn open(source: &Source) -> Result<Self, StorageError> {
        Ok(match source {
            Source::Bytes(b) => Reader::Bytes(b.clone()),
            Source::File(path) => {
                let file = tokio::fs::File::open(path).await?;
                let len = file.metadata().await?.len();
                Reader::File(file, len)
            }
        })
    }

    fn len(&self) -> u64 {
        match self {
            Reader::Bytes(b) => b.len() as u64,
            Reader::File(_, len) => *len,
        }
    }

    async fn read_chunk(&mut self, offset: u64, len: usize) -> Result<Bytes, StorageError> {
        match self {
            Reader::Bytes(b) => {
                let start = offset as usize;
                Ok(b.slice(start..start + len))
            }
            Reader::File(file, _) => {
                file.seek(SeekFrom::Start(offset)).await?;
                let mut buf = vec![0u8; len];
                file.read_exact(&mut buf).await?;
                Ok(Bytes::from(buf))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StorageClient;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    const UPLOAD_PATH: &str = "/storage/v1/upload/resumable/upl-1";

    /// `(offset, body)` of each chunk a responder accepted.
    type ChunkLog = Arc<Mutex<Vec<(u64, Vec<u8>)>>>;

    /// Accepts every chunk, recording `(offset, body)`; optionally fails
    /// the first `fail_first` requests with 503.
    struct PatchResponder {
        log: ChunkLog,
        fail_first: usize,
        calls: AtomicUsize,
    }

    impl Respond for PatchResponder {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            if n < self.fail_first {
                return ResponseTemplate::new(503);
            }
            let offset: u64 = req
                .headers
                .get("upload-offset")
                .unwrap()
                .to_str()
                .unwrap()
                .parse()
                .unwrap();
            self.log.lock().unwrap().push((offset, req.body.clone()));
            ResponseTemplate::new(204)
                .insert_header(
                    "upload-offset",
                    (offset + req.body.len() as u64).to_string(),
                )
                .insert_header("tus-resumable", "1.0.0")
        }
    }

    fn decode_metadata(raw: &str) -> Vec<(String, String)> {
        raw.split(',')
            .map(|pair| {
                let (k, v) = pair.split_once(' ').unwrap();
                let v = base64::engine::general_purpose::STANDARD.decode(v).unwrap();
                (k.to_string(), String::from_utf8(v).unwrap())
            })
            .collect()
    }

    async fn mount_patch(server: &MockServer, fail_first: usize) -> ChunkLog {
        let log = Arc::new(Mutex::new(Vec::new()));
        Mock::given(method("PATCH"))
            .and(path(UPLOAD_PATH))
            .and(header("tus-resumable", "1.0.0"))
            .and(header("content-type", "application/offset+octet-stream"))
            .respond_with(PatchResponder {
                log: log.clone(),
                fail_first,
                calls: AtomicUsize::new(0),
            })
            .mount(server)
            .await;
        log
    }

    async fn mount_create(server: &MockServer) {
        Mock::given(method("POST"))
            .and(path("/storage/v1/upload/resumable"))
            .and(header("tus-resumable", "1.0.0"))
            .respond_with(ResponseTemplate::new(201).insert_header("location", UPLOAD_PATH))
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn uploads_in_chunks_with_metadata_and_progress() {
        let server = MockServer::start().await;
        mount_create(&server).await;
        let log = mount_patch(&server, 0).await;
        let st = StorageClient::new(&server.uri(), "anon").unwrap();
        let progress = Arc::new(Mutex::new(Vec::new()));
        let p = progress.clone();
        let seen_url = Arc::new(Mutex::new(String::new()));
        let su = seen_url.clone();
        let result = st
            .from("videos")
            .resumable_upload("/clips//a.mp4", b"0123456789".to_vec())
            .chunk_size(4)
            .upsert(true)
            .content_type("video/mp4")
            .cache_control("max-age=3600")
            .metadata(serde_json::json!({"k": "v"}))
            .on_progress(move |sent, total| p.lock().unwrap().push((sent, total)))
            .on_upload_url(move |u| *su.lock().unwrap() = u.to_string())
            .send()
            .await
            .unwrap();

        assert_eq!(result.path, "clips/a.mp4");
        assert_eq!(result.size, 10);
        assert!(result.upload_url.ends_with(UPLOAD_PATH));
        assert_eq!(*seen_url.lock().unwrap(), result.upload_url);
        assert_eq!(
            *log.lock().unwrap(),
            vec![
                (0, b"0123".to_vec()),
                (4, b"4567".to_vec()),
                (8, b"89".to_vec())
            ]
        );
        assert_eq!(
            *progress.lock().unwrap(),
            vec![(0, 10), (4, 10), (8, 10), (10, 10)]
        );

        let reqs = server.received_requests().await.unwrap();
        let create = reqs.iter().find(|r| r.method.as_str() == "POST").unwrap();
        assert_eq!(create.headers.get("upload-length").unwrap(), "10");
        assert_eq!(create.headers.get("x-upsert").unwrap(), "true");
        assert_eq!(create.headers.get("authorization").unwrap(), "Bearer anon");
        let meta = decode_metadata(
            create
                .headers
                .get("upload-metadata")
                .unwrap()
                .to_str()
                .unwrap(),
        );
        assert_eq!(
            meta,
            vec![
                ("bucketName".to_string(), "videos".to_string()),
                ("objectName".to_string(), "clips/a.mp4".to_string()),
                ("contentType".to_string(), "video/mp4".to_string()),
                ("cacheControl".to_string(), "3600".to_string()),
                ("metadata".to_string(), r#"{"k":"v"}"#.to_string()),
            ]
        );
    }

    #[tokio::test]
    async fn content_encoding_is_sent_in_upload_metadata() {
        let server = MockServer::start().await;
        mount_create(&server).await;
        mount_patch(&server, 0).await;
        let st = StorageClient::new(&server.uri(), "anon").unwrap();
        st.from("b")
            .resumable_upload("f.json.gz", b"gz".to_vec())
            .content_type("application/json")
            .content_encoding("gzip")
            .send()
            .await
            .unwrap();
        let reqs = server.received_requests().await.unwrap();
        let create = reqs.iter().find(|r| r.method.as_str() == "POST").unwrap();
        let raw = create
            .headers
            .get("upload-metadata")
            .unwrap()
            .to_str()
            .unwrap();
        // base64("gzip") == "Z3ppcA=="
        assert!(
            raw.split(',').any(|p| p == "contentEncoding Z3ppcA=="),
            "{raw}"
        );
        assert_eq!(
            decode_metadata(raw),
            vec![
                ("bucketName".to_string(), "b".to_string()),
                ("objectName".to_string(), "f.json.gz".to_string()),
                ("contentType".to_string(), "application/json".to_string()),
                ("contentEncoding".to_string(), "gzip".to_string()),
            ]
        );
    }

    #[tokio::test]
    async fn retries_transient_failure_and_resyncs_offset() {
        let server = MockServer::start().await;
        mount_create(&server).await;
        let log = mount_patch(&server, 2).await;
        Mock::given(method("HEAD"))
            .and(path(UPLOAD_PATH))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("upload-offset", "0")
                    .insert_header("upload-length", "6"),
            )
            .mount(&server)
            .await;
        let st = StorageClient::new(&server.uri(), "k").unwrap();
        st.from("b")
            .resumable_upload("f.bin", b"abcdef".to_vec())
            .chunk_size(3)
            .retry_delays(vec![Duration::ZERO; 2])
            .send()
            .await
            .unwrap();
        assert_eq!(
            *log.lock().unwrap(),
            vec![(0, b"abc".to_vec()), (3, b"def".to_vec())]
        );
        let heads = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.method.as_str() == "HEAD")
            .count();
        assert_eq!(heads, 2);
    }

    #[tokio::test]
    async fn gives_up_after_retry_budget() {
        let server = MockServer::start().await;
        mount_create(&server).await;
        mount_patch(&server, 100).await;
        Mock::given(method("HEAD"))
            .and(path(UPLOAD_PATH))
            .respond_with(ResponseTemplate::new(200).insert_header("upload-offset", "0"))
            .mount(&server)
            .await;
        let st = StorageClient::new(&server.uri(), "k").unwrap();
        let err = st
            .from("b")
            .resumable_upload("f.bin", b"abcdef".to_vec())
            .retry_delays(vec![Duration::ZERO; 2])
            .send()
            .await
            .unwrap_err();
        assert_eq!(err.status(), Some(503));
    }

    #[tokio::test]
    async fn resumes_from_server_offset() {
        let server = MockServer::start().await;
        let log = mount_patch(&server, 0).await;
        Mock::given(method("HEAD"))
            .and(path(UPLOAD_PATH))
            .and(header("tus-resumable", "1.0.0"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("upload-offset", "6")
                    .insert_header("upload-length", "10"),
            )
            .mount(&server)
            .await;
        // Resuming must not create a new upload.
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        let st = StorageClient::new(&server.uri(), "k").unwrap();
        let resume = format!("{}{}", server.uri(), UPLOAD_PATH);
        st.from("b")
            .resumable_upload("f.bin", b"0123456789".to_vec())
            .resume_from(&resume)
            .send()
            .await
            .unwrap();
        assert_eq!(*log.lock().unwrap(), vec![(6, b"6789".to_vec())]);
    }

    #[tokio::test]
    async fn uploads_from_file() {
        let server = MockServer::start().await;
        mount_create(&server).await;
        let log = mount_patch(&server, 0).await;
        let file = std::env::temp_dir().join(format!(
            "supabase-storage-tus-test-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::write(&file, b"hello world").unwrap();
        let st = StorageClient::new(&server.uri(), "k").unwrap();
        let result = st
            .from("b")
            .resumable_upload_file("f.txt", &file)
            .chunk_size(5)
            .send()
            .await;
        let _ = std::fs::remove_file(&file);
        assert_eq!(result.unwrap().size, 11);
        let body: Vec<u8> = log
            .lock()
            .unwrap()
            .iter()
            .flat_map(|(_, b)| b.clone())
            .collect();
        assert_eq!(body, b"hello world");
    }

    #[tokio::test]
    async fn rejects_foreign_location_and_fatal_errors() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(201).insert_header(
                "location",
                "https://evil.example/storage/v1/upload/resumable/x",
            ))
            .mount(&server)
            .await;
        let st = StorageClient::new(&server.uri(), "k").unwrap();
        let err = st
            .from("b")
            .resumable_upload("f", b"x".to_vec())
            .send()
            .await
            .unwrap_err();
        assert!(matches!(err, StorageError::InvalidConfig(_)), "{err:?}");

        let err = st
            .from("b")
            .resumable_upload("f", b"x".to_vec())
            .resume_from("/storage/v1/upload/resumable/../../rest/v1/x")
            .send()
            .await
            .unwrap_err();
        assert!(matches!(err, StorageError::InvalidConfig(_)), "{err:?}");

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(409).set_body_json(serde_json::json!({
                "statusCode": "409", "error": "Duplicate", "message": "The resource already exists"
            })))
            .expect(1)
            .mount(&server)
            .await;
        let st = StorageClient::new(&server.uri(), "k").unwrap();
        let err = st
            .from("b")
            .resumable_upload("f", b"x".to_vec())
            .send()
            .await
            .unwrap_err();
        assert_eq!(err.code(), Some("Duplicate"));

        let err = st
            .from("b")
            .resumable_upload("../x", b"x".to_vec())
            .send()
            .await
            .unwrap_err();
        assert!(matches!(err, StorageError::InvalidPath(_)), "{err:?}");
    }

    // ─── Offset conflicts, bad offsets, HEAD resync, upload URLs ───

    /// Serves `responses` in order (the last one repeats) and records the
    /// `Upload-Offset` request header of each call.
    struct Script {
        responses: Vec<ResponseTemplate>,
        calls: AtomicUsize,
        offsets: Arc<Mutex<Vec<Option<String>>>>,
    }

    impl Respond for Script {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            self.offsets.lock().unwrap().push(
                req.headers
                    .get("upload-offset")
                    .map(|v| v.to_str().unwrap().to_string()),
            );
            self.responses[n.min(self.responses.len() - 1)].clone()
        }
    }

    async fn mount_script(
        server: &MockServer,
        verb: &str,
        responses: Vec<ResponseTemplate>,
    ) -> Arc<Mutex<Vec<Option<String>>>> {
        let offsets = Arc::new(Mutex::new(Vec::new()));
        Mock::given(method(verb))
            .and(path(UPLOAD_PATH))
            .respond_with(Script {
                responses,
                calls: AtomicUsize::new(0),
                offsets: offsets.clone(),
            })
            .mount(server)
            .await;
        offsets
    }

    fn offset_resp(status: u16, offset: &str) -> ResponseTemplate {
        ResponseTemplate::new(status).insert_header("upload-offset", offset)
    }

    fn count(reqs: &[Request], verb: &str) -> usize {
        reqs.iter().filter(|r| r.method.as_str() == verb).count()
    }

    #[tokio::test]
    async fn offset_conflict_resyncs_from_head() {
        let server = MockServer::start().await;
        mount_create(&server).await;
        // The first PATCH conflicts: the server already has bytes 0..3.
        let patches = mount_script(
            &server,
            "PATCH",
            vec![ResponseTemplate::new(409), offset_resp(204, "6")],
        )
        .await;
        let heads = mount_script(
            &server,
            "HEAD",
            vec![offset_resp(200, "3").insert_header("upload-length", "6")],
        )
        .await;
        let st = StorageClient::new(&server.uri(), "k").unwrap();
        let result = st
            .from("b")
            .resumable_upload("f.bin", b"abcdef".to_vec())
            .chunk_size(3)
            .retry_delays(vec![Duration::ZERO])
            .send()
            .await
            .unwrap();
        assert_eq!(result.size, 6);
        assert_eq!(
            *patches.lock().unwrap(),
            vec![Some("0".to_string()), Some("3".to_string())]
        );
        assert_eq!(heads.lock().unwrap().len(), 1);
        let reqs = server.received_requests().await.unwrap();
        let bodies: Vec<&[u8]> = reqs
            .iter()
            .filter(|r| r.method.as_str() == "PATCH")
            .map(|r| r.body.as_slice())
            .collect();
        assert_eq!(bodies, vec![&b"abc"[..], &b"def"[..]]);
    }

    #[tokio::test]
    async fn offset_conflict_gives_up_after_budget() {
        let server = MockServer::start().await;
        mount_create(&server).await;
        let patches = mount_script(&server, "PATCH", vec![ResponseTemplate::new(409)]).await;
        mount_script(&server, "HEAD", vec![offset_resp(200, "0")]).await;
        let st = StorageClient::new(&server.uri(), "k").unwrap();
        let err = st
            .from("b")
            .resumable_upload("f.bin", b"abc".to_vec())
            .retry_delays(vec![Duration::ZERO; 2])
            .send()
            .await
            .unwrap_err();
        assert_eq!(err.status(), Some(409));
        assert_eq!(patches.lock().unwrap().len(), 3);
    }

    #[tokio::test]
    async fn patch_offset_beyond_total_or_not_advancing_is_an_error() {
        for bad in ["999", "0"] {
            let server = MockServer::start().await;
            mount_create(&server).await;
            let patches = mount_script(&server, "PATCH", vec![offset_resp(204, bad)]).await;
            let st = StorageClient::new(&server.uri(), "k").unwrap();
            let err = st
                .from("b")
                .resumable_upload("f.bin", b"abcdef".to_vec())
                .chunk_size(3)
                .send()
                .await
                .unwrap_err();
            assert!(
                err.to_string().contains("invalid Upload-Offset"),
                "{bad}: {err}"
            );
            // Fails at once: no retry, no loop.
            assert_eq!(patches.lock().unwrap().len(), 1, "{bad}");
        }
    }

    #[tokio::test]
    async fn patch_missing_or_garbage_offset_header_is_an_error() {
        let cases: Vec<ResponseTemplate> = vec![
            ResponseTemplate::new(204),
            offset_resp(204, "abc"),
            offset_resp(204, "-1"),
            offset_resp(204, "1.5"),
            offset_resp(204, "0x3"),
            // u64::MAX + 1
            offset_resp(204, "18446744073709551616"),
        ];
        for (i, resp) in cases.into_iter().enumerate() {
            let server = MockServer::start().await;
            mount_create(&server).await;
            let patches = mount_script(&server, "PATCH", vec![resp]).await;
            let st = StorageClient::new(&server.uri(), "k").unwrap();
            let err = st
                .from("b")
                .resumable_upload("f.bin", b"abc".to_vec())
                .send()
                .await
                .unwrap_err();
            assert!(
                err.to_string()
                    .contains("PATCH response has no Upload-Offset"),
                "case {i}: {err}"
            );
            assert_eq!(err.status(), Some(204), "case {i}");
            assert_eq!(patches.lock().unwrap().len(), 1, "case {i}");
        }
    }

    #[tokio::test]
    async fn head_resync_offset_beyond_total_is_an_error() {
        let server = MockServer::start().await;
        mount_create(&server).await;
        let patches = mount_script(&server, "PATCH", vec![ResponseTemplate::new(503)]).await;
        mount_script(&server, "HEAD", vec![offset_resp(200, "99")]).await;
        let st = StorageClient::new(&server.uri(), "k").unwrap();
        let err = st
            .from("b")
            .resumable_upload("f.bin", b"abcdef".to_vec())
            .retry_delays(vec![Duration::ZERO; 3])
            .send()
            .await
            .unwrap_err();
        assert!(
            matches!(&err, StorageError::InvalidConfig(m) if m.contains("server offset 99 exceeds upload length 6")),
            "{err:?}"
        );
        assert_eq!(patches.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn head_resync_retries_transient_head_failure() {
        let server = MockServer::start().await;
        mount_create(&server).await;
        let patches = mount_script(
            &server,
            "PATCH",
            vec![ResponseTemplate::new(503), offset_resp(204, "4")],
        )
        .await;
        let heads = mount_script(
            &server,
            "HEAD",
            vec![ResponseTemplate::new(502), offset_resp(200, "0")],
        )
        .await;
        let st = StorageClient::new(&server.uri(), "k").unwrap();
        st.from("b")
            .resumable_upload("f.bin", b"abcd".to_vec())
            .retry_delays(vec![Duration::ZERO; 2])
            .send()
            .await
            .unwrap();
        assert_eq!(
            *patches.lock().unwrap(),
            vec![Some("0".to_string()), Some("0".to_string())]
        );
        assert_eq!(heads.lock().unwrap().len(), 2);

        // The PATCH and HEAD failures share the budget: one retry is not
        // enough for both.
        let server = MockServer::start().await;
        mount_create(&server).await;
        mount_script(
            &server,
            "PATCH",
            vec![ResponseTemplate::new(503), offset_resp(204, "4")],
        )
        .await;
        mount_script(
            &server,
            "HEAD",
            vec![ResponseTemplate::new(502), offset_resp(200, "0")],
        )
        .await;
        let st = StorageClient::new(&server.uri(), "k").unwrap();
        let err = st
            .from("b")
            .resumable_upload("f.bin", b"abcd".to_vec())
            .retry_delays(vec![Duration::ZERO])
            .send()
            .await
            .unwrap_err();
        assert_eq!(err.status(), Some(502));
    }

    #[tokio::test]
    async fn head_resync_fatal_responses() {
        // A HEAD response has no body, so only the status is reported.
        let cases: Vec<(ResponseTemplate, &str)> = vec![
            (
                ResponseTemplate::new(403),
                "Storage API error (403): HTTP 403",
            ),
            (
                ResponseTemplate::new(200),
                "HEAD response has no Upload-Offset",
            ),
            (
                offset_resp(200, "lots"),
                "HEAD response has no Upload-Offset",
            ),
        ];
        for (head, want) in cases {
            let server = MockServer::start().await;
            mount_create(&server).await;
            let patches = mount_script(&server, "PATCH", vec![ResponseTemplate::new(500)]).await;
            let heads = mount_script(&server, "HEAD", vec![head]).await;
            let st = StorageClient::new(&server.uri(), "k").unwrap();
            let err = st
                .from("b")
                .resumable_upload("f.bin", b"abcd".to_vec())
                .retry_delays(vec![Duration::ZERO; 3])
                .send()
                .await
                .unwrap_err();
            assert!(err.to_string().contains(want), "{want}: {err}");
            assert_eq!(patches.lock().unwrap().len(), 1, "{want}");
            assert_eq!(heads.lock().unwrap().len(), 1, "{want}");
        }
    }

    #[tokio::test]
    async fn resume_from_gone_upload_creates_a_new_one() {
        for gone in [404, 410] {
            let server = MockServer::start().await;
            mount_create(&server).await;
            let patches = mount_patch(&server, 0).await;
            Mock::given(method("HEAD"))
                .and(path("/storage/v1/upload/resumable/old"))
                .respond_with(ResponseTemplate::new(gone))
                .expect(1)
                .mount(&server)
                .await;
            let st = StorageClient::new(&server.uri(), "k").unwrap();
            let result = st
                .from("b")
                .resumable_upload("f.bin", b"abc".to_vec())
                .resume_from("/storage/v1/upload/resumable/old")
                .send()
                .await
                .unwrap();
            assert!(result.upload_url.ends_with(UPLOAD_PATH));
            let reqs = server.received_requests().await.unwrap();
            assert_eq!(count(&reqs, "POST"), 1, "{gone}");
            assert_eq!(*patches.lock().unwrap(), vec![(0, b"abc".to_vec())]);
        }
    }

    #[tokio::test]
    async fn resume_from_rejects_inconsistent_server_state() {
        // Offset beyond the source with no Upload-Length, and a length mismatch.
        let cases = [
            (
                offset_resp(200, "10"),
                "server offset 10 exceeds upload length 3",
            ),
            (
                offset_resp(200, "0").insert_header("upload-length", "4"),
                "server has 4 bytes, source has 3",
            ),
        ];
        for (head, want) in cases {
            let server = MockServer::start().await;
            mount_script(&server, "HEAD", vec![head]).await;
            let st = StorageClient::new(&server.uri(), "k").unwrap();
            let err = st
                .from("b")
                .resumable_upload("f.bin", b"abc".to_vec())
                .resume_from(UPLOAD_PATH)
                .send()
                .await
                .unwrap_err();
            assert!(
                matches!(&err, StorageError::InvalidConfig(m) if m.contains(want)),
                "{want}: {err:?}"
            );
            let reqs = server.received_requests().await.unwrap();
            assert_eq!(count(&reqs, "PATCH") + count(&reqs, "POST"), 0, "{want}");
        }
    }

    #[tokio::test]
    async fn create_without_location_is_an_error() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(201))
            .expect(1)
            .mount(&server)
            .await;
        let st = StorageClient::new(&server.uri(), "k").unwrap();
        let err = st
            .from("b")
            .resumable_upload("f", b"x".to_vec())
            .send()
            .await
            .unwrap_err();
        assert!(err.to_string().contains("no Location header"), "{err}");
    }

    /// A `Location` on another origin (here: another port) is rejected
    /// before any upload data or credentials are sent there.
    #[tokio::test]
    async fn cross_origin_location_receives_nothing() {
        let other = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(offset_resp(204, "1"))
            .mount(&other)
            .await;
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(201).insert_header(
                "location",
                format!("{}/storage/v1/upload/resumable/x", other.uri()).as_str(),
            ))
            .mount(&server)
            .await;
        let st = StorageClient::new(&server.uri(), "k").unwrap();
        let err = st
            .from("b")
            .resumable_upload("f", b"x".to_vec())
            .send()
            .await
            .unwrap_err();
        assert!(matches!(err, StorageError::InvalidConfig(_)), "{err:?}");
        assert!(other.received_requests().await.unwrap().is_empty());
        // Resuming from such a URL is rejected the same way.
        let other_url = format!("{}{}", other.uri(), UPLOAD_PATH);
        let err = st
            .from("b")
            .resumable_upload("f", b"x".to_vec())
            .resume_from(&other_url)
            .send()
            .await
            .unwrap_err();
        assert!(matches!(err, StorageError::InvalidConfig(_)), "{err:?}");
        assert!(other.received_requests().await.unwrap().is_empty());
    }

    #[test]
    fn validate_upload_url_cases() {
        let st = StorageClient::new("https://x.supabase.co", "k").unwrap();
        let upload = st.from("b").resumable_upload("f", b"x".to_vec());
        let ok = [
            (
                "https://x.supabase.co/storage/v1/upload/resumable/abc",
                "https://x.supabase.co/storage/v1/upload/resumable/abc",
            ),
            (
                "/storage/v1/upload/resumable/abc",
                "https://x.supabase.co/storage/v1/upload/resumable/abc",
            ),
            (
                "/storage/v1/upload/resumable/abc?x=1",
                "https://x.supabase.co/storage/v1/upload/resumable/abc?x=1",
            ),
            (
                "https://X.SUPABASE.CO:443/storage/v1/upload/resumable/a%2Fb",
                "https://x.supabase.co/storage/v1/upload/resumable/a%2Fb",
            ),
        ];
        for (raw, want) in ok {
            assert_eq!(
                upload.validate_upload_url(raw).unwrap().as_str(),
                want,
                "{raw}"
            );
        }
        let bad = [
            // Other origins.
            "https://evil.example/storage/v1/upload/resumable/x",
            "//evil.example/storage/v1/upload/resumable/x",
            "http://x.supabase.co/storage/v1/upload/resumable/x",
            "https://x.supabase.co:8443/storage/v1/upload/resumable/x",
            "https://x.supabase.co.evil.example/storage/v1/upload/resumable/x",
            "https://x.supabase.co@evil.example/storage/v1/upload/resumable/x",
            "javascript:alert(1)",
            "data:text/plain,x",
            // Same origin, outside the resumable endpoint.
            "/storage/v1/object/b/x",
            "/storage/v1/upload/resumableX/y",
            "/storage/v1/upload/resumable",
            "/storage/v1/upload/resumable/",
            "/storage/v1/upload/resumable//x",
            "",
            // A bare id resolves next to `resumable`, not under it.
            "abc",
            // Traversal, raw, percent-encoded, backslashed or tab-split.
            "/storage/v1/upload/resumable/x/../../../rest/v1/t",
            "/storage/v1/upload/resumable/%2e%2e/%2e%2e/%2e%2e/rest/v1/t",
            "/storage/v1/upload/resumable/%2E%2E/x",
            "/storage/v1/upload/resumable/..\\..\\..\\rest\\v1\\t",
            "/storage/v1/upload/resumable/.\t./.\t./.\t./rest/v1/t",
        ];
        for raw in bad {
            assert!(
                matches!(
                    upload.validate_upload_url(raw),
                    Err(StorageError::InvalidConfig(_))
                ),
                "{raw:?} -> {:?}",
                upload.validate_upload_url(raw)
            );
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    mod lean_oracle_tus_tests {
        use super::*;
        use proptest::prelude::*;
        use std::io::{BufRead, BufReader, Write};
        use std::path::PathBuf;
        use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
        use std::sync::{Mutex, OnceLock};

        struct Oracle(Child, ChildStdin, BufReader<ChildStdout>);
        impl Drop for Oracle {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        fn query_oracle(cmd: &str) -> Option<String> {
            static ORACLE: OnceLock<Mutex<Option<Oracle>>> = OnceLock::new();
            let mutex = ORACLE.get_or_init(|| {
                let bin = std::env::var_os("SUPABASE_LEAN_ORACLE")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| {
                        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                            .join("../../formal/lean/.lake/build/bin/supabase-oracle")
                    });
                if !bin.exists() {
                    if std::env::var_os("SUPABASE_LEAN_ORACLE").is_some() {
                        panic!("SUPABASE_LEAN_ORACLE set to {:?}, but file not found", bin);
                    }
                    return Mutex::new(None);
                }
                let mut child = Command::new(&bin)
                    .arg("batch")
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .spawn()
                    .expect("spawn supabase-oracle");
                let stdin = child.stdin.take().unwrap();
                let stdout = BufReader::new(child.stdout.take().unwrap());
                Mutex::new(Some(Oracle(child, stdin, stdout)))
            });
            let mut guard = mutex.lock().unwrap_or_else(|e| e.into_inner());
            guard.as_mut().map(|o| {
                writeln!(o.1, "{cmd}").unwrap();
                o.1.flush().unwrap();
                let mut line = String::new();
                o.2.read_line(&mut line).unwrap();
                line.trim_end_matches(['\r', '\n']).to_string()
            })
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(256))]

            /// Fuzz TUS `is_transient` status classification against Lean `StoragePathAndTus.tusStatusTransient`.
            #[test]
            fn lean_oracle_proptest_tus_transient_status(
                status in prop_oneof![
                    Just(200u16), Just(400), Just(401), Just(403), Just(404),
                    Just(409), Just(412), Just(422), Just(423), Just(429),
                    500u16..605,
                ],
                conflict_ok in any::<bool>(),
            ) {
                let Some(lean) = query_oracle(&format!(
                    "tus-transient {status} {}",
                    u8::from(conflict_ok)
                )) else {
                    return Ok(());
                };
                let err = StorageError::api(status, "test");
                prop_assert_eq!(is_transient(&err, conflict_ok), lean == "1");
            }
        }
    }
}
