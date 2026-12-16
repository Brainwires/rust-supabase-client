use std::fmt;

use base64::Engine;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::Method;
use serde_json::json;
use url::Url;

use crate::client::StorageClient;
use crate::error::StorageError;
use crate::path::{bucket_segment, normalize_object_path, object_segments};
use crate::types::*;

/// File operations API scoped to a specific bucket.
///
/// Created via `StorageClient::from("bucket_name")`.
///
/// Object paths are split on `/` and each segment is percent-encoded, so
/// names may contain spaces, `?`, `#` or `%`. Leading, trailing and repeated
/// slashes are ignored (`"/a//b/"` is `a/b`, as in storage-js). Paths with
/// `.` or `..` segments, or with no segments at all, are rejected with
/// [`StorageError::InvalidPath`].
///
/// # Example
/// ```ignore
/// let file_api = storage.from("avatars");
/// file_api.upload("photo.png", data, FileOptions::new()).await?;
/// let bytes = file_api.download("photo.png").await?;
/// ```
#[derive(Clone)]
pub struct StorageBucketApi {
    client: StorageClient,
    bucket_id: String,
}

impl fmt::Debug for StorageBucketApi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StorageBucketApi")
            .field("client", &self.client)
            .field("bucket_id", &self.bucket_id)
            .finish()
    }
}

impl StorageBucketApi {
    pub(crate) fn new(client: StorageClient, bucket_id: String) -> Self {
        Self { client, bucket_id }
    }

    /// URL for `<prefix...>/<bucket>/<path...>`, validating bucket and path.
    pub(crate) fn object_url(&self, prefix: &[&str], path: &str) -> Result<Url, StorageError> {
        let bucket = bucket_segment(&self.bucket_id)?;
        let mut segments: Vec<&str> = prefix.to_vec();
        segments.push(bucket);
        segments.extend(object_segments(path)?);
        Ok(self.client.endpoint(&segments))
    }

    /// URL for `<prefix...>/<bucket>`.
    fn bucket_url(&self, prefix: &[&str]) -> Result<Url, StorageError> {
        let bucket = bucket_segment(&self.bucket_id)?;
        let mut segments: Vec<&str> = prefix.to_vec();
        segments.push(bucket);
        Ok(self.client.endpoint(&segments))
    }

    /// Public-URL builder for the infallible `get_public_url*` methods: like
    /// `object_url` but `.`/`..` and empty segments are dropped by
    /// `PathSegmentsMut::push`, so the result always stays under
    /// `<prefix>/<bucket>/`. The `try_*` methods use `object_url` instead.
    fn public_url(&self, prefix: &[&str], path: &str) -> Url {
        let mut segments: Vec<&str> = prefix.to_vec();
        segments.push(&self.bucket_id);
        segments.extend(path.split('/').filter(|s| !s.is_empty()));
        self.client.endpoint(&segments)
    }

    pub(crate) fn apply_file_options(
        mut req: supabase_client_core::http::RequestBuilder,
        opts: &FileOptions,
    ) -> Result<supabase_client_core::http::RequestBuilder, StorageError> {
        if let Some(cache) = &opts.cache_control {
            req = req.header("cache-control", header_value(&cache_control_header(cache))?);
        }
        if let Some(upsert) = opts.upsert {
            req = req.header("x-upsert", if upsert { "true" } else { "false" });
        }
        if let Some(metadata) = &opts.metadata {
            req = req.header("x-metadata", encode_metadata(metadata)?);
        }
        if let Some(encoding) = &opts.content_encoding {
            req = req.header("content-encoding", header_value(encoding)?);
        }
        let custom = custom_upload_headers(opts)?;
        if !custom.is_empty() {
            req = req.headers(custom);
        }
        Ok(req)
    }

    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    pub(crate) fn client(&self) -> &StorageClient {
        &self.client
    }

    /// Upload a file to the bucket.
    ///
    /// Mirrors `supabase.storage.from('bucket').upload(path, file, options)`.
    #[tracing::instrument(name = "storage.upload", skip_all, fields(bucket = %self.bucket_id))]
    pub async fn upload(
        &self,
        path: &str,
        data: Vec<u8>,
        options: FileOptions,
    ) -> Result<UploadResponse, StorageError> {
        let url = self.object_url(&["object"], path)?;
        let content_type = options
            .content_type
            .as_deref()
            .unwrap_or("application/octet-stream");

        let req = self
            .client
            .request(Method::POST, url)
            .await?
            .header("content-type", header_value(content_type)?)
            .body(data);
        let req = Self::apply_file_options(req, &options)?;

        let resp = req.send().await?;
        self.client.handle_response(resp).await
    }

    /// Update (replace) a file in the bucket.
    ///
    /// Mirrors `supabase.storage.from('bucket').update(path, file, options)`.
    #[tracing::instrument(name = "storage.update", skip_all, fields(bucket = %self.bucket_id))]
    pub async fn update(
        &self,
        path: &str,
        data: Vec<u8>,
        options: Option<FileOptions>,
    ) -> Result<UploadResponse, StorageError> {
        let url = self.object_url(&["object"], path)?;
        let opts = options.unwrap_or_default();
        let content_type = opts
            .content_type
            .as_deref()
            .unwrap_or("application/octet-stream");

        let req = self
            .client
            .request(Method::PUT, url)
            .await?
            .header("content-type", header_value(content_type)?)
            .body(data);
        let req = Self::apply_file_options(req, &opts)?;

        let resp = req.send().await?;
        self.client.handle_response(resp).await
    }

    /// Upload a file to the bucket, reporting byte transfer progress.
    ///
    /// On native targets the body is streamed in chunks so `on_progress`
    /// fires incrementally as bytes are handed to the HTTP stack. On `wasm32`
    /// the browser `fetch` API does not expose upload byte streaming, so a
    /// single progress report is emitted when the body is handed to `fetch`.
    /// A zero-byte body always emits one report with `bytes_transferred: 0`
    /// and `total_bytes: Some(0)`.
    #[tracing::instrument(name = "storage.upload", skip_all, fields(bucket = %self.bucket_id))]
    pub async fn upload_with_progress<F>(
        &self,
        path: &str,
        data: Vec<u8>,
        options: FileOptions,
        on_progress: F,
    ) -> Result<UploadResponse, StorageError>
    where
        F: Fn(TransferProgress) + Send + Sync + 'static,
    {
        self.send_upload_with_progress(Method::POST, path, data, options, on_progress)
            .await
    }

    /// Update (replace) a file in the bucket, reporting byte transfer progress.
    ///
    /// See [`upload_with_progress`](Self::upload_with_progress) for progress
    /// semantics.
    #[tracing::instrument(name = "storage.update", skip_all, fields(bucket = %self.bucket_id))]
    pub async fn update_with_progress<F>(
        &self,
        path: &str,
        data: Vec<u8>,
        options: Option<FileOptions>,
        on_progress: F,
    ) -> Result<UploadResponse, StorageError>
    where
        F: Fn(TransferProgress) + Send + Sync + 'static,
    {
        self.send_upload_with_progress(
            Method::PUT,
            path,
            data,
            options.unwrap_or_default(),
            on_progress,
        )
        .await
    }

    async fn send_upload_with_progress<F>(
        &self,
        method: Method,
        path: &str,
        data: Vec<u8>,
        options: FileOptions,
        on_progress: F,
    ) -> Result<UploadResponse, StorageError>
    where
        F: Fn(TransferProgress) + Send + Sync + 'static,
    {
        let url = self.object_url(&["object"], path)?;
        let content_type = options
            .content_type
            .as_deref()
            .unwrap_or("application/octet-stream");
        let req = self
            .client
            .request(method, url)
            .await?
            .header("content-type", header_value(content_type)?);
        let req = Self::apply_file_options(req, &options)?;
        let req = attach_progress_body(req, data, on_progress);
        let resp = req.send().await?;
        self.client.handle_response(resp).await
    }

    /// Download a file from the bucket.
    ///
    /// Returns the raw file bytes. See
    /// [`StorageClient::with_max_download_size`] to bound the size.
    #[tracing::instrument(name = "storage.download", skip_all, fields(bucket = %self.bucket_id))]
    pub async fn download(&self, path: &str) -> Result<Vec<u8>, StorageError> {
        let url = self.object_url(&["object"], path)?;
        let resp = self
            .client
            .send_read_only(self.client.request(Method::GET, url).await?)
            .await?;
        self.client.handle_bytes_response(resp).await
    }

    /// Download a file, reporting byte transfer progress after the 2xx
    /// response headers arrive.
    ///
    /// Nothing is reported for error responses. `total_bytes` is `None` when
    /// the response omits `Content-Length` or carries a `Content-Encoding`
    /// header (whose length reflects encoded rather than decoded bytes). A
    /// zero-byte body emits one report `(0, Some(0))`.
    #[tracing::instrument(name = "storage.download", skip_all, fields(bucket = %self.bucket_id))]
    pub async fn download_with_progress<F>(
        &self,
        path: &str,
        options: &DownloadOptions,
        on_progress: F,
    ) -> Result<Vec<u8>, StorageError>
    where
        F: Fn(TransferProgress) + Send + Sync + 'static,
    {
        let url = self.download_url(path, options)?;
        let resp = self
            .client
            .send_read_only(self.client.request(Method::GET, url).await?)
            .await?;
        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(self.client.parse_error(status, resp).await);
        }
        let total_bytes = download_total_bytes(&resp);
        read_download_with_progress(
            resp,
            self.client.max_download_bytes(),
            total_bytes,
            on_progress,
        )
        .await
    }

    /// List files in the bucket.
    ///
    /// `path` is the folder prefix (e.g., `"folder"` or `None` for root).
    #[tracing::instrument(name = "storage.list", skip_all, fields(bucket = %self.bucket_id))]
    pub async fn list(
        &self,
        path: Option<&str>,
        options: Option<SearchOptions>,
    ) -> Result<Vec<FileObject>, StorageError> {
        let url = self.bucket_url(&["object", "list"])?;

        let mut body = json!({
            "prefix": path.unwrap_or(""),
        });

        if let Some(opts) = options {
            if let Some(limit) = opts.limit {
                body["limit"] = json!(limit);
            }
            if let Some(offset) = opts.offset {
                body["offset"] = json!(offset);
            }
            if let Some(sort_by) = opts.sort_by {
                body["sortBy"] = json!(sort_by);
            }
            if let Some(search) = opts.search {
                body["search"] = json!(search);
            }
            if let Some(nc) = opts.noncurrent_versions {
                body["noncurrentVersions"] = json!(nc);
            }
            if let Some(dm) = opts.delete_markers {
                body["deleteMarkers"] = json!(dm);
            }
            if let Some(exact) = opts.exact_match {
                body["exactMatch"] = json!(exact);
            }
        }

        let resp = self
            .client
            .send_read_only(self.client.request(Method::POST, url).await?.json(&body))
            .await?;
        self.client.handle_response(resp).await
    }

    /// List objects with cursor pagination and optional folder grouping.
    ///
    /// Mirrors `supabase.storage.from('bucket').listV2(options)`
    /// (`POST /object/list-v2/<bucket>`). Pass the returned
    /// [`next_cursor`](SearchV2Result::next_cursor) as
    /// [`SearchV2Options::cursor`] to fetch the next page while
    /// [`has_next`](SearchV2Result::has_next) is `true`. With
    /// [`with_delimiter(true)`](SearchV2Options::with_delimiter), keys are
    /// grouped by `/` into [`folders`](SearchV2Result::folders).
    pub async fn list_v2(
        &self,
        options: Option<SearchV2Options>,
    ) -> Result<SearchV2Result, StorageError> {
        let url = self.bucket_url(&["object", "list-v2"])?;
        let body = options.unwrap_or_default();
        let resp = self
            .client
            .send_read_only(self.client.request(Method::POST, url).await?.json(&body))
            .await?;
        self.client.handle_response(resp).await
    }

    /// Move a file within the bucket.
    ///
    /// Mirrors `supabase.storage.from('bucket').move(from, to)`. Both keys
    /// are normalized and validated like every other object path.
    pub async fn move_file(&self, from: &str, to: &str) -> Result<(), StorageError> {
        self.move_with_options(from, to, &MoveOptions::default())
            .await
    }

    /// Move a file, optionally into another bucket or from a specific
    /// version of a versioned object.
    ///
    /// Mirrors `supabase.storage.from('bucket').move(from, to, { destinationBucket, sourceVersionId })`.
    #[tracing::instrument(name = "storage.move", skip_all, fields(bucket = %self.bucket_id))]
    pub async fn move_with_options(
        &self,
        from: &str,
        to: &str,
        options: &MoveOptions,
    ) -> Result<(), StorageError> {
        let url = self.client.endpoint(&["object", "move"]);
        let mut body = json!({
            "bucketId": bucket_segment(&self.bucket_id)?,
            "sourceKey": normalize_object_path(from)?,
            "destinationKey": normalize_object_path(to)?,
        });
        if let Some(bucket) = &options.destination_bucket {
            body["destinationBucket"] = json!(bucket_segment(bucket)?);
        }
        if let Some(v) = &options.source_version_id {
            body["sourceVersionId"] = json!(v);
        }

        let resp = self
            .client
            .request(Method::POST, url)
            .await?
            .json(&body)
            .send()
            .await?;
        self.client.handle_empty_response(resp).await
    }

    /// Copy a file within the bucket.
    ///
    /// Returns the key of the new file. Both keys are normalized and
    /// validated like every other object path.
    pub async fn copy(&self, from: &str, to: &str) -> Result<String, StorageError> {
        self.copy_with_options(from, to, &CopyOptions::default())
            .await
    }

    /// Copy a file, optionally into another bucket, from a specific version,
    /// or with new metadata instead of the source's.
    ///
    /// Returns the key of the new file (the server's `Key`,
    /// `<bucket>/<path>`, falling back to the normalized destination path).
    ///
    /// Mirrors `supabase.storage.from('bucket').copy(from, to, { destinationBucket, sourceVersionId, copyMetadata, metadata })`.
    #[tracing::instrument(name = "storage.copy", skip_all, fields(bucket = %self.bucket_id))]
    pub async fn copy_with_options(
        &self,
        from: &str,
        to: &str,
        options: &CopyOptions,
    ) -> Result<String, StorageError> {
        let url = self.client.endpoint(&["object", "copy"]);
        let to_key = normalize_object_path(to)?;
        let mut body = json!({
            "bucketId": bucket_segment(&self.bucket_id)?,
            "sourceKey": normalize_object_path(from)?,
            "destinationKey": to_key,
        });
        if let Some(bucket) = &options.destination_bucket {
            body["destinationBucket"] = json!(bucket_segment(bucket)?);
        }
        if let Some(v) = &options.source_version_id {
            body["sourceVersionId"] = json!(v);
        }
        if let Some(copy) = options.copy_metadata {
            body["copyMetadata"] = json!(copy);
            if !copy {
                if let Some(meta) = &options.metadata {
                    body["metadata"] = serde_json::to_value(meta)?;
                }
            }
        }

        let resp = self
            .client
            .request(Method::POST, url)
            .await?
            .json(&body)
            .send()
            .await?;
        let result: serde_json::Value = self.client.handle_response(resp).await?;
        Ok(result
            .get("Key")
            .or_else(|| result.get("key"))
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .unwrap_or(to_key))
    }

    /// Remove files from the bucket.
    ///
    /// Mirrors `supabase.storage.from('bucket').remove([paths])`. Every path
    /// is normalized and validated; one invalid path fails the whole call
    /// before any request is sent.
    #[tracing::instrument(name = "storage.remove", skip_all, fields(bucket = %self.bucket_id))]
    pub async fn remove(&self, paths: Vec<&str>) -> Result<Vec<FileObject>, StorageError> {
        let entries = paths.into_iter().map(DeleteObjectEntry::from).collect();
        self.remove_entries(entries).await
    }

    /// Remove files or specific object versions from the bucket.
    ///
    /// Mirrors `supabase.storage.from('bucket').remove([...])` where entries
    /// may be plain paths ([`DeleteObjectEntry::Path`]) or exact
    /// `(path, version_id)` pairs ([`DeleteObjectEntry::Version`]). Every
    /// path is normalized and validated before any request is sent.
    #[tracing::instrument(name = "storage.remove", skip_all, fields(bucket = %self.bucket_id))]
    pub async fn remove_entries(
        &self,
        entries: Vec<DeleteObjectEntry>,
    ) -> Result<Vec<FileObject>, StorageError> {
        let url = self.bucket_url(&["object"])?;
        let mut prefixes = Vec::with_capacity(entries.len());
        for entry in entries {
            match entry {
                DeleteObjectEntry::Path(p) => {
                    prefixes.push(json!(normalize_object_path(&p)?));
                }
                DeleteObjectEntry::Version { path, version_id } => {
                    if version_id.trim().is_empty() {
                        return Err(StorageError::InvalidConfig(
                            "version_id must not be empty".to_string(),
                        ));
                    }
                    prefixes.push(json!({
                        "path": normalize_object_path(&path)?,
                        "versionId": version_id,
                    }));
                }
            }
        }
        let body = json!({
            "prefixes": prefixes,
        });

        let resp = self
            .client
            .request(Method::DELETE, url)
            .await?
            .json(&body)
            .send()
            .await?;
        self.client.handle_response(resp).await
    }

    /// Permanently delete a single specific version of an object (current or
    /// archived) in a versioned bucket.
    pub async fn remove_version(
        &self,
        path: &str,
        version_id: &str,
    ) -> Result<Vec<FileObject>, StorageError> {
        self.remove_entries(vec![DeleteObjectEntry::version(path, version_id)])
            .await
    }

    /// Purge the CDN cache for one object.
    ///
    /// Mirrors `supabase.storage.from('bucket').purgeCache(path, { transformations })`
    /// (`DELETE /cdn/<bucket>/<path>`). Only available on the hosted platform
    /// with a CDN.
    pub async fn purge_cache(
        &self,
        path: &str,
        options: &PurgeCacheOptions,
    ) -> Result<(), StorageError> {
        let mut url = self.object_url(&["cdn"], path)?;
        if options.transformations {
            url.query_pairs_mut().append_pair("transformations", "true");
        }
        let resp = self
            .client
            .request(Method::DELETE, url)
            .await?
            .json(&json!({}))
            .send()
            .await?;
        self.client.handle_empty_response(resp).await
    }

    /// Create a signed URL for time-limited access to a file.
    ///
    /// `expires_in` is the number of seconds until the URL expires.
    pub async fn create_signed_url(
        &self,
        path: &str,
        expires_in: u64,
    ) -> Result<SignedUrlResponse, StorageError> {
        let url = self.object_url(&["object", "sign"], path)?;
        let body = json!({ "expiresIn": expires_in });

        let resp = self
            .client
            .request(Method::POST, url)
            .await?
            .json(&body)
            .send()
            .await?;
        let mut result: SignedUrlResponse = self.client.handle_response(resp).await?;
        result.signed_url = self.absolute(&result.signed_url)?;
        Ok(result)
    }

    /// Create signed URLs for multiple files.
    ///
    /// `expires_in` is the number of seconds until the URLs expire. Every path
    /// is normalized and validated; one invalid path fails the whole call
    /// before any request is sent.
    pub async fn create_signed_urls(
        &self,
        paths: Vec<&str>,
        expires_in: u64,
    ) -> Result<Vec<SignedUrlBatchEntry>, StorageError> {
        let url = self.bucket_url(&["object", "sign"])?;
        let normalized = paths
            .iter()
            .map(|p| normalize_object_path(p))
            .collect::<Result<Vec<_>, _>>()?;
        let body = json!({
            "expiresIn": expires_in,
            "paths": normalized,
        });

        let resp = self
            .client
            .request(Method::POST, url)
            .await?
            .json(&body)
            .send()
            .await?;
        let mut results: Vec<SignedUrlBatchEntry> = self.client.handle_response(resp).await?;
        for entry in &mut results {
            if let Some(signed_url) = entry.signed_url.as_mut() {
                *signed_url = self.absolute(signed_url)?;
            }
        }
        Ok(results)
    }

    /// Create signed URLs for multiple files with a download filename and/or
    /// cache nonce appended to each URL.
    ///
    /// Mirrors `supabase.storage.from('bucket').createSignedUrls(paths, expiresIn, { download, cacheNonce })`.
    /// `options.transform` and `options.version_id` are not supported by the
    /// batch endpoint and are ignored.
    pub async fn create_signed_urls_with_options(
        &self,
        paths: Vec<&str>,
        expires_in: u64,
        options: &DownloadOptions,
    ) -> Result<Vec<SignedUrlBatchEntry>, StorageError> {
        let mut results = self.create_signed_urls(paths, expires_in).await?;
        for entry in &mut results {
            if let Some(signed_url) = entry.signed_url.as_mut() {
                *signed_url = append_url_options(signed_url, options);
            }
        }
        Ok(results)
    }

    /// Prefix a server-relative signed URL with the storage base URL, or
    /// validate that an absolute URL uses `http` / `https`.
    fn absolute(&self, signed_url: &str) -> Result<String, StorageError> {
        if signed_url.starts_with('/') {
            let base = self.client.base_url().as_str().trim_end_matches('/');
            Ok(format!("{}{}", base, signed_url))
        } else {
            let parsed = Url::parse(signed_url).map_err(|e| {
                StorageError::InvalidConfig(format!("invalid signed URL from server: {}", e))
            })?;
            if !matches!(parsed.scheme(), "http" | "https") {
                return Err(StorageError::InvalidConfig(format!(
                    "signed URL from server has unsupported scheme {:?}",
                    parsed.scheme()
                )));
            }
            Ok(signed_url.to_string())
        }
    }

    /// Get the public URL for a file (no HTTP call, just URL construction).
    ///
    /// Only works for files in public buckets. Each path segment is
    /// percent-encoded; empty, `.` and `..` segments are dropped, so an
    /// invalid path silently yields a URL for a different object. Prefer
    /// [`try_get_public_url`](Self::try_get_public_url), which validates the
    /// bucket id and path like every request method does.
    pub fn get_public_url(&self, path: &str) -> String {
        self.public_url(&["object", "public"], path).to_string()
    }

    /// Get the public URL for a file, validating the bucket id and path.
    ///
    /// Same URL as [`get_public_url`](Self::get_public_url) for valid
    /// paths; returns [`StorageError::InvalidPath`] for paths with `.`/`..`
    /// segments, empty paths, or an invalid bucket id instead of dropping
    /// segments.
    pub fn try_get_public_url(&self, path: &str) -> Result<String, StorageError> {
        Ok(self.object_url(&["object", "public"], path)?.to_string())
    }

    /// Get the public URL for a file with a transform and/or download
    /// filename, validating the bucket id and path.
    ///
    /// Mirrors `supabase.storage.from('bucket').getPublicUrl(path, { transform, download })`:
    /// with a non-empty transform the URL points at `/render/image/public/`.
    pub fn get_public_url_with_options(
        &self,
        path: &str,
        options: &DownloadOptions,
    ) -> Result<String, StorageError> {
        let transform = options.effective_transform();
        let prefix: &[&str] = if transform.is_some() {
            &["render", "image", "public"]
        } else {
            &["object", "public"]
        };
        let mut url = self.object_url(prefix, path)?;
        {
            let mut q = url.query_pairs_mut();
            if let Some(name) = &options.download {
                q.append_pair("download", name);
            }
            if let Some(t) = transform {
                append_transform_pairs(&mut q, t);
            }
            if let Some(nonce) = &options.cache_nonce {
                q.append_pair("cacheNonce", nonce);
            }
            if let Some(v) = &options.version_id {
                q.append_pair("versionId", v);
            }
        }
        if url.query() == Some("") {
            url.set_query(None);
        }
        Ok(url.to_string())
    }

    /// Create a signed URL with a transform, download filename, cache nonce
    /// and/or object version.
    ///
    /// Mirrors `supabase.storage.from('bucket').createSignedUrl(path, expiresIn, { transform, download, cacheNonce, versionId })`:
    /// `transform` and `versionId` go in the request body, `download` and
    /// `cacheNonce` are appended to the returned URL.
    #[tracing::instrument(name = "storage.create_signed_url", skip_all, fields(bucket = %self.bucket_id))]
    pub async fn create_signed_url_with_options(
        &self,
        path: &str,
        expires_in: u64,
        options: &DownloadOptions,
    ) -> Result<SignedUrlResponse, StorageError> {
        let url = self.object_url(&["object", "sign"], path)?;
        let mut body = json!({ "expiresIn": expires_in });
        if let Some(t) = options.effective_transform() {
            body["transform"] = t.to_json();
        }
        if let Some(v) = &options.version_id {
            body["versionId"] = json!(v);
        }
        let resp = self
            .client
            .request(Method::POST, url)
            .await?
            .json(&body)
            .send()
            .await?;
        let mut result: SignedUrlResponse = self.client.handle_response(resp).await?;
        result.signed_url = append_url_options(&self.absolute(&result.signed_url)?, options);
        Ok(result)
    }

    /// Download a file, applying a server-side transform when one is set.
    ///
    /// Mirrors `supabase.storage.from('bucket').download(path, { transform })`.
    /// `download` (the filename) only affects the response's
    /// `Content-Disposition` header.
    #[tracing::instrument(name = "storage.download", skip_all, fields(bucket = %self.bucket_id))]
    pub async fn download_with_options(
        &self,
        path: &str,
        options: &DownloadOptions,
    ) -> Result<Vec<u8>, StorageError> {
        let url = self.download_url(path, options)?;
        let resp = self
            .client
            .send_read_only(self.client.request(Method::GET, url).await?)
            .await?;
        self.client.handle_bytes_response(resp).await
    }

    /// URL for an authenticated download with `options`.
    pub(crate) fn download_url(
        &self,
        path: &str,
        options: &DownloadOptions,
    ) -> Result<Url, StorageError> {
        let transform = options.effective_transform();
        let prefix: &[&str] = if transform.is_some() {
            &["render", "image", "authenticated"]
        } else {
            &["object"]
        };
        let mut url = self.object_url(prefix, path)?;
        {
            let mut q = url.query_pairs_mut();
            if let Some(t) = transform {
                append_transform_pairs(&mut q, t);
            }
            if let Some(name) = &options.download {
                q.append_pair("download", name);
            }
            if let Some(nonce) = &options.cache_nonce {
                q.append_pair("cacheNonce", nonce);
            }
            if let Some(v) = &options.version_id {
                q.append_pair("versionId", v);
            }
        }
        if url.query() == Some("") {
            url.set_query(None);
        }
        Ok(url)
    }

    /// Create a signed upload URL for delegated uploads.
    ///
    /// The returned [`token`](SignedUploadUrlResponse::token) is passed to
    /// [`upload_to_signed_url`](Self::upload_to_signed_url).
    pub async fn create_signed_upload_url(
        &self,
        path: &str,
    ) -> Result<SignedUploadUrlResponse, StorageError> {
        self.create_signed_upload_url_with_options(path, &SignedUploadUrlOptions::default())
            .await
    }

    /// Create a signed upload URL, optionally allowing it to overwrite an
    /// existing object.
    ///
    /// Mirrors `supabase.storage.from('bucket').createSignedUploadUrl(path, { upsert })`.
    /// Fails with [`StorageError::InvalidConfig`] if the server response
    /// carries no token.
    pub async fn create_signed_upload_url_with_options(
        &self,
        path: &str,
        options: &SignedUploadUrlOptions,
    ) -> Result<SignedUploadUrlResponse, StorageError> {
        let url = self.object_url(&["object", "upload", "sign"], path)?;
        let mut req = self
            .client
            .request(Method::POST, url)
            .await?
            .json(&json!({}));
        if options.upsert {
            req = req.header("x-upsert", "true");
        }
        let resp = req.send().await?;
        let mut result: SignedUploadUrlResponse = self.client.handle_response(resp).await?;
        if result.token.is_empty() {
            return Err(StorageError::InvalidConfig(
                "No token returned by API".to_string(),
            ));
        }
        if let Some(u) = result.url.as_mut() {
            *u = self.absolute(u)?;
        }
        if result.path.is_none() {
            result.path = Some(normalize_object_path(path)?);
        }
        Ok(result)
    }

    /// Upload a file using a previously created signed upload URL.
    ///
    /// Honors `content_type` (default `application/octet-stream`),
    /// `cache_control`, `upsert`, `metadata`, `content_encoding` and
    /// `headers` from `options`. Returns the
    /// object path and the `Key` the server reports.
    ///
    /// Transport errors are returned without the request URL, so the upload
    /// token does not end up in logs.
    pub async fn upload_to_signed_url(
        &self,
        token: &str,
        path: &str,
        data: Vec<u8>,
        options: Option<FileOptions>,
    ) -> Result<SignedUploadResponse, StorageError> {
        let clean_path = normalize_object_path(path)?;
        let mut url = self.object_url(&["object", "upload", "sign"], path)?;
        url.query_pairs_mut().append_pair("token", token);

        let opts = options.unwrap_or_default();
        let content_type = opts
            .content_type
            .as_deref()
            .unwrap_or("application/octet-stream");

        let req = self
            .client
            .request(Method::PUT, url)
            .await?
            .header("content-type", header_value(content_type)?)
            .body(data);
        let req = Self::apply_file_options(req, &opts)?;

        let resp = req.send().await.map_err(|e| e.without_url())?;
        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(self.client.parse_error(status, resp).await);
        }
        let body = resp.bytes().await.map_err(|e| e.without_url())?;
        let full_path = serde_json::from_slice::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| {
                v.get("Key")
                    .or_else(|| v.get("key"))
                    .and_then(|k| k.as_str())
                    .map(str::to_string)
            });
        Ok(SignedUploadResponse {
            path: clean_path,
            full_path,
        })
    }

    /// Upload a file using a previously created signed upload URL, reporting
    /// byte transfer progress.
    ///
    /// See [`upload_to_signed_url`](Self::upload_to_signed_url) and
    /// [`upload_with_progress`](Self::upload_with_progress).
    pub async fn upload_to_signed_url_with_progress<F>(
        &self,
        token: &str,
        path: &str,
        data: Vec<u8>,
        options: Option<FileOptions>,
        on_progress: F,
    ) -> Result<SignedUploadResponse, StorageError>
    where
        F: Fn(TransferProgress) + Send + Sync + 'static,
    {
        let clean_path = normalize_object_path(path)?;
        let mut url = self.object_url(&["object", "upload", "sign"], path)?;
        url.query_pairs_mut().append_pair("token", token);

        let opts = options.unwrap_or_default();
        let content_type = opts
            .content_type
            .as_deref()
            .unwrap_or("application/octet-stream");

        let req = self
            .client
            .request(Method::PUT, url)
            .await?
            .header("content-type", header_value(content_type)?);
        let req = Self::apply_file_options(req, &opts)?;
        let req = attach_progress_body(req, data, on_progress);

        let resp = req.send().await.map_err(|e| e.without_url())?;
        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(self.client.parse_error(status, resp).await);
        }
        let body = resp.bytes().await.map_err(|e| e.without_url())?;
        let full_path = serde_json::from_slice::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| {
                v.get("Key")
                    .or_else(|| v.get("key"))
                    .and_then(|k| k.as_str())
                    .map(str::to_string)
            });
        Ok(SignedUploadResponse {
            path: clean_path,
            full_path,
        })
    }

    /// Get file metadata.
    ///
    /// Mirrors `supabase.storage.from('bucket').info(path)`.
    pub async fn info(&self, path: &str) -> Result<FileInfo, StorageError> {
        self.info_with_version(path, None).await
    }

    /// Get the metadata of a file, or of one version of a versioned object.
    ///
    /// Mirrors `supabase.storage.from('bucket').info(path, { versionId })`.
    pub async fn info_with_version(
        &self,
        path: &str,
        version_id: Option<&str>,
    ) -> Result<FileInfo, StorageError> {
        let mut url = self.object_url(&["object", "info", "authenticated"], path)?;
        if let Some(v) = version_id {
            url.query_pairs_mut().append_pair("versionId", v);
        }
        let resp = self
            .client
            .send_read_only(self.client.request(Method::GET, url).await?)
            .await?;
        self.client.handle_response(resp).await
    }

    /// Check if a file exists.
    ///
    /// Mirrors `supabase.storage.from('bucket').exists(path)`: reads the
    /// object's info (`GET /object/info/authenticated/...`) rather than
    /// sending a `HEAD`, whose empty error body cannot tell a missing object
    /// from a missing bucket or a rejected token. Returns `false` when the
    /// server reports error code `NoSuchKey`, or a 404 without an error
    /// code; every other error (missing bucket, invalid JWT, 5xx, ...) is
    /// returned as an error.
    pub async fn exists(&self, path: &str) -> Result<bool, StorageError> {
        let url = self.object_url(&["object", "info", "authenticated"], path)?;
        let resp = self
            .client
            .send_read_only(self.client.request(Method::GET, url).await?)
            .await?;
        let status = resp.status().as_u16();
        if status < 400 {
            return Ok(true);
        }
        let (err, body) = self.client.parse_error_body(status, resp).await;
        let body_code = body.as_ref().and_then(|b| b.code.as_deref());
        if err.code() == Some("NoSuchKey") || (status == 404 && body_code.is_none()) {
            Ok(false)
        } else {
            Err(err)
        }
    }

    /// Download with server-side image transformation.
    ///
    /// Mirrors `supabase.storage.from('bucket').download(path, { transform })`.
    pub async fn download_with_transform(
        &self,
        path: &str,
        transform: &TransformOptions,
    ) -> Result<Vec<u8>, StorageError> {
        let mut url = self.object_url(&["render", "image", "authenticated"], path)?;
        set_transform_query(&mut url, transform);
        let resp = self
            .client
            .send_read_only(self.client.request(Method::GET, url).await?)
            .await?;
        self.client.handle_bytes_response(resp).await
    }

    /// Get public URL with image transformation (no HTTP call).
    ///
    /// Mirrors `supabase.storage.from('bucket').getPublicUrl(path, { transform })`.
    pub fn get_public_url_with_transform(
        &self,
        path: &str,
        transform: &TransformOptions,
    ) -> String {
        let mut url = self.public_url(&["render", "image", "public"], path);
        set_transform_query(&mut url, transform);
        url.to_string()
    }

    /// Create a signed URL with image transformation.
    ///
    /// Mirrors `supabase.storage.from('bucket').createSignedUrl(path, expiresIn, { transform })`.
    pub async fn create_signed_url_with_transform(
        &self,
        path: &str,
        expires_in: u64,
        transform: &TransformOptions,
    ) -> Result<SignedUrlResponse, StorageError> {
        let url = self.object_url(&["object", "sign"], path)?;
        let mut body = json!({ "expiresIn": expires_in });
        if !transform.is_empty() {
            body["transform"] = transform.to_json();
        }

        let resp = self
            .client
            .request(Method::POST, url)
            .await?
            .json(&body)
            .send()
            .await?;
        let mut result: SignedUrlResponse = self.client.handle_response(resp).await?;
        result.signed_url = self.absolute(&result.signed_url)?;
        Ok(result)
    }

    /// Create batch signed URLs with image transformation.
    ///
    /// Mirrors `supabase.storage.from('bucket').createSignedUrls(paths, expiresIn, { transform })`.
    /// Every path is normalized and validated before any request is sent.
    pub async fn create_signed_urls_with_transform(
        &self,
        paths: Vec<&str>,
        expires_in: u64,
        transform: &TransformOptions,
    ) -> Result<Vec<SignedUrlBatchEntry>, StorageError> {
        let url = self.bucket_url(&["object", "sign"])?;
        let normalized = paths
            .iter()
            .map(|p| normalize_object_path(p))
            .collect::<Result<Vec<_>, _>>()?;
        let mut body = json!({
            "expiresIn": expires_in,
            "paths": normalized,
        });
        if !transform.is_empty() {
            body["transform"] = transform.to_json();
        }

        let resp = self
            .client
            .request(Method::POST, url)
            .await?
            .json(&body)
            .send()
            .await?;
        let mut results: Vec<SignedUrlBatchEntry> = self.client.handle_response(resp).await?;
        for entry in &mut results {
            if let Some(signed_url) = entry.signed_url.as_mut() {
                *signed_url = self.absolute(signed_url)?;
            }
        }
        Ok(results)
    }

    /// Move a file to a different bucket.
    ///
    /// Mirrors `supabase.storage.from('bucket').move(from, to, { destinationBucket })`.
    /// Shorthand for [`move_with_options`](Self::move_with_options).
    pub async fn move_to_bucket(
        &self,
        from: &str,
        to_bucket: &str,
        to_path: &str,
    ) -> Result<(), StorageError> {
        self.move_with_options(
            from,
            to_path,
            &MoveOptions::new().destination_bucket(to_bucket),
        )
        .await
    }

    /// Copy a file to a different bucket.
    ///
    /// Returns the key of the new file.
    ///
    /// Mirrors `supabase.storage.from('bucket').copy(from, to, { destinationBucket })`.
    /// Shorthand for [`copy_with_options`](Self::copy_with_options).
    pub async fn copy_to_bucket(
        &self,
        from: &str,
        to_bucket: &str,
        to_path: &str,
    ) -> Result<String, StorageError> {
        self.copy_with_options(
            from,
            to_path,
            &CopyOptions::new().destination_bucket(to_bucket),
        )
        .await
    }

    /// Get a public URL with optional download disposition.
    ///
    /// When `filename` is `Some("file.txt")`, appends `?download=file.txt` to the URL.
    /// When `filename` is `Some("")`, appends `?download=` (uses original filename).
    /// The filename is form-encoded.
    ///
    /// Mirrors `supabase.storage.from('bucket').getPublicUrl(path, { download })`.
    pub fn get_public_url_with_download(&self, path: &str, filename: Option<&str>) -> String {
        let mut url = self.public_url(&["object", "public"], path);
        if let Some(name) = filename {
            url.query_pairs_mut().append_pair("download", name);
        }
        url.to_string()
    }

    /// Create a signed URL with optional download disposition.
    ///
    /// When `filename` is `Some("file.txt")`, appends `&download=file.txt` to the signed URL.
    /// When `filename` is `Some("")`, appends `&download=` (uses original filename).
    /// The filename is form-encoded.
    ///
    /// Mirrors `supabase.storage.from('bucket').createSignedUrl(path, expiresIn, { download })`.
    pub async fn create_signed_url_with_download(
        &self,
        path: &str,
        expires_in: u64,
        filename: Option<&str>,
    ) -> Result<SignedUrlResponse, StorageError> {
        let mut result = self.create_signed_url(path, expires_in).await?;
        if let Some(name) = filename {
            result.signed_url = append_download(&result.signed_url, name);
        }
        Ok(result)
    }

    /// Get the bucket ID this API is scoped to.
    pub fn bucket_id(&self) -> &str {
        &self.bucket_id
    }
}

pub(crate) fn header_value(value: &str) -> Result<HeaderValue, StorageError> {
    HeaderValue::from_str(value)
        .map_err(|e| StorageError::InvalidConfig(format!("Invalid header value: {}", e)))
}

/// The [`FileOptions::headers`] to send: later pairs replace earlier ones
/// with the same (case-insensitive) name, and headers this crate sets for
/// the upload are left out (see [`FileOptions`] for the precedence rules).
pub(crate) fn custom_upload_headers(opts: &FileOptions) -> Result<HeaderMap, StorageError> {
    let mut map = HeaderMap::new();
    for (name, value) in &opts.headers {
        let name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|e| StorageError::InvalidConfig(format!("Invalid header name: {}", e)))?;
        let value = header_value(value)?;
        let protected = match name.as_str() {
            "content-type" | "content-length" | "apikey" | "authorization" => true,
            "cache-control" => opts.cache_control.is_some(),
            "x-upsert" => opts.upsert.is_some(),
            "x-metadata" => opts.metadata.is_some(),
            "content-encoding" => opts.content_encoding.is_some(),
            _ => false,
        };
        if !protected {
            map.insert(name, value);
        }
    }
    Ok(map)
}

/// The storage server expects `x-metadata` to be base64 of the JSON text.
pub(crate) fn encode_metadata(metadata: &serde_json::Value) -> Result<HeaderValue, StorageError> {
    let json = serde_json::to_string(metadata)?;
    let encoded = base64::engine::general_purpose::STANDARD.encode(json);
    header_value(&encoded)
}

/// Append a form-encoded `download=<name>` parameter to a signed URL.
fn append_download(signed_url: &str, name: &str) -> String {
    if let Ok(mut parsed) = Url::parse(signed_url) {
        parsed.query_pairs_mut().append_pair("download", name);
        return parsed.to_string();
    }
    let separator = if signed_url.contains('?') { "&" } else { "?" };
    let encoded: String = url::form_urlencoded::byte_serialize(name.as_bytes()).collect();
    format!("{}{}download={}", signed_url, separator, encoded)
}

/// Append the `download` and `cacheNonce` options to a signed URL (in that
/// order, like storage-js).
fn append_url_options(signed_url: &str, options: &DownloadOptions) -> String {
    if options.download.is_none() && options.cache_nonce.is_none() {
        return signed_url.to_string();
    }
    if let Ok(mut parsed) = Url::parse(signed_url) {
        {
            let mut q = parsed.query_pairs_mut();
            if let Some(name) = &options.download {
                q.append_pair("download", name);
            }
            if let Some(nonce) = &options.cache_nonce {
                q.append_pair("cacheNonce", nonce);
            }
        }
        return parsed.to_string();
    }
    let mut out = match &options.download {
        Some(name) => append_download(signed_url, name),
        None => signed_url.to_string(),
    };
    if let Some(nonce) = &options.cache_nonce {
        let separator = if out.contains('?') { "&" } else { "?" };
        let encoded: String = url::form_urlencoded::byte_serialize(nonce.as_bytes()).collect();
        out = format!("{}{}cacheNonce={}", out, separator, encoded);
    }
    out
}

fn append_transform_pairs(
    q: &mut url::form_urlencoded::Serializer<'_, url::UrlQuery<'_>>,
    t: &TransformOptions,
) {
    if let Some(w) = t.width {
        q.append_pair("width", &w.to_string());
    }
    if let Some(h) = t.height {
        q.append_pair("height", &h.to_string());
    }
    if let Some(r) = &t.resize {
        q.append_pair("resize", r.as_str());
    }
    if let Some(quality) = t.quality {
        q.append_pair("quality", &quality.to_string());
    }
    if let Some(f) = &t.format {
        q.append_pair("format", f.as_str());
    }
}

fn set_transform_query(url: &mut Url, transform: &TransformOptions) {
    let qs = transform.to_query_string();
    if !qs.is_empty() {
        url.set_query(Some(&qs));
    }
}

/// Chunk size used when streaming an in-memory upload with progress reporting
/// on native targets.
#[cfg(not(target_arch = "wasm32"))]
const PROGRESS_UPLOAD_CHUNK_SIZE: usize = 64 * 1024;

/// Total expected decoded download size, or `None` when unknown or when
/// `Content-Encoding` is present (in which case `Content-Length` measures the
/// encoded representation rather than decoded bytes).
pub(crate) fn download_total_bytes(resp: &reqwest::Response) -> Option<u64> {
    if resp
        .headers()
        .contains_key(reqwest::header::CONTENT_ENCODING)
    {
        return None;
    }
    resp.content_length()
}

#[cfg(not(target_arch = "wasm32"))]
fn attach_progress_body<F>(
    req: supabase_client_core::http::RequestBuilder,
    data: Vec<u8>,
    on_progress: F,
) -> supabase_client_core::http::RequestBuilder
where
    F: Fn(TransferProgress) + Send + Sync + 'static,
{
    let total = data.len() as u64;
    if data.is_empty() {
        on_progress(TransferProgress {
            bytes_transferred: 0,
            total_bytes: Some(0),
        });
        return req.header("content-length", 0u64).body(data);
    }

    let buf = bytes::Bytes::from(data);
    let stream = futures_util::stream::unfold(
        (buf, 0usize, on_progress),
        move |(buf, offset, on_progress)| async move {
            if offset >= buf.len() {
                return None;
            }
            let end = (offset + PROGRESS_UPLOAD_CHUNK_SIZE).min(buf.len());
            let chunk = buf.slice(offset..end);
            on_progress(TransferProgress {
                bytes_transferred: end as u64,
                total_bytes: Some(total),
            });
            Some((
                Ok::<bytes::Bytes, std::io::Error>(chunk),
                (buf, end, on_progress),
            ))
        },
    );

    req.header("content-length", total)
        .body(reqwest::Body::wrap_stream(stream))
}

#[cfg(target_arch = "wasm32")]
fn attach_progress_body<F>(
    req: supabase_client_core::http::RequestBuilder,
    data: Vec<u8>,
    on_progress: F,
) -> supabase_client_core::http::RequestBuilder
where
    F: Fn(TransferProgress) + Send + Sync + 'static,
{
    let total = data.len() as u64;
    on_progress(TransferProgress {
        bytes_transferred: total,
        total_bytes: Some(total),
    });
    req.body(data)
}

#[cfg(not(target_arch = "wasm32"))]
async fn read_download_with_progress<F>(
    mut resp: reqwest::Response,
    max_bytes: Option<u64>,
    total_bytes: Option<u64>,
    on_progress: F,
) -> Result<Vec<u8>, StorageError>
where
    F: Fn(TransferProgress) + Send + Sync + 'static,
{
    if let (Some(limit), Some(len)) = (max_bytes, resp.content_length()) {
        if len > limit {
            return Err(StorageError::ResponseTooLarge { limit });
        }
    }

    let initial_cap = total_bytes
        .and_then(|n| usize::try_from(n).ok())
        .map(|n| n.min(1024 * 1024))
        .unwrap_or(0);
    let mut out = Vec::with_capacity(initial_cap);
    let mut seen: u64 = 0;

    while let Some(chunk) = resp.chunk().await? {
        if chunk.is_empty() {
            continue;
        }
        seen = seen.saturating_add(chunk.len() as u64);
        if let Some(limit) = max_bytes {
            if seen > limit {
                return Err(StorageError::ResponseTooLarge { limit });
            }
        }
        out.extend_from_slice(&chunk);
        on_progress(TransferProgress {
            bytes_transferred: seen,
            total_bytes,
        });
    }

    if seen == 0 {
        on_progress(TransferProgress {
            bytes_transferred: 0,
            total_bytes: Some(0),
        });
    }

    Ok(out)
}

#[cfg(target_arch = "wasm32")]
async fn read_download_with_progress<F>(
    resp: reqwest::Response,
    max_bytes: Option<u64>,
    total_bytes: Option<u64>,
    on_progress: F,
) -> Result<Vec<u8>, StorageError>
where
    F: Fn(TransferProgress) + Send + Sync + 'static,
{
    let bytes = supabase_client_core::http::read_body_limited(resp, max_bytes)
        .await
        .map_err(|e| match e {
            supabase_client_core::http::BodyReadError::Http(e) => StorageError::Http(e),
            supabase_client_core::http::BodyReadError::TooLarge { limit } => {
                StorageError::ResponseTooLarge { limit }
            }
            other => StorageError::InvalidConfig(format!("unexpected body read error: {other}")),
        })?;
    let transferred = bytes.len() as u64;
    on_progress(TransferProgress {
        bytes_transferred: transferred,
        total_bytes: if transferred == 0 {
            Some(0)
        } else {
            total_bytes
        },
    });
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_is_base64_json() {
        let v = encode_metadata(&json!({"k": "v"})).unwrap();
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(v.as_bytes())
            .unwrap();
        assert_eq!(decoded, br#"{"k":"v"}"#);
    }

    use wiremock::matchers::{body_json, header, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn client(server: &MockServer) -> StorageClient {
        StorageClient::new(&server.uri(), "k").unwrap()
    }

    #[tokio::test]
    async fn list_v2_posts_options_and_parses_page() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/storage/v1/object/list-v2/b"))
            .and(body_json(json!({"prefix": "dir/", "cursor": "c1", "with_delimiter": true, "limit": 2})))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "hasNext": true, "nextCursor": "c2",
                "folders": [{"name": "sub", "key": "dir/sub"}],
                "objects": [{"name": "a.txt", "key": "dir/a.txt", "id": "1", "metadata": {"size": 3}}]
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/storage/v1/object/list-v2/b"))
            .and(body_json(json!({})))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "hasNext": false, "folders": [], "objects": []
            })))
            .expect(1)
            .mount(&server)
            .await;
        let api = client(&server).from("b");
        let page = api
            .list_v2(Some(
                SearchV2Options::new()
                    .prefix("dir/")
                    .cursor("c1")
                    .with_delimiter(true)
                    .limit(2),
            ))
            .await
            .unwrap();
        assert!(page.has_next);
        assert_eq!(page.next_cursor.as_deref(), Some("c2"));
        assert_eq!(page.folders[0].name, "sub");
        assert_eq!(page.objects[0].key.as_deref(), Some("dir/a.txt"));
        let empty = api.list_v2(None).await.unwrap();
        assert!(!empty.has_next && empty.next_cursor.is_none());
    }

    #[tokio::test]
    async fn api_error_keeps_code_and_status_code() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/storage/v1/object/b/f.txt"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "statusCode": "409", "error": "Duplicate", "message": "The resource already exists"
            })))
            .mount(&server)
            .await;
        let err = client(&server)
            .from("b")
            .upload("f.txt", b"x".to_vec(), FileOptions::new())
            .await
            .unwrap_err();
        match &err {
            StorageError::Api {
                status,
                message,
                code,
                status_code,
            } => {
                assert_eq!(*status, 400);
                assert_eq!(message, "The resource already exists");
                assert_eq!(code.as_deref(), Some("Duplicate"));
                assert_eq!(status_code.as_deref(), Some("409"));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(err.code(), Some("Duplicate"));
    }

    #[tokio::test]
    async fn cache_control_digits_sent_as_max_age() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/storage/v1/object/b/a"))
            .and(header("cache-control", "max-age=3600"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/storage/v1/object/b/a"))
            .and(header("cache-control", "no-cache"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .expect(1)
            .mount(&server)
            .await;
        let api = client(&server).from("b");
        api.upload("a", b"x".to_vec(), FileOptions::new().cache_control("3600"))
            .await
            .unwrap();
        api.update(
            "a",
            b"x".to_vec(),
            Some(FileOptions::new().cache_control("no-cache")),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn custom_headers_never_override_crate_headers() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/storage/v1/object/b/a.txt"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .expect(1)
            .mount(&server)
            .await;
        let opts = FileOptions::new()
            .content_type("text/plain")
            .cache_control("60")
            .upsert(true)
            .metadata(json!({"k": "v"}))
            .content_encoding("gzip")
            .header("X-Custom", "first")
            .header("x-custom", "second")
            .headers([
                ("Content-Type", "evil/type"),
                ("APIKEY", "evil"),
                ("Authorization", "Bearer evil"),
                ("cache-control", "no-store"),
                ("X-Upsert", "false"),
                ("x-metadata", "evil"),
                ("content-encoding", "br"),
                ("content-length", "999"),
            ]);
        client(&server)
            .from("b")
            .upload("a.txt", b"x".to_vec(), opts)
            .await
            .unwrap();
        let reqs = server.received_requests().await.unwrap();
        let h = &reqs[0].headers;
        let all = |name: &str| -> Vec<String> {
            h.get_all(name)
                .iter()
                .map(|v| v.to_str().unwrap().to_string())
                .collect()
        };
        assert_eq!(all("x-custom"), ["second"]);
        assert_eq!(all("content-type"), ["text/plain"]);
        assert_eq!(all("apikey"), ["k"]);
        assert_eq!(all("authorization"), ["Bearer k"]);
        assert_eq!(all("cache-control"), ["max-age=60"]);
        assert_eq!(all("x-upsert"), ["true"]);
        assert_eq!(all("content-encoding"), ["gzip"]);
        assert_eq!(all("content-length"), ["1"]);
        assert_eq!(all("x-metadata").len(), 1);
        assert_ne!(all("x-metadata")[0], "evil");
    }

    #[tokio::test]
    async fn custom_headers_fill_unset_options() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path("/storage/v1/object/b/a.txt"))
            .and(header("cache-control", "no-store"))
            .and(header("x-upsert", "true"))
            .and(header("x-extra", "1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .expect(1)
            .mount(&server)
            .await;
        client(&server)
            .from("b")
            .update(
                "a.txt",
                b"x".to_vec(),
                Some(
                    FileOptions::new()
                        .header("Cache-Control", "no-store")
                        .header("x-upsert", "true")
                        .header("x-extra", "1"),
                ),
            )
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn custom_headers_sent_with_signed_upload() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path("/storage/v1/object/upload/sign/b/a.txt"))
            .and(query_param("token", "t"))
            .and(header("x-extra", "1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"Key": "b/a.txt"})))
            .expect(1)
            .mount(&server)
            .await;
        client(&server)
            .from("b")
            .upload_to_signed_url(
                "t",
                "a.txt",
                b"x".to_vec(),
                Some(FileOptions::new().header("x-extra", "1")),
            )
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn invalid_custom_header_is_rejected() {
        let server = MockServer::start().await;
        let api = client(&server).from("b");
        let err = api
            .upload(
                "a.txt",
                b"x".to_vec(),
                FileOptions::new().header("bad name", "v"),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, StorageError::InvalidConfig(_)), "{err:?}");
        let err = api
            .upload(
                "a.txt",
                b"x".to_vec(),
                FileOptions::new().header("x-ok", "bad\nvalue"),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, StorageError::InvalidConfig(_)), "{err:?}");
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn object_paths_are_normalized_in_requests() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/storage/v1/object/b/dir/f.txt"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"ok".to_vec()))
            .expect(2)
            .mount(&server)
            .await;
        let api = client(&server).from("b");
        assert_eq!(api.download("/dir//f.txt/").await.unwrap(), b"ok");
        assert_eq!(api.download("dir/f.txt").await.unwrap(), b"ok");
        assert!(matches!(
            api.download("dir/../f.txt").await.unwrap_err(),
            StorageError::InvalidPath(_)
        ));
    }

    #[test]
    fn try_get_public_url_validates() {
        let st = StorageClient::new("https://x.supabase.co", "k").unwrap();
        assert_eq!(
            st.from("b").try_get_public_url("/dir//a b.png").unwrap(),
            "https://x.supabase.co/storage/v1/object/public/b/dir/a%20b.png"
        );
        for bad in ["../../auth/v1/x", "a/./b", "", "/"] {
            assert!(
                matches!(
                    st.from("b").try_get_public_url(bad),
                    Err(StorageError::InvalidPath(_))
                ),
                "{bad}"
            );
        }
        assert!(st.from("..").try_get_public_url("a").is_err());
        assert!(st
            .from("b")
            .get_public_url_with_options("..", &DownloadOptions::new())
            .is_err());
    }

    #[test]
    fn public_url_with_options() {
        let st = StorageClient::new("https://x.supabase.co", "k").unwrap();
        let api = st.from("b");
        assert_eq!(
            api.get_public_url_with_options("p.png", &DownloadOptions::new())
                .unwrap(),
            "https://x.supabase.co/storage/v1/object/public/b/p.png"
        );
        assert_eq!(
            api.get_public_url_with_options(
                "p.png",
                &DownloadOptions::new().download("my file.png")
            )
            .unwrap(),
            "https://x.supabase.co/storage/v1/object/public/b/p.png?download=my+file.png"
        );
        assert_eq!(
            api.get_public_url_with_options(
                "p.png",
                &DownloadOptions::new()
                    .download("")
                    .transform(TransformOptions::new().width(100).resize(ResizeMode::Contain))
            )
            .unwrap(),
            "https://x.supabase.co/storage/v1/render/image/public/b/p.png?download=&width=100&resize=contain"
        );
        // An empty transform does not switch to the render endpoint.
        assert_eq!(
            api.get_public_url_with_options(
                "p.png",
                &DownloadOptions::new().transform(TransformOptions::new())
            )
            .unwrap(),
            "https://x.supabase.co/storage/v1/object/public/b/p.png"
        );
    }

    #[tokio::test]
    async fn signed_url_and_download_with_options() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/storage/v1/object/sign/b/p.png"))
            .and(body_json(
                json!({"expiresIn": 60, "transform": {"width": 50}}),
            ))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"signedURL": "/render/image/sign/b/p.png?token=t"})),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/storage/v1/render/image/authenticated/b/p.png"))
            .and(query_param("width", "50"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"img".to_vec()))
            .expect(1)
            .mount(&server)
            .await;
        let api = client(&server).from("b");
        let opts = DownloadOptions::new()
            .transform(TransformOptions::new().width(50))
            .download("x.png");
        let signed = api
            .create_signed_url_with_options("p.png", 60, &opts)
            .await
            .unwrap();
        assert_eq!(
            signed.signed_url,
            format!(
                "{}/storage/v1/render/image/sign/b/p.png?token=t&download=x.png",
                server.uri()
            )
        );
        assert_eq!(
            api.download_with_options("p.png", &opts).await.unwrap(),
            b"img"
        );
    }

    #[tokio::test]
    async fn signed_upload_url_upsert_and_token_from_url() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/storage/v1/object/upload/sign/b/dir/f.txt"))
            .and(header("x-upsert", "true"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"url": "/object/upload/sign/b/dir/f.txt?token=tok123"})),
            )
            .expect(1)
            .mount(&server)
            .await;
        let api = client(&server).from("b");
        let resp = api
            .create_signed_upload_url_with_options(
                "/dir/f.txt",
                &SignedUploadUrlOptions::new().upsert(true),
            )
            .await
            .unwrap();
        assert_eq!(resp.token, "tok123");
        assert_eq!(resp.path.as_deref(), Some("dir/f.txt"));
        let reqs = server.received_requests().await.unwrap();
        assert_eq!(reqs.len(), 1);

        // No token anywhere is an error, as in storage-js.
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"url": "/x"})))
            .mount(&server)
            .await;
        let err = client(&server)
            .from("b")
            .create_signed_upload_url("f")
            .await
            .unwrap_err();
        assert!(matches!(err, StorageError::InvalidConfig(_)), "{err:?}");

        // Without upsert, no x-upsert header is sent.
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"url": "/u?token=a", "token": "b"})),
            )
            .mount(&server)
            .await;
        let resp = client(&server)
            .from("b")
            .create_signed_upload_url("f")
            .await
            .unwrap();
        assert_eq!(resp.token, "b");
        let reqs = server.received_requests().await.unwrap();
        assert!(reqs[0].headers.get("x-upsert").is_none());
    }

    #[tokio::test]
    async fn upload_to_signed_url_sends_options_and_returns_path() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path("/storage/v1/object/upload/sign/b/dir/f.txt"))
            .and(query_param("token", "tok"))
            .and(header("content-type", "text/plain"))
            .and(header("cache-control", "max-age=120"))
            .and(header("x-upsert", "true"))
            .and(header("x-metadata", "eyJrIjoidiJ9"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"Key": "b/dir/f.txt"})))
            .expect(1)
            .mount(&server)
            .await;
        let resp = client(&server)
            .from("b")
            .upload_to_signed_url(
                "tok",
                "dir//f.txt",
                b"hi".to_vec(),
                Some(
                    FileOptions::new()
                        .content_type("text/plain")
                        .cache_control("120")
                        .upsert(true)
                        .metadata(json!({"k": "v"})),
                ),
            )
            .await
            .unwrap();
        assert_eq!(
            resp,
            SignedUploadResponse {
                path: "dir/f.txt".into(),
                full_path: Some("b/dir/f.txt".into()),
            }
        );
    }

    #[tokio::test]
    async fn move_copy_remove_normalize_keys() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/storage/v1/object/move"))
            .and(body_json(json!({
                "bucketId": "b", "sourceKey": "dir/a.txt", "destinationKey": "dir/b.txt"
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"message": "ok"})))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/storage/v1/object/copy"))
            .and(body_json(json!({
                "bucketId": "b", "sourceKey": "a.txt", "destinationKey": "x/c.txt"
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/storage/v1/object/b"))
            .and(body_json(json!({"prefixes": ["a.txt", "dir/b.txt"]})))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
            .expect(1)
            .mount(&server)
            .await;
        let api = client(&server).from("b");
        api.move_file("/dir//a.txt", "dir/b.txt/").await.unwrap();
        // No `Key` in the response: falls back to the normalized key.
        assert_eq!(api.copy("a.txt", "//x/c.txt").await.unwrap(), "x/c.txt");
        api.remove(vec!["/a.txt", "dir//b.txt"]).await.unwrap();

        for (from, to) in [("../a", "b"), ("a", "x/../y"), ("", "b"), ("a", "/")] {
            assert!(matches!(
                api.move_file(from, to).await.unwrap_err(),
                StorageError::InvalidPath(_)
            ));
            assert!(matches!(
                api.copy(from, to).await.unwrap_err(),
                StorageError::InvalidPath(_)
            ));
        }
        assert!(matches!(
            api.remove(vec!["ok.txt", "a/../b"]).await.unwrap_err(),
            StorageError::InvalidPath(_)
        ));
        assert!(matches!(
            api.move_to_bucket("a", "../x", "b").await.unwrap_err(),
            StorageError::InvalidPath(_)
        ));
    }

    #[tokio::test]
    async fn copy_and_move_options() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/storage/v1/object/copy"))
            .and(body_json(json!({
                "bucketId": "b", "sourceKey": "a.txt", "destinationKey": "c.txt",
                "destinationBucket": "other", "sourceVersionId": "v1",
                "copyMetadata": false,
                "metadata": {"cacheControl": "max-age=60", "contentEncoding": "gzip", "mimetype": "text/plain"}
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"Key": "other/c.txt"})))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/storage/v1/object/copy"))
            .and(body_json(json!({
                "bucketId": "b", "sourceKey": "a.txt", "destinationKey": "d.txt",
                "copyMetadata": true
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"Key": "b/d.txt"})))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/storage/v1/object/move"))
            .and(body_json(json!({
                "bucketId": "b", "sourceKey": "a.txt", "destinationKey": "e.txt",
                "destinationBucket": "other", "sourceVersionId": "v2"
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"message": "ok"})))
            .expect(1)
            .mount(&server)
            .await;
        let api = client(&server).from("b");
        let key = api
            .copy_with_options(
                "a.txt",
                "c.txt",
                &CopyOptions::new()
                    .destination_bucket("other")
                    .source_version_id("v1")
                    .metadata(
                        CopyObjectMetadata::new()
                            .cache_control("max-age=60")
                            .content_encoding("gzip")
                            .mimetype("text/plain"),
                    ),
            )
            .await
            .unwrap();
        assert_eq!(key, "other/c.txt");
        // `metadata` is dropped when copy_metadata is true.
        let mut opts = CopyOptions::new().metadata(CopyObjectMetadata::new().mimetype("x/y"));
        opts.copy_metadata = Some(true);
        assert_eq!(
            api.copy_with_options("a.txt", "d.txt", &opts)
                .await
                .unwrap(),
            "b/d.txt"
        );
        api.move_with_options(
            "a.txt",
            "e.txt",
            &MoveOptions::new()
                .destination_bucket("other")
                .source_version_id("v2"),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn content_encoding_header_on_upload() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/storage/v1/object/b/f.json.gz"))
            .and(header("content-encoding", "gzip"))
            .and(header("content-type", "application/json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"Key": "b/f.json.gz"})))
            .expect(1)
            .mount(&server)
            .await;
        client(&server)
            .from("b")
            .upload(
                "f.json.gz",
                vec![1, 2],
                FileOptions::new()
                    .content_type("application/json")
                    .content_encoding("gzip"),
            )
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn cache_nonce_and_version_id() {
        let st = StorageClient::new("https://x.supabase.co", "k").unwrap();
        let opts = DownloadOptions::new()
            .download("f.png")
            .transform(TransformOptions::new().width(10))
            .cache_nonce("n 1")
            .version_id("v1");
        assert_eq!(
            st.from("b").get_public_url_with_options("p.png", &opts).unwrap(),
            "https://x.supabase.co/storage/v1/render/image/public/b/p.png?download=f.png&width=10&cacheNonce=n+1&versionId=v1"
        );

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/storage/v1/object/sign/b/p.png"))
            .and(body_json(json!({"expiresIn": 60, "versionId": "v1"})))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"signedURL": "/object/sign/b/p.png?token=t"})),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/storage/v1/object/sign/b"))
            .and(body_json(json!({"expiresIn": 60, "paths": ["p.png"]})))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([
                {"path": "p.png", "signedURL": "/object/sign/b/p.png?token=t", "error": null}
            ])))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/storage/v1/object/b/p.png"))
            .and(query_param("cacheNonce", "abc"))
            .and(query_param("versionId", "v1"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"x".to_vec()))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/storage/v1/object/info/authenticated/b/p.png"))
            .and(query_param("versionId", "v1"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"name": "p.png", "version": "v1"})),
            )
            .expect(1)
            .mount(&server)
            .await;
        let api = client(&server).from("b");
        let opts = DownloadOptions::new().cache_nonce("abc").version_id("v1");
        let signed = api
            .create_signed_url_with_options("p.png", 60, &opts)
            .await
            .unwrap();
        assert_eq!(
            signed.signed_url,
            format!(
                "{}/storage/v1/object/sign/b/p.png?token=t&cacheNonce=abc",
                server.uri()
            )
        );
        let batch = api
            .create_signed_urls_with_options(vec!["p.png"], 60, &opts.clone().download(""))
            .await
            .unwrap();
        assert_eq!(
            batch[0].signed_url.as_deref().unwrap(),
            format!(
                "{}/storage/v1/object/sign/b/p.png?token=t&download=&cacheNonce=abc",
                server.uri()
            )
        );
        assert_eq!(
            api.download_with_options("p.png", &opts).await.unwrap(),
            b"x"
        );
        let info = api.info_with_version("p.png", Some("v1")).await.unwrap();
        assert_eq!(info.version.as_deref(), Some("v1"));
    }

    #[tokio::test]
    async fn purge_object_cache() {
        let server = MockServer::start().await;
        Mock::given(method("DELETE"))
            .and(path("/storage/v1/cdn/b/dir/a%20b.png"))
            .and(query_param("transformations", "true"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"message": "ok"})))
            .expect(1)
            .mount(&server)
            .await;
        let api = client(&server).from("b");
        api.purge_cache(
            "/dir/a b.png",
            &PurgeCacheOptions::new().transformations(true),
        )
        .await
        .unwrap();
        assert!(matches!(
            api.purge_cache("../x", &PurgeCacheOptions::new())
                .await
                .unwrap_err(),
            StorageError::InvalidPath(_)
        ));
    }

    // ─── Signed URLs, transforms, cross-bucket copy ──────────

    fn full_transform() -> TransformOptions {
        TransformOptions::new()
            .width(100)
            .height(50)
            .resize(ResizeMode::Cover)
            .quality(80)
            .format(ImageFormat::Origin)
    }

    #[tokio::test]
    async fn create_signed_url_joins_base_and_keeps_token() {
        let server = MockServer::start().await;
        let token = "eyJhbGciOiJIUzI1NiJ9.eyJ1cmwiOiJiL2RpciJ9.sig-_x";
        Mock::given(method("POST"))
            .and(path("/storage/v1/object/sign/b/dir/a%20b.png"))
            .and(header("content-type", "application/json"))
            .and(body_json(json!({"expiresIn": 60})))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "signedURL": format!("/object/sign/b/dir/a%20b.png?token={token}")
            })))
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/storage/v1/object/sign/b/abs.png"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "signedURL": "https://cdn.example/object/sign/b/abs.png?token=t"
            })))
            .expect(1)
            .mount(&server)
            .await;
        let want = format!(
            "{}/storage/v1/object/sign/b/dir/a%20b.png?token={token}",
            server.uri()
        );
        let signed = client(&server)
            .from("b")
            .create_signed_url("/dir//a b.png", 60)
            .await
            .unwrap();
        assert_eq!(signed.signed_url, want);
        // A trailing slash on the project URL does not double the slash.
        let st = StorageClient::new(&format!("{}/", server.uri()), "k").unwrap();
        let signed = st
            .from("b")
            .create_signed_url("dir/a b.png", 60)
            .await
            .unwrap();
        assert_eq!(signed.signed_url, want);
        // An absolute signed URL is returned as-is.
        let signed = st.from("b").create_signed_url("abs.png", 1).await.unwrap();
        assert_eq!(
            signed.signed_url,
            "https://cdn.example/object/sign/b/abs.png?token=t"
        );
    }

    #[tokio::test]
    async fn create_signed_url_with_download_encodes_filename() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/storage/v1/object/sign/b/f.pdf"))
            .and(body_json(json!({"expiresIn": 10})))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"signedURL": "/object/sign/b/f.pdf?token=t"})),
            )
            .expect(3)
            .mount(&server)
            .await;
        let api = client(&server).from("b");
        let base = format!("{}/storage/v1/object/sign/b/f.pdf?token=t", server.uri());
        let named = api
            .create_signed_url_with_download("f.pdf", 10, Some("my file&x=1 é.pdf"))
            .await
            .unwrap();
        assert_eq!(
            named.signed_url,
            format!("{base}&download=my+file%26x%3D1+%C3%A9.pdf")
        );
        // The token is untouched and the filename does not add parameters.
        let parsed = Url::parse(&named.signed_url).unwrap();
        let pairs: Vec<(String, String)> = parsed.query_pairs().into_owned().collect();
        assert_eq!(
            pairs,
            vec![
                ("token".to_string(), "t".to_string()),
                ("download".to_string(), "my file&x=1 é.pdf".to_string()),
            ]
        );
        let original = api
            .create_signed_url_with_download("f.pdf", 10, Some(""))
            .await
            .unwrap();
        assert_eq!(original.signed_url, format!("{base}&download="));
        let plain = api
            .create_signed_url_with_download("f.pdf", 10, None)
            .await
            .unwrap();
        assert_eq!(plain.signed_url, base);
    }

    #[tokio::test]
    async fn create_signed_url_with_transform_sends_transform_body() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/storage/v1/object/sign/b/p.png"))
            .and(body_json(json!({
                "expiresIn": 60,
                "transform": {"width": 100, "height": 50, "resize": "cover", "quality": 80, "format": "origin"}
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                json!({"signedURL": "/render/image/sign/b/p.png?token=t"}),
            ))
            .expect(1)
            .mount(&server)
            .await;
        // An empty transform sends no `transform` key.
        Mock::given(method("POST"))
            .and(path("/storage/v1/object/sign/b/q.png"))
            .and(body_json(json!({"expiresIn": 60})))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"signedURL": "/object/sign/b/q.png?token=u"})),
            )
            .expect(1)
            .mount(&server)
            .await;
        let api = client(&server).from("b");
        let signed = api
            .create_signed_url_with_transform("p.png", 60, &full_transform())
            .await
            .unwrap();
        assert_eq!(
            signed.signed_url,
            format!(
                "{}/storage/v1/render/image/sign/b/p.png?token=t",
                server.uri()
            )
        );
        let signed = api
            .create_signed_url_with_transform("q.png", 60, &TransformOptions::new())
            .await
            .unwrap();
        assert_eq!(
            signed.signed_url,
            format!("{}/storage/v1/object/sign/b/q.png?token=u", server.uri())
        );
    }

    #[tokio::test]
    async fn create_signed_urls_with_transform_batch() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/storage/v1/object/sign/b"))
            .and(body_json(json!({
                "expiresIn": 30,
                "paths": ["a.png", "dir/b c.png", "missing.png"],
                "transform": {"width": 10}
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([
                {"path": "a.png", "signedURL": "/object/sign/b/a.png?token=1", "error": null},
                {"path": "dir/b c.png", "signedURL": "/object/sign/b/dir/b%20c.png?token=2", "error": null},
                {"path": "missing.png", "signedURL": null,
                 "error": "Either the object does not exist or you do not have access to it"}
            ])))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/storage/v1/object/sign/b"))
            .and(body_json(json!({"expiresIn": 30, "paths": ["a.png"]})))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([
                {"path": "a.png", "signedURL": "/object/sign/b/a.png?token=1"}
            ])))
            .expect(2)
            .mount(&server)
            .await;
        let api = client(&server).from("b");
        let entries = api
            .create_signed_urls_with_transform(
                vec!["a.png", "dir/b c.png", "missing.png"],
                30,
                &TransformOptions::new().width(10),
            )
            .await
            .unwrap();
        let base = format!("{}/storage/v1", server.uri());
        assert_eq!(
            entries[0].signed_url.as_deref(),
            Some(format!("{base}/object/sign/b/a.png?token=1").as_str())
        );
        assert_eq!(
            entries[1].signed_url.as_deref(),
            Some(format!("{base}/object/sign/b/dir/b%20c.png?token=2").as_str())
        );
        assert_eq!(entries[2].signed_url, None);
        assert!(entries[2]
            .error
            .as_deref()
            .unwrap()
            .contains("does not exist"));

        let entries = api
            .create_signed_urls_with_transform(vec!["a.png"], 30, &TransformOptions::new())
            .await
            .unwrap();
        assert_eq!(
            entries[0].signed_url.as_deref(),
            Some(format!("{base}/object/sign/b/a.png?token=1").as_str())
        );
        let entries = api
            .create_signed_urls_with_options(
                vec!["a.png"],
                30,
                &DownloadOptions::new()
                    .download("a b.png")
                    .cache_nonce("n&1"),
            )
            .await
            .unwrap();
        assert_eq!(
            entries[0].signed_url.as_deref(),
            Some(
                format!("{base}/object/sign/b/a.png?token=1&download=a+b.png&cacheNonce=n%261")
                    .as_str()
            )
        );
    }

    #[tokio::test]
    async fn download_with_transform_query() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(
                "/storage/v1/render/image/authenticated/b/dir/p%20q.png",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"img".to_vec()))
            .expect(2)
            .mount(&server)
            .await;
        let api = client(&server).from("b");
        assert_eq!(
            api.download_with_transform("dir/p q.png", &full_transform())
                .await
                .unwrap(),
            b"img"
        );
        assert_eq!(
            api.download_with_transform("dir/p q.png", &TransformOptions::new())
                .await
                .unwrap(),
            b"img"
        );
        let reqs = server.received_requests().await.unwrap();
        assert_eq!(
            reqs[0].url.query(),
            Some("width=100&height=50&resize=cover&quality=80&format=origin")
        );
        assert_eq!(reqs[1].url.query(), None);
        assert!(matches!(
            api.download_with_transform("../x", &full_transform())
                .await
                .unwrap_err(),
            StorageError::InvalidPath(_)
        ));
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn copy_and_move_to_bucket_bodies() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/storage/v1/object/copy"))
            .and(body_json(json!({
                "bucketId": "src",
                "sourceKey": "dir/a.txt",
                "destinationKey": "x/b.txt",
                "destinationBucket": "dst"
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"Key": "dst/x/b.txt"})))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/storage/v1/object/move"))
            .and(body_json(json!({
                "bucketId": "src",
                "sourceKey": "dir/a.txt",
                "destinationKey": "x/b.txt",
                "destinationBucket": "dst"
            })))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"message": "Successfully moved"})),
            )
            .expect(1)
            .mount(&server)
            .await;
        let api = client(&server).from("src");
        assert_eq!(
            api.copy_to_bucket("/dir//a.txt", "dst", "x/b.txt/")
                .await
                .unwrap(),
            "dst/x/b.txt"
        );
        api.move_to_bucket("dir/a.txt", "dst", "/x/b.txt")
            .await
            .unwrap();
        for bad_bucket in ["..", "a/b", ""] {
            assert!(matches!(
                api.copy_to_bucket("a", bad_bucket, "b").await.unwrap_err(),
                StorageError::InvalidPath(_)
            ));
        }
        assert!(matches!(
            api.copy_to_bucket("a", "dst", "../b").await.unwrap_err(),
            StorageError::InvalidPath(_)
        ));
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
    }

    /// Uploads send the bytes as the raw request body (no multipart form,
    /// unlike storage-js with a `FormData` body).
    #[tokio::test]
    async fn upload_sends_raw_body_not_multipart() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/storage/v1/object/b/dir/f.png"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"Key": "b/dir/f.png", "Id": "1"})),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/storage/v1/object/b/dir/f.png"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"Key": "b/dir/f.png"})))
            .expect(1)
            .mount(&server)
            .await;
        let data: Vec<u8> = (0u8..=255).collect();
        let api = client(&server).from("b");
        api.upload(
            "dir/f.png",
            data.clone(),
            FileOptions::new().content_type("image/png").upsert(true),
        )
        .await
        .unwrap();
        api.update("dir/f.png", data.clone(), None).await.unwrap();
        let reqs = server.received_requests().await.unwrap();
        assert_eq!(reqs.len(), 2);
        for (r, ct) in reqs.iter().zip(["image/png", "application/octet-stream"]) {
            assert_eq!(r.body, data);
            let content_types: Vec<_> = r.headers.get_all("content-type").iter().collect();
            assert_eq!(content_types, vec![ct], "one content-type, no multipart");
            assert_eq!(
                r.headers.get("content-length").unwrap(),
                data.len().to_string().as_str()
            );
        }
        assert_eq!(reqs[0].headers.get("x-upsert").unwrap(), "true");
        assert!(reqs[1].headers.get("x-upsert").is_none());
    }

    #[tokio::test]
    async fn remove_entries_and_remove_version() {
        let server = MockServer::start().await;
        Mock::given(method("DELETE"))
            .and(path("/storage/v1/object/b"))
            .and(body_json(json!({
                "prefixes": [
                    "dir/a.txt",
                    { "path": "dir/b.txt", "versionId": "ver-1" }
                ]
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([
                {"name": "dir/a.txt", "id": "1"},
                {"name": "dir/b.txt", "id": "2", "version": "ver-1", "is_versioned": true}
            ])))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/storage/v1/object/b"))
            .and(body_json(json!({
                "prefixes": [
                    { "path": "doc.pdf", "versionId": "ver-2" }
                ]
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([
                {"name": "doc.pdf", "version": "ver-2", "is_delete_marker": false}
            ])))
            .expect(1)
            .mount(&server)
            .await;

        let api = client(&server).from("b");
        let removed = api
            .remove_entries(vec![
                DeleteObjectEntry::path("/dir//a.txt"),
                DeleteObjectEntry::version("/dir/b.txt", "ver-1"),
            ])
            .await
            .unwrap();
        assert_eq!(removed.len(), 2);
        assert_eq!(removed[1].version.as_deref(), Some("ver-1"));
        assert_eq!(removed[1].is_versioned, Some(true));

        let single = api.remove_version("doc.pdf", "ver-2").await.unwrap();
        assert_eq!(single.len(), 1);
        assert_eq!(single[0].is_delete_marker, Some(false));

        // Empty version_id or invalid path rejected before hitting the wire.
        assert!(matches!(
            api.remove_version("doc.pdf", "  ").await.unwrap_err(),
            StorageError::InvalidConfig(_)
        ));
        assert!(matches!(
            api.remove_version("../escape", "v1").await.unwrap_err(),
            StorageError::InvalidPath(_)
        ));
    }

    #[tokio::test]
    async fn list_and_list_v2_version_filters() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/storage/v1/object/list/b"))
            .and(body_json(json!({
                "prefix": "docs",
                "noncurrentVersions": "include",
                "deleteMarkers": "only",
                "exactMatch": true
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([
                {
                    "name": "report.pdf",
                    "id": "1",
                    "version": "v-old",
                    "archived_at": "2026-01-01T00:00:00Z",
                    "is_delete_marker": true,
                    "is_versioned": true
                }
            ])))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/storage/v1/object/list-v2/b"))
            .and(body_json(json!({
                "prefix": "docs/",
                "noncurrentVersions": "only",
                "deleteMarkers": "exclude",
                "exactMatch": false
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "hasNext": false,
                "folders": [],
                "objects": [{
                    "name": "report.pdf",
                    "key": "docs/report.pdf",
                    "version": "v-2",
                    "archived_at": "2026-02-01T00:00:00Z",
                    "is_delete_marker": false,
                    "is_versioned": true
                }]
            })))
            .expect(1)
            .mount(&server)
            .await;

        let api = client(&server).from("b");
        let list = api
            .list(
                Some("docs"),
                Some(
                    SearchOptions::new()
                        .noncurrent_versions(VersionFilter::Include)
                        .delete_markers(VersionFilter::Only)
                        .exact_match(true),
                ),
            )
            .await
            .unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].version.as_deref(), Some("v-old"));
        assert_eq!(list[0].archived_at.as_deref(), Some("2026-01-01T00:00:00Z"));
        assert_eq!(list[0].is_delete_marker, Some(true));
        assert_eq!(list[0].is_versioned, Some(true));

        let page = api
            .list_v2(Some(
                SearchV2Options::new()
                    .prefix("docs/")
                    .noncurrent_versions(VersionFilter::Only)
                    .delete_markers(VersionFilter::Exclude)
                    .exact_match(false),
            ))
            .await
            .unwrap();
        assert_eq!(page.objects.len(), 1);
        assert_eq!(page.objects[0].version.as_deref(), Some("v-2"));
        assert_eq!(
            page.objects[0].archived_at.as_deref(),
            Some("2026-02-01T00:00:00Z")
        );
        assert_eq!(page.objects[0].is_delete_marker, Some(false));
        assert_eq!(page.objects[0].is_versioned, Some(true));
    }

    #[tokio::test]
    async fn upload_update_signed_upload_and_download_progress() {
        use std::sync::{Arc, Mutex};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/storage/v1/object/b/big.bin"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"Key": "b/big.bin"})))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/storage/v1/object/b/empty.bin"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"Key": "b/empty.bin"})))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/storage/v1/object/upload/sign/b/signed.bin"))
            .and(query_param("token", "tok"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"Key": "b/signed.bin"})))
            .expect(1)
            .mount(&server)
            .await;
        let payload = vec![b'x'; 150_000];
        Mock::given(method("GET"))
            .and(path("/storage/v1/object/b/big.bin"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(payload.clone()))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/storage/v1/object/b/empty.bin"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(Vec::<u8>::new()))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/storage/v1/object/b/encoded.bin"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-encoding", "identity")
                    .set_body_bytes(b"hello".to_vec()),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/storage/v1/object/b/missing.bin"))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({"message": "nope"})))
            .expect(1)
            .mount(&server)
            .await;

        let api = client(&server).from("b");

        // Multi-chunk upload reports monotonic progress ending at total.
        let up_events = Arc::new(Mutex::new(Vec::new()));
        let up_events_c = Arc::clone(&up_events);
        api.upload_with_progress("big.bin", payload.clone(), FileOptions::new(), move |p| {
            up_events_c.lock().unwrap().push(p);
        })
        .await
        .unwrap();
        let up = up_events.lock().unwrap().clone();
        assert!(up.len() >= 2, "expected multiple chunks, got {up:?}");
        assert!(up
            .windows(2)
            .all(|w| w[0].bytes_transferred <= w[1].bytes_transferred));
        assert_eq!(
            up.last(),
            Some(&TransferProgress {
                bytes_transferred: payload.len() as u64,
                total_bytes: Some(payload.len() as u64),
            })
        );

        // Zero-byte update emits exactly one (0, Some(0)) report.
        let zero_events = Arc::new(Mutex::new(Vec::new()));
        let zero_events_c = Arc::clone(&zero_events);
        api.update_with_progress("empty.bin", Vec::new(), None, move |p| {
            zero_events_c.lock().unwrap().push(p);
        })
        .await
        .unwrap();
        assert_eq!(
            *zero_events.lock().unwrap(),
            vec![TransferProgress {
                bytes_transferred: 0,
                total_bytes: Some(0),
            }]
        );

        // Signed upload reports progress.
        let signed_events = Arc::new(Mutex::new(Vec::new()));
        let signed_events_c = Arc::clone(&signed_events);
        let res = api
            .upload_to_signed_url_with_progress(
                "tok",
                "signed.bin",
                b"abc".to_vec(),
                None,
                move |p| {
                    signed_events_c.lock().unwrap().push(p);
                },
            )
            .await
            .unwrap();
        assert_eq!(res.full_path.as_deref(), Some("b/signed.bin"));
        assert_eq!(
            signed_events.lock().unwrap().last(),
            Some(&TransferProgress {
                bytes_transferred: 3,
                total_bytes: Some(3),
            })
        );

        // Download with Content-Length reports monotonic progress.
        let dl_events = Arc::new(Mutex::new(Vec::new()));
        let dl_events_c = Arc::clone(&dl_events);
        let got = api
            .download_with_progress("big.bin", &DownloadOptions::new(), move |p| {
                dl_events_c.lock().unwrap().push(p);
            })
            .await
            .unwrap();
        assert_eq!(got, payload);
        let dl = dl_events.lock().unwrap().clone();
        assert!(!dl.is_empty());
        assert!(dl
            .windows(2)
            .all(|w| w[0].bytes_transferred <= w[1].bytes_transferred));
        assert_eq!(
            dl.last(),
            Some(&TransferProgress {
                bytes_transferred: payload.len() as u64,
                total_bytes: Some(payload.len() as u64),
            })
        );

        // Zero-byte download emits exactly one (0, Some(0)).
        let zdl = Arc::new(Mutex::new(Vec::new()));
        let zdl_c = Arc::clone(&zdl);
        let empty = api
            .download_with_progress("empty.bin", &DownloadOptions::new(), move |p| {
                zdl_c.lock().unwrap().push(p);
            })
            .await
            .unwrap();
        assert!(empty.is_empty());
        assert_eq!(
            *zdl.lock().unwrap(),
            vec![TransferProgress {
                bytes_transferred: 0,
                total_bytes: Some(0),
            }]
        );

        // Content-Encoding forces total_bytes to None.
        let enc = Arc::new(Mutex::new(Vec::new()));
        let enc_c = Arc::clone(&enc);
        let enc_bytes = api
            .download_with_progress("encoded.bin", &DownloadOptions::new(), move |p| {
                enc_c.lock().unwrap().push(p);
            })
            .await
            .unwrap();
        assert_eq!(enc_bytes, b"hello");
        assert_eq!(
            *enc.lock().unwrap(),
            vec![TransferProgress {
                bytes_transferred: 5,
                total_bytes: None,
            }]
        );

        // Error response must emit zero progress reports.
        let err_events = Arc::new(Mutex::new(Vec::new()));
        let err_events_c = Arc::clone(&err_events);
        let err = api
            .download_with_progress("missing.bin", &DownloadOptions::new(), move |p| {
                err_events_c.lock().unwrap().push(p);
            })
            .await
            .unwrap_err();
        assert_eq!(err.status(), Some(404));
        assert!(err_events.lock().unwrap().is_empty());
    }
}
