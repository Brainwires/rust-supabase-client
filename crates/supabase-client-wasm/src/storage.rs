//! Storage client (feature `storage`).

use serde::Deserialize;
use serde_json::{json, Value as JsonValue};
use wasm_bindgen::prelude::*;

use supabase_client_sdk::prelude::*;
use supabase_client_sdk::storage::{
    DownloadOptions, ImageFormat, PurgeCacheOptions, ResizeMode, SearchV2Options,
    SignedUploadUrlOptions, TransformOptions, VersionFilter, VersioningStatus,
};

use crate::WasmSupabaseClient;
use crate::{from_js, from_js_or_default, get_or_init, js_err, to_js_value, type_error};

#[wasm_bindgen(typescript_custom_section)]
const TS_STORAGE: &'static str = r#"
/** A storage bucket. */
export interface Bucket {
  id: string;
  name: string;
  owner: string | null;
  public: boolean;
  file_size_limit: number | null;
  allowed_mime_types: string[] | null;
  created_at: string | null;
  updated_at: string | null;
}

/** Options for `createBucket` / `updateBucket`. */
export interface BucketOptions {
  public?: boolean;
  /** Maximum object size in bytes. */
  fileSizeLimit?: number;
  allowedMimeTypes?: string[];
  /** Bucket type: `"STANDARD"` or `"ANALYTICS"` (create only). */
  type?: string;
  /** Object versioning state: `"DISABLED"`, `"ENABLED"`, or `"SUSPENDED"`. */
  versioningStatus?: "DISABLED" | "ENABLED" | "SUSPENDED";
}

/** An object (or folder placeholder) in a bucket, as returned by `list` / `remove`. */
export interface FileObject {
  name: string;
  id: string | null;
  updated_at: string | null;
  created_at: string | null;
  last_accessed_at: string | null;
  metadata: Record<string, unknown> | null;
  version?: string | null;
  archived_at?: string | null;
  is_delete_marker?: boolean | null;
  is_versioned?: boolean | null;
}

/** Object metadata returned by `info(path)`. */
export interface FileInfo {
  id: string | null;
  name: string | null;
  version: string | null;
  size: number | null;
  content_type: string | null;
  cache_control: string | null;
  etag: string | null;
  content_encoding: string | null;
  last_modified: string | null;
  created_at: string | null;
  updated_at: string | null;
  bucket_id: string | null;
  metadata: Record<string, unknown> | null;
  archived_at: string | null;
  is_delete_marker: boolean | null;
  is_versioned: boolean | null;
}

/** Options for `upload`, `update` and `uploadToSignedUrl`. */
export interface FileOptions {
  /** Defaults to "application/octet-stream". */
  contentType?: string;
  /** Sent as the `cache-control` header, e.g. "3600". */
  cacheControl?: string;
  /** Overwrite an existing object instead of failing. */
  upsert?: boolean;
  /** Custom object metadata. */
  metadata?: Record<string, unknown>;
  /** `Content-Encoding` of pre-compressed bytes (e.g. `"gzip"`). */
  contentEncoding?: string;
  /**
   * Extra request headers. They never replace `content-type`, `content-length`,
   * `apikey` or `authorization`, nor `cache-control` / `x-upsert` / `x-metadata`
   * when the matching option above is set.
   */
  headers?: Record<string, string>;
}

/** Server-side image transform options. */
export interface TransformOptions {
  width?: number;
  height?: number;
  resize?: "cover" | "contain" | "fill";
  quality?: number;
  format?: "origin";
}

/** Options for `download`, `createSignedUrl`, `createSignedUrls`, `getPublicUrl` and `tryGetPublicUrl`. */
export interface DownloadOptions {
  transform?: TransformOptions;
  /** `true` downloads with the original filename; a string sets the download filename. */
  download?: boolean | string;
  cacheNonce?: string;
  versionId?: string;
}

/** Options for `info(path, options?)`. */
export interface FileInfoOptions {
  versionId?: string;
}

/** Version inclusion mode for `list` and `listV2`. */
export type VersionFilter = "exclude" | "include" | "only";

/** Options for `purgeProjectCache`. */
export interface PurgeCacheOptions {
  transformations?: boolean;
}

/** Options for `list`. */
export interface SearchOptions {
  limit?: number;
  offset?: number;
  sortBy?: { column: string; order?: "asc" | "desc" };
  search?: string;
  noncurrentVersions?: VersionFilter;
  deleteMarkers?: VersionFilter;
  exactMatch?: boolean;
}

/** Options for `listV2`. */
export interface SearchV2Options {
  limit?: number;
  prefix?: string;
  cursor?: string;
  withDelimiter?: boolean;
  sortBy?: { column: string; order?: "asc" | "desc" };
  noncurrentVersions?: VersionFilter;
  deleteMarkers?: VersionFilter;
  exactMatch?: boolean;
}

/** One page returned by `listV2`. */
export interface SearchV2Result {
  hasNext: boolean;
  folders: { name: string; key: string | null }[];
  objects: Record<string, unknown>[];
  nextCursor: string | null;
}

/** Options for `createSignedUploadUrl(path, options?)`. */
export interface SignedUploadUrlOptions {
  upsert?: boolean;
}

/** Result of `upload` / `update`. */
export interface UploadResult {
  id: string | null;
  /** Path inside the bucket. */
  path: string;
  /** `bucket/path`, as reported by the server. */
  fullPath: string | null;
}

/** One entry of `createSignedUrls`. */
export interface SignedUrlEntry {
  path: string | null;
  signedUrl: string | null;
  error: string | null;
}

/** Result of `createSignedUploadUrl`. */
export interface SignedUploadUrl {
  /** Absolute upload URL, when the server returned one. */
  signedUrl: string | null;
  token: string;
  path: string;
}
"#;

/// Storage client for WASM/JavaScript usage.
#[wasm_bindgen]
pub struct WasmStorageClient {
    inner: StorageClient,
}

/// File operations scoped to one bucket (`storage.from(bucket)`).
#[wasm_bindgen]
pub struct WasmStorageBucket {
    inner: StorageBucketApi,
}

#[wasm_bindgen]
impl WasmSupabaseClient {
    /// The storage client. Created on first call; later calls return a
    /// handle to the same client. Requests carry the signed-in user's
    /// access token, so storage policies apply to that user.
    pub fn storage(&self) -> Result<WasmStorageClient, JsValue> {
        let inner = get_or_init(&self.services.storage, || self.inner.storage()).map_err(js_err)?;
        Ok(WasmStorageClient { inner })
    }
}

// ── JS option objects ────────────────────────────────────────────────────────

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsBucketOptions {
    #[serde(default)]
    public: Option<bool>,
    #[serde(default)]
    file_size_limit: Option<i64>,
    #[serde(default)]
    allowed_mime_types: Option<Vec<String>>,
    #[serde(default, rename = "type")]
    bucket_type: Option<String>,
    #[serde(default)]
    versioning_status: Option<String>,
}

impl JsBucketOptions {
    fn into_options(self) -> Result<BucketOptions, JsValue> {
        let mut options = BucketOptions::new();
        if let Some(public) = self.public {
            options = options.public(public);
        }
        if let Some(limit) = self.file_size_limit {
            options = options.file_size_limit(limit);
        }
        if let Some(types) = self.allowed_mime_types {
            options = options.allowed_mime_types(types);
        }
        if let Some(bucket_type) = self.bucket_type.as_deref() {
            options = options.bucket_type(bucket_type);
        }
        if let Some(vs) = self.versioning_status.as_deref() {
            let status = match vs.to_ascii_uppercase().as_str() {
                "DISABLED" => VersioningStatus::Disabled,
                "ENABLED" => VersioningStatus::Enabled,
                "SUSPENDED" => VersioningStatus::Suspended,
                other => {
                    return Err(type_error(&format!(
                        "versioningStatus must be \"DISABLED\", \"ENABLED\" or \"SUSPENDED\", got {other:?}"
                    )))
                }
            };
            options = options.versioning_status(status);
        }
        Ok(options)
    }
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsFileOptions {
    #[serde(default)]
    content_type: Option<String>,
    #[serde(default)]
    cache_control: Option<String>,
    #[serde(default)]
    upsert: Option<bool>,
    #[serde(default)]
    metadata: Option<JsonValue>,
    #[serde(default)]
    content_encoding: Option<String>,
    #[serde(default)]
    headers: Option<std::collections::BTreeMap<String, String>>,
}

impl From<JsFileOptions> for FileOptions {
    fn from(js: JsFileOptions) -> Self {
        let mut options = FileOptions::new();
        if let Some(ct) = js.content_type.as_deref() {
            options = options.content_type(ct);
        }
        if let Some(cc) = js.cache_control.as_deref() {
            options = options.cache_control(cc);
        }
        if let Some(upsert) = js.upsert {
            options = options.upsert(upsert);
        }
        if let Some(metadata) = js.metadata {
            options = options.metadata(metadata);
        }
        if let Some(encoding) = js.content_encoding.as_deref() {
            options = options.content_encoding(encoding);
        }
        if let Some(headers) = js.headers {
            options = options.headers(headers);
        }
        options
    }
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsTransformOptions {
    #[serde(default)]
    width: Option<u32>,
    #[serde(default)]
    height: Option<u32>,
    #[serde(default)]
    resize: Option<String>,
    #[serde(default)]
    quality: Option<u8>,
    #[serde(default)]
    format: Option<String>,
}

impl JsTransformOptions {
    fn into_options(self) -> Result<TransformOptions, JsValue> {
        let mut opts = TransformOptions::new();
        if let Some(w) = self.width {
            opts = opts.width(w);
        }
        if let Some(h) = self.height {
            opts = opts.height(h);
        }
        if let Some(resize) = self.resize.as_deref() {
            let mode = match resize {
                "cover" => ResizeMode::Cover,
                "contain" => ResizeMode::Contain,
                "fill" => ResizeMode::Fill,
                other => {
                    return Err(type_error(&format!(
                        "transform.resize must be \"cover\", \"contain\" or \"fill\", got {other:?}"
                    )))
                }
            };
            opts = opts.resize(mode);
        }
        if let Some(q) = self.quality {
            opts = opts.quality(q);
        }
        if let Some(fmt) = self.format.as_deref() {
            match fmt {
                "origin" => opts = opts.format(ImageFormat::Origin),
                other => {
                    return Err(type_error(&format!(
                        "transform.format must be \"origin\", got {other:?}"
                    )))
                }
            }
        }
        Ok(opts)
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum BoolOrString {
    Bool(bool),
    String(String),
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsDownloadOptions {
    #[serde(default)]
    transform: Option<JsTransformOptions>,
    #[serde(default)]
    download: Option<BoolOrString>,
    #[serde(default)]
    cache_nonce: Option<String>,
    #[serde(default)]
    version_id: Option<String>,
}

impl JsDownloadOptions {
    fn into_options(self) -> Result<DownloadOptions, JsValue> {
        let mut opts = DownloadOptions::new();
        if let Some(t) = self.transform {
            opts = opts.transform(t.into_options()?);
        }
        match self.download {
            Some(BoolOrString::Bool(true)) => opts = opts.download(""),
            Some(BoolOrString::Bool(false)) | None => {}
            Some(BoolOrString::String(name)) => opts = opts.download(&name),
        }
        if let Some(nonce) = self.cache_nonce.as_deref() {
            opts = opts.cache_nonce(nonce);
        }
        if let Some(version) = self.version_id.as_deref() {
            opts = opts.version_id(version);
        }
        Ok(opts)
    }
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsFileInfoOptions {
    #[serde(default)]
    version_id: Option<String>,
}

fn parse_version_filter(field: &str, value: &str) -> Result<VersionFilter, JsValue> {
    match value {
        "exclude" => Ok(VersionFilter::Exclude),
        "include" => Ok(VersionFilter::Include),
        "only" => Ok(VersionFilter::Only),
        other => Err(type_error(&format!(
            "{field} must be \"exclude\", \"include\" or \"only\", got {other:?}"
        ))),
    }
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsPurgeCacheOptions {
    #[serde(default)]
    transformations: Option<bool>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsSearchV2Options {
    #[serde(default)]
    limit: Option<u32>,
    #[serde(default)]
    prefix: Option<String>,
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    with_delimiter: Option<bool>,
    #[serde(default)]
    sort_by: Option<JsSortBy>,
    #[serde(default)]
    noncurrent_versions: Option<String>,
    #[serde(default)]
    delete_markers: Option<String>,
    #[serde(default)]
    exact_match: Option<bool>,
}

impl JsSearchV2Options {
    fn into_options(self) -> Result<SearchV2Options, JsValue> {
        let mut opts = SearchV2Options::new();
        if let Some(limit) = self.limit {
            opts = opts.limit(limit);
        }
        if let Some(prefix) = self.prefix.as_deref() {
            opts = opts.prefix(prefix);
        }
        if let Some(cursor) = self.cursor.as_deref() {
            opts = opts.cursor(cursor);
        }
        if let Some(with_delim) = self.with_delimiter {
            opts = opts.with_delimiter(with_delim);
        }
        if let Some(sort_by) = self.sort_by {
            let order = match sort_by.order.as_deref().unwrap_or("asc") {
                "asc" => SortOrder::Asc,
                "desc" => SortOrder::Desc,
                other => {
                    return Err(type_error(&format!(
                        "sortBy.order must be \"asc\" or \"desc\", got {other:?}"
                    )))
                }
            };
            opts = opts.sort_by(&sort_by.column, order);
        }
        if let Some(v) = self.noncurrent_versions.as_deref() {
            opts = opts.noncurrent_versions(parse_version_filter("noncurrentVersions", v)?);
        }
        if let Some(v) = self.delete_markers.as_deref() {
            opts = opts.delete_markers(parse_version_filter("deleteMarkers", v)?);
        }
        if let Some(exact) = self.exact_match {
            opts = opts.exact_match(exact);
        }
        Ok(opts)
    }
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsSignedUploadUrlOptions {
    #[serde(default)]
    upsert: Option<bool>,
}

#[derive(Deserialize)]
struct JsSortBy {
    column: String,
    #[serde(default)]
    order: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsSearchOptions {
    #[serde(default)]
    limit: Option<u32>,
    #[serde(default)]
    offset: Option<u32>,
    #[serde(default)]
    sort_by: Option<JsSortBy>,
    #[serde(default)]
    search: Option<String>,
    #[serde(default)]
    noncurrent_versions: Option<String>,
    #[serde(default)]
    delete_markers: Option<String>,
    #[serde(default)]
    exact_match: Option<bool>,
}

impl JsSearchOptions {
    fn into_options(self) -> Result<SearchOptions, JsValue> {
        let mut options = SearchOptions::new();
        if let Some(limit) = self.limit {
            options = options.limit(limit);
        }
        if let Some(offset) = self.offset {
            options = options.offset(offset);
        }
        if let Some(sort_by) = self.sort_by {
            let order = match sort_by.order.as_deref().unwrap_or("asc") {
                "asc" => SortOrder::Asc,
                "desc" => SortOrder::Desc,
                other => {
                    return Err(type_error(&format!(
                        "sortBy.order must be \"asc\" or \"desc\", got {other:?}"
                    )))
                }
            };
            options = options.sort_by(&sort_by.column, order);
        }
        if let Some(search) = self.search.as_deref() {
            options = options.search(search);
        }
        if let Some(v) = self.noncurrent_versions.as_deref() {
            options = options.noncurrent_versions(parse_version_filter("noncurrentVersions", v)?);
        }
        if let Some(v) = self.delete_markers.as_deref() {
            options = options.delete_markers(parse_version_filter("deleteMarkers", v)?);
        }
        if let Some(exact) = self.exact_match {
            options = options.exact_match(exact);
        }
        Ok(options)
    }
}

fn upload_result(path: &str, response: &UploadResponse) -> JsonValue {
    json!({
        "id": response.id,
        "path": path,
        "fullPath": response.key,
    })
}

// ── Bucket management ────────────────────────────────────────────────────────

#[wasm_bindgen]
impl WasmStorageClient {
    /// List all storage buckets.
    #[wasm_bindgen(js_name = listBuckets, unchecked_return_type = "Bucket[]")]
    pub async fn list_buckets(&self) -> Result<JsValue, JsValue> {
        let buckets = self.inner.list_buckets().await.map_err(js_err)?;
        to_js_value(&buckets)
    }

    /// Get a bucket by id.
    #[wasm_bindgen(js_name = getBucket, unchecked_return_type = "Bucket")]
    pub async fn get_bucket(&self, id: &str) -> Result<JsValue, JsValue> {
        let bucket = self.inner.get_bucket(id).await.map_err(js_err)?;
        to_js_value(&bucket)
    }

    /// Create a bucket. Resolves to `{ name }`.
    #[wasm_bindgen(js_name = createBucket, unchecked_return_type = "{ name: string }")]
    pub async fn create_bucket(
        &self,
        id: &str,
        #[wasm_bindgen(unchecked_param_type = "BucketOptions")] options: JsValue,
    ) -> Result<JsValue, JsValue> {
        let options = from_js_or_default::<JsBucketOptions>(options)?.into_options()?;
        let created = self
            .inner
            .create_bucket(id, options)
            .await
            .map_err(js_err)?;
        to_js_value(&json!({ "name": created.name }))
    }

    /// Update a bucket's settings.
    #[wasm_bindgen(js_name = updateBucket)]
    pub async fn update_bucket(
        &self,
        id: &str,
        #[wasm_bindgen(unchecked_param_type = "BucketOptions")] options: JsValue,
    ) -> Result<(), JsValue> {
        let options = from_js_or_default::<JsBucketOptions>(options)?.into_options()?;
        self.inner.update_bucket(id, options).await.map_err(js_err)
    }

    /// Remove every object in a bucket.
    #[wasm_bindgen(js_name = emptyBucket)]
    pub async fn empty_bucket(&self, id: &str) -> Result<(), JsValue> {
        self.inner.empty_bucket(id).await.map_err(js_err)
    }

    /// Delete a bucket. It must be empty.
    #[wasm_bindgen(js_name = deleteBucket)]
    pub async fn delete_bucket(&self, id: &str) -> Result<(), JsValue> {
        self.inner.delete_bucket(id).await.map_err(js_err)
    }

    /// Purge the CDN cache for every bucket in the project.
    #[wasm_bindgen(js_name = purgeProjectCache)]
    pub async fn purge_project_cache(
        &self,
        #[wasm_bindgen(unchecked_param_type = "PurgeCacheOptions | null | undefined")]
        options: JsValue,
    ) -> Result<(), JsValue> {
        let js_opts: JsPurgeCacheOptions = from_js_or_default(options)?;
        let mut opts = PurgeCacheOptions::new();
        if let Some(t) = js_opts.transformations {
            opts = opts.transformations(t);
        }
        self.inner.purge_project_cache(&opts).await.map_err(js_err)
    }

    /// Use `token` as the bearer token for this client's requests instead
    /// of the shared session token.
    #[wasm_bindgen(js_name = setAuth)]
    pub fn set_auth(&self, token: &str) {
        self.inner.set_auth(token);
    }

    /// Remove a token set with `setAuth`.
    #[wasm_bindgen(js_name = clearAuth)]
    pub fn clear_auth(&self) {
        self.inner.clear_auth();
    }

    /// File operations on one bucket.
    #[allow(clippy::wrong_self_convention, clippy::should_implement_trait)]
    pub fn from(&self, bucket: &str) -> WasmStorageBucket {
        WasmStorageBucket {
            inner: self.inner.from(bucket),
        }
    }
}

// ── File operations ──────────────────────────────────────────────────────────

#[wasm_bindgen]
impl WasmStorageBucket {
    /// Upload a file. Fails if the object exists unless `upsert: true`.
    #[wasm_bindgen(unchecked_return_type = "UploadResult")]
    pub async fn upload(
        &self,
        path: &str,
        data: Vec<u8>,
        #[wasm_bindgen(unchecked_param_type = "FileOptions")] options: JsValue,
    ) -> Result<JsValue, JsValue> {
        let options: JsFileOptions = from_js_or_default(options)?;
        let response = self
            .inner
            .upload(path, data, options.into())
            .await
            .map_err(js_err)?;
        to_js_value(&upload_result(path, &response))
    }

    /// Replace an existing file.
    #[wasm_bindgen(unchecked_return_type = "UploadResult")]
    pub async fn update(
        &self,
        path: &str,
        data: Vec<u8>,
        #[wasm_bindgen(unchecked_param_type = "FileOptions")] options: JsValue,
    ) -> Result<JsValue, JsValue> {
        let options: JsFileOptions = from_js_or_default(options)?;
        let response = self
            .inner
            .update(path, data, Some(options.into()))
            .await
            .map_err(js_err)?;
        to_js_value(&upload_result(path, &response))
    }

    /// Download a file's bytes (optionally with image transform / version options).
    pub async fn download(
        &self,
        path: &str,
        #[wasm_bindgen(unchecked_param_type = "DownloadOptions | null | undefined")]
        options: JsValue,
    ) -> Result<js_sys::Uint8Array, JsValue> {
        let bytes = if options.is_null() || options.is_undefined() {
            self.inner.download(path).await
        } else {
            let opts = from_js::<JsDownloadOptions>(options)?.into_options()?;
            self.inner.download_with_options(path, &opts).await
        }
        .map_err(js_err)?;
        Ok(js_sys::Uint8Array::from(bytes.as_slice()))
    }

    /// List the objects under `path` (the bucket root when omitted).
    #[wasm_bindgen(unchecked_return_type = "FileObject[]")]
    pub async fn list(
        &self,
        path: Option<String>,
        #[wasm_bindgen(unchecked_param_type = "SearchOptions")] options: JsValue,
    ) -> Result<JsValue, JsValue> {
        let options = if options.is_null() || options.is_undefined() {
            None
        } else {
            Some(from_js::<JsSearchOptions>(options)?.into_options()?)
        };
        let files = self
            .inner
            .list(path.as_deref(), options)
            .await
            .map_err(js_err)?;
        to_js_value(&files)
    }

    /// List objects with cursor pagination and optional folder grouping (`listV2`).
    #[wasm_bindgen(js_name = listV2, unchecked_return_type = "SearchV2Result")]
    pub async fn list_v2(
        &self,
        #[wasm_bindgen(unchecked_param_type = "SearchV2Options | null | undefined")]
        options: JsValue,
    ) -> Result<JsValue, JsValue> {
        let opts = if options.is_null() || options.is_undefined() {
            None
        } else {
            Some(from_js::<JsSearchV2Options>(options)?.into_options()?)
        };
        let page = self.inner.list_v2(opts).await.map_err(js_err)?;
        to_js_value(&page)
    }

    /// Fetch metadata for an object (optionally for a specific `versionId`).
    #[wasm_bindgen(unchecked_return_type = "FileInfo")]
    pub async fn info(
        &self,
        path: &str,
        #[wasm_bindgen(unchecked_param_type = "FileInfoOptions | null | undefined")]
        options: JsValue,
    ) -> Result<JsValue, JsValue> {
        let opts: JsFileInfoOptions = from_js_or_default(options)?;
        let info = self
            .inner
            .info_with_version(path, opts.version_id.as_deref())
            .await
            .map_err(js_err)?;
        to_js_value(&info)
    }

    /// Move (rename) a file within the bucket.
    #[wasm_bindgen(js_name = "move")]
    pub async fn move_file(
        &self,
        #[wasm_bindgen(js_name = fromPath)] from: &str,
        #[wasm_bindgen(js_name = toPath)] to: &str,
    ) -> Result<(), JsValue> {
        self.inner.move_file(from, to).await.map_err(js_err)
    }

    /// Copy a file within the bucket. Resolves to the new object's key
    /// (`bucket/path`).
    pub async fn copy(
        &self,
        #[wasm_bindgen(js_name = fromPath)] from: &str,
        #[wasm_bindgen(js_name = toPath)] to: &str,
    ) -> Result<String, JsValue> {
        self.inner.copy(from, to).await.map_err(js_err)
    }

    /// Delete files. Resolves to the deleted objects.
    #[wasm_bindgen(unchecked_return_type = "FileObject[]")]
    pub async fn remove(&self, paths: Vec<String>) -> Result<JsValue, JsValue> {
        let paths: Vec<&str> = paths.iter().map(String::as_str).collect();
        let removed = self.inner.remove(paths).await.map_err(js_err)?;
        to_js_value(&removed)
    }

    /// Delete a specific version of a file. Resolves to the deleted object entries.
    #[wasm_bindgen(js_name = removeVersion, unchecked_return_type = "FileObject[]")]
    pub async fn remove_version(
        &self,
        path: &str,
        #[wasm_bindgen(js_name = versionId)] version_id: &str,
    ) -> Result<JsValue, JsValue> {
        let removed = self
            .inner
            .remove_version(path, version_id)
            .await
            .map_err(js_err)?;
        to_js_value(&removed)
    }

    /// Whether a file exists.
    pub async fn exists(&self, path: &str) -> Result<bool, JsValue> {
        self.inner.exists(path).await.map_err(js_err)
    }

    /// Create a signed download URL valid for `expiresIn` seconds.
    #[wasm_bindgen(js_name = createSignedUrl)]
    pub async fn create_signed_url(
        &self,
        path: &str,
        #[wasm_bindgen(js_name = expiresIn)] expires_in: u32,
        #[wasm_bindgen(unchecked_param_type = "DownloadOptions | null | undefined")]
        options: JsValue,
    ) -> Result<String, JsValue> {
        let signed = if options.is_null() || options.is_undefined() {
            self.inner
                .create_signed_url(path, u64::from(expires_in))
                .await
        } else {
            let opts = from_js::<JsDownloadOptions>(options)?.into_options()?;
            self.inner
                .create_signed_url_with_options(path, u64::from(expires_in), &opts)
                .await
        }
        .map_err(js_err)?;
        Ok(signed.signed_url)
    }

    /// Create signed download URLs for several files.
    #[wasm_bindgen(js_name = createSignedUrls, unchecked_return_type = "SignedUrlEntry[]")]
    pub async fn create_signed_urls(
        &self,
        paths: Vec<String>,
        #[wasm_bindgen(js_name = expiresIn)] expires_in: u32,
        #[wasm_bindgen(unchecked_param_type = "DownloadOptions | null | undefined")]
        options: JsValue,
    ) -> Result<JsValue, JsValue> {
        let paths: Vec<&str> = paths.iter().map(String::as_str).collect();
        let entries = if options.is_null() || options.is_undefined() {
            self.inner
                .create_signed_urls(paths, u64::from(expires_in))
                .await
        } else {
            let opts = from_js::<JsDownloadOptions>(options)?.into_options()?;
            self.inner
                .create_signed_urls_with_options(paths, u64::from(expires_in), &opts)
                .await
        }
        .map_err(js_err)?;
        let entries: Vec<JsonValue> = entries
            .into_iter()
            .map(|e| json!({ "path": e.path, "signedUrl": e.signed_url, "error": e.error }))
            .collect();
        to_js_value(&entries)
    }

    /// The public URL of a file in a public bucket (no request is made).
    ///
    /// When `options` is provided, the bucket id and path are validated like
    /// `tryGetPublicUrl`.
    #[wasm_bindgen(js_name = getPublicUrl)]
    pub fn get_public_url(
        &self,
        path: &str,
        #[wasm_bindgen(unchecked_param_type = "DownloadOptions | null | undefined")]
        options: JsValue,
    ) -> Result<String, JsValue> {
        if options.is_null() || options.is_undefined() {
            Ok(self.inner.get_public_url(path))
        } else {
            let opts = from_js::<JsDownloadOptions>(options)?.into_options()?;
            self.inner
                .get_public_url_with_options(path, &opts)
                .map_err(js_err)
        }
    }

    /// The public URL of a file in a public bucket, validating the bucket id
    /// and object path (rejecting `.`/`..` traversal or empty paths).
    #[wasm_bindgen(js_name = tryGetPublicUrl)]
    pub fn try_get_public_url(
        &self,
        path: &str,
        #[wasm_bindgen(unchecked_param_type = "DownloadOptions | null | undefined")]
        options: JsValue,
    ) -> Result<String, JsValue> {
        if options.is_null() || options.is_undefined() {
            self.inner.try_get_public_url(path).map_err(js_err)
        } else {
            let opts = from_js::<JsDownloadOptions>(options)?.into_options()?;
            self.inner
                .get_public_url_with_options(path, &opts)
                .map_err(js_err)
        }
    }

    /// Create a signed URL that lets someone upload `path` without signing
    /// in. Use the returned `token` with `uploadToSignedUrl`.
    #[wasm_bindgen(js_name = createSignedUploadUrl, unchecked_return_type = "SignedUploadUrl")]
    pub async fn create_signed_upload_url(
        &self,
        path: &str,
        #[wasm_bindgen(unchecked_param_type = "SignedUploadUrlOptions | null | undefined")]
        options: JsValue,
    ) -> Result<JsValue, JsValue> {
        let js_opts: JsSignedUploadUrlOptions = from_js_or_default(options)?;
        let mut opts = SignedUploadUrlOptions::new();
        if let Some(upsert) = js_opts.upsert {
            opts = opts.upsert(upsert);
        }
        let signed = self
            .inner
            .create_signed_upload_url_with_options(path, &opts)
            .await
            .map_err(js_err)?;
        to_js_value(&json!({
            "signedUrl": signed.url,
            "token": signed.token,
            "path": signed.path.as_deref().unwrap_or(path),
        }))
    }

    /// Upload a file with a token from `createSignedUploadUrl`.
    #[wasm_bindgen(js_name = uploadToSignedUrl)]
    pub async fn upload_to_signed_url(
        &self,
        path: &str,
        token: &str,
        data: Vec<u8>,
        #[wasm_bindgen(unchecked_param_type = "FileOptions")] options: JsValue,
    ) -> Result<(), JsValue> {
        let options: JsFileOptions = from_js_or_default(options)?;
        self.inner
            .upload_to_signed_url(token, path, data, Some(options.into()))
            .await
            // The result type differs between storage crate versions; only
            // success matters here.
            .map(|_| ())
            .map_err(js_err)
    }
}
