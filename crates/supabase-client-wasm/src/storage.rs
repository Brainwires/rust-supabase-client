//! Storage client (feature `storage`).

use serde::Deserialize;
use serde_json::{json, Value as JsonValue};
use wasm_bindgen::prelude::*;

use supabase_client_sdk::prelude::*;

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
}

/** An object (or folder placeholder) in a bucket, as returned by `list` / `remove`. */
export interface FileObject {
  name: string;
  id: string | null;
  updated_at: string | null;
  created_at: string | null;
  last_accessed_at: string | null;
  metadata: Record<string, unknown> | null;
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
  /**
   * Extra request headers. They never replace `content-type`, `content-length`,
   * `apikey` or `authorization`, nor `cache-control` / `x-upsert` / `x-metadata`
   * when the matching option above is set.
   */
  headers?: Record<string, string>;
}

/** Options for `list`. */
export interface SearchOptions {
  limit?: number;
  offset?: number;
  sortBy?: { column: string; order?: "asc" | "desc" };
  search?: string;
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
}

impl From<JsBucketOptions> for BucketOptions {
    fn from(js: JsBucketOptions) -> Self {
        let mut options = BucketOptions::new();
        if let Some(public) = js.public {
            options = options.public(public);
        }
        if let Some(limit) = js.file_size_limit {
            options = options.file_size_limit(limit);
        }
        if let Some(types) = js.allowed_mime_types {
            options = options.allowed_mime_types(types);
        }
        options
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
        if let Some(headers) = js.headers {
            options = options.headers(headers);
        }
        options
    }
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
        let options: JsBucketOptions = from_js_or_default(options)?;
        let created = self
            .inner
            .create_bucket(id, options.into())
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
        let options: JsBucketOptions = from_js_or_default(options)?;
        self.inner
            .update_bucket(id, options.into())
            .await
            .map_err(js_err)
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

    /// Download a file's bytes.
    pub async fn download(&self, path: &str) -> Result<js_sys::Uint8Array, JsValue> {
        let bytes = self.inner.download(path).await.map_err(js_err)?;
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
    ) -> Result<String, JsValue> {
        let signed = self
            .inner
            .create_signed_url(path, u64::from(expires_in))
            .await
            .map_err(js_err)?;
        Ok(signed.signed_url)
    }

    /// Create signed download URLs for several files.
    #[wasm_bindgen(js_name = createSignedUrls, unchecked_return_type = "SignedUrlEntry[]")]
    pub async fn create_signed_urls(
        &self,
        paths: Vec<String>,
        #[wasm_bindgen(js_name = expiresIn)] expires_in: u32,
    ) -> Result<JsValue, JsValue> {
        let paths: Vec<&str> = paths.iter().map(String::as_str).collect();
        let entries = self
            .inner
            .create_signed_urls(paths, u64::from(expires_in))
            .await
            .map_err(js_err)?;
        let entries: Vec<JsonValue> = entries
            .into_iter()
            .map(|e| json!({ "path": e.path, "signedUrl": e.signed_url, "error": e.error }))
            .collect();
        to_js_value(&entries)
    }

    /// The public URL of a file in a public bucket (no request is made).
    #[wasm_bindgen(js_name = getPublicUrl)]
    pub fn get_public_url(&self, path: &str) -> String {
        self.inner.get_public_url(path)
    }

    /// Create a signed URL that lets someone upload `path` without signing
    /// in. Use the returned `token` with `uploadToSignedUrl`.
    #[wasm_bindgen(js_name = createSignedUploadUrl, unchecked_return_type = "SignedUploadUrl")]
    pub async fn create_signed_upload_url(&self, path: &str) -> Result<JsValue, JsValue> {
        let signed = self
            .inner
            .create_signed_upload_url(path)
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
