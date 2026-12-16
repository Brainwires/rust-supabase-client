use serde::{Deserialize, Serialize};

/// A storage bucket.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Bucket {
    /// Unique bucket id.
    pub id: String,
    /// Bucket name (equal to the id for buckets created through the API).
    pub name: String,
    /// Id of the user that owns the bucket, when returned by the server.
    #[serde(default)]
    pub owner: Option<String>,
    /// Whether objects are readable without authentication through the public URL.
    #[serde(default)]
    pub public: bool,
    /// Maximum allowed object size in bytes, if a limit is set.
    #[serde(default)]
    pub file_size_limit: Option<i64>,
    /// MIME types accepted for uploads (wildcards such as `image/*` allowed), if restricted.
    #[serde(default)]
    pub allowed_mime_types: Option<Vec<String>>,
    /// Creation timestamp (ISO 8601), when returned by the server.
    #[serde(default)]
    pub created_at: Option<String>,
    /// Last-update timestamp (ISO 8601), when returned by the server.
    #[serde(default)]
    pub updated_at: Option<String>,
    /// Bucket type: `"STANDARD"` or `"ANALYTICS"` (see [`BUCKET_TYPE_STANDARD`]
    /// and [`BUCKET_TYPE_ANALYTICS`]). `None` when the server does not send it.
    #[serde(default, rename = "type", skip_serializing_if = "Option::is_none")]
    pub bucket_type: Option<String>,
    /// Object versioning: `"DISABLED"`, `"ENABLED"` or `"SUSPENDED"` (see
    /// [`VersioningStatus`]). `None` when the server does not send it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub versioning_status: Option<String>,
}

/// [`Bucket::bucket_type`] of a regular file bucket.
pub const BUCKET_TYPE_STANDARD: &str = "STANDARD";
/// [`Bucket::bucket_type`] of an analytics (Iceberg) bucket.
pub const BUCKET_TYPE_ANALYTICS: &str = "ANALYTICS";

/// Object versioning state of a bucket (`versioning_status`).
///
/// A bucket can be created with `Disabled` or `Enabled`; versioning that was
/// enabled can later be `Suspended` (or re-`Enabled`) with
/// [`update_bucket`](crate::StorageClient::update_bucket), not disabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
#[non_exhaustive]
pub enum VersioningStatus {
    /// Versioning is off (the default for new buckets).
    Disabled,
    /// Versioning is on; overwritten and deleted objects keep previous versions.
    Enabled,
    /// Versioning was enabled and is now paused; existing versions are kept.
    Suspended,
}

impl VersioningStatus {
    /// The server's uppercase string for this status (`"DISABLED"`, `"ENABLED"` or `"SUSPENDED"`).
    pub fn as_str(&self) -> &'static str {
        match self {
            VersioningStatus::Disabled => "DISABLED",
            VersioningStatus::Enabled => "ENABLED",
            VersioningStatus::Suspended => "SUSPENDED",
        }
    }
}

/// Options for creating or updating a bucket.
///
/// `bucket_type` is only sent by
/// [`create_bucket`](crate::StorageClient::create_bucket).
#[derive(Debug, Clone, Default, Serialize)]
#[non_exhaustive]
pub struct BucketOptions {
    /// Whether the bucket is public.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public: Option<bool>,
    /// Maximum object size in bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_size_limit: Option<i64>,
    /// Allowed MIME types for uploads (wildcards such as `image/*` allowed).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_mime_types: Option<Vec<String>>,
    /// Bucket type (`type`): [`BUCKET_TYPE_STANDARD`] (the server default)
    /// or [`BUCKET_TYPE_ANALYTICS`].
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub bucket_type: Option<String>,
    /// Object versioning (`versioning_status`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub versioning_status: Option<VersioningStatus>,
}

impl BucketOptions {
    /// Create empty options (server defaults for everything).
    pub fn new() -> Self {
        Self::default()
    }

    /// Set whether the bucket is public.
    pub fn public(mut self, public: bool) -> Self {
        self.public = Some(public);
        self
    }

    /// Set the maximum object size in bytes.
    pub fn file_size_limit(mut self, limit: i64) -> Self {
        self.file_size_limit = Some(limit);
        self
    }

    /// Set the allowed upload MIME types.
    pub fn allowed_mime_types(mut self, types: Vec<String>) -> Self {
        self.allowed_mime_types = Some(types);
        self
    }

    /// Bucket type, e.g. [`BUCKET_TYPE_ANALYTICS`]. Create only.
    pub fn bucket_type(mut self, bucket_type: &str) -> Self {
        self.bucket_type = Some(bucket_type.to_string());
        self
    }

    /// Set the object versioning status.
    pub fn versioning_status(mut self, status: VersioningStatus) -> Self {
        self.versioning_status = Some(status);
        self
    }
}

/// A file object returned from list/remove operations.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct FileObject {
    /// Object name (file or folder name within the listed prefix).
    pub name: String,
    /// Object id; `None` for folders.
    #[serde(default)]
    pub id: Option<String>,
    /// Last-update timestamp (ISO 8601); `None` for folders.
    #[serde(default)]
    pub updated_at: Option<String>,
    /// Creation timestamp (ISO 8601); `None` for folders.
    #[serde(default)]
    pub created_at: Option<String>,
    /// Last-access timestamp (ISO 8601); `None` for folders.
    #[serde(default)]
    pub last_accessed_at: Option<String>,
    /// Object metadata (e.g. size, MIME type, ETag); `None` for folders.
    #[serde(default)]
    pub metadata: Option<serde_json::Value>,
    /// Object version id, for versioned buckets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// When this version was archived (ISO 8601), for noncurrent versions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archived_at: Option<String>,
    /// Whether this entry is a delete marker rather than a real object version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_delete_marker: Option<bool>,
    /// Whether this object was created while the bucket had versioning enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_versioned: Option<bool>,
}

/// Controls whether noncurrent object versions or delete markers are included
/// in listing results (`noncurrentVersions` / `deleteMarkers`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum VersionFilter {
    /// Exclude matching entries (the server default).
    Exclude,
    /// Include matching entries alongside current objects.
    Include,
    /// Return only matching entries.
    Only,
}

/// An entry accepted by
/// [`StorageBucketApi::remove_entries`](crate::StorageBucketApi::remove_entries):
/// either a plain object path (removes the current version) or a specific
/// `(path, version_id)` pair in a versioned bucket.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DeleteObjectEntry {
    /// Remove the object at `path` (current version; creates a delete marker on
    /// versioned buckets).
    Path(String),
    /// Permanently remove a specific object version (current or archived).
    Version {
        /// Object path within the bucket.
        path: String,
        /// Exact version id to remove (`versionId`).
        version_id: String,
    },
}

impl DeleteObjectEntry {
    /// Remove the current object at `path`.
    pub fn path(path: impl Into<String>) -> Self {
        Self::Path(path.into())
    }

    /// Remove the specific `version_id` of the object at `path`.
    pub fn version(path: impl Into<String>, version_id: impl Into<String>) -> Self {
        Self::Version {
            path: path.into(),
            version_id: version_id.into(),
        }
    }
}

impl From<&str> for DeleteObjectEntry {
    fn from(path: &str) -> Self {
        Self::Path(path.to_string())
    }
}

impl From<String> for DeleteObjectEntry {
    fn from(path: String) -> Self {
        Self::Path(path)
    }
}

/// Byte progress reported during an upload or download
/// (`storage.file_buckets.transfer_progress`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct TransferProgress {
    /// Bytes transferred so far for this request.
    pub bytes_transferred: u64,
    /// Total byte length when known before the first byte (or from a 2xx
    /// response's `Content-Length` without transparent `Content-Encoding`
    /// decoding), otherwise `None`.
    pub total_bytes: Option<u64>,
}

/// Options for file upload/update.
///
/// `cache_control` is sent as the `cache-control` header. A value made only
/// of digits is taken as a number of seconds and sent as `max-age=<n>`, like
/// storage-js does (so `"3600"` and `"max-age=3600"` are equivalent); any
/// other value is sent unchanged. Nothing is sent when it is `None`.
///
/// `content_encoding` is sent as the `content-encoding` header (e.g.
/// `"gzip"` for pre-compressed data; needs Storage v1.80.0+).
///
/// `headers` are extra request headers, applied after everything else.
/// Unlike storage-js (where they override every header), they never replace
/// a header this crate sets: `content-type`, `content-length`, `apikey` and
/// `authorization` are always kept, and `cache-control`, `x-upsert`, `x-metadata` and
/// `content-encoding` are kept when the matching option above is set (a
/// custom header of that name is ignored). Any other header, or one of
/// those four whose option is unset, is sent as given. An invalid header
/// name or value fails the upload with
/// [`StorageError::InvalidConfig`](crate::StorageError::InvalidConfig).
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct FileOptions {
    /// `Cache-Control` for the object; digits-only values mean seconds and become `max-age=<n>`. The server default is `max-age=3600`.
    pub cache_control: Option<String>,
    /// Content type of the upload; derived from the file name or data when unset.
    pub content_type: Option<String>,
    /// Overwrite an existing object at the same path instead of failing (`x-upsert`).
    pub upsert: Option<bool>,
    /// Custom JSON metadata stored with the object.
    pub metadata: Option<serde_json::Value>,
    /// `Content-Encoding` of the uploaded bytes (e.g. `"gzip"`).
    pub content_encoding: Option<String>,
    /// Extra request headers sent with the upload (storage-js
    /// `FileOptions.headers`), as `(name, value)` pairs. Names are
    /// case-insensitive; a later pair with the same name replaces an earlier
    /// one. See the type docs for which headers they cannot override.
    pub headers: Vec<(String, String)>,
}

impl FileOptions {
    /// Create empty options (server defaults for everything).
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the `Cache-Control` value (digits-only means seconds).
    pub fn cache_control(mut self, value: &str) -> Self {
        self.cache_control = Some(value.to_string());
        self
    }

    /// Set the content type of the upload.
    pub fn content_type(mut self, value: &str) -> Self {
        self.content_type = Some(value.to_string());
        self
    }

    /// Set whether an existing object may be overwritten.
    pub fn upsert(mut self, value: bool) -> Self {
        self.upsert = Some(value);
        self
    }

    /// Set custom JSON metadata for the object.
    pub fn metadata(mut self, value: serde_json::Value) -> Self {
        self.metadata = Some(value);
        self
    }

    /// `Content-Encoding` of the uploaded bytes, e.g. `"gzip"`.
    pub fn content_encoding(mut self, value: &str) -> Self {
        self.content_encoding = Some(value.to_string());
        self
    }

    /// Add an extra request header (see the [type docs](Self) for precedence).
    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_string(), value.to_string()));
        self
    }

    /// Add several extra request headers (see the [type docs](Self) for precedence).
    pub fn headers<I, K, V>(mut self, headers: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        self.headers
            .extend(headers.into_iter().map(|(k, v)| (k.into(), v.into())));
        self
    }
}

/// Options for [`move_with_options`](crate::StorageBucketApi::move_with_options).
///
/// Mirrors storage-js `DestinationOptions`.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct MoveOptions {
    /// Move into this bucket instead of the source bucket (`destinationBucket`).
    pub destination_bucket: Option<String>,
    /// Move this version of a versioned object (`sourceVersionId`).
    pub source_version_id: Option<String>,
}

impl MoveOptions {
    /// Create empty options (same bucket, latest version).
    pub fn new() -> Self {
        Self::default()
    }

    /// Move into `bucket` instead of the source bucket.
    pub fn destination_bucket(mut self, bucket: &str) -> Self {
        self.destination_bucket = Some(bucket.to_string());
        self
    }

    /// Move the given version of a versioned object.
    pub fn source_version_id(mut self, version_id: &str) -> Self {
        self.source_version_id = Some(version_id.to_string());
        self
    }
}

/// Object metadata to set on a copy made with `copy_metadata(false)`.
///
/// Mirrors the `metadata` of storage-js `CopyOptions`.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CopyObjectMetadata {
    /// Full `Cache-Control` header value, e.g. `"max-age=3600"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_control: Option<String>,
    /// `Content-Encoding` of the copy, e.g. `"gzip"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_encoding: Option<String>,
    /// Content type of the copy.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mimetype: Option<String>,
}

impl CopyObjectMetadata {
    /// Create empty metadata (no overrides).
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the full `Cache-Control` header value of the copy.
    pub fn cache_control(mut self, value: &str) -> Self {
        self.cache_control = Some(value.to_string());
        self
    }

    /// Set the `Content-Encoding` of the copy.
    pub fn content_encoding(mut self, value: &str) -> Self {
        self.content_encoding = Some(value.to_string());
        self
    }

    /// Set the content type of the copy.
    pub fn mimetype(mut self, value: &str) -> Self {
        self.mimetype = Some(value.to_string());
        self
    }
}

/// Options for [`copy_with_options`](crate::StorageBucketApi::copy_with_options).
///
/// Mirrors storage-js `CopyOptions`.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct CopyOptions {
    /// Copy into this bucket instead of the source bucket (`destinationBucket`).
    pub destination_bucket: Option<String>,
    /// Copy this version of a versioned object (`sourceVersionId`).
    pub source_version_id: Option<String>,
    /// Whether the copy keeps the source object's metadata (`copyMetadata`;
    /// the server default is `true`).
    pub copy_metadata: Option<bool>,
    /// Metadata for the copy. Only sent when `copy_metadata` is
    /// `Some(false)`, as storage-js does.
    pub metadata: Option<CopyObjectMetadata>,
}

impl CopyOptions {
    /// Create empty options (same bucket, latest version, server-default metadata handling).
    pub fn new() -> Self {
        Self::default()
    }

    /// Copy into `bucket` instead of the source bucket.
    pub fn destination_bucket(mut self, bucket: &str) -> Self {
        self.destination_bucket = Some(bucket.to_string());
        self
    }

    /// Copy the given version of a versioned object.
    pub fn source_version_id(mut self, version_id: &str) -> Self {
        self.source_version_id = Some(version_id.to_string());
        self
    }

    /// Set whether the copy keeps the source object's metadata.
    pub fn copy_metadata(mut self, copy: bool) -> Self {
        self.copy_metadata = Some(copy);
        self
    }

    /// Set the copy's metadata (implies `copy_metadata(false)`).
    pub fn metadata(mut self, metadata: CopyObjectMetadata) -> Self {
        self.copy_metadata = Some(false);
        self.metadata = Some(metadata);
        self
    }
}

/// Options for CDN cache purges
/// ([`purge_cache`](crate::StorageBucketApi::purge_cache),
/// [`purge_bucket_cache`](crate::StorageClient::purge_bucket_cache)).
#[derive(Debug, Clone, Copy, Default)]
#[non_exhaustive]
pub struct PurgeCacheOptions {
    /// Also purge cached image transformations (`?transformations=true`).
    pub transformations: bool,
}

impl PurgeCacheOptions {
    /// Create options that do not purge transformations.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set whether cached image transformations are purged too.
    pub fn transformations(mut self, transformations: bool) -> Self {
        self.transformations = transformations;
        self
    }
}

/// The `cache-control` header value for a [`FileOptions::cache_control`]
/// setting: all-digit values become `max-age=<n>`.
pub(crate) fn cache_control_header(value: &str) -> String {
    if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
        format!("max-age={}", value)
    } else {
        value.to_string()
    }
}

/// Options for listing files in a bucket.
#[derive(Debug, Clone, Default, Serialize)]
#[non_exhaustive]
pub struct SearchOptions {
    /// Maximum number of entries to return.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// Number of entries to skip.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<u32>,
    /// Sort column and direction.
    #[serde(skip_serializing_if = "Option::is_none", rename = "sortBy")]
    pub sort_by: Option<SortBy>,
    /// Only return entries whose name matches this search text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub search: Option<String>,
    /// Controls whether noncurrent object versions are included (`noncurrentVersions`).
    #[serde(skip_serializing_if = "Option::is_none", rename = "noncurrentVersions")]
    pub noncurrent_versions: Option<VersionFilter>,
    /// Controls whether delete markers are included (`deleteMarkers`).
    #[serde(skip_serializing_if = "Option::is_none", rename = "deleteMarkers")]
    pub delete_markers: Option<VersionFilter>,
    /// When `true`, only return entries whose key exactly matches the prefix (`exactMatch`).
    #[serde(skip_serializing_if = "Option::is_none", rename = "exactMatch")]
    pub exact_match: Option<bool>,
}

impl SearchOptions {
    /// Create empty options (server defaults for everything).
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the maximum number of entries to return.
    pub fn limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }

    /// Set the number of entries to skip.
    pub fn offset(mut self, offset: u32) -> Self {
        self.offset = Some(offset);
        self
    }

    /// Sort by `column` (e.g. `"name"`, `"updated_at"`, `"created_at"`) in the given order.
    pub fn sort_by(mut self, column: &str, order: SortOrder) -> Self {
        self.sort_by = Some(SortBy::new(column, order));
        self
    }

    /// Filter entries by name search text.
    pub fn search(mut self, search: &str) -> Self {
        self.search = Some(search.to_string());
        self
    }

    /// Control whether noncurrent object versions are included.
    pub fn noncurrent_versions(mut self, filter: VersionFilter) -> Self {
        self.noncurrent_versions = Some(filter);
        self
    }

    /// Control whether delete markers are included.
    pub fn delete_markers(mut self, filter: VersionFilter) -> Self {
        self.delete_markers = Some(filter);
        self
    }

    /// Require keys to match the prefix exactly.
    pub fn exact_match(mut self, exact: bool) -> Self {
        self.exact_match = Some(exact);
        self
    }
}

/// Sort configuration for file listing.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SortBy {
    /// Column to sort by (e.g. `"name"`, `"updated_at"`, `"created_at"`).
    pub column: String,
    /// Sort direction, `"asc"` or `"desc"`.
    pub order: String,
}

impl SortBy {
    /// Sort by `column` (e.g. `"name"`, `"updated_at"`, `"created_at"`) in the given order.
    pub fn new(column: impl Into<String>, order: SortOrder) -> Self {
        Self {
            column: column.into(),
            order: order.as_str().to_string(),
        }
    }
}

/// Sort direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortOrder {
    /// Ascending order.
    Asc,
    /// Descending order.
    Desc,
}

impl SortOrder {
    /// The server's lowercase string for this order (`"asc"` or `"desc"`).
    pub fn as_str(&self) -> &str {
        match self {
            SortOrder::Asc => "asc",
            SortOrder::Desc => "desc",
        }
    }
}

impl std::fmt::Display for SortOrder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Response from upload/update operations.
#[derive(Debug, Clone, Deserialize)]
#[non_exhaustive]
pub struct UploadResponse {
    /// Id of the stored object, when returned by the server.
    #[serde(default, rename = "Id")]
    pub id: Option<String>,
    /// Full object key (`bucket/path`) of the stored object.
    #[serde(default, rename = "Key")]
    pub key: Option<String>,
}

/// Response from create_signed_url.
///
/// `Debug` output redacts `signed_url`, which carries the token.
#[derive(Clone, Deserialize)]
#[non_exhaustive]
pub struct SignedUrlResponse {
    /// Signed URL for the object, as returned by the server.
    #[serde(rename = "signedURL")]
    pub signed_url: String,
}

impl std::fmt::Debug for SignedUrlResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignedUrlResponse")
            .field("signed_url", &"[redacted]")
            .finish()
    }
}

/// Entry in a batch signed URL response.
///
/// `Debug` output redacts `signed_url`, which carries the token.
#[derive(Clone, Deserialize)]
#[non_exhaustive]
pub struct SignedUrlBatchEntry {
    /// Error message if signing this path failed.
    #[serde(default)]
    pub error: Option<String>,
    /// Path of the object this entry is for.
    #[serde(default)]
    pub path: Option<String>,
    /// Signed URL for the path, or `None` if signing failed.
    #[serde(default, rename = "signedURL")]
    pub signed_url: Option<String>,
}

impl std::fmt::Debug for SignedUrlBatchEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignedUrlBatchEntry")
            .field("error", &self.error)
            .field("path", &self.path)
            .field(
                "signed_url",
                &self.signed_url.as_ref().map(|_| "[redacted]"),
            )
            .finish()
    }
}

/// Response from create_signed_upload_url.
///
/// The storage server returns only `url` (a server-relative URL carrying a
/// `token` query parameter). When the response has no `token` field, the
/// token is taken from `url`, as storage-js does; it is empty if neither
/// has one.
///
/// `Debug` output redacts `token` and `url` (which carries the token).
#[derive(Clone, Deserialize)]
#[serde(from = "RawSignedUploadUrlResponse")]
#[non_exhaustive]
pub struct SignedUploadUrlResponse {
    /// Server-relative upload URL carrying the `token` query parameter.
    pub url: Option<String>,
    /// Token to pass to the signed upload; empty if the server returned neither a token nor a URL with one.
    pub token: String,
    /// Object path the signed upload targets, when returned by the server.
    pub path: Option<String>,
}

impl std::fmt::Debug for SignedUploadUrlResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignedUploadUrlResponse")
            .field("url", &self.url.as_ref().map(|_| "[redacted]"))
            .field(
                "token",
                &if self.token.is_empty() {
                    ""
                } else {
                    "[redacted]"
                },
            )
            .field("path", &self.path)
            .finish()
    }
}

#[derive(Deserialize)]
struct RawSignedUploadUrlResponse {
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    path: Option<String>,
}

impl From<RawSignedUploadUrlResponse> for SignedUploadUrlResponse {
    fn from(raw: RawSignedUploadUrlResponse) -> Self {
        let token = raw
            .token
            .filter(|t| !t.is_empty())
            .or_else(|| raw.url.as_deref().and_then(token_from_url))
            .unwrap_or_default();
        Self {
            url: raw.url,
            token,
            path: raw.path,
        }
    }
}

/// The `token` query parameter of an absolute or server-relative URL.
fn token_from_url(url: &str) -> Option<String> {
    let base = url::Url::parse("http://localhost/").ok()?;
    let parsed = base.join(url).ok()?;
    parsed
        .query_pairs()
        .find(|(k, _)| k == "token")
        .map(|(_, v)| v.into_owned())
        .filter(|t| !t.is_empty())
}

/// Options for [`create_signed_upload_url_with_options`](crate::StorageBucketApi::create_signed_upload_url_with_options).
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct SignedUploadUrlOptions {
    /// Let the signed upload overwrite an existing object (`x-upsert: true`).
    pub upsert: bool,
}

impl SignedUploadUrlOptions {
    /// Create options that do not overwrite existing objects.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set whether the signed upload may overwrite an existing object.
    pub fn upsert(mut self, upsert: bool) -> Self {
        self.upsert = upsert;
        self
    }
}

/// Result of [`upload_to_signed_url`](crate::StorageBucketApi::upload_to_signed_url).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SignedUploadResponse {
    /// The object path within the bucket (normalized).
    pub path: String,
    /// The `Key` returned by the server (`<bucket>/<path>`), if any.
    pub full_path: Option<String>,
}

/// Combined options for public URLs, signed URLs and downloads: an image
/// transformation and/or a download (`Content-Disposition: attachment`)
/// filename.
///
/// Mirrors the `{ transform, download, cacheNonce, versionId }` options of
/// storage-js `getPublicUrl()` / `createSignedUrl()` / `download()`.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct DownloadOptions {
    /// Server-side image transformation. An empty transform is ignored.
    pub transform: Option<TransformOptions>,
    /// `Some("name.ext")` downloads as that filename, `Some("")` downloads
    /// with the original filename, `None` displays inline.
    pub download: Option<String>,
    /// Cache-busting value appended as `cacheNonce=<value>` so a CDN
    /// fetches a fresh copy.
    pub cache_nonce: Option<String>,
    /// A specific version of a versioned object (`versionId`). Not used by
    /// the batch `create_signed_urls_with_options`.
    pub version_id: Option<String>,
}

impl DownloadOptions {
    /// Create empty options (no transform, inline display, latest version).
    pub fn new() -> Self {
        Self::default()
    }

    /// Request a server-side image transformation.
    pub fn transform(mut self, transform: TransformOptions) -> Self {
        self.transform = Some(transform);
        self
    }

    /// Download as `filename` (`""` keeps the original filename).
    pub fn download(mut self, filename: &str) -> Self {
        self.download = Some(filename.to_string());
        self
    }

    /// Set a cache-busting value appended as `cacheNonce`.
    pub fn cache_nonce(mut self, nonce: &str) -> Self {
        self.cache_nonce = Some(nonce.to_string());
        self
    }

    /// Request a specific version of a versioned object.
    pub fn version_id(mut self, version_id: &str) -> Self {
        self.version_id = Some(version_id.to_string());
        self
    }

    /// The transform, if one is set and not empty.
    pub(crate) fn effective_transform(&self) -> Option<&TransformOptions> {
        self.transform.as_ref().filter(|t| !t.is_empty())
    }
}

// ─── List V2 ─────────────────────────────────────────────────

/// Sort configuration for [`list_v2`](crate::StorageBucketApi::list_v2).
#[derive(Debug, Clone, Serialize)]
#[non_exhaustive]
pub struct SortByV2 {
    /// `"name"`, `"updated_at"` or `"created_at"`.
    pub column: String,
    /// Sort direction, `"asc"` or `"desc"`; the server default applies when unset.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub order: Option<String>,
}

impl SortByV2 {
    /// Sort by `column` (`"name"`, `"updated_at"` or `"created_at"`) in the
    /// server's default direction.
    pub fn new(column: impl Into<String>) -> Self {
        Self {
            column: column.into(),
            order: None,
        }
    }

    /// Set the sort direction.
    pub fn order(mut self, order: SortOrder) -> Self {
        self.order = Some(order.as_str().to_string());
        self
    }
}

/// Options for [`list_v2`](crate::StorageBucketApi::list_v2)
/// (storage-js `listV2`). Unset fields use the server defaults.
#[derive(Debug, Clone, Default, Serialize)]
#[non_exhaustive]
pub struct SearchV2Options {
    /// Maximum number of entries (server default 1000).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// Only list keys starting with this prefix.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    /// The `next_cursor` of the previous page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    /// Group keys by `/` into folders (hierarchical listing).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub with_delimiter: Option<bool>,
    /// Sort order of the listing.
    #[serde(rename = "sortBy", skip_serializing_if = "Option::is_none")]
    pub sort_by: Option<SortByV2>,
    /// Controls whether noncurrent object versions are included (`noncurrentVersions`).
    #[serde(rename = "noncurrentVersions", skip_serializing_if = "Option::is_none")]
    pub noncurrent_versions: Option<VersionFilter>,
    /// Controls whether delete markers are included (`deleteMarkers`).
    #[serde(rename = "deleteMarkers", skip_serializing_if = "Option::is_none")]
    pub delete_markers: Option<VersionFilter>,
    /// When `true`, only return entries whose key exactly matches `prefix` (`exactMatch`).
    #[serde(rename = "exactMatch", skip_serializing_if = "Option::is_none")]
    pub exact_match: Option<bool>,
}

impl SearchV2Options {
    /// Create empty options (server defaults for everything).
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the maximum number of entries to return.
    pub fn limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }

    /// Only list keys starting with `prefix`.
    pub fn prefix(mut self, prefix: &str) -> Self {
        self.prefix = Some(prefix.to_string());
        self
    }

    /// Continue from the `next_cursor` of a previous page.
    pub fn cursor(mut self, cursor: &str) -> Self {
        self.cursor = Some(cursor.to_string());
        self
    }

    /// Set whether keys are grouped by `/` into folders.
    pub fn with_delimiter(mut self, with_delimiter: bool) -> Self {
        self.with_delimiter = Some(with_delimiter);
        self
    }

    /// Sort by `column` (`"name"`, `"updated_at"` or `"created_at"`).
    pub fn sort_by(mut self, column: &str, order: SortOrder) -> Self {
        self.sort_by = Some(SortByV2::new(column).order(order));
        self
    }

    /// Control whether noncurrent object versions are included.
    pub fn noncurrent_versions(mut self, filter: VersionFilter) -> Self {
        self.noncurrent_versions = Some(filter);
        self
    }

    /// Control whether delete markers are included.
    pub fn delete_markers(mut self, filter: VersionFilter) -> Self {
        self.delete_markers = Some(filter);
        self
    }

    /// Require keys to match `prefix` exactly.
    pub fn exact_match(mut self, exact: bool) -> Self {
        self.exact_match = Some(exact);
        self
    }
}

/// An object entry in a [`SearchV2Result`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SearchV2Object {
    /// Object name (last path segment).
    pub name: String,
    /// Full object key.
    #[serde(default)]
    pub key: Option<String>,
    /// Object id.
    #[serde(default)]
    pub id: Option<String>,
    /// Last-update timestamp (ISO 8601).
    #[serde(default)]
    pub updated_at: Option<String>,
    /// Creation timestamp (ISO 8601).
    #[serde(default)]
    pub created_at: Option<String>,
    /// Last-access timestamp (ISO 8601).
    #[serde(default)]
    pub last_accessed_at: Option<String>,
    /// Object metadata (e.g. size, MIME type, ETag).
    #[serde(default)]
    pub metadata: Option<serde_json::Value>,
    /// Object version id, for versioned buckets.
    #[serde(default)]
    pub version: Option<String>,
    /// When this version was archived (ISO 8601), for noncurrent versions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archived_at: Option<String>,
    /// Whether this entry is a delete marker rather than a real object version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_delete_marker: Option<bool>,
    /// Whether this object was created while the bucket had versioning enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_versioned: Option<bool>,
}

/// A folder (common prefix) entry in a [`SearchV2Result`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SearchV2Folder {
    /// Folder name (last path segment).
    pub name: String,
    /// Full folder key.
    #[serde(default)]
    pub key: Option<String>,
}

/// One page of [`list_v2`](crate::StorageBucketApi::list_v2) results.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SearchV2Result {
    /// Whether more results are available after this page.
    #[serde(default, rename = "hasNext")]
    pub has_next: bool,
    /// Folders (common prefixes) on this page.
    #[serde(default)]
    pub folders: Vec<SearchV2Folder>,
    /// Objects on this page.
    #[serde(default)]
    pub objects: Vec<SearchV2Object>,
    /// Pass as [`SearchV2Options::cursor`] to fetch the next page.
    #[serde(default, rename = "nextCursor")]
    pub next_cursor: Option<String>,
}

/// Response from bucket creation.
#[derive(Debug, Clone, Deserialize)]
#[non_exhaustive]
pub struct CreateBucketResponse {
    /// Name of the created bucket.
    pub name: String,
}

/// Image resize mode for transforms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ResizeMode {
    /// Crop to fit exact dimensions (default).
    Cover,
    /// Scale down to fit within dimensions, preserving aspect ratio.
    Contain,
    /// Stretch to fill exact dimensions.
    Fill,
}

impl ResizeMode {
    /// The lowercase string sent to the server (`"cover"`, `"contain"` or `"fill"`).
    pub fn as_str(&self) -> &str {
        match self {
            ResizeMode::Cover => "cover",
            ResizeMode::Contain => "contain",
            ResizeMode::Fill => "fill",
        }
    }
}

impl std::fmt::Display for ResizeMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Image output format for transforms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ImageFormat {
    /// Keep original format.
    Origin,
}

impl ImageFormat {
    /// The string sent to the server (`"origin"`).
    pub fn as_str(&self) -> &str {
        match self {
            ImageFormat::Origin => "origin",
        }
    }
}

impl std::fmt::Display for ImageFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Options for server-side image transformation.
///
/// Matches the `transform` option in Supabase JS `download()`, `getPublicUrl()`,
/// `createSignedUrl()`, and `createSignedUrls()`.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct TransformOptions {
    /// Target width in pixels.
    pub width: Option<u32>,
    /// Target height in pixels.
    pub height: Option<u32>,
    /// How the image is fitted to the dimensions (server default `cover`).
    pub resize: Option<ResizeMode>,
    /// Image quality, 20-100 (server default 80).
    pub quality: Option<u8>,
    /// Output format (server default is the original format).
    pub format: Option<ImageFormat>,
}

impl TransformOptions {
    /// Create empty options (no transformation).
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the target width in pixels.
    pub fn width(mut self, width: u32) -> Self {
        self.width = Some(width);
        self
    }

    /// Set the target height in pixels.
    pub fn height(mut self, height: u32) -> Self {
        self.height = Some(height);
        self
    }

    /// Set the resize mode.
    pub fn resize(mut self, resize: ResizeMode) -> Self {
        self.resize = Some(resize);
        self
    }

    /// Set the image quality, 20-100.
    pub fn quality(mut self, quality: u8) -> Self {
        self.quality = Some(quality);
        self
    }

    /// Set the output format.
    pub fn format(mut self, format: ImageFormat) -> Self {
        self.format = Some(format);
        self
    }

    /// Build a query string from the transform options.
    ///
    /// Returns an empty string if no options are set.
    pub fn to_query_string(&self) -> String {
        let mut params = Vec::new();
        if let Some(w) = self.width {
            params.push(format!("width={}", w));
        }
        if let Some(h) = self.height {
            params.push(format!("height={}", h));
        }
        if let Some(r) = &self.resize {
            params.push(format!("resize={}", r));
        }
        if let Some(q) = self.quality {
            params.push(format!("quality={}", q));
        }
        if let Some(f) = &self.format {
            params.push(format!("format={}", f));
        }
        params.join("&")
    }

    /// Convert to a JSON value for inclusion in signed URL request bodies.
    pub fn to_json(&self) -> serde_json::Value {
        let mut map = serde_json::Map::new();
        if let Some(w) = self.width {
            map.insert("width".into(), serde_json::json!(w));
        }
        if let Some(h) = self.height {
            map.insert("height".into(), serde_json::json!(h));
        }
        if let Some(r) = &self.resize {
            map.insert("resize".into(), serde_json::json!(r.as_str()));
        }
        if let Some(q) = self.quality {
            map.insert("quality".into(), serde_json::json!(q));
        }
        if let Some(f) = &self.format {
            map.insert("format".into(), serde_json::json!(f.as_str()));
        }
        serde_json::Value::Object(map)
    }

    /// Returns true if no transform options are set.
    pub fn is_empty(&self) -> bool {
        self.width.is_none()
            && self.height.is_none()
            && self.resize.is_none()
            && self.quality.is_none()
            && self.format.is_none()
    }
}

/// File metadata returned by `info()`.
///
/// Matches the response from Supabase Storage `info` endpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct FileInfo {
    /// Object id.
    #[serde(default)]
    pub id: Option<String>,
    /// Object name (path within the bucket).
    #[serde(default)]
    pub name: Option<String>,
    /// Object version id, for versioned buckets.
    #[serde(default)]
    pub version: Option<String>,
    /// Object size in bytes.
    #[serde(default)]
    pub size: Option<i64>,
    /// Content type (MIME type) of the object.
    #[serde(default)]
    pub content_type: Option<String>,
    /// `Cache-Control` header value of the object.
    #[serde(default)]
    pub cache_control: Option<String>,
    /// Entity tag of the object.
    #[serde(default)]
    pub etag: Option<String>,
    /// `Content-Encoding` of the stored bytes (e.g. `"gzip"`), or `None`
    /// when no encoding is set.
    #[serde(default)]
    pub content_encoding: Option<String>,
    /// Last-modified timestamp (ISO 8601); the server's `updated_at` of the object.
    #[serde(default)]
    pub last_modified: Option<String>,
    /// Creation timestamp (ISO 8601).
    #[serde(default)]
    pub created_at: Option<String>,
    /// Last-update timestamp (ISO 8601), if the server sends it. Current
    /// servers send [`last_modified`](Self::last_modified) instead (storage-js
    /// marks `updated_at` deprecated), so this is usually `None`; use
    /// `last_modified`.
    #[serde(default)]
    pub updated_at: Option<String>,
    /// Id of the bucket containing the object.
    #[serde(default)]
    pub bucket_id: Option<String>,
    /// Custom object metadata.
    #[serde(default)]
    pub metadata: Option<serde_json::Value>,
    /// When this version was archived (ISO 8601), for non-current versions
    /// in versioned buckets.
    #[serde(default)]
    pub archived_at: Option<String>,
    /// Whether this entry is a delete marker rather than a real object version.
    #[serde(default)]
    pub is_delete_marker: Option<bool>,
    /// Whether the object was created while the bucket had versioning enabled.
    #[serde(default)]
    pub is_versioned: Option<bool>,
}

// ─── Bucket lifecycle configuration ──────────────────────────

/// Lifecycle policy stored on a bucket (`{ "rules": [...] }`).
///
/// Used by [`get_bucket_lifecycle`](crate::StorageClient::get_bucket_lifecycle),
/// [`update_bucket_lifecycle`](crate::StorageClient::update_bucket_lifecycle)
/// and [`delete_bucket_lifecycle`](crate::StorageClient::delete_bucket_lifecycle).
/// Mirrors storage-js `BucketLifecycleConfiguration`.
///
/// Server constraints (the server is authoritative; none are checked
/// client-side): 1 to 1000 rules, and rule ids must be unique when set.
///
/// # Example
/// ```
/// use supabase_client_storage::{
///     BucketLifecycleConfiguration, LifecycleRule, LifecycleRuleStatus,
///     NoncurrentVersionExpiration,
/// };
///
/// let config = BucketLifecycleConfiguration::new().rule(
///     LifecycleRule::new(LifecycleRuleStatus::Enabled)
///         .id("expire-history")
///         .noncurrent_version_expiration(
///             NoncurrentVersionExpiration::new(30).newer_noncurrent_versions(2),
///         ),
/// );
/// assert_eq!(config.rules.len(), 1);
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct BucketLifecycleConfiguration {
    /// The rules. The list sent with
    /// [`update_bucket_lifecycle`](crate::StorageClient::update_bucket_lifecycle)
    /// replaces the whole stored policy.
    #[serde(default)]
    pub rules: Vec<LifecycleRule>,
}

impl BucketLifecycleConfiguration {
    /// An empty configuration. Add rules with [`rule`](Self::rule) or
    /// [`rules`](Self::rules); the server rejects a policy with no rules.
    pub fn new() -> Self {
        Self::default()
    }

    /// Append one rule.
    pub fn rule(mut self, rule: LifecycleRule) -> Self {
        self.rules.push(rule);
        self
    }

    /// Replace all rules.
    pub fn rules(mut self, rules: Vec<LifecycleRule>) -> Self {
        self.rules = rules;
        self
    }
}

/// One lifecycle rule.
///
/// Today the only action the server supports is
/// [`noncurrent_version_expiration`](Self::noncurrent_version_expiration),
/// and it is required: rules only ever expire noncurrent (previous) versions
/// of objects, never the current one, so the bucket needs versioning enabled
/// for a rule to have any effect. `filter` must be `{}`
/// ([`LifecycleFilter::new`]). Omit `id` and the server generates one.
///
/// Mirrors storage-js `LifecycleRule`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct LifecycleRule {
    /// Rule id (at most 255 characters, unique within the policy). `None`
    /// lets the server generate one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Whether the rule runs.
    pub status: LifecycleRuleStatus,
    /// Which objects the rule applies to. Must be empty (`{}`) today.
    #[serde(default)]
    pub filter: LifecycleFilter,
    /// Expire noncurrent object versions (`noncurrentVersionExpiration`).
    /// Required by the server today; optional here so future rule actions
    /// can be added without breaking this type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub noncurrent_version_expiration: Option<NoncurrentVersionExpiration>,
}

impl LifecycleRule {
    /// A rule with the given status, no id, an empty filter and no action.
    /// Set an action with
    /// [`noncurrent_version_expiration`](Self::noncurrent_version_expiration).
    pub fn new(status: LifecycleRuleStatus) -> Self {
        Self {
            id: None,
            status,
            filter: LifecycleFilter::new(),
            noncurrent_version_expiration: None,
        }
    }

    /// Set the rule id.
    pub fn id(mut self, id: impl Into<String>) -> Self {
        self.id = Some(id.into());
        self
    }

    /// Set the status.
    pub fn status(mut self, status: LifecycleRuleStatus) -> Self {
        self.status = status;
        self
    }

    /// Set the filter.
    pub fn filter(mut self, filter: LifecycleFilter) -> Self {
        self.filter = filter;
        self
    }

    /// Set the noncurrent-version expiration action.
    pub fn noncurrent_version_expiration(
        mut self,
        expiration: NoncurrentVersionExpiration,
    ) -> Self {
        self.noncurrent_version_expiration = Some(expiration);
        self
    }
}

/// Whether a [`LifecycleRule`] runs: `"Enabled"` or `"Disabled"`.
///
/// `Disabled` keeps the rule stored but inactive. A status this version of
/// the crate does not know is kept as [`Other`](Self::Other) and sent back
/// unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LifecycleRuleStatus {
    /// `"Enabled"`: the rule is applied.
    Enabled,
    /// `"Disabled"`: the rule is stored but not applied.
    Disabled,
    /// Any other value sent by the server.
    Other(String),
}

impl LifecycleRuleStatus {
    /// The wire value (`"Enabled"`, `"Disabled"`, or the unknown value).
    pub fn as_str(&self) -> &str {
        match self {
            LifecycleRuleStatus::Enabled => "Enabled",
            LifecycleRuleStatus::Disabled => "Disabled",
            LifecycleRuleStatus::Other(s) => s,
        }
    }
}

impl From<&str> for LifecycleRuleStatus {
    fn from(s: &str) -> Self {
        match s {
            "Enabled" => LifecycleRuleStatus::Enabled,
            "Disabled" => LifecycleRuleStatus::Disabled,
            other => LifecycleRuleStatus::Other(other.to_string()),
        }
    }
}

impl std::fmt::Display for LifecycleRuleStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for LifecycleRuleStatus {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for LifecycleRuleStatus {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Ok(LifecycleRuleStatus::from(s.as_str()))
    }
}

/// Object filter of a [`LifecycleRule`].
///
/// The server currently accepts only the empty filter `{}` (prefix, tag and
/// size filters are rejected), which is what [`LifecycleFilter::new`] builds.
/// Fields a future server sends are kept and sent back unchanged, so reading
/// a policy and writing it back never widens a rule's scope.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct LifecycleFilter {
    #[serde(flatten)]
    fields: serde_json::Map<String, serde_json::Value>,
}

impl LifecycleFilter {
    /// The empty filter (`{}`): the rule applies to every object.
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether this is the empty filter `{}`.
    pub fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }

    /// The raw filter fields (empty for `{}`).
    pub fn fields(&self) -> &serde_json::Map<String, serde_json::Value> {
        &self.fields
    }
}

/// When to expire noncurrent (previous) object versions.
///
/// `noncurrent_days` is how many days a version must have been noncurrent
/// before it can expire (server range 1 to 2147483647).
/// `newer_noncurrent_versions` keeps that many of the newest noncurrent
/// versions regardless of age (server range 1 to 100).
///
/// Mirrors storage-js `NoncurrentVersionExpiration`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct NoncurrentVersionExpiration {
    /// Minimum age, in days since becoming noncurrent (`noncurrentDays`).
    pub noncurrent_days: u32,
    /// How many of the newest noncurrent versions to keep
    /// (`newerNoncurrentVersions`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub newer_noncurrent_versions: Option<u32>,
}

impl NoncurrentVersionExpiration {
    /// Expire versions that have been noncurrent for `noncurrent_days` days.
    pub fn new(noncurrent_days: u32) -> Self {
        Self {
            noncurrent_days,
            newer_noncurrent_versions: None,
        }
    }

    /// Set the minimum age in days.
    pub fn noncurrent_days(mut self, days: u32) -> Self {
        self.noncurrent_days = days;
        self
    }

    /// Always keep the `count` newest noncurrent versions.
    pub fn newer_noncurrent_versions(mut self, count: u32) -> Self {
        self.newer_noncurrent_versions = Some(count);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_options_builder() {
        let opts = BucketOptions::new()
            .public(true)
            .file_size_limit(5_000_000)
            .allowed_mime_types(vec!["image/png".into(), "image/jpeg".into()]);

        assert_eq!(opts.public, Some(true));
        assert_eq!(opts.file_size_limit, Some(5_000_000));
        assert_eq!(
            opts.allowed_mime_types,
            Some(vec!["image/png".to_string(), "image/jpeg".to_string()])
        );
    }

    #[test]
    fn bucket_options_serialization() {
        let opts = BucketOptions::new().public(true);
        let json = serde_json::to_value(&opts).unwrap();
        assert_eq!(json["public"], true);
        // None fields should be skipped
        assert!(json.get("file_size_limit").is_none());
        assert!(json.get("allowed_mime_types").is_none());
    }

    #[test]
    fn file_options_builder() {
        let opts = FileOptions::new()
            .content_type("image/png")
            .cache_control("max-age=3600")
            .upsert(true);

        assert_eq!(opts.content_type.as_deref(), Some("image/png"));
        assert_eq!(opts.cache_control.as_deref(), Some("max-age=3600"));
        assert_eq!(opts.upsert, Some(true));
    }

    #[test]
    fn search_options_builder_and_serialization() {
        let opts = SearchOptions::new()
            .limit(100)
            .offset(10)
            .sort_by("name", SortOrder::Asc)
            .search("photo");

        let json = serde_json::to_value(&opts).unwrap();
        assert_eq!(json["limit"], 100);
        assert_eq!(json["offset"], 10);
        assert_eq!(json["sortBy"]["column"], "name");
        assert_eq!(json["sortBy"]["order"], "asc");
        assert_eq!(json["search"], "photo");
    }

    #[test]
    fn sort_order_display() {
        assert_eq!(SortOrder::Asc.to_string(), "asc");
        assert_eq!(SortOrder::Desc.to_string(), "desc");
    }

    #[test]
    fn bucket_deserialization() {
        let json = r#"{
            "id": "avatars",
            "name": "avatars",
            "owner": null,
            "public": true,
            "file_size_limit": 5000000,
            "allowed_mime_types": ["image/png"],
            "created_at": "2024-01-01T00:00:00Z",
            "updated_at": "2024-01-01T00:00:00Z"
        }"#;
        let bucket: Bucket = serde_json::from_str(json).unwrap();
        assert_eq!(bucket.id, "avatars");
        assert!(bucket.public);
        assert_eq!(bucket.file_size_limit, Some(5000000));
    }

    #[test]
    fn file_object_deserialization() {
        let json = r#"{
            "name": "photo.png",
            "id": "abc-123",
            "updated_at": "2024-01-01T00:00:00Z",
            "created_at": "2024-01-01T00:00:00Z",
            "last_accessed_at": "2024-01-01T00:00:00Z",
            "metadata": {"size": 1234}
        }"#;
        let file: FileObject = serde_json::from_str(json).unwrap();
        assert_eq!(file.name, "photo.png");
        assert_eq!(file.id.as_deref(), Some("abc-123"));
    }

    #[test]
    fn upload_response_deserialization() {
        let json = r#"{"Id": "abc-123", "Key": "avatars/photo.png"}"#;
        let resp: UploadResponse = serde_json::from_str(json).unwrap();
        assert_eq!(resp.id.as_deref(), Some("abc-123"));
        assert_eq!(resp.key.as_deref(), Some("avatars/photo.png"));
    }

    #[test]
    fn signed_url_response_deserialization() {
        let json = r#"{"signedURL": "/object/sign/bucket/file?token=abc"}"#;
        let resp: SignedUrlResponse = serde_json::from_str(json).unwrap();
        assert_eq!(resp.signed_url, "/object/sign/bucket/file?token=abc");
    }

    #[test]
    fn signed_upload_url_response_deserialization() {
        let json = r#"{"url": "https://example.com/upload", "token": "abc123", "path": "folder/file.png"}"#;
        let resp: SignedUploadUrlResponse = serde_json::from_str(json).unwrap();
        assert_eq!(resp.token, "abc123");
        assert_eq!(resp.path.as_deref(), Some("folder/file.png"));
    }

    #[test]
    fn signed_upload_url_token_from_url() {
        let json = r#"{"url": "/object/upload/sign/b/f.png?token=tok%2Fen"}"#;
        let resp: SignedUploadUrlResponse = serde_json::from_str(json).unwrap();
        assert_eq!(resp.token, "tok/en");
        let json = r#"{"url": "https://x.co/storage/v1/object/upload/sign/b/f?a=1&token=abc"}"#;
        let resp: SignedUploadUrlResponse = serde_json::from_str(json).unwrap();
        assert_eq!(resp.token, "abc");
        let resp: SignedUploadUrlResponse = serde_json::from_str(r#"{"url": "/x"}"#).unwrap();
        assert_eq!(resp.token, "");
    }

    #[test]
    fn cache_control_digits_become_max_age() {
        assert_eq!(cache_control_header("3600"), "max-age=3600");
        assert_eq!(cache_control_header("max-age=60"), "max-age=60");
        assert_eq!(cache_control_header("no-cache"), "no-cache");
        assert_eq!(cache_control_header(""), "");
    }

    #[test]
    fn bucket_type_deserialization() {
        let b: Bucket =
            serde_json::from_str(r#"{"id":"a","name":"a","type":"ANALYTICS"}"#).unwrap();
        assert_eq!(b.bucket_type.as_deref(), Some(BUCKET_TYPE_ANALYTICS));
        let b: Bucket = serde_json::from_str(r#"{"id":"a","name":"a"}"#).unwrap();
        assert!(b.bucket_type.is_none());
    }

    #[test]
    fn search_v2_serialization_and_result() {
        let v = serde_json::to_value(
            SearchV2Options::new()
                .limit(10)
                .prefix("dir/")
                .cursor("c1")
                .with_delimiter(true)
                .sort_by("created_at", SortOrder::Desc),
        )
        .unwrap();
        assert_eq!(
            v,
            serde_json::json!({
                "limit": 10, "prefix": "dir/", "cursor": "c1", "with_delimiter": true,
                "sortBy": {"column": "created_at", "order": "desc"}
            })
        );
        assert_eq!(
            serde_json::to_value(SearchV2Options::new()).unwrap(),
            serde_json::json!({})
        );
        let r: SearchV2Result = serde_json::from_str(
            r#"{"hasNext":true,"nextCursor":"n","folders":[{"name":"sub","key":"dir/sub"}],
                "objects":[{"name":"a.txt","key":"dir/a.txt","id":"1","metadata":null}]}"#,
        )
        .unwrap();
        assert!(r.has_next);
        assert_eq!(r.next_cursor.as_deref(), Some("n"));
        assert_eq!(r.folders[0].key.as_deref(), Some("dir/sub"));
        assert_eq!(r.objects[0].name, "a.txt");
    }

    // ─── TransformOptions Tests ─────────────────────────────

    #[test]
    fn transform_options_builder_all() {
        let opts = TransformOptions::new()
            .width(200)
            .height(150)
            .resize(ResizeMode::Cover)
            .quality(80)
            .format(ImageFormat::Origin);

        assert_eq!(opts.width, Some(200));
        assert_eq!(opts.height, Some(150));
        assert_eq!(opts.resize, Some(ResizeMode::Cover));
        assert_eq!(opts.quality, Some(80));
        assert_eq!(opts.format, Some(ImageFormat::Origin));
    }

    #[test]
    fn transform_options_default_is_empty() {
        let opts = TransformOptions::default();
        assert!(opts.is_empty());
        assert_eq!(opts.to_query_string(), "");
    }

    #[test]
    fn transform_options_to_query_string_all() {
        let qs = TransformOptions::new()
            .width(200)
            .height(150)
            .resize(ResizeMode::Cover)
            .quality(80)
            .format(ImageFormat::Origin)
            .to_query_string();
        assert_eq!(
            qs,
            "width=200&height=150&resize=cover&quality=80&format=origin"
        );
    }

    #[test]
    fn transform_options_to_query_string_partial() {
        let qs = TransformOptions::new()
            .width(300)
            .quality(60)
            .to_query_string();
        assert_eq!(qs, "width=300&quality=60");
    }

    #[test]
    fn transform_options_to_json() {
        let json = TransformOptions::new()
            .width(200)
            .height(150)
            .resize(ResizeMode::Contain)
            .to_json();
        assert_eq!(json["width"], 200);
        assert_eq!(json["height"], 150);
        assert_eq!(json["resize"], "contain");
        assert!(json.get("quality").is_none());
        assert!(json.get("format").is_none());
    }

    #[test]
    fn resize_mode_display() {
        assert_eq!(ResizeMode::Cover.to_string(), "cover");
        assert_eq!(ResizeMode::Contain.to_string(), "contain");
        assert_eq!(ResizeMode::Fill.to_string(), "fill");
    }

    #[test]
    fn image_format_display() {
        assert_eq!(ImageFormat::Origin.to_string(), "origin");
    }

    #[test]
    fn file_info_deserialization() {
        let json = r#"{
            "id": "abc-123",
            "name": "photo.png",
            "version": "v1",
            "size": 12345,
            "content_type": "image/png",
            "cache_control": "max-age=3600",
            "etag": "\"abc\"",
            "last_modified": "2024-01-01T00:00:00Z",
            "created_at": "2024-01-01T00:00:00Z",
            "bucket_id": "photos",
            "metadata": {"custom": "value"}
        }"#;
        let info: FileInfo = serde_json::from_str(json).unwrap();
        assert_eq!(info.id.as_deref(), Some("abc-123"));
        assert_eq!(info.name.as_deref(), Some("photo.png"));
        assert_eq!(info.size, Some(12345));
        assert_eq!(info.content_type.as_deref(), Some("image/png"));
        assert_eq!(info.cache_control.as_deref(), Some("max-age=3600"));
        assert_eq!(info.etag.as_deref(), Some("\"abc\""));
        assert_eq!(info.created_at.as_deref(), Some("2024-01-01T00:00:00Z"));
        assert_eq!(info.bucket_id.as_deref(), Some("photos"));
    }

    #[test]
    fn file_info_deserializes_versioning_and_timestamp_fields() {
        let json = r#"{
            "id": "abc-123",
            "name": "photo.png",
            "content_encoding": "gzip",
            "last_modified": "2024-01-02T00:00:00Z",
            "updated_at": "2024-01-02T00:00:00Z",
            "archived_at": null,
            "is_delete_marker": false,
            "is_versioned": true
        }"#;
        let info: FileInfo = serde_json::from_str(json).unwrap();
        assert_eq!(info.content_encoding.as_deref(), Some("gzip"));
        assert_eq!(info.updated_at.as_deref(), Some("2024-01-02T00:00:00Z"));
        assert!(info.archived_at.is_none());
        assert_eq!(info.is_delete_marker, Some(false));
        assert_eq!(info.is_versioned, Some(true));
    }

    #[test]
    fn file_options_headers_builder_appends_in_order() {
        let opts = FileOptions::new()
            .header("x-a", "1")
            .headers([("x-b", "2"), ("x-a", "3")])
            .headers(vec![(String::from("x-c"), String::from("4"))]);
        assert_eq!(
            opts.headers,
            vec![
                ("x-a".to_string(), "1".to_string()),
                ("x-b".to_string(), "2".to_string()),
                ("x-a".to_string(), "3".to_string()),
                ("x-c".to_string(), "4".to_string()),
            ]
        );
    }

    #[test]
    fn sort_by_constructors() {
        let s = SortBy::new("name", SortOrder::Desc);
        assert_eq!((s.column.as_str(), s.order.as_str()), ("name", "desc"));
        let v2 = SortByV2::new("created_at");
        assert!(v2.order.is_none());
        assert_eq!(
            SortByV2::new("name").order(SortOrder::Asc).order.as_deref(),
            Some("asc")
        );
    }

    #[test]
    fn file_info_deserialization_minimal() {
        let json = r#"{}"#;
        let info: FileInfo = serde_json::from_str(json).unwrap();
        assert!(info.id.is_none());
        assert!(info.name.is_none());
        assert!(info.size.is_none());
        assert!(info.content_type.is_none());
        assert!(info.updated_at.is_none());
    }

    #[test]
    fn lifecycle_configuration_serializes_to_wire_format() {
        let config = BucketLifecycleConfiguration::new()
            .rule(
                LifecycleRule::new(LifecycleRuleStatus::Enabled)
                    .id("expire-history")
                    .noncurrent_version_expiration(
                        NoncurrentVersionExpiration::new(30).newer_noncurrent_versions(2),
                    ),
            )
            .rule(
                LifecycleRule::new(LifecycleRuleStatus::Disabled)
                    .noncurrent_version_expiration(NoncurrentVersionExpiration::new(7)),
            );
        assert_eq!(
            serde_json::to_value(&config).unwrap(),
            serde_json::json!({"rules": [
                {
                    "id": "expire-history",
                    "status": "Enabled",
                    "filter": {},
                    "noncurrentVersionExpiration": {
                        "noncurrentDays": 30,
                        "newerNoncurrentVersions": 2
                    }
                },
                {
                    "status": "Disabled",
                    "filter": {},
                    "noncurrentVersionExpiration": {"noncurrentDays": 7}
                }
            ]})
        );
    }

    #[test]
    fn lifecycle_configuration_roundtrip() {
        let config = BucketLifecycleConfiguration::new().rules(vec![LifecycleRule::new(
            LifecycleRuleStatus::Enabled,
        )
        .id("r1")
        .filter(LifecycleFilter::new())
        .noncurrent_version_expiration(
            NoncurrentVersionExpiration::new(1)
                .noncurrent_days(10)
                .newer_noncurrent_versions(100),
        )]);
        let json = serde_json::to_string(&config).unwrap();
        let back: BucketLifecycleConfiguration = serde_json::from_str(&json).unwrap();
        assert_eq!(back, config);
        assert_eq!(
            back.rules[0].noncurrent_version_expiration,
            Some(NoncurrentVersionExpiration::new(10).newer_noncurrent_versions(100))
        );
    }

    #[test]
    fn lifecycle_deserialization_is_tolerant() {
        // Unknown fields are ignored; optional fields default.
        let json = r#"{"rules": [{"status": "Enabled", "extra": 1,
            "noncurrentVersionExpiration": {"noncurrentDays": 5, "future": true}}],
            "generation": "3"}"#;
        let config: BucketLifecycleConfiguration = serde_json::from_str(json).unwrap();
        let rule = &config.rules[0];
        assert_eq!(rule.id, None);
        assert!(rule.filter.is_empty());
        assert_eq!(
            rule.noncurrent_version_expiration,
            Some(NoncurrentVersionExpiration::new(5))
        );
        let empty: BucketLifecycleConfiguration = serde_json::from_str("{}").unwrap();
        assert!(empty.rules.is_empty());
        let no_action: LifecycleRule = serde_json::from_str(r#"{"status":"Disabled"}"#).unwrap();
        assert_eq!(no_action.noncurrent_version_expiration, None);
    }

    #[test]
    fn lifecycle_filter_keeps_unknown_fields() {
        let rule: LifecycleRule =
            serde_json::from_str(r#"{"status":"Enabled","filter":{"prefix":"logs/"}}"#).unwrap();
        assert!(!rule.filter.is_empty());
        assert_eq!(
            rule.filter.fields().get("prefix"),
            Some(&serde_json::json!("logs/"))
        );
        assert_eq!(
            serde_json::to_value(&rule).unwrap(),
            serde_json::json!({"status": "Enabled", "filter": {"prefix": "logs/"}})
        );
    }

    #[test]
    fn lifecycle_rule_status_unknown_value() {
        let s: LifecycleRuleStatus = serde_json::from_str(r#""Enabled""#).unwrap();
        assert_eq!(s, LifecycleRuleStatus::Enabled);
        let s: LifecycleRuleStatus = serde_json::from_str(r#""Disabled""#).unwrap();
        assert_eq!(s, LifecycleRuleStatus::Disabled);
        let s: LifecycleRuleStatus = serde_json::from_str(r#""Paused""#).unwrap();
        assert_eq!(s, LifecycleRuleStatus::Other("Paused".into()));
        assert_eq!(s.as_str(), "Paused");
        assert_eq!(s.to_string(), "Paused");
        assert_eq!(serde_json::to_string(&s).unwrap(), r#""Paused""#);
        // Case-sensitive, like the server's enum.
        let s: LifecycleRuleStatus = serde_json::from_str(r#""enabled""#).unwrap();
        assert_eq!(s, LifecycleRuleStatus::Other("enabled".into()));
        assert!(serde_json::from_str::<LifecycleRuleStatus>("1").is_err());
    }

    /// The upload token (and the URL that embeds it) must not appear in
    /// `Debug` output.
    #[test]
    fn signed_upload_url_response_debug_redacts_token() {
        let resp: SignedUploadUrlResponse = serde_json::from_str(
            r#"{"url":"/object/upload/sign/b/f.png?token=SECRET-UPLOAD-JWT","path":"f.png"}"#,
        )
        .unwrap();
        assert_eq!(resp.token, "SECRET-UPLOAD-JWT");
        let dbg = format!("{resp:?}");
        assert!(!dbg.contains("SECRET-UPLOAD-JWT"), "{dbg}");
        assert!(!dbg.contains("upload/sign"), "{dbg}");
        assert!(dbg.contains("[redacted]"), "{dbg}");
        assert!(dbg.contains("f.png"), "{dbg}");

        let resp: SignedUploadUrlResponse =
            serde_json::from_str(r#"{"token":"EXPLICIT-TOKEN"}"#).unwrap();
        let dbg = format!("{resp:#?}");
        assert!(!dbg.contains("EXPLICIT-TOKEN"), "{dbg}");
        assert!(dbg.contains("[redacted]"), "{dbg}");
    }

    /// The token-bearing signed URLs must not appear in `Debug` output.
    #[test]
    fn signed_url_responses_debug_redact_url() {
        let resp: SignedUrlResponse =
            serde_json::from_str(r#"{"signedURL":"/object/sign/b/f.png?token=SECRET-JWT"}"#)
                .unwrap();
        let dbg = format!("{resp:?}");
        assert!(!dbg.contains("SECRET-JWT"), "{dbg}");
        assert!(dbg.contains("[redacted]"), "{dbg}");

        let entry: SignedUrlBatchEntry = serde_json::from_str(
            r#"{"path":"f.png","signedURL":"/object/sign/b/f.png?token=SECRET-JWT"}"#,
        )
        .unwrap();
        let dbg = format!("{entry:#?}");
        assert!(!dbg.contains("SECRET-JWT"), "{dbg}");
        assert!(dbg.contains("[redacted]"), "{dbg}");
        assert!(dbg.contains("f.png"), "{dbg}");
    }
}
