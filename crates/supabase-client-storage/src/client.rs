use std::fmt;
use std::time::Duration;

use reqwest::header::{HeaderMap, AUTHORIZATION};
use reqwest::Method;
use serde::de::DeserializeOwned;
use serde_json::json;
use supabase_client_core::http::{
    bearer_header, read_body_limited, read_error_body, sensitive_header, BodyReadError, HttpClient,
    RequestBuilder,
};
use supabase_client_core::{AccessToken, AccessTokenProvider};
use url::Url;

use crate::bucket_api::StorageBucketApi;
use crate::error::{StorageApiErrorResponse, StorageError};
use crate::path::bucket_segment;
use crate::types::*;

/// HTTP client for Supabase Storage API.
///
/// Communicates with Storage REST endpoints at `/storage/v1/...`.
///
/// Requests are authorized with, in order of preference: the token passed to
/// [`set_auth`](StorageClient::set_auth), the signed-in user's JWT (when the
/// client was created from a `SupabaseClient` whose auth client has a
/// session), or the API key.
///
/// `Debug` output never includes the API key or tokens.
///
/// # Example
/// ```ignore
/// use supabase_client_storage::StorageClient;
///
/// let storage = StorageClient::new("https://your-project.supabase.co", "your-anon-key")?;
/// let buckets = storage.list_buckets().await?;
/// let file_api = storage.from("avatars");
/// ```
#[derive(Clone)]
pub struct StorageClient {
    http: HttpClient,
    base_url: Url,
    api_key: String,
    /// Token set with `set_auth`. Shared by clones (and bucket APIs).
    auth_override: AccessToken,
    /// Session token shared with a `SupabaseClient`, if wired up.
    session_token: Option<AccessToken>,
    /// The shared transport carries a global `Authorization` header, which
    /// then wins over the session token (supabase-js parity).
    global_authorization: bool,
    max_download_bytes: Option<u64>,
    timeout: Option<Duration>,
    auto_retry: bool,
}

impl fmt::Debug for StorageClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StorageClient")
            .field("base_url", &self.base_url.as_str())
            .field("api_key", &"[redacted]")
            .field("auth_override", &self.auth_override)
            .field("session_token", &self.session_token)
            .field("max_download_bytes", &self.max_download_bytes)
            .field("timeout", &self.timeout)
            .field("auto_retry", &self.auto_retry)
            .finish()
    }
}

impl StorageClient {
    /// Create a new storage client.
    ///
    /// `supabase_url` is the project URL (e.g., `https://your-project.supabase.co`).
    /// `api_key` is the Supabase anon or service_role key.
    pub fn new(supabase_url: &str, api_key: &str) -> Result<Self, StorageError> {
        Self::build(supabase_url, api_key, None)
    }

    /// Create a storage client that sends its requests through `http`, the
    /// configured transport of a `SupabaseClient` (connection pool, global
    /// headers, timeout). `SupabaseClient::storage()` uses this.
    pub fn with_http_client(
        supabase_url: &str,
        api_key: &str,
        http: HttpClient,
    ) -> Result<Self, StorageError> {
        Self::build(supabase_url, api_key, Some(http))
    }

    fn build(
        supabase_url: &str,
        api_key: &str,
        http: Option<HttpClient>,
    ) -> Result<Self, StorageError> {
        let parsed_input = Url::parse(supabase_url)?;
        if !matches!(parsed_input.scheme(), "http" | "https") || parsed_input.cannot_be_a_base() {
            return Err(StorageError::InvalidConfig(format!(
                "supabase_url must use http or https with a host: {}",
                supabase_url
            )));
        }
        if parsed_input.query().is_some() || parsed_input.fragment().is_some() {
            return Err(StorageError::InvalidConfig(
                "supabase_url must not contain a query string or fragment".to_string(),
            ));
        }
        let base = supabase_url.trim_end_matches('/');
        let base_url = Url::parse(&format!("{}/storage/v1", base))?;
        supabase_client_core::keys::warn_if_privileged_on_wasm(api_key, "storage");

        // supabase-js parity (`fetchWithAuth`): a global `apikey` or
        // `Authorization` header of the shared transport is sent instead of
        // the API-key defaults (and a global `Authorization` also wins over
        // the session token, see `request`).
        let (global_apikey, global_authorization) = http.as_ref().map_or((false, false), |h| {
            let globals = h.default_headers();
            (
                globals.contains_key("apikey"),
                globals.contains_key(AUTHORIZATION),
            )
        });
        let mut default_headers = HeaderMap::new();
        if !global_apikey {
            default_headers.insert(
                "apikey",
                sensitive_header(api_key).map_err(|e| {
                    StorageError::InvalidConfig(format!("Invalid API key header: {}", e))
                })?,
            );
        }
        if !global_authorization {
            default_headers.insert(
                AUTHORIZATION,
                bearer_header(api_key).map_err(|e| {
                    StorageError::InvalidConfig(format!("Invalid auth header: {}", e))
                })?,
            );
        }
        // No default `Content-Type`: a default fills every request that does
        // not set one, and storage-api rejects an empty-body request that
        // claims `application/json` (the TUS create `POST /upload/resumable`
        // got 400). JSON bodies get theirs from `.json()`, uploads set the
        // file's type, TUS PATCH sets `application/offset+octet-stream`
        // (storage-js parity: content type only with a body).

        // Standalone: the crate family's defaults (same-origin redirects only,
        // so the `apikey` header is never sent to another origin, and a
        // connect timeout on native targets). Shared: the SupabaseClient's
        // transport with these headers layered over its global ones.
        let http = match http {
            Some(shared) => shared.with_default_headers(default_headers),
            None => HttpClient::standalone(default_headers).map_err(StorageError::Http)?,
        };

        Ok(Self {
            http,
            base_url,
            api_key: api_key.to_string(),
            auth_override: AccessToken::new(),
            session_token: None,
            global_authorization,
            max_download_bytes: None,
            timeout: None,
            auto_retry: true,
        })
    }

    /// Follow a shared session token (see `SupabaseClient::access_token_handle`).
    ///
    /// While the slot holds a user JWT, requests use it as the bearer token
    /// (unless [`set_auth`](Self::set_auth) overrides it, or the shared
    /// transport carries a global `Authorization` header, which wins as in
    /// supabase-js).
    pub fn with_session_token(mut self, token: AccessToken) -> Self {
        self.session_token = Some(token);
        self
    }

    /// Set a third-party async JWT callback (e.g. Clerk, Auth0, Firebase).
    ///
    /// Called before each Storage request unless overridden by
    /// [`set_auth`](Self::set_auth) or a global `Authorization` header.
    pub fn with_access_token_provider(mut self, provider: AccessTokenProvider) -> Self {
        self.http = self.http.with_access_token_provider(Some(provider));
        self
    }

    /// Use `token` (normally a user JWT) as the bearer token for subsequent
    /// requests, so storage policies see the user instead of the API key.
    ///
    /// Clones of this client, and bucket APIs created with [`from`](Self::from),
    /// share the setting.
    ///
    /// Mirrors `supabase.storage.setAuth(token)` (`new StorageClient(url, { Authorization })` in JS).
    pub fn set_auth(&self, token: &str) {
        self.auth_override.set(token);
    }

    /// Remove a token set with [`set_auth`](Self::set_auth).
    pub fn clear_auth(&self) {
        self.auth_override.clear();
    }

    /// Fail downloads larger than `max_bytes` with
    /// [`StorageError::ResponseTooLarge`] instead of buffering them. `None`
    /// (the default) means no limit.
    pub fn with_max_download_size(mut self, max_bytes: Option<u64>) -> Self {
        self.max_download_bytes = max_bytes;
        self
    }

    /// Set a total timeout for each request, overriding the `SupabaseClient`'s
    /// (`ClientBuilder::timeout`). Without either there is no total timeout,
    /// only a 10 s connect timeout on native targets.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Enable or disable automatic retries for read-only Storage requests
    /// (`GET`, `HEAD`, `POST /object/list/{bucket}`, and
    /// `POST /object/list-v2/{bucket}`).
    ///
    /// On by default (`true`), retrying up to 2 times (3 attempts total) with
    /// jittered exponential backoff and `Retry-After` handling on transient
    /// network failures and retryable HTTP statuses (`408`, `429` with
    /// `Retry-After`, `500`, `502`, `503`, `504`, `520`–`524`, `530`).
    pub fn with_auto_retry(mut self, enabled: bool) -> Self {
        self.auto_retry = enabled;
        self
    }

    /// Whether automatic retries are enabled for read-only Storage requests.
    pub fn auto_retry(&self) -> bool {
        self.auto_retry
    }

    /// Get the base URL for the storage API.
    pub fn base_url(&self) -> &Url {
        &self.base_url
    }

    // ─── Bucket Operations ───────────────────────────────────────

    /// List all buckets.
    #[tracing::instrument(name = "storage.list_buckets", skip_all)]
    pub async fn list_buckets(&self) -> Result<Vec<Bucket>, StorageError> {
        let url = self.endpoint(&["bucket"]);
        let resp = self
            .send_read_only(self.request(Method::GET, url).await?)
            .await?;
        self.handle_response(resp).await
    }

    /// Get a bucket by ID.
    pub async fn get_bucket(&self, id: &str) -> Result<Bucket, StorageError> {
        let url = self.endpoint(&["bucket", bucket_segment(id)?]);
        let resp = self
            .send_read_only(self.request(Method::GET, url).await?)
            .await?;
        self.handle_response(resp).await
    }

    /// Create a new bucket.
    #[tracing::instrument(name = "storage.create_bucket", skip_all, fields(bucket = %id))]
    pub async fn create_bucket(
        &self,
        id: &str,
        options: BucketOptions,
    ) -> Result<CreateBucketResponse, StorageError> {
        bucket_segment(id)?;
        let url = self.endpoint(&["bucket"]);
        let mut body = bucket_body(id, &options);
        if let Some(t) = &options.bucket_type {
            body["type"] = json!(t);
        }
        let resp = self
            .request(Method::POST, url)
            .await?
            .json(&body)
            .send()
            .await?;
        self.handle_response(resp).await
    }

    /// Update a bucket.
    ///
    /// [`BucketOptions::bucket_type`] is ignored: a bucket's type cannot be
    /// changed (storage-js `updateBucket` does not send it either).
    pub async fn update_bucket(
        &self,
        id: &str,
        options: BucketOptions,
    ) -> Result<(), StorageError> {
        let url = self.endpoint(&["bucket", bucket_segment(id)?]);
        let body = bucket_body(id, &options);
        let resp = self
            .request(Method::PUT, url)
            .await?
            .json(&body)
            .send()
            .await?;
        self.handle_empty_response(resp).await
    }

    /// Empty a bucket (remove all files).
    pub async fn empty_bucket(&self, id: &str) -> Result<(), StorageError> {
        let url = self.endpoint(&["bucket", bucket_segment(id)?, "empty"]);
        let resp = self
            .request(Method::POST, url)
            .await?
            .json(&json!({}))
            .send()
            .await?;
        self.handle_empty_response(resp).await
    }

    /// Delete a bucket. The bucket must be empty first.
    #[tracing::instrument(name = "storage.delete_bucket", skip_all, fields(bucket = %id))]
    pub async fn delete_bucket(&self, id: &str) -> Result<(), StorageError> {
        let url = self.endpoint(&["bucket", bucket_segment(id)?]);
        let resp = self
            .request(Method::DELETE, url)
            .await?
            .json(&json!({}))
            .send()
            .await?;
        self.handle_empty_response(resp).await
    }

    /// Purge the CDN cache for every object in a bucket.
    ///
    /// Mirrors `supabase.storage.purgeBucketCache(id, { transformations })`
    /// (`DELETE /cdn/<bucket>`). With
    /// [`transformations`](PurgeCacheOptions::transformations) set, cached
    /// image transformations are purged as well. Only available on the
    /// hosted platform with a CDN.
    pub async fn purge_bucket_cache(
        &self,
        id: &str,
        options: &PurgeCacheOptions,
    ) -> Result<(), StorageError> {
        let mut url = self.endpoint(&["cdn", bucket_segment(id)?]);
        if options.transformations {
            url.query_pairs_mut().append_pair("transformations", "true");
        }
        let resp = self
            .request(Method::DELETE, url)
            .await?
            .json(&json!({}))
            .send()
            .await?;
        self.handle_empty_response(resp).await
    }

    /// Purge the CDN cache for every object in every bucket of the project.
    ///
    /// Sends `DELETE /cdn` (with `?transformations=true` when
    /// [`transformations`](PurgeCacheOptions::transformations) is set to purge
    /// only cached image transformations while leaving original files cached).
    /// Requires the `service_role` key and a hosted CDN.
    pub async fn purge_project_cache(
        &self,
        options: &PurgeCacheOptions,
    ) -> Result<(), StorageError> {
        let mut url = self.endpoint(&["cdn"]);
        if options.transformations {
            url.query_pairs_mut().append_pair("transformations", "true");
        }
        let resp = self
            .request(Method::DELETE, url)
            .await?
            .json(&json!({}))
            .send()
            .await?;
        self.handle_empty_response(resp).await
    }

    // ─── Bucket Lifecycle ────────────────────────────────────────

    /// Get the lifecycle policy stored on a bucket.
    ///
    /// Mirrors `supabase.storage.getBucketLifecycle(id)`
    /// (`GET /bucket/<id>/lifecycle`).
    ///
    /// When the bucket has no policy the server answers with the error code
    /// `NoSuchLifecycleConfiguration`; detect it with
    /// [`StorageError::code`]:
    ///
    /// ```no_run
    /// # async fn run(storage: supabase_client_storage::StorageClient)
    /// # -> Result<(), supabase_client_storage::StorageError> {
    /// match storage.get_bucket_lifecycle("avatars").await {
    ///     Ok(config) => println!("{} rule(s)", config.rules.len()),
    ///     Err(e) if e.code() == Some("NoSuchLifecycleConfiguration") => println!("no policy"),
    ///     Err(e) => return Err(e),
    /// }
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// Lifecycle rules only expire noncurrent versions, so they need
    /// versioning on the bucket. Standard buckets only; the server returns
    /// `FeatureNotEnabled` when lifecycle is off for the project.
    #[tracing::instrument(name = "storage.get_bucket_lifecycle", skip_all, fields(bucket = %id))]
    pub async fn get_bucket_lifecycle(
        &self,
        id: &str,
    ) -> Result<BucketLifecycleConfiguration, StorageError> {
        let url = self.endpoint(&["bucket", bucket_segment(id)?, "lifecycle"]);
        let resp = self
            .send_read_only(self.request(Method::GET, url).await?)
            .await?;
        self.handle_response(resp).await
    }

    /// Replace the lifecycle policy on a bucket and return the stored policy.
    ///
    /// Mirrors `supabase.storage.updateBucketLifecycle(id, configuration)`
    /// (`PUT /bucket/<id>/lifecycle`). `config` is the whole policy: anything
    /// stored before is overwritten. Use
    /// [`delete_bucket_lifecycle`](Self::delete_bucket_lifecycle) to remove it.
    ///
    /// The server validates the policy (it is not checked client-side): 1 to
    /// 1000 rules, unique rule ids, `filter` must be `{}`, each rule needs a
    /// [`NoncurrentVersionExpiration`] with `newer_noncurrent_versions` in
    /// 1..=100. Invalid policies fail with the `InvalidParameter` code.
    /// Rules only expire noncurrent versions, so the bucket needs versioning.
    /// Standard buckets only; `FeatureNotEnabled` when lifecycle is off for
    /// the project.
    ///
    /// # Example
    /// ```no_run
    /// use supabase_client_storage::{
    ///     BucketLifecycleConfiguration, LifecycleRule, LifecycleRuleStatus,
    ///     NoncurrentVersionExpiration, StorageClient,
    /// };
    ///
    /// # async fn run(storage: StorageClient) -> Result<(), supabase_client_storage::StorageError> {
    /// let config = BucketLifecycleConfiguration::new().rule(
    ///     LifecycleRule::new(LifecycleRuleStatus::Enabled)
    ///         .id("expire-history")
    ///         .noncurrent_version_expiration(
    ///             NoncurrentVersionExpiration::new(30).newer_noncurrent_versions(2),
    ///         ),
    /// );
    /// let stored = storage.update_bucket_lifecycle("avatars", config).await?;
    /// println!("stored rule id: {:?}", stored.rules[0].id);
    /// # Ok(())
    /// # }
    /// ```
    #[tracing::instrument(name = "storage.update_bucket_lifecycle", skip_all, fields(bucket = %id))]
    pub async fn update_bucket_lifecycle(
        &self,
        id: &str,
        config: BucketLifecycleConfiguration,
    ) -> Result<BucketLifecycleConfiguration, StorageError> {
        let url = self.endpoint(&["bucket", bucket_segment(id)?, "lifecycle"]);
        let resp = self
            .request(Method::PUT, url)
            .await?
            .json(&config)
            .send()
            .await?;
        self.handle_response(resp).await
    }

    /// Remove the lifecycle policy from a bucket.
    ///
    /// Mirrors `supabase.storage.deleteBucketLifecycle(id)`
    /// (`DELETE /bucket/<id>/lifecycle`). Succeeds when no policy is stored.
    /// Standard buckets only; `FeatureNotEnabled` when lifecycle is off for
    /// the project.
    #[tracing::instrument(name = "storage.delete_bucket_lifecycle", skip_all, fields(bucket = %id))]
    pub async fn delete_bucket_lifecycle(&self, id: &str) -> Result<(), StorageError> {
        let url = self.endpoint(&["bucket", bucket_segment(id)?, "lifecycle"]);
        let resp = self
            .request(Method::DELETE, url)
            .await?
            .json(&json!({}))
            .send()
            .await?;
        self.handle_empty_response(resp).await
    }

    // ─── File API Factory ────────────────────────────────────────

    /// Create a file operations API scoped to a bucket.
    ///
    /// Mirrors `supabase.storage.from('bucket')`. The bucket id is validated
    /// when a request is made.
    pub fn from(&self, bucket: &str) -> StorageBucketApi {
        StorageBucketApi::new(self.clone(), bucket.to_string())
    }

    // ─── Internal Helpers ────────────────────────────────────────

    /// Build `base_url/seg1/seg2/...`, percent-encoding each segment.
    ///
    /// Segments must already be validated: `PathSegmentsMut::push` silently
    /// drops `.` and `..`, and callers reject those up front so a request can
    /// never be redirected to a different endpoint.
    ///
    /// `Url` deletes ASCII tab, LF and CR from its input *after* `push` has
    /// checked for `.`/`..`, so `".\t."` would become a `..` segment and
    /// climb out of the prefix. They are removed here first, so the dot
    /// check sees the final text.
    pub(crate) fn endpoint(&self, segments: &[&str]) -> Url {
        let mut url = self.base_url.clone();
        {
            let mut path = url
                .path_segments_mut()
                .expect("base_url is checked to be a base in new()");
            path.pop_if_empty();
            for seg in segments {
                if seg.contains(['\t', '\n', '\r']) {
                    path.push(&seg.replace(['\t', '\n', '\r'], ""));
                } else {
                    path.push(seg);
                }
            }
        }
        url
    }

    /// Start a request with the right `Authorization` header.
    ///
    /// Fails closed with [`StorageError::InvalidConfig`] if an override or
    /// session token cannot be encoded as an HTTP header value, so a malformed
    /// user token can never silently fall back to the default API key (which
    /// may be a privileged `service_role` key).
    pub(crate) async fn request(
        &self,
        method: Method,
        url: Url,
    ) -> Result<RequestBuilder, StorageError> {
        let mut req = self.http.request(method, url);
        // `set_auth` wins; then global `Authorization`; then a third-party
        // `AccessTokenProvider` (propagating errors without falling back to
        // the API key); then the shared session token; else the API key.
        let token = if let Some(tok) = self.auth_override.get() {
            Some(tok)
        } else if self.global_authorization {
            None
        } else if let Some(provider) = self.http.access_token_provider() {
            provider.get_token().await.map_err(|e| {
                StorageError::InvalidConfig(format!(
                    "Failed to resolve third-party access token: {}",
                    e
                ))
            })?
        } else {
            self.session_token.as_ref().and_then(|t| t.get())
        };
        if let Some(token) = token {
            let v = bearer_header(&token).map_err(|e| {
                StorageError::InvalidConfig(format!("Invalid authorization token: {}", e))
            })?;
            req = req.header(AUTHORIZATION, v);
        }
        if let Some(t) = self.timeout {
            req = req.timeout(t);
        }
        Ok(req)
    }

    /// Send a read-only Storage request with the client's [`auto_retry`](Self::auto_retry)
    /// policy (`GET`, `HEAD`, `POST /object/list/{bucket}`, `POST /object/list-v2/{bucket}`).
    pub(crate) async fn send_read_only(
        &self,
        req: RequestBuilder,
    ) -> reqwest::Result<reqwest::Response> {
        crate::retry::send_read_only(req, self.auto_retry).await
    }

    #[allow(dead_code)]
    pub(crate) fn max_download_bytes(&self) -> Option<u64> {
        self.max_download_bytes
    }

    #[allow(dead_code)]
    pub(crate) fn api_key(&self) -> &str {
        &self.api_key
    }

    pub(crate) async fn handle_response<T: DeserializeOwned>(
        &self,
        resp: reqwest::Response,
    ) -> Result<T, StorageError> {
        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(self.parse_error(status, resp).await);
        }
        let body: T = resp.json().await?;
        Ok(body)
    }

    pub(crate) async fn handle_empty_response(
        &self,
        resp: reqwest::Response,
    ) -> Result<(), StorageError> {
        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(self.parse_error(status, resp).await);
        }
        Ok(())
    }

    pub(crate) async fn handle_bytes_response(
        &self,
        resp: reqwest::Response,
    ) -> Result<Vec<u8>, StorageError> {
        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(self.parse_error(status, resp).await);
        }
        read_body_limited(resp, self.max_download_bytes)
            .await
            .map_err(|e| match e {
                BodyReadError::Http(e) => StorageError::Http(e),
                BodyReadError::TooLarge { limit } => StorageError::ResponseTooLarge { limit },
                // `BodyReadError` is `#[non_exhaustive]`.
                other => {
                    StorageError::InvalidConfig(format!("unexpected body read error: {other}"))
                }
            })
    }

    pub(crate) async fn parse_error(&self, status: u16, resp: reqwest::Response) -> StorageError {
        self.parse_error_body(status, resp).await.0
    }

    /// Like [`parse_error`](Self::parse_error), also returning the decoded
    /// JSON error body (if it was one).
    pub(crate) async fn parse_error_body(
        &self,
        status: u16,
        resp: reqwest::Response,
    ) -> (StorageError, Option<StorageApiErrorResponse>) {
        let body = read_error_body(resp).await;
        match serde_json::from_slice::<StorageApiErrorResponse>(&body) {
            Ok(err_resp) => (
                StorageError::Api {
                    status,
                    message: err_resp.error_message(),
                    code: err_resp.error_code(),
                    status_code: err_resp.status_code_str(),
                },
                Some(err_resp),
            ),
            Err(_) => (StorageError::api(status, format!("HTTP {}", status)), None),
        }
    }
}

fn bucket_body(id: &str, options: &BucketOptions) -> serde_json::Value {
    let mut body = json!({
        "id": id,
        "name": id,
    });
    if let Some(public) = options.public {
        body["public"] = json!(public);
    }
    if let Some(limit) = options.file_size_limit {
        body["file_size_limit"] = json!(limit);
    }
    if let Some(types) = &options.allowed_mime_types {
        body["allowed_mime_types"] = json!(types);
    }
    if let Some(v) = options.versioning_status {
        body["versioning_status"] = json!(v.as_str());
    }
    body
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_new_ok() {
        let client = StorageClient::new("https://example.supabase.co", "test-key");
        assert!(client.is_ok());
    }

    #[test]
    fn client_base_url() {
        let client = StorageClient::new("https://example.supabase.co", "test-key").unwrap();
        assert_eq!(client.base_url().path(), "/storage/v1");
    }

    #[test]
    fn client_base_url_trailing_slash() {
        let client = StorageClient::new("https://example.supabase.co/", "test-key").unwrap();
        assert_eq!(client.base_url().path(), "/storage/v1");
    }

    #[test]
    fn url_building() {
        let client = StorageClient::new("https://example.supabase.co", "test-key").unwrap();

        let url = client.endpoint(&["bucket"]);
        assert_eq!(url.path(), "/storage/v1/bucket");
        assert!(url.query().is_none());

        let url = client.endpoint(&["bucket", "avatars"]);
        assert_eq!(url.path(), "/storage/v1/bucket/avatars");
    }

    #[test]
    fn url_building_encodes_segments() {
        let client = StorageClient::new("https://example.supabase.co", "test-key").unwrap();
        let url = client.endpoint(&["object", "b", "a b?x=1#y"]);
        assert_eq!(url.path(), "/storage/v1/object/b/a%20b%3Fx=1%23y");
        assert!(url.query().is_none());
        assert!(url.fragment().is_none());
    }

    #[test]
    fn public_url_construction() {
        let client = StorageClient::new("https://example.supabase.co", "test-key").unwrap();
        let api = client.from("avatars");
        let url = api.get_public_url("folder/photo.png");
        assert_eq!(
            url,
            "https://example.supabase.co/storage/v1/object/public/avatars/folder/photo.png"
        );
    }

    #[test]
    fn public_url_nested_path() {
        let client = StorageClient::new("https://example.supabase.co", "test-key").unwrap();
        let api = client.from("docs");
        let url = api.get_public_url("a/b/c/file.pdf");
        assert_eq!(
            url,
            "https://example.supabase.co/storage/v1/object/public/docs/a/b/c/file.pdf"
        );
    }

    #[test]
    fn public_url_with_transform_all_options() {
        use crate::types::{ImageFormat, ResizeMode, TransformOptions};

        let client = StorageClient::new("https://example.supabase.co", "test-key").unwrap();
        let api = client.from("photos");
        let transform = TransformOptions::new()
            .width(200)
            .height(150)
            .resize(ResizeMode::Cover)
            .quality(80)
            .format(ImageFormat::Origin);
        let url = api.get_public_url_with_transform("photo.jpg", &transform);
        assert_eq!(
            url,
            "https://example.supabase.co/storage/v1/render/image/public/photos/photo.jpg?width=200&height=150&resize=cover&quality=80&format=origin"
        );
    }

    #[test]
    fn public_url_with_transform_partial() {
        use crate::types::TransformOptions;

        let client = StorageClient::new("https://example.supabase.co", "test-key").unwrap();
        let api = client.from("photos");
        let transform = TransformOptions::new().width(300);
        let url = api.get_public_url_with_transform("img.png", &transform);
        assert_eq!(
            url,
            "https://example.supabase.co/storage/v1/render/image/public/photos/img.png?width=300"
        );
    }

    #[test]
    fn public_url_with_empty_transform() {
        use crate::types::TransformOptions;

        let client = StorageClient::new("https://example.supabase.co", "test-key").unwrap();
        let api = client.from("photos");
        let transform = TransformOptions::default();
        let url = api.get_public_url_with_transform("img.png", &transform);
        assert_eq!(
            url,
            "https://example.supabase.co/storage/v1/render/image/public/photos/img.png"
        );
    }

    // ─── Phase 10: Download URL Tests ────────────────────────

    #[test]
    fn public_url_with_download_filename() {
        let client = StorageClient::new("https://example.supabase.co", "test-key").unwrap();
        let api = client.from("docs");
        let url = api.get_public_url_with_download("report.pdf", Some("my-report.pdf"));
        assert_eq!(
            url,
            "https://example.supabase.co/storage/v1/object/public/docs/report.pdf?download=my-report.pdf"
        );
    }

    #[test]
    fn public_url_with_download_default() {
        let client = StorageClient::new("https://example.supabase.co", "test-key").unwrap();
        let api = client.from("docs");
        let url = api.get_public_url_with_download("report.pdf", Some(""));
        assert_eq!(
            url,
            "https://example.supabase.co/storage/v1/object/public/docs/report.pdf?download="
        );
    }

    #[test]
    fn public_url_with_download_none() {
        let client = StorageClient::new("https://example.supabase.co", "test-key").unwrap();
        let api = client.from("docs");
        let url = api.get_public_url_with_download("report.pdf", None);
        assert_eq!(
            url,
            "https://example.supabase.co/storage/v1/object/public/docs/report.pdf"
        );
    }

    // ─── Wiremock Tests ──────────────────────────────────────

    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// Helper: create a StorageClient pointing at the given mock server.
    fn mock_client(server: &MockServer) -> StorageClient {
        StorageClient::new(&server.uri(), "test-anon-key").unwrap()
    }

    const INFO_PATH: &str = "/storage/v1/object/info/authenticated/avatars";

    async fn exists_with(response: ResponseTemplate) -> Result<bool, StorageError> {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("{}/photo.png", INFO_PATH)))
            .respond_with(response)
            .expect(1)
            .mount(&server)
            .await;
        mock_client(&server)
            .with_auto_retry(false)
            .from("avatars")
            .exists("photo.png")
            .await
    }

    #[tokio::test]
    async fn wiremock_exists_true_on_info_success() {
        let ok = ResponseTemplate::new(200)
            .set_body_json(json!({"id": "1", "name": "photo.png", "bucket_id": "avatars"}));
        assert!(exists_with(ok).await.unwrap());
    }

    #[tokio::test]
    async fn wiremock_exists_false_on_no_such_key() {
        let body = json!({"statusCode": "404", "code": "NoSuchKey", "error": "NoSuchKey", "message": "Object not found"});
        assert!(!exists_with(ResponseTemplate::new(404).set_body_json(body))
            .await
            .unwrap());
        // Some deployments answer 400 with the NoSuchKey code.
        let body = json!({"statusCode": "404", "code": "NoSuchKey", "message": "Object not found"});
        assert!(!exists_with(ResponseTemplate::new(400).set_body_json(body))
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn wiremock_exists_false_on_404_without_code() {
        assert!(!exists_with(ResponseTemplate::new(404)).await.unwrap());
        let old = json!({"statusCode": "404", "error": "not_found", "message": "Object not found"});
        assert!(!exists_with(ResponseTemplate::new(404).set_body_json(old))
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn wiremock_exists_surfaces_other_errors() {
        let bucket = json!({"statusCode": "404", "code": "NoSuchBucket", "error": "NoSuchBucket", "message": "Bucket not found"});
        let err = exists_with(ResponseTemplate::new(404).set_body_json(bucket))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Some("NoSuchBucket"));

        let jwt = json!({"statusCode": "403", "code": "InvalidJWT", "error": "InvalidJWT", "message": "invalid signature"});
        let err = exists_with(ResponseTemplate::new(400).set_body_json(jwt))
            .await
            .unwrap_err();
        assert_eq!(err.status(), Some(400));
        assert_eq!(err.code(), Some("InvalidJWT"));

        let err = exists_with(ResponseTemplate::new(400)).await.unwrap_err();
        assert_eq!(err.status(), Some(400));
        match exists_with(ResponseTemplate::new(500)).await.unwrap_err() {
            StorageError::Api { status, .. } => assert_eq!(status, 500),
            other => panic!("Expected Api error, got: {:?}", other),
        }
    }

    #[tokio::test]
    async fn wiremock_bucket_type_and_versioning() {
        use wiremock::matchers::body_json;
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/storage/v1/bucket"))
            .and(body_json(json!({
                "id": "lake", "name": "lake", "public": false,
                "type": "ANALYTICS", "versioning_status": "ENABLED"
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"name": "lake"})))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/storage/v1/bucket/lake"))
            .and(body_json(json!({
                "id": "lake", "name": "lake", "versioning_status": "SUSPENDED"
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"message": "ok"})))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/storage/v1/bucket/lake"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "lake", "name": "lake", "public": false,
                "type": "STANDARD", "versioning_status": "ENABLED"
            })))
            .expect(1)
            .mount(&server)
            .await;
        let st = mock_client(&server);
        st.create_bucket(
            "lake",
            BucketOptions::new()
                .public(false)
                .bucket_type(BUCKET_TYPE_ANALYTICS)
                .versioning_status(VersioningStatus::Enabled),
        )
        .await
        .unwrap();
        // `type` is never sent on update.
        st.update_bucket(
            "lake",
            BucketOptions::new()
                .bucket_type(BUCKET_TYPE_STANDARD)
                .versioning_status(VersioningStatus::Suspended),
        )
        .await
        .unwrap();
        let b = st.get_bucket("lake").await.unwrap();
        assert_eq!(b.versioning_status.as_deref(), Some("ENABLED"));
    }

    #[tokio::test]
    async fn wiremock_purge_bucket_cache() {
        use wiremock::matchers::query_param;
        let server = MockServer::start().await;
        Mock::given(method("DELETE"))
            .and(path("/storage/v1/cdn/avatars"))
            .and(query_param("transformations", "true"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"message": "ok"})))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/storage/v1/cdn/plain"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"message": "ok"})))
            .expect(1)
            .mount(&server)
            .await;
        let st = mock_client(&server);
        st.purge_bucket_cache("avatars", &PurgeCacheOptions::new().transformations(true))
            .await
            .unwrap();
        st.purge_bucket_cache("plain", &PurgeCacheOptions::new())
            .await
            .unwrap();
        assert!(st
            .purge_bucket_cache("..", &PurgeCacheOptions::new())
            .await
            .is_err());
    }

    #[tokio::test]
    async fn wiremock_purge_project_cache() {
        use wiremock::matchers::query_param;
        let server = MockServer::start().await;
        Mock::given(method("DELETE"))
            .and(path("/storage/v1/cdn"))
            .and(query_param("transformations", "true"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"message": "ok"})))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/storage/v1/cdn"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"message": "ok"})))
            .expect(1)
            .mount(&server)
            .await;
        let st = mock_client(&server);
        st.purge_project_cache(&PurgeCacheOptions::new().transformations(true))
            .await
            .unwrap();
        st.purge_project_cache(&PurgeCacheOptions::new())
            .await
            .unwrap();
        let reqs = server.received_requests().await.unwrap();
        assert_eq!(reqs.len(), 2);
        assert_eq!(reqs[0].url.query(), Some("transformations=true"));
        assert_eq!(reqs[1].url.query(), None);
    }

    #[tokio::test]
    async fn wiremock_auto_retry_retries_read_only_and_sets_retry_count() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use wiremock::{Request, Respond};

        struct FailThenSucceed {
            failures: usize,
            status: u16,
            retry_after: Option<&'static str>,
            seen: Arc<AtomicUsize>,
        }
        impl Respond for FailThenSucceed {
            fn respond(&self, _req: &Request) -> ResponseTemplate {
                let n = self.seen.fetch_add(1, Ordering::SeqCst);
                if n < self.failures {
                    let mut tpl = ResponseTemplate::new(self.status)
                        .set_body_json(json!({"message": "transient"}));
                    if let Some(ra) = self.retry_after {
                        tpl = tpl.insert_header("retry-after", ra);
                    }
                    tpl
                } else {
                    ResponseTemplate::new(200).set_body_json(json!([]))
                }
            }
        }

        let server = MockServer::start().await;
        let seen = Arc::new(AtomicUsize::new(0));
        Mock::given(method("GET"))
            .and(path("/storage/v1/bucket"))
            .respond_with(FailThenSucceed {
                failures: 2,
                status: 503,
                retry_after: None,
                seen: Arc::clone(&seen),
            })
            .mount(&server)
            .await;

        let st = mock_client(&server);
        assert!(st.auto_retry());
        let buckets = st.list_buckets().await.unwrap();
        assert!(buckets.is_empty());
        assert_eq!(seen.load(Ordering::SeqCst), 3);

        let reqs = server.received_requests().await.unwrap();
        assert_eq!(reqs.len(), 3);
        assert!(reqs[0].headers.get("x-retry-count").is_none());
        assert_eq!(reqs[1].headers.get("x-retry-count").unwrap(), "1");
        assert_eq!(reqs[2].headers.get("x-retry-count").unwrap(), "2");
        assert_eq!(reqs[2].headers.get_all("x-retry-count").iter().count(), 1);
    }

    #[tokio::test]
    async fn wiremock_auto_retry_429_rules_and_disable_toggle() {
        let server = MockServer::start().await;
        // 429 without Retry-After must NOT retry.
        Mock::given(method("GET"))
            .and(path("/storage/v1/bucket/no-ra"))
            .respond_with(ResponseTemplate::new(429).set_body_json(json!({"message": "slow down"})))
            .expect(1)
            .mount(&server)
            .await;
        // 429 with Retry-After > 20s must NOT retry.
        Mock::given(method("GET"))
            .and(path("/storage/v1/bucket/long-ra"))
            .respond_with(
                ResponseTemplate::new(429)
                    .insert_header("retry-after", "25")
                    .set_body_json(json!({"message": "slow down"})),
            )
            .expect(1)
            .mount(&server)
            .await;
        // 503 with auto_retry(false) must NOT retry.
        Mock::given(method("GET"))
            .and(path("/storage/v1/bucket/disabled"))
            .respond_with(ResponseTemplate::new(503))
            .expect(1)
            .mount(&server)
            .await;
        // Mutations (POST upload, DELETE bucket) must NEVER retry even on 503.
        Mock::given(method("DELETE"))
            .and(path("/storage/v1/bucket/no-retry-del"))
            .respond_with(ResponseTemplate::new(503))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/storage/v1/object/b/no-retry-up.txt"))
            .respond_with(ResponseTemplate::new(503))
            .expect(1)
            .mount(&server)
            .await;

        let st = mock_client(&server);
        assert_eq!(
            st.get_bucket("no-ra").await.unwrap_err().status(),
            Some(429)
        );
        assert_eq!(
            st.get_bucket("long-ra").await.unwrap_err().status(),
            Some(429)
        );
        assert_eq!(
            st.delete_bucket("no-retry-del").await.unwrap_err().status(),
            Some(503)
        );
        assert_eq!(
            st.from("b")
                .upload("no-retry-up.txt", b"hi".to_vec(), FileOptions::new())
                .await
                .unwrap_err()
                .status(),
            Some(503)
        );

        let st_off = mock_client(&server).with_auto_retry(false);
        assert!(!st_off.auto_retry());
        assert_eq!(
            st_off.get_bucket("disabled").await.unwrap_err().status(),
            Some(503)
        );
    }

    #[tokio::test]
    async fn wiremock_auto_retry_retries_list_and_list_v2_posts() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use wiremock::{Request, Respond};

        struct FailOnce {
            body: serde_json::Value,
            seen: Arc<AtomicUsize>,
        }
        impl Respond for FailOnce {
            fn respond(&self, _req: &Request) -> ResponseTemplate {
                if self.seen.fetch_add(1, Ordering::SeqCst) == 0 {
                    ResponseTemplate::new(502)
                } else {
                    ResponseTemplate::new(200).set_body_json(&self.body)
                }
            }
        }

        let server = MockServer::start().await;
        let seen1 = Arc::new(AtomicUsize::new(0));
        let seen2 = Arc::new(AtomicUsize::new(0));
        Mock::given(method("POST"))
            .and(path("/storage/v1/object/list/b"))
            .respond_with(FailOnce {
                body: json!([]),
                seen: Arc::clone(&seen1),
            })
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/storage/v1/object/list-v2/b"))
            .respond_with(FailOnce {
                body: json!({"hasNext": false, "folders": [], "objects": []}),
                seen: Arc::clone(&seen2),
            })
            .mount(&server)
            .await;

        let api = mock_client(&server).from("b");
        assert!(api.list(None, None).await.unwrap().is_empty());
        assert!(!api.list_v2(None).await.unwrap().has_next);
        assert_eq!(seen1.load(Ordering::SeqCst), 2);
        assert_eq!(seen2.load(Ordering::SeqCst), 2);
    }

    const LIFECYCLE_PATH: &str = "/storage/v1/bucket/my%20bucket/lifecycle";

    #[tokio::test]
    async fn wiremock_get_bucket_lifecycle() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(LIFECYCLE_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"rules": [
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
            ]})))
            .expect(1)
            .mount(&server)
            .await;
        let config = mock_client(&server)
            .get_bucket_lifecycle("my bucket")
            .await
            .unwrap();
        assert_eq!(config.rules.len(), 2);
        let full = &config.rules[0];
        assert_eq!(full.id.as_deref(), Some("expire-history"));
        assert_eq!(full.status, LifecycleRuleStatus::Enabled);
        assert!(full.filter.is_empty());
        assert_eq!(
            full.noncurrent_version_expiration,
            Some(NoncurrentVersionExpiration::new(30).newer_noncurrent_versions(2))
        );
        let minimal = &config.rules[1];
        assert_eq!(minimal.id, None);
        assert_eq!(minimal.status, LifecycleRuleStatus::Disabled);
        let exp = minimal.noncurrent_version_expiration.unwrap();
        assert_eq!(exp.noncurrent_days, 7);
        assert_eq!(exp.newer_noncurrent_versions, None);
    }

    #[tokio::test]
    async fn wiremock_get_bucket_lifecycle_no_policy() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/storage/v1/bucket/avatars/lifecycle"))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({
                "statusCode": "404",
                "code": "NoSuchLifecycleConfiguration",
                "error": "NoSuchLifecycleConfiguration",
                "message": "The lifecycle configuration does not exist"
            })))
            .expect(1)
            .mount(&server)
            .await;
        let err = mock_client(&server)
            .get_bucket_lifecycle("avatars")
            .await
            .unwrap_err();
        assert_eq!(err.status(), Some(404));
        assert_eq!(err.code(), Some("NoSuchLifecycleConfiguration"));
        match err {
            StorageError::Api {
                message,
                status_code,
                ..
            } => {
                assert_eq!(message, "The lifecycle configuration does not exist");
                assert_eq!(status_code.as_deref(), Some("404"));
            }
            other => panic!("Expected Api error, got: {:?}", other),
        }
    }

    #[tokio::test]
    async fn wiremock_update_bucket_lifecycle() {
        use wiremock::matchers::{body_json, header};
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path(LIFECYCLE_PATH))
            .and(header("content-type", "application/json"))
            .and(body_json(json!({"rules": [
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
            ]})))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"rules": [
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
                    "id": "generated-1",
                    "status": "Disabled",
                    "filter": {},
                    "noncurrentVersionExpiration": {"noncurrentDays": 7}
                }
            ]})))
            .expect(1)
            .mount(&server)
            .await;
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
        let stored = mock_client(&server)
            .update_bucket_lifecycle("my bucket", config)
            .await
            .unwrap();
        assert_eq!(stored.rules[1].id.as_deref(), Some("generated-1"));
    }

    #[tokio::test]
    async fn wiremock_delete_bucket_lifecycle() {
        let server = MockServer::start().await;
        Mock::given(method("DELETE"))
            .and(path(LIFECYCLE_PATH))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"message": "Successfully deleted"})),
            )
            .expect(1)
            .mount(&server)
            .await;
        let st = mock_client(&server);
        st.delete_bucket_lifecycle("my bucket").await.unwrap();
        // Bucket ids are validated before any request is made.
        assert!(matches!(
            st.delete_bucket_lifecycle("..").await,
            Err(StorageError::InvalidPath(_))
        ));
        assert!(matches!(
            st.get_bucket_lifecycle("a/b").await,
            Err(StorageError::InvalidPath(_))
        ));
    }

    #[tokio::test]
    async fn wiremock_list_buckets_error() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/storage/v1/bucket"))
            .and(header("apikey", "test-anon-key"))
            .and(header("authorization", "Bearer test-anon-key"))
            .respond_with(
                ResponseTemplate::new(403)
                    .set_body_json(serde_json::json!({"message": "Forbidden"})),
            )
            .expect(1)
            .mount(&server)
            .await;

        let client = mock_client(&server);
        let err = client.list_buckets().await.unwrap_err();
        match err {
            StorageError::Api {
                status, message, ..
            } => {
                assert_eq!(status, 403);
                assert_eq!(message, "Forbidden");
            }
            other => panic!("Expected Api error, got: {:?}", other),
        }
    }

    #[tokio::test]
    async fn wiremock_download_error() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/storage/v1/object/docs/secret.pdf"))
            .and(header("apikey", "test-anon-key"))
            .and(header("authorization", "Bearer test-anon-key"))
            .respond_with(
                ResponseTemplate::new(401)
                    .set_body_json(serde_json::json!({"message": "Unauthorized"})),
            )
            .expect(1)
            .mount(&server)
            .await;

        let client = mock_client(&server);
        let api = client.from("docs");
        let err = api.download("secret.pdf").await.unwrap_err();
        match err {
            StorageError::Api {
                status, message, ..
            } => {
                assert_eq!(status, 401);
                assert_eq!(message, "Unauthorized");
            }
            other => panic!("Expected Api error, got: {:?}", other),
        }
    }

    #[tokio::test]
    async fn wiremock_delete_bucket_error_non_json() {
        let server = MockServer::start().await;
        Mock::given(method("DELETE"))
            .and(path("/storage/v1/bucket/locked"))
            .and(header("apikey", "test-anon-key"))
            .respond_with(ResponseTemplate::new(409).set_body_string("conflict"))
            .expect(1)
            .mount(&server)
            .await;

        let client = mock_client(&server);
        let err = client.delete_bucket("locked").await.unwrap_err();
        match err {
            StorageError::Api {
                status, message, ..
            } => {
                assert_eq!(status, 409);
                // Falls back to "HTTP 409" when JSON parsing fails
                assert_eq!(message, "HTTP 409");
            }
            other => panic!("Expected Api error, got: {:?}", other),
        }
    }

    // ─── Regression tests (security audit) ───────────────────

    use wiremock::matchers::any;

    async fn catch_all() -> MockServer {
        let s = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .mount(&s)
            .await;
        s
    }

    #[tokio::test]
    async fn regression_object_path_traversal_is_rejected() {
        let s = catch_all().await;
        let st = StorageClient::new(&s.uri(), "SERVICE_ROLE_KEY").unwrap();
        let err = st
            .from("avatars")
            .download("../../../../rest/v1/secrets?select=*")
            .await
            .unwrap_err();
        assert!(matches!(err, StorageError::InvalidPath(_)), "{:?}", err);
        for bad in ["a/../b", "./a", "a/.", "/", ""] {
            let err = st.from("avatars").download(bad).await.unwrap_err();
            assert!(
                matches!(err, StorageError::InvalidPath(_)),
                "{bad}: {err:?}"
            );
        }
        assert!(s.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn regression_bucket_id_traversal_is_rejected() {
        let s = catch_all().await;
        let st = StorageClient::new(&s.uri(), "SERVICE_ROLE_KEY").unwrap();
        let err = st
            .delete_bucket("../../../rest/v1/profiles?id=not.is.null")
            .await
            .unwrap_err();
        assert!(matches!(err, StorageError::InvalidPath(_)), "{:?}", err);
        let err = st.from("..").download("x").await.unwrap_err();
        assert!(matches!(err, StorageError::InvalidPath(_)), "{:?}", err);
        let err = st.from("..").list(None, None).await.unwrap_err();
        assert!(matches!(err, StorageError::InvalidPath(_)), "{:?}", err);
        assert!(s.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn regression_path_with_hash_space_and_percent_is_encoded() {
        let s = catch_all().await;
        let st = StorageClient::new(&s.uri(), "k").unwrap();
        let _ = st.from("b").download("dir/a b#c%2F.png").await;
        let reqs = s.received_requests().await.unwrap();
        let r = reqs.last().unwrap();
        assert_eq!(r.url.path(), "/storage/v1/object/b/dir/a%20b%23c%252F.png");
        assert!(r.url.query().is_none());
    }

    #[test]
    fn regression_public_urls_are_encoded() {
        let st = StorageClient::new("https://x.supabase.co", "k").unwrap();
        assert_eq!(
            st.from("b").get_public_url("a b?x=1#y"),
            "https://x.supabase.co/storage/v1/object/public/b/a%20b%3Fx=1%23y"
        );
        assert_eq!(
            st.from("b")
                .get_public_url_with_download("f.pdf", Some("x&token=evil")),
            "https://x.supabase.co/storage/v1/object/public/b/f.pdf?download=x%26token%3Devil"
        );
        // Dot segments can never climb out of the bucket prefix.
        assert_eq!(
            st.from("b").get_public_url("../../../auth/v1/x"),
            "https://x.supabase.co/storage/v1/object/public/b/auth/v1/x"
        );
    }

    #[test]
    fn regression_debug_does_not_leak_keys() {
        let st = StorageClient::new("https://x.supabase.co", "SECRET-SERVICE-KEY").unwrap();
        st.set_auth("USER-JWT-SECRET");
        let ds = format!("{:?} {:?}", st, st.from("b"));
        assert!(!ds.contains("SECRET-SERVICE-KEY"), "{}", ds);
        assert!(!ds.contains("USER-JWT-SECRET"), "{}", ds);
    }

    #[tokio::test]
    async fn regression_metadata_header_is_base64() {
        let s = catch_all().await;
        let st = StorageClient::new(&s.uri(), "k").unwrap();
        let _ = st
            .from("b")
            .upload(
                "f.txt",
                b"x".to_vec(),
                FileOptions::new().metadata(serde_json::json!({"k":"v"})),
            )
            .await;
        let reqs = s.received_requests().await.unwrap();
        let r = reqs.last().unwrap();
        // base64(`{"k":"v"}`)
        assert_eq!(
            r.headers.get("x-metadata").unwrap().to_str().unwrap(),
            "eyJrIjoidiJ9"
        );
    }

    #[tokio::test]
    async fn regression_upload_to_signed_url_encodes_token() {
        let s = catch_all().await;
        let st = StorageClient::new(&s.uri(), "k").unwrap();
        st.from("b")
            .upload_to_signed_url("t&upsert=true#x", "f.txt", b"x".to_vec(), None)
            .await
            .unwrap();
        let reqs = s.received_requests().await.unwrap();
        let r = reqs.last().unwrap();
        assert_eq!(r.url.path(), "/storage/v1/object/upload/sign/b/f.txt");
        let pairs: Vec<(String, String)> = r.url.query_pairs().into_owned().collect();
        assert_eq!(pairs, vec![("token".into(), "t&upsert=true#x".into())]);
    }

    #[tokio::test]
    async fn regression_signed_url_error_does_not_leak_token() {
        // Nothing listens on port 9 (discard) on localhost.
        let st = StorageClient::new("http://127.0.0.1:9", "k").unwrap();
        let err = st
            .from("b")
            .upload_to_signed_url("SIGNED-TOKEN", "f.txt", b"x".to_vec(), None)
            .await
            .unwrap_err();
        assert!(!err.to_string().contains("SIGNED-TOKEN"), "{}", err);
        assert!(!format!("{:?}", err).contains("SIGNED-TOKEN"), "{:?}", err);
    }

    #[tokio::test]
    async fn set_auth_overrides_bearer_and_keeps_apikey() {
        let s = catch_all().await;
        let st = StorageClient::new(&s.uri(), "anon-key").unwrap();
        let _ = st.list_buckets().await;
        st.set_auth("user-jwt");
        let _ = st.from("b").download("f").await;
        st.clear_auth();
        let _ = st.list_buckets().await;
        let reqs = s.received_requests().await.unwrap();
        let auth: Vec<&str> = reqs
            .iter()
            .map(|r| r.headers.get("authorization").unwrap().to_str().unwrap())
            .collect();
        assert_eq!(
            auth,
            vec!["Bearer anon-key", "Bearer user-jwt", "Bearer anon-key"]
        );
        for r in &reqs {
            assert_eq!(r.headers.get("apikey").unwrap(), "anon-key");
        }
    }

    #[tokio::test]
    async fn session_token_is_followed() {
        let s = catch_all().await;
        let slot = supabase_client_core::AccessToken::new();
        let st = StorageClient::new(&s.uri(), "anon-key")
            .unwrap()
            .with_session_token(slot.clone());
        slot.set("session-jwt");
        let _ = st.list_buckets().await;
        st.set_auth("explicit");
        let _ = st.list_buckets().await;
        let reqs = s.received_requests().await.unwrap();
        assert_eq!(
            reqs[0].headers.get("authorization").unwrap(),
            "Bearer session-jwt"
        );
        assert_eq!(
            reqs[1].headers.get("authorization").unwrap(),
            "Bearer explicit"
        );
    }

    /// supabase-js parity: a global `Authorization` / `apikey` header on the
    /// shared transport wins over the API-key defaults and the session
    /// token; `set_auth` still overrides it.
    #[tokio::test]
    async fn global_authorization_wins_over_session_token() {
        let s = catch_all().await;
        let shared = supabase_client_core::SupabaseClient::builder(s.uri(), "anon-key")
            .header("Authorization", "Bearer third-party-jwt")
            .header("apikey", "global-key")
            .build()
            .unwrap();
        let slot = supabase_client_core::AccessToken::new();
        let st = StorageClient::with_http_client(&s.uri(), "anon-key", shared.http().clone())
            .unwrap()
            .with_session_token(slot.clone());
        let _ = st.list_buckets().await;
        slot.set("session-jwt");
        let _ = st.list_buckets().await;
        st.set_auth("explicit");
        let _ = st.list_buckets().await;
        let reqs = s.received_requests().await.unwrap();
        let all = |i: usize, name: &str| -> Vec<String> {
            reqs[i]
                .headers
                .get_all(name)
                .iter()
                .map(|v| v.to_str().unwrap().to_owned())
                .collect()
        };
        assert_eq!(reqs.len(), 3);
        for i in 0..3 {
            assert_eq!(all(i, "apikey"), ["global-key"]);
        }
        assert_eq!(all(0, "authorization"), ["Bearer third-party-jwt"]);
        assert_eq!(all(1, "authorization"), ["Bearer third-party-jwt"]);
        assert_eq!(all(2, "authorization"), ["Bearer explicit"]);
    }

    #[tokio::test]
    async fn download_size_cap() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/storage/v1/object/b/big"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![0u8; 4096]))
            .mount(&server)
            .await;
        let st = StorageClient::new(&server.uri(), "k")
            .unwrap()
            .with_max_download_size(Some(1024));
        let err = st.from("b").download("big").await.unwrap_err();
        assert!(
            matches!(err, StorageError::ResponseTooLarge { limit: 1024 }),
            "{:?}",
            err
        );
        let st = st.with_max_download_size(Some(4096));
        assert_eq!(st.from("b").download("big").await.unwrap().len(), 4096);
    }

    #[tokio::test]
    async fn error_with_numeric_status_code_is_parsed() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/storage/v1/bucket/missing"))
            .respond_with(ResponseTemplate::new(404).set_body_json(
                serde_json::json!({"statusCode": 404, "error": "not_found", "message": "Bucket not found"}),
            ))
            .expect(1)
            .mount(&server)
            .await;
        let st = StorageClient::new(&server.uri(), "k").unwrap();
        match st.get_bucket("missing").await.unwrap_err() {
            StorageError::Api {
                status,
                message,
                code,
                status_code,
            } => {
                assert_eq!(status, 404);
                assert_eq!(message, "Bucket not found");
                assert_eq!(code.as_deref(), Some("not_found"));
                assert_eq!(status_code.as_deref(), Some("404"));
            }
            other => panic!("{:?}", other),
        }
    }

    // ─── Error body mapping ──────────────────────────────────

    /// `(status, content type, body, message, code, status_code)`.
    type ErrorCase = (
        u16,
        &'static str,
        &'static str,
        &'static str,
        Option<&'static str>,
        Option<&'static str>,
    );

    const ERROR_CASES: &[ErrorCase] = &[
        // String `statusCode`; `error` doubles as the code.
        (
            400,
            "application/json",
            r#"{"statusCode":"409","error":"Duplicate","message":"The resource already exists"}"#,
            "The resource already exists",
            Some("Duplicate"),
            Some("409"),
        ),
        // Numeric `statusCode`; `code` wins over `error`, `message` over `error`.
        (
            404,
            "application/json",
            r#"{"statusCode":404,"code":"NoSuchBucket","error":"Bucket not found","message":"The bucket does not exist"}"#,
            "The bucket does not exist",
            Some("NoSuchBucket"),
            Some("404"),
        ),
        // Only `error`: it is the message and the code.
        (
            400,
            "application/json",
            r#"{"error":"InvalidJWT"}"#,
            "InvalidJWT",
            Some("InvalidJWT"),
            None,
        ),
        // Only `code`.
        (
            403,
            "application/json",
            r#"{"code":"AccessDenied"}"#,
            "Unknown error",
            Some("AccessDenied"),
            None,
        ),
        // Only `message`.
        (
            500,
            "application/json",
            r#"{"message":"boom"}"#,
            "boom",
            None,
            None,
        ),
        // `statusCode: null` is no status code.
        (
            400,
            "application/json",
            r#"{"statusCode":null,"message":"m"}"#,
            "m",
            None,
            None,
        ),
        // An empty JSON object.
        (400, "application/json", "{}", "Unknown error", None, None),
        // Empty body.
        (500, "application/json", "", "HTTP 500", None, None),
        // HTML from a proxy.
        (
            502,
            "text/html",
            "<html><body><h1>502 Bad Gateway</h1></body></html>",
            "HTTP 502",
            None,
            None,
        ),
        // JSON that is not an object.
        (503, "application/json", "[1,2]", "HTTP 503", None, None),
        // A JSON error body is parsed whatever the content type says.
        (
            400,
            "text/plain",
            r#"{"statusCode":"400","error":"InvalidKey","message":"Invalid key"}"#,
            "Invalid key",
            Some("InvalidKey"),
            Some("400"),
        ),
    ];

    fn assert_api_error(err: StorageError, case: &ErrorCase, what: &str) {
        let (want_status, _, body, want_message, want_code, want_status_code) = *case;
        match err {
            StorageError::Api {
                status,
                message,
                code,
                status_code,
            } => {
                assert_eq!(status, want_status, "{what} {body}");
                assert_eq!(message, want_message, "{what} {body}");
                assert_eq!(code.as_deref(), want_code, "{what} {body}");
                assert_eq!(status_code.as_deref(), want_status_code, "{what} {body}");
            }
            other => panic!("{what} {body}: expected Api error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn error_bodies_map_to_api_errors() {
        let server = MockServer::start().await;
        for (i, case) in ERROR_CASES.iter().enumerate() {
            let (status, content_type, body, ..) = *case;
            let template =
                ResponseTemplate::new(status).set_body_raw(body.as_bytes().to_vec(), content_type);
            // JSON (`handle_response`), empty (`handle_empty_response`) and
            // bytes (`handle_bytes_response`) responses share the mapping.
            Mock::given(method("GET"))
                .and(path(format!("/storage/v1/bucket/case{i}")))
                .respond_with(template.clone())
                .expect(1)
                .mount(&server)
                .await;
            Mock::given(method("DELETE"))
                .and(path(format!("/storage/v1/bucket/case{i}")))
                .respond_with(template.clone())
                .expect(1)
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path(format!("/storage/v1/object/b/case{i}")))
                .respond_with(template)
                .expect(1)
                .mount(&server)
                .await;
        }
        let st = mock_client(&server).with_auto_retry(false);
        for (i, case) in ERROR_CASES.iter().enumerate() {
            let id = format!("case{i}");
            assert_api_error(st.get_bucket(&id).await.unwrap_err(), case, "get_bucket");
            assert_api_error(
                st.delete_bucket(&id).await.unwrap_err(),
                case,
                "delete_bucket",
            );
            assert_api_error(
                st.from("b").download(&id).await.unwrap_err(),
                case,
                "download",
            );
        }
    }

    // ─── Regression: tab/newline dot segments ────────────────

    /// `Url` deletes tabs and newlines after `push` has checked for dot
    /// segments, so `".\t."` used to become `..` and climb out of the bucket
    /// (`/object/b/.\t./x` requested `/object/x`).
    #[tokio::test]
    async fn regression_tab_and_newline_cannot_form_dot_segments() {
        let s = catch_all().await;
        let st = StorageClient::new(&s.uri(), "SERVICE_ROLE_KEY").unwrap();
        for bad in [
            ".\t./.\t./.\t./.\t./rest/v1/secrets",
            ".\n./x",
            "a/.\r./b",
            "a\tb",
        ] {
            let err = st.from("avatars").download(bad).await.unwrap_err();
            assert!(
                matches!(err, StorageError::InvalidPath(_)),
                "{bad:?}: {err:?}"
            );
        }
        for bad in [".\t.", ".\n.", "a\tb"] {
            let err = st.from(bad).download("x").await.unwrap_err();
            assert!(
                matches!(err, StorageError::InvalidPath(_)),
                "{bad:?}: {err:?}"
            );
            let err = st.delete_bucket(bad).await.unwrap_err();
            assert!(
                matches!(err, StorageError::InvalidPath(_)),
                "{bad:?}: {err:?}"
            );
        }
        assert!(s.received_requests().await.unwrap().is_empty());

        // The infallible public-URL builder drops such segments instead.
        let st = StorageClient::new("https://x.supabase.co", "k").unwrap();
        assert_eq!(
            st.from(".\t.").get_public_url(".\t./.\n./x"),
            "https://x.supabase.co/storage/v1/object/public/x"
        );
        assert_eq!(
            st.from("b").get_public_url("a\tb"),
            "https://x.supabase.co/storage/v1/object/public/b/ab"
        );
        // And `endpoint` itself never resolves them.
        assert_eq!(
            st.endpoint(&["iceberg", "v1", ".\t.", ".\r\n."]).path(),
            "/storage/v1/iceberg/v1"
        );
    }
}

/// `Content-Type` is sent only with a body: JSON bodies carry
/// `application/json`, uploads their file type, TUS chunks
/// `application/offset+octet-stream`, and body-less requests none at all
/// (storage-api answers a body-less `application/json` request with 400, which
/// broke every TUS create in 0.4.0).
#[cfg(all(test, not(target_arch = "wasm32")))]
mod content_type_tests {
    use super::*;
    use wiremock::matchers::{any, method, path};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};

    /// A server answering every request with `200 {}`.
    async fn catch_all() -> MockServer {
        let server = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(&server)
            .await;
        server
    }

    /// The `Content-Type` values of the one request matching `method` and `path`.
    fn content_types(reqs: &[Request], method: &str, path: &str) -> Vec<String> {
        let matching: Vec<_> = reqs
            .iter()
            .filter(|r| r.method.as_str() == method && r.url.path() == path)
            .collect();
        assert_eq!(
            matching.len(),
            1,
            "expected one {method} {path}, got {matching:?}"
        );
        matching[0]
            .headers
            .get_all("content-type")
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect()
    }

    #[test]
    fn client_has_no_default_content_type() {
        let st = StorageClient::new("https://example.supabase.co", "k").unwrap();
        assert!(st.http.default_headers().get("content-type").is_none());
        assert!(st.http.default_headers().get("apikey").is_some());
    }

    #[tokio::test]
    async fn bodyless_requests_send_no_content_type() {
        let server = catch_all().await;
        let st = StorageClient::new(&server.uri(), "k").unwrap();
        let _ = st.list_buckets().await;
        let _ = st.get_bucket("b").await;
        let _ = st.get_bucket_lifecycle("b").await;
        let api = st.from("b");
        let _ = api.download("dir/f.txt").await;
        let _ = api.info("dir/f.txt").await;
        let _ = api.exists("dir/f.txt").await;
        let catalog = st.analytics().from("ab");
        let _ = catalog.list_namespaces(Default::default()).await;
        let _ = catalog.drop_namespace(&["ns"]).await;

        let reqs = server.received_requests().await.unwrap();
        assert_eq!(reqs.len(), 8, "{reqs:?}");
        for r in &reqs {
            assert!(r.body.is_empty(), "{} {} has a body", r.method, r.url);
            assert!(
                r.headers.get("content-type").is_none(),
                "{} {} sent content-type {:?}",
                r.method,
                r.url,
                r.headers.get("content-type")
            );
        }
    }

    #[tokio::test]
    async fn json_requests_send_exactly_application_json() {
        let server = catch_all().await;
        let st = StorageClient::new(&server.uri(), "k").unwrap();
        let _ = st.create_bucket("b", BucketOptions::default()).await;
        let _ = st.empty_bucket("b").await;
        let _ = st.delete_bucket("b").await;
        let _ = st
            .update_bucket_lifecycle("b", BucketLifecycleConfiguration::default())
            .await;
        let api = st.from("b");
        let _ = api.list(None, None).await;
        let _ = api.move_file("a.txt", "c.txt").await;
        let _ = api.copy("a.txt", "d.txt").await;
        let _ = api.remove(vec!["a.txt"]).await;
        let _ = api.create_signed_url("a.txt", 60).await;
        let _ = api.create_signed_urls(vec!["a.txt"], 60).await;
        let _ = st.vectors().list_buckets(Default::default()).await;

        let reqs = server.received_requests().await.unwrap();
        let json = vec!["application/json".to_string()];
        for (m, p) in [
            ("POST", "/storage/v1/bucket"),
            ("POST", "/storage/v1/bucket/b/empty"),
            ("DELETE", "/storage/v1/bucket/b"),
            ("PUT", "/storage/v1/bucket/b/lifecycle"),
            ("POST", "/storage/v1/object/list/b"),
            ("POST", "/storage/v1/object/move"),
            ("POST", "/storage/v1/object/copy"),
            ("DELETE", "/storage/v1/object/b"),
            ("POST", "/storage/v1/object/sign/b/a.txt"),
            ("POST", "/storage/v1/object/sign/b"),
        ] {
            assert_eq!(content_types(&reqs, m, p), json, "{m} {p}");
        }
        let vector: Vec<_> = reqs
            .iter()
            .filter(|r| r.url.path().starts_with("/storage/v1/vector/"))
            .collect();
        assert_eq!(vector.len(), 1, "{reqs:?}");
        assert_eq!(vector[0].headers.get_all("content-type").iter().count(), 1);
        assert_eq!(
            vector[0].headers.get("content-type").unwrap(),
            "application/json"
        );
        for r in &reqs {
            assert!(
                !r.body.is_empty(),
                "{} {} has no JSON body",
                r.method,
                r.url
            );
        }
    }

    #[tokio::test]
    async fn uploads_keep_their_file_content_type() {
        let server = catch_all().await;
        let st = StorageClient::new(&server.uri(), "k").unwrap();
        let api = st.from("b");
        let _ = api
            .upload(
                "pic.png",
                b"png".to_vec(),
                FileOptions::new().content_type("image/png"),
            )
            .await;
        let _ = api
            .update(
                "doc.txt",
                b"txt".to_vec(),
                Some(FileOptions::new().content_type("text/plain")),
            )
            .await;

        let reqs = server.received_requests().await.unwrap();
        assert_eq!(
            content_types(&reqs, "POST", "/storage/v1/object/b/pic.png"),
            vec!["image/png"]
        );
        assert_eq!(
            content_types(&reqs, "PUT", "/storage/v1/object/b/doc.txt"),
            vec!["text/plain"]
        );
    }

    #[tokio::test]
    async fn tus_create_and_head_send_no_content_type_and_patch_is_octet_stream() {
        const UPLOAD: &str = "/storage/v1/upload/resumable/up-1";
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/storage/v1/upload/resumable"))
            .respond_with(ResponseTemplate::new(201).insert_header("location", UPLOAD))
            .mount(&server)
            .await;
        Mock::given(method("HEAD"))
            .and(path(UPLOAD))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("upload-offset", "0")
                    .insert_header("upload-length", "4"),
            )
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .and(path(UPLOAD))
            .respond_with(ResponseTemplate::new(204).insert_header("upload-offset", "4"))
            .mount(&server)
            .await;
        let st = StorageClient::new(&server.uri(), "k").unwrap();

        st.from("b")
            .resumable_upload("v.mp4", b"abcd".to_vec())
            .content_type("video/mp4")
            .send()
            .await
            .unwrap();
        let reqs = server.received_requests().await.unwrap();
        let create = content_types(&reqs, "POST", "/storage/v1/upload/resumable");
        assert!(create.is_empty(), "TUS create sent content-type {create:?}");
        assert_eq!(
            content_types(&reqs, "PATCH", UPLOAD),
            vec!["application/offset+octet-stream"]
        );

        server.reset().await;
        Mock::given(method("HEAD"))
            .and(path(UPLOAD))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("upload-offset", "0")
                    .insert_header("upload-length", "4"),
            )
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .and(path(UPLOAD))
            .respond_with(ResponseTemplate::new(204).insert_header("upload-offset", "4"))
            .mount(&server)
            .await;
        st.from("b")
            .resumable_upload("v.mp4", b"abcd".to_vec())
            .resume_from(&format!("{}{UPLOAD}", server.uri()))
            .send()
            .await
            .unwrap();
        let reqs = server.received_requests().await.unwrap();
        let head = content_types(&reqs, "HEAD", UPLOAD);
        assert!(head.is_empty(), "TUS HEAD sent content-type {head:?}");
        assert_eq!(
            content_types(&reqs, "PATCH", UPLOAD),
            vec!["application/offset+octet-stream"]
        );
    }

    /// A user's global `Content-Type` is theirs to set: our defaults no longer
    /// override it, and a JSON body still sends its own.
    #[tokio::test]
    async fn global_content_type_is_not_overridden_by_storage_defaults() {
        let server = catch_all().await;
        let mut globals = HeaderMap::new();
        globals.insert("content-type", "text/x-user".parse().unwrap());
        let shared =
            HttpClient::with_options(reqwest::Client::new(), globals, None, Default::default());
        let st = StorageClient::with_http_client(&server.uri(), "k", shared).unwrap();
        let _ = st.list_buckets().await;
        let _ = st.create_bucket("b", BucketOptions::default()).await;
        let reqs = server.received_requests().await.unwrap();
        assert_eq!(
            content_types(&reqs, "GET", "/storage/v1/bucket"),
            vec!["text/x-user"]
        );
        assert_eq!(
            content_types(&reqs, "POST", "/storage/v1/bucket"),
            vec!["application/json"]
        );
    }
}
