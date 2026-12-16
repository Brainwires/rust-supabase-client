//! Analytics (Apache Iceberg) buckets (storage-js `storage.analytics`).
//!
//! * Bucket CRUD at `/storage/v1/iceberg/bucket`.
//! * The Iceberg REST catalog of one bucket via
//!   [`StorageAnalyticsClient::from`] (storage-js `analytics.from(bucket)`):
//!   namespaces and tables at `/storage/v1/iceberg/v1/<bucket>/...`.
//!
//! storage-js delegates the catalog to the `iceberg-js` library; this module
//! calls the same Iceberg REST catalog endpoints directly. The bucket name is
//! used as the catalog prefix (what the Supabase server's `GET /v1/config`
//! returns), so no config round trip is made. Multi-level namespaces are
//! joined with the `0x1F` unit separator, as the Iceberg REST spec requires.
//! Table schemas, partition specs and table metadata are kept as
//! [`serde_json::Value`].
//!
//! The Supabase server only accepts catalog requests made with a
//! `service_role` key or JWT.

use std::collections::HashMap;
use std::fmt;

use reqwest::Method;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use supabase_client_core::http::read_error_body;
use url::Url;

use crate::client::StorageClient;
use crate::error::{StorageApiErrorResponse, StorageError};
use crate::path::{bucket_segment, STRIPPED_BY_URL};
use crate::types::SortOrder;

/// An analytics bucket.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AnalyticBucket {
    /// Bucket name.
    pub name: String,
    /// Always `"ANALYTICS"`.
    #[serde(default, rename = "type", skip_serializing_if = "Option::is_none")]
    pub bucket_type: Option<String>,
    /// Table format, e.g. `"iceberg"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    /// Creation timestamp (ISO 8601), when returned by the server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    /// Last-update timestamp (ISO 8601), when returned by the server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

/// Options for [`StorageAnalyticsClient::list_buckets`].
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct ListAnalyticsBucketsOptions {
    /// Maximum number of buckets to return.
    pub limit: Option<u32>,
    /// Number of buckets to skip.
    pub offset: Option<u32>,
    /// `"name"`, `"created_at"` or `"updated_at"`.
    pub sort_column: Option<String>,
    /// Sort direction.
    pub sort_order: Option<SortOrder>,
    /// Only return buckets whose name matches this search text.
    pub search: Option<String>,
}

impl ListAnalyticsBucketsOptions {
    /// Create empty options (server defaults for everything).
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the maximum number of buckets to return.
    pub fn limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }

    /// Set the number of buckets to skip.
    pub fn offset(mut self, offset: u32) -> Self {
        self.offset = Some(offset);
        self
    }

    /// Sort by `column` (`"name"`, `"created_at"` or `"updated_at"`) in the given order.
    pub fn sort_by(mut self, column: &str, order: SortOrder) -> Self {
        self.sort_column = Some(column.to_string());
        self.sort_order = Some(order);
        self
    }

    /// Filter buckets by name search text.
    pub fn search(mut self, search: &str) -> Self {
        self.search = Some(search.to_string());
        self
    }
}

/// Analytics bucket operations. Created with [`StorageClient::analytics`].
///
/// Mirrors storage-js `supabase.storage.analytics`: bucket methods, and
/// [`from`](Self::from) for a bucket's Iceberg catalog.
#[derive(Debug, Clone)]
pub struct StorageAnalyticsClient {
    client: StorageClient,
}

impl StorageClient {
    /// Analytics (Iceberg) bucket operations (`/storage/v1/iceberg`).
    ///
    /// Mirrors `supabase.storage.analytics`.
    pub fn analytics(&self) -> StorageAnalyticsClient {
        StorageAnalyticsClient {
            client: self.clone(),
        }
    }
}

impl StorageAnalyticsClient {
    /// Create an analytics bucket.
    pub async fn create_bucket(&self, name: &str) -> Result<AnalyticBucket, StorageError> {
        bucket_segment(name)?;
        let url = self.client.endpoint(&["iceberg", "bucket"]);
        let resp = self
            .client
            .request(Method::POST, url)
            .await?
            .json(&json!({ "name": name }))
            .send()
            .await?;
        self.client.handle_response(resp).await
    }

    /// List analytics buckets.
    pub async fn list_buckets(
        &self,
        options: Option<ListAnalyticsBucketsOptions>,
    ) -> Result<Vec<AnalyticBucket>, StorageError> {
        let mut url = self.client.endpoint(&["iceberg", "bucket"]);
        if let Some(o) = options {
            {
                let mut q = url.query_pairs_mut();
                if let Some(limit) = o.limit {
                    q.append_pair("limit", &limit.to_string());
                }
                if let Some(offset) = o.offset {
                    q.append_pair("offset", &offset.to_string());
                }
                if let Some(col) = &o.sort_column {
                    q.append_pair("sortColumn", col);
                }
                if let Some(order) = o.sort_order {
                    q.append_pair("sortOrder", order.as_str());
                }
                if let Some(search) = o.search.as_deref().filter(|s| !s.is_empty()) {
                    q.append_pair("search", search);
                }
            }
            if url.query() == Some("") {
                url.set_query(None);
            }
        }
        let resp = self
            .client
            .send_read_only(self.client.request(Method::GET, url).await?)
            .await?;
        self.client.handle_response(resp).await
    }

    /// The Iceberg REST catalog of analytics bucket `bucket` (namespaces and
    /// tables).
    ///
    /// Mirrors `supabase.storage.analytics.from(bucket)`. The bucket name is
    /// validated when a request is made.
    pub fn from(&self, bucket: &str) -> AnalyticsCatalog {
        AnalyticsCatalog {
            client: self.client.clone(),
            warehouse: bucket.to_string(),
        }
    }

    /// Delete an analytics bucket.
    pub async fn delete_bucket(&self, name: &str) -> Result<(), StorageError> {
        let url = self
            .client
            .endpoint(&["iceberg", "bucket", bucket_segment(name)?]);
        let resp = self
            .client
            .request(Method::DELETE, url)
            .await?
            .json(&json!({}))
            .send()
            .await?;
        self.client.handle_empty_response(resp).await
    }
}

// ─── Iceberg REST catalog ────────────────────────────────────

/// Options for [`AnalyticsCatalog::list_namespaces`].
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct ListNamespacesOptions {
    /// Only list children of this namespace (`parent`).
    pub parent: Option<Vec<String>>,
    /// Continuation token from a previous page (`pageToken`).
    pub page_token: Option<String>,
    /// Maximum number of results (`pageSize`).
    pub page_size: Option<u32>,
}

impl ListNamespacesOptions {
    /// Create empty options (list every top-level namespace, server page size).
    pub fn new() -> Self {
        Self::default()
    }

    /// List only children of this namespace, given as its levels.
    pub fn parent(mut self, parent: &[&str]) -> Self {
        self.parent = Some(parent.iter().map(|s| s.to_string()).collect());
        self
    }

    /// Continue from a `next_page_token` returned by a previous page.
    pub fn page_token(mut self, token: &str) -> Self {
        self.page_token = Some(token.to_string());
        self
    }

    /// Set the maximum number of results per page.
    pub fn page_size(mut self, size: u32) -> Self {
        self.page_size = Some(size);
        self
    }
}

/// Response of [`AnalyticsCatalog::list_namespaces`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ListNamespacesResponse {
    /// Each namespace as its list of levels, e.g. `["analytics", "events"]`.
    #[serde(default)]
    pub namespaces: Vec<Vec<String>>,
    /// Token to pass as `page_token` to fetch the next page, or `None` on the last page.
    #[serde(
        default,
        rename = "next-page-token",
        skip_serializing_if = "Option::is_none"
    )]
    pub next_page_token: Option<String>,
}

/// A namespace and its properties.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct NamespaceMetadata {
    /// The namespace as its list of levels.
    pub namespace: Vec<String>,
    /// Namespace properties (key/value strings).
    #[serde(default)]
    pub properties: HashMap<String, String>,
}

/// Response of [`AnalyticsCatalog::update_namespace_properties`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct UpdateNamespacePropertiesResponse {
    /// Property keys that were added or changed.
    #[serde(default)]
    pub updated: Vec<String>,
    /// Property keys that were removed.
    #[serde(default)]
    pub removed: Vec<String>,
    /// Keys asked to be removed that did not exist.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub missing: Option<Vec<String>>,
}

/// Options for [`AnalyticsCatalog::list_tables`].
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct ListTablesOptions {
    /// Continuation token from a previous page.
    pub page_token: Option<String>,
    /// Maximum number of results per page.
    pub page_size: Option<u32>,
}

impl ListTablesOptions {
    /// Create empty options (server page size, first page).
    pub fn new() -> Self {
        Self::default()
    }

    /// Continue from a `next_page_token` returned by a previous page.
    pub fn page_token(mut self, token: &str) -> Self {
        self.page_token = Some(token.to_string());
        self
    }

    /// Set the maximum number of results per page.
    pub fn page_size(mut self, size: u32) -> Self {
        self.page_size = Some(size);
        self
    }
}

/// A table's namespace and name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct TableIdentifier {
    /// Namespace levels containing the table.
    pub namespace: Vec<String>,
    /// Table name.
    pub name: String,
}

/// Response of [`AnalyticsCatalog::list_tables`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ListTablesResponse {
    /// Tables in the requested namespace.
    #[serde(default)]
    pub identifiers: Vec<TableIdentifier>,
    /// Token to pass as `page_token` to fetch the next page, or `None` on the last page.
    #[serde(
        default,
        rename = "next-page-token",
        skip_serializing_if = "Option::is_none"
    )]
    pub next_page_token: Option<String>,
}

/// Body of [`AnalyticsCatalog::create_table`] (Iceberg `CreateTableRequest`).
///
/// `schema`, `partition_spec` and `write_order` are Iceberg JSON objects,
/// e.g. `{"type": "struct", "schema-id": 0, "fields": [...]}`.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[non_exhaustive]
pub struct CreateTableRequest {
    /// Table name.
    pub name: String,
    /// Iceberg table schema as JSON.
    pub schema: Value,
    /// Base location for the table's data; the server chooses one when omitted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /// Iceberg partition spec as JSON (`partition-spec`).
    #[serde(rename = "partition-spec", skip_serializing_if = "Option::is_none")]
    pub partition_spec: Option<Value>,
    /// Iceberg sort order as JSON (`write-order`).
    #[serde(rename = "write-order", skip_serializing_if = "Option::is_none")]
    pub write_order: Option<Value>,
    /// When `true`, stage the table creation without committing it (`stage-create`).
    #[serde(rename = "stage-create", skip_serializing_if = "Option::is_none")]
    pub stage_create: Option<bool>,
    /// Table properties (key/value strings).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub properties: Option<HashMap<String, String>>,
}

impl CreateTableRequest {
    /// Create a request for table `name` with the given Iceberg `schema`.
    pub fn new(name: &str, schema: Value) -> Self {
        Self {
            name: name.to_string(),
            schema,
            location: None,
            partition_spec: None,
            write_order: None,
            stage_create: None,
            properties: None,
        }
    }

    /// Set the table's base location.
    pub fn location(mut self, location: &str) -> Self {
        self.location = Some(location.to_string());
        self
    }

    /// Set the Iceberg partition spec.
    pub fn partition_spec(mut self, spec: Value) -> Self {
        self.partition_spec = Some(spec);
        self
    }

    /// Set the Iceberg write (sort) order.
    pub fn write_order(mut self, order: Value) -> Self {
        self.write_order = Some(order);
        self
    }

    /// Set whether the table creation is staged rather than committed.
    pub fn stage_create(mut self, stage: bool) -> Self {
        self.stage_create = Some(stage);
        self
    }

    /// Set the table properties.
    pub fn properties(mut self, properties: HashMap<String, String>) -> Self {
        self.properties = Some(properties);
        self
    }
}

/// A loaded or created table (Iceberg `LoadTableResult`).
///
/// `Debug` output lists the `config` keys only (values such as
/// `s3.secret-access-key` are redacted) and redacts `storage_credentials`.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct LoadTableResult {
    /// Location of the current metadata file (`metadata-location`).
    #[serde(
        default,
        rename = "metadata-location",
        skip_serializing_if = "Option::is_none"
    )]
    pub metadata_location: Option<String>,
    /// Iceberg table metadata (`format-version`, `table-uuid`, `schemas`, ...).
    pub metadata: Value,
    /// Table-specific configuration, e.g. storage endpoints.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<HashMap<String, String>>,
    /// Vended storage credentials for the table (`storage-credentials`), as JSON.
    #[serde(
        default,
        rename = "storage-credentials",
        skip_serializing_if = "Option::is_none"
    )]
    pub storage_credentials: Option<Value>,
}

impl fmt::Debug for LoadTableResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoadTableResult")
            .field("metadata_location", &self.metadata_location)
            .field("metadata", &self.metadata)
            .field("config", &self.config.as_ref().map(RedactedValues))
            .field(
                "storage_credentials",
                &self.storage_credentials.as_ref().map(|_| "[redacted]"),
            )
            .finish()
    }
}

/// `Debug` for a string map that shows the keys and hides the values: table
/// `config` can hold vended credentials (`s3.secret-access-key`, ...).
struct RedactedValues<'a>(&'a HashMap<String, String>);

impl fmt::Debug for RedactedValues<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut keys: Vec<&String> = self.0.keys().collect();
        keys.sort();
        f.debug_map()
            .entries(keys.into_iter().map(|k| (k, "[redacted]")))
            .finish()
    }
}

/// Response of [`AnalyticsCatalog::commit_table`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CommitTableResponse {
    /// Location of the committed metadata file (`metadata-location`).
    #[serde(
        default,
        rename = "metadata-location",
        skip_serializing_if = "Option::is_none"
    )]
    pub metadata_location: Option<String>,
    /// Updated Iceberg table metadata.
    pub metadata: Value,
}

/// Iceberg REST error body: `{"error": {"message", "type", "code"}}`.
#[derive(Debug, Deserialize)]
struct IcebergErrorBody {
    error: IcebergErrorModel,
}

#[derive(Debug, Deserialize)]
struct IcebergErrorModel {
    #[serde(default)]
    message: Option<String>,
    #[serde(default, rename = "type")]
    error_type: Option<String>,
    #[serde(default)]
    code: Option<Value>,
}

/// The Iceberg REST catalog of one analytics bucket. Created with
/// [`StorageAnalyticsClient::from`].
///
/// Mirrors the `IcebergRestCatalog` storage-js returns from
/// `analytics.from(bucket)`. Namespaces are passed as their levels, e.g.
/// `&["sales", "eu"]`.
///
/// Errors from the catalog are [`StorageError::Api`] with the Iceberg error
/// `type` (e.g. `"NoSuchNamespaceException"`) as
/// [`code`](StorageError::code) and the Iceberg numeric `code` as
/// `status_code`.
#[derive(Debug, Clone)]
pub struct AnalyticsCatalog {
    client: StorageClient,
    warehouse: String,
}

impl AnalyticsCatalog {
    /// The analytics bucket (Iceberg warehouse) this catalog addresses.
    pub fn bucket(&self) -> &str {
        &self.warehouse
    }

    /// `iceberg/v1/<bucket>/<rest...>`.
    fn url(&self, rest: &[&str]) -> Result<Url, StorageError> {
        let mut segments = vec!["iceberg", "v1", bucket_segment(&self.warehouse)?];
        segments.extend_from_slice(rest);
        Ok(self.client.endpoint(&segments))
    }

    /// `.../namespaces/<ns>[/<rest...>]`.
    fn namespace_url(&self, namespace: &[&str], rest: &[&str]) -> Result<Url, StorageError> {
        let ns = namespace_segment(namespace)?;
        let mut segments = vec!["namespaces", ns.as_str()];
        segments.extend_from_slice(rest);
        self.url(&segments)
    }

    /// `.../namespaces/<ns>/tables/<table>`.
    fn table_url(&self, namespace: &[&str], table: &str) -> Result<Url, StorageError> {
        self.namespace_url(namespace, &["tables", name_segment("table name", table)?])
    }

    async fn send<T: DeserializeOwned>(
        &self,
        req: supabase_client_core::http::RequestBuilder,
    ) -> Result<T, StorageError> {
        let resp = req.send().await?;
        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(iceberg_error(status, resp).await);
        }
        Ok(resp.json().await?)
    }

    async fn send_read_only<T: DeserializeOwned>(
        &self,
        req: supabase_client_core::http::RequestBuilder,
    ) -> Result<T, StorageError> {
        let resp = self.client.send_read_only(req).await?;
        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(iceberg_error(status, resp).await);
        }
        Ok(resp.json().await?)
    }

    async fn send_empty(
        &self,
        req: supabase_client_core::http::RequestBuilder,
    ) -> Result<(), StorageError> {
        let resp = req.send().await?;
        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(iceberg_error(status, resp).await);
        }
        Ok(())
    }

    /// `HEAD` a resource: `true` on success, `false` on 404.
    async fn exists(&self, url: Url) -> Result<bool, StorageError> {
        let resp = self
            .client
            .send_read_only(self.client.request(Method::HEAD, url).await?)
            .await?;
        let status = resp.status().as_u16();
        match status {
            404 => Ok(false),
            s if s < 400 => Ok(true),
            s => Err(StorageError::api(s, format!("HTTP {}", s))),
        }
    }

    // ─── Namespaces ──────────────────────────────────────────

    /// List namespaces (top-level ones, or children of
    /// [`parent`](ListNamespacesOptions::parent)).
    pub async fn list_namespaces(
        &self,
        options: Option<ListNamespacesOptions>,
    ) -> Result<ListNamespacesResponse, StorageError> {
        let mut url = self.url(&["namespaces"])?;
        if let Some(o) = options {
            {
                let mut q = url.query_pairs_mut();
                if let Some(parent) = &o.parent {
                    let parts: Vec<&str> = parent.iter().map(String::as_str).collect();
                    q.append_pair("parent", &namespace_segment(&parts)?);
                }
                if let Some(token) = &o.page_token {
                    q.append_pair("pageToken", token);
                }
                if let Some(size) = o.page_size {
                    q.append_pair("pageSize", &size.to_string());
                }
            }
            if url.query() == Some("") {
                url.set_query(None);
            }
        }
        self.send_read_only(self.client.request(Method::GET, url).await?)
            .await
    }

    /// Create a namespace with optional properties.
    pub async fn create_namespace(
        &self,
        namespace: &[&str],
        properties: Option<HashMap<String, String>>,
    ) -> Result<NamespaceMetadata, StorageError> {
        namespace_segment(namespace)?;
        let url = self.url(&["namespaces"])?;
        let mut body = json!({ "namespace": namespace });
        if let Some(p) = properties {
            body["properties"] = json!(p);
        }
        self.send(self.client.request(Method::POST, url).await?.json(&body))
            .await
    }

    /// Load a namespace's properties.
    pub async fn load_namespace_metadata(
        &self,
        namespace: &[&str],
    ) -> Result<NamespaceMetadata, StorageError> {
        let url = self.namespace_url(namespace, &[])?;
        self.send_read_only(self.client.request(Method::GET, url).await?)
            .await
    }

    /// Whether a namespace exists (`HEAD`; a 404 is `false`).
    pub async fn namespace_exists(&self, namespace: &[&str]) -> Result<bool, StorageError> {
        self.exists(self.namespace_url(namespace, &[])?).await
    }

    /// Set and/or remove namespace properties.
    pub async fn update_namespace_properties(
        &self,
        namespace: &[&str],
        removals: Vec<String>,
        updates: HashMap<String, String>,
    ) -> Result<UpdateNamespacePropertiesResponse, StorageError> {
        let url = self.namespace_url(namespace, &["properties"])?;
        let body = json!({ "removals": removals, "updates": updates });
        self.send(self.client.request(Method::POST, url).await?.json(&body))
            .await
    }

    /// Drop an (empty) namespace.
    pub async fn drop_namespace(&self, namespace: &[&str]) -> Result<(), StorageError> {
        let url = self.namespace_url(namespace, &[])?;
        self.send_empty(self.client.request(Method::DELETE, url).await?)
            .await
    }

    // ─── Tables ──────────────────────────────────────────────

    /// List the tables in a namespace.
    pub async fn list_tables(
        &self,
        namespace: &[&str],
        options: Option<ListTablesOptions>,
    ) -> Result<ListTablesResponse, StorageError> {
        let mut url = self.namespace_url(namespace, &["tables"])?;
        if let Some(o) = options {
            {
                let mut q = url.query_pairs_mut();
                if let Some(token) = &o.page_token {
                    q.append_pair("pageToken", token);
                }
                if let Some(size) = o.page_size {
                    q.append_pair("pageSize", &size.to_string());
                }
            }
            if url.query() == Some("") {
                url.set_query(None);
            }
        }
        self.send_read_only(self.client.request(Method::GET, url).await?)
            .await
    }

    /// Create a table.
    pub async fn create_table(
        &self,
        namespace: &[&str],
        request: &CreateTableRequest,
    ) -> Result<LoadTableResult, StorageError> {
        name_segment("table name", &request.name)?;
        let url = self.namespace_url(namespace, &["tables"])?;
        self.send(self.client.request(Method::POST, url).await?.json(request))
            .await
    }

    /// Load a table's metadata.
    pub async fn load_table(
        &self,
        namespace: &[&str],
        table: &str,
    ) -> Result<LoadTableResult, StorageError> {
        let url = self.table_url(namespace, table)?;
        self.send_read_only(self.client.request(Method::GET, url).await?)
            .await
    }

    /// Whether a table exists (`HEAD`; a 404 is `false`).
    pub async fn table_exists(
        &self,
        namespace: &[&str],
        table: &str,
    ) -> Result<bool, StorageError> {
        self.exists(self.table_url(namespace, table)?).await
    }

    /// Commit updates to a table. `commit` is an Iceberg
    /// `CommitTableRequest`: `{"requirements": [...], "updates": [...]}`.
    ///
    /// Mirrors iceberg-js `updateTable` / `commitTable`.
    pub async fn commit_table(
        &self,
        namespace: &[&str],
        table: &str,
        commit: &Value,
    ) -> Result<CommitTableResponse, StorageError> {
        let url = self.table_url(namespace, table)?;
        self.send(self.client.request(Method::POST, url).await?.json(commit))
            .await
    }

    /// Drop a table. With `purge`, its data and metadata files are deleted
    /// too (`purgeRequested`).
    pub async fn drop_table(
        &self,
        namespace: &[&str],
        table: &str,
        purge: bool,
    ) -> Result<(), StorageError> {
        let mut url = self.table_url(namespace, table)?;
        url.query_pairs_mut()
            .append_pair("purgeRequested", if purge { "true" } else { "false" });
        self.send_empty(self.client.request(Method::DELETE, url).await?)
            .await
    }
}

/// One name (namespace level or table name): non-empty, not `.`/`..`, and
/// without control characters (including Iceberg's `0x1F` namespace separator,
/// tabs/newlines) or `/`.
fn name_segment<'a>(what: &str, name: &'a str) -> Result<&'a str, StorageError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains(STRIPPED_BY_URL)
        || name.contains('/')
        || name.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(StorageError::InvalidPath(format!(
            "invalid {} {:?}: must be non-empty, not \".\" or \"..\", and free of `/` or control characters",
            what, name
        )));
    }
    Ok(name)
}

/// A namespace as one URL segment: its levels joined with `0x1F`.
fn namespace_segment(namespace: &[&str]) -> Result<String, StorageError> {
    if namespace.is_empty() {
        return Err(StorageError::InvalidPath("namespace is empty".to_string()));
    }
    for level in namespace {
        name_segment("namespace level", level)?;
    }
    Ok(namespace.join("\u{1f}"))
}

/// Build an error from an Iceberg (`{"error": {...}}`) or storage error body.
async fn iceberg_error(status: u16, resp: reqwest::Response) -> StorageError {
    let body = read_error_body(resp).await;
    if let Ok(e) = serde_json::from_slice::<IcebergErrorBody>(&body) {
        return StorageError::Api {
            status,
            message: e
                .error
                .message
                .unwrap_or_else(|| format!("HTTP {}", status)),
            code: e.error.error_type,
            status_code: e.error.code.map(|c| match c {
                Value::String(s) => s,
                other => other.to_string(),
            }),
        };
    }
    match serde_json::from_slice::<StorageApiErrorResponse>(&body) {
        Ok(r) => StorageError::Api {
            status,
            message: r.error_message(),
            code: r.error_code(),
            status_code: r.status_code_str(),
        },
        Err(_) => StorageError::api(status, format!("HTTP {}", status)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{body_json, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// URL parsing strips tabs and newlines, so a name containing one would
    /// silently address another namespace or table: reject it instead, like
    /// bucket ids and object paths (see `path.rs`).
    #[test]
    fn names_with_tabs_or_newlines_are_rejected() {
        for bad in ["a\tb", "a\nb", "a\rb", "\n", "tab\t"] {
            assert!(
                matches!(
                    name_segment("table name", bad),
                    Err(StorageError::InvalidPath(_))
                ),
                "{bad:?}"
            );
            assert!(
                matches!(
                    namespace_segment(&["ok", bad]),
                    Err(StorageError::InvalidPath(_))
                ),
                "{bad:?}"
            );
        }
        assert_eq!(name_segment("table name", "orders").unwrap(), "orders");
        assert_eq!(namespace_segment(&["a", "b"]).unwrap(), "a\u{1f}b");
    }

    #[tokio::test]
    async fn analytics_bucket_crud() {
        let server = MockServer::start().await;
        let bucket = json!({
            "name": "lake", "type": "ANALYTICS", "format": "iceberg",
            "created_at": "2025-01-01T00:00:00Z", "updated_at": "2025-01-01T00:00:00Z"
        });
        Mock::given(method("POST"))
            .and(path("/storage/v1/iceberg/bucket"))
            .and(body_json(json!({"name": "lake"})))
            .respond_with(ResponseTemplate::new(200).set_body_json(bucket.clone()))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/storage/v1/iceberg/bucket"))
            .and(query_param("limit", "5"))
            .and(query_param("sortColumn", "name"))
            .and(query_param("sortOrder", "desc"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([bucket])))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/storage/v1/iceberg/bucket/lake"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"message": "Successfully deleted"})),
            )
            .expect(1)
            .mount(&server)
            .await;

        let a = StorageClient::new(&server.uri(), "k")
            .unwrap()
            .with_auto_retry(false)
            .analytics();
        let created = a.create_bucket("lake").await.unwrap();
        assert_eq!(created.bucket_type.as_deref(), Some("ANALYTICS"));
        assert_eq!(created.format.as_deref(), Some("iceberg"));
        let list = a
            .list_buckets(Some(
                ListAnalyticsBucketsOptions::new()
                    .limit(5)
                    .sort_by("name", SortOrder::Desc),
            ))
            .await
            .unwrap();
        assert_eq!(list[0].name, "lake");
        a.delete_bucket("lake").await.unwrap();
        assert!(matches!(
            a.delete_bucket("..").await.unwrap_err(),
            StorageError::InvalidPath(_)
        ));
    }

    #[tokio::test]
    async fn catalog_namespaces() {
        let server = MockServer::start().await;
        let base = "/storage/v1/iceberg/v1/lake";
        Mock::given(method("GET"))
            .and(path(format!("{base}/namespaces")))
            .and(query_param("parent", "a\u{1f}b"))
            .and(query_param("pageSize", "10"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "namespaces": [["a", "b", "c"]], "next-page-token": "t2"
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!("{base}/namespaces")))
            .and(body_json(
                json!({"namespace": ["sales"], "properties": {"owner": "me"}}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "namespace": ["sales"], "properties": {"owner": "me"}
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("{base}/namespaces/sales%1Feu")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "namespace": ["sales", "eu"]
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("HEAD"))
            .and(path(format!("{base}/namespaces/sales")))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        Mock::given(method("HEAD"))
            .and(path(format!("{base}/namespaces/nope")))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!("{base}/namespaces/sales/properties")))
            .and(body_json(
                json!({"removals": ["old"], "updates": {"k": "v"}}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "updated": ["k"], "removed": [], "missing": ["old"]
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path(format!("{base}/namespaces/sales")))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path(format!("{base}/namespaces/busy")))
            .respond_with(ResponseTemplate::new(409).set_body_json(json!({
                "error": {"message": "Namespace not empty", "type": "NamespaceNotEmptyException", "code": 409}
            })))
            .expect(1)
            .mount(&server)
            .await;

        let cat = StorageClient::new(&server.uri(), "k")
            .unwrap()
            .with_auto_retry(false)
            .analytics()
            .from("lake");
        assert_eq!(cat.bucket(), "lake");
        let list = cat
            .list_namespaces(Some(
                ListNamespacesOptions::new()
                    .parent(&["a", "b"])
                    .page_size(10),
            ))
            .await
            .unwrap();
        assert_eq!(list.namespaces, vec![vec!["a", "b", "c"]]);
        assert_eq!(list.next_page_token.as_deref(), Some("t2"));
        let props: HashMap<String, String> = [("owner".to_string(), "me".to_string())].into();
        let created = cat.create_namespace(&["sales"], Some(props)).await.unwrap();
        assert_eq!(created.properties["owner"], "me");
        let meta = cat.load_namespace_metadata(&["sales", "eu"]).await.unwrap();
        assert_eq!(meta.namespace, vec!["sales", "eu"]);
        assert!(meta.properties.is_empty());
        assert!(cat.namespace_exists(&["sales"]).await.unwrap());
        assert!(!cat.namespace_exists(&["nope"]).await.unwrap());
        let upd = cat
            .update_namespace_properties(
                &["sales"],
                vec!["old".into()],
                [("k".to_string(), "v".to_string())].into(),
            )
            .await
            .unwrap();
        assert_eq!(upd.missing, Some(vec!["old".to_string()]));
        cat.drop_namespace(&["sales"]).await.unwrap();
        let err = cat.drop_namespace(&["busy"]).await.unwrap_err();
        assert_eq!(err.status(), Some(409));
        assert_eq!(err.code(), Some("NamespaceNotEmptyException"));
        assert!(err.to_string().contains("Namespace not empty"));

        for bad in [&[][..], &[""][..], &[".."][..], &["a", "."][..]] {
            assert!(matches!(
                cat.load_namespace_metadata(bad).await.unwrap_err(),
                StorageError::InvalidPath(_)
            ));
        }
        let bad_bucket = StorageClient::new(&server.uri(), "k")
            .unwrap()
            .analytics()
            .from("a/b");
        assert!(matches!(
            bad_bucket.list_namespaces(None).await.unwrap_err(),
            StorageError::InvalidPath(_)
        ));
    }

    #[tokio::test]
    async fn catalog_tables() {
        let server = MockServer::start().await;
        let ns = "/storage/v1/iceberg/v1/lake/namespaces/sales";
        let schema = json!({"type": "struct", "schema-id": 0, "fields": [
            {"id": 1, "name": "id", "type": "long", "required": true}
        ]});
        let loaded = json!({
            "metadata-location": "s3://lake/sales/orders/metadata/00000.json",
            "metadata": {"format-version": 2, "table-uuid": "u", "schemas": [schema.clone()]},
            "config": {"s3.endpoint": "http://x"}
        });
        Mock::given(method("GET"))
            .and(path(format!("{ns}/tables")))
            .and(query_param("pageToken", "p"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "identifiers": [{"namespace": ["sales"], "name": "orders"}]
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!("{ns}/tables")))
            .and(body_json(json!({
                "name": "orders", "schema": schema,
                "partition-spec": {"spec-id": 0, "fields": []},
                "properties": {"a": "b"}
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(loaded.clone()))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("{ns}/tables/orders")))
            .respond_with(ResponseTemplate::new(200).set_body_json(loaded.clone()))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("{ns}/tables/missing")))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({
                "error": {"message": "Table does not exist", "type": "NoSuchTableException", "code": 404}
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("HEAD"))
            .and(path(format!("{ns}/tables/orders")))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        Mock::given(method("HEAD"))
            .and(path(format!("{ns}/tables/missing")))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!("{ns}/tables/orders")))
            .and(body_json(json!({"requirements": [], "updates": []})))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "metadata-location": "s3://m2", "metadata": {"format-version": 2}
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path(format!("{ns}/tables/orders")))
            .and(query_param("purgeRequested", "true"))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path(format!("{ns}/tables/keep")))
            .and(query_param("purgeRequested", "false"))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;

        let cat = StorageClient::new(&server.uri(), "k")
            .unwrap()
            .with_auto_retry(false)
            .analytics()
            .from("lake");
        let tables = cat
            .list_tables(&["sales"], Some(ListTablesOptions::new().page_token("p")))
            .await
            .unwrap();
        assert_eq!(
            tables.identifiers,
            vec![TableIdentifier {
                namespace: vec!["sales".into()],
                name: "orders".into()
            }]
        );
        assert_eq!(tables.next_page_token, None);
        let created = cat
            .create_table(
                &["sales"],
                &CreateTableRequest::new("orders", schema.clone())
                    .partition_spec(json!({"spec-id": 0, "fields": []}))
                    .properties([("a".to_string(), "b".to_string())].into()),
            )
            .await
            .unwrap();
        assert_eq!(created.metadata["table-uuid"], "u");
        let t = cat.load_table(&["sales"], "orders").await.unwrap();
        assert_eq!(
            t.metadata_location.as_deref(),
            Some("s3://lake/sales/orders/metadata/00000.json")
        );
        assert_eq!(t.config.unwrap()["s3.endpoint"], "http://x");
        let err = cat.load_table(&["sales"], "missing").await.unwrap_err();
        assert_eq!(err.code(), Some("NoSuchTableException"));
        assert!(cat.table_exists(&["sales"], "orders").await.unwrap());
        assert!(!cat.table_exists(&["sales"], "missing").await.unwrap());
        let committed = cat
            .commit_table(
                &["sales"],
                "orders",
                &json!({"requirements": [], "updates": []}),
            )
            .await
            .unwrap();
        assert_eq!(committed.metadata_location.as_deref(), Some("s3://m2"));
        cat.drop_table(&["sales"], "orders", true).await.unwrap();
        cat.drop_table(&["sales"], "keep", false).await.unwrap();
        assert!(matches!(
            cat.load_table(&["sales"], "..").await.unwrap_err(),
            StorageError::InvalidPath(_)
        ));
    }

    /// `(status, content type, body, message, code, status_code)`.
    type ErrorCase = (
        u16,
        &'static str,
        &'static str,
        &'static str,
        Option<&'static str>,
        Option<&'static str>,
    );

    /// Catalog errors: the Iceberg `{"error": {...}}` shape, the storage
    /// shape, and non-JSON bodies.
    #[tokio::test]
    async fn catalog_error_bodies() {
        let cases: &[ErrorCase] = &[
            // Iceberg error, numeric code.
            (
                404,
                "application/json",
                r#"{"error":{"message":"Namespace does not exist","type":"NoSuchNamespaceException","code":404}}"#,
                "Namespace does not exist",
                Some("NoSuchNamespaceException"),
                Some("404"),
            ),
            // Iceberg error, string code.
            (
                409,
                "application/json",
                r#"{"error":{"message":"Table exists","type":"AlreadyExistsException","code":"409"}}"#,
                "Table exists",
                Some("AlreadyExistsException"),
                Some("409"),
            ),
            // Iceberg error without a message.
            (
                500,
                "application/json",
                r#"{"error":{"type":"ServiceFailureException"}}"#,
                "HTTP 500",
                Some("ServiceFailureException"),
                None,
            ),
            // Storage-style error (`error` is a string).
            (
                403,
                "application/json",
                r#"{"statusCode":"403","error":"Unauthorized","message":"service_role required"}"#,
                "service_role required",
                Some("Unauthorized"),
                Some("403"),
            ),
            // Storage-style error with `code` and a numeric `statusCode`.
            (
                400,
                "application/json",
                r#"{"statusCode":400,"code":"InvalidRequest","error":"Bad Request","message":"bad"}"#,
                "bad",
                Some("InvalidRequest"),
                Some("400"),
            ),
            // Non-JSON and empty bodies.
            (
                502,
                "text/html",
                "<html><body>Bad Gateway</body></html>",
                "HTTP 502",
                None,
                None,
            ),
            (503, "text/plain", "", "HTTP 503", None, None),
        ];
        let server = MockServer::start().await;
        let base = "/storage/v1/iceberg/v1/lake/namespaces";
        for (i, (status, ct, body, ..)) in cases.iter().enumerate() {
            let template =
                ResponseTemplate::new(*status).set_body_raw(body.as_bytes().to_vec(), ct);
            Mock::given(method("GET"))
                .and(path(format!("{base}/ns{i}")))
                .respond_with(template.clone())
                .expect(1)
                .mount(&server)
                .await;
            Mock::given(method("DELETE"))
                .and(path(format!("{base}/ns{i}/tables/t")))
                .and(query_param("purgeRequested", "false"))
                .respond_with(template)
                .expect(1)
                .mount(&server)
                .await;
        }
        let cat = StorageClient::new(&server.uri(), "k")
            .unwrap()
            .with_auto_retry(false)
            .analytics()
            .from("lake");
        for (i, case) in cases.iter().enumerate() {
            let ns = format!("ns{i}");
            let (want_status, _, body, want_message, want_code, want_sc) = *case;
            // `send` (JSON) and `send_empty` share the mapping.
            for err in [
                cat.load_namespace_metadata(&[&ns]).await.unwrap_err(),
                cat.drop_table(&[&ns], "t", false).await.unwrap_err(),
            ] {
                match err {
                    StorageError::Api {
                        status,
                        message,
                        code,
                        status_code,
                    } => {
                        assert_eq!(status, want_status, "{body}");
                        assert_eq!(message, want_message, "{body}");
                        assert_eq!(code.as_deref(), want_code, "{body}");
                        assert_eq!(status_code.as_deref(), want_sc, "{body}");
                    }
                    other => panic!("{body}: expected Api error, got {other:?}"),
                }
            }
        }
    }

    /// `HEAD` existence checks: 404 is `false`, other errors carry only the
    /// status (a HEAD response has no body).
    #[tokio::test]
    async fn exists_error_statuses() {
        let server = MockServer::start().await;
        let base = "/storage/v1/iceberg/v1/lake/namespaces";
        for status in [401u16, 403, 500, 503] {
            Mock::given(method("HEAD"))
                .and(path(format!("{base}/s{status}")))
                .respond_with(ResponseTemplate::new(status))
                .expect(1)
                .mount(&server)
                .await;
        }
        let cat = StorageClient::new(&server.uri(), "k")
            .unwrap()
            .with_auto_retry(false)
            .analytics()
            .from("lake");
        for status in [401u16, 403, 500, 503] {
            let err = cat
                .namespace_exists(&[&format!("s{status}")])
                .await
                .unwrap_err();
            assert_eq!(err.status(), Some(status));
            assert_eq!(err.code(), None);
            assert_eq!(
                err.to_string(),
                format!("Storage API error ({status}): HTTP {status}")
            );
        }
    }

    /// Analytics bucket endpoints use the storage error shape.
    #[tokio::test]
    async fn analytics_bucket_errors() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/storage/v1/iceberg/bucket"))
            .and(body_json(json!({"name": "lake"})))
            .respond_with(ResponseTemplate::new(409).set_body_json(json!({
                "statusCode": "409", "error": "Duplicate", "message": "The resource already exists"
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/storage/v1/iceberg/bucket"))
            .respond_with(ResponseTemplate::new(500).set_body_raw(b"oops".to_vec(), "text/plain"))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/storage/v1/iceberg/bucket/lake"))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({
                "statusCode": 404, "code": "NoSuchBucket", "error": "not_found", "message": "Bucket not found"
            })))
            .expect(1)
            .mount(&server)
            .await;
        let a = StorageClient::new(&server.uri(), "k")
            .unwrap()
            .with_auto_retry(false)
            .analytics();
        let err = a.create_bucket("lake").await.unwrap_err();
        assert_eq!(err.status(), Some(409));
        assert_eq!(err.code(), Some("Duplicate"));
        let err = a.list_buckets(None).await.unwrap_err();
        assert_eq!(err.status(), Some(500));
        assert_eq!(err.code(), None);
        assert_eq!(err.to_string(), "Storage API error (500): HTTP 500");
        let err = a.delete_bucket("lake").await.unwrap_err();
        assert_eq!(err.status(), Some(404));
        assert_eq!(err.code(), Some("NoSuchBucket"));
        assert!(err.to_string().contains("Bucket not found"));
    }

    /// Vended credentials (`config` values, `storage-credentials`) must not
    /// appear in `Debug` output.
    #[test]
    fn load_table_result_debug_redacts_credentials() {
        let t: LoadTableResult = serde_json::from_value(json!({
            "metadata-location": "s3://lake/t/metadata/00001.json",
            "metadata": {"format-version": 2},
            "config": {
                "s3.access-key-id": "AKIA-SECRET-ID",
                "s3.secret-access-key": "SECRET-ACCESS-KEY",
                "s3.session-token": "SECRET-SESSION"
            },
            "storage-credentials": [{
                "prefix": "s3://lake",
                "config": {"s3.secret-access-key": "VENDED-SECRET"}
            }]
        }))
        .unwrap();
        let dbg = format!("{t:?}");
        for secret in [
            "AKIA-SECRET-ID",
            "SECRET-ACCESS-KEY",
            "SECRET-SESSION",
            "VENDED-SECRET",
        ] {
            assert!(!dbg.contains(secret), "{secret} leaked: {dbg}");
        }
        assert!(dbg.contains("s3.secret-access-key"), "{dbg}");
        assert!(dbg.contains("[redacted]"), "{dbg}");
        assert!(dbg.contains("00001.json"), "{dbg}");
        let dbg = format!("{t:#?}");
        assert!(!dbg.contains("SECRET-ACCESS-KEY"), "{dbg}");

        let t: LoadTableResult = serde_json::from_value(json!({"metadata": {}})).unwrap();
        let dbg = format!("{t:?}");
        assert!(dbg.contains("config: None"), "{dbg}");
        assert!(dbg.contains("storage_credentials: None"), "{dbg}");
    }
}
