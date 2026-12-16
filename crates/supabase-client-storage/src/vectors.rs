//! Vector buckets, indexes and vectors (storage-js `storage.vectors`).
//!
//! Every operation is a `POST` of a JSON body to
//! `/storage/v1/vector/<Operation>` (S3 Vectors style), e.g.
//! `/vector/CreateVectorBucket` with `{"vectorBucketName": "..."}`.

use reqwest::Method;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::client::StorageClient;
use crate::error::StorageError;

/// Maximum vectors / keys per `put_vectors` / `delete_vectors` call.
pub const MAX_VECTOR_BATCH: usize = 500;

// ─── Types ───────────────────────────────────────────────────

/// Server-side encryption settings of a vector bucket.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct EncryptionConfiguration {
    /// ARN of the KMS key used for encryption, when `sse_type` is a KMS type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kms_key_arn: Option<String>,
    /// Server-side encryption type (e.g. `"AES256"` or `"aws:kms"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sse_type: Option<String>,
}

/// A vector bucket.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct VectorBucket {
    /// Vector bucket name.
    pub vector_bucket_name: String,
    /// Creation time (Unix seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creation_time: Option<i64>,
    /// Encryption settings of the bucket, when returned by the server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption_configuration: Option<EncryptionConfiguration>,
}

/// Options for [`StorageVectorsClient::list_buckets`].
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ListVectorBucketsOptions {
    /// Only list buckets whose name starts with this prefix.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    /// Maximum number of buckets to return.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_results: Option<u32>,
    /// Continuation token from a previous page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_token: Option<String>,
}

impl ListVectorBucketsOptions {
    /// Create empty options (server defaults for everything).
    pub fn new() -> Self {
        Self::default()
    }

    /// Only list buckets whose name starts with `prefix`.
    pub fn prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = Some(prefix.into());
        self
    }

    /// Set the maximum number of buckets to return.
    pub fn max_results(mut self, max_results: u32) -> Self {
        self.max_results = Some(max_results);
        self
    }

    /// Continue from the `next_token` of a previous page.
    pub fn next_token(mut self, token: impl Into<String>) -> Self {
        self.next_token = Some(token.into());
        self
    }
}

/// A bucket name in a [`ListVectorBucketsResponse`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct VectorBucketName {
    /// Vector bucket name.
    pub vector_bucket_name: String,
}

/// Response of [`StorageVectorsClient::list_buckets`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ListVectorBucketsResponse {
    /// Buckets on this page.
    #[serde(default)]
    pub vector_buckets: Vec<VectorBucketName>,
    /// Token to pass as `next_token` to fetch the next page, or `None` on the last page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_token: Option<String>,
}

/// Metadata settings of a vector index.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct MetadataConfiguration {
    /// Metadata keys stored with vectors but not usable in filters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub non_filterable_metadata_keys: Option<Vec<String>>,
}

impl MetadataConfiguration {
    /// Create an empty configuration (every metadata key filterable).
    pub fn new() -> Self {
        Self::default()
    }

    /// Metadata keys that are stored but cannot be used in query filters.
    pub fn non_filterable_metadata_keys(mut self, keys: Vec<String>) -> Self {
        self.non_filterable_metadata_keys = Some(keys);
        self
    }
}

/// A vector index.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct VectorIndex {
    /// Index name.
    pub index_name: String,
    /// Name of the vector bucket containing the index.
    pub vector_bucket_name: String,
    /// `"float32"`.
    pub data_type: String,
    /// Number of dimensions every vector in the index must have.
    pub dimension: u32,
    /// `"cosine"`, `"euclidean"` or `"dotproduct"`.
    pub distance_metric: String,
    /// Metadata settings of the index, when configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_configuration: Option<MetadataConfiguration>,
    /// Creation time (Unix seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creation_time: Option<i64>,
}

/// Options for [`VectorBucketScope::create_index`].
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CreateIndexOptions {
    /// Index name.
    pub index_name: String,
    /// `"float32"`.
    pub data_type: String,
    /// Number of dimensions every vector in the index must have.
    pub dimension: u32,
    /// `"cosine"`, `"euclidean"` or `"dotproduct"`.
    pub distance_metric: String,
    /// Metadata settings of the index (non-filterable keys).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata_configuration: Option<MetadataConfiguration>,
}

impl CreateIndexOptions {
    /// A `float32` index of `dimension` with the given distance metric.
    pub fn new(index_name: &str, dimension: u32, distance_metric: &str) -> Self {
        Self {
            index_name: index_name.to_string(),
            data_type: "float32".to_string(),
            dimension,
            distance_metric: distance_metric.to_string(),
            metadata_configuration: None,
        }
    }

    /// Metadata keys that are stored but cannot be used in query filters.
    pub fn non_filterable_metadata_keys(mut self, keys: Vec<String>) -> Self {
        self.metadata_configuration =
            Some(MetadataConfiguration::new().non_filterable_metadata_keys(keys));
        self
    }

    /// Set the element type of the index's vectors (default `"float32"`).
    pub fn data_type(mut self, data_type: impl Into<String>) -> Self {
        self.data_type = data_type.into();
        self
    }

    /// Set the metadata settings of the index.
    pub fn metadata_configuration(mut self, config: MetadataConfiguration) -> Self {
        self.metadata_configuration = Some(config);
        self
    }
}

/// Options for [`VectorBucketScope::list_indexes`].
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ListIndexesOptions {
    /// Only list indexes whose name starts with this prefix.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    /// Maximum number of indexes to return.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_results: Option<u32>,
    /// Continuation token from a previous page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_token: Option<String>,
}

impl ListIndexesOptions {
    /// Create empty options (server defaults for everything).
    pub fn new() -> Self {
        Self::default()
    }

    /// Only list indexes whose name starts with `prefix`.
    pub fn prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = Some(prefix.into());
        self
    }

    /// Set the maximum number of indexes to return.
    pub fn max_results(mut self, max_results: u32) -> Self {
        self.max_results = Some(max_results);
        self
    }

    /// Continue from the `next_token` of a previous page.
    pub fn next_token(mut self, token: impl Into<String>) -> Self {
        self.next_token = Some(token.into());
        self
    }
}

/// An index name in a [`ListIndexesResponse`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct VectorIndexName {
    /// Index name.
    pub index_name: String,
}

/// Response of [`VectorBucketScope::list_indexes`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ListIndexesResponse {
    /// Indexes on this page.
    #[serde(default)]
    pub indexes: Vec<VectorIndexName>,
    /// Token to pass as `next_token` to fetch the next page, or `None` on the last page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_token: Option<String>,
}

/// Vector values.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct VectorData {
    /// The vector's components as 32-bit floats.
    pub float32: Vec<f32>,
}

impl VectorData {
    /// Wrap `values` as `float32` vector data.
    pub fn new(values: Vec<f32>) -> Self {
        Self { float32: values }
    }
}

/// A vector to store with [`VectorIndexScope::put_vectors`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct VectorObject {
    /// Unique key of the vector within its index; storing an existing key replaces it.
    pub key: String,
    /// The vector's values.
    pub data: VectorData,
    /// Optional JSON metadata stored with the vector and usable in query filters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
}

impl VectorObject {
    /// A vector with `key` and `values`, and no metadata.
    pub fn new(key: &str, values: Vec<f32>) -> Self {
        Self {
            key: key.to_string(),
            data: VectorData::new(values),
            metadata: None,
        }
    }

    /// Attach JSON metadata to the vector.
    pub fn metadata(mut self, metadata: Value) -> Self {
        self.metadata = Some(metadata);
        self
    }
}

/// A vector returned by get/list/query operations.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct VectorMatch {
    /// Key of the vector.
    pub key: String,
    /// Vector values, present only when requested with `return_data`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<VectorData>,
    /// Vector metadata, present only when requested with `return_metadata`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
    /// Distance to the query vector (query results only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distance: Option<f64>,
}

/// Options for [`VectorIndexScope::get_vectors`].
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct GetVectorsOptions {
    /// Keys of the vectors to fetch.
    pub keys: Vec<String>,
    /// Whether to include the vector values in the response.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub return_data: Option<bool>,
    /// Whether to include the vector metadata in the response.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub return_metadata: Option<bool>,
}

impl GetVectorsOptions {
    /// Fetch the vectors with these `keys` (values and metadata not returned
    /// unless requested).
    pub fn new(keys: Vec<String>) -> Self {
        Self {
            keys,
            return_data: None,
            return_metadata: None,
        }
    }

    /// Set whether to include the vector values in the response.
    pub fn return_data(mut self, value: bool) -> Self {
        self.return_data = Some(value);
        self
    }

    /// Set whether to include the vector metadata in the response.
    pub fn return_metadata(mut self, value: bool) -> Self {
        self.return_metadata = Some(value);
        self
    }
}

/// Response of [`VectorIndexScope::get_vectors`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GetVectorsResponse {
    /// The vectors found for the requested keys.
    #[serde(default)]
    pub vectors: Vec<VectorMatch>,
}

/// Options for [`VectorIndexScope::list_vectors`].
///
/// `segment_count` (1–16) and `segment_index` (`0..segment_count`) split a
/// listing so it can be scanned in parallel.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ListVectorsOptions {
    /// Maximum number of vectors to return.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_results: Option<u32>,
    /// Continuation token from a previous page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_token: Option<String>,
    /// Whether to include the vector values in the response.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub return_data: Option<bool>,
    /// Whether to include the vector metadata in the response.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub return_metadata: Option<bool>,
    /// Total number of segments to split the listing into (1-16).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub segment_count: Option<u32>,
    /// Zero-based segment to return (`0..segment_count`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub segment_index: Option<u32>,
}

impl ListVectorsOptions {
    /// Create empty options (server defaults for everything).
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the maximum number of vectors to return.
    pub fn max_results(mut self, max_results: u32) -> Self {
        self.max_results = Some(max_results);
        self
    }

    /// Continue from the `next_token` of a previous page.
    pub fn next_token(mut self, token: impl Into<String>) -> Self {
        self.next_token = Some(token.into());
        self
    }

    /// Set whether to include the vector values in the response.
    pub fn return_data(mut self, value: bool) -> Self {
        self.return_data = Some(value);
        self
    }

    /// Set whether to include the vector metadata in the response.
    pub fn return_metadata(mut self, value: bool) -> Self {
        self.return_metadata = Some(value);
        self
    }

    /// Split the listing into `count` segments (1-16), for parallel scans.
    pub fn segment_count(mut self, count: u32) -> Self {
        self.segment_count = Some(count);
        self
    }

    /// Return the zero-based segment `index` (`0..segment_count`).
    pub fn segment_index(mut self, index: u32) -> Self {
        self.segment_index = Some(index);
        self
    }
}

/// Response of [`VectorIndexScope::list_vectors`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ListVectorsResponse {
    /// Vectors on this page.
    #[serde(default)]
    pub vectors: Vec<VectorMatch>,
    /// Token to pass as `next_token` to fetch the next page, or `None` on the last page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_token: Option<String>,
}

/// Options for [`VectorIndexScope::query_vectors`].
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct QueryVectorsOptions {
    /// The vector to find neighbours of.
    pub query_vector: VectorData,
    /// Number of nearest neighbours to return.
    pub top_k: u32,
    /// Continuation token from a previous page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_token: Option<String>,
    /// Metadata filter (JSON).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filter: Option<Value>,
    /// Whether to include each match's distance to the query vector.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub return_distance: Option<bool>,
    /// Whether to include each match's metadata.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub return_metadata: Option<bool>,
}

impl QueryVectorsOptions {
    /// Find the `top_k` nearest neighbours of `query`.
    pub fn new(query: Vec<f32>, top_k: u32) -> Self {
        Self {
            query_vector: VectorData::new(query),
            top_k,
            next_token: None,
            filter: None,
            return_distance: None,
            return_metadata: None,
        }
    }

    /// Continue from the `next_token` of a previous page.
    pub fn next_token(mut self, token: impl Into<String>) -> Self {
        self.next_token = Some(token.into());
        self
    }

    /// Restrict matches with a metadata filter (JSON).
    pub fn filter(mut self, filter: Value) -> Self {
        self.filter = Some(filter);
        self
    }

    /// Set whether to return each match's distance.
    pub fn return_distance(mut self, value: bool) -> Self {
        self.return_distance = Some(value);
        self
    }

    /// Set whether to return each match's metadata.
    pub fn return_metadata(mut self, value: bool) -> Self {
        self.return_metadata = Some(value);
        self
    }
}

/// Response of [`VectorIndexScope::query_vectors`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct QueryVectorsResponse {
    /// Matches, ordered nearest first.
    #[serde(default)]
    pub vectors: Vec<VectorMatch>,
    /// Distance metric of the index (`"cosine"`, `"euclidean"` or `"dotproduct"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distance_metric: Option<String>,
    /// Token to pass as `next_token` to fetch the next page, or `None` on the last page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GetVectorBucketResponse {
    vector_bucket: VectorBucket,
}

#[derive(Deserialize)]
struct GetIndexResponse {
    index: VectorIndex,
}

// ─── Clients ─────────────────────────────────────────────────

/// Vector bucket operations. Created with [`StorageClient::vectors`].
///
/// Mirrors storage-js `supabase.storage.vectors`.
#[derive(Debug, Clone)]
pub struct StorageVectorsClient {
    client: StorageClient,
}

/// Index operations within one vector bucket. Created with
/// [`StorageVectorsClient::from`].
#[derive(Debug, Clone)]
pub struct VectorBucketScope {
    vectors: StorageVectorsClient,
    bucket: String,
}

/// Vector data operations within one index. Created with
/// [`VectorBucketScope::index`].
#[derive(Debug, Clone)]
pub struct VectorIndexScope {
    vectors: StorageVectorsClient,
    bucket: String,
    index: String,
}

impl StorageClient {
    /// Vector bucket, index and data operations (`/storage/v1/vector`).
    ///
    /// Mirrors `supabase.storage.vectors`.
    pub fn vectors(&self) -> StorageVectorsClient {
        StorageVectorsClient {
            client: self.clone(),
        }
    }
}

impl StorageVectorsClient {
    /// `POST /vector/<operation>` with a JSON body; returns the response
    /// JSON, or `null` for an empty or non-JSON success body (the vectors
    /// API answers mutations with an empty 200).
    async fn call(&self, operation: &str, body: Value) -> Result<Value, StorageError> {
        let url = self.client.endpoint(&["vector", operation]);
        let resp = self
            .client
            .request(Method::POST, url)
            .await?
            .json(&body)
            .send()
            .await?;
        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(self.client.parse_error(status, resp).await);
        }
        let is_json = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.contains("application/json"));
        let bytes = resp.bytes().await?;
        if status == 204 || bytes.is_empty() || !is_json {
            return Ok(Value::Null);
        }
        Ok(serde_json::from_slice(&bytes)?)
    }

    async fn call_as<T: DeserializeOwned>(
        &self,
        operation: &str,
        body: Value,
    ) -> Result<T, StorageError> {
        let value = self.call(operation, body).await?;
        let value = if value.is_null() { json!({}) } else { value };
        Ok(serde_json::from_value(value)?)
    }

    /// Create a vector bucket.
    pub async fn create_bucket(&self, vector_bucket_name: &str) -> Result<(), StorageError> {
        self.call(
            "CreateVectorBucket",
            json!({ "vectorBucketName": vector_bucket_name }),
        )
        .await
        .map(drop)
    }

    /// Get a vector bucket.
    pub async fn get_bucket(&self, vector_bucket_name: &str) -> Result<VectorBucket, StorageError> {
        let resp: GetVectorBucketResponse = self
            .call_as(
                "GetVectorBucket",
                json!({ "vectorBucketName": vector_bucket_name }),
            )
            .await?;
        Ok(resp.vector_bucket)
    }

    /// List vector buckets (paginated with `next_token`).
    pub async fn list_buckets(
        &self,
        options: Option<ListVectorBucketsOptions>,
    ) -> Result<ListVectorBucketsResponse, StorageError> {
        let body = serde_json::to_value(options.unwrap_or_default())?;
        self.call_as("ListVectorBuckets", body).await
    }

    /// Delete a vector bucket. It must have no indexes.
    pub async fn delete_bucket(&self, vector_bucket_name: &str) -> Result<(), StorageError> {
        self.call(
            "DeleteVectorBucket",
            json!({ "vectorBucketName": vector_bucket_name }),
        )
        .await
        .map(drop)
    }

    /// Index operations scoped to a vector bucket.
    ///
    /// Mirrors `supabase.storage.vectors.from(bucket)`.
    pub fn from(&self, vector_bucket_name: &str) -> VectorBucketScope {
        VectorBucketScope {
            vectors: self.clone(),
            bucket: vector_bucket_name.to_string(),
        }
    }
}

/// Serialize `options` and add the scope's names to the object.
fn with_names<T: Serialize>(options: &T, names: &[(&str, &str)]) -> Result<Value, StorageError> {
    let mut value = serde_json::to_value(options)?;
    if let Value::Object(map) = &mut value {
        for (k, v) in names {
            map.insert((*k).to_string(), json!(v));
        }
    }
    Ok(value)
}

impl VectorBucketScope {
    /// The vector bucket name.
    pub fn bucket_name(&self) -> &str {
        &self.bucket
    }

    /// Create an index in this bucket.
    pub async fn create_index(&self, options: CreateIndexOptions) -> Result<(), StorageError> {
        let body = with_names(&options, &[("vectorBucketName", &self.bucket)])?;
        self.vectors.call("CreateIndex", body).await.map(drop)
    }

    /// Get an index.
    pub async fn get_index(&self, index_name: &str) -> Result<VectorIndex, StorageError> {
        let resp: GetIndexResponse = self
            .vectors
            .call_as(
                "GetIndex",
                json!({ "vectorBucketName": self.bucket, "indexName": index_name }),
            )
            .await?;
        Ok(resp.index)
    }

    /// List indexes in this bucket (paginated with `next_token`).
    pub async fn list_indexes(
        &self,
        options: Option<ListIndexesOptions>,
    ) -> Result<ListIndexesResponse, StorageError> {
        let body = with_names(
            &options.unwrap_or_default(),
            &[("vectorBucketName", &self.bucket)],
        )?;
        self.vectors.call_as("ListIndexes", body).await
    }

    /// Delete an index and all its vectors.
    pub async fn delete_index(&self, index_name: &str) -> Result<(), StorageError> {
        self.vectors
            .call(
                "DeleteIndex",
                json!({ "vectorBucketName": self.bucket, "indexName": index_name }),
            )
            .await
            .map(drop)
    }

    /// Vector data operations scoped to an index.
    ///
    /// Mirrors `supabase.storage.vectors.from(bucket).index(name)`.
    pub fn index(&self, index_name: &str) -> VectorIndexScope {
        VectorIndexScope {
            vectors: self.vectors.clone(),
            bucket: self.bucket.clone(),
            index: index_name.to_string(),
        }
    }
}

impl VectorIndexScope {
    /// The index name.
    pub fn index_name(&self) -> &str {
        &self.index
    }

    fn body<T: Serialize>(&self, options: &T) -> Result<Value, StorageError> {
        with_names(
            options,
            &[
                ("vectorBucketName", &self.bucket),
                ("indexName", &self.index),
            ],
        )
    }

    /// Insert or replace up to [`MAX_VECTOR_BATCH`] vectors.
    pub async fn put_vectors(&self, vectors: Vec<VectorObject>) -> Result<(), StorageError> {
        if vectors.is_empty() || vectors.len() > MAX_VECTOR_BATCH {
            return Err(StorageError::InvalidConfig(format!(
                "Vector batch size must be between 1 and {} items",
                MAX_VECTOR_BATCH
            )));
        }
        let body = self.body(&json!({ "vectors": vectors }))?;
        self.vectors.call("PutVectors", body).await.map(drop)
    }

    /// Fetch vectors by key.
    pub async fn get_vectors(
        &self,
        options: GetVectorsOptions,
    ) -> Result<GetVectorsResponse, StorageError> {
        let body = self.body(&options)?;
        self.vectors.call_as("GetVectors", body).await
    }

    /// List vectors (paginated with `next_token`, optionally segmented).
    pub async fn list_vectors(
        &self,
        options: Option<ListVectorsOptions>,
    ) -> Result<ListVectorsResponse, StorageError> {
        let options = options.unwrap_or_default();
        if let Some(count) = options.segment_count {
            if !(1..=16).contains(&count) {
                return Err(StorageError::InvalidConfig(
                    "segmentCount must be between 1 and 16".into(),
                ));
            }
            if let Some(index) = options.segment_index {
                if index >= count {
                    return Err(StorageError::InvalidConfig(format!(
                        "segmentIndex must be between 0 and {}",
                        count - 1
                    )));
                }
            }
        }
        let body = self.body(&options)?;
        self.vectors.call_as("ListVectors", body).await
    }

    /// Nearest-neighbour search.
    pub async fn query_vectors(
        &self,
        options: QueryVectorsOptions,
    ) -> Result<QueryVectorsResponse, StorageError> {
        let body = self.body(&options)?;
        self.vectors.call_as("QueryVectors", body).await
    }

    /// Delete up to [`MAX_VECTOR_BATCH`] vectors by key.
    pub async fn delete_vectors(&self, keys: Vec<String>) -> Result<(), StorageError> {
        if keys.is_empty() || keys.len() > MAX_VECTOR_BATCH {
            return Err(StorageError::InvalidConfig(format!(
                "Keys batch size must be between 1 and {} items",
                MAX_VECTOR_BATCH
            )));
        }
        let body = self.body(&json!({ "keys": keys }))?;
        self.vectors.call("DeleteVectors", body).await.map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{body_json, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    async fn mock(server: &MockServer, op: &str, body: Value, resp: ResponseTemplate) {
        Mock::given(method("POST"))
            .and(path(format!("/storage/v1/vector/{}", op)))
            .and(body_json(body))
            .respond_with(resp)
            .expect(1)
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn bucket_operations() {
        let server = MockServer::start().await;
        let name = json!({"vectorBucketName": "emb"});
        // Empty 200 like the S3 Vectors API.
        mock(
            &server,
            "CreateVectorBucket",
            name.clone(),
            ResponseTemplate::new(200),
        )
        .await;
        mock(
            &server,
            "GetVectorBucket",
            name.clone(),
            ResponseTemplate::new(200).set_body_json(json!({
                "vectorBucket": {"vectorBucketName": "emb", "creationTime": 1700000000,
                                 "encryptionConfiguration": {"sseType": "AES256"}}
            })),
        )
        .await;
        mock(
            &server,
            "ListVectorBuckets",
            json!({"prefix": "e", "maxResults": 5}),
            ResponseTemplate::new(200).set_body_json(json!({
                "vectorBuckets": [{"vectorBucketName": "emb"}], "nextToken": "t"
            })),
        )
        .await;
        mock(
            &server,
            "DeleteVectorBucket",
            name,
            ResponseTemplate::new(204),
        )
        .await;

        let v = StorageClient::new(&server.uri(), "k").unwrap().vectors();
        v.create_bucket("emb").await.unwrap();
        let b = v.get_bucket("emb").await.unwrap();
        assert_eq!(b.creation_time, Some(1700000000));
        assert_eq!(
            b.encryption_configuration.unwrap().sse_type.as_deref(),
            Some("AES256")
        );
        let list = v
            .list_buckets(Some(ListVectorBucketsOptions {
                prefix: Some("e".into()),
                max_results: Some(5),
                next_token: None,
            }))
            .await
            .unwrap();
        assert_eq!(list.vector_buckets[0].vector_bucket_name, "emb");
        assert_eq!(list.next_token.as_deref(), Some("t"));
        v.delete_bucket("emb").await.unwrap();
    }

    #[tokio::test]
    async fn index_operations() {
        let server = MockServer::start().await;
        mock(
            &server,
            "CreateIndex",
            json!({
                "vectorBucketName": "emb", "indexName": "docs", "dataType": "float32",
                "dimension": 3, "distanceMetric": "cosine",
                "metadataConfiguration": {"nonFilterableMetadataKeys": ["raw"]}
            }),
            ResponseTemplate::new(200),
        )
        .await;
        mock(
            &server,
            "GetIndex",
            json!({"vectorBucketName": "emb", "indexName": "docs"}),
            ResponseTemplate::new(200).set_body_json(json!({"index": {
                "indexName": "docs", "vectorBucketName": "emb", "dataType": "float32",
                "dimension": 3, "distanceMetric": "cosine"
            }})),
        )
        .await;
        mock(
            &server,
            "ListIndexes",
            json!({"vectorBucketName": "emb"}),
            ResponseTemplate::new(200).set_body_json(json!({"indexes": [{"indexName": "docs"}]})),
        )
        .await;
        mock(
            &server,
            "DeleteIndex",
            json!({"vectorBucketName": "emb", "indexName": "docs"}),
            ResponseTemplate::new(200),
        )
        .await;

        let b = StorageClient::new(&server.uri(), "k")
            .unwrap()
            .vectors()
            .from("emb");
        b.create_index(
            CreateIndexOptions::new("docs", 3, "cosine")
                .non_filterable_metadata_keys(vec!["raw".into()]),
        )
        .await
        .unwrap();
        assert_eq!(b.get_index("docs").await.unwrap().dimension, 3);
        assert_eq!(
            b.list_indexes(None).await.unwrap().indexes[0].index_name,
            "docs"
        );
        b.delete_index("docs").await.unwrap();
    }

    #[tokio::test]
    async fn vector_data_operations() {
        let server = MockServer::start().await;
        let names = |extra: Value| {
            let mut v = json!({"vectorBucketName": "emb", "indexName": "docs"});
            v.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            v
        };
        mock(
            &server,
            "PutVectors",
            names(json!({"vectors": [
                {"key": "a", "data": {"float32": [1.0, 0.5]}, "metadata": {"t": "x"}}
            ]})),
            ResponseTemplate::new(200),
        )
        .await;
        mock(
            &server,
            "QueryVectors",
            names(json!({
                "queryVector": {"float32": [1.0, 0.5]}, "topK": 2,
                "filter": {"t": "x"}, "returnDistance": true
            })),
            ResponseTemplate::new(200).set_body_json(json!({
                "vectors": [{"key": "a", "distance": 0.25}], "distanceMetric": "cosine"
            })),
        )
        .await;
        mock(
            &server,
            "GetVectors",
            names(json!({"keys": ["a"], "returnData": true})),
            ResponseTemplate::new(200).set_body_json(json!({
                "vectors": [{"key": "a", "data": {"float32": [1.0, 0.5]}}]
            })),
        )
        .await;
        mock(
            &server,
            "ListVectors",
            names(json!({"maxResults": 10, "segmentCount": 2, "segmentIndex": 1})),
            ResponseTemplate::new(200)
                .set_body_json(json!({"vectors": [{"key": "a"}], "nextToken": "n"})),
        )
        .await;
        mock(
            &server,
            "DeleteVectors",
            names(json!({"keys": ["a"]})),
            ResponseTemplate::new(200),
        )
        .await;

        let idx = StorageClient::new(&server.uri(), "k")
            .unwrap()
            .vectors()
            .from("emb")
            .index("docs");
        idx.put_vectors(vec![
            VectorObject::new("a", vec![1.0, 0.5]).metadata(json!({"t": "x"}))
        ])
        .await
        .unwrap();
        let q = idx
            .query_vectors(
                QueryVectorsOptions::new(vec![1.0, 0.5], 2)
                    .filter(json!({"t": "x"}))
                    .return_distance(true),
            )
            .await
            .unwrap();
        assert_eq!(q.vectors[0].distance, Some(0.25));
        assert_eq!(q.distance_metric.as_deref(), Some("cosine"));
        let g = idx
            .get_vectors(GetVectorsOptions {
                keys: vec!["a".into()],
                return_data: Some(true),
                return_metadata: None,
            })
            .await
            .unwrap();
        assert_eq!(g.vectors[0].data.as_ref().unwrap().float32, vec![1.0, 0.5]);
        let l = idx
            .list_vectors(Some(ListVectorsOptions {
                max_results: Some(10),
                segment_count: Some(2),
                segment_index: Some(1),
                ..Default::default()
            }))
            .await
            .unwrap();
        assert_eq!(l.next_token.as_deref(), Some("n"));
        idx.delete_vectors(vec!["a".into()]).await.unwrap();
    }

    #[tokio::test]
    async fn validation_and_errors() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/storage/v1/vector/GetVectorBucket"))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({
                "statusCode": "404", "error": "NotFoundException", "message": "Bucket not found"
            })))
            .mount(&server)
            .await;
        let v = StorageClient::new(&server.uri(), "k").unwrap().vectors();
        let err = v.get_bucket("nope").await.unwrap_err();
        assert_eq!(err.status(), Some(404));
        assert_eq!(err.code(), Some("NotFoundException"));

        let idx = v.from("emb").index("docs");
        assert!(idx.put_vectors(vec![]).await.is_err());
        let too_many = (0..=MAX_VECTOR_BATCH).map(|i| i.to_string()).collect();
        assert!(idx.delete_vectors(too_many).await.is_err());
        let bad = ListVectorsOptions {
            segment_count: Some(2),
            segment_index: Some(2),
            ..Default::default()
        };
        assert!(idx.list_vectors(Some(bad)).await.is_err());
        // Only the GetVectorBucket call reached the server.
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    /// 4xx/5xx answers to every kind of call (bucket, index and data
    /// operations) become `StorageError::Api` with the HTTP status, the
    /// body's code and `statusCode`, or `HTTP <status>` for a non-JSON body.
    #[tokio::test]
    async fn error_responses_map_to_api_errors() {
        let server = MockServer::start().await;
        let json_err = |status: u16, code: &str, message: &str| {
            ResponseTemplate::new(status).set_body_json(json!({
                "statusCode": status.to_string(), "code": code, "error": code, "message": message
            }))
        };
        mock(
            &server,
            "CreateVectorBucket",
            json!({"vectorBucketName": "emb"}),
            json_err(409, "ConflictException", "Bucket already exists"),
        )
        .await;
        mock(
            &server,
            "ListIndexes",
            json!({"vectorBucketName": "emb"}),
            ResponseTemplate::new(403).set_body_json(json!({
                "statusCode": 403, "error": "Unauthorized", "message": "service_role required"
            })),
        )
        .await;
        mock(
            &server,
            "QueryVectors",
            json!({"vectorBucketName": "emb", "indexName": "docs", "queryVector": {"float32": [1.0]}, "topK": 1}),
            ResponseTemplate::new(502)
                .set_body_raw(b"<html>Bad Gateway</html>".to_vec(), "text/html"),
        )
        .await;
        mock(
            &server,
            "DeleteVectors",
            json!({"vectorBucketName": "emb", "indexName": "docs", "keys": ["a"]}),
            ResponseTemplate::new(500),
        )
        .await;
        mock(
            &server,
            "PutVectors",
            json!({"vectorBucketName": "emb", "indexName": "docs",
                   "vectors": [{"key": "a", "data": {"float32": [1.0]}}]}),
            ResponseTemplate::new(400).set_body_json(json!({"message": "dimension mismatch"})),
        )
        .await;
        let v = StorageClient::new(&server.uri(), "k").unwrap().vectors();
        let idx = v.from("emb").index("docs");

        let check = |err: StorageError,
                     status: u16,
                     message: &str,
                     code: Option<&str>,
                     status_code: Option<&str>| match err {
            StorageError::Api {
                status: s,
                message: m,
                code: c,
                status_code: sc,
            } => {
                assert_eq!(s, status, "{message}");
                assert_eq!(m, message);
                assert_eq!(c.as_deref(), code, "{message}");
                assert_eq!(sc.as_deref(), status_code, "{message}");
            }
            other => panic!("{message}: expected Api error, got {other:?}"),
        };
        check(
            v.create_bucket("emb").await.unwrap_err(),
            409,
            "Bucket already exists",
            Some("ConflictException"),
            Some("409"),
        );
        check(
            v.from("emb").list_indexes(None).await.unwrap_err(),
            403,
            "service_role required",
            Some("Unauthorized"),
            Some("403"),
        );
        check(
            idx.query_vectors(QueryVectorsOptions::new(vec![1.0], 1))
                .await
                .unwrap_err(),
            502,
            "HTTP 502",
            None,
            None,
        );
        check(
            idx.delete_vectors(vec!["a".into()]).await.unwrap_err(),
            500,
            "HTTP 500",
            None,
            None,
        );
        check(
            idx.put_vectors(vec![VectorObject::new("a", vec![1.0])])
                .await
                .unwrap_err(),
            400,
            "dimension mismatch",
            None,
            None,
        );
    }

    #[test]
    fn option_builders_serialize_like_struct_literals() {
        let v = serde_json::to_value(
            ListVectorBucketsOptions::new()
                .prefix("e")
                .max_results(5)
                .next_token("t"),
        )
        .unwrap();
        assert_eq!(v, json!({"prefix": "e", "maxResults": 5, "nextToken": "t"}));
        let v = serde_json::to_value(
            ListIndexesOptions::new()
                .prefix("i")
                .max_results(2)
                .next_token("n"),
        )
        .unwrap();
        assert_eq!(v, json!({"prefix": "i", "maxResults": 2, "nextToken": "n"}));
        let v = serde_json::to_value(
            GetVectorsOptions::new(vec!["a".into()])
                .return_data(true)
                .return_metadata(false),
        )
        .unwrap();
        assert_eq!(
            v,
            json!({"keys": ["a"], "returnData": true, "returnMetadata": false})
        );
        let v = serde_json::to_value(
            ListVectorsOptions::new()
                .max_results(10)
                .next_token("n")
                .return_data(true)
                .return_metadata(true)
                .segment_count(4)
                .segment_index(1),
        )
        .unwrap();
        assert_eq!(
            v,
            json!({"maxResults": 10, "nextToken": "n", "returnData": true,
                   "returnMetadata": true, "segmentCount": 4, "segmentIndex": 1})
        );
        let q = QueryVectorsOptions::new(vec![1.0], 3).next_token("p");
        assert_eq!(q.next_token.as_deref(), Some("p"));
        let c = CreateIndexOptions::new("i", 3, "cosine")
            .data_type("float32")
            .metadata_configuration(
                MetadataConfiguration::new().non_filterable_metadata_keys(vec!["k".into()]),
            );
        assert_eq!(
            serde_json::to_value(&c).unwrap()["metadataConfiguration"],
            json!({"nonFilterableMetadataKeys": ["k"]})
        );
    }

    /// A 2xx answer that is not JSON is `null` for mutations but a
    /// deserialization error where a body is required.
    #[tokio::test]
    async fn non_json_success_bodies() {
        let server = MockServer::start().await;
        mock(
            &server,
            "DeleteVectorBucket",
            json!({"vectorBucketName": "emb"}),
            ResponseTemplate::new(200).set_body_raw(b"OK".to_vec(), "text/plain"),
        )
        .await;
        mock(
            &server,
            "GetVectorBucket",
            json!({"vectorBucketName": "emb"}),
            ResponseTemplate::new(200).set_body_raw(b"<html></html>".to_vec(), "text/html"),
        )
        .await;
        let v = StorageClient::new(&server.uri(), "k").unwrap().vectors();
        v.delete_bucket("emb").await.unwrap();
        assert!(matches!(
            v.get_bucket("emb").await.unwrap_err(),
            StorageError::Serialization(_)
        ));
    }
}
