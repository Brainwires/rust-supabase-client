//! Supabase Storage HTTP client.
//!
//! This crate provides an HTTP client for the Supabase Storage API.
//! It communicates with Storage REST endpoints at `/storage/v1/...`.
//!
//! # Usage
//!
//! ```no_run
//! use supabase_client_core::{SupabaseClient, SupabaseConfig};
//! use supabase_client_storage::{BucketOptions, FileOptions, SupabaseClientStorageExt};
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! # let data: Vec<u8> = Vec::new();
//! let config = SupabaseConfig::new("https://your-project.supabase.co", "your-anon-key");
//! let client = SupabaseClient::new(config)?;
//! let storage = client.storage()?;
//!
//! // Bucket operations
//! let buckets = storage.list_buckets().await?;
//! storage.create_bucket("photos", BucketOptions::new().public(true)).await?;
//!
//! // File operations
//! let file_api = storage.from("photos");
//! file_api.upload("photo.png", data, FileOptions::new().content_type("image/png")).await?;
//! let bytes = file_api.download("photo.png").await?;
//! # Ok(()) }
//! ```

#![cfg_attr(docsrs, feature(doc_cfg))]
#![warn(missing_docs)]

pub mod analytics;
/// Bucket-scoped file API ([`StorageBucketApi`]): upload, download, list, copy/move, remove and URL generation.
pub mod bucket_api;
/// Storage HTTP client ([`StorageClient`]): bucket management and the entry point to the other storage APIs.
pub mod client;
/// Storage error types.
pub mod error;
mod path;
#[cfg(not(target_arch = "wasm32"))]
#[cfg_attr(docsrs, doc(cfg(not(target_arch = "wasm32"))))]
pub mod resumable;
mod retry;
#[cfg(not(target_arch = "wasm32"))]
#[cfg_attr(docsrs, doc(cfg(not(target_arch = "wasm32"))))]
pub mod stream;
/// Request and response types shared by the storage APIs.
pub mod types;
pub mod vectors;

// Re-exports for convenient access
pub use analytics::{
    AnalyticBucket, AnalyticsCatalog, CommitTableResponse, CreateTableRequest,
    ListAnalyticsBucketsOptions, ListNamespacesOptions, ListNamespacesResponse, ListTablesOptions,
    ListTablesResponse, LoadTableResult, NamespaceMetadata, StorageAnalyticsClient,
    TableIdentifier, UpdateNamespacePropertiesResponse,
};
pub use bucket_api::StorageBucketApi;
pub use client::StorageClient;
pub use error::{StorageApiErrorResponse, StorageError};
#[cfg(not(target_arch = "wasm32"))]
pub use resumable::{ResumableUpload, ResumableUploadResult, TUS_CHUNK_SIZE};
#[cfg(not(target_arch = "wasm32"))]
pub use stream::ByteStream;
pub use types::*;
pub use vectors::{StorageVectorsClient, VectorBucketScope, VectorIndexScope};

use supabase_client_core::SupabaseClient;

/// Extension trait to create a [`StorageClient`] from a [`SupabaseClient`].
///
/// # Example
/// ```no_run
/// use supabase_client_core::{SupabaseClient, SupabaseConfig};
/// use supabase_client_storage::SupabaseClientStorageExt;
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let config = SupabaseConfig::new("https://your-project.supabase.co", "your-anon-key");
/// let client = SupabaseClient::new(config)?;
/// let storage = client.storage()?;
/// let buckets = storage.list_buckets().await?;
/// # Ok(()) }
/// ```
pub trait SupabaseClientStorageExt {
    /// Create a [`StorageClient`] from the client's configuration.
    ///
    /// Requires `supabase_url` and `supabase_key` to be set in the config.
    fn storage(&self) -> Result<StorageClient, StorageError>;
}

impl SupabaseClientStorageExt for SupabaseClient {
    /// The returned client follows the `SupabaseClient`'s access token, so
    /// once the auth client from `client.auth()` has a session, storage
    /// requests carry the user's JWT.
    fn storage(&self) -> Result<StorageClient, StorageError> {
        Ok(StorageClient::with_http_client(
            self.supabase_url(),
            self.api_key(),
            self.http().clone(),
        )?
        .with_session_token(self.access_token_handle()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use supabase_client_core::config::SupabaseConfig;

    #[test]
    fn test_storage_extension_trait() {
        let config = SupabaseConfig::new("http://localhost:54321", "test-key");
        let client = SupabaseClient::new(config).unwrap();
        let storage = client.storage();
        assert!(storage.is_ok());
        let storage = storage.unwrap();
        assert_eq!(storage.base_url().path(), "/storage/v1");
    }
}
