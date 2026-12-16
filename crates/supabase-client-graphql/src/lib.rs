//! Supabase GraphQL client for `pg_graphql`.
//!
//! This crate provides a GraphQL client for querying Supabase's auto-generated
//! GraphQL API powered by the `pg_graphql` PostgreSQL extension. The endpoint
//! is at `POST /graphql/v1`.
//!
//! # Usage
//!
//! ```rust,no_run
//! use serde::Deserialize;
//! use serde_json::json;
//! use supabase_client_core::{SupabaseClient, SupabaseConfig};
//! use supabase_client_graphql::{GqlFilter, OrderByDirection, SupabaseClientGraphqlExt};
//!
//! #[derive(Deserialize)]
//! struct BlogRow { id: i32, title: String }
//!
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! let client = SupabaseClient::new(SupabaseConfig::new(
//!     "https://your-project.supabase.co",
//!     "your-anon-key",
//! ))?;
//! let graphql = client.graphql()?;
//!
//! // Collection query with builder
//! let connection = graphql.collection("blogCollection")
//!     .select(&["id", "title", "createdAt"])
//!     .filter(GqlFilter::eq("status", json!("published")))
//!     .order_by("createdAt", OrderByDirection::DescNullsLast)
//!     .first(10)
//!     .execute::<BlogRow>().await?;
//!
//! // Insert mutation
//! let result = graphql.insert_into("blogCollection")
//!     .objects(vec![json!({"title": "New Post"})])
//!     .returning(&["id", "title"])
//!     .execute::<BlogRow>().await?;
//! # let _ = (connection, result);
//! # Ok(())
//! # }
//! ```
//!
//! # Values, enums and JSON columns
//!
//! The builders never inline data values into the query document. Filter
//! operands, `set` values and inserted objects are sent as typed GraphQL
//! variables (`$filter: <Type>Filter`, `$set: <Type>UpdateInput!`,
//! `$objects: [<Type>InsertInput!]!`), so:
//!
//! - enum columns take plain strings (`json!({"status": "PUBLISHED"})`);
//! - `json`/`jsonb` columns take a JSON *string*, as pg_graphql's `JSON`
//!   scalar requires; use [`json_scalar`] to encode one.
//!
//! `<Type>` defaults to the collection name without `Collection`
//! (`blogCollection` -> `blog`, pg_graphql's default for lower-case tables).
//! Call `.type_name("Blog")` on the builder when the table's GraphQL type
//! name differs (quoted mixed-case table names, `inflect_names`, or a
//! `@graphql({"name": ...})` comment).
//!
//! # Nested selections
//!
//! Use [`Field`] trees with `select_fields` / `returning_fields` to select
//! to-one relationships (`Field::object`) and to-many relationships
//! (`Field::collection`).

#![cfg_attr(docsrs, feature(doc_cfg))]
#![warn(missing_docs)]

/// The [`GraphqlClient`] that sends requests to `/graphql/v1`.
pub mod client;
/// Error types.
pub mod error;
/// Filters for collection queries and mutations.
pub mod filter;
/// Insert, update and delete mutation builders.
pub mod mutation;
/// Ordering of collection results.
pub mod order;
/// The collection query builder.
pub mod query;
pub(crate) mod render;
/// Field selections for queries and mutations.
pub mod selection;
/// Response types such as connections and mutation results.
pub mod types;

// Re-exports for convenient access
pub use client::GraphqlClient;
pub use error::{GraphqlApiError, GraphqlError};
pub use filter::{FilterOp, GqlFilter, IsValue};
pub use mutation::{MutationBuilder, MutationKind};
pub use order::OrderByDirection;
pub use query::QueryBuilder;
pub use selection::Field;
pub use types::*;

use supabase_client_core::SupabaseClient;

/// Extension trait to create a [`GraphqlClient`] from a [`SupabaseClient`].
///
/// # Example
/// ```rust,no_run
/// use serde::Deserialize;
/// use supabase_client_core::{SupabaseClient, SupabaseConfig};
/// use supabase_client_graphql::SupabaseClientGraphqlExt;
///
/// #[derive(Deserialize)]
/// struct BlogRow { id: i32, title: String }
///
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// let client = SupabaseClient::new(SupabaseConfig::new(
///     "https://your-project.supabase.co",
///     "your-anon-key",
/// ))?;
/// let graphql = client.graphql()?;
/// let response = graphql.collection("blogCollection")
///     .select(&["id", "title"])
///     .first(10)
///     .execute::<BlogRow>().await?;
/// # let _ = response;
/// # Ok(())
/// # }
/// ```
pub trait SupabaseClientGraphqlExt {
    /// Create a [`GraphqlClient`] from the client's configuration.
    ///
    /// Requires `supabase_url` and `supabase_key` to be set in the config.
    /// The GraphQL client follows the client's access token
    /// ([`SupabaseClient::access_token_handle`]), so after signing in with
    /// `client.auth()` requests carry the user's JWT.
    fn graphql(&self) -> Result<GraphqlClient, GraphqlError>;
}

impl SupabaseClientGraphqlExt for SupabaseClient {
    fn graphql(&self) -> Result<GraphqlClient, GraphqlError> {
        Ok(GraphqlClient::with_http_client(
            self.supabase_url(),
            self.api_key(),
            self.http().clone(),
        )?
        .with_session_token(self.access_token_handle()))
    }
}
