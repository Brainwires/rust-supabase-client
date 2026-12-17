//! # supabase-client-query
//!
//! Query builder, filters, modifiers, and SQL/PostgREST execution for
//! the `supabase-client` crate family.
//!
//! Provides a fluent API for SELECT, INSERT, UPDATE, DELETE, UPSERT, and RPC
//! queries against Supabase, with 20+ filter methods and full modifier support.
//!
//! **Most users should depend on [`supabase-client-sdk`](https://crates.io/crates/supabase-client-sdk)
//! instead** and enable the `query` feature (on by default), which re-exports
//! this crate.
//!
//! ## Transport
//!
//! Queries made through a `SupabaseClient` use its configured transport
//! (`client.http()`: connection pool, global headers, timeout) and its
//! `RetryConfig`: `GET` / `HEAD` requests are retried on `503` / `520` and
//! network errors (but not timeouts) unless the query calls `.no_retry()`.
//! Mutations are sent once.
//!
//! ## Features
//!
//! - `direct-sql` — Execute queries directly against PostgreSQL via sqlx
//!   instead of going through PostgREST.

#![cfg_attr(docsrs, feature(doc_cfg))]
#![warn(missing_docs)]

/// Query execution backend (PostgREST or direct SQL).
pub mod backend;
/// Entry-point query builders created by `client.from(...)`.
pub mod builder;
/// `SELECT` builder returning CSV text.
pub mod csv_select;
/// `DELETE` query builder.
pub mod delete;
/// Row filters (`eq`, `in_`, `like`, `or`, ...).
pub mod filter;
/// `SELECT` builder returning a GeoJSON document.
pub mod geojson_select;
/// `INSERT` query builder.
pub mod insert;
/// Query modifiers (`order`, `limit`, `range`, `single`, ...).
pub mod modifier;
/// PostgREST OpenAPI specification retrieval (`GET /rest/v1/`).
pub mod openapi;
/// Translation of query parts into PostgREST URLs, headers and bodies.
pub mod postgrest;
/// Execution of queries over the PostgREST REST API.
pub mod postgrest_execute;
/// Remote procedure call (`rpc`) builders for Postgres functions.
pub mod rpc;
/// `SELECT` query builder.
pub mod select;
/// Server-evaluated timestamp/date sentinel ([`ServerTime`]) and `serde_time` helpers.
pub mod server_time;
/// Type-erased SQL parameters, filter conditions and query parts shared by all builders.
pub mod sql;
/// The [`Table`] trait mapping Rust types to database tables.
pub mod table;
/// Compile-time-checked column markers ([`Column`]).
pub mod typed_column;
/// `UPDATE` query builder.
pub mod update;
/// `UPSERT` (`INSERT ... ON CONFLICT`) query builder.
pub mod upsert;

#[cfg(feature = "direct-sql")]
/// Direct SQL execution through sqlx.
pub mod execute;
#[cfg(feature = "direct-sql")]
/// SQL generation for the direct SQL backend.
pub mod generate;

pub use backend::QueryBackend;
pub use builder::{QueryBuilder, TypedQueryBuilder};
pub use csv_select::{CsvFormat, CsvSelectBuilder};
pub use delete::DeleteBuilder;
pub use filter::{FilterCollector, Filterable};
pub use geojson_select::{GeoJsonFormat, GeoJsonSelectBuilder};
pub use insert::InsertBuilder;
pub use modifier::Modifiable;
pub use openapi::OpenApiBuilder;
pub use rpc::{RpcBuilder, RpcMethod, TypedRpcBuilder};
pub use select::{CsvResponse, FormattedResponse, GeoJsonResponse, SelectBuilder};
pub use server_time::{serde_time, ServerTime, ServerTimeFormat};
pub use table::{Table, TableInsert, TableUpdate};
pub use typed_column::{AnyColumn, Column, ColumnValue, FilterColumn, TypedEnum};
pub use update::UpdateBuilder;
pub use upsert::UpsertBuilder;

/// The `time` crate used by [`SqlParam`]'s date/time variants and their
/// [`IntoSqlParam`] impls, re-exported so callers need not match its version.
pub use time;

// User-facing value and option types of the query builder. The rest of
// `sql` (`SqlParts`, `ParamStore`, the filter enums, the validators) is an
// implementation detail: reachable through `sql::` for tests, `#[doc(hidden)]`.
pub use sql::{
    CountOption, ExplainFormat, ExplainOptions, IntoSqlParam, IsValue, NullsPosition,
    OrderDirection, PatternQuantifier, SqlParam, TextSearchType,
};

use serde::de::DeserializeOwned;
use serde_json::Value as JsonValue;
use std::sync::Arc;
use supabase_client_core::SupabaseClient;

/// Extension trait adding query builder methods to SupabaseClient.
pub trait SupabaseClientQueryExt {
    /// Start a dynamic (string-based) query on a table.
    #[allow(clippy::wrong_self_convention)]
    fn from(&self, table: &str) -> QueryBuilder;

    /// Start a typed query on a table using the Table trait.
    #[allow(clippy::wrong_self_convention)]
    fn from_typed<T: Table>(&self) -> TypedQueryBuilder<T>;

    /// Call a stored procedure/function with dynamic return.
    fn rpc(
        &self,
        function: &str,
        args: JsonValue,
    ) -> Result<RpcBuilder, supabase_client_core::SupabaseError>;

    /// Call a stored procedure/function with `GET`, sending the arguments as
    /// query parameters (for `STABLE` / `IMMUTABLE` functions). Same as
    /// `rpc(function, args)?.get()`.
    fn rpc_get(
        &self,
        function: &str,
        args: JsonValue,
    ) -> Result<RpcBuilder, supabase_client_core::SupabaseError> {
        self.rpc(function, args).map(RpcBuilder::get)
    }

    /// Call a stored procedure/function with typed return.
    fn rpc_typed<T>(
        &self,
        function: &str,
        args: JsonValue,
    ) -> Result<TypedRpcBuilder<T>, supabase_client_core::SupabaseError>
    where
        T: DeserializeOwned + Send;

    /// Fetch the OpenAPI description PostgREST publishes for the schema
    /// (`GET /rest/v1/` with `Accept: application/openapi+json`).
    fn openapi_spec(&self) -> OpenApiBuilder;
}

impl SupabaseClientQueryExt for SupabaseClient {
    fn from(&self, table: &str) -> QueryBuilder {
        let backend = make_backend(self);
        QueryBuilder::new(backend, self.schema().to_string(), table.to_string())
    }

    fn from_typed<T: Table>(&self) -> TypedQueryBuilder<T> {
        let backend = make_backend(self);
        let schema = if T::schema_name() != "public" {
            T::schema_name().to_string()
        } else {
            self.schema().to_string()
        };
        TypedQueryBuilder::new(backend, schema)
    }

    fn rpc(
        &self,
        function: &str,
        args: JsonValue,
    ) -> Result<RpcBuilder, supabase_client_core::SupabaseError> {
        let backend = make_backend(self);
        RpcBuilder::new(
            backend,
            self.schema().to_string(),
            function.to_string(),
            args,
        )
    }

    fn rpc_typed<T>(
        &self,
        function: &str,
        args: JsonValue,
    ) -> Result<TypedRpcBuilder<T>, supabase_client_core::SupabaseError>
    where
        T: DeserializeOwned + Send,
    {
        let backend = make_backend(self);
        TypedRpcBuilder::new(
            backend,
            self.schema().to_string(),
            function.to_string(),
            args,
        )
    }

    fn openapi_spec(&self) -> OpenApiBuilder {
        OpenApiBuilder::new(make_backend(self))
    }
}

/// Create a QueryBackend from a SupabaseClient.
///
/// If the `direct-sql` feature is enabled and a pool is available, uses DirectSql.
/// Otherwise, uses the REST backend (PostgREST) on the client's configured
/// transport (connection pool, global headers, timeout, retry policy),
/// carrying the client's user access token (set by `client.auth()` on
/// sign-in/refresh, or by [`SupabaseClient::set_access_token`]) as of when
/// the builder is created. A builder's own `.access_token(jwt)` overrides it.
fn make_backend(client: &SupabaseClient) -> QueryBackend {
    #[cfg(feature = "direct-sql")]
    {
        if let Some(pool) = client.pool_arc() {
            return QueryBackend::direct_sql(pool);
        }
    }

    QueryBackend::Rest {
        http: client.http().clone(),
        base_url: Arc::from(client.supabase_url()),
        api_key: Arc::from(client.api_key()),
        access_token: client.access_token().map(Arc::from),
        schema: client.schema().to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use supabase_client_core::SupabaseConfig;

    fn make_client() -> SupabaseClient {
        SupabaseClient::new(SupabaseConfig::new("http://localhost:54321", "test-key")).unwrap()
    }

    #[test]
    fn test_make_backend_uses_client_access_token() {
        let client = make_client();
        assert_eq!(make_backend(&client).access_token(), None);
        client.set_access_token("user-jwt");
        assert_eq!(make_backend(&client).access_token(), Some("user-jwt"));
        client.clear_access_token();
        assert_eq!(make_backend(&client).access_token(), None);
    }

    #[test]
    fn test_from_returns_query_builder() {
        let client = make_client();
        // client.from() should return a QueryBuilder which we can call select on
        let select_builder = client.from("users").select("*");
        assert_eq!(select_builder.parts.table, "users");
        assert_eq!(select_builder.parts.schema, "public");
        assert!(select_builder.parts.select_columns.is_none());
    }

    #[test]
    fn test_from_typed_returns_typed_query_builder() {
        // Minimal Table implementation for testing
        #[derive(Debug, Clone, serde::Deserialize)]
        struct MyTable {
            id: i32,
        }

        impl crate::table::Table for MyTable {
            fn table_name() -> &'static str {
                "my_table"
            }

            fn primary_key_columns() -> &'static [&'static str] {
                &["id"]
            }

            fn column_names() -> &'static [&'static str] {
                &["id"]
            }

            fn insertable_columns() -> &'static [&'static str] {
                &[]
            }

            fn field_to_column(field: &str) -> Option<&'static str> {
                match field {
                    "id" => Some("id"),
                    _ => None,
                }
            }

            fn column_to_field(column: &str) -> Option<&'static str> {
                match column {
                    "id" => Some("id"),
                    _ => None,
                }
            }

            fn bind_insert(&self) -> Vec<SqlParam> {
                vec![]
            }

            fn bind_update(&self) -> Vec<SqlParam> {
                vec![]
            }

            fn bind_primary_key(&self) -> Vec<SqlParam> {
                vec![SqlParam::I32(self.id)]
            }
        }

        let client = make_client();
        let select_builder = client.from_typed::<MyTable>().select();
        assert_eq!(select_builder.parts.table, "my_table");
        assert_eq!(select_builder.parts.schema, "public");
    }

    #[test]
    fn test_make_backend_creates_rest() {
        let client = make_client();
        let backend = make_backend(&client);
        match &backend {
            QueryBackend::Rest {
                base_url, schema, ..
            } => {
                assert_eq!(base_url.as_ref(), "http://localhost:54321");
                assert_eq!(schema, "public");
            }
            #[cfg(feature = "direct-sql")]
            _ => panic!("expected Rest backend"),
        }
    }
}
