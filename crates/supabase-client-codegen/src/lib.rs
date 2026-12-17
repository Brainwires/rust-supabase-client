//! # supabase-client-codegen
//!
//! Schema introspection and typed Rust code generator (`cargo-supabase gen types`)
//! for the `supabase-client` crate family.
//!
//! Closes the `supabase gen types typescript` developer-experience gap for Rust
//! applications by introspecting either:
//!
//! 1. **PostgREST OpenAPI spec (`GET /rest/v1/`)** — works with just your project
//!    URL and API key (no database password required), or offline from a saved
//!    OpenAPI JSON file.
//! 2. **Direct PostgreSQL `information_schema` / `pg_catalog`** (behind the
//!    `postgres` feature) — full fidelity for custom enums, generated columns,
//!    foreign keys, and stored procedures.
//!
//! ## What It Generates
//!
//! - `#[derive(Table)]` row structs (`City`) with primary-key and column attributes
//!   plus PostgREST-compatible `serde_time` annotations for `timestamptz` /
//!   `timestamp` / `date` / `time` columns.
//! - Typed `INSERT` (`CityInsert`) and partial `UPDATE` (`CityUpdate`) structs
//!   implementing [`TableInsert`](supabase_client_query::TableInsert) /
//!   [`TableUpdate`](supabase_client_query::TableUpdate) with
//!   [`ServerTime`](supabase_client_query::ServerTime) (`ServerTime::Now`) on
//!   date/timestamp columns.
//! - PostgreSQL enum types implementing [`IntoSqlParam`](supabase_client_query::IntoSqlParam)
//!   and [`TypedEnum`](supabase_client_query::TypedEnum).
//! - Compile-time-checked column marker modules (`cities::country_id`), so
//!   `.eq(cities::country_id, 1)` checks both table ownership and value type at
//!   compile time.
//! - Embedded relation structs (`CityWithRelations`) for PostgREST nested selects.
//! - Typed RPC wrapper functions (`rpc::cities_by_country(&client, &args)`).
//!
//! ## Using from `build.rs`
//!
//! ```rust,no_run
//! use supabase_client_codegen::{CodegenConfig, generate_from_openapi_file_to_file};
//!
//! generate_from_openapi_file_to_file(
//!     "supabase/openapi.json",
//!     "public",
//!     "src/generated_db.rs",
//!     &CodegenConfig::default(),
//! )
//! .expect("codegen failed");
//! ```

#![forbid(unsafe_code)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![warn(missing_docs)]

/// CLI argument parsing for `cargo-supabase gen types`.
pub mod cli;
/// Error types.
pub mod error;
/// Rust source code generator.
pub mod generator;
/// Deterministic Rust identifier sanitization and singularization.
pub mod ident;
/// Direct PostgreSQL `information_schema` / `pg_catalog` introspection.
pub mod introspect_pg;
/// PostgREST Swagger 2.0 / OpenAPI 3.0 schema parser.
pub mod openapi;
/// Canonical introspected schema intermediate representation (IR).
pub mod schema;

use std::path::Path;

use serde_json::Value as JsonValue;
use supabase_client_core::{SupabaseClient, SupabaseConfig};
use supabase_client_query::SupabaseClientQueryExt;

pub use error::CodegenError;
pub use generator::{generate_rust, CodegenConfig};
pub use ident::{
    escape_rust_ident, is_non_raw_keyword, is_rust_keyword, sanitize_pascal_ident,
    sanitize_snake_ident, singularize,
};
pub use openapi::{parse_openapi_json, parse_openapi_value};
pub use schema::{
    ColumnSpec, DatabaseSchema, EnumSpec, ForeignKeySpec, FunctionArgSpec, FunctionSpec, PgType,
    SchemaSpec, TableSpec,
};

/// Generate Rust source code from a PostgREST OpenAPI JSON string.
pub fn generate_from_openapi_json(
    openapi_json: &str,
    schema_name: &str,
    config: &CodegenConfig,
) -> Result<String, CodegenError> {
    let db = parse_openapi_json(openapi_json, schema_name)?;
    Ok(generate_rust(&db, config))
}

/// Generate Rust source code from a parsed PostgREST OpenAPI [`serde_json::Value`].
pub fn generate_from_openapi_value(
    doc: &JsonValue,
    schema_name: &str,
    config: &CodegenConfig,
) -> Result<String, CodegenError> {
    let db = parse_openapi_value(doc, schema_name)?;
    Ok(generate_rust(&db, config))
}

/// Read a PostgREST OpenAPI JSON file from disk and generate Rust source code.
pub fn generate_from_openapi_file(
    path: impl AsRef<Path>,
    schema_name: &str,
    config: &CodegenConfig,
) -> Result<String, CodegenError> {
    let raw = std::fs::read_to_string(path)?;
    generate_from_openapi_json(&raw, schema_name, config)
}

/// Convenience helper for `build.rs`: read an OpenAPI JSON file, generate Rust
/// code, and write it to `out_path` only when the generated contents changed
/// (preventing unnecessary rebuilds).
pub fn generate_from_openapi_file_to_file(
    openapi_path: impl AsRef<Path>,
    schema_name: &str,
    out_path: impl AsRef<Path>,
    config: &CodegenConfig,
) -> Result<(), CodegenError> {
    let code = generate_from_openapi_file(openapi_path, schema_name, config)?;
    write_generated_file(out_path, &code)
}

/// Fetch PostgREST OpenAPI spec(s) from a live Supabase project (`GET /rest/v1/`)
/// for each schema in `schemas` and generate Rust source code.
pub async fn generate_from_url(
    supabase_url: &str,
    api_key: &str,
    schemas: &[String],
    config: &CodegenConfig,
) -> Result<String, CodegenError> {
    let client = SupabaseClient::new(SupabaseConfig::new(supabase_url, api_key))?;
    let target_schemas: Vec<String> = if schemas.is_empty() {
        vec!["public".to_string()]
    } else {
        schemas.to_vec()
    };

    let mut merged = DatabaseSchema::default();
    for schema_name in &target_schemas {
        let doc = client.openapi_spec().schema(schema_name).execute().await?;
        let parsed = parse_openapi_value(&doc, schema_name)?;
        merged.schemas.extend(parsed.schemas);
    }
    Ok(generate_rust(&merged, config))
}

/// Connect directly to a PostgreSQL database URL, introspect `schemas` via
/// `information_schema` and `pg_catalog`, and generate Rust source code.
#[cfg(feature = "postgres")]
#[cfg_attr(docsrs, doc(cfg(feature = "postgres")))]
pub async fn generate_from_database_url(
    database_url: &str,
    schemas: &[String],
    config: &CodegenConfig,
) -> Result<String, CodegenError> {
    let target_schemas: Vec<String> = if schemas.is_empty() {
        vec!["public".to_string()]
    } else {
        schemas.to_vec()
    };
    let pool = sqlx::PgPool::connect(database_url)
        .await
        .map_err(|e| CodegenError::Database(e.to_string()))?;
    let db = introspect_pg::introspect_postgres(&pool, &target_schemas).await?;
    Ok(generate_rust(&db, config))
}

/// Write `contents` to `path`, creating parent directories as needed and
/// skipping the write if the file already has identical contents (ideal for
/// `build.rs` mtime preservation).
pub fn write_generated_file(path: impl AsRef<Path>, contents: &str) -> Result<(), CodegenError> {
    let path = path.as_ref();
    if let Ok(existing) = std::fs::read_to_string(path) {
        if existing == contents {
            return Ok(());
        }
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(path, contents)?;
    Ok(())
}
