//! Error types for `supabase-client-codegen`.

use thiserror::Error;

/// Errors returned while introspecting a Supabase/PostgreSQL schema or
/// generating typed Rust code.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum CodegenError {
    /// Failed to parse or interpret a PostgREST OpenAPI document.
    #[error("OpenAPI schema error: {0}")]
    OpenApi(String),

    /// The introspected schema is structurally invalid or unsupported.
    #[error("Invalid schema: {0}")]
    InvalidSchema(String),

    /// Failed to read a schema file or write generated Rust code.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Failed to fetch a schema over HTTP from PostgREST.
    #[error("HTTP / Supabase error: {0}")]
    Supabase(#[from] supabase_client_core::SupabaseError),

    /// Failed to introspect PostgreSQL directly.
    #[error("Database introspection error: {0}")]
    Database(String),

    /// Invalid CLI arguments or configuration.
    #[error("Invalid arguments: {0}")]
    InvalidArgs(String),
}
