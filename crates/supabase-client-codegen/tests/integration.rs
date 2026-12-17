//! Live integration tests for `supabase-client-codegen` against a running
//! `supabase start` stack (PostgreSQL + PostgREST OpenAPI).
//!
//! Run with: `make live-codegen`

use supabase_client_codegen::{generate_from_url, CodegenConfig};

const DEFAULT_SUPABASE_URL: &str = "http://127.0.0.1:64321";
const DEFAULT_SERVICE_ROLE_KEY: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZS1kZW1vIiwicm9sZSI6InNlcnZpY2Vfcm9sZSIsImV4cCI6MTk4MzgxMjk5Nn0.EGIM96RAZx35lJzdJsyH-qQwv8Hdp7fsn3W0YpN81IU";
const DEFAULT_DB_URL: &str = "postgres://postgres:postgres@127.0.0.1:64322/postgres";

fn supabase_url() -> String {
    std::env::var("SUPABASE_URL").unwrap_or_else(|_| DEFAULT_SUPABASE_URL.to_string())
}

fn service_role_key() -> String {
    std::env::var("SUPABASE_SERVICE_ROLE_KEY")
        .unwrap_or_else(|_| DEFAULT_SERVICE_ROLE_KEY.to_string())
}

#[cfg(feature = "postgres")]
fn database_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| DEFAULT_DB_URL.to_string())
}

#[tokio::test]
async fn live_codegen_from_postgrest_openapi() {
    let code = generate_from_url(
        &supabase_url(),
        &service_role_key(),
        &["public".to_string()],
        &CodegenConfig::default(),
    )
    .await
    .expect("live OpenAPI codegen failed");

    assert!(code.contains("pub struct City {"), "missing City struct");
    assert!(
        code.contains("pub struct Country {"),
        "missing Country struct"
    );
    assert!(
        code.contains("pub mod cities {"),
        "missing cities column module"
    );
    assert!(code.contains("pub mod rpc {"), "missing rpc module");
}

#[cfg(feature = "postgres")]
#[tokio::test]
async fn live_codegen_from_postgres_information_schema() {
    let code = supabase_client_codegen::generate_from_database_url(
        &database_url(),
        &["public".to_string()],
        &CodegenConfig::default(),
    )
    .await
    .expect("live PostgreSQL introspection codegen failed");

    assert!(code.contains("pub struct City {"), "missing City struct");
    assert!(
        code.contains("pub struct Country {"),
        "missing Country struct"
    );
    assert!(
        code.contains("pub struct CityInsert {"),
        "missing CityInsert struct"
    );
    assert!(
        code.contains("pub struct CityUpdate {"),
        "missing CityUpdate struct"
    );
    assert!(
        code.contains("pub mod cities {"),
        "missing cities column module"
    );
    assert!(code.contains("pub mod rpc {"), "missing rpc module");
}
