//! Live integration smoke tests for `supabase-client-graphql` against a running
//! `supabase start` `pg_graphql` endpoint.
//!
//! Run with: `make live-graphql`

use supabase_client_core::{SupabaseClient, SupabaseConfig};
use supabase_client_graphql::SupabaseClientGraphqlExt;

const DEFAULT_SUPABASE_URL: &str = "http://127.0.0.1:64321";
const DEFAULT_SERVICE_ROLE_KEY: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZS1kZW1vIiwicm9sZSI6InNlcnZpY2Vfcm9sZSIsImV4cCI6MTk4MzgxMjk5Nn0.EGIM96RAZx35lJzdJsyH-qQwv8Hdp7fsn3W0YpN81IU";

fn supabase_url() -> String {
    std::env::var("SUPABASE_URL").unwrap_or_else(|_| DEFAULT_SUPABASE_URL.to_string())
}

fn service_role_key() -> String {
    std::env::var("SUPABASE_SERVICE_ROLE_KEY")
        .unwrap_or_else(|_| DEFAULT_SERVICE_ROLE_KEY.to_string())
}

#[tokio::test]
async fn live_graphql_typename_and_collection_query() {
    let client =
        SupabaseClient::new(SupabaseConfig::new(supabase_url(), service_role_key())).unwrap();
    let gql = client.graphql().expect("graphql client");

    // Introspection __typename works on every pg_graphql stack.
    let resp = gql
        .execute::<serde_json::Value>("{ __typename }", None, None)
        .await
        .expect("live GraphQL __typename failed");
    assert!(resp.errors.is_empty(), "GraphQL errors: {:?}", resp.errors);
    assert_eq!(
        resp.data
            .as_ref()
            .and_then(|d| d.get("__typename"))
            .and_then(|v| v.as_str()),
        Some("Query")
    );

    // Query seeded countriesCollection via typed collection builder.
    let countries = gql
        .collection("countriesCollection")
        .select(&["id", "name"])
        .first(5)
        .execute::<serde_json::Value>()
        .await
        .expect("live GraphQL countriesCollection query failed");
    assert!(
        !countries.edges.is_empty(),
        "expected seeded countries in pg_graphql"
    );
}
