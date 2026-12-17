//! Integration tests for the PostgREST REST API backend.
//!
//! These tests require a running local Supabase instance started via `supabase start`.
//! They test the query builder against PostgREST (the default REST backend).
//!
//! The tests use the `cities` and `countries` tables in the local Supabase instance.
//! See supabase/migrations/ for table setup.
//!
//! Run with: cargo test -p supabase-client-query --test rest_integration

use serde::Deserialize;
use serde_json::json;
use serial_test::serial;
use supabase_client_core::{SupabaseClient, SupabaseConfig};
use supabase_client_query::{
    CountOption, Filterable, IsValue, Modifiable, OrderDirection, SupabaseClientQueryExt,
};

const SUPABASE_URL: &str = "http://127.0.0.1:64321";
const SERVICE_ROLE_KEY: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZS1kZW1vIiwicm9sZSI6InNlcnZpY2Vfcm9sZSIsImV4cCI6MTk4MzgxMjk5Nn0.EGIM96RAZx35lJzdJsyH-qQwv8Hdp7fsn3W0YpN81IU";

fn supabase_url() -> String {
    std::env::var("SUPABASE_URL").unwrap_or_else(|_| SUPABASE_URL.to_string())
}

fn api_key() -> String {
    std::env::var("SUPABASE_SERVICE_ROLE_KEY").unwrap_or_else(|_| SERVICE_ROLE_KEY.to_string())
}

fn create_client() -> SupabaseClient {
    // Use service_role key to bypass RLS for testing
    let config = SupabaseConfig::new(supabase_url(), api_key());
    SupabaseClient::new(config).expect("Failed to create REST client")
}

/// Reset test data atomically via the `reset_test_data` SQL function.
/// This runs as a single transaction, eliminating race conditions
/// and duplicate-key errors when tests run in parallel.
async fn reset_data(client: &SupabaseClient) {
    let resp = client
        .rpc("reset_test_data", json!({}))
        .unwrap()
        .execute()
        .await;
    assert!(resp.is_ok(), "reset_test_data RPC failed: {:?}", resp.error);
}

// ============================================================
// SELECT TESTS
// ============================================================

#[tokio::test]
#[serial]
async fn rest_select_all() {
    let client = create_client();
    reset_data(&client).await;

    let resp = client.from("cities").select("*").execute().await;
    assert!(resp.is_ok(), "select_all failed: {:?}", resp.error);
    let rows = resp.into_result().unwrap();
    assert_eq!(rows.len(), 5);
}

#[tokio::test]
#[serial]
async fn rest_select_specific_columns() {
    let client = create_client();
    reset_data(&client).await;

    let resp = client
        .from("cities")
        .select("name, population")
        .execute()
        .await;
    assert!(resp.is_ok(), "select_columns failed: {:?}", resp.error);
    let rows = resp.into_result().unwrap();
    assert_eq!(rows.len(), 5);
    let first = &rows[0];
    assert!(first.contains("name"));
    assert!(first.contains("population"));
}

#[tokio::test]
#[serial]
async fn rest_select_with_eq_filter() {
    let client = create_client();
    reset_data(&client).await;

    let resp = client
        .from("cities")
        .select("*")
        .eq("name", "Tokyo")
        .execute()
        .await;
    assert!(resp.is_ok(), "eq filter failed: {:?}", resp.error);
    let rows = resp.into_result().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get_as::<String>("name").unwrap(), "Tokyo");
}

#[tokio::test]
#[serial]
async fn rest_select_with_neq_filter() {
    let client = create_client();
    reset_data(&client).await;

    let resp = client
        .from("cities")
        .select("*")
        .neq("name", "Tokyo")
        .execute()
        .await;
    assert!(resp.is_ok(), "neq filter failed: {:?}", resp.error);
    let rows = resp.into_result().unwrap();
    assert_eq!(rows.len(), 4);
}

#[tokio::test]
#[serial]
async fn rest_select_with_gt_filter() {
    let client = create_client();
    reset_data(&client).await;

    let resp = client
        .from("cities")
        .select("*")
        .gt("population", 1000000_i64)
        .execute()
        .await;
    assert!(resp.is_ok(), "gt filter failed: {:?}", resp.error);
    let rows = resp.into_result().unwrap();
    // Auckland (1.6M), Sydney (5.3M), Tokyo (13.9M)
    assert_eq!(rows.len(), 3);
}

#[tokio::test]
#[serial]
async fn rest_select_with_gte_lte_filter() {
    let client = create_client();
    reset_data(&client).await;

    let resp = client
        .from("cities")
        .select("*")
        .gte("population", 453000_i64)
        .lte("population", 5312000_i64)
        .execute()
        .await;
    assert!(resp.is_ok(), "gte/lte filter failed: {:?}", resp.error);
    let rows = resp.into_result().unwrap();
    // Auckland (1.6M), Canberra (453K), Sydney (5.3M)
    assert_eq!(rows.len(), 3);
}

#[tokio::test]
#[serial]
async fn rest_select_with_like_filter() {
    let client = create_client();
    reset_data(&client).await;

    let resp = client
        .from("cities")
        .select("*")
        .like("name", "%land%")
        .execute()
        .await;
    assert!(resp.is_ok(), "like filter failed: {:?}", resp.error);
    let rows = resp.into_result().unwrap();
    // Auckland
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get_as::<String>("name").unwrap(), "Auckland");
}

#[tokio::test]
#[serial]
async fn rest_select_with_ilike_filter() {
    let client = create_client();
    reset_data(&client).await;

    let resp = client
        .from("cities")
        .select("*")
        .ilike("name", "%LAND%")
        .execute()
        .await;
    assert!(resp.is_ok(), "ilike filter failed: {:?}", resp.error);
    let rows = resp.into_result().unwrap();
    assert_eq!(rows.len(), 1);
}

#[tokio::test]
#[serial]
async fn rest_select_with_in_filter() {
    let client = create_client();
    reset_data(&client).await;

    let resp = client
        .from("cities")
        .select("*")
        .in_("name", vec!["Tokyo", "Sydney"])
        .execute()
        .await;
    assert!(resp.is_ok(), "in filter failed: {:?}", resp.error);
    let rows = resp.into_result().unwrap();
    assert_eq!(rows.len(), 2);
}

#[tokio::test]
#[serial]
async fn rest_select_with_is_filter() {
    let client = create_client();
    reset_data(&client).await;

    let resp = client
        .from("cities")
        .select("*")
        .is("is_capital", IsValue::True)
        .execute()
        .await;
    assert!(resp.is_ok(), "is filter failed: {:?}", resp.error);
    let rows = resp.into_result().unwrap();
    // Wellington, Canberra, Tokyo
    assert_eq!(rows.len(), 3);
}

#[tokio::test]
#[serial]
async fn rest_select_with_order() {
    let client = create_client();
    reset_data(&client).await;

    let resp = client
        .from("cities")
        .select("name")
        .order("name", OrderDirection::Ascending)
        .execute()
        .await;
    assert!(resp.is_ok(), "order failed: {:?}", resp.error);
    let rows = resp.into_result().unwrap();
    let names: Vec<String> = rows
        .iter()
        .map(|r| r.get_as::<String>("name").unwrap())
        .collect();
    assert_eq!(
        names,
        vec!["Auckland", "Canberra", "Sydney", "Tokyo", "Wellington"]
    );
}

#[tokio::test]
#[serial]
async fn rest_select_with_order_desc() {
    let client = create_client();
    reset_data(&client).await;

    let resp = client
        .from("cities")
        .select("name")
        .order("name", OrderDirection::Descending)
        .execute()
        .await;
    assert!(resp.is_ok(), "order desc failed: {:?}", resp.error);
    let rows = resp.into_result().unwrap();
    let names: Vec<String> = rows
        .iter()
        .map(|r| r.get_as::<String>("name").unwrap())
        .collect();
    assert_eq!(
        names,
        vec!["Wellington", "Tokyo", "Sydney", "Canberra", "Auckland"]
    );
}

#[tokio::test]
#[serial]
async fn rest_select_with_limit() {
    let client = create_client();
    reset_data(&client).await;

    let resp = client
        .from("cities")
        .select("*")
        .order("name", OrderDirection::Ascending)
        .limit(2)
        .execute()
        .await;
    assert!(resp.is_ok(), "limit failed: {:?}", resp.error);
    let rows = resp.into_result().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].get_as::<String>("name").unwrap(), "Auckland");
    assert_eq!(rows[1].get_as::<String>("name").unwrap(), "Canberra");
}

#[tokio::test]
#[serial]
async fn rest_select_with_range() {
    let client = create_client();
    reset_data(&client).await;

    let resp = client
        .from("cities")
        .select("name")
        .order("name", OrderDirection::Ascending)
        .range(1, 3) // rows 2-4 (offset 1, limit 3)
        .execute()
        .await;
    assert!(resp.is_ok(), "range failed: {:?}", resp.error);
    let rows = resp.into_result().unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].get_as::<String>("name").unwrap(), "Canberra");
    assert_eq!(rows[1].get_as::<String>("name").unwrap(), "Sydney");
    assert_eq!(rows[2].get_as::<String>("name").unwrap(), "Tokyo");
}

#[tokio::test]
#[serial]
async fn rest_select_single() {
    let client = create_client();
    reset_data(&client).await;

    let resp = client
        .from("cities")
        .select("*")
        .eq("name", "Tokyo")
        .single()
        .execute()
        .await;
    assert!(resp.is_ok(), "single failed: {:?}", resp.error);
    let city = resp.into_single().unwrap();
    assert_eq!(city.get_as::<String>("name").unwrap(), "Tokyo");
}

#[tokio::test]
#[serial]
async fn rest_select_with_count() {
    let client = create_client();
    reset_data(&client).await;

    let resp = client.from("cities").select("*").count().execute().await;
    assert!(resp.is_ok(), "count failed: {:?}", resp.error);
    assert_eq!(resp.count, Some(5));
}

// ============================================================
// INSERT TESTS
// ============================================================

#[tokio::test]
#[serial]
async fn rest_insert_single_row() {
    let client = create_client();
    reset_data(&client).await;

    // Get a country_id first
    let nz = client
        .from("countries")
        .select("id")
        .eq("name", "New Zealand")
        .single()
        .execute()
        .await;
    let nz_id = nz.into_single().unwrap().get_as::<i64>("id").unwrap();

    let resp = client
        .from("cities")
        .insert(supabase_client_core::row![
            ("name", "Christchurch"),
            ("country_id", nz_id),
            ("population", 380000_i64)
        ])
        .select()
        .execute()
        .await;
    assert!(resp.is_ok(), "insert failed: {:?}", resp.error);
    let rows = resp.into_result().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get_as::<String>("name").unwrap(), "Christchurch");
}

#[tokio::test]
#[serial]
async fn rest_insert_many_rows() {
    let client = create_client();
    reset_data(&client).await;

    let nz = client
        .from("countries")
        .select("id")
        .eq("name", "New Zealand")
        .single()
        .execute()
        .await;
    let nz_id = nz.into_single().unwrap().get_as::<i64>("id").unwrap();

    let rows = vec![
        supabase_client_core::row![
            ("name", "Queenstown"),
            ("country_id", nz_id),
            ("population", 15000_i64)
        ],
        supabase_client_core::row![
            ("name", "Rotorua"),
            ("country_id", nz_id),
            ("population", 58000_i64)
        ],
    ];
    let resp = client
        .from("cities")
        .insert_many(rows)
        .select()
        .execute()
        .await;
    assert!(resp.is_ok(), "insert_many failed: {:?}", resp.error);
    let data = resp.into_result().unwrap();
    assert_eq!(data.len(), 2);
}

// ============================================================
// UPDATE TESTS
// ============================================================

#[tokio::test]
#[serial]
async fn rest_update_with_filter() {
    let client = create_client();
    reset_data(&client).await;

    let resp = client
        .from("cities")
        .update(supabase_client_core::row![("name", "Middle Earth")])
        .eq("name", "Wellington")
        .select()
        .execute()
        .await;
    assert!(resp.is_ok(), "update failed: {:?}", resp.error);
    let rows = resp.into_result().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get_as::<String>("name").unwrap(), "Middle Earth");
}

// ============================================================
// DELETE TESTS
// ============================================================

#[tokio::test]
#[serial]
async fn rest_delete_with_filter() {
    let client = create_client();
    reset_data(&client).await;

    let resp = client
        .from("cities")
        .delete()
        .eq("name", "Tokyo")
        .select()
        .execute()
        .await;
    assert!(resp.is_ok(), "delete failed: {:?}", resp.error);
    let rows = resp.into_result().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get_as::<String>("name").unwrap(), "Tokyo");

    // Verify deletion
    let check = client.from("cities").select("*").execute().await;
    assert_eq!(check.into_result().unwrap().len(), 4);
}

// ============================================================
// UPSERT TESTS
// ============================================================

#[tokio::test]
#[serial]
async fn rest_upsert_insert_new() {
    let client = create_client();
    reset_data(&client).await;

    let nz = client
        .from("countries")
        .select("id")
        .eq("name", "New Zealand")
        .single()
        .execute()
        .await;
    let nz_id = nz.into_single().unwrap().get_as::<i64>("id").unwrap();

    // Insert a new city via upsert (name is unique if we set it up that way)
    let resp = client
        .from("cities")
        .upsert(supabase_client_core::row![
            ("name", "Dunedin"),
            ("country_id", nz_id),
            ("population", 130000_i64),
            ("is_capital", false)
        ])
        .select()
        .execute()
        .await;
    assert!(resp.is_ok(), "upsert insert failed: {:?}", resp.error);
    let rows = resp.into_result().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get_as::<String>("name").unwrap(), "Dunedin");
}

// ============================================================
// RPC TESTS
// ============================================================

#[tokio::test]
#[serial]
async fn rest_rpc_call() {
    let client = create_client();
    reset_data(&client).await;

    let nz = client
        .from("countries")
        .select("id")
        .eq("name", "New Zealand")
        .single()
        .execute()
        .await;
    let nz_id = nz.into_single().unwrap().get_as::<i64>("id").unwrap();

    let resp = client
        .rpc("get_cities_by_country", json!({"p_country_id": nz_id}))
        .unwrap()
        .execute()
        .await;
    assert!(resp.is_ok(), "rpc failed: {:?}", resp.error);
    let rows = resp.into_result().unwrap();
    assert_eq!(rows.len(), 2); // Auckland and Wellington
}

#[tokio::test]
#[serial]
async fn rest_rpc_scalar() {
    let client = create_client();

    let resp = client
        .rpc("add_numbers", json!({"a": 3, "b": 7}))
        .unwrap()
        .execute()
        .await;
    assert!(resp.is_ok(), "rpc scalar failed: {:?}", resp.error);
    let rows = resp.into_result().unwrap();
    assert_eq!(rows.len(), 1);
    // PostgREST returns bare scalar `10`; parser wraps it as {"add_numbers": 10}
    assert_eq!(rows[0].get_as::<i64>("add_numbers").unwrap(), 10);
}

// ============================================================
// TYPED QUERY TESTS (Deserialize only, no sqlx::FromRow needed)
// ============================================================

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct CityRest {
    pub name: String,
    pub population: Option<i64>,
    pub is_capital: Option<bool>,
}

#[tokio::test]
#[serial]
async fn rest_typed_rpc() {
    let client = create_client();
    reset_data(&client).await;

    let nz = client
        .from("countries")
        .select("id")
        .eq("name", "New Zealand")
        .single()
        .execute()
        .await;
    let nz_id = nz.into_single().unwrap().get_as::<i64>("id").unwrap();

    let resp = client
        .rpc_typed::<CityRest>("get_cities_by_country", json!({"p_country_id": nz_id}))
        .unwrap()
        .execute()
        .await;
    assert!(resp.is_ok(), "typed rpc failed: {:?}", resp.error);
    let cities = resp.into_result().unwrap();
    assert_eq!(cities.len(), 2);
    assert!(cities.iter().any(|c| c.name == "Auckland"));
    assert!(cities.iter().any(|c| c.name == "Wellington"));
}

// ============================================================
// CSV FORMAT TESTS
// ============================================================

#[tokio::test]
#[serial]
async fn rest_csv_format() {
    let client = create_client();
    reset_data(&client).await;

    let csv = client
        .from("cities")
        .select("name, population")
        .order("name", OrderDirection::Ascending)
        .csv()
        .execute()
        .await;
    assert!(csv.is_ok(), "csv format failed: {:?}", csv.error);
    assert_eq!(csv.status, 200);
    let csv_text = csv.into_data();
    let lines: Vec<&str> = csv_text.trim().lines().collect();
    // Should have header row + 5 data rows
    assert_eq!(
        lines.len(),
        6,
        "Expected 6 lines (header + 5 rows), got {}: {:?}",
        lines.len(),
        lines
    );
    assert!(lines[0].contains("name"), "Header should contain 'name'");
    assert!(
        lines[0].contains("population"),
        "Header should contain 'population'"
    );
    assert!(
        lines[1].contains("Auckland"),
        "First data row should be Auckland"
    );
}

// ============================================================
// COUNT OPTION TESTS
// ============================================================

#[tokio::test]
#[serial]
async fn rest_count_planned() {
    let client = create_client();
    reset_data(&client).await;

    let resp = client
        .from("cities")
        .select("*")
        .count_option(CountOption::Planned)
        .execute()
        .await;
    assert!(resp.is_ok(), "count planned failed: {:?}", resp.error);
    // Planned count may not be perfectly accurate, but should be > 0
    assert!(resp.count.is_some(), "Planned count should be present");
    assert!(resp.count.unwrap() > 0, "Planned count should be > 0");
}

#[tokio::test]
#[serial]
async fn rest_count_estimated() {
    let client = create_client();
    reset_data(&client).await;

    let resp = client
        .from("cities")
        .select("*")
        .count_option(CountOption::Estimated)
        .execute()
        .await;
    assert!(resp.is_ok(), "count estimated failed: {:?}", resp.error);
    // Estimated count should be present (may be 0 for small tables)
    assert!(resp.count.is_some(), "Estimated count should be present");
}

// ============================================================
// RPC ROLLBACK TEST
// ============================================================

#[tokio::test]
#[serial]
async fn rest_rpc_rollback() {
    let client = create_client();
    reset_data(&client).await;

    // Call add_numbers with rollback — function should still return a result
    // but any side effects would be rolled back (add_numbers has no side effects,
    // but the tx=rollback header should be accepted)
    let resp = client
        .rpc("add_numbers", json!({"a": 10, "b": 20}))
        .unwrap()
        .rollback()
        .execute()
        .await;
    assert!(resp.is_ok(), "rpc rollback failed: {:?}", resp.error);
    let rows = resp.into_result().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get_as::<i64>("add_numbers").unwrap(), 30);
}

// ============================================================
// 0.4.1: GLOBAL AUTHORIZATION HEADER REACHES POSTGREST
// ============================================================
//
// `request_role()` (supabase/migrations/20261212000000_request_role.sql)
// returns the database role PostgREST switched to, i.e. the `role` claim of
// the JWT that arrived in the Authorization header.

const ANON_KEY: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZS1kZW1vIiwicm9sZSI6ImFub24iLCJleHAiOjE5ODM4MTI5OTZ9.CRXP1A7WOeoJeXxjNni43kdQwgnWNReilDMblYTn_I0";

fn anon_key() -> String {
    std::env::var("SUPABASE_ANON_KEY").unwrap_or_else(|_| ANON_KEY.to_string())
}

async fn request_role(client: &SupabaseClient) -> String {
    let resp = client
        .rpc("request_role", json!({}))
        .unwrap()
        .execute()
        .await;
    assert!(resp.is_ok(), "request_role RPC failed: {:?}", resp.error);
    let rows = resp.into_result().unwrap();
    rows[0].get_as::<String>("request_role").unwrap()
}

#[tokio::test]
#[serial]
async fn rest_api_key_fallback_role() {
    // Baseline: without a global Authorization the API key is the bearer.
    let anon = SupabaseClient::builder(supabase_url(), anon_key())
        .build()
        .unwrap();
    assert_eq!(request_role(&anon).await, "anon");
    let service = SupabaseClient::builder(supabase_url(), api_key())
        .build()
        .unwrap();
    assert_eq!(request_role(&service).await, "service_role");
}

#[tokio::test]
#[serial]
async fn rest_global_authorization_wins_over_api_key() {
    // Client key is anon, global Authorization carries the service_role JWT:
    // PostgREST must see service_role (the header was not replaced by the
    // `Bearer <api key>` fallback).
    let client = SupabaseClient::builder(supabase_url(), anon_key())
        .header("Authorization", format!("Bearer {}", api_key()))
        .build()
        .unwrap();
    assert_eq!(request_role(&client).await, "service_role");

    // And the other way round.
    let client = SupabaseClient::builder(supabase_url(), api_key())
        .header("Authorization", format!("Bearer {}", anon_key()))
        .build()
        .unwrap();
    assert_eq!(request_role(&client).await, "anon");
}

#[tokio::test]
#[serial]
async fn rest_invalid_global_authorization_is_rejected() {
    // A bogus global Authorization reaches PostgREST and is rejected there,
    // for table queries as well as RPC.
    let client = SupabaseClient::builder(supabase_url(), api_key())
        .header("Authorization", "Bearer not-a-valid-jwt")
        .build()
        .unwrap();
    let resp = client.from("cities").select("*").execute().await;
    assert!(
        !resp.is_ok(),
        "select with an invalid global Authorization must fail"
    );
    let resp = client
        .rpc("request_role", json!({}))
        .unwrap()
        .execute()
        .await;
    assert!(
        !resp.is_ok(),
        "rpc with an invalid global Authorization must fail"
    );
}

#[tokio::test]
#[serial]
async fn rest_openapi_spec_strip_nulls_max_affected_and_server_time() {
    let client = create_client();
    reset_data(&client).await;

    // 1. Live PostgREST OpenAPI spec
    let spec = client
        .openapi_spec()
        .schema("public")
        .execute()
        .await
        .expect("openapi_spec failed");
    assert!(
        spec.get("definitions").is_some() || spec.get("components").is_some(),
        "expected OpenAPI definitions/components, got {spec}"
    );

    // 2. strip_nulls() omits null columns from returned JSON rows
    let stripped = client
        .from("cities")
        .select("id,name,metadata")
        .strip_nulls()
        .execute()
        .await
        .into_result()
        .expect("strip_nulls select failed");
    assert!(!stripped.is_empty());
    for row in &stripped {
        if let Some(v) = row.get("metadata") {
            assert!(!v.is_null(), "strip_nulls must omit null values");
        }
    }

    // 3. max_affected() rejects a mutation exceeding the limit (with rollback to keep clean)
    let too_many = client
        .from("cities")
        .update(supabase_client_core::row![("is_capital", false)])
        .gt("id", 0)
        .max_affected(1)
        .rollback()
        .execute()
        .await;
    assert!(
        !too_many.is_ok(),
        "max_affected(1) on 5 rows must be rejected by PostgREST"
    );

    // 4. ServerTime::Now serializes as Postgres special literal "now"
    let now_val =
        serde_json::to_value(supabase_client_query::ServerTime::<time::OffsetDateTime>::Now)
            .unwrap();
    let updated = client
        .from("cities")
        .update(supabase_client_core::row![("created_at", now_val)])
        .eq("name", "Auckland")
        .select()
        .single()
        .execute()
        .await
        .into_single()
        .expect("ServerTime::Now update failed");
    assert!(updated.get("created_at").is_some_and(|v| !v.is_null()));
}
