//! Offline end-to-end tests for `supabase-client-codegen`.
//!
//! 1. Compiles the checked-in golden generated Rust file (`fixtures/generated_sample.rs`)
//!    with `#![deny(warnings)]` and verifies byte-for-byte snapshot equality.
//! 2. Executes real typed queries, compile-time-checked column filters, `ServerTime::Now`
//!    inserts/updates, embedded relations, and typed RPCs against `wiremock`.
//! 3. Tests `generate_from_url` (single & multi-schema) and `build.rs` file-writing helpers.

#![deny(warnings)]

mod generated {
    include!("fixtures/generated_sample.rs");
}

use serde_json::json;
use supabase_client_codegen::{
    generate_from_openapi_file, generate_from_openapi_file_to_file, generate_from_url,
    write_generated_file, CodegenConfig,
};
use supabase_client_core::{SupabaseClient, SupabaseConfig};
use supabase_client_query::{
    Filterable, Modifiable, OrderDirection, ServerTime, SupabaseClientQueryExt,
};
use wiremock::matchers::{body_partial_json, header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[test]
fn golden_snapshot_matches_generated_output_byte_for_byte() {
    let fixture_path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/sample_openapi.json"
    );
    let actual =
        generate_from_openapi_file(fixture_path, "public", &CodegenConfig::standalone_crates())
            .expect("codegen failed");
    let expected = include_str!("fixtures/generated_sample.rs");
    assert_eq!(
        actual, expected,
        "generated output drifted from fixtures/generated_sample.rs"
    );
}

#[tokio::test]
async fn generated_typed_queries_column_markers_and_enums_work_end_to_end() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/rest/v1/cities"))
        .and(query_param("country_id", "eq.1"))
        .and(query_param("status", "eq.active"))
        .and(query_param("order", "name.asc"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {
                "id": 10,
                "country_id": 1,
                "name": "Auckland",
                "status": "active",
                "type": "metro",
                "self": "self-ref",
                "population": 1657200,
                "founded_on": "1840-09-18",
                "updated_at": "2026-12-16 14:30:00+00"
            }
        ])))
        .expect(1)
        .mount(&server)
        .await;

    let client = SupabaseClient::new(SupabaseConfig::new(server.uri(), "anon-key")).unwrap();
    let rows = client
        .from_typed::<generated::City>()
        .select()
        .eq(generated::cities::country_id, 1)
        .eq(generated::cities::status, generated::CityStatus::Active)
        .order(generated::cities::name, OrderDirection::Ascending)
        .execute()
        .await
        .into_result()
        .expect("typed select failed");

    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].name, "Auckland");
    assert_eq!(rows[0].status, generated::CityStatus::Active);
    assert_eq!(rows[0].r#type, "metro");
    assert_eq!(rows[0].self_, "self-ref");
    assert_eq!(rows[0].population, Some(1_657_200));
    assert!(rows[0].founded_on.is_some());

    // Confirm typed-api feature tag was attached to X-Client-Info.
    let reqs = server.received_requests().await.unwrap();
    let client_info = reqs[0]
        .headers
        .get("x-client-info")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(client_info.contains("features=typed-api"));
}

#[tokio::test]
async fn generated_insert_and_update_with_server_time_now() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/rest/v1/cities"))
        .and(body_partial_json(json!({
            "country_id": 1,
            "name": "Wellington",
            "status": "active",
            "type": "capital",
            "self": "nz-wlg",
            "updated_at": "now"
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": 11,
            "country_id": 1,
            "name": "Wellington",
            "status": "active",
            "type": "capital",
            "self": "nz-wlg",
            "population": null,
            "founded_on": null,
            "updated_at": "2026-12-16T15:00:00+00:00"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = SupabaseClient::new(SupabaseConfig::new(server.uri(), "anon-key")).unwrap();
    let payload = generated::CityInsert {
        id: None,
        country_id: 1,
        founded_on: None,
        name: "Wellington".to_string(),
        population: None,
        self_: "nz-wlg".to_string(),
        status: generated::CityStatus::Active,
        r#type: "capital".to_string(),
        updated_at: Some(ServerTime::Now),
    };

    let inserted = client
        .from_typed::<generated::City>()
        .insert_values(&payload)
        .select()
        .single()
        .execute()
        .await
        .into_single()
        .expect("typed insert failed");
    assert_eq!(inserted.id, 11);
    assert_eq!(inserted.name, "Wellington");

    // Partial update using ServerTime::Now and typed column filter
    Mock::given(method("PATCH"))
        .and(path("/rest/v1/cities"))
        .and(query_param("id", "eq.11"))
        .and(body_partial_json(json!({
            "status": "archived",
            "updated_at": "now"
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": 11,
            "country_id": 1,
            "name": "Wellington",
            "status": "archived",
            "type": "capital",
            "self": "nz-wlg",
            "population": null,
            "founded_on": null,
            "updated_at": "2026-12-16T15:05:00+00:00"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let patch = generated::CityUpdate {
        status: Some(generated::CityStatus::Archived),
        updated_at: Some(ServerTime::Now),
        ..Default::default()
    };
    let updated = client
        .from_typed::<generated::City>()
        .update_values(&patch)
        .eq(generated::cities::id, 11)
        .select()
        .single()
        .execute()
        .await
        .into_single()
        .expect("typed update failed");
    assert_eq!(updated.status, generated::CityStatus::Archived);

    // Multi-row insert_values_many & upsert_values
    server.reset().await;
    Mock::given(method("POST"))
        .and(path("/rest/v1/cities"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!([])))
        .expect(2)
        .mount(&server)
        .await;

    let batch = vec![payload.clone(), payload.clone()];
    let _ = client
        .from_typed::<generated::City>()
        .insert_values_many(&batch)
        .execute()
        .await
        .into_result()
        .expect("typed insert_values_many failed");

    let _ = client
        .from_typed::<generated::City>()
        .upsert_values(&payload)
        .execute()
        .await
        .into_result()
        .expect("typed upsert_values failed");
}

#[tokio::test]
async fn generated_typed_rpcs_and_embedded_relations() {
    let server = MockServer::start().await;

    // Set-returning RPC
    Mock::given(method("POST"))
        .and(path("/rest/v1/rpc/cities_by_country"))
        .and(body_partial_json(json!({ "country_id": 1 })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {
                "id": 10,
                "country_id": 1,
                "name": "Auckland",
                "status": "active",
                "type": "metro",
                "self": "akl",
                "population": 1657200,
                "founded_on": "1840-09-18",
                "updated_at": "2026-12-16T14:30:00+00:00"
            }
        ])))
        .expect(1)
        .mount(&server)
        .await;

    // Scalar RPC
    Mock::given(method("POST"))
        .and(path("/rest/v1/rpc/city_count"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(42)))
        .expect(1)
        .mount(&server)
        .await;

    let client = SupabaseClient::new(SupabaseConfig::new(server.uri(), "anon-key")).unwrap();
    let list = generated::rpc::cities_by_country(
        &client,
        &generated::rpc::CitiesByCountryArgs {
            country_id: 1,
            min_population: None,
        },
    )
    .unwrap()
    .execute()
    .await
    .into_result()
    .expect("set-returning rpc failed");
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].name, "Auckland");

    let count = generated::rpc::city_count(&client, &generated::rpc::CityCountArgs::default())
        .unwrap()
        .execute()
        .await
        .into_single()
        .expect("scalar rpc failed");
    assert_eq!(count, 42);

    // Embedded relation deserialization
    let embedded_json = json!({
        "id": 10,
        "country_id": 1,
        "name": "Auckland",
        "status": "active",
        "type": "metro",
        "self": "akl",
        "population": 1657200,
        "founded_on": "1840-09-18",
        "updated_at": "2026-12-16T14:30:00+00:00",
        "countries": { "id": 1, "code": "NZ", "name": "New Zealand" }
    });
    let with_rel: generated::CityWithRelations = serde_json::from_value(embedded_json).unwrap();
    assert_eq!(with_rel.row.name, "Auckland");
    assert_eq!(with_rel.countries.unwrap().code, "NZ");
    assert_eq!(generated::cities::RELATION_COUNTRIES, "countries");
    assert_eq!(generated::cities::TABLE, "cities");
}

#[tokio::test]
async fn generate_from_url_fetches_single_and_multi_schema_specs() {
    let server = MockServer::start().await;
    let fixture_json: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/sample_openapi.json")).unwrap();

    Mock::given(method("GET"))
        .and(path("/rest/v1/"))
        .and(header("accept", "application/openapi+json"))
        .and(header("accept-profile", "public"))
        .respond_with(ResponseTemplate::new(200).set_body_json(fixture_json))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/rest/v1/"))
        .and(header("accept", "application/openapi+json"))
        .and(header("accept-profile", "analytics"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "swagger": "2.0",
            "definitions": {
                "events": {
                    "type": "object",
                    "required": ["id"],
                    "properties": {
                        "id": { "type": "string", "format": "uuid", "description": "<pk/>" }
                    }
                }
            },
            "paths": { "/events": { "get": {}, "post": {} } }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let code = generate_from_url(
        &server.uri(),
        "anon-key",
        &["public".to_string(), "analytics".to_string()],
        &CodegenConfig::default(),
    )
    .await
    .expect("multi-schema codegen failed");

    assert!(code.contains("pub mod public {"));
    assert!(code.contains("pub mod analytics {"));
    assert!(code.contains("pub struct Event {"));
    assert!(code.contains("uuid::Uuid"));
}

#[test]
fn build_rs_file_write_is_idempotent() {
    let dir = std::env::temp_dir().join(format!("supabase_codegen_test_{}", std::process::id()));
    let out_file = dir.join("nested").join("db_types.rs");
    let fixture_path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/sample_openapi.json"
    );

    generate_from_openapi_file_to_file(
        fixture_path,
        "public",
        &out_file,
        &CodegenConfig::standalone_crates(),
    )
    .unwrap();
    let first = std::fs::read_to_string(&out_file).unwrap();
    assert_eq!(first, include_str!("fixtures/generated_sample.rs"));

    // Second write with identical content is a no-op.
    write_generated_file(&out_file, &first).unwrap();

    // Third write with changed content overwrites cleanly.
    write_generated_file(&out_file, "// updated\n").unwrap();
    assert_eq!(std::fs::read_to_string(&out_file).unwrap(), "// updated\n");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn generate_from_openapi_value_and_empty_url_schema_default() {
    let doc: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/sample_openapi.json")).unwrap();
    let generated = supabase_client_codegen::generate_from_openapi_value(
        &doc,
        "public",
        &CodegenConfig::standalone_crates(),
    )
    .unwrap();
    assert_eq!(generated, include_str!("fixtures/generated_sample.rs"));

    // Invalid JSON value (not an OpenAPI object) surfaces a parse error.
    let err = supabase_client_codegen::generate_from_openapi_value(
        &json!("not-an-object"),
        "public",
        &CodegenConfig::default(),
    )
    .unwrap_err();
    assert!(!err.to_string().is_empty());
}

#[tokio::test]
async fn cargo_supabase_cli_binary_end_to_end() {
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_cargo-supabase");
    let fixture_path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/sample_openapi.json"
    );

    // 1. --help
    let out = Command::new(bin).arg("--help").output().unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("cargo supabase gen types"));

    // 2. --version
    let out = Command::new(bin)
        .args(["supabase", "--version"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("cargo-supabase"));

    // 3. OpenAPI file -> stdout matches golden snapshot
    let out = Command::new(bin)
        .args([
            "supabase",
            "gen",
            "types",
            "--openapi-file",
            fixture_path,
            "--standalone-crates",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        include_str!("fixtures/generated_sample.rs")
    );

    // 4. OpenAPI file -> --out file (with --no-relations --no-rpc --query-crate overrides)
    let tmp_dir = std::env::temp_dir().join(format!("cargo_supabase_cli_{}", std::process::id()));
    let out_file = tmp_dir.join("db.rs");
    let out = Command::new(bin)
        .args([
            "gen",
            "types",
            "--openapi-file",
            fixture_path,
            "--standalone-crates",
            "--out",
            out_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        std::fs::read_to_string(&out_file).unwrap(),
        include_str!("fixtures/generated_sample.rs")
    );

    // Optional flags (--no-relations, --no-rpc, custom crate paths)
    let out_minimal = Command::new(bin)
        .args([
            "gen",
            "types",
            "--openapi-file",
            fixture_path,
            "--no-relations",
            "--no-rpc",
            "--query-crate",
            "my_query",
            "--derive-crate",
            "my_derive",
            "--core-crate",
            "my_core",
        ])
        .output()
        .unwrap();
    assert!(out_minimal.status.success());
    let minimal_code = String::from_utf8(out_minimal.stdout).unwrap();
    assert!(!minimal_code.contains("pub mod rpc"));
    assert!(!minimal_code.contains("WithRelations"));
    assert!(minimal_code.contains("my_query"));
    let _ = std::fs::remove_dir_all(&tmp_dir);

    // 5. --url + --apikey against wiremock (with empty default schema = public)
    let server = MockServer::start().await;
    let fixture_json: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/sample_openapi.json")).unwrap();
    Mock::given(method("GET"))
        .and(path("/rest/v1/"))
        .and(header("accept", "application/openapi+json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(fixture_json))
        .expect(1)
        .mount(&server)
        .await;

    let out = Command::new(bin)
        .args([
            "gen",
            "types",
            "--url",
            &server.uri(),
            "--apikey",
            "anon-key",
            "--standalone-crates",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("pub struct City"));

    // 6. Error exit code on invalid arguments, missing value, unknown subcommand, and nonexistent file
    for bad_args in [
        &["gen", "types", "--bogus"][..],
        &["gen", "types", "--openapi-file"][..],
        &["bad-subcmd"][..],
        &[
            "gen",
            "types",
            "--openapi-file",
            "/nonexistent/path/schema.json",
        ][..],
    ] {
        let bad = Command::new(bin).args(bad_args).output().unwrap();
        assert!(!bad.status.success(), "expected failure for {bad_args:?}");
        assert!(String::from_utf8_lossy(&bad.stderr).contains("error:"));
    }
}
