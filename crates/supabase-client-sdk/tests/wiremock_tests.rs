//! Offline integration tests for `supabase-client-sdk`:
//! 1. Verifies `sdk-compliance.yaml` at workspace root has valid schema,
//!    no duplicate capability IDs, valid statuses, and references real workspace crates.
//! 2. Verifies end-to-end W3C `traceparent` propagation & `SupabaseError::trace_id()`
//!    on failed PostgREST queries through the umbrella SDK.

use std::collections::BTreeSet;
use std::path::Path;

use serde_json::json;
use supabase_client_sdk::prelude::*;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[test]
fn sdk_compliance_yaml_is_well_formed_and_references_real_crates() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");
    let compliance_path = workspace_root.join("sdk-compliance.yaml");
    let raw = std::fs::read_to_string(&compliance_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", compliance_path.display()));

    let mut seen_ids = BTreeSet::new();
    let mut supported_count = 0usize;
    let mut planned_count = 0usize;

    for (line_no, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if let Some(id) = trimmed.strip_prefix("- id:") {
            let id = id.trim();
            assert!(
                !id.is_empty(),
                "empty capability id at line {}",
                line_no + 1
            );
            assert!(
                seen_ids.insert(id.to_string()),
                "duplicate capability id {id:?} at line {}",
                line_no + 1
            );
        } else if let Some(status) = trimmed.strip_prefix("status:") {
            match status.trim() {
                "supported" => supported_count += 1,
                "partial" | "planned" => planned_count += 1,
                other => panic!(
                    "invalid capability status {other:?} at line {}",
                    line_no + 1
                ),
            }
        } else if let Some(crate_name) = trimmed.strip_prefix("crate:") {
            let crate_name = crate_name.trim();
            let crate_dir = workspace_root.join("crates").join(crate_name);
            assert!(
                crate_dir.join("Cargo.toml").is_file(),
                "sdk-compliance.yaml references non-existent crate {crate_name:?} at line {}",
                line_no + 1
            );
        }
    }

    assert!(
        seen_ids.len() >= 40,
        "expected >= 40 tracked capability entries, found {}",
        seen_ids.len()
    );
    assert!(supported_count >= 38);
    assert_eq!(supported_count + planned_count, seen_ids.len());
}

#[cfg(feature = "query")]
#[tokio::test]
async fn failed_postgrest_query_exposes_propagated_and_originated_trace_id() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/rest/v1/items"))
        .respond_with(ResponseTemplate::new(500).set_body_json(json!({
            "code": "PGRST500",
            "message": "internal error"
        })))
        .expect(2)
        .mount(&server)
        .await;

    let client = SupabaseClient::builder(server.uri(), "anon-key")
        .build()
        .unwrap();

    // 1. Originated unsampled trace_id surfaces on PostgREST error.
    let err1 = client
        .from("items")
        .select("*")
        .no_retry()
        .execute()
        .await
        .into_result()
        .unwrap_err();
    let originated_tid = err1
        .trace_id()
        .expect("originated trace_id must be attached to failed PostgREST error");
    assert_eq!(originated_tid.len(), 32);

    // 2. Propagated active W3C trace context surfaces the exact parent trace_id.
    let parent =
        TraceContext::parse_traceparent("00-abcdef0123456789abcdef0123456789-0123456789abcdef-01")
            .unwrap();
    let err2 = with_trace_context(parent.clone(), async {
        client
            .from("items")
            .select("*")
            .no_retry()
            .execute()
            .await
            .into_result()
            .unwrap_err()
    })
    .await;
    assert_eq!(err2.trace_id(), Some(parent.trace_id.as_str()));
}
