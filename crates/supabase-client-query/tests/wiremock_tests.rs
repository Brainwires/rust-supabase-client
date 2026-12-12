//! Offline tests of the PostgREST transport against a wiremock server: the
//! retry policy, the per-query opt-out and the client's global headers.

use std::time::Duration;

use serde_json::json;
use supabase_client_core::http::{CLIENT_INFO, X_CLIENT_INFO};
use supabase_client_core::{RetryConfig, SupabaseClient};
use supabase_client_query::*;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// A client whose retries are fast enough for tests.
fn client(server: &MockServer, retry: RetryConfig) -> SupabaseClient {
    SupabaseClient::builder(server.uri(), "anon")
        .retry(retry)
        .build()
        .unwrap()
}

fn fast_retry() -> RetryConfig {
    RetryConfig::new()
        .base_delay(Duration::from_millis(5))
        .max_delay(Duration::from_millis(20))
}

#[tokio::test]
async fn select_is_retried_after_a_503_and_succeeds() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/rest/v1/cities"))
        .respond_with(ResponseTemplate::new(503))
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/rest/v1/cities"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([{"id": 1}])))
        .expect(1)
        .mount(&server)
        .await;

    let resp = client(&server, fast_retry())
        .from("cities")
        .select("*")
        .execute()
        .await;
    let rows = resp.into_result().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
}

#[tokio::test]
async fn select_is_retried_after_a_520() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(520))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(&server)
        .await;

    let resp = client(&server, fast_retry())
        .from("cities")
        .select("*")
        .execute()
        .await;
    assert!(resp.is_ok(), "{:?}", resp.error);
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
}

#[tokio::test]
async fn max_retries_is_respected_and_the_last_error_is_returned() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(503).set_body_json(json!({"message": "down"})))
        .mount(&server)
        .await;

    let resp = client(&server, fast_retry().max_retries(2))
        .from("cities")
        .select("*")
        .execute()
        .await;
    let err = resp.error.expect("error");
    assert_eq!(err.status(), Some(503), "{err}");
    // 1 attempt + 2 retries.
    assert_eq!(server.received_requests().await.unwrap().len(), 3);
}

#[tokio::test]
async fn post_is_never_retried() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&server)
        .await;

    let c = client(&server, fast_retry());
    let resp = c
        .from("cities")
        .insert(supabase_client_core::row!(("name", "x")))
        .execute()
        .await;
    assert_eq!(resp.error.as_ref().and_then(|e| e.status()), Some(503));
    assert_eq!(server.received_requests().await.unwrap().len(), 1);

    // RPC over POST is not retried either.
    let resp = c.rpc("fn", json!({})).unwrap().execute().await;
    assert!(resp.is_err());
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
}

#[tokio::test]
async fn no_retry_opts_a_query_out() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&server)
        .await;

    let c = client(&server, fast_retry());
    let resp = c.from("cities").select("*").no_retry().execute().await;
    assert_eq!(resp.error.as_ref().and_then(|e| e.status()), Some(503));
    assert_eq!(server.received_requests().await.unwrap().len(), 1);

    // CSV and GeoJSON selects honour the opt-out too.
    let err = c
        .from("cities")
        .select("*")
        .csv()
        .no_retry()
        .execute()
        .await
        .unwrap_err();
    assert_eq!(err.status(), Some(503));
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
}

#[tokio::test]
async fn disabled_policy_sends_once() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&server)
        .await;

    let resp = client(&server, RetryConfig::disabled())
        .from("cities")
        .select("*")
        .execute()
        .await;
    assert!(resp.is_err());
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn retry_after_header_is_honoured_up_to_max_delay() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(503).insert_header("retry-after", "30"))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(&server)
        .await;

    let started = std::time::Instant::now();
    let resp = client(&server, fast_retry().max_delay(Duration::from_millis(50)))
        .from("cities")
        .select("*")
        .execute()
        .await;
    assert!(resp.is_ok());
    // Waited for the (capped) Retry-After, not 30 s.
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_millis(40), "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
}

#[tokio::test]
async fn global_headers_and_client_info_reach_postgrest() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/rest/v1/cities"))
        .and(header(X_CLIENT_INFO, CLIENT_INFO))
        .and(header("x-my-app", "1.0"))
        .and(header("apikey", "anon"))
        // The query's own Accept wins over a global one.
        .and(header("accept", "application/json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .expect(1)
        .mount(&server)
        .await;

    let c = SupabaseClient::builder(server.uri(), "anon")
        .header("x-my-app", "1.0")
        .header("accept", "text/plain")
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let resp = c.from("cities").select("*").execute().await;
    assert!(resp.is_ok(), "{:?}", resp.error);
}

#[tokio::test]
async fn request_timeout_is_a_structured_http_error() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(2)))
        .mount(&server)
        .await;

    let c = SupabaseClient::builder(server.uri(), "anon")
        .timeout(Duration::from_millis(100))
        .retry(RetryConfig::disabled())
        .build()
        .unwrap();
    let err = c
        .from("cities")
        .select("*")
        .execute()
        .await
        .error
        .expect("timeout error");
    assert!(err.is_timeout(), "{err}");
    assert_eq!(err.status(), None);
    assert!(matches!(
        err,
        supabase_client_core::SupabaseError::Http { .. }
    ));
}
