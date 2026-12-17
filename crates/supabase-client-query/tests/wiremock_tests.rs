//! Offline tests of the PostgREST transport against a wiremock server: the
//! retry policy, the per-query opt-out and the client's global headers.

use std::time::Duration;

use serde_json::json;
use supabase_client_core::client_info::default_client_info;
use supabase_client_core::http::X_CLIENT_INFO;
use supabase_client_core::{RetryConfig, SupabaseClient};
use supabase_client_query::*;
use wiremock::matchers::{header, method, path, query_param};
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
async fn retried_selects_carry_x_retry_count() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&server)
        .await;

    let resp = client(&server, fast_retry())
        .from("cities")
        .select("*")
        .execute()
        .await;
    assert!(resp.is_err());
    let counts: Vec<Option<String>> = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|r| {
            r.headers
                .get("x-retry-count")
                .map(|v| v.to_str().unwrap().to_owned())
        })
        .collect();
    // No header on the first attempt, then 1, 2, 3 on the default 3 retries.
    assert_eq!(
        counts,
        [None, Some("1"), Some("2"), Some("3")].map(|c| c.map(str::to_owned))
    );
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
    let resp = c
        .from("cities")
        .select("*")
        .csv()
        .no_retry()
        .execute()
        .await;
    assert_eq!(resp.status, 503);
    let err = resp.into_result().unwrap_err();
    assert_eq!(err.status(), Some(503));
    assert_eq!(server.received_requests().await.unwrap().len(), 2);

    let resp = c
        .from("cities")
        .select("*")
        .geojson()
        .no_retry()
        .execute()
        .await;
    assert_eq!(resp.status, 503);
    assert_eq!(resp.error.as_ref().and_then(|e| e.status()), Some(503));
    assert_eq!(server.received_requests().await.unwrap().len(), 3);
}

/// `.csv()` / `.geojson()` keep every select modifier: filters, order,
/// range, count option and schema all reach the request, and the response
/// carries the HTTP status and the count.
#[tokio::test]
async fn csv_and_geojson_accept_select_modifiers() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/rest/v1/cities"))
        .and(query_param("country", "eq.NZ"))
        .and(query_param("order", "name.asc"))
        .and(header("accept", "text/csv"))
        .and(header("accept-profile", "geo"))
        .and(header("prefer", "count=planned"))
        .and(header("range", "0-4"))
        .respond_with(
            ResponseTemplate::new(206)
                .insert_header("content-range", "0-4/12")
                .set_body_string("name\nAuckland\n"),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/rest/v1/cities"))
        .and(query_param("country", "eq.NZ"))
        .and(header("accept", "application/geo+json"))
        .and(header("accept-profile", "geo"))
        .and(header("prefer", "count=exact"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-range", "0-0/1")
                .set_body_json(json!({"type": "FeatureCollection", "features": []})),
        )
        .expect(1)
        .mount(&server)
        .await;

    let c = client(&server, RetryConfig::disabled());
    let resp = c
        .from("cities")
        .select("name")
        .csv()
        .eq("country", "NZ")
        .order("name", OrderDirection::Ascending)
        .range(0, 4)
        .count_option(CountOption::Planned)
        .schema("geo")
        .execute()
        .await;
    assert!(resp.is_ok(), "{:?}", resp.error);
    assert_eq!(resp.status, 206);
    assert_eq!(resp.count, Some(12));
    assert_eq!(resp.into_data(), "name\nAuckland\n");

    let resp = c
        .from("cities")
        .select("*")
        .eq("country", "NZ")
        .geojson()
        .count()
        .schema("geo")
        .execute()
        .await;
    assert!(resp.is_ok(), "{:?}", resp.error);
    assert_eq!(resp.status, 200);
    assert_eq!(resp.count, Some(1));
    assert_eq!(resp.data["type"], "FeatureCollection");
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
        .and(header(X_CLIENT_INFO, default_client_info().as_str()))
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

#[tokio::test]
async fn mutations_and_rpc_post_are_sent_exactly_once_on_503() {
    let server = MockServer::start().await;
    Mock::given(wiremock::matchers::any())
        .respond_with(ResponseTemplate::new(503).insert_header("retry-after", "0"))
        .mount(&server)
        .await;
    let c = client(&server, fast_retry());

    let mut sent = 0;
    let mut check = |label: &str, reqs: &[wiremock::Request], method: &str| {
        sent += 1;
        assert_eq!(reqs.len(), sent, "{label}: retried");
        let last = reqs.last().unwrap();
        assert_eq!(last.method.as_str(), method, "{label}");
        assert!(last.headers.get("x-retry-count").is_none(), "{label}");
    };

    // UPDATE -> PATCH
    let resp = c
        .from("cities")
        .update(supabase_client_core::row!(("name", "x")))
        .eq("id", 1)
        .execute()
        .await;
    assert_eq!(resp.error.as_ref().and_then(|e| e.status()), Some(503));
    check(
        "update",
        &server.received_requests().await.unwrap(),
        "PATCH",
    );

    // DELETE
    let resp = c.from("cities").delete().eq("id", 1).execute().await;
    assert_eq!(resp.error.as_ref().and_then(|e| e.status()), Some(503));
    check(
        "delete",
        &server.received_requests().await.unwrap(),
        "DELETE",
    );

    // UPSERT -> POST
    let resp = c
        .from("cities")
        .upsert(supabase_client_core::row!(("id", 1), ("name", "x")))
        .execute()
        .await;
    assert_eq!(resp.error.as_ref().and_then(|e| e.status()), Some(503));
    check("upsert", &server.received_requests().await.unwrap(), "POST");

    // RPC over POST (the default)
    let resp = c.rpc("do_thing", json!({"a": 1})).unwrap().execute().await;
    assert_eq!(resp.error.as_ref().and_then(|e| e.status()), Some(503));
    check("rpc", &server.received_requests().await.unwrap(), "POST");
}

/// Collect every value of `name` the server received on its only request.
async fn header_values(server: &MockServer, name: &str) -> Vec<String> {
    let reqs = server.received_requests().await.unwrap();
    assert_eq!(reqs.len(), 1);
    reqs[0]
        .headers
        .get_all(name)
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .collect()
}

/// Mount a catch-all mock answering `method` with `body`.
async fn mount_ok(server: &MockServer, verb: &str, body: serde_json::Value) {
    Mock::given(method(verb))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(server)
        .await;
}

/// supabase-js parity (`fetchWithAuth`): a global `Authorization` (third-
/// party auth such as Clerk/Auth0/Firebase) reaches PostgREST as is and wins
/// over both the API-key fallback and a signed-in user's access token. The
/// `apikey` header is still the project API key, and no header is ever sent
/// twice.
#[tokio::test]
async fn global_authorization_reaches_postgrest() {
    let server = MockServer::start().await;
    mount_ok(&server, "GET", json!([])).await;
    let c = SupabaseClient::builder(server.uri(), "anon")
        .header("Authorization", "Bearer third-party-jwt")
        .build()
        .unwrap();

    let resp = c.from("cities").select("*").execute().await;
    assert!(resp.is_ok(), "{:?}", resp.error);
    assert_eq!(header_values(&server, "apikey").await, ["anon"]);
    assert_eq!(
        header_values(&server, "authorization").await,
        ["Bearer third-party-jwt"]
    );

    // It also wins over a signed-in user's access token.
    c.set_access_token("user-jwt");
    for build in ["select", "csv", "geojson", "builder-token"] {
        server.reset().await;
        mount_ok(&server, "GET", json!([])).await;
        let ok = match build {
            "select" => c.from("cities").select("*").execute().await.is_ok(),
            "csv" => c.from("cities").select("*").csv().execute().await.is_ok(),
            "geojson" => c
                .from("cities")
                .select("*")
                .geojson()
                .execute()
                .await
                .is_ok(),
            _ => c
                .from("cities")
                .access_token("builder-jwt")
                .select("*")
                .execute()
                .await
                .is_ok(),
        };
        assert!(ok, "{build}");
        assert_eq!(header_values(&server, "apikey").await, ["anon"], "{build}");
        assert_eq!(
            header_values(&server, "authorization").await,
            ["Bearer third-party-jwt"],
            "{build}"
        );
    }

    // RPC follows the same rule.
    server.reset().await;
    mount_ok(&server, "POST", json!(null)).await;
    let resp = c.rpc("f", json!({})).unwrap().execute().await;
    assert!(resp.is_ok(), "{:?}", resp.error);
    assert_eq!(header_values(&server, "apikey").await, ["anon"]);
    assert_eq!(
        header_values(&server, "authorization").await,
        ["Bearer third-party-jwt"]
    );
}

/// supabase-js parity: `apikey` is set only when the global headers do not
/// already carry one, so a global `apikey` is sent instead of the client's.
#[tokio::test]
async fn global_apikey_reaches_postgrest() {
    let server = MockServer::start().await;
    mount_ok(&server, "GET", json!([])).await;
    let c = SupabaseClient::builder(server.uri(), "anon")
        .header("apikey", "global-key")
        .build()
        .unwrap();

    let resp = c.from("cities").select("*").execute().await;
    assert!(resp.is_ok(), "{:?}", resp.error);
    assert_eq!(header_values(&server, "apikey").await, ["global-key"]);
    // The bearer fallback is still the client's API key.
    assert_eq!(
        header_values(&server, "authorization").await,
        ["Bearer anon"]
    );
}

/// Without a global `Authorization`, a signed-in user's access token is the
/// bearer; `apikey` stays the API key.
#[tokio::test]
async fn user_token_is_the_bearer_without_a_global_authorization() {
    let server = MockServer::start().await;
    mount_ok(&server, "GET", json!([])).await;
    let c = SupabaseClient::builder(server.uri(), "anon")
        .header("x-unrelated", "1")
        .build()
        .unwrap();
    c.set_access_token("user-jwt");

    let resp = c.from("cities").select("*").execute().await;
    assert!(resp.is_ok(), "{:?}", resp.error);
    assert_eq!(header_values(&server, "apikey").await, ["anon"]);
    assert_eq!(
        header_values(&server, "authorization").await,
        ["Bearer user-jwt"]
    );

    server.reset().await;
    mount_ok(&server, "POST", json!(null)).await;
    let resp = c.rpc("f", json!({})).unwrap().execute().await;
    assert!(resp.is_ok(), "{:?}", resp.error);
    assert_eq!(
        header_values(&server, "authorization").await,
        ["Bearer user-jwt"]
    );
}

/// Without a global `Authorization` and without a session, the API key is
/// the bearer (the `anon` / `service_role` role).
#[tokio::test]
async fn api_key_is_the_bearer_without_a_global_authorization_or_session() {
    let server = MockServer::start().await;
    mount_ok(&server, "GET", json!([])).await;
    let c = SupabaseClient::builder(server.uri(), "anon")
        .build()
        .unwrap();

    let resp = c.from("cities").select("*").execute().await;
    assert!(resp.is_ok(), "{:?}", resp.error);
    assert_eq!(header_values(&server, "apikey").await, ["anon"]);
    assert_eq!(
        header_values(&server, "authorization").await,
        ["Bearer anon"]
    );
}

/// PostgREST error responses that are not the usual JSON object still map
/// to a `PostgRest` error carrying the HTTP status.
#[tokio::test]
async fn postgrest_error_bodies_map_to_structured_errors() {
    let cases: &[(u16, &str, &str, Option<&str>)] = &[
        // (status, body, expected message, expected code)
        (
            401,
            r#"{"code":"PGRST301","message":"JWT expired"}"#,
            "JWT expired",
            Some("PGRST301"),
        ),
        (
            403,
            r#"{"code":"42501","message":"permission denied for table cities"}"#,
            "permission denied for table cities",
            Some("42501"),
        ),
        (401, "", "", None),
        (403, "Forbidden", "Forbidden", None),
        (
            502,
            "<html>Bad Gateway</html>",
            "<html>Bad Gateway</html>",
            None,
        ),
        (400, r#""just a string""#, "Unknown error", None),
        (400, r#"{"message": 42, "code": 7}"#, "Unknown error", None),
    ];
    for &(status, body, message, code) in cases {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(status).set_body_string(body))
            .mount(&server)
            .await;
        let err = client(&server, RetryConfig::disabled())
            .from("cities")
            .select("*")
            .execute()
            .await
            .error
            .expect("error");
        assert_eq!(err.status(), Some(status), "{status} {body:?}: {err:?}");
        assert_eq!(err.code(), code, "{status} {body:?}");
        match &err {
            supabase_client_core::SupabaseError::PostgRest { message: m, .. } => {
                assert_eq!(m, message, "{status} {body:?}")
            }
            other => panic!("{status} {body:?}: expected PostgRest, got {other:?}"),
        }
        assert!(!err.is_timeout());
    }
}

#[tokio::test]
async fn third_party_auth_injects_jwt_and_propagates_callback_errors() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/rest/v1/items"))
        .and(header("apikey", "anon-key"))
        .and(header("authorization", "Bearer external-jwt-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([{"id": 1}])))
        .expect(1)
        .mount(&server)
        .await;

    let c = SupabaseClient::builder(server.uri(), "anon-key")
        .access_token_callback(|| async { Ok(Some("external-jwt-1".to_string())) })
        .build()
        .unwrap();
    let resp = c.from("items").select("*").execute().await;
    assert!(resp.is_ok(), "{:?}", resp.error);

    // Callback returning Ok(None) falls back to the anon key.
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/rest/v1/items"))
        .and(header("authorization", "Bearer anon-key"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .expect(1)
        .mount(&server)
        .await;
    let unauth = SupabaseClient::builder(server.uri(), "anon-key")
        .access_token_callback(|| async { Ok(None) })
        .build()
        .unwrap();
    assert!(unauth.from("items").select("*").execute().await.is_ok());

    // Callback returning Err MUST fail the request without sending anything.
    server.reset().await;
    let failing = SupabaseClient::builder(server.uri(), "anon-key")
        .access_token_callback(|| async {
            Err(supabase_client_core::SupabaseError::Config(
                "clerk session unavailable".into(),
            ))
        })
        .build()
        .unwrap();
    let resp = failing.from("items").select("*").execute().await;
    assert!(resp.error.is_some());
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn typed_query_sends_features_typed_api_in_x_client_info() {
    #[derive(Debug, Clone, serde::Deserialize)]
    struct Item {
        #[allow(dead_code)]
        id: i32,
    }
    impl supabase_client_query::Table for Item {
        fn table_name() -> &'static str {
            "items"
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
            (field == "id").then_some("id")
        }
        fn column_to_field(column: &str) -> Option<&'static str> {
            (column == "id").then_some("id")
        }
        fn bind_insert(&self) -> Vec<supabase_client_query::SqlParam> {
            vec![]
        }
        fn bind_update(&self) -> Vec<supabase_client_query::SqlParam> {
            vec![]
        }
        fn bind_primary_key(&self) -> Vec<supabase_client_query::SqlParam> {
            vec![supabase_client_query::SqlParam::I32(self.id)]
        }
    }

    let server = MockServer::start().await;
    let expected = supabase_client_core::client_info::with_client_info_features(
        &default_client_info(),
        &["typed-api"],
    );
    Mock::given(method("GET"))
        .and(path("/rest/v1/items"))
        .and(header(X_CLIENT_INFO, expected.as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([{"id": 1}])))
        .expect(1)
        .mount(&server)
        .await;

    let c = client(&server, RetryConfig::disabled());
    let resp = c.from_typed::<Item>().select().execute().await;
    assert!(resp.is_ok(), "{:?}", resp.error);
}

#[tokio::test]
async fn rpc_and_typed_rpc_modifiers_rollback_max_affected_get_and_access_token() {
    let server = MockServer::start().await;

    // 1. Dynamic RPC POST with rollback, max_affected, custom schema, and per-call access_token
    Mock::given(method("POST"))
        .and(path("/rest/v1/rpc/rebalance"))
        .and(header("authorization", "Bearer rpc-jwt-1"))
        .and(header("content-profile", "billing"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([{"ok": true}])))
        .expect(1)
        .mount(&server)
        .await;

    let c = SupabaseClient::builder(server.uri(), "anon")
        .schema("billing")
        .retry(RetryConfig::disabled())
        .build()
        .unwrap();
    let resp = c
        .rpc("rebalance", json!({"dry_run": true}))
        .unwrap()
        .access_token("rpc-jwt-1")
        .rollback()
        .max_affected(5)
        .execute()
        .await;
    assert!(resp.is_ok(), "{:?}", resp.error);
    let reqs = server.received_requests().await.unwrap();
    let prefer = reqs[0].headers.get("prefer").unwrap().to_str().unwrap();
    assert!(prefer.contains("tx=rollback"), "prefer={prefer}");
    assert!(prefer.contains("max-affected=5"), "prefer={prefer}");
    assert!(prefer.contains("handling=strict"), "prefer={prefer}");

    // 2. Typed RPC GET with rollback, max_affected, access_token, and single
    Mock::given(method("GET"))
        .and(path("/rest/v1/rpc/get_total"))
        .and(header("authorization", "Bearer rpc-jwt-2"))
        .and(query_param("account_id", "7"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(123)))
        .expect(1)
        .mount(&server)
        .await;

    let typed_resp = c
        .rpc_typed::<i64>("get_total", json!({"account_id": 7}))
        .unwrap()
        .get()
        .access_token("rpc-jwt-2")
        .rollback()
        .max_affected(1)
        .single()
        .execute()
        .await;
    assert_eq!(typed_resp.into_single().unwrap(), 123);

    // 3. Invalid per-call access_token fails closed without sending any HTTP request
    server.reset().await;
    let bad_dyn = c
        .rpc("rebalance", json!({}))
        .unwrap()
        .access_token("bad\r\ntoken")
        .execute()
        .await;
    assert!(bad_dyn.is_err());

    let bad_typed = c
        .rpc_typed::<i64>("get_total", json!({}))
        .unwrap()
        .access_token("bad\r\ntoken")
        .execute()
        .await;
    assert!(bad_typed.is_err());
    assert!(server.received_requests().await.unwrap().is_empty());
}
