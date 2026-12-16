//! Offline tests of the storage HTTP error paths against a wiremock server:
//! request timeouts, `200` responses with a body that is not the expected
//! JSON, and the mapping of `4xx` / `5xx` error bodies.

use std::time::Duration;

use serde_json::json;
use supabase_client_storage::{BucketOptions, StorageClient, StorageError};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn client(server: &MockServer) -> StorageClient {
    StorageClient::new(&server.uri(), "SERVICE_ROLE_KEY").unwrap()
}

/// Answer every request with `template`.
async fn respond_all(server: &MockServer, template: ResponseTemplate) {
    Mock::given(wiremock::matchers::any())
        .respond_with(template)
        .mount(server)
        .await;
}

fn assert_decode_error(err: StorageError, what: &str) {
    match err {
        StorageError::Http(e) => assert!(e.is_decode(), "{what}: not a decode error: {e:?}"),
        StorageError::Serialization(_) => {}
        other => panic!("{what}: expected a deserialization error, got {other:?}"),
    }
}

// ─── Timeouts ────────────────────────────────────────────────

#[tokio::test]
async fn total_timeout_cuts_off_a_slow_response() {
    let server = MockServer::start().await;
    respond_all(
        &server,
        ResponseTemplate::new(200)
            .set_body_json(json!([]))
            .set_delay(Duration::from_secs(5)),
    )
    .await;
    let st = client(&server).with_timeout(Duration::from_millis(200));

    let started = std::time::Instant::now();
    let err = st.list_buckets().await.unwrap_err();
    assert!(
        matches!(&err, StorageError::Http(e) if e.is_timeout()),
        "{err:?}"
    );
    let err = st.from("b").download("f.txt").await.unwrap_err();
    assert!(
        matches!(&err, StorageError::Http(e) if e.is_timeout()),
        "{err:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "timeout not applied: {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn response_within_the_timeout_succeeds() {
    let server = MockServer::start().await;
    respond_all(
        &server,
        ResponseTemplate::new(200)
            .set_body_json(json!([]))
            .set_delay(Duration::from_millis(50)),
    )
    .await;
    let st = client(&server).with_timeout(Duration::from_secs(5));
    assert!(st.list_buckets().await.unwrap().is_empty());
}

// ─── 200 with an unexpected body ─────────────────────────────

#[tokio::test]
async fn malformed_json_on_success_is_a_decode_error() {
    for body in ["{not json", "", "<html>ok</html>", "[1, 2,"] {
        let server = MockServer::start().await;
        respond_all(
            &server,
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/json")
                .set_body_string(body),
        )
        .await;
        let st = client(&server).with_auto_retry(false);
        assert_decode_error(
            st.list_buckets().await.unwrap_err(),
            &format!("list_buckets {body:?}"),
        );
        assert_decode_error(
            st.get_bucket("b").await.unwrap_err(),
            &format!("get_bucket {body:?}"),
        );
        assert_decode_error(
            st.create_bucket("b", BucketOptions::new())
                .await
                .unwrap_err(),
            &format!("create_bucket {body:?}"),
        );
        assert_decode_error(
            st.from("b").list(None, None).await.unwrap_err(),
            &format!("list {body:?}"),
        );
        assert_decode_error(
            st.from("b").info("f.txt").await.unwrap_err(),
            &format!("info {body:?}"),
        );
    }
}

#[tokio::test]
async fn wrong_json_shape_on_success_is_a_decode_error() {
    let server = MockServer::start().await;
    // An object where a list is expected, and a list where an object is.
    Mock::given(method("GET"))
        .and(path("/storage/v1/bucket"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": "b"})))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/storage/v1/bucket"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([1, 2])))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/storage/v1/object/list/b"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"name": "x"})))
        .mount(&server)
        .await;
    let st = client(&server).with_auto_retry(false);
    assert_decode_error(st.list_buckets().await.unwrap_err(), "list_buckets");
    assert_decode_error(
        st.create_bucket("b", BucketOptions::new())
            .await
            .unwrap_err(),
        "create_bucket",
    );
    assert_decode_error(st.from("b").list(None, None).await.unwrap_err(), "list");
}

// ─── 4xx / 5xx mapping ───────────────────────────────────────

#[tokio::test]
async fn json_4xx_body_maps_to_api_error() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/storage/v1/bucket"))
        .respond_with(ResponseTemplate::new(409).set_body_json(json!({
            "statusCode": "409",
            "error": "Duplicate",
            "message": "The resource already exists"
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/storage/v1/object/info/authenticated/b/missing.txt"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "statusCode": 404,
            "code": "NoSuchKey",
            "error": "not_found",
            "message": "Object not found"
        })))
        .mount(&server)
        .await;
    let st = client(&server).with_auto_retry(false);

    match st
        .create_bucket("b", BucketOptions::new())
        .await
        .unwrap_err()
    {
        StorageError::Api {
            status,
            message,
            code,
            status_code,
        } => {
            assert_eq!(status, 409);
            assert_eq!(message, "The resource already exists");
            assert_eq!(code.as_deref(), Some("Duplicate"));
            assert_eq!(status_code.as_deref(), Some("409"));
        }
        other => panic!("expected Api error, got {other:?}"),
    }

    // `code` wins over `error`; a numeric `statusCode` is kept as text.
    match st.from("b").info("missing.txt").await.unwrap_err() {
        StorageError::Api {
            status,
            message,
            code,
            status_code,
        } => {
            assert_eq!(status, 400);
            assert_eq!(message, "Object not found");
            assert_eq!(code.as_deref(), Some("NoSuchKey"));
            assert_eq!(status_code.as_deref(), Some("404"));
        }
        other => panic!("expected Api error, got {other:?}"),
    }
}

#[tokio::test]
async fn non_json_4xx_body_maps_to_status_only_api_error() {
    let server = MockServer::start().await;
    respond_all(
        &server,
        ResponseTemplate::new(403).set_body_string("<html>Forbidden</html>"),
    )
    .await;
    let err = client(&server).list_buckets().await.unwrap_err();
    assert_eq!(err.status(), Some(403));
    assert_eq!(err.code(), None);
    assert_eq!(err.to_string(), "Storage API error (403): HTTP 403");
}

#[tokio::test]
async fn json_5xx_body_maps_to_api_error_without_retry() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/storage/v1/bucket/b"))
        .respond_with(ResponseTemplate::new(503).set_body_json(json!({
            "statusCode": "503",
            "error": "ServiceUnavailable",
            "message": "Database is down"
        })))
        .expect(1)
        .mount(&server)
        .await;
    let err = client(&server)
        .with_auto_retry(false)
        .get_bucket("b")
        .await
        .unwrap_err();
    assert_eq!(err.status(), Some(503));
    assert_eq!(err.code(), Some("ServiceUnavailable"));
    assert!(err.to_string().contains("Database is down"), "{err}");
}

#[tokio::test]
async fn non_json_5xx_body_maps_to_status_only_api_error() {
    let server = MockServer::start().await;
    respond_all(
        &server,
        ResponseTemplate::new(502).set_body_string("Bad Gateway"),
    )
    .await;
    let st = client(&server).with_auto_retry(false);
    for err in [
        st.list_buckets().await.unwrap_err(),
        st.from("b").download("f.txt").await.unwrap_err(),
        st.from("b").list(None, None).await.unwrap_err(),
    ] {
        assert_eq!(err.status(), Some(502), "{err:?}");
        assert_eq!(err.code(), None, "{err:?}");
        assert_eq!(err.to_string(), "Storage API error (502): HTTP 502");
    }
}

#[tokio::test]
async fn invalid_set_auth_token_fails_closed_without_sending_default_key() {
    let server = MockServer::start().await;
    respond_all(&server, ResponseTemplate::new(200).set_body_json(json!([]))).await;
    let st = StorageClient::new(&server.uri(), "service-role-secret").unwrap();
    st.set_auth("user-jwt\r\nX-Injected: 1");

    let err = st.list_buckets().await.unwrap_err();
    assert!(matches!(err, StorageError::InvalidConfig(_)), "{err:?}");
    let err = st.from("b").download("file.txt").await.unwrap_err();
    assert!(matches!(err, StorageError::InvalidConfig(_)), "{err:?}");
    assert!(
        server.received_requests().await.unwrap().is_empty(),
        "request must not be sent with fallback API key"
    );
}

#[tokio::test]
async fn create_signed_urls_rejects_traversal_and_normalizes_paths() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/storage/v1/object/sign/b"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            { "path": "a/b.txt", "signedURL": "/object/sign/b/a/b.txt?token=t1", "error": null }
        ])))
        .mount(&server)
        .await;
    let st = client(&server).with_auto_retry(false);

    for bad in [
        vec!["../other/secret.txt"],
        vec!["ok.txt", "a/./b"],
        vec![""],
        vec!["a\tb"],
    ] {
        let err = st.from("b").create_signed_urls(bad, 60).await.unwrap_err();
        assert!(matches!(err, StorageError::InvalidPath(_)), "{err:?}");
    }
    assert!(server.received_requests().await.unwrap().is_empty());

    let res = st
        .from("b")
        .create_signed_urls(vec!["/a//b.txt/"], 60)
        .await
        .unwrap();
    assert_eq!(res.len(), 1);
    let reqs = server.received_requests().await.unwrap();
    let body: serde_json::Value = reqs[0].body_json().unwrap();
    assert_eq!(body["paths"], json!(["a/b.txt"]));
}

#[tokio::test]
async fn signed_url_rejects_non_http_scheme_from_server() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/storage/v1/object/sign/b/a.txt"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "signedURL": "javascript:alert(1)" })),
        )
        .mount(&server)
        .await;
    let err = client(&server)
        .from("b")
        .create_signed_url("a.txt", 60)
        .await
        .unwrap_err();
    assert!(matches!(err, StorageError::InvalidConfig(_)), "{err:?}");
}

#[tokio::test]
async fn analytics_namespace_rejects_unit_separator() {
    let server = MockServer::start().await;
    let st = client(&server).with_auto_retry(false);
    let err = st
        .analytics()
        .from("wh")
        .create_namespace(&["a\u{1f}b"], None)
        .await
        .unwrap_err();
    assert!(matches!(err, StorageError::InvalidPath(_)), "{err:?}");
    assert!(server.received_requests().await.unwrap().is_empty());
}
