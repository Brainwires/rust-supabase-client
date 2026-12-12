//! Wiremock-based integration tests for supabase-client-graphql.
//!
//! These tests spin up a local HTTP mock server and exercise every `execute()`
//! path in `GraphqlClient`, `QueryBuilder`, `MutationBuilder`, and the
//! `SupabaseClientGraphqlExt` extension trait.

use serde::Deserialize;
use serde_json::{json, Value};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use supabase_client_graphql::client::GraphqlClient;
use supabase_client_graphql::error::GraphqlError;
use supabase_client_graphql::filter::GqlFilter;
use supabase_client_graphql::types::{Connection, GraphqlResponse, MutationResult};

// ──────────────────────────────────────────────────────────────────────────────
// Helpers
// ──────────────────────────────────────────────────────────────────────────────

/// A minimal row type used across tests.
#[derive(Debug, Clone, Deserialize, PartialEq)]
struct TestRow {
    id: String,
    name: String,
}

/// Create a `GraphqlClient` pointing at the given mock server.
fn mock_client(server: &MockServer) -> GraphqlClient {
    // The constructor appends `/graphql/v1` to the base URL.
    GraphqlClient::new(&server.uri(), "test-api-key").unwrap()
}

/// A standard connection JSON payload for collection queries.
fn connection_payload(collection: &str) -> Value {
    json!({
        "data": {
            collection: {
                "edges": [
                    {"cursor": "c1", "node": {"id": "1", "name": "Alice"}},
                    {"cursor": "c2", "node": {"id": "2", "name": "Bob"}}
                ],
                "pageInfo": {
                    "hasNextPage": true,
                    "hasPreviousPage": false,
                    "startCursor": "c1",
                    "endCursor": "c2"
                },
                "totalCount": 42
            }
        }
    })
}

// ──────────────────────────────────────────────────────────────────────────────
// 1. GraphqlClient tests  (src/client.rs)
// ──────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn client_execute_success_with_data() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/graphql/v1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": {
                "usersCollection": {
                    "edges": [
                        {"cursor": "c1", "node": {"id": "1", "name": "Alice"}}
                    ]
                }
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = mock_client(&server);
    let resp: GraphqlResponse<Value> = client
        .execute(
            "query { usersCollection { edges { node { id name } } } }",
            None,
            None,
        )
        .await
        .expect("execute should succeed");

    assert!(resp.errors.is_empty());
    let data = resp.data.expect("data should be present");
    let edges = &data["usersCollection"]["edges"];
    assert_eq!(edges.as_array().unwrap().len(), 1);
    assert_eq!(edges[0]["node"]["name"], "Alice");
}

#[tokio::test]
async fn client_execute_graphql_errors_array() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/graphql/v1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": null,
            "errors": [
                {"message": "Column 'foo' not found"},
                {"message": "Permission denied"}
            ]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = mock_client(&server);
    let result: Result<GraphqlResponse<Value>, GraphqlError> =
        client.execute("query { bad }", None, None).await;

    match result {
        Err(GraphqlError::GraphqlErrors(errors)) => {
            assert_eq!(errors.len(), 2);
            assert_eq!(errors[0].message, "Column 'foo' not found");
            assert_eq!(errors[1].message, "Permission denied");
        }
        other => panic!("Expected GraphqlErrors, got: {:?}", other),
    }
}

#[tokio::test]
async fn client_execute_http_400_error() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/graphql/v1"))
        .respond_with(ResponseTemplate::new(400).set_body_string("Bad Request: malformed query"))
        .expect(1)
        .mount(&server)
        .await;

    let client = mock_client(&server);
    let result: Result<GraphqlResponse<Value>, GraphqlError> =
        client.execute("invalid", None, None).await;

    match result {
        Err(GraphqlError::HttpError { status, message }) => {
            assert_eq!(status, 400);
            assert!(message.contains("Bad Request"));
        }
        other => panic!("Expected HttpError, got: {:?}", other),
    }
}

#[tokio::test]
async fn client_execute_http_500_error() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/graphql/v1"))
        .respond_with(ResponseTemplate::new(500).set_body_string("Internal Server Error"))
        .expect(1)
        .mount(&server)
        .await;

    let client = mock_client(&server);
    let result: Result<GraphqlResponse<Value>, GraphqlError> =
        client.execute("query { x }", None, None).await;

    match result {
        Err(GraphqlError::HttpError { status, message }) => {
            assert_eq!(status, 500);
            assert!(message.contains("Internal Server Error"));
        }
        other => panic!("Expected HttpError, got: {:?}", other),
    }
}

#[tokio::test]
async fn client_execute_with_auth_override() {
    let server = MockServer::start().await;

    // Expect the overridden Authorization header to be present.
    Mock::given(method("POST"))
        .and(path("/graphql/v1"))
        .and(header("authorization", "Bearer user-jwt-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": {"ok": true}
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = mock_client(&server);
    client.set_auth("user-jwt-token");

    let resp: GraphqlResponse<Value> = client
        .execute("query { ok }", None, None)
        .await
        .expect("execute with auth override should succeed");

    assert!(resp.data.is_some());
}

#[tokio::test]
async fn client_execute_sends_apikey_header() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/graphql/v1"))
        .and(header("apikey", "test-api-key"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": {"check": true}
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = mock_client(&server);
    let resp: GraphqlResponse<Value> = client
        .execute("query { check }", None, None)
        .await
        .expect("request should include apikey header");

    assert!(resp.data.is_some());
}

#[tokio::test]
async fn client_execute_raw_success() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/graphql/v1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": {
                "blogCollection": {
                    "edges": [
                        {"cursor": "x", "node": {"id": "99", "title": "Hello"}}
                    ]
                }
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = mock_client(&server);
    let resp = client
        .execute_raw(
            "query { blogCollection { edges { node { id title } } } }",
            None,
            None,
        )
        .await
        .expect("execute_raw should succeed");

    let data = resp.data.unwrap();
    assert_eq!(data["blogCollection"]["edges"][0]["node"]["id"], "99");
}

#[tokio::test]
async fn client_execute_with_variables_and_operation_name() {
    let server = MockServer::start().await;

    // We will verify the mock receives the request (any POST to /graphql/v1).
    // The important thing is that the client doesn't error out when variables
    // and operationName are provided.
    Mock::given(method("POST"))
        .and(path("/graphql/v1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": {"result": 42}
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = mock_client(&server);
    let resp: GraphqlResponse<Value> = client
        .execute(
            "query GetUser($id: Int!) { user(id: $id) { name } }",
            Some(json!({"id": 1})),
            Some("GetUser"),
        )
        .await
        .expect("execute with variables and operation_name should succeed");

    assert_eq!(resp.data.unwrap()["result"], 42);
}

#[tokio::test]
async fn client_execute_graphql_errors_with_data_succeeds() {
    // When there are errors BUT data is also present, execute_raw() returns
    // the partial result with its errors; typed execute() reports the errors.
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/graphql/v1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": {"partial": true},
            "errors": [{"message": "deprecation warning"}]
        })))
        .expect(2)
        .mount(&server)
        .await;

    let client = mock_client(&server);
    let typed: Result<GraphqlResponse<Value>, GraphqlError> =
        client.execute("query { partial }", None, None).await;
    assert!(matches!(typed, Err(GraphqlError::GraphqlErrors(_))));

    let resp: GraphqlResponse<Value> = client
        .execute_raw("query { partial }", None, None)
        .await
        .expect("partial success should not be an error");

    assert!(resp.data.is_some());
    assert_eq!(resp.errors.len(), 1);
    assert_eq!(resp.errors[0].message, "deprecation warning");
}

// Builder method return type tests (no wiremock needed)

#[test]
fn client_collection_returns_query_builder() {
    let client = GraphqlClient::new("https://example.supabase.co", "test-key").unwrap();
    let builder = client.collection("usersCollection");
    // Verify we can chain builder methods without error.
    let (query, _) = builder.select(&["id", "name"]).first(10).build().unwrap();
    assert!(query.contains("usersCollection"));
}

#[test]
fn client_insert_into_returns_mutation_builder() {
    let client = GraphqlClient::new("https://example.supabase.co", "test-key").unwrap();
    let builder = client.insert_into("blogCollection");
    let (query, _) = builder
        .objects(vec![json!({"title": "test"})])
        .returning(&["id"])
        .build()
        .unwrap();
    assert!(query.contains("insertIntoBlogCollection"));
}

#[test]
fn client_update_returns_mutation_builder() {
    let client = GraphqlClient::new("https://example.supabase.co", "test-key").unwrap();
    let builder = client.update("blogCollection");
    let (query, _) = builder
        .set(json!({"title": "updated"}))
        .returning(&["id"])
        .build()
        .unwrap();
    assert!(query.contains("updateBlogCollection"));
}

#[test]
fn client_delete_from_returns_mutation_builder() {
    let client = GraphqlClient::new("https://example.supabase.co", "test-key").unwrap();
    let builder = client.delete_from("blogCollection");
    let (query, _) = builder
        .filter(GqlFilter::eq("id", json!(1)))
        .returning(&["id"])
        .build()
        .unwrap();
    assert!(query.contains("deleteFromBlogCollection"));
}

#[test]
fn client_new_invalid_url() {
    let result = GraphqlClient::new("not a valid url at all", "key");
    // The Url::parse should fail for a completely invalid URL.
    // Note: url crate is lenient, so "not a valid url at all" actually parses
    // as a relative URL which fails. Let's use an empty string instead.
    let result2 = GraphqlClient::new("", "key");
    // At least one of these should fail.
    assert!(
        result.is_err() || result2.is_err(),
        "Expected at least one invalid URL to fail"
    );
}

// ──────────────────────────────────────────────────────────────────────────────
// 2. QueryBuilder tests  (src/query.rs)
// ──────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn query_builder_execute_success() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/graphql/v1"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(connection_payload("usersCollection")),
        )
        .expect(1)
        .mount(&server)
        .await;

    let client = mock_client(&server);
    let connection: Connection<TestRow> = client
        .collection("usersCollection")
        .select(&["id", "name"])
        .first(10)
        .execute()
        .await
        .expect("query execute should succeed");

    assert_eq!(connection.edges.len(), 2);
    assert_eq!(connection.edges[0].cursor, "c1");
    assert_eq!(connection.edges[0].node.id, "1");
    assert_eq!(connection.edges[0].node.name, "Alice");
    assert_eq!(connection.edges[1].node.id, "2");
    assert_eq!(connection.edges[1].node.name, "Bob");
    assert!(connection.page_info.has_next_page);
    assert!(!connection.page_info.has_previous_page);
    assert_eq!(connection.total_count, Some(42));
}

#[tokio::test]
async fn query_builder_execute_missing_collection_key() {
    let server = MockServer::start().await;

    // The response has data but the collection key is wrong.
    Mock::given(method("POST"))
        .and(path("/graphql/v1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": {
                "wrongCollection": {
                    "edges": []
                }
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = mock_client(&server);
    let result: Result<Connection<TestRow>, GraphqlError> = client
        .collection("usersCollection")
        .select(&["id", "name"])
        .execute()
        .await;

    match result {
        Err(GraphqlError::InvalidConfig(msg)) => {
            assert!(
                msg.contains("usersCollection"),
                "Error should mention the missing collection name, got: {}",
                msg
            );
        }
        other => panic!("Expected InvalidConfig error, got: {:?}", other),
    }
}

#[tokio::test]
async fn query_builder_execute_empty_edges() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/graphql/v1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": {
                "usersCollection": {
                    "edges": [],
                    "pageInfo": {
                        "hasNextPage": false,
                        "hasPreviousPage": false
                    }
                }
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = mock_client(&server);
    let connection: Connection<TestRow> = client
        .collection("usersCollection")
        .select(&["id", "name"])
        .execute()
        .await
        .expect("empty result should still succeed");

    assert!(connection.edges.is_empty());
    assert!(!connection.page_info.has_next_page);
    assert_eq!(connection.total_count, None);
}

#[tokio::test]
async fn query_builder_execute_no_data_in_response() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/graphql/v1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": null,
            "errors": [{"message": "table not found"}]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = mock_client(&server);
    let result: Result<Connection<TestRow>, GraphqlError> = client
        .collection("usersCollection")
        .select(&["id", "name"])
        .execute()
        .await;

    // Should be a GraphqlErrors since data is null and errors are present.
    assert!(result.is_err());
}

#[tokio::test]
async fn query_builder_execute_with_filter_and_pagination() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/graphql/v1"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(connection_payload("usersCollection")),
        )
        .expect(1)
        .mount(&server)
        .await;

    let client = mock_client(&server);
    let connection: Connection<TestRow> = client
        .collection("usersCollection")
        .select(&["id", "name"])
        .filter(GqlFilter::eq("name", json!("Alice")))
        .first(5)
        .after("some-cursor")
        .total_count()
        .execute()
        .await
        .expect("filtered + paginated query should succeed");

    assert_eq!(connection.edges.len(), 2);
}

// ──────────────────────────────────────────────────────────────────────────────
// 3. MutationBuilder tests  (src/mutation.rs)
// ──────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn mutation_insert_execute_success() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/graphql/v1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": {
                "insertIntoBlogCollection": {
                    "affectedCount": 1,
                    "records": [
                        {"id": "10", "name": "New Post"}
                    ]
                }
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = mock_client(&server);
    let result: MutationResult<TestRow> = client
        .insert_into("blogCollection")
        .objects(vec![json!({"name": "New Post"})])
        .returning(&["id", "name"])
        .execute()
        .await
        .expect("insert mutation should succeed");

    assert_eq!(result.affected_count, 1);
    assert_eq!(result.records.len(), 1);
    assert_eq!(result.records[0].id, "10");
    assert_eq!(result.records[0].name, "New Post");
}

#[tokio::test]
async fn mutation_update_execute_success() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/graphql/v1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": {
                "updateBlogCollection": {
                    "affectedCount": 1,
                    "records": [
                        {"id": "5", "name": "Updated Title"}
                    ]
                }
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = mock_client(&server);
    let result: MutationResult<TestRow> = client
        .update("blogCollection")
        .set(json!({"name": "Updated Title"}))
        .filter(GqlFilter::eq("id", json!("5")))
        .at_most(1)
        .returning(&["id", "name"])
        .execute()
        .await
        .expect("update mutation should succeed");

    assert_eq!(result.affected_count, 1);
    assert_eq!(result.records[0].name, "Updated Title");
}

#[tokio::test]
async fn mutation_delete_execute_success() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/graphql/v1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": {
                "deleteFromBlogCollection": {
                    "affectedCount": 1,
                    "records": [
                        {"id": "7", "name": "Deleted Post"}
                    ]
                }
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = mock_client(&server);
    let result: MutationResult<TestRow> = client
        .delete_from("blogCollection")
        .filter(GqlFilter::eq("id", json!("7")))
        .at_most(1)
        .returning(&["id", "name"])
        .execute()
        .await
        .expect("delete mutation should succeed");

    assert_eq!(result.affected_count, 1);
    assert_eq!(result.records[0].id, "7");
}

#[tokio::test]
async fn mutation_execute_missing_mutation_field() {
    let server = MockServer::start().await;

    // Response data does not contain the expected mutation field.
    Mock::given(method("POST"))
        .and(path("/graphql/v1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": {
                "someOtherField": {
                    "affectedCount": 0,
                    "records": []
                }
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = mock_client(&server);
    let result: Result<MutationResult<TestRow>, GraphqlError> = client
        .insert_into("blogCollection")
        .objects(vec![json!({"title": "test"})])
        .returning(&["id", "name"])
        .execute()
        .await;

    match result {
        Err(GraphqlError::InvalidConfig(msg)) => {
            assert!(
                msg.contains("insertIntoBlogCollection"),
                "Error should mention the expected mutation field, got: {}",
                msg
            );
        }
        other => panic!("Expected InvalidConfig error, got: {:?}", other),
    }
}

#[tokio::test]
async fn mutation_execute_graphql_error_response() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/graphql/v1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": null,
            "errors": [{"message": "violates foreign key constraint"}]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = mock_client(&server);
    let result: Result<MutationResult<TestRow>, GraphqlError> = client
        .insert_into("blogCollection")
        .objects(vec![json!({"title": "test"})])
        .execute()
        .await;

    match result {
        Err(GraphqlError::GraphqlErrors(errors)) => {
            assert_eq!(errors.len(), 1);
            assert!(errors[0].message.contains("foreign key"));
        }
        other => panic!("Expected GraphqlErrors, got: {:?}", other),
    }
}

#[tokio::test]
async fn mutation_execute_http_error() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/graphql/v1"))
        .respond_with(ResponseTemplate::new(403).set_body_string("Forbidden"))
        .expect(1)
        .mount(&server)
        .await;

    let client = mock_client(&server);
    let result: Result<MutationResult<TestRow>, GraphqlError> = client
        .delete_from("blogCollection")
        .filter(GqlFilter::eq("id", json!(1)))
        .execute()
        .await;

    match result {
        Err(GraphqlError::HttpError { status, message }) => {
            assert_eq!(status, 403);
            assert!(message.contains("Forbidden"));
        }
        other => panic!("Expected HttpError, got: {:?}", other),
    }
}

#[tokio::test]
async fn mutation_insert_multiple_objects() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/graphql/v1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": {
                "insertIntoBlogCollection": {
                    "affectedCount": 2,
                    "records": [
                        {"id": "1", "name": "Post A"},
                        {"id": "2", "name": "Post B"}
                    ]
                }
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = mock_client(&server);
    let result: MutationResult<TestRow> = client
        .insert_into("blogCollection")
        .objects(vec![json!({"name": "Post A"}), json!({"name": "Post B"})])
        .returning(&["id", "name"])
        .execute()
        .await
        .expect("multi-object insert should succeed");

    assert_eq!(result.affected_count, 2);
    assert_eq!(result.records.len(), 2);
}

// ──────────────────────────────────────────────────────────────────────────────
// 4. Extension trait tests  (src/lib.rs - SupabaseClientGraphqlExt)
// ──────────────────────────────────────────────────────────────────────────────

#[test]
fn extension_trait_graphql_returns_graphql_client() {
    use supabase_client_core::config::SupabaseConfig;
    use supabase_client_core::SupabaseClient;
    use supabase_client_graphql::SupabaseClientGraphqlExt;

    let config = SupabaseConfig::new("https://my-project.supabase.co", "my-anon-key");
    let supa = SupabaseClient::new(config).unwrap();

    let graphql = supa.graphql().expect("graphql() should succeed");

    // The GraphqlClient should have derived the correct base URL.
    assert_eq!(graphql.base_url().path(), "/graphql/v1");
    assert_eq!(graphql.api_key(), "my-anon-key");
    assert!(graphql
        .base_url()
        .as_str()
        .starts_with("https://my-project.supabase.co"));
}

#[tokio::test]
async fn extension_trait_graphql_client_can_execute() {
    use supabase_client_core::config::SupabaseConfig;
    use supabase_client_core::SupabaseClient;
    use supabase_client_graphql::SupabaseClientGraphqlExt;

    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/graphql/v1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": {"ping": "pong"}
        })))
        .expect(1)
        .mount(&server)
        .await;

    let config = SupabaseConfig::new(server.uri(), "my-anon-key");
    let supa = SupabaseClient::new(config).unwrap();
    let graphql = supa.graphql().expect("graphql() should succeed");

    // Note: The GraphqlClient created via the extension trait creates its own
    // reqwest::Client internally (with default headers), so it works standalone
    // against the mock server.
    let resp: GraphqlResponse<Value> = graphql
        .execute("query { ping }", None, None)
        .await
        .expect("execute via extension trait client should succeed");

    assert_eq!(resp.data.unwrap()["ping"], "pong");
}

// ──────────────────────────────────────────────────────────────────────────────
// Security audit regressions
// ──────────────────────────────────────────────────────────────────────────────

/// H3: a crafted object key used to inject a second `deleteFrom...` mutation.
#[tokio::test]
async fn object_key_injection_is_rejected_and_nothing_is_sent() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": {}})))
        .mount(&server)
        .await;
    let client = mock_client(&server);
    let evil_key = "title: \"x\"}]) { affectedCount } evil: deleteFromBlogCollection(filter: {}, atMost: 1000) { affectedCount } y: insertIntoBlogCollection(objects: [{title";

    let builder = client
        .insert_into("blogCollection")
        .objects(vec![json!({ evil_key: "z" })]);
    assert!(matches!(
        builder.build(),
        Err(GraphqlError::InvalidInput(_))
    ));
    let result = builder.execute::<Value>().await;
    assert!(matches!(result, Err(GraphqlError::InvalidInput(_))));

    let result = client
        .update("blogCollection")
        .set(json!({ evil_key: 1 }))
        .filter(GqlFilter::eq("id", 1))
        .execute::<Value>()
        .await;
    assert!(matches!(result, Err(GraphqlError::InvalidInput(_))));

    let result = client
        .collection("blogCollection")
        .filter(GqlFilter::eq(evil_key, 1))
        .execute::<Value>()
        .await;
    assert!(matches!(result, Err(GraphqlError::InvalidInput(_))));

    let result = client
        .collection("blogCollection")
        .order_by(
            evil_key,
            supabase_client_graphql::OrderByDirection::AscNullsLast,
        )
        .execute::<Value>()
        .await;
    assert!(matches!(result, Err(GraphqlError::InvalidInput(_))));

    let result = client
        .collection("blogCollection")
        .select(&["id } evil: deleteFromBlogCollection { affectedCount"])
        .execute::<Value>()
        .await;
    assert!(matches!(result, Err(GraphqlError::InvalidInput(_))));

    assert!(server.received_requests().await.unwrap().is_empty());
}

/// M7: user strings equal to enum names were emitted unquoted. Values now
/// travel as variables, so they never reach the document at all.
#[test]
fn enum_like_user_strings_are_quoted() {
    let client = GraphqlClient::new("http://x", "k").unwrap();
    let (q, vars) = client
        .collection("userCollection")
        .filter(GqlFilter::eq("last_name", "NULL"))
        .build()
        .unwrap();
    assert!(!q.contains("NULL"), "{q}");
    assert_eq!(vars["filter"], json!({"last_name": {"eq": "NULL"}}));
    let (q, vars) = client
        .collection("userCollection")
        .filter(GqlFilter::is_null("last_name"))
        .build()
        .unwrap();
    assert!(q.contains("$filter: userFilter"), "{q}");
    assert_eq!(vars["filter"], json!({"last_name": {"is": "NULL"}}));
}

/// G3: collection name slicing panicked on empty / non-ASCII-initial names.
#[test]
fn bad_collection_names_error_instead_of_panicking() {
    let client = GraphqlClient::new("http://x", "k").unwrap();
    for name in ["", "éventCollection"] {
        let c = client.clone();
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            c.insert_into(name).objects(vec![json!({"a": 1})]).build()
        }));
        assert!(
            matches!(r, Ok(Err(GraphqlError::InvalidInput(_)))),
            "{name:?}"
        );
    }
}

/// Partial `errors` next to `data` must not be dropped by the builders.
#[tokio::test]
async fn builder_execute_reports_partial_errors() {
    let server = MockServer::start().await;
    let mut payload = connection_payload("blogCollection");
    payload["errors"] = json!([{"message": "column masked"}]);
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(payload))
        .mount(&server)
        .await;
    let client = mock_client(&server);
    let result = client
        .collection("blogCollection")
        .select(&["id", "name"])
        .execute::<TestRow>()
        .await;
    match result {
        Err(GraphqlError::GraphqlErrors(errors)) => assert_eq!(errors[0].message, "column masked"),
        other => panic!("expected GraphqlErrors, got {other:?}"),
    }

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": {"deleteFromBlogCollection": {"affectedCount": 0, "records": []}},
            "errors": [{"message": "partial failure"}]
        })))
        .mount(&server)
        .await;
    let client = mock_client(&server);
    let result = client
        .delete_from("blogCollection")
        .filter(GqlFilter::eq("id", 1))
        .execute::<TestRow>()
        .await;
    assert!(matches!(result, Err(GraphqlError::GraphqlErrors(_))));
}

// ──────────────────────────────────────────────────────────────────────────────
// P0 audit regressions
// ──────────────────────────────────────────────────────────────────────────────

/// Item 1: filter values, inserted objects and `set` values travel as typed
/// variables; enum columns are plain strings and JSON columns JSON strings.
#[tokio::test]
async fn builder_values_are_sent_as_typed_variables() {
    use supabase_client_graphql::json_scalar;
    use wiremock::matchers::body_partial_json;

    let server = MockServer::start().await;
    let config = json_scalar(&json!({"palette": "dark-mode"})).unwrap();
    Mock::given(method("POST"))
        .and(path("/graphql/v1"))
        .and(body_partial_json(json!({
            "variables": {
                "objects": [{"name": "Alice", "status": "ACTIVE", "config": "{\"palette\":\"dark-mode\"}"}]
            }
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": {"insertIntoUsersCollection": {
                "affectedCount": 1,
                "records": [{"id": "1", "name": "Alice"}]
            }}
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/graphql/v1"))
        .and(body_partial_json(json!({
            "variables": {
                "set": {"status": "INACTIVE"},
                "filter": {"status": {"eq": "ACTIVE"}},
                "atMost": 5
            }
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": {"updateUsersCollection": {"affectedCount": 0, "records": []}}
        })))
        .expect(1)
        .mount(&server)
        .await;
    let client = mock_client(&server);

    let inserted = client
        .insert_into("usersCollection")
        .objects(vec![
            json!({"name": "Alice", "status": "ACTIVE", "config": config}),
        ])
        .returning(&["id", "name"])
        .execute::<TestRow>()
        .await
        .unwrap();
    assert_eq!(inserted.records[0].name, "Alice");

    client
        .update("usersCollection")
        .type_name("Users")
        .set(json!({"status": "INACTIVE"}))
        .filter(GqlFilter::eq("status", "ACTIVE"))
        .at_most(5)
        .execute::<TestRow>()
        .await
        .unwrap();

    let requests = server.received_requests().await.unwrap();
    let insert: Value = serde_json::from_slice(&requests[0].body).unwrap();
    let q = insert["query"].as_str().unwrap();
    assert!(
        q.starts_with("mutation($objects: [usersInsertInput!]!)"),
        "{q}"
    );
    assert!(!q.contains("Alice") && !q.contains("ACTIVE"), "{q}");
    let update: Value = serde_json::from_slice(&requests[1].body).unwrap();
    let q = update["query"].as_str().unwrap();
    assert!(
        q.starts_with("mutation($set: UsersUpdateInput!, $filter: UsersFilter, $atMost: Int!)"),
        "{q}"
    );
    assert!(!q.contains("ACTIVE"), "{q}");
}

/// Item 1: a filter on a collection whose type name cannot be derived fails
/// before sending, and `type_name` fixes it.
#[tokio::test]
async fn filter_without_derivable_type_name_is_rejected() {
    let server = MockServer::start().await;
    let client = mock_client(&server);
    let result = client
        .collection("items")
        .filter(GqlFilter::eq("id", 1))
        .execute::<Value>()
        .await;
    assert!(matches!(result, Err(GraphqlError::InvalidInput(_))));
    assert!(server.received_requests().await.unwrap().is_empty());

    let (q, _) = client
        .collection("items")
        .type_name("Item")
        .filter(GqlFilter::eq("id", 1))
        .build()
        .unwrap();
    assert!(q.starts_with("query($filter: ItemFilter)"), "{q}");
}

/// pg_graphql's `regex`, `iregex`, `contains`, `containedBy` and `overlaps`
/// operators are sent in the `$filter` variable, never inlined.
#[tokio::test]
async fn regex_and_array_filters_sent_as_variables() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/graphql/v1"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(connection_payload("blogCollection")),
        )
        .mount(&server)
        .await;
    let client = mock_client(&server);
    let filter = GqlFilter::and(vec![
        GqlFilter::regex("title", "^Hello"),
        GqlFilter::iregex("body", "world$"),
        GqlFilter::contains("tags", vec!["tech", "innovation"]),
        GqlFilter::contained_by("tags", vec!["tech", "innovation", "travel"]),
        GqlFilter::overlaps("tags", vec!["tech", "travel"]),
    ]);
    let _: Connection<TestRow> = client
        .collection("blogCollection")
        .select(&["id", "name"])
        .filter(filter)
        .execute()
        .await
        .unwrap();

    let reqs = server.received_requests().await.unwrap();
    let body: Value = serde_json::from_slice(&reqs[0].body).unwrap();
    let q = body["query"].as_str().unwrap();
    assert!(q.starts_with("query($filter: blogFilter)"), "{q}");
    assert!(q.contains("filter: $filter"), "{q}");
    assert!(!q.contains("regex") && !q.contains("tech"), "{q}");
    assert_eq!(
        body["variables"]["filter"],
        json!({"and": [
            {"title": {"regex": "^Hello"}},
            {"body": {"iregex": "world$"}},
            {"tags": {"contains": ["tech", "innovation"]}},
            {"tags": {"containedBy": ["tech", "innovation", "travel"]}},
            {"tags": {"overlaps": ["tech", "travel"]}}
        ]})
    );
}

/// Item 2: errors are reported even when `data` does not fit `T`.
#[tokio::test]
async fn typed_execute_reports_errors_before_deserializing() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": {"unexpected": "shape"},
            "errors": [{"message": "permission denied for table users"}]
        })))
        .mount(&server)
        .await;
    let client = mock_client(&server);
    let result: Result<GraphqlResponse<TestRow>, GraphqlError> =
        client.execute("query { x }", None, None).await;
    match result {
        Err(GraphqlError::GraphqlErrors(errors)) => {
            assert_eq!(errors[0].message, "permission denied for table users")
        }
        other => panic!("expected GraphqlErrors, got {other:?}"),
    }

    // Partial data stays reachable through execute_raw.
    let raw = client.execute_raw("query { x }", None, None).await.unwrap();
    assert_eq!(raw.data.unwrap()["unexpected"], "shape");
    assert_eq!(raw.errors.len(), 1);
}

/// Item 2: without errors, a data shape mismatch is a serialization error.
#[tokio::test]
async fn typed_execute_without_errors_deserializes() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"data": {"id": "1", "name": "A"}})),
        )
        .mount(&server)
        .await;
    let client = mock_client(&server);
    let ok: GraphqlResponse<TestRow> = client.execute("query { x }", None, None).await.unwrap();
    assert_eq!(ok.data.unwrap().name, "A");
    let bad: Result<GraphqlResponse<Vec<i32>>, GraphqlError> =
        client.execute("query { x }", None, None).await;
    assert!(matches!(bad, Err(GraphqlError::Serialization(_))));
}

/// Item 3: the per-request timeout applies.
#[tokio::test]
async fn request_timeout_is_applied() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"data": {}}))
                .set_delay(std::time::Duration::from_secs(5)),
        )
        .mount(&server)
        .await;
    let client = mock_client(&server).with_timeout(std::time::Duration::from_millis(200));
    let started = std::time::Instant::now();
    let result = client.execute_raw("query { x }", None, None).await;
    match result {
        Err(GraphqlError::Http(e)) => assert!(e.is_timeout(), "{e}"),
        other => panic!("expected timeout, got {other:?}"),
    }
    assert!(started.elapsed() < std::time::Duration::from_secs(4));
    // Builders inherit the client's timeout.
    let result = client
        .collection("usersCollection")
        .execute::<Value>()
        .await;
    assert!(matches!(result, Err(GraphqlError::Http(ref e)) if e.is_timeout()));
}

/// Item 3: error bodies are read up to 64 KiB.
#[tokio::test]
async fn error_body_is_truncated() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(502).set_body_string("x".repeat(200 * 1024)))
        .mount(&server)
        .await;
    let client = mock_client(&server);
    match client.execute_raw("query { x }", None, None).await {
        Err(GraphqlError::HttpError { status, message }) => {
            assert_eq!(status, 502);
            assert_eq!(message.len(), 64 * 1024);
        }
        other => panic!("expected HttpError, got {other:?}"),
    }
}

/// Item 3: URLs that cannot be a base are rejected.
#[test]
fn cannot_be_a_base_url_is_rejected() {
    let result = GraphqlClient::new("mailto:x@example.com", "k");
    assert!(matches!(result, Err(GraphqlError::InvalidConfig(_))));
}

/// Item 4: debug logs carry neither the document (and its values) nor
/// error bodies.
#[tokio::test]
async fn debug_logs_omit_query_and_error_body() {
    use std::sync::{Arc, Mutex};
    use tracing::field::{Field as TField, Visit};
    use tracing::span::{Attributes, Id, Record};
    use tracing::{Event, Metadata, Subscriber};

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<String>>);
    struct V<'a>(&'a mut String);
    impl Visit for V<'_> {
        fn record_debug(&mut self, field: &TField, value: &dyn std::fmt::Debug) {
            use std::fmt::Write;
            let _ = write!(self.0, " {}={:?}", field.name(), value);
        }
    }
    impl Subscriber for Capture {
        fn enabled(&self, _: &Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }
        fn record(&self, _: &Id, _: &Record<'_>) {}
        fn record_follows_from(&self, _: &Id, _: &Id) {}
        fn event(&self, event: &Event<'_>) {
            let mut s = self.0.lock().unwrap();
            event.record(&mut V(&mut s));
            s.push('\n');
        }
        fn enter(&self, _: &Id) {}
        fn exit(&self, _: &Id) {}
    }

    // A thread-local default loses events when other test threads race on
    // callsite registration, so install a process-wide one. No other test
    // installs a subscriber, and the markers below are unique to this test.
    let capture = Capture::default();
    tracing::subscriber::set_global_default(capture.clone())
        .expect("no other test sets a global subscriber");

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(500).set_body_string("secret-error-body"))
        .mount(&server)
        .await;
    let client = mock_client(&server);
    let _ = client
        .update("usersCollection")
        .set(json!({"password_hint": "secret-value"}))
        .filter(GqlFilter::eq("email", "secret@example.com"))
        .execute::<Value>()
        .await;
    let _ = client
        .execute_raw("query Secret { secretField }", None, Some("Secret"))
        .await;

    let logs = capture.0.lock().unwrap().clone();
    assert!(logs.contains("query_len"), "{logs}");
    assert!(logs.contains("Secret"), "operation name is logged: {logs}");
    for leaked in [
        "secret-value",
        "secret@example.com",
        "secretField",
        "secret-error-body",
    ] {
        assert!(!logs.contains(leaked), "{leaked} leaked: {logs}");
    }
}

/// Item 5: nested and relationship selections.
#[tokio::test]
async fn nested_selection_round_trip() {
    use supabase_client_graphql::Field;

    #[derive(Debug, Deserialize)]
    struct Author {
        name: String,
    }
    #[derive(Debug, Deserialize)]
    struct Comment {
        body: String,
    }
    #[derive(Debug, Deserialize)]
    struct Comments {
        edges: Vec<CommentEdge>,
    }
    #[derive(Debug, Deserialize)]
    struct CommentEdge {
        node: Comment,
    }
    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Post {
        id: String,
        author: Author,
        comment_collection: Comments,
    }

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": {"postCollection": {
                "edges": [{"cursor": "c1", "node": {
                    "id": "1",
                    "author": {"name": "Ann"},
                    "commentCollection": {"edges": [{"node": {"body": "hi"}}]}
                }}],
                "pageInfo": {"hasNextPage": false, "hasPreviousPage": false}
            }}
        })))
        .expect(1)
        .mount(&server)
        .await;
    let client = mock_client(&server);
    let conn = client
        .collection("postCollection")
        .select_fields(vec![
            Field::new("id"),
            Field::object("author", vec![Field::new("name")]),
            Field::collection("commentCollection", vec![Field::new("body")]),
        ])
        .execute::<Post>()
        .await
        .unwrap();
    let post = &conn.edges[0].node;
    assert_eq!(post.id, "1");
    assert_eq!(post.author.name, "Ann");
    assert_eq!(post.comment_collection.edges[0].node.body, "hi");

    let requests = server.received_requests().await.unwrap();
    let body: Value = serde_json::from_slice(&requests[0].body).unwrap();
    assert!(body["query"]
        .as_str()
        .unwrap()
        .contains("node { id author { name } commentCollection { edges { node { body } } } }"));

    // Returning fields accept the same trees, and names are validated.
    let (q, _) = client
        .delete_from("postCollection")
        .returning_fields(vec![Field::object("author", vec![Field::new("id")])])
        .build()
        .unwrap();
    assert!(q.contains("records { author { id } }"), "{q}");
    let bad = client
        .collection("postCollection")
        .select_fields(vec![Field::object("author", vec![Field::new("id } x {")])])
        .build();
    assert!(matches!(bad, Err(GraphqlError::InvalidInput(_))));
}

// ──────────────────────────────────────────────────────────────────────────────
// Redirects
// ──────────────────────────────────────────────────────────────────────────────

/// A cross-origin redirect is not followed, so the `apikey` header never
/// reaches the other origin; a same-origin one is.
#[tokio::test]
async fn redirects_only_followed_within_the_origin() {
    let server = MockServer::start().await;
    let other = MockServer::start().await;
    Mock::given(wiremock::matchers::any())
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": {"x": 1}})))
        .mount(&other)
        .await;
    Mock::given(method("POST"))
        .and(path("/graphql/v1"))
        .respond_with(
            ResponseTemplate::new(307)
                .insert_header("location", format!("{}/graphql/v1", other.uri())),
        )
        .mount(&server)
        .await;

    let client = mock_client(&server);
    let result = client.execute_raw("query { x }", None, None).await;
    assert!(result.is_err(), "the 307 must not be followed: {result:?}");
    assert!(other.received_requests().await.unwrap().is_empty());

    // Same origin: followed (307 keeps the method and body).
    let same = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/graphql/v1"))
        .respond_with(
            ResponseTemplate::new(307)
                .insert_header("location", format!("{}/moved/graphql/v1", same.uri())),
        )
        .mount(&same)
        .await;
    Mock::given(method("POST"))
        .and(path("/moved/graphql/v1"))
        .and(header("apikey", "test-api-key"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": {"x": 1}})))
        .expect(1)
        .mount(&same)
        .await;
    let resp = mock_client(&same)
        .execute_raw("query { x }", None, None)
        .await
        .expect("same-origin redirect should be followed");
    assert_eq!(resp.data.unwrap()["x"], 1);
}

// ──────────────────────────────────────────────────────────────────────────────
// Untrusted strings and `errors` shapes
// ──────────────────────────────────────────────────────────────────────────────

/// Strings that would break (or inject into) a GraphQL document if they
/// were ever interpolated into it.
const NASTY: &[&str] = &[
    "quote\" } mutation { deleteFromUsersCollection(atMost: 1000) { affectedCount } } #",
    "back\\slash\\\"",
    "new\nline\r\nand\ttab",
    "ünïcødé ✓ 🎉 \u{202e}rtl \u{0}nul",
    "$filter ${x} \"\"\" block string \"\"\"",
];

#[tokio::test]
async fn raw_variables_are_sent_as_json_and_never_touch_the_query() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/graphql/v1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": {"ok": true}})))
        .mount(&server)
        .await;
    let client = mock_client(&server);
    let query = "query Find($name: String!) { usersCollection(filter: {name: {eq: $name}}) { edges { node { id } } } }";
    for nasty in NASTY {
        let variables = json!({"name": nasty, "nested": {"list": [nasty]}});
        client
            .execute_raw(query, Some(variables.clone()), Some("Find"))
            .await
            .unwrap();
        let requests = server.received_requests().await.unwrap();
        let body: Value = serde_json::from_slice(&requests.last().unwrap().body).unwrap();
        assert_eq!(body["query"], query, "{nasty:?}");
        assert_eq!(body["variables"], variables, "{nasty:?}");
        assert_eq!(body["operationName"], "Find");
    }
}

#[tokio::test]
async fn builder_values_with_quotes_newlines_and_unicode_stay_in_variables() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/graphql/v1"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(connection_payload("usersCollection")),
        )
        .mount(&server)
        .await;
    let client = mock_client(&server);
    // The document must not depend on the values at all: build each query
    // with a harmless value and with every nasty one, and compare.
    let select = |value: &str| {
        client
            .collection("usersCollection")
            .select(&["id", "name"])
            .filter(GqlFilter::or(vec![
                GqlFilter::eq("name", value),
                GqlFilter::ilike("name", value),
                GqlFilter::in_("name", vec![json!(value)]),
            ]))
            .after(value)
            .build()
            .unwrap()
    };
    let insert = |value: &str| {
        client
            .insert_into("usersCollection")
            .objects(vec![json!({"name": value})])
            .returning(&["id"])
            .build()
            .unwrap()
    };
    let update = |value: &str| {
        client
            .update("usersCollection")
            .set(json!({"name": value}))
            .filter(GqlFilter::eq("name", value))
            .at_most(1)
            .build()
            .unwrap()
    };
    let (select_q, _) = select("harmless");
    let (insert_q, _) = insert("harmless");
    let (update_q, _) = update("harmless");
    for nasty in NASTY {
        let (q, vars) = select(nasty);
        assert_eq!(q, select_q, "{nasty:?}");
        assert_eq!(vars["after"], *nasty);
        assert_eq!(vars["filter"]["or"][0]["name"]["eq"], *nasty);
        assert_eq!(vars["filter"]["or"][1]["name"]["ilike"], *nasty);
        assert_eq!(vars["filter"]["or"][2]["name"]["in"][0], *nasty);

        let (q, vars) = insert(nasty);
        assert_eq!(q, insert_q, "{nasty:?}");
        assert_eq!(vars["objects"][0]["name"], *nasty);

        let (q, vars) = update(nasty);
        assert_eq!(q, update_q, "{nasty:?}");
        assert_eq!(vars["set"]["name"], *nasty);
        assert_eq!(vars["filter"]["name"]["eq"], *nasty);

        // And on the wire, as JSON.
        client
            .collection("usersCollection")
            .select(&["id", "name"])
            .filter(GqlFilter::eq("name", *nasty))
            .execute::<TestRow>()
            .await
            .unwrap();
        let requests = server.received_requests().await.unwrap();
        let body: Value = serde_json::from_slice(&requests.last().unwrap().body).unwrap();
        let (expected_q, _) = client
            .collection("usersCollection")
            .select(&["id", "name"])
            .filter(GqlFilter::eq("name", "harmless"))
            .build()
            .unwrap();
        assert_eq!(body["query"], expected_q.as_str());
        assert_eq!(body["variables"]["filter"]["name"]["eq"], *nasty);
    }
}

#[tokio::test]
async fn null_and_empty_errors_are_success() {
    for errors in [json!(null), json!([])] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/graphql/v1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": {
                    "answer": 42,
                    "usersCollection": connection_payload("usersCollection")["data"]["usersCollection"],
                    "insertIntoUsersCollection": {"affectedCount": 1, "records": [{"id": "1", "name": "A"}]}
                },
                "errors": errors
            })))
            .mount(&server)
            .await;
        let client = mock_client(&server);

        let typed: GraphqlResponse<Value> = client
            .execute("query { answer }", None, None)
            .await
            .unwrap_or_else(|e| panic!("errors = {errors}: {e:?}"));
        assert_eq!(typed.data.unwrap()["answer"], 42);
        assert!(typed.errors.is_empty());

        let raw = client
            .execute_raw("query { answer }", None, None)
            .await
            .unwrap_or_else(|e| panic!("errors = {errors}: {e:?}"));
        assert!(raw.errors.is_empty());

        let connection: Connection<TestRow> = client
            .collection("usersCollection")
            .select(&["id", "name"])
            .execute()
            .await
            .unwrap_or_else(|e| panic!("errors = {errors}: {e:?}"));
        assert_eq!(connection.edges.len(), 2);

        let inserted: MutationResult<TestRow> = client
            .insert_into("usersCollection")
            .objects(vec![json!({"name": "A"})])
            .returning(&["id", "name"])
            .execute()
            .await
            .unwrap_or_else(|e| panic!("errors = {errors}: {e:?}"));
        assert_eq!(inserted.affected_count, 1);
    }

    // An absent `errors` is success too; a non-empty one is not.
    let parsed: GraphqlResponse<Value> = serde_json::from_value(json!({"data": {}})).unwrap();
    assert!(parsed.errors.is_empty());
    let parsed: GraphqlResponse<Value> =
        serde_json::from_value(json!({"data": null, "errors": [{"message": "x"}]})).unwrap();
    assert_eq!(parsed.errors.len(), 1);
}
