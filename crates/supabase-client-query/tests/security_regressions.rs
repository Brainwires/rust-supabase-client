//! Regression tests for the security audit findings. They use a local
//! wiremock server (no Supabase instance needed).

use serde_json::json;
use supabase_client_query::*;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn rest(base: &str, schema: &str) -> QueryBackend {
    QueryBackend::rest(
        supabase_client_core::HttpClient::new(reqwest::Client::new()),
        base,
        "anon",
        schema,
    )
}

async fn catch_all(server: &MockServer, status: u16) {
    Mock::given(wiremock::matchers::any())
        .respond_with(ResponseTemplate::new(status).set_body_json(json!([])))
        .mount(server)
        .await;
}

/// H1: an invalid column name used to drop the filter, sending an
/// unfiltered DELETE for the whole table.
#[tokio::test]
async fn invalid_filter_column_never_sends_unfiltered_delete() {
    let server = MockServer::start().await;
    catch_all(&server, 204).await;
    let qb = QueryBuilder::new(
        rest(&server.uri(), "public"),
        "public".into(),
        "orders".into(),
    );
    let resp = qb.delete().eq("id\"", 42).execute().await;
    assert!(resp.error.is_some(), "invalid filter must be an error");
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn invalid_filter_column_never_sends_unfiltered_update() {
    let server = MockServer::start().await;
    catch_all(&server, 204).await;
    let mut row = supabase_client_core::Row::new();
    row.set("status", json!("cancelled"));
    let qb = QueryBuilder::new(
        rest(&server.uri(), "public"),
        "public".into(),
        "orders".into(),
    );
    let resp = qb
        .update(row)
        .eq("customer_id", 7)
        .neq("bad;col", 1)
        .execute()
        .await;
    assert!(resp.error.is_some());
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn invalid_order_column_is_an_error() {
    let server = MockServer::start().await;
    catch_all(&server, 200).await;
    let qb = QueryBuilder::new(
        rest(&server.uri(), "public"),
        "public".into(),
        "orders".into(),
    );
    let resp = qb
        .select("*")
        .order("x\"", OrderDirection::Ascending)
        .execute()
        .await;
    assert!(resp.error.is_some());
    assert!(server.received_requests().await.unwrap().is_empty());
}

/// M2: POST RPC in a non-public schema must send Content-Profile, and
/// rollback() must ask for strict handling so it cannot silently commit.
#[tokio::test]
async fn rpc_non_public_schema_uses_content_profile_and_strict_rollback() {
    let server = MockServer::start().await;
    catch_all(&server, 200).await;
    let rpc = RpcBuilder::new(
        rest(&server.uri(), "api"),
        "api".into(),
        "do_it".into(),
        json!({}),
    )
    .unwrap()
    .rollback();
    let _ = rpc.execute().await;
    let reqs = server.received_requests().await.unwrap();
    let r = &reqs[0];
    let hv = |n: &str| r.headers.get(n).map(|v| v.to_str().unwrap().to_string());
    assert_eq!(r.method.as_str(), "POST");
    assert_eq!(hv("content-profile").as_deref(), Some("api"));
    assert_eq!(hv("accept-profile"), None);
    assert_eq!(hv("prefer").as_deref(), Some("tx=rollback,handling=strict"));
}

/// Issue #6 / M5: a user access token goes in Authorization, the API key
/// stays in apikey.
#[tokio::test]
async fn access_token_is_sent_as_bearer_with_apikey() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/rest/v1/todos"))
        .and(header("apikey", "anon"))
        .and(header("authorization", "Bearer user-jwt"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([{"id": 1}])))
        .expect(1)
        .mount(&server)
        .await;
    let resp = QueryBuilder::new(
        rest(&server.uri(), "public"),
        "public".into(),
        "todos".into(),
    )
    .access_token("user-jwt")
    .select("*")
    .execute()
    .await;
    assert!(resp.error.is_none(), "{:?}", resp.error);
    assert_eq!(resp.data.len(), 1);
}

#[tokio::test]
async fn access_token_applies_to_rpc_csv_and_geojson() {
    let server = MockServer::start().await;
    Mock::given(header("authorization", "Bearer user-jwt"))
        .and(header("apikey", "anon"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .expect(3)
        .mount(&server)
        .await;
    let backend = rest(&server.uri(), "public").with_access_token("user-jwt");
    let rpc = RpcBuilder::new(backend.clone(), "public".into(), "f".into(), json!({})).unwrap();
    assert!(rpc.execute().await.error.is_none());
    let qb = QueryBuilder::new(backend.clone(), "public".into(), "t".into());
    assert!(qb.select("*").csv().execute().await.is_ok());
    let qb = QueryBuilder::new(backend, "public".into(), "t".into());
    assert!(qb.select("*").geojson().execute().await.is_ok());
}

#[tokio::test]
async fn without_access_token_api_key_is_the_bearer() {
    let server = MockServer::start().await;
    Mock::given(header("authorization", "Bearer anon"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .expect(1)
        .mount(&server)
        .await;
    let resp = QueryBuilder::new(rest(&server.uri(), "public"), "public".into(), "t".into())
        .select("*")
        .execute()
        .await;
    assert!(resp.error.is_none());
}

/// P0: order()/limit() on DELETE used to be dropped, deleting every
/// matching row instead of the first N.
#[tokio::test]
async fn delete_with_order_and_limit_sends_both() {
    let server = MockServer::start().await;
    Mock::given(method("DELETE"))
        .and(path("/rest/v1/orders"))
        .and(query_param("status", "eq.stale"))
        .and(query_param("order", "created_at.asc"))
        .and(query_param("limit", "1"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;
    let qb = QueryBuilder::new(
        rest(&server.uri(), "public"),
        "public".into(),
        "orders".into(),
    );
    let resp = qb
        .delete()
        .eq("status", "stale")
        .order("created_at", OrderDirection::Ascending)
        .limit(1)
        .execute()
        .await;
    assert!(resp.error.is_none(), "{:?}", resp.error);
}

/// P0: PostgREST has no offset for DELETE/UPDATE; range() must fail
/// instead of mutating rows from offset 0.
#[tokio::test]
async fn delete_with_range_offset_is_an_error() {
    let server = MockServer::start().await;
    catch_all(&server, 204).await;
    let qb = QueryBuilder::new(
        rest(&server.uri(), "public"),
        "public".into(),
        "orders".into(),
    );
    let resp = qb.delete().eq("id", 1).range(10, 19).execute().await;
    assert!(resp.error.is_some());
    assert!(server.received_requests().await.unwrap().is_empty());
}

/// P0: limit() on INSERT has no meaning; refuse it instead of dropping it.
#[tokio::test]
async fn insert_with_limit_is_an_error() {
    let server = MockServer::start().await;
    catch_all(&server, 201).await;
    let mut row = supabase_client_core::Row::new();
    row.set("id", json!(1));
    let qb = QueryBuilder::new(
        rest(&server.uri(), "public"),
        "public".into(),
        "orders".into(),
    );
    let resp = qb.insert(row).limit(1).execute().await;
    assert!(resp.error.is_some());
    assert!(server.received_requests().await.unwrap().is_empty());
}

/// P0: single() on UPDATE asks for an object but must not send the
/// `limit=2` single() uses on SELECT (it would change which rows change).
#[tokio::test]
async fn update_single_sends_object_accept_without_limit() {
    let server = MockServer::start().await;
    Mock::given(method("PATCH"))
        .and(path("/rest/v1/orders"))
        .and(header("accept", "application/vnd.pgrst.object+json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": 1, "status": "x"})))
        .mount(&server)
        .await;
    let mut row = supabase_client_core::Row::new();
    row.set("status", json!("x"));
    let qb = QueryBuilder::new(
        rest(&server.uri(), "public"),
        "public".into(),
        "orders".into(),
    );
    let resp = qb.update(row).eq("id", 1).select().single().execute().await;
    assert!(resp.error.is_none(), "{:?}", resp.error);
    assert_eq!(resp.data.len(), 1);
    let reqs = server.received_requests().await.unwrap();
    assert_eq!(reqs.len(), 1);
    assert!(
        !reqs[0].url.query_pairs().any(|(k, _)| k == "limit"),
        "{}",
        reqs[0].url
    );
}

/// maybe_single() on a mutation that matched no rows: PostgREST answers the
/// object request with 406/PGRST116 "0 rows", which is an empty result.
#[tokio::test]
async fn delete_maybe_single_no_rows_is_empty_ok() {
    let server = MockServer::start().await;
    Mock::given(method("DELETE"))
        .and(header("accept", "application/vnd.pgrst.object+json"))
        .respond_with(ResponseTemplate::new(406).set_body_json(json!({
            "code": "PGRST116",
            "details": "The result contains 0 rows",
            "hint": null,
            "message": "JSON object requested, multiple (or no) rows returned"
        })))
        .mount(&server)
        .await;
    let qb = QueryBuilder::new(
        rest(&server.uri(), "public"),
        "public".into(),
        "orders".into(),
    );
    let resp = qb
        .delete()
        .eq("id", 1)
        .select()
        .maybe_single()
        .execute()
        .await;
    assert!(resp.error.is_none(), "{:?}", resp.error);
    assert!(resp.data.is_empty());
    let reqs = server.received_requests().await.unwrap();
    assert!(!reqs[0].url.query_pairs().any(|(k, _)| k == "limit"));
}

/// ...but more than one row stays an error (PostgREST rolled it back).
#[tokio::test]
async fn delete_maybe_single_multiple_rows_is_an_error() {
    let server = MockServer::start().await;
    Mock::given(method("DELETE"))
        .respond_with(ResponseTemplate::new(406).set_body_json(json!({
            "code": "PGRST116",
            "details": "The result contains 10 rows",
            "hint": null,
            "message": "JSON object requested, multiple (or no) rows returned"
        })))
        .mount(&server)
        .await;
    let qb = QueryBuilder::new(
        rest(&server.uri(), "public"),
        "public".into(),
        "orders".into(),
    );
    let resp = qb
        .delete()
        .eq("id", 1)
        .select()
        .maybe_single()
        .execute()
        .await;
    assert!(resp.error.is_some());
}

fn qb(server: &MockServer, table: &str) -> QueryBuilder {
    QueryBuilder::new(rest(&server.uri(), "public"), "public".into(), table.into())
}

/// Wave 2: `select_columns()` on a mutation used to be ignored over REST
/// (only `return=representation` was sent), so no projection or embed.
#[tokio::test]
async fn mutation_select_columns_sends_select_param() {
    let server = MockServer::start().await;
    Mock::given(method("PATCH"))
        .and(path("/rest/v1/posts"))
        .and(query_param("select", "id,author(name)"))
        .and(query_param("id", "eq.1"))
        .and(header("prefer", "return=representation"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([{"id": 1}])))
        .expect(1)
        .mount(&server)
        .await;
    let mut row = supabase_client_core::Row::new();
    row.set("title", json!("x"));
    let resp = qb(&server, "posts")
        .update(row)
        .eq("id", 1)
        .select_columns("id, author(name)")
        .execute()
        .await;
    assert!(resp.error.is_none(), "{:?}", resp.error);
}

/// Wave 2: insert_many used the first row's keys only, silently dropping
/// keys that only appear in later rows.
#[tokio::test]
async fn insert_many_unions_columns_and_can_default_missing() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/rest/v1/t"))
        .and(query_param("columns", "a,b"))
        .respond_with(ResponseTemplate::new(201))
        .expect(1)
        .mount(&server)
        .await;
    let mut r1 = supabase_client_core::Row::new();
    r1.set("a", json!(1));
    let mut r2 = supabase_client_core::Row::new();
    r2.set("b", json!(2));
    let resp = qb(&server, "t")
        .insert_many(vec![r1, r2])
        .default_to_null(false)
        .execute()
        .await;
    assert!(resp.error.is_none(), "{:?}", resp.error);
    let reqs = server.received_requests().await.unwrap();
    let prefer = reqs[0].headers.get("prefer").unwrap().to_str().unwrap();
    assert_eq!(prefer, "return=minimal,missing=default");
    let body: serde_json::Value = serde_json::from_slice(&reqs[0].body).unwrap();
    assert_eq!(body, json!([{"a": 1}, {"b": 2}]));
}

/// Wave 2: explain() always sent a fixed `plan+json` Accept, ignoring the
/// options.
#[tokio::test]
async fn explain_sends_plan_media_type_with_options() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(header(
            "accept",
            "application/vnd.pgrst.plan+json; for=\"application/json\"; options=analyze|wal",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .expect(1)
        .mount(&server)
        .await;
    let resp = qb(&server, "t")
        .select("*")
        .explain_with(ExplainOptions::default().analyze(true).wal(true))
        .execute()
        .await;
    assert!(resp.error.is_none(), "{:?}", resp.error);
}

/// Wave 2: postgrest-js style filter()/not()/or_raw() and referenced-table
/// modifiers reach PostgREST unchanged.
#[tokio::test]
async fn postgrest_syntax_filters_and_referenced_modifiers() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/rest/v1/countries"))
        .and(query_param("id", "in.(1,2)"))
        .and(query_param("status", "not.eq.closed"))
        .and(query_param("or", "(a.eq.1,b.gt.2)"))
        .and(query_param("cities.order", "name.desc"))
        .and(query_param("cities.limit", "3"))
        .and(query_param("deleted_at", "is.null"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .expect(1)
        .mount(&server)
        .await;
    let resp = qb(&server, "countries")
        .select("name, cities(name)")
        .filter("id", "in", "(1,2)")
        .not("status", "eq", "closed")
        .or_raw("a.eq.1,b.gt.2")
        .not_filter(|f| f.is("deleted_at", IsValue::NotNull))
        .order_referenced("cities", "name", OrderDirection::Descending)
        .limit_referenced("cities", 3)
        .execute()
        .await;
    assert!(resp.error.is_none(), "{:?}", resp.error);
}

#[tokio::test]
async fn unknown_filter_operator_is_never_sent() {
    let server = MockServer::start().await;
    catch_all(&server, 200).await;
    let resp = qb(&server, "t")
        .delete()
        .filter("id", "eq&id=gt", "0")
        .execute()
        .await;
    assert!(resp.error.is_some());
    let resp = qb(&server, "t").select("*").range(5, 1).execute().await;
    assert!(resp.error.is_some());
    assert!(server.received_requests().await.unwrap().is_empty());
}

/// Wave 2: RPC over GET with filters/modifiers on a set-returning function.
#[tokio::test]
async fn rpc_get_with_filters() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/rest/v1/rpc/list_cities"))
        .and(query_param("country", "NZ"))
        .and(query_param("population", "gt.1000"))
        .and(query_param("limit", "2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([{"name": "Auckland"}])))
        .expect(1)
        .mount(&server)
        .await;
    let resp = RpcBuilder::new(
        rest(&server.uri(), "public"),
        "public".into(),
        "list_cities".into(),
        json!({"country": "NZ"}),
    )
    .unwrap()
    .get()
    .gt("population", 1000)
    .limit(2)
    .execute()
    .await;
    assert!(resp.error.is_none(), "{:?}", resp.error);
    assert_eq!(resp.data.len(), 1);
}

#[tokio::test]
async fn rpc_head_returns_count() {
    let server = MockServer::start().await;
    Mock::given(method("HEAD"))
        .and(path("/rest/v1/rpc/f"))
        .and(header("prefer", "count=planned"))
        .respond_with(ResponseTemplate::new(200).insert_header("content-range", "*/42"))
        .expect(1)
        .mount(&server)
        .await;
    let resp = RpcBuilder::new(
        rest(&server.uri(), "public"),
        "public".into(),
        "f".into(),
        json!({}),
    )
    .unwrap()
    .head()
    .count_option(CountOption::Planned)
    .execute()
    .await;
    assert!(resp.error.is_none(), "{:?}", resp.error);
    assert_eq!(resp.count, Some(42));
}

/// Wave 2: the scalar-RPC fallback spliced the function name into JSON
/// text unescaped.
#[tokio::test]
async fn scalar_rpc_fallback_escapes_function_name() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_string("7"))
        .mount(&server)
        .await;
    // A non-plain (but valid) name must not break the wrapping JSON.
    let resp = RpcBuilder::new(
        rest(&server.uri(), "public"),
        "public".into(),
        "odd name/é".into(),
        json!({}),
    )
    .unwrap()
    .execute()
    .await;
    assert!(resp.error.is_none(), "{:?}", resp.error);
    assert_eq!(resp.data[0].get_value("odd name/é"), Some(&json!(7)));
    assert_eq!(server.received_requests().await.unwrap().len(), 1);

    // Since 0.4.1 a backslash (like `"`, control characters and comment
    // markers) is rejected in identifiers before any request is built.
    for name in ["odd\\name", "odd\"name", "odd\nname", "odd/*x*/name"] {
        assert!(
            RpcBuilder::new(
                rest(&server.uri(), "public"),
                "public".into(),
                name.into(),
                json!({}),
            )
            .is_err(),
            "{name:?} accepted"
        );
    }
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn unparseable_body_is_not_leaked_in_serialization_error() {
    let server = MockServer::start().await;
    let big = format!("<html>secret-pii-{}</html>", "x".repeat(10_000));
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_string(big))
        .mount(&server)
        .await;
    let resp = qb(&server, "t").select("*").execute().await;
    let msg = resp.error.expect("must fail").to_string();
    assert!(msg.len() < 1200, "error message is {} bytes", msg.len());
    assert!(!msg.contains("secret-pii"), "body leaked into error: {msg}");
}

#[tokio::test]
async fn pattern_list_inside_or_filter_is_quoted_for_logic_tree() {
    let server = MockServer::start().await;
    catch_all(&server, 200).await;
    let resp = qb(&server, "items")
        .select("*")
        .or_filter(|f| f.like_any_of("name", vec!["a,id.eq.1)", "b%"]))
        .execute()
        .await;
    assert!(resp.is_ok(), "{:?}", resp.error);
    let reqs = server.received_requests().await.unwrap();
    let or_param = reqs[0]
        .url
        .query_pairs()
        .find(|(k, _)| k == "or")
        .map(|(_, v)| v.into_owned())
        .expect("or param");
    // The array literal must be wrapped in PostgREST logic-tree double quotes
    // so `,` and `)` inside a pattern cannot break out of the operand.
    assert!(
        or_param.starts_with("(name.like(any).\"") && or_param.ends_with("\")"),
        "unquoted PatternList in logic tree: {or_param}"
    );
}

#[tokio::test]
async fn order_column_cannot_inject_comma_or_dot_separators() {
    let server = MockServer::start().await;
    catch_all(&server, 200).await;
    for bad in ["name.desc,secret_col", "a,b", "a.asc"] {
        let resp = qb(&server, "items")
            .select("*")
            .order(bad, OrderDirection::Ascending)
            .execute()
            .await;
        assert!(resp.is_err(), "{bad:?} should be rejected");
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn on_conflict_constraint_is_rejected_on_postgrest() {
    let server = MockServer::start().await;
    catch_all(&server, 200).await;
    let mut row = supabase_client_core::Row::new();
    row.set("id", json!(1));
    let resp = qb(&server, "items")
        .upsert(row)
        .on_conflict_constraint("items_unique_idx")
        .execute()
        .await;
    assert!(resp.is_err(), "on_conflict_constraint must error on REST");
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn typed_non_public_schema_sends_profile_header_over_rest() {
    #[derive(Debug, serde::Deserialize)]
    struct AnalyticsItem {
        #[allow(dead_code)]
        id: i32,
    }
    impl supabase_client_query::Table for AnalyticsItem {
        fn table_name() -> &'static str {
            "events"
        }
        fn schema_name() -> &'static str {
            "analytics"
        }
        fn primary_key_columns() -> &'static [&'static str] {
            &["id"]
        }
        fn column_names() -> &'static [&'static str] {
            &["id"]
        }
        fn insertable_columns() -> &'static [&'static str] {
            &["id"]
        }
        fn field_to_column(field: &str) -> Option<&'static str> {
            (field == "id").then_some("id")
        }
        fn column_to_field(column: &str) -> Option<&'static str> {
            (column == "id").then_some("id")
        }
        fn bind_insert(&self) -> Vec<supabase_client_query::SqlParam> {
            vec![supabase_client_query::SqlParam::I32(self.id)]
        }
        fn bind_update(&self) -> Vec<supabase_client_query::SqlParam> {
            vec![]
        }
        fn bind_primary_key(&self) -> Vec<supabase_client_query::SqlParam> {
            vec![supabase_client_query::SqlParam::I32(self.id)]
        }
    }

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(&server)
        .await;
    let c = supabase_client_core::SupabaseClient::builder(server.uri(), "anon")
        .build()
        .unwrap();
    let resp = supabase_client_query::SupabaseClientQueryExt::from_typed::<AnalyticsItem>(&c)
        .select()
        .execute()
        .await;
    assert!(resp.is_ok(), "{:?}", resp.error);
    let reqs = server.received_requests().await.unwrap();
    assert_eq!(
        reqs[0]
            .headers
            .get("accept-profile")
            .and_then(|v| v.to_str().ok()),
        Some("analytics")
    );
}

#[tokio::test]
async fn count_without_content_range_is_none_not_page_len() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-range", "0-1/*")
                .set_body_json(json!([{"id": 1}, {"id": 2}])),
        )
        .mount(&server)
        .await;
    let resp = qb(&server, "items").select("*").count().execute().await;
    assert!(resp.is_ok(), "{:?}", resp.error);
    assert_eq!(resp.data.len(), 2);
    assert_eq!(resp.count, None);
}

/// 0.6.2: `.`/`..` table and function names were put in the URL path
/// unencoded, and the URL parser resolved them, so `.from("..")` requested
/// `/rest/` (and `rpc("..")` `/rest/v1/`) instead of an endpoint under
/// `/rest/v1/`.
#[tokio::test]
async fn dot_table_names_are_rejected_before_any_request() {
    let server = MockServer::start().await;
    catch_all(&server, 200).await;
    let mut row = supabase_client_core::Row::new();
    row.set("id", json!(1));
    for name in ["", ".", "..", ".\t.", "\t", ".\n", "\r..\n"] {
        let errors = [
            (
                "select",
                qb(&server, name).select("*").execute().await.error,
            ),
            (
                "insert",
                qb(&server, name).insert(row.clone()).execute().await.error,
            ),
            (
                "update",
                qb(&server, name)
                    .update(row.clone())
                    .eq("id", 1)
                    .execute()
                    .await
                    .error,
            ),
            (
                "delete",
                qb(&server, name).delete().eq("id", 1).execute().await.error,
            ),
            (
                "upsert",
                qb(&server, name).upsert(row.clone()).execute().await.error,
            ),
        ];
        for (op, err) in errors {
            assert!(
                matches!(
                    err,
                    Some(supabase_client_core::SupabaseError::QueryBuilder(_))
                ),
                "{op} on {name:?}: {err:?}"
            );
        }
        let csv = qb(&server, name).select("*").csv().execute().await;
        assert!(
            matches!(
                csv.error,
                Some(supabase_client_core::SupabaseError::QueryBuilder(_))
            ),
            "csv on {name:?}: {:?}",
            csv.error
        );
    }
    assert!(server.received_requests().await.unwrap().is_empty());

    // Names that merely contain dots are still ordinary path segments.
    for name in ["a.b", "...", "..x", ".x"] {
        let resp = qb(&server, name).select("*").execute().await;
        assert!(resp.error.is_none(), "{name:?}: {:?}", resp.error);
    }
    let paths: Vec<String> = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|r| r.url.path().to_string())
        .collect();
    assert_eq!(
        paths,
        [
            "/rest/v1/a.b",
            "/rest/v1/...",
            "/rest/v1/..x",
            "/rest/v1/.x"
        ]
    );
}

#[tokio::test]
async fn dot_rpc_names_are_rejected_before_any_request() {
    let server = MockServer::start().await;
    catch_all(&server, 200).await;
    for name in [".", "..", ".\t.", "\t"] {
        let Ok(rpc) = RpcBuilder::new(
            rest(&server.uri(), "public"),
            "public".into(),
            name.into(),
            json!({}),
        ) else {
            continue; // rejected even earlier
        };
        let err = rpc.execute().await.error;
        assert!(
            matches!(
                err,
                Some(supabase_client_core::SupabaseError::QueryBuilder(_))
            ),
            "rpc {name:?}: {err:?}"
        );
    }
    // The empty name is refused when the builder is made.
    assert!(RpcBuilder::new(
        rest(&server.uri(), "public"),
        "public".into(),
        String::new(),
        json!({}),
    )
    .is_err());
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[cfg(feature = "direct-sql")]
mod direct_sql {
    use supabase_client_query::sql::{FilterCondition, SqlOperation, SqlParts};
    use supabase_client_query::*;

    /// H2: the text search config was interpolated inside '...'.
    #[test]
    fn text_search_config_cannot_inject_sql() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "docs");
        parts.filters.push(FilterCondition::TextSearch {
            column: "body".into(),
            query_param_index: 1,
            config: Some("english', $1) OR true OR to_tsquery('english".into()),
            search_type: TextSearchType::Plain,
        });
        assert!(parts.build_sql().is_err());

        parts.filters[0] = FilterCondition::TextSearch {
            column: "body".into(),
            query_param_index: 1,
            config: Some("english".into()),
            search_type: TextSearchType::Plain,
        };
        assert_eq!(
            parts.build_sql().unwrap(),
            r#"SELECT * FROM "public"."docs" WHERE "body" @@ plainto_tsquery('english'::regconfig, $1)"#
        );
    }

    /// H2: conflict columns / constraint were not validated.
    #[test]
    fn conflict_columns_cannot_inject_sql() {
        let mut parts = SqlParts::new(SqlOperation::Upsert, "public", "users");
        parts.set_clauses.push(("id".into(), 1));
        parts.set_clauses.push(("name".into(), 2));
        parts.conflict_columns = vec![r#"id") DO UPDATE SET "role" = 'admin' --"#.into()];
        assert!(parts.build_sql().is_err());

        parts.conflict_columns.clear();
        parts.conflict_constraint = Some(r#"pk" DO NOTHING; DROP TABLE users; --"#.into());
        assert!(parts.build_sql().is_err());
    }

    /// H2: select / returning pieces containing `(`, `*`, `"` or spaces
    /// were pasted into the SQL verbatim.
    #[test]
    fn select_and_returning_expressions_are_rejected() {
        for cols in [
            "id, (SELECT password FROM auth.users LIMIT 1)",
            "id, name AS n",
            "count(*)",
            "\"a\" FROM secrets --\"",
            "x\"",
        ] {
            let mut parts = SqlParts::new(SqlOperation::Select, "public", "t");
            parts.select_columns = Some(cols.into());
            assert!(parts.build_sql().is_err(), "select {cols:?} accepted");

            let mut parts = SqlParts::new(SqlOperation::Delete, "public", "t");
            parts.returning = Some(cols.into());
            assert!(parts.build_sql().is_err(), "returning {cols:?} accepted");
        }
    }

    #[test]
    fn plain_select_and_returning_lists_still_work() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "t");
        parts.select_columns = Some(r#""id", name"#.into());
        assert_eq!(
            parts.build_sql().unwrap(),
            r#"SELECT "id", "name" FROM "public"."t""#
        );
        let mut parts = SqlParts::new(SqlOperation::Delete, "public", "t");
        parts.returning = Some("*".into());
        assert_eq!(
            parts.build_sql().unwrap(),
            r#"DELETE FROM "public"."t" RETURNING *"#
        );
    }

    #[test]
    fn invalid_filter_fails_sql_generation() {
        let mut parts = SqlParts::new(SqlOperation::Delete, "public", "t");
        parts
            .filters
            .push(FilterCondition::Invalid("bad column".into()));
        assert!(parts.build_sql().is_err());
    }
}
