use std::marker::PhantomData;

use serde::de::DeserializeOwned;

use supabase_client_core::SupabaseResponse;

use crate::backend::QueryBackend;
use crate::filter::Filterable;
use crate::modifier::Modifiable;
use crate::sql::{FilterCondition, ParamStore, SqlParts};

/// Builder for UPDATE queries. Implements Filterable and Modifiable.
/// Call `.select()` to add RETURNING clause.
pub struct UpdateBuilder<T> {
    pub(crate) backend: QueryBackend,
    pub(crate) parts: SqlParts,
    pub(crate) params: ParamStore,
    pub(crate) _marker: PhantomData<T>,
}

impl<T> Filterable for UpdateBuilder<T> {
    type Row = T;
    fn filters_mut(&mut self) -> &mut Vec<FilterCondition> {
        &mut self.parts.filters
    }
    fn params_mut(&mut self) -> &mut ParamStore {
        &mut self.params
    }
}

impl<T> Modifiable for UpdateBuilder<T> {
    fn parts_mut(&mut self) -> &mut SqlParts {
        &mut self.parts
    }

    // Unlike a SELECT, a mutation must not get the `limit(2)` that
    // `single()` uses to detect extra rows: it would change which rows are
    // written. Cardinality is enforced by the backend instead.
    fn single(mut self) -> Self {
        self.parts.single = true;
        self
    }

    fn maybe_single(mut self) -> Self {
        self.parts.maybe_single = true;
        self
    }
}

impl<T> UpdateBuilder<T> {
    /// Override the schema for this query.
    ///
    /// Generates `"schema"."table"` instead of the default schema.
    pub fn schema(mut self, schema: &str) -> Self {
        self.parts.schema_override = Some(schema.to_string());
        self
    }

    /// Add RETURNING * clause.
    pub fn select(mut self) -> Self {
        self.parts.returning = Some("*".to_string());
        self
    }

    /// Return only these columns of the affected rows (RETURNING with
    /// direct SQL). Over REST this is sent as `select=`, so PostgREST select
    /// syntax such as embedded resources works.
    pub fn select_columns(mut self, columns: &str) -> Self {
        self.parts.returning = Some(crate::builder::returning_list(columns));
        self
    }

    /// Execute the UPDATE inside a transaction that is rolled back (dry run).
    ///
    /// Over REST this sends `Prefer: tx=rollback,handling=strict`. With direct
    /// SQL the update runs inside `BEGIN` ... `ROLLBACK`.
    pub fn rollback(mut self) -> Self {
        self.parts.rollback = true;
        self
    }

    /// Limit the maximum number of rows this UPDATE is allowed to affect.
    ///
    /// Over REST this sends `Prefer: max-affected=<max>,handling=strict` so
    /// PostgREST aborts and rolls back if more than `max` rows would be
    /// updated (`PGRST124`). With direct SQL the update runs in a transaction
    /// and rolls back if `rows_affected > max`.
    pub fn max_affected(mut self, max: u64) -> Self {
        self.parts.max_affected = Some(max);
        self
    }
}

impl<T> UpdateBuilder<T>
where
    T: DeserializeOwned + Send,
{
    /// Execute the UPDATE query.
    pub async fn execute(self) -> SupabaseResponse<T> {
        match &self.backend {
            QueryBackend::Rest {
                http,
                base_url,
                api_key,
                schema,
                access_token,
            } => {
                let (url, headers, body) = match crate::postgrest::build_postgrest_update(
                    base_url,
                    &self.parts,
                    &self.params,
                ) {
                    Ok(r) => r,
                    Err(e) => {
                        return SupabaseResponse::error(
                            supabase_client_core::SupabaseError::QueryBuilder(e),
                        )
                    }
                };
                crate::postgrest_execute::execute_rest_with_token(
                    http,
                    reqwest::Method::PATCH,
                    &url,
                    headers,
                    Some(body),
                    api_key,
                    access_token.as_deref(),
                    schema,
                    &self.parts,
                )
                .await
            }
            #[cfg(feature = "direct-sql")]
            QueryBackend::DirectSql { pool } => {
                crate::execute::execute_typed::<T>(pool, &self.parts, &self.params).await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::QueryBackend;
    use crate::sql::{ParamStore, SqlOperation, SqlParam, SqlParts};
    use serde_json::Value as JsonValue;
    use std::marker::PhantomData;
    use std::sync::Arc;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// The single request the mock received, checked for the auth headers,
    /// the exact `Prefer` header, the exact query string and the JSON body.
    async fn check_request(
        server: &MockServer,
        prefer: &str,
        query: Option<&str>,
        body: Option<JsonValue>,
    ) {
        let reqs = server.received_requests().await.unwrap();
        assert_eq!(reqs.len(), 1);
        let r = &reqs[0];
        let values = |name: &str| -> Vec<String> {
            r.headers
                .get_all(name)
                .iter()
                .map(|v| v.to_str().unwrap().to_owned())
                .collect()
        };
        assert_eq!(values("apikey"), ["test-key"]);
        assert_eq!(values("authorization"), ["Bearer test-key"]);
        assert_eq!(values("prefer"), [prefer]);
        assert_eq!(r.url.query(), query);
        match body {
            Some(expected) => {
                assert_eq!(
                    serde_json::from_slice::<JsonValue>(&r.body).unwrap(),
                    expected
                )
            }
            None => assert!(r.body.is_empty()),
        }
    }

    fn make_update_builder() -> UpdateBuilder<JsonValue> {
        let mut parts = SqlParts::new(SqlOperation::Update, "public", "users");
        let mut params = ParamStore::new();
        let idx = params.push(SqlParam::Text("Bob".to_string()));
        parts.set_clauses.push(("name".to_string(), idx));
        UpdateBuilder {
            backend: QueryBackend::Rest {
                http: supabase_client_core::HttpClient::new(reqwest::Client::new()),
                base_url: Arc::from("http://localhost"),
                api_key: Arc::from("test-key"),
                access_token: None,
                schema: "public".to_string(),
            },
            parts,
            params,
            _marker: PhantomData,
        }
    }

    // ---- Builder method tests ----

    #[test]
    fn test_schema_sets_override() {
        let builder = make_update_builder().schema("custom");
        assert_eq!(builder.parts.schema_override.as_deref(), Some("custom"));
    }

    #[test]
    fn test_select_sets_returning_star() {
        let builder = make_update_builder().select();
        assert_eq!(builder.parts.returning.as_deref(), Some("*"));
    }

    #[test]
    fn test_select_columns_star() {
        let builder = make_update_builder().select_columns("*");
        assert_eq!(builder.parts.returning.as_deref(), Some("*"));
    }

    #[test]
    fn test_select_columns_empty() {
        let builder = make_update_builder().select_columns("");
        assert_eq!(builder.parts.returning.as_deref(), Some("*"));
    }

    #[test]
    fn test_select_columns_specific() {
        let builder = make_update_builder().select_columns("id, name");
        assert_eq!(builder.parts.returning.as_deref(), Some("id, name"));
    }

    #[test]
    fn test_select_columns_complex_expression() {
        let builder = make_update_builder().select_columns("count(*)");
        assert_eq!(builder.parts.returning.as_deref(), Some("count(*)"));
    }

    // ---- execute() via wiremock ----

    #[tokio::test]
    async fn test_execute_update_success() {
        let mock_server = MockServer::start().await;
        Mock::given(method("PATCH"))
            .and(path("/rest/v1/users"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!([{"id": 1, "name": "Bob"}])),
            )
            .mount(&mock_server)
            .await;

        let mut parts = SqlParts::new(SqlOperation::Update, "public", "users");
        let mut params = ParamStore::new();
        let idx = params.push(SqlParam::Text("Bob".to_string()));
        parts.set_clauses.push(("name".to_string(), idx));
        parts.returning = Some("*".to_string());

        let builder: UpdateBuilder<JsonValue> = UpdateBuilder {
            backend: QueryBackend::Rest {
                http: supabase_client_core::HttpClient::new(reqwest::Client::new()),
                base_url: Arc::from(mock_server.uri().as_str()),
                api_key: Arc::from("test-key"),
                access_token: None,
                schema: "public".to_string(),
            },
            parts,
            params,
            _marker: PhantomData,
        };

        let resp = builder.eq("id", 1).execute().await;
        check_request(
            &mock_server,
            "return=representation",
            Some("id=eq.1"),
            Some(serde_json::json!({"name": "Bob"})),
        )
        .await;
        assert!(resp.is_ok());
        assert_eq!(resp.data.len(), 1);
        assert_eq!(resp.data[0]["name"], "Bob");
    }

    #[tokio::test]
    async fn test_execute_update_error() {
        let mock_server = MockServer::start().await;
        Mock::given(method("PATCH"))
            .and(path("/rest/v1/users"))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "message": "Column not found",
                "code": "42703"
            })))
            .mount(&mock_server)
            .await;

        let mut parts = SqlParts::new(SqlOperation::Update, "public", "users");
        let mut params = ParamStore::new();
        let idx = params.push(SqlParam::Text("Bob".to_string()));
        parts.set_clauses.push(("nonexistent".to_string(), idx));

        let builder: UpdateBuilder<JsonValue> = UpdateBuilder {
            backend: QueryBackend::Rest {
                http: supabase_client_core::HttpClient::new(reqwest::Client::new()),
                base_url: Arc::from(mock_server.uri().as_str()),
                api_key: Arc::from("test-key"),
                access_token: None,
                schema: "public".to_string(),
            },
            parts,
            params,
            _marker: PhantomData,
        };

        let resp = builder.eq("id", 1).execute().await;
        check_request(
            &mock_server,
            "return=minimal",
            Some("id=eq.1"),
            Some(serde_json::json!({"nonexistent": "Bob"})),
        )
        .await;
        assert!(resp.is_err());
        match resp.error.as_ref().unwrap() {
            supabase_client_core::SupabaseError::PostgRest {
                status, message, ..
            } => {
                assert_eq!(*status, 400);
                assert_eq!(message, "Column not found");
            }
            other => panic!("Expected PostgRest error, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn test_execute_update_no_returning() {
        let mock_server = MockServer::start().await;
        Mock::given(method("PATCH"))
            .and(path("/rest/v1/users"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&mock_server)
            .await;

        let mut parts = SqlParts::new(SqlOperation::Update, "public", "users");
        let mut params = ParamStore::new();
        let idx = params.push(SqlParam::Text("Bob".to_string()));
        parts.set_clauses.push(("name".to_string(), idx));

        let builder: UpdateBuilder<JsonValue> = UpdateBuilder {
            backend: QueryBackend::Rest {
                http: supabase_client_core::HttpClient::new(reqwest::Client::new()),
                base_url: Arc::from(mock_server.uri().as_str()),
                api_key: Arc::from("test-key"),
                access_token: None,
                schema: "public".to_string(),
            },
            parts,
            params,
            _marker: PhantomData,
        };

        let resp = builder.eq("id", 1).execute().await;
        check_request(
            &mock_server,
            "return=minimal",
            Some("id=eq.1"),
            Some(serde_json::json!({"name": "Bob"})),
        )
        .await;
        assert!(resp.is_ok());
        assert!(resp.data.is_empty());
    }
}
