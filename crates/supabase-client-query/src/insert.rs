use std::marker::PhantomData;

use serde::de::DeserializeOwned;

use supabase_client_core::SupabaseResponse;

use crate::backend::QueryBackend;
use crate::modifier::Modifiable;
use crate::sql::{ParamStore, SqlParts};

/// Builder for INSERT queries. Implements Modifiable (for count).
/// Call `.select()` to add RETURNING clause.
pub struct InsertBuilder<T> {
    pub(crate) backend: QueryBackend,
    pub(crate) parts: SqlParts,
    pub(crate) params: ParamStore,
    pub(crate) _marker: PhantomData<T>,
}

impl<T> Modifiable for InsertBuilder<T> {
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

impl<T> InsertBuilder<T> {
    /// Whether a column missing from some rows of a bulk insert is set to
    /// NULL (`true`, the default) or to its column default (`false`).
    ///
    /// Over REST `false` sends `Prefer: missing=default` (with the
    /// `columns=` list of all row keys), like postgrest-js `defaultToNull`.
    /// With direct SQL the missing values are `DEFAULT` instead of `NULL`.
    pub fn default_to_null(mut self, default_to_null: bool) -> Self {
        self.parts.default_to_null = default_to_null;
        self
    }

    /// Override the schema for this query.
    ///
    /// Generates `"schema"."table"` instead of the default schema.
    pub fn schema(mut self, schema: &str) -> Self {
        self.parts.schema_override = Some(schema.to_string());
        self
    }

    /// Add RETURNING clause to get inserted rows back.
    pub fn select(mut self) -> Self {
        self.parts.returning = Some("*".to_string());
        self
    }

    /// Return only these columns of the inserted rows (RETURNING with
    /// direct SQL). Over REST this is sent as `select=`, so PostgREST select
    /// syntax such as embedded resources works.
    pub fn select_columns(mut self, columns: &str) -> Self {
        self.parts.returning = Some(crate::builder::returning_list(columns));
        self
    }

    /// Execute the INSERT inside a transaction that is rolled back (dry run).
    ///
    /// Over REST this sends `Prefer: tx=rollback,handling=strict`, so
    /// PostgREST rejects the request instead of committing when transaction
    /// overrides are not allowed. With direct SQL the insert runs inside
    /// `BEGIN` ... `ROLLBACK`.
    pub fn rollback(mut self) -> Self {
        self.parts.rollback = true;
        self
    }
}

impl<T> InsertBuilder<T>
where
    T: DeserializeOwned + Send,
{
    /// Execute the INSERT query.
    pub async fn execute(self) -> SupabaseResponse<T> {
        match &self.backend {
            QueryBackend::Rest {
                http,
                base_url,
                api_key,
                schema,
                access_token,
            } => {
                let (url, headers, body) = match crate::postgrest::build_postgrest_insert(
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
                    reqwest::Method::POST,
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

    fn make_insert_builder() -> InsertBuilder<JsonValue> {
        let mut parts = SqlParts::new(SqlOperation::Insert, "public", "users");
        let mut params = ParamStore::new();
        let idx = params.push(SqlParam::Text("Alice".to_string()));
        parts.set_clauses.push(("name".to_string(), idx));
        InsertBuilder {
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
        let builder = make_insert_builder().schema("custom");
        assert_eq!(builder.parts.schema_override.as_deref(), Some("custom"));
    }

    #[test]
    fn test_select_sets_returning_star() {
        let builder = make_insert_builder().select();
        assert_eq!(builder.parts.returning.as_deref(), Some("*"));
    }

    #[test]
    fn test_select_columns_star() {
        let builder = make_insert_builder().select_columns("*");
        assert_eq!(builder.parts.returning.as_deref(), Some("*"));
    }

    #[test]
    fn test_select_columns_empty() {
        let builder = make_insert_builder().select_columns("");
        assert_eq!(builder.parts.returning.as_deref(), Some("*"));
    }

    #[test]
    fn test_select_columns_specific() {
        let builder = make_insert_builder().select_columns("id, name");
        assert_eq!(builder.parts.returning.as_deref(), Some("id, name"));
    }

    #[test]
    fn test_select_columns_complex_passthrough() {
        let builder = make_insert_builder().select_columns("count(*)");
        assert_eq!(builder.parts.returning.as_deref(), Some("count(*)"));
    }

    // ---- execute() via wiremock ----

    #[tokio::test]
    async fn test_execute_insert_success() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/rest/v1/users"))
            .respond_with(
                ResponseTemplate::new(201)
                    .set_body_json(serde_json::json!([{"id": 1, "name": "Alice"}])),
            )
            .mount(&mock_server)
            .await;

        let mut parts = SqlParts::new(SqlOperation::Insert, "public", "users");
        let mut params = ParamStore::new();
        let idx = params.push(SqlParam::Text("Alice".to_string()));
        parts.set_clauses.push(("name".to_string(), idx));
        parts.returning = Some("*".to_string());

        let builder: InsertBuilder<JsonValue> = InsertBuilder {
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

        let resp = builder.execute().await;
        check_request(
            &mock_server,
            "return=representation",
            None,
            Some(serde_json::json!({"name": "Alice"})),
        )
        .await;
        assert!(resp.is_ok());
        assert_eq!(resp.data.len(), 1);
        assert_eq!(resp.data[0]["name"], "Alice");
        assert_eq!(resp.status, supabase_client_core::StatusCode::Created);
    }

    #[tokio::test]
    async fn test_execute_insert_error() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/rest/v1/users"))
            .respond_with(ResponseTemplate::new(409).set_body_json(serde_json::json!({
                "message": "Duplicate key",
                "code": "23505"
            })))
            .mount(&mock_server)
            .await;

        let mut parts = SqlParts::new(SqlOperation::Insert, "public", "users");
        let mut params = ParamStore::new();
        let idx = params.push(SqlParam::Text("Alice".to_string()));
        parts.set_clauses.push(("name".to_string(), idx));

        let builder: InsertBuilder<JsonValue> = InsertBuilder {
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

        let resp = builder.execute().await;
        check_request(
            &mock_server,
            "return=minimal",
            None,
            Some(serde_json::json!({"name": "Alice"})),
        )
        .await;
        assert!(resp.is_err());
        match resp.error.as_ref().unwrap() {
            supabase_client_core::SupabaseError::PostgRest {
                status,
                message,
                code,
                ..
            } => {
                assert_eq!(*status, 409);
                assert_eq!(message, "Duplicate key");
                assert_eq!(code.as_deref(), Some("23505"));
            }
            other => panic!("Expected PostgRest error, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn test_execute_insert_no_returning() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/rest/v1/users"))
            .respond_with(ResponseTemplate::new(201).set_body_string(""))
            .mount(&mock_server)
            .await;

        let mut parts = SqlParts::new(SqlOperation::Insert, "public", "users");
        let mut params = ParamStore::new();
        let idx = params.push(SqlParam::Text("Alice".to_string()));
        parts.set_clauses.push(("name".to_string(), idx));
        // No returning set

        let builder: InsertBuilder<JsonValue> = InsertBuilder {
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

        let resp = builder.execute().await;
        check_request(
            &mock_server,
            "return=minimal",
            None,
            Some(serde_json::json!({"name": "Alice"})),
        )
        .await;
        assert!(resp.is_ok());
        assert!(resp.data.is_empty());
    }
}
