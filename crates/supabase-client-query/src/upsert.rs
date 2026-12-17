use std::marker::PhantomData;

use serde::de::DeserializeOwned;

use supabase_client_core::SupabaseResponse;

use crate::backend::QueryBackend;
use crate::modifier::Modifiable;
use crate::sql::{ParamStore, SqlParts};

/// Builder for UPSERT (INSERT ... ON CONFLICT DO UPDATE) queries.
/// Implements Modifiable. Call `.select()` for RETURNING clause.
pub struct UpsertBuilder<T> {
    pub(crate) backend: QueryBackend,
    pub(crate) parts: SqlParts,
    pub(crate) params: ParamStore,
    pub(crate) _marker: PhantomData<T>,
}

impl<T> Modifiable for UpsertBuilder<T> {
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

impl<T> UpsertBuilder<T> {
    /// Set the conflict columns for ON CONFLICT.
    pub fn on_conflict(mut self, columns: &[&str]) -> Self {
        self.parts.conflict_columns = columns.iter().map(|c| c.to_string()).collect();
        self
    }

    /// Set a constraint name for ON CONFLICT ON CONSTRAINT.
    pub fn on_conflict_constraint(mut self, constraint: &str) -> Self {
        self.parts.conflict_constraint = Some(constraint.to_string());
        self
    }

    /// Use ON CONFLICT DO NOTHING instead of DO UPDATE.
    ///
    /// When set, duplicate rows are silently ignored instead of updated.
    pub fn ignore_duplicates(mut self) -> Self {
        self.parts.ignore_duplicates = true;
        self
    }

    /// Whether a column missing from some rows of a bulk upsert is set to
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

    /// Execute the UPSERT inside a transaction that is rolled back (dry run).
    ///
    /// Over REST this sends `Prefer: tx=rollback,handling=strict`. With direct
    /// SQL the upsert runs inside `BEGIN` ... `ROLLBACK`.
    pub fn rollback(mut self) -> Self {
        self.parts.rollback = true;
        self
    }
}

impl<T> UpsertBuilder<T>
where
    T: DeserializeOwned + Send,
{
    /// Execute the UPSERT query.
    pub async fn execute(self) -> SupabaseResponse<T> {
        match &self.backend {
            QueryBackend::Rest {
                http,
                base_url,
                api_key,
                schema,
                access_token,
            } => {
                let (url, headers, body) = match crate::postgrest::build_postgrest_upsert(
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

    fn make_upsert_builder() -> UpsertBuilder<JsonValue> {
        let mut parts = SqlParts::new(SqlOperation::Upsert, "public", "users");
        let mut params = ParamStore::new();
        let idx1 = params.push(SqlParam::I32(1));
        parts.set_clauses.push(("id".to_string(), idx1));
        let idx2 = params.push(SqlParam::Text("Alice".to_string()));
        parts.set_clauses.push(("name".to_string(), idx2));
        UpsertBuilder {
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
    fn test_on_conflict_sets_columns() {
        let builder = make_upsert_builder().on_conflict(&["id"]);
        assert_eq!(builder.parts.conflict_columns, vec!["id".to_string()]);
    }

    #[test]
    fn test_on_conflict_multiple_columns() {
        let builder = make_upsert_builder().on_conflict(&["id", "email"]);
        assert_eq!(
            builder.parts.conflict_columns,
            vec!["id".to_string(), "email".to_string()]
        );
    }

    #[test]
    fn test_on_conflict_constraint_sets_name() {
        let builder = make_upsert_builder().on_conflict_constraint("users_pkey");
        assert_eq!(
            builder.parts.conflict_constraint.as_deref(),
            Some("users_pkey")
        );
    }

    #[test]
    fn test_ignore_duplicates_sets_flag() {
        let builder = make_upsert_builder().ignore_duplicates();
        assert!(builder.parts.ignore_duplicates);
    }

    #[test]
    fn test_schema_sets_override() {
        let builder = make_upsert_builder().schema("custom");
        assert_eq!(builder.parts.schema_override.as_deref(), Some("custom"));
    }

    #[test]
    fn test_select_sets_returning_star() {
        let builder = make_upsert_builder().select();
        assert_eq!(builder.parts.returning.as_deref(), Some("*"));
    }

    #[test]
    fn test_select_columns_star() {
        let builder = make_upsert_builder().select_columns("*");
        assert_eq!(builder.parts.returning.as_deref(), Some("*"));
    }

    #[test]
    fn test_select_columns_empty() {
        let builder = make_upsert_builder().select_columns("");
        assert_eq!(builder.parts.returning.as_deref(), Some("*"));
    }

    #[test]
    fn test_select_columns_specific() {
        let builder = make_upsert_builder().select_columns("id, name");
        assert_eq!(builder.parts.returning.as_deref(), Some("id, name"));
    }

    #[test]
    fn test_select_columns_complex() {
        let builder = make_upsert_builder().select_columns("count(*)");
        assert_eq!(builder.parts.returning.as_deref(), Some("count(*)"));
    }

    // ---- execute() via wiremock ----

    #[tokio::test]
    async fn test_execute_upsert_success() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/rest/v1/users"))
            .respond_with(
                ResponseTemplate::new(201)
                    .set_body_json(serde_json::json!([{"id": 1, "name": "Alice"}])),
            )
            .mount(&mock_server)
            .await;

        let mut parts = SqlParts::new(SqlOperation::Upsert, "public", "users");
        let mut params = ParamStore::new();
        let idx1 = params.push(SqlParam::I32(1));
        parts.set_clauses.push(("id".to_string(), idx1));
        let idx2 = params.push(SqlParam::Text("Alice".to_string()));
        parts.set_clauses.push(("name".to_string(), idx2));
        parts.conflict_columns = vec!["id".to_string()];
        parts.returning = Some("*".to_string());

        let builder: UpsertBuilder<JsonValue> = UpsertBuilder {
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
            "resolution=merge-duplicates,return=representation",
            Some("on_conflict=id"),
            Some(serde_json::json!({"id": 1, "name": "Alice"})),
        )
        .await;
        assert!(resp.is_ok());
        assert_eq!(resp.data.len(), 1);
        assert_eq!(resp.data[0]["name"], "Alice");
        assert_eq!(resp.status, supabase_client_core::StatusCode::Created);
    }

    #[tokio::test]
    async fn test_execute_upsert_error() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/rest/v1/users"))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "message": "Constraint violation",
                "code": "23514"
            })))
            .mount(&mock_server)
            .await;

        let mut parts = SqlParts::new(SqlOperation::Upsert, "public", "users");
        let mut params = ParamStore::new();
        let idx1 = params.push(SqlParam::I32(1));
        parts.set_clauses.push(("id".to_string(), idx1));
        let idx2 = params.push(SqlParam::Text("Alice".to_string()));
        parts.set_clauses.push(("name".to_string(), idx2));
        parts.conflict_columns = vec!["id".to_string()];

        let builder: UpsertBuilder<JsonValue> = UpsertBuilder {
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
            "resolution=merge-duplicates,return=minimal",
            Some("on_conflict=id"),
            Some(serde_json::json!({"id": 1, "name": "Alice"})),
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
                assert_eq!(*status, 400);
                assert_eq!(message, "Constraint violation");
                assert_eq!(code.as_deref(), Some("23514"));
            }
            other => panic!("Expected PostgRest error, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn test_execute_upsert_no_returning() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/rest/v1/users"))
            .respond_with(ResponseTemplate::new(201).set_body_string(""))
            .mount(&mock_server)
            .await;

        let mut parts = SqlParts::new(SqlOperation::Upsert, "public", "users");
        let mut params = ParamStore::new();
        let idx1 = params.push(SqlParam::I32(1));
        parts.set_clauses.push(("id".to_string(), idx1));
        let idx2 = params.push(SqlParam::Text("Alice".to_string()));
        parts.set_clauses.push(("name".to_string(), idx2));
        parts.conflict_columns = vec!["id".to_string()];

        let builder: UpsertBuilder<JsonValue> = UpsertBuilder {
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
            "resolution=merge-duplicates,return=minimal",
            Some("on_conflict=id"),
            Some(serde_json::json!({"id": 1, "name": "Alice"})),
        )
        .await;
        assert!(resp.is_ok());
        assert!(resp.data.is_empty());
    }
}
