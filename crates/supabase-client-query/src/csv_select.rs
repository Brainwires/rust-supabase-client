//! CSV output format for SELECT queries (`.csv()`).

use crate::select::{CsvResponse, SelectBuilder};

/// Output-format marker: a [`SelectBuilder`] switched to CSV with
/// [`SelectBuilder::csv`]. Uninhabited; only used as a type parameter.
#[derive(Debug, Clone, Copy)]
pub enum CsvFormat {}

/// A SELECT builder switched to CSV output by [`SelectBuilder::csv`].
///
/// It is the same [`SelectBuilder`], so it accepts every filter and
/// modifier a normal select does (order, limit/range, count option, schema,
/// `explain`, `head`, `no_retry`, ...). `execute()` returns a
/// [`CsvResponse`]. REST-only: the direct-SQL backend reports an error.
pub type CsvSelectBuilder = SelectBuilder<CsvFormat>;

impl SelectBuilder<CsvFormat> {
    /// Execute the SELECT query with `Accept: text/csv`.
    ///
    /// The CSV text is in [`data`](crate::FormattedResponse::data) (also
    /// [`into_data`](crate::FormattedResponse::into_data)), with the HTTP
    /// status and the count (when requested). Errors are reported in
    /// [`error`](crate::FormattedResponse::error), as for a normal select.
    pub async fn execute(self) -> CsvResponse {
        match self.execute_raw("text/csv", "CSV").await {
            Ok(raw) => CsvResponse::ok(raw.body, raw.status, raw.count),
            Err((status, e)) => CsvResponse::err(status, e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::QueryBackend;
    use crate::filter::Filterable;
    use crate::modifier::Modifiable;
    use crate::sql::{CountOption, ParamStore, SqlOperation, SqlParts};
    use std::marker::PhantomData;
    use supabase_client_core::SupabaseError;

    fn builder(base_url: &str, table: &str, api_key: &str) -> CsvSelectBuilder {
        SelectBuilder::<supabase_client_core::Row> {
            backend: QueryBackend::Rest {
                http: supabase_client_core::HttpClient::new(reqwest::Client::new()),
                base_url: base_url.into(),
                api_key: api_key.into(),
                access_token: None,
                schema: "public".to_string(),
            },
            parts: SqlParts::new(SqlOperation::Select, "public", table),
            params: ParamStore::new(),
            _marker: PhantomData,
        }
        .csv()
    }

    #[test]
    fn test_csv_builder_modifiable() {
        let builder = builder("http://localhost", "cities", "key").limit(10);
        assert_eq!(builder.parts.limit, Some(10));
    }

    #[test]
    fn test_csv_builder_filterable() {
        let builder = builder("http://localhost", "cities", "key").eq("name", "Auckland");
        assert_eq!(builder.parts.filters.len(), 1);
    }

    #[test]
    fn test_csv_schema_sets_override() {
        let builder = builder("http://localhost", "cities", "key").schema("custom");
        assert_eq!(builder.parts.schema_override.as_deref(), Some("custom"));
    }

    #[test]
    fn test_csv_keeps_select_modifiers() {
        let builder = builder("http://localhost", "cities", "key")
            .head()
            .explain()
            .no_retry()
            .count_option(CountOption::Planned);
        assert!(builder.parts.head);
        assert!(builder.parts.explain.is_some());
        assert!(!builder.parts.retry);
        assert_eq!(builder.parts.count, CountOption::Planned);
    }

    #[tokio::test]
    async fn test_csv_execute_invalid_api_key_is_config_error() {
        let resp = builder("http://127.0.0.1:1", "cities", "bad\nkey")
            .execute()
            .await;
        assert_eq!(resp.status, 0);
        match resp.error {
            Some(SupabaseError::Config(msg)) => assert!(msg.contains("apikey"), "{}", msg),
            other => panic!("expected Config error, got {:?}", other),
        }
    }

    // ---- execute() via wiremock ----

    #[tokio::test]
    async fn test_csv_execute_success() {
        use wiremock::matchers::{header, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let mock_server = MockServer::start().await;
        let csv_body = "id,name\n1,Alice\n2,Bob\n";
        Mock::given(method("GET"))
            .and(path("/rest/v1/users"))
            .and(header("accept", "text/csv"))
            .respond_with(ResponseTemplate::new(200).set_body_string(csv_body))
            .mount(&mock_server)
            .await;

        let resp = builder(&mock_server.uri(), "users", "test-key")
            .execute()
            .await;
        assert!(resp.is_ok());
        assert_eq!(resp.status, 200);
        assert_eq!(resp.count, None);
        let csv = resp.into_data();
        assert!(csv.contains("id,name"));
        assert!(csv.contains("1,Alice"));
        assert!(csv.contains("2,Bob"));
    }

    #[tokio::test]
    async fn test_csv_execute_with_count() {
        use wiremock::matchers::{header, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/rest/v1/users"))
            .and(header("prefer", "count=exact"))
            .respond_with(
                ResponseTemplate::new(206)
                    .insert_header("content-range", "0-1/42")
                    .set_body_string("id\n1\n2\n"),
            )
            .mount(&mock_server)
            .await;

        let resp = builder(&mock_server.uri(), "users", "test-key")
            .count()
            .range(0, 1)
            .execute()
            .await;
        assert!(resp.is_ok(), "{:?}", resp.error);
        assert_eq!(resp.status, 206);
        assert_eq!(resp.count, Some(42));
        assert_eq!(resp.into_result().unwrap(), "id\n1\n2\n");
    }

    #[tokio::test]
    async fn test_csv_execute_error() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/rest/v1/nonexistent"))
            .respond_with(ResponseTemplate::new(404).set_body_json(serde_json::json!({
                "message": "Relation not found",
                "code": "42P01"
            })))
            .mount(&mock_server)
            .await;

        let resp = builder(&mock_server.uri(), "nonexistent", "test-key")
            .execute()
            .await;
        assert!(resp.is_err());
        assert_eq!(resp.status, 404);
        assert!(resp.data.is_empty());
        match resp.into_result().unwrap_err() {
            SupabaseError::PostgRest {
                status,
                message,
                code,
                ..
            } => {
                assert_eq!(status, 404);
                assert_eq!(message, "Relation not found");
                assert_eq!(code.as_deref(), Some("42P01"));
            }
            other => panic!("Expected PostgRest error, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn test_csv_execute_empty_result() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/rest/v1/users"))
            .respond_with(ResponseTemplate::new(200).set_body_string("id,name\n"))
            .mount(&mock_server)
            .await;

        let resp = builder(&mock_server.uri(), "users", "test-key")
            .execute()
            .await;
        assert!(resp.is_ok());
        assert!(resp.data.contains("id,name"));
    }

    #[tokio::test]
    async fn test_csv_execute_head_returns_count_only() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let mock_server = MockServer::start().await;
        Mock::given(method("HEAD"))
            .and(path("/rest/v1/users"))
            .respond_with(ResponseTemplate::new(200).insert_header("content-range", "*/7"))
            .mount(&mock_server)
            .await;

        let resp = builder(&mock_server.uri(), "users", "test-key")
            .head()
            .execute()
            .await;
        assert!(resp.is_ok(), "{:?}", resp.error);
        assert_eq!(resp.count, Some(7));
        assert!(resp.data.is_empty());
    }
}
