use std::marker::PhantomData;

use serde::de::DeserializeOwned;

use supabase_client_core::{SupabaseError, SupabaseResponse};

use crate::backend::QueryBackend;
use crate::csv_select::CsvFormat;
use crate::filter::Filterable;
use crate::geojson_select::GeoJsonFormat;
use crate::modifier::Modifiable;
use crate::sql::{ExplainOptions, FilterCondition, ParamStore, SqlParts};

/// Builder for SELECT queries. Implements both Filterable and Modifiable.
///
/// `T` is the row type `execute()` deserializes into, or one of the output
/// format markers [`CsvFormat`] / [`GeoJsonFormat`] after
/// [`csv`](Self::csv) / [`geojson`](Self::geojson).
pub struct SelectBuilder<T> {
    pub(crate) backend: QueryBackend,
    pub(crate) parts: SqlParts,
    pub(crate) params: ParamStore,
    pub(crate) _marker: PhantomData<T>,
}

impl<T> Filterable for SelectBuilder<T> {
    type Row = T;
    fn filters_mut(&mut self) -> &mut Vec<FilterCondition> {
        &mut self.parts.filters
    }
    fn params_mut(&mut self) -> &mut ParamStore {
        &mut self.params
    }
}

impl<T> Modifiable for SelectBuilder<T> {
    fn parts_mut(&mut self) -> &mut SqlParts {
        &mut self.parts
    }
}

impl<T> SelectBuilder<T> {
    /// Override the schema for this query.
    pub fn schema(mut self, schema: &str) -> Self {
        self.parts.schema_override = Some(schema.to_string());
        self
    }

    /// Return the query plan instead of rows, with the default
    /// [`ExplainOptions`] (`EXPLAIN (FORMAT JSON)`, no `ANALYZE`).
    pub fn explain(mut self) -> Self {
        self.parts.explain = Some(ExplainOptions::default());
        self
    }

    /// Wrap the SELECT in EXPLAIN with custom options.
    pub fn explain_with(mut self, options: ExplainOptions) -> Self {
        self.parts.explain = Some(options);
        self
    }

    /// Switch to head/count-only mode (`HEAD` request, no rows). The count
    /// uses the strategy chosen with
    /// [`count_option`](Modifiable::count_option), exact when none was set.
    pub fn head(mut self) -> Self {
        self.parts.head = true;
        self
    }

    /// Switch to CSV output mode (`Accept: text/csv`), like postgrest-js's
    /// `.csv()`.
    ///
    /// The returned builder is the same select builder with its filters,
    /// modifiers, count option, schema and retry setting kept; it still
    /// accepts every select modifier. Its `execute()` returns a
    /// [`CsvResponse`] carrying the CSV text, the HTTP
    /// status and the count. REST backend only.
    pub fn csv(self) -> SelectBuilder<CsvFormat> {
        self.with_format()
    }

    /// Switch to GeoJSON output mode (`Accept: application/geo+json`), like
    /// postgrest-js's `.geojson()`.
    ///
    /// The returned builder is the same select builder with its filters,
    /// modifiers, count option, schema and retry setting kept; it still
    /// accepts every select modifier. Its `execute()` returns a
    /// [`GeoJsonResponse`] carrying the
    /// FeatureCollection, the HTTP status and the count. REST backend only.
    pub fn geojson(self) -> SelectBuilder<GeoJsonFormat> {
        self.with_format()
    }

    /// Execute the select over REST with `Accept: media` (or the plan of a
    /// `media` response under `explain()`) and return the raw body.
    #[cfg_attr(not(feature = "direct-sql"), allow(unused_variables))]
    pub(crate) async fn execute_raw(
        &self,
        media: &'static str,
        format_name: &str,
    ) -> Result<crate::postgrest_execute::RawRestResponse, (u16, SupabaseError)> {
        match &self.backend {
            QueryBackend::Rest {
                http,
                base_url,
                api_key,
                schema,
                access_token,
            } => {
                let (url, mut headers) =
                    crate::postgrest::build_postgrest_select(base_url, &self.parts, &self.params)
                        .map_err(|e| (0, SupabaseError::QueryBuilder(e)))?;
                let accept = match self.parts.explain {
                    Some(ref opts) => crate::postgrest::build_explain_accept(opts, media)
                        .map_err(|e| (0, SupabaseError::QueryBuilder(e)))?,
                    None => reqwest::header::HeaderValue::from_static(media),
                };
                headers.insert(reqwest::header::ACCEPT, accept);
                crate::postgrest_execute::execute_rest_raw(
                    http,
                    &url,
                    headers,
                    api_key,
                    access_token.as_deref(),
                    schema,
                    &self.parts,
                )
                .await
            }
            #[cfg(feature = "direct-sql")]
            QueryBackend::DirectSql { .. } => Err((
                0,
                SupabaseError::query_builder(format!(
                    "{} output is only supported with the REST (PostgREST) backend",
                    format_name
                )),
            )),
        }
    }

    /// Re-type the builder, keeping all of its state.
    fn with_format<U>(self) -> SelectBuilder<U> {
        SelectBuilder {
            backend: self.backend,
            parts: self.parts,
            params: self.params,
            _marker: PhantomData,
        }
    }
}

/// Response of a select in a non-JSON output format (`.csv()` /
/// `.geojson()`): the `{ data, error, count, status }` shape of
/// [`SupabaseResponse`], with the whole payload as `data`.
///
/// Errors are reported in [`error`](Self::error), as for a normal select;
/// use [`into_result`](Self::into_result) to get a `Result`.
#[derive(Debug)]
#[non_exhaustive]
pub struct FormattedResponse<D> {
    /// The payload (CSV text or GeoJSON value). Empty (`D::default()`) on
    /// error and in head mode.
    pub data: D,
    /// Error, if any.
    pub error: Option<SupabaseError>,
    /// Total row count, when one was requested
    /// ([`count_option`](Modifiable::count_option) or head mode).
    pub count: Option<i64>,
    /// HTTP status code of the response (e.g. `200`, `206`, `404`), or `0`
    /// when no response was received (invalid request, network error).
    pub status: u16,
}

/// Response of [`SelectBuilder::csv`]: the CSV text as `data`.
pub type CsvResponse = FormattedResponse<String>;

/// Response of [`SelectBuilder::geojson`]: the GeoJSON FeatureCollection as
/// `data`.
pub type GeoJsonResponse = FormattedResponse<serde_json::Value>;

impl<D: Default> FormattedResponse<D> {
    pub(crate) fn ok(data: D, status: u16, count: Option<i64>) -> Self {
        Self {
            data,
            error: None,
            count,
            status,
        }
    }

    pub(crate) fn err(status: u16, error: SupabaseError) -> Self {
        Self {
            data: D::default(),
            error: Some(error),
            count: None,
            status,
        }
    }
}

impl<D> FormattedResponse<D> {
    /// Check if the response is successful.
    pub fn is_ok(&self) -> bool {
        self.error.is_none()
    }

    /// Check if the response has an error.
    pub fn is_err(&self) -> bool {
        self.error.is_some()
    }

    /// Convert into a `Result`: the payload on success, the error otherwise.
    pub fn into_result(self) -> Result<D, SupabaseError> {
        match self.error {
            Some(err) => Err(err),
            None => Ok(self.data),
        }
    }

    /// Consume the response and return the payload (`D::default()` on
    /// error; check [`is_ok`](Self::is_ok) first, or use
    /// [`into_result`](Self::into_result)).
    pub fn into_data(self) -> D {
        self.data
    }
}

impl<T> SelectBuilder<T>
where
    T: DeserializeOwned + Send,
{
    /// Execute the SELECT query and return results.
    pub async fn execute(self) -> SupabaseResponse<T> {
        match &self.backend {
            QueryBackend::Rest {
                http,
                base_url,
                api_key,
                schema,
                access_token,
            } => {
                let method = if self.parts.head {
                    reqwest::Method::HEAD
                } else {
                    reqwest::Method::GET
                };
                let (url, headers) = match crate::postgrest::build_postgrest_select(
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
                    method,
                    &url,
                    headers,
                    None,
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
    use crate::sql::{ExplainFormat, ParamStore, SqlOperation, SqlParts};
    use serde_json::Value as JsonValue;
    use std::marker::PhantomData;
    use std::sync::Arc;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn make_select_builder() -> SelectBuilder<JsonValue> {
        SelectBuilder {
            backend: QueryBackend::Rest {
                http: supabase_client_core::HttpClient::new(reqwest::Client::new()),
                base_url: Arc::from("http://localhost"),
                api_key: Arc::from("test-key"),
                access_token: None,
                schema: "public".to_string(),
            },
            parts: SqlParts::new(SqlOperation::Select, "public", "users"),
            params: ParamStore::new(),
            _marker: PhantomData,
        }
    }

    // ---- Builder method tests ----

    #[test]
    fn test_schema_sets_override() {
        let builder = make_select_builder().schema("custom_schema");
        assert_eq!(
            builder.parts.schema_override.as_deref(),
            Some("custom_schema")
        );
    }

    #[test]
    fn test_explain_sets_default_options() {
        let builder = make_select_builder().explain();
        let opts = builder.parts.explain.as_ref().unwrap();
        assert!(!opts.analyze);
        assert!(!opts.verbose);
        assert_eq!(opts.format, ExplainFormat::Json);
    }

    #[test]
    fn test_explain_with_custom_options() {
        let opts = crate::sql::ExplainOptions {
            analyze: false,
            verbose: true,
            format: ExplainFormat::Text,
            ..Default::default()
        };
        let builder = make_select_builder().explain_with(opts);
        let actual = builder.parts.explain.as_ref().unwrap();
        assert!(!actual.analyze);
        assert!(actual.verbose);
        assert_eq!(actual.format, ExplainFormat::Text);
    }

    #[test]
    fn test_head_sets_head_mode() {
        let builder = make_select_builder().head();
        assert!(builder.parts.head);
    }

    #[test]
    fn test_csv_returns_csv_builder() {
        let builder = make_select_builder();
        let csv = builder.csv();
        assert_eq!(csv.parts.table, "users");
    }

    #[test]
    fn test_geojson_returns_geojson_builder() {
        let builder = make_select_builder();
        let geo = builder.geojson();
        assert_eq!(geo.parts.table, "users");
    }

    // ---- execute() via wiremock ----

    #[tokio::test]
    async fn test_execute_success_json_array() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/rest/v1/users"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {"id": 1, "name": "Alice"},
                {"id": 2, "name": "Bob"}
            ])))
            .mount(&mock_server)
            .await;

        let builder: SelectBuilder<JsonValue> = SelectBuilder {
            backend: QueryBackend::Rest {
                http: supabase_client_core::HttpClient::new(reqwest::Client::new()),
                base_url: Arc::from(mock_server.uri().as_str()),
                api_key: Arc::from("test-key"),
                access_token: None,
                schema: "public".to_string(),
            },
            parts: SqlParts::new(SqlOperation::Select, "public", "users"),
            params: ParamStore::new(),
            _marker: PhantomData,
        };

        let resp = builder.execute().await;
        assert!(resp.is_ok());
        assert_eq!(resp.data.len(), 2);
        assert_eq!(resp.data[0]["name"], "Alice");
        assert_eq!(resp.data[1]["name"], "Bob");
    }

    #[tokio::test]
    async fn test_execute_empty_result() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/rest/v1/users"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([])))
            .mount(&mock_server)
            .await;

        let builder: SelectBuilder<JsonValue> = SelectBuilder {
            backend: QueryBackend::Rest {
                http: supabase_client_core::HttpClient::new(reqwest::Client::new()),
                base_url: Arc::from(mock_server.uri().as_str()),
                api_key: Arc::from("test-key"),
                access_token: None,
                schema: "public".to_string(),
            },
            parts: SqlParts::new(SqlOperation::Select, "public", "users"),
            params: ParamStore::new(),
            _marker: PhantomData,
        };

        let resp = builder.execute().await;
        assert!(resp.is_ok());
        assert!(resp.data.is_empty());
    }

    #[tokio::test]
    async fn test_execute_error_4xx() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/rest/v1/nonexistent"))
            .respond_with(ResponseTemplate::new(404).set_body_json(serde_json::json!({
                "message": "Relation not found",
                "code": "42P01"
            })))
            .mount(&mock_server)
            .await;

        let builder: SelectBuilder<JsonValue> = SelectBuilder {
            backend: QueryBackend::Rest {
                http: supabase_client_core::HttpClient::new(reqwest::Client::new()),
                base_url: Arc::from(mock_server.uri().as_str()),
                api_key: Arc::from("test-key"),
                access_token: None,
                schema: "public".to_string(),
            },
            parts: SqlParts::new(SqlOperation::Select, "public", "nonexistent"),
            params: ParamStore::new(),
            _marker: PhantomData,
        };

        let resp = builder.execute().await;
        assert!(resp.is_err());
        match resp.error.as_ref().unwrap() {
            supabase_client_core::SupabaseError::PostgRest {
                status,
                message,
                code,
                ..
            } => {
                assert_eq!(*status, 404);
                assert_eq!(message, "Relation not found");
                assert_eq!(code.as_deref(), Some("42P01"));
            }
            other => panic!("Expected PostgRest error, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn test_execute_head_mode() {
        let mock_server = MockServer::start().await;
        Mock::given(method("HEAD"))
            .and(path("/rest/v1/users"))
            .respond_with(ResponseTemplate::new(200).insert_header("content-range", "0-9/55"))
            .mount(&mock_server)
            .await;

        let builder: SelectBuilder<JsonValue> = SelectBuilder {
            backend: QueryBackend::Rest {
                http: supabase_client_core::HttpClient::new(reqwest::Client::new()),
                base_url: Arc::from(mock_server.uri().as_str()),
                api_key: Arc::from("test-key"),
                access_token: None,
                schema: "public".to_string(),
            },
            parts: {
                let mut p = SqlParts::new(SqlOperation::Select, "public", "users");
                p.head = true;
                p
            },
            params: ParamStore::new(),
            _marker: PhantomData,
        };

        let resp = builder.execute().await;
        assert!(resp.is_ok());
        assert!(resp.data.is_empty());
        assert_eq!(resp.count, Some(55));
    }
}
