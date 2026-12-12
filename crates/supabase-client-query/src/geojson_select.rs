//! GeoJSON output format for SELECT queries (`.geojson()`).

use serde_json::Value as JsonValue;
use supabase_client_core::SupabaseError;

use crate::select::{GeoJsonResponse, SelectBuilder};

/// Output-format marker: a [`SelectBuilder`] switched to GeoJSON with
/// [`SelectBuilder::geojson`]. Uninhabited; only used as a type parameter.
#[derive(Debug, Clone, Copy)]
pub enum GeoJsonFormat {}

/// A SELECT builder switched to GeoJSON output by
/// [`SelectBuilder::geojson`].
///
/// It is the same [`SelectBuilder`], so it accepts every filter and
/// modifier a normal select does (order, limit/range, count option, schema,
/// `explain`, `head`, `no_retry`, ...). `execute()` returns a
/// [`GeoJsonResponse`]. REST-only: the direct-SQL backend reports an error.
pub type GeoJsonSelectBuilder = SelectBuilder<GeoJsonFormat>;

impl SelectBuilder<GeoJsonFormat> {
    /// Execute the SELECT query with `Accept: application/geo+json`.
    ///
    /// The FeatureCollection is in [`data`](crate::FormattedResponse::data)
    /// (also [`into_data`](crate::FormattedResponse::into_data)), with the
    /// HTTP status and the count (when requested). `data` is
    /// `Value::Null` on error and in head mode. Errors, including an
    /// unparsable body, are reported in
    /// [`error`](crate::FormattedResponse::error), as for a normal select.
    pub async fn execute(self) -> GeoJsonResponse {
        let raw = match self.execute_raw("application/geo+json", "GeoJSON").await {
            Ok(raw) => raw,
            Err((status, e)) => return GeoJsonResponse::err(status, e),
        };
        if raw.body.is_empty() {
            return GeoJsonResponse::ok(JsonValue::Null, raw.status, raw.count);
        }
        match serde_json::from_str(&raw.body) {
            Ok(value) => GeoJsonResponse::ok(value, raw.status, raw.count),
            Err(e) => GeoJsonResponse::err(
                raw.status,
                SupabaseError::Serialization(format!("Failed to parse GeoJSON response: {}", e)),
            ),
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

    fn builder(base_url: &str, table: &str, api_key: &str) -> GeoJsonSelectBuilder {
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
        .geojson()
    }

    #[test]
    fn test_geojson_builder_modifiable() {
        let builder = builder("http://localhost", "cities", "key").limit(10);
        assert_eq!(builder.parts.limit, Some(10));
    }

    #[test]
    fn test_geojson_builder_filterable() {
        let builder = builder("http://localhost", "cities", "key").eq("name", "Auckland");
        assert_eq!(builder.parts.filters.len(), 1);
    }

    #[test]
    fn test_geojson_schema_sets_override() {
        let builder = builder("http://localhost", "cities", "key").schema("geo_schema");
        assert_eq!(builder.parts.schema_override.as_deref(), Some("geo_schema"));
    }

    #[test]
    fn test_geojson_keeps_select_modifiers() {
        let builder = builder("http://localhost", "cities", "key")
            .head()
            .explain()
            .no_retry()
            .count_option(CountOption::Estimated);
        assert!(builder.parts.head);
        assert!(builder.parts.explain.is_some());
        assert!(!builder.parts.retry);
        assert_eq!(builder.parts.count, CountOption::Estimated);
    }

    #[tokio::test]
    async fn test_geojson_execute_invalid_api_key_is_config_error() {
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
    async fn test_geojson_execute_success() {
        use wiremock::matchers::{header, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let mock_server = MockServer::start().await;
        let geojson = serde_json::json!({
            "type": "FeatureCollection",
            "features": [
                {
                    "type": "Feature",
                    "geometry": {
                        "type": "Point",
                        "coordinates": [174.7633, -36.8485]
                    },
                    "properties": {
                        "name": "Auckland"
                    }
                }
            ]
        });
        Mock::given(method("GET"))
            .and(path("/rest/v1/cities"))
            .and(header("accept", "application/geo+json"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-range", "0-0/1")
                    .set_body_json(geojson.clone()),
            )
            .mount(&mock_server)
            .await;

        let resp = builder(&mock_server.uri(), "cities", "test-key")
            .count()
            .execute()
            .await;
        assert!(resp.is_ok(), "{:?}", resp.error);
        assert_eq!(resp.status, 200);
        assert_eq!(resp.count, Some(1));
        let value = resp.into_data();
        assert_eq!(value["type"], "FeatureCollection");
        assert_eq!(value["features"][0]["properties"]["name"], "Auckland");
    }

    #[tokio::test]
    async fn test_geojson_execute_error() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/rest/v1/nonexistent"))
            .respond_with(ResponseTemplate::new(404).set_body_string("Relation not found"))
            .mount(&mock_server)
            .await;

        let resp = builder(&mock_server.uri(), "nonexistent", "test-key")
            .execute()
            .await;
        assert!(resp.is_err());
        assert_eq!(resp.status, 404);
        assert!(resp.data.is_null());
        match resp.into_result().unwrap_err() {
            SupabaseError::PostgRest {
                status, message, ..
            } => {
                assert_eq!(status, 404);
                assert_eq!(message, "Relation not found");
            }
            other => panic!("Expected PostgRest error, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn test_geojson_execute_invalid_json_body() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/rest/v1/cities"))
            .respond_with(ResponseTemplate::new(200).set_body_string("this is not json"))
            .mount(&mock_server)
            .await;

        let resp = builder(&mock_server.uri(), "cities", "test-key")
            .execute()
            .await;
        assert_eq!(resp.status, 200);
        match resp.error {
            Some(SupabaseError::Serialization(msg)) => {
                assert!(msg.contains("Failed to parse GeoJSON"));
            }
            other => panic!("Expected Serialization error, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn test_geojson_execute_head_returns_count_only() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let mock_server = MockServer::start().await;
        Mock::given(method("HEAD"))
            .and(path("/rest/v1/cities"))
            .respond_with(ResponseTemplate::new(200).insert_header("content-range", "*/3"))
            .mount(&mock_server)
            .await;

        let resp = builder(&mock_server.uri(), "cities", "test-key")
            .head()
            .execute()
            .await;
        assert!(resp.is_ok(), "{:?}", resp.error);
        assert_eq!(resp.count, Some(3));
        assert!(resp.data.is_null());
    }
}
