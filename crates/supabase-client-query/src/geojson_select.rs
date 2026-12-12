use reqwest::header::HeaderValue;
use serde_json::Value as JsonValue;

use supabase_client_core::SupabaseError;

use crate::backend::QueryBackend;
use crate::filter::Filterable;
use crate::modifier::Modifiable;
use crate::sql::{FilterCondition, ParamStore, SqlParts};

/// Builder for SELECT queries that return GeoJSON.
///
/// Created by calling `.geojson()` on a `SelectBuilder`. Returns a
/// `serde_json::Value` (GeoJSON FeatureCollection). REST-only.
pub struct GeoJsonSelectBuilder {
    pub(crate) backend: QueryBackend,
    pub(crate) parts: SqlParts,
    pub(crate) params: ParamStore,
}

impl Filterable for GeoJsonSelectBuilder {
    fn filters_mut(&mut self) -> &mut Vec<FilterCondition> {
        &mut self.parts.filters
    }
    fn params_mut(&mut self) -> &mut ParamStore {
        &mut self.params
    }
}

impl Modifiable for GeoJsonSelectBuilder {
    fn parts_mut(&mut self) -> &mut SqlParts {
        &mut self.parts
    }
}

impl GeoJsonSelectBuilder {
    /// Override the schema for this query.
    pub fn schema(mut self, schema: &str) -> Self {
        self.parts.schema_override = Some(schema.to_string());
        self
    }

    /// Execute the SELECT query and return the response as GeoJSON.
    pub async fn execute(self) -> Result<JsonValue, SupabaseError> {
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
                        .map_err(SupabaseError::QueryBuilder)?;

                // Override Accept to GeoJSON
                headers.insert("Accept", HeaderValue::from_static("application/geo+json"));
                // explain(): ask for the plan of the application/geo+json response instead
                if let Some(ref opts) = self.parts.explain {
                    headers.insert(
                        "Accept",
                        crate::postgrest::build_explain_accept(opts, "application/geo+json")
                            .map_err(SupabaseError::QueryBuilder)?,
                    );
                }

                // Standard auth headers
                use crate::postgrest_execute::{apply_auth_headers, header_value};
                apply_auth_headers(
                    &mut headers,
                    http.default_headers(),
                    api_key,
                    access_token.as_deref(),
                )?;

                // Schema profile
                if let Some(ref so) = self.parts.schema_override {
                    headers.insert("Accept-Profile", header_value("Accept-Profile", so)?);
                } else if schema != "public" {
                    let profile = header_value("Accept-Profile", schema)?;
                    headers.entry("Accept-Profile").or_insert(profile);
                }

                let request = http.get(&url).headers(headers);
                let response =
                    crate::postgrest_execute::send_rest(http, request, self.parts.retry).await?;

                let status = response.status().as_u16();
                let body = response.text().await?;

                if status >= 400 {
                    return Err(SupabaseError::postgrest(status, body, None));
                }

                serde_json::from_str(&body).map_err(|e| {
                    SupabaseError::Serialization(format!("Failed to parse GeoJSON response: {}", e))
                })
            }
            #[cfg(feature = "direct-sql")]
            QueryBackend::DirectSql { .. } => Err(SupabaseError::query_builder(
                "GeoJSON output is only supported with the REST (PostgREST) backend",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sql::{ParamStore, SqlOperation, SqlParts};

    #[test]
    fn test_geojson_builder_modifiable() {
        let mut builder = GeoJsonSelectBuilder {
            backend: QueryBackend::Rest {
                http: supabase_client_core::HttpClient::new(reqwest::Client::new()),
                base_url: "http://localhost".into(),
                api_key: "key".into(),
                access_token: None,
                schema: "public".to_string(),
            },
            parts: SqlParts::new(SqlOperation::Select, "public", "cities"),
            params: ParamStore::new(),
        };
        builder = builder.limit(10);
        assert_eq!(builder.parts.limit, Some(10));
    }

    #[tokio::test]
    async fn test_geojson_execute_invalid_api_key_is_config_error() {
        let builder = GeoJsonSelectBuilder {
            backend: QueryBackend::Rest {
                http: supabase_client_core::HttpClient::new(reqwest::Client::new()),
                base_url: "http://127.0.0.1:1".into(),
                api_key: "bad\nkey".into(),
                access_token: None,
                schema: "public".to_string(),
            },
            parts: SqlParts::new(SqlOperation::Select, "public", "cities"),
            params: ParamStore::new(),
        };
        match builder.execute().await {
            Err(SupabaseError::Config(msg)) => assert!(msg.contains("apikey"), "{}", msg),
            other => panic!("expected Config error, got {:?}", other),
        }
    }

    #[test]
    fn test_geojson_builder_filterable() {
        let builder = GeoJsonSelectBuilder {
            backend: QueryBackend::Rest {
                http: supabase_client_core::HttpClient::new(reqwest::Client::new()),
                base_url: "http://localhost".into(),
                api_key: "key".into(),
                access_token: None,
                schema: "public".to_string(),
            },
            parts: SqlParts::new(SqlOperation::Select, "public", "cities"),
            params: ParamStore::new(),
        };
        let builder = builder.eq("name", "Auckland");
        assert_eq!(builder.parts.filters.len(), 1);
    }

    #[test]
    fn test_geojson_accept_header() {
        let parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        let params = ParamStore::new();
        let (_, mut headers) =
            crate::postgrest::build_postgrest_select("http://localhost:64321", &parts, &params)
                .unwrap();
        // Simulate what GeoJsonSelectBuilder does
        headers.insert("Accept", HeaderValue::from_static("application/geo+json"));
        assert_eq!(headers.get("Accept").unwrap(), "application/geo+json");
    }

    #[test]
    fn test_geojson_schema_sets_override() {
        let builder = GeoJsonSelectBuilder {
            backend: QueryBackend::Rest {
                http: supabase_client_core::HttpClient::new(reqwest::Client::new()),
                base_url: "http://localhost".into(),
                api_key: "key".into(),
                access_token: None,
                schema: "public".to_string(),
            },
            parts: SqlParts::new(SqlOperation::Select, "public", "cities"),
            params: ParamStore::new(),
        };
        let builder = builder.schema("geo_schema");
        assert_eq!(builder.parts.schema_override.as_deref(), Some("geo_schema"));
    }

    // ---- execute() via wiremock ----

    #[tokio::test]
    async fn test_geojson_execute_success() {
        use wiremock::matchers::{method, path};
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
            .respond_with(ResponseTemplate::new(200).set_body_json(geojson.clone()))
            .mount(&mock_server)
            .await;

        let builder = GeoJsonSelectBuilder {
            backend: QueryBackend::Rest {
                http: supabase_client_core::HttpClient::new(reqwest::Client::new()),
                base_url: mock_server.uri().into(),
                api_key: "test-key".into(),
                access_token: None,
                schema: "public".to_string(),
            },
            parts: SqlParts::new(SqlOperation::Select, "public", "cities"),
            params: ParamStore::new(),
        };

        let result = builder.execute().await;
        assert!(result.is_ok());
        let value = result.unwrap();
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

        let builder = GeoJsonSelectBuilder {
            backend: QueryBackend::Rest {
                http: supabase_client_core::HttpClient::new(reqwest::Client::new()),
                base_url: mock_server.uri().into(),
                api_key: "test-key".into(),
                access_token: None,
                schema: "public".to_string(),
            },
            parts: SqlParts::new(SqlOperation::Select, "public", "nonexistent"),
            params: ParamStore::new(),
        };

        let result = builder.execute().await;
        assert!(result.is_err());
        match result.unwrap_err() {
            SupabaseError::PostgRest { status, .. } => {
                assert_eq!(status, 404);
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

        let builder = GeoJsonSelectBuilder {
            backend: QueryBackend::Rest {
                http: supabase_client_core::HttpClient::new(reqwest::Client::new()),
                base_url: mock_server.uri().into(),
                api_key: "test-key".into(),
                access_token: None,
                schema: "public".to_string(),
            },
            parts: SqlParts::new(SqlOperation::Select, "public", "cities"),
            params: ParamStore::new(),
        };

        let result = builder.execute().await;
        assert!(result.is_err());
        match result.unwrap_err() {
            SupabaseError::Serialization(msg) => {
                assert!(msg.contains("Failed to parse GeoJSON"));
            }
            other => panic!("Expected Serialization error, got {:?}", other),
        }
    }
}
