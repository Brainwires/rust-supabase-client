//! PostgREST OpenAPI specification retrieval (`GET /rest/v1/`).

use reqwest::header::{HeaderMap, HeaderValue};
use serde_json::Value as JsonValue;

use supabase_client_core::{SupabaseError, SupabaseResponse};

use crate::backend::QueryBackend;
use crate::postgrest_execute::{
    apply_auth_headers, header_value, parse_error_response, resolve_rest_access_token, send_rest,
};

/// Builder for fetching the OpenAPI description PostgREST publishes for a
/// schema (`GET /rest/v1/` with `Accept: application/openapi+json`).
///
/// Created via [`SupabaseClientQueryExt::openapi_spec`](crate::SupabaseClientQueryExt::openapi_spec).
///
/// The request carries the same credentials as any other query (the signed-in
/// user's access token when present, or the API key), so the returned document
/// reflects the tables, views, and functions visible to that role.
///
/// # Example
/// ```ignore
/// let spec = client.openapi_spec().execute().await?;
/// let custom_spec = client.openapi_spec().schema("private").execute().await?;
/// ```
pub struct OpenApiBuilder {
    backend: QueryBackend,
    schema_override: Option<String>,
    retry: bool,
}

impl OpenApiBuilder {
    pub(crate) fn new(backend: QueryBackend) -> Self {
        Self {
            backend,
            schema_override: None,
            retry: true,
        }
    }

    /// Select a schema other than the client's default (`Accept-Profile: <schema>`).
    pub fn schema(mut self, schema: &str) -> Self {
        self.schema_override = Some(schema.to_string());
        self
    }

    /// Authenticate this request with a specific bearer token instead of the
    /// client's current session token or API key.
    pub fn access_token(mut self, token: &str) -> Self {
        self.backend.set_access_token(Some(token.into()));
        self
    }

    /// Send this request once, ignoring the client's retry policy.
    pub fn no_retry(mut self) -> Self {
        self.retry = false;
        self
    }

    /// Execute the `GET /rest/v1/` request and return the parsed OpenAPI JSON
    /// document (usually Swagger 2.0, or whatever `db-root-spec` returns).
    #[tracing::instrument(name = "postgrest.openapi_spec", skip_all)]
    pub async fn execute(self) -> Result<JsonValue, SupabaseError> {
        let (http, base_url, api_key, access_token, default_schema) = match &self.backend {
            QueryBackend::Rest {
                http,
                base_url,
                api_key,
                access_token,
                schema,
            } => (http, base_url, api_key, access_token.as_deref(), schema),
            #[cfg(feature = "direct-sql")]
            QueryBackend::DirectSql { .. } => {
                return Err(SupabaseError::query_builder(
                    "openapi_spec() is only supported with the REST (PostgREST) backend",
                ));
            }
        };

        let url = format!("{}/rest/v1/", base_url.trim_end_matches('/'));
        let mut headers = HeaderMap::new();
        let resolved_token = resolve_rest_access_token(http, access_token).await?;
        apply_auth_headers(
            &mut headers,
            http.default_headers(),
            api_key,
            resolved_token.as_deref(),
        )?;
        headers.insert(
            "Accept",
            HeaderValue::from_static("application/openapi+json"),
        );

        if let Some(ref schema) = self.schema_override {
            if schema.trim().is_empty() {
                return Err(SupabaseError::query_builder("schema must not be empty"));
            }
            headers.insert("Accept-Profile", header_value("Accept-Profile", schema)?);
        } else if !default_schema.is_empty() && default_schema != "public" {
            headers.insert(
                "Accept-Profile",
                header_value("Accept-Profile", default_schema)?,
            );
        }

        let request = http.request(reqwest::Method::GET, &url).headers(headers);
        let response = send_rest(http, request, self.retry).await?;
        let status_code = response.status().as_u16();
        if status_code >= 400 {
            let err_bytes = supabase_client_core::http::read_error_body(response).await;
            let err_text = String::from_utf8_lossy(&err_bytes);
            let err_resp: SupabaseResponse<JsonValue> =
                parse_error_response(status_code, &err_text);
            return Err(err_resp.error.unwrap_or_else(|| {
                SupabaseError::postgrest(status_code, format!("HTTP {}", status_code), None)
            }));
        }

        let body_text = response.text().await?;
        serde_json::from_str::<JsonValue>(&body_text).map_err(|e| {
            SupabaseError::Serialization(format!("Failed to parse OpenAPI spec JSON: {}", e))
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use supabase_client_core::{SupabaseClient, SupabaseConfig, SupabaseError};
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use crate::SupabaseClientQueryExt;

    #[tokio::test]
    async fn openapi_spec_default_and_custom_schema() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/rest/v1/"))
            .and(header("accept", "application/openapi+json"))
            .and(header("apikey", "anon-key"))
            .and(header("authorization", "Bearer user-jwt"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "swagger": "2.0",
                "info": { "title": "PostgREST API" },
                "paths": { "/users": {} }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = SupabaseClient::new(SupabaseConfig::new(server.uri(), "anon-key")).unwrap();
        client.set_access_token("user-jwt");
        let spec = client.openapi_spec().execute().await.unwrap();
        assert_eq!(spec["swagger"], "2.0");
        assert!(spec["paths"].get("/users").is_some());

        let reqs = server.received_requests().await.unwrap();
        assert!(reqs[0].headers.get("accept-profile").is_none());

        server.reset().await;
        Mock::given(method("GET"))
            .and(path("/rest/v1/"))
            .and(header("accept", "application/openapi+json"))
            .and(header("accept-profile", "private"))
            .and(header("authorization", "Bearer override-jwt"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "swagger": "2.0",
                "paths": { "/secrets": {} }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let custom = client
            .openapi_spec()
            .schema("private")
            .access_token("override-jwt")
            .no_retry()
            .execute()
            .await
            .unwrap();
        assert!(custom["paths"].get("/secrets").is_some());
    }

    #[tokio::test]
    async fn openapi_spec_propagates_pgrst_errors() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/rest/v1/"))
            .and(header("accept-profile", "unexposed"))
            .respond_with(ResponseTemplate::new(406).set_body_json(json!({
                "code": "PGRST106",
                "message": "The schema must be one of the following: public"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = SupabaseClient::new(SupabaseConfig::new(server.uri(), "anon-key")).unwrap();
        let err = client
            .openapi_spec()
            .schema("unexposed")
            .execute()
            .await
            .unwrap_err();
        match err {
            SupabaseError::PostgRest { status, code, .. } => {
                assert_eq!(status, 406);
                assert_eq!(code.as_deref(), Some("PGRST106"));
            }
            other => panic!("expected Postgrest error, got {other:?}"),
        }

        // Empty schema override is rejected before hitting the network.
        let err = client
            .openapi_spec()
            .schema("  ")
            .execute()
            .await
            .unwrap_err();
        assert!(matches!(err, SupabaseError::QueryBuilder(_)));
    }
}
