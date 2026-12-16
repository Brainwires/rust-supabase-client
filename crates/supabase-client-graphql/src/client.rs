use std::fmt;
use std::time::Duration;

use reqwest::header::{HeaderMap, HeaderValue};
use serde::de::DeserializeOwned;
use serde_json::Value;
use supabase_client_core::http::{bearer_header, read_error_body, sensitive_header, HttpClient};
use supabase_client_core::{AccessToken, AccessTokenProvider};
use tracing::debug;
use url::Url;

use crate::error::GraphqlError;
use crate::mutation::{MutationBuilder, MutationKind as BuilderMutationKind};
use crate::query::QueryBuilder;
use crate::types::GraphqlResponse;

/// HTTP client for the Supabase GraphQL endpoint (`/graphql/v1`).
///
/// Provides both raw query execution and fluent builder methods for
/// collection queries and mutations.
///
/// # Example
/// ```ignore
/// use supabase_client_graphql::GraphqlClient;
///
/// let client = GraphqlClient::new("https://your-project.supabase.co", "your-anon-key")?;
///
/// // Raw query
/// let response = client.execute("query { blogCollection { edges { node { id } } } }", None, None).await?;
///
/// // Builder API
/// let connection = client.collection("blogCollection")
///     .select(&["id", "title"])
///     .first(10)
///     .execute::<BlogRow>().await?;
/// ```
///
/// `Debug` output never includes the API key or tokens.
#[derive(Clone)]
pub struct GraphqlClient {
    http: HttpClient,
    base_url: Url,
    api_key: String,
    /// Overridden auth token (if set via `set_auth`).
    auth_override: AccessToken,
    /// Shared session slot (from `SupabaseClient::access_token_handle`).
    session_token: Option<AccessToken>,
    /// Total per-request timeout (native targets only).
    timeout: Option<Duration>,
}

impl fmt::Debug for GraphqlClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GraphqlClient")
            .field("base_url", &self.base_url.as_str())
            .field("api_key", &"[redacted]")
            .field("auth_override", &self.auth_override)
            .field("session_token", &self.session_token)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl GraphqlClient {
    /// Create a new GraphQL client.
    ///
    /// `supabase_url` is the project URL (e.g., `https://your-project.supabase.co`).
    /// `api_key` is the Supabase anon or service_role key.
    pub fn new(supabase_url: &str, api_key: &str) -> Result<Self, GraphqlError> {
        Self::build(supabase_url, api_key, None)
    }

    /// Create a GraphQL client that sends its requests through `http`, the
    /// configured transport of a `SupabaseClient` (connection pool, global
    /// headers, timeout). `SupabaseClient::graphql()` uses this.
    pub fn with_http_client(
        supabase_url: &str,
        api_key: &str,
        http: HttpClient,
    ) -> Result<Self, GraphqlError> {
        Self::build(supabase_url, api_key, Some(http))
    }

    fn build(
        supabase_url: &str,
        api_key: &str,
        http: Option<HttpClient>,
    ) -> Result<Self, GraphqlError> {
        let parsed_input = Url::parse(supabase_url)?;
        if !matches!(parsed_input.scheme(), "http" | "https") || parsed_input.cannot_be_a_base() {
            return Err(GraphqlError::InvalidConfig(format!(
                "supabase_url must use http or https with a host: {}",
                supabase_url
            )));
        }
        if parsed_input.query().is_some() || parsed_input.fragment().is_some() {
            return Err(GraphqlError::InvalidConfig(
                "supabase_url must not contain a query string or fragment".to_string(),
            ));
        }
        let base = supabase_url.trim_end_matches('/');
        let base_url = Url::parse(&format!("{}/graphql/v1", base))?;

        let mut default_headers = HeaderMap::new();
        default_headers.insert(
            "apikey",
            sensitive_header(api_key).map_err(|e| {
                GraphqlError::InvalidConfig(format!("Invalid API key header: {}", e))
            })?,
        );
        default_headers.insert(
            reqwest::header::AUTHORIZATION,
            bearer_header(api_key)
                .map_err(|e| GraphqlError::InvalidConfig(format!("Invalid auth header: {}", e)))?,
        );
        default_headers.insert(
            reqwest::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );

        // Standalone: the crate family's defaults (same-origin redirects only,
        // so the `apikey` header is never sent to another origin, and a
        // connect timeout on native targets). Shared: the SupabaseClient's
        // transport with these headers layered over its global ones.
        let http = match http {
            Some(shared) => shared.with_default_headers(default_headers),
            None => HttpClient::standalone(default_headers).map_err(GraphqlError::Http)?,
        };

        Ok(Self {
            http,
            base_url,
            api_key: api_key.to_string(),
            auth_override: AccessToken::new(),
            session_token: None,
            timeout: None,
        })
    }

    /// Set a total timeout for each request, overriding the `SupabaseClient`'s
    /// (`ClientBuilder::timeout`). Without either there is no total timeout,
    /// only a 10 s connect timeout on native targets. Builders created from
    /// this client inherit it.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Follow a shared session token (see `SupabaseClient::access_token_handle`).
    ///
    /// While the slot holds a user JWT, requests use it as the bearer token
    /// (unless [`set_auth`](Self::set_auth) overrides it). `client.graphql()`
    /// does this, so the signed-in user's JWT is used automatically.
    pub fn with_session_token(mut self, token: AccessToken) -> Self {
        self.session_token = Some(token);
        self
    }

    /// Set a third-party async JWT callback (e.g. Clerk, Auth0, Firebase).
    pub fn with_access_token_provider(mut self, provider: AccessTokenProvider) -> Self {
        self.http = self.http.with_access_token_provider(Some(provider));
        self
    }

    /// Get the GraphQL endpoint URL.
    pub fn base_url(&self) -> &Url {
        &self.base_url
    }

    /// Get the API key used by this client.
    pub fn api_key(&self) -> &str {
        &self.api_key
    }

    /// Update the default auth token for GraphQL requests.
    ///
    /// Subsequent requests will use `Bearer <token>` instead of the API key
    /// (and instead of the session token, if one is followed). Clones of
    /// this client share the setting.
    pub fn set_auth(&self, token: &str) {
        self.auth_override.set(token);
    }

    /// Remove a token set with [`set_auth`](Self::set_auth).
    pub fn clear_auth(&self) {
        self.auth_override.clear();
    }

    /// The token requests currently send as `Authorization: Bearer`, if it
    /// is not the API key.
    async fn resolve_bearer_override(&self) -> Result<Option<String>, GraphqlError> {
        if let Some(tok) = self.auth_override.get() {
            return Ok(Some(tok));
        }
        if let Some(provider) = self.http.access_token_provider() {
            return provider.get_token().await.map_err(|e| {
                GraphqlError::InvalidConfig(format!(
                    "Failed to resolve third-party access token: {}",
                    e
                ))
            });
        }
        Ok(self.session_token.as_ref().and_then(|t| t.get()))
    }

    /// Execute a raw GraphQL query/mutation and deserialize `data` into `T`.
    ///
    /// # Arguments
    /// * `query` - The GraphQL query or mutation string.
    /// * `variables` - Optional variables as a JSON value.
    /// * `operation_name` - Optional operation name.
    ///
    /// # Returns
    /// The parsed `GraphqlResponse<T>` where `T` is the shape of the `data`
    /// field. If the response has any entries in `errors` (even next to
    /// partial `data`), this returns [`GraphqlError::GraphqlErrors`] before
    /// trying to deserialize `data`, so a schema mismatch caused by the error
    /// never hides it. Use [`execute_raw`](Self::execute_raw) to get partial
    /// data together with its errors.
    pub async fn execute<T: DeserializeOwned>(
        &self,
        query: &str,
        variables: Option<Value>,
        operation_name: Option<&str>,
    ) -> Result<GraphqlResponse<T>, GraphqlError> {
        let response = self.send(query, variables, operation_name).await?;
        if !response.errors.is_empty() {
            return Err(GraphqlError::GraphqlErrors(response.errors));
        }
        let data = match response.data {
            Some(value) => Some(serde_json::from_value(value)?),
            None => None,
        };
        Ok(GraphqlResponse {
            data,
            errors: Vec::new(),
        })
    }

    /// Execute a raw GraphQL query and return the full `data` JSON value.
    ///
    /// Unlike [`execute`](Self::execute), a response with both `data` and
    /// `errors` (a partial result) is returned as `Ok`, with both fields
    /// filled in. A response with `errors` and no `data` is still
    /// [`GraphqlError::GraphqlErrors`].
    pub async fn execute_raw(
        &self,
        query: &str,
        variables: Option<Value>,
        operation_name: Option<&str>,
    ) -> Result<GraphqlResponse<Value>, GraphqlError> {
        let response = self.send(query, variables, operation_name).await?;
        if !response.errors.is_empty() && response.data.is_none() {
            return Err(GraphqlError::GraphqlErrors(response.errors));
        }
        Ok(response)
    }

    /// Send a request and parse the envelope without interpreting `errors`.
    #[tracing::instrument(name = "graphql.execute", skip_all, fields(operation = operation_name.unwrap_or(""), status = tracing::field::Empty))]
    async fn send(
        &self,
        query: &str,
        variables: Option<Value>,
        operation_name: Option<&str>,
    ) -> Result<GraphqlResponse<Value>, GraphqlError> {
        let mut body = serde_json::json!({ "query": query });

        if let Some(vars) = variables {
            body["variables"] = vars;
        }
        if let Some(op) = operation_name {
            body["operationName"] = Value::String(op.to_string());
        }

        // The document and variables can hold user data; log only their shape.
        debug!(
            operation = operation_name.unwrap_or(""),
            query_len = query.len(),
            "Executing GraphQL query"
        );

        let mut request = self.http.post(self.base_url.as_str()).json(&body);

        // The user JWT (set_auth, third-party provider, or the shared session)
        // replaces the default `Bearer <api key>`; `apikey` stays the API key.
        if let Some(token) = self.resolve_bearer_override().await? {
            request = request.header(
                reqwest::header::AUTHORIZATION,
                bearer_header(&token).map_err(|e| {
                    GraphqlError::InvalidConfig(format!("Invalid auth override header: {}", e))
                })?,
            );
        }
        if let Some(t) = self.timeout {
            request = request.timeout(t);
        }

        let response = request.send().await?;
        let status = response.status().as_u16();
        tracing::Span::current().record("status", status);

        if status >= 400 {
            let body = read_error_body(response).await;
            debug!(status, body_len = body.len(), "GraphQL HTTP error");
            return Err(GraphqlError::HttpError {
                status,
                message: String::from_utf8_lossy(&body).into_owned(),
            });
        }

        let bytes = response.bytes().await?;
        Ok(serde_json::from_slice::<GraphqlResponse<Value>>(&bytes)?)
    }

    /// Start building a collection query.
    ///
    /// # Example
    /// ```ignore
    /// let connection = client.collection("blogCollection")
    ///     .select(&["id", "title"])
    ///     .first(10)
    ///     .execute::<BlogRow>().await?;
    /// ```
    pub fn collection(&self, name: &str) -> QueryBuilder {
        QueryBuilder::new(self.clone(), name.to_string())
    }

    /// Start building an insert mutation.
    ///
    /// # Example
    /// ```ignore
    /// let result = client.insert_into("blogCollection")
    ///     .objects(vec![json!({"title": "New Post"})])
    ///     .returning(&["id", "title"])
    ///     .execute::<BlogRow>().await?;
    /// ```
    pub fn insert_into(&self, collection: &str) -> MutationBuilder {
        MutationBuilder::new(
            self.clone(),
            collection.to_string(),
            BuilderMutationKind::Insert,
        )
    }

    /// Start building an update mutation.
    ///
    /// # Example
    /// ```ignore
    /// let result = client.update("blogCollection")
    ///     .set(json!({"title": "Updated"}))
    ///     .filter(GqlFilter::eq("id", 1))
    ///     .at_most(1)
    ///     .returning(&["id", "title"])
    ///     .execute::<BlogRow>().await?;
    /// ```
    pub fn update(&self, collection: &str) -> MutationBuilder {
        MutationBuilder::new(
            self.clone(),
            collection.to_string(),
            BuilderMutationKind::Update,
        )
    }

    /// Start building a delete mutation.
    ///
    /// # Example
    /// ```ignore
    /// let result = client.delete_from("blogCollection")
    ///     .filter(GqlFilter::eq("id", 1))
    ///     .at_most(1)
    ///     .returning(&["id"])
    ///     .execute::<BlogRow>().await?;
    /// ```
    pub fn delete_from(&self, collection: &str) -> MutationBuilder {
        MutationBuilder::new(
            self.clone(),
            collection.to_string(),
            BuilderMutationKind::Delete,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_new_ok() {
        let client = GraphqlClient::new("https://example.supabase.co", "test-key");
        assert!(client.is_ok());
    }

    #[test]
    fn client_base_url() {
        let client = GraphqlClient::new("https://example.supabase.co", "test-key").unwrap();
        assert_eq!(client.base_url().path(), "/graphql/v1");
    }

    #[test]
    fn client_base_url_trailing_slash() {
        let client = GraphqlClient::new("https://example.supabase.co/", "test-key").unwrap();
        assert_eq!(client.base_url().path(), "/graphql/v1");
    }

    #[test]
    fn client_rejects_cannot_be_a_base_url() {
        for url in ["mailto:someone@example.com", "data:text/plain,hi"] {
            assert!(
                matches!(
                    GraphqlClient::new(url, "k"),
                    Err(GraphqlError::InvalidConfig(_))
                ),
                "{url}"
            );
        }
    }

    #[test]
    fn with_timeout_is_stored_and_shown_in_debug() {
        let client = GraphqlClient::new("https://example.supabase.co", "k")
            .unwrap()
            .with_timeout(Duration::from_secs(3));
        assert_eq!(client.timeout, Some(Duration::from_secs(3)));
        assert!(format!("{client:?}").contains("3s"));
    }

    #[test]
    fn client_api_key() {
        let client = GraphqlClient::new("https://example.supabase.co", "my-key").unwrap();
        assert_eq!(client.api_key(), "my-key");
    }

    #[tokio::test]
    async fn set_auth_updates_override() {
        let client = GraphqlClient::new("https://example.supabase.co", "test-key").unwrap();
        assert!(client.auth_override.get().is_none());
        client.set_auth("new-token");
        assert_eq!(client.auth_override.get().as_deref(), Some("new-token"));
        client.clear_auth();
        assert!(client.resolve_bearer_override().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn session_token_is_followed_and_set_auth_wins() {
        let slot = AccessToken::new();
        let client = GraphqlClient::new("https://example.supabase.co", "test-key")
            .unwrap()
            .with_session_token(slot.clone());
        assert!(client.resolve_bearer_override().await.unwrap().is_none());
        slot.set("session-jwt");
        assert_eq!(
            client.resolve_bearer_override().await.unwrap().as_deref(),
            Some("session-jwt")
        );
        client.set_auth("explicit");
        assert_eq!(
            client.resolve_bearer_override().await.unwrap().as_deref(),
            Some("explicit")
        );
        client.clear_auth();
        slot.clear();
        assert!(client.resolve_bearer_override().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn third_party_access_token_provider_is_resolved_and_errors_propagate() {
        let client = GraphqlClient::new("https://example.supabase.co", "test-key")
            .unwrap()
            .with_access_token_provider(AccessTokenProvider::new(|| async {
                Ok(Some("external-jwt".to_string()))
            }));
        assert_eq!(
            client.resolve_bearer_override().await.unwrap().as_deref(),
            Some("external-jwt")
        );

        let failing = GraphqlClient::new("https://example.supabase.co", "test-key")
            .unwrap()
            .with_access_token_provider(AccessTokenProvider::new(|| async {
                Err(supabase_client_core::SupabaseError::Config(
                    "provider failed".into(),
                ))
            }));
        assert!(failing.resolve_bearer_override().await.is_err());
    }

    #[test]
    fn debug_redacts_keys_and_tokens() {
        let client = GraphqlClient::new("https://example.supabase.co", "secret-key").unwrap();
        client.set_auth("secret-jwt");
        let out = format!("{:?}", client);
        assert!(!out.contains("secret-key"), "{out}");
        assert!(!out.contains("secret-jwt"), "{out}");
    }

    #[test]
    fn set_auth_clone_shares_state() {
        let client = GraphqlClient::new("https://example.supabase.co", "test-key").unwrap();
        let clone = client.clone();
        client.set_auth("shared-token");
        assert_eq!(clone.auth_override.get().as_deref(), Some("shared-token"));
    }
}
