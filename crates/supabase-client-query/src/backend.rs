use std::sync::Arc;

#[cfg(feature = "direct-sql")]
use sqlx::PgPool;
use supabase_client_core::HttpClient;

/// Backend for query execution.
///
/// By default, queries are executed via the PostgREST REST API.
/// With the `direct-sql` feature, queries can be executed directly via sqlx.
///
/// Build the REST backend with [`QueryBackend::rest`] and the direct-SQL
/// backend with [`QueryBackend::direct_sql`]; the enum and its `Rest` and
/// `DirectSql` variants are `#[non_exhaustive]`, so backends and fields can be
/// added without a breaking change.
#[derive(Clone)]
#[non_exhaustive]
pub enum QueryBackend {
    /// PostgREST REST API backend (default).
    #[non_exhaustive]
    Rest {
        /// The configured transport (connection pool, global headers,
        /// timeout and retry policy) of the `SupabaseClient`.
        http: HttpClient,
        /// Project URL (for example `https://<ref>.supabase.co`); `/rest/v1` is appended per request.
        base_url: Arc<str>,
        /// API key sent as the `apikey` header (and as the bearer token when no access token is set).
        api_key: Arc<str>,
        /// Access token (JWT) of the signed-in user. When set it is sent as
        /// `Authorization: Bearer <token>` instead of the API key, so
        /// PostgREST applies row level security as that user. `apikey` is
        /// the API key. A global `apikey` / `Authorization` header on `http`
        /// is sent instead of the corresponding value (supabase-js parity).
        access_token: Option<Arc<str>>,
        /// Postgres schema targeted through the `Accept-Profile` / `Content-Profile` headers.
        schema: String,
    },
    /// Direct SQL via sqlx (opt-in with `direct-sql` feature).
    #[cfg(feature = "direct-sql")]
    #[cfg_attr(docsrs, doc(cfg(feature = "direct-sql")))]
    #[non_exhaustive]
    DirectSql {
        /// Connection pool the queries run on.
        pool: Arc<PgPool>,
    },
}

impl QueryBackend {
    /// The PostgREST backend: `base_url` is the project URL (the
    /// `/rest/v1` path is appended per request), `api_key` is sent as
    /// `apikey` (and as the bearer token while no access token is set), and
    /// `schema` is the default schema (sent as `Accept-Profile` /
    /// `Content-Profile` when it is not `public`).
    pub fn rest(
        http: HttpClient,
        base_url: impl Into<Arc<str>>,
        api_key: impl Into<Arc<str>>,
        schema: impl Into<String>,
    ) -> Self {
        Self::Rest {
            http,
            base_url: base_url.into(),
            api_key: api_key.into(),
            access_token: None,
            schema: schema.into(),
        }
    }

    /// The direct-SQL backend: queries run as SQL on `pool` (a `PgPool` or
    /// an `Arc<PgPool>`, for example [`SupabaseClient::pool_arc`]) instead of
    /// going through PostgREST. The pool connects with its own database
    /// credentials, so PostgREST row level security does not apply.
    ///
    /// [`SupabaseClient::pool_arc`]: supabase_client_core::SupabaseClient::pool_arc
    #[cfg(feature = "direct-sql")]
    #[cfg_attr(docsrs, doc(cfg(feature = "direct-sql")))]
    pub fn direct_sql(pool: impl Into<Arc<PgPool>>) -> Self {
        Self::DirectSql { pool: pool.into() }
    }

    /// Return this backend with the user access token set, so requests send
    /// `Authorization: Bearer <access_token>` (with `apikey: <api key>`).
    ///
    /// Has no effect on the direct-SQL backend, which connects with its own
    /// database credentials and does not evaluate PostgREST RLS claims.
    pub fn with_access_token(mut self, access_token: impl Into<Arc<str>>) -> Self {
        self.set_access_token(Some(access_token.into()));
        self
    }

    /// Set or clear (with `None`) the user access token. See
    /// [`with_access_token`](Self::with_access_token).
    pub fn set_access_token(&mut self, token: Option<Arc<str>>) {
        match self {
            Self::Rest { access_token, .. } => *access_token = token,
            #[cfg(feature = "direct-sql")]
            Self::DirectSql { .. } => {}
        }
    }

    /// The user access token, if one is set.
    pub fn access_token(&self) -> Option<&str> {
        match self {
            Self::Rest { access_token, .. } => access_token.as_deref(),
            #[cfg(feature = "direct-sql")]
            Self::DirectSql { .. } => None,
        }
    }
}

impl std::fmt::Debug for QueryBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rest {
                base_url, schema, ..
            } => f
                .debug_struct("Rest")
                .field("base_url", base_url)
                .field("schema", schema)
                .finish_non_exhaustive(),
            #[cfg(feature = "direct-sql")]
            Self::DirectSql { .. } => f.debug_struct("DirectSql").finish(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_query_backend_rest_construction() {
        let backend = QueryBackend::Rest {
            http: supabase_client_core::HttpClient::new(reqwest::Client::new()),
            base_url: Arc::from("http://localhost:54321"),
            api_key: Arc::from("test-api-key"),
            access_token: None,
            schema: "public".to_string(),
        };
        match &backend {
            QueryBackend::Rest {
                base_url,
                api_key,
                schema,
                ..
            } => {
                assert_eq!(base_url.as_ref(), "http://localhost:54321");
                assert_eq!(api_key.as_ref(), "test-api-key");
                assert_eq!(schema, "public");
            }
            #[cfg(feature = "direct-sql")]
            _ => panic!("expected Rest variant"),
        }
    }

    #[test]
    fn test_query_backend_debug_rest() {
        let backend = QueryBackend::Rest {
            http: supabase_client_core::HttpClient::new(reqwest::Client::new()),
            base_url: Arc::from("http://localhost:54321"),
            api_key: Arc::from("secret-key"),
            access_token: None,
            schema: "public".to_string(),
        };
        let debug_str = format!("{:?}", backend);
        // Debug should include base_url and schema but not expose api_key
        assert!(debug_str.contains("Rest"));
        assert!(debug_str.contains("http://localhost:54321"));
        assert!(debug_str.contains("public"));
        // api_key is not included in the debug output (only base_url and schema are)
        assert!(!debug_str.contains("secret-key"));
    }

    #[cfg(feature = "direct-sql")]
    #[tokio::test]
    async fn test_query_backend_direct_sql_construction() {
        // A lazy pool never connects (but needs a runtime), so no database is
        // needed here.
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://unused@127.0.0.1:1/none")
            .unwrap();
        let backend = QueryBackend::direct_sql(pool);
        assert!(matches!(backend, QueryBackend::DirectSql { .. }));
        assert_eq!(format!("{:?}", backend), "DirectSql");
        // Access tokens are a REST concept: ignored by the SQL backend.
        let backend = backend.with_access_token("jwt");
        assert_eq!(backend.access_token(), None);
        // An `Arc<PgPool>` is accepted as is.
        let shared = match &backend {
            QueryBackend::DirectSql { pool } => Arc::clone(pool),
            _ => unreachable!(),
        };
        let again = QueryBackend::direct_sql(shared);
        assert!(matches!(again, QueryBackend::DirectSql { .. }));
    }

    #[test]
    fn test_query_backend_clone() {
        let backend = QueryBackend::Rest {
            http: supabase_client_core::HttpClient::new(reqwest::Client::new()),
            base_url: Arc::from("http://localhost"),
            api_key: Arc::from("key"),
            access_token: None,
            schema: "public".to_string(),
        };
        let cloned = backend.clone();
        match (&backend, &cloned) {
            (
                QueryBackend::Rest {
                    base_url: a,
                    schema: sa,
                    ..
                },
                QueryBackend::Rest {
                    base_url: b,
                    schema: sb,
                    ..
                },
            ) => {
                assert_eq!(a, b);
                assert_eq!(sa, sb);
            }
            #[cfg(feature = "direct-sql")]
            _ => panic!("expected Rest variants"),
        }
    }
}
