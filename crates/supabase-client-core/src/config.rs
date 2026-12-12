use std::fmt;
#[cfg(feature = "direct-sql")]
use std::time::Duration;

/// Connection settings of a Supabase project: URL, API key and default
/// schema, plus (with the `direct-sql` feature) a PostgreSQL URL and pool
/// settings.
///
/// Build one with [`SupabaseConfig::new`] and the setters; read it back with
/// the accessors. HTTP options (timeouts, headers, retries) live on
/// [`ClientBuilder`](crate::ClientBuilder), not here.
///
/// The `Debug` output redacts the API key and the database URL (which may
/// contain a password) so the config can be logged safely.
#[derive(Clone)]
#[non_exhaustive]
pub struct SupabaseConfig {
    supabase_url: String,
    supabase_key: String,
    schema: String,
    #[cfg(feature = "direct-sql")]
    database_url: Option<String>,
    #[cfg(feature = "direct-sql")]
    pool: PoolConfig,
}

impl fmt::Debug for SupabaseConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("SupabaseConfig");
        s.field("supabase_url", &self.supabase_url)
            .field("supabase_key", &"[redacted]");
        s.field("schema", &self.schema);
        #[cfg(feature = "direct-sql")]
        s.field(
            "database_url",
            &self.database_url.as_ref().map(|_| "[redacted]"),
        );
        #[cfg(feature = "direct-sql")]
        s.field("pool", &self.pool);
        s.finish()
    }
}

/// Connection pool settings (only available with `direct-sql` feature).
///
/// A plain options struct: build it with `..PoolConfig::default()`.
#[cfg(feature = "direct-sql")]
#[cfg_attr(docsrs, doc(cfg(feature = "direct-sql")))]
#[derive(Debug, Clone)]
pub struct PoolConfig {
    /// Maximum number of connections the pool keeps open.
    pub max_connections: u32,
    /// Minimum number of connections the pool keeps open.
    pub min_connections: u32,
    /// How long to wait to acquire a connection before failing.
    pub acquire_timeout: Duration,
    /// How long a connection may sit idle before being closed (`None` for no limit).
    pub idle_timeout: Option<Duration>,
    /// Maximum lifetime of a connection before it is recycled (`None` for no limit).
    pub max_lifetime: Option<Duration>,
}

#[cfg(feature = "direct-sql")]
impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            max_connections: 10,
            min_connections: 1,
            acquire_timeout: Duration::from_secs(30),
            idle_timeout: Some(Duration::from_secs(600)),
            max_lifetime: Some(Duration::from_secs(1800)),
        }
    }
}

impl SupabaseConfig {
    /// A config for the project at `supabase_url` with the `anon` /
    /// `publishable` (or `service_role` / secret) key `supabase_key`. The
    /// default schema is `public`.
    pub fn new(supabase_url: impl Into<String>, supabase_key: impl Into<String>) -> Self {
        Self {
            supabase_url: supabase_url.into(),
            supabase_key: supabase_key.into(),
            schema: "public".to_string(),
            #[cfg(feature = "direct-sql")]
            database_url: None,
            #[cfg(feature = "direct-sql")]
            pool: PoolConfig::default(),
        }
    }

    // ── Setters ────────────────────────────────────────────────────────────

    /// Set the default schema (`public` unless changed).
    pub fn schema(mut self, schema: impl Into<String>) -> Self {
        self.schema = schema.into();
        self
    }

    /// Set the PostgreSQL connection string for direct SQL access.
    #[cfg(feature = "direct-sql")]
    #[cfg_attr(docsrs, doc(cfg(feature = "direct-sql")))]
    pub fn database_url(mut self, url: impl Into<String>) -> Self {
        self.database_url = Some(url.into());
        self
    }

    /// Replace the whole pool configuration.
    #[cfg(feature = "direct-sql")]
    #[cfg_attr(docsrs, doc(cfg(feature = "direct-sql")))]
    pub fn pool(mut self, pool: PoolConfig) -> Self {
        self.pool = pool;
        self
    }

    /// Set maximum number of pool connections.
    #[cfg(feature = "direct-sql")]
    #[cfg_attr(docsrs, doc(cfg(feature = "direct-sql")))]
    pub fn max_connections(mut self, n: u32) -> Self {
        self.pool.max_connections = n;
        self
    }

    /// Set minimum number of pool connections.
    #[cfg(feature = "direct-sql")]
    #[cfg_attr(docsrs, doc(cfg(feature = "direct-sql")))]
    pub fn min_connections(mut self, n: u32) -> Self {
        self.pool.min_connections = n;
        self
    }

    /// Set pool acquire timeout.
    #[cfg(feature = "direct-sql")]
    #[cfg_attr(docsrs, doc(cfg(feature = "direct-sql")))]
    pub fn acquire_timeout(mut self, timeout: Duration) -> Self {
        self.pool.acquire_timeout = timeout;
        self
    }

    // ── Accessors ──────────────────────────────────────────────────────────

    /// The Supabase project URL.
    pub fn url(&self) -> &str {
        &self.supabase_url
    }

    /// The API key sent as `apikey` (and as the bearer token when no user is
    /// signed in).
    pub fn api_key(&self) -> &str {
        &self.supabase_key
    }

    /// The default schema.
    pub fn default_schema(&self) -> &str {
        &self.schema
    }

    /// The PostgreSQL connection string, if one was set.
    #[cfg(feature = "direct-sql")]
    #[cfg_attr(docsrs, doc(cfg(feature = "direct-sql")))]
    pub fn db_url(&self) -> Option<&str> {
        self.database_url.as_deref()
    }

    /// The pool configuration.
    #[cfg(feature = "direct-sql")]
    #[cfg_attr(docsrs, doc(cfg(feature = "direct-sql")))]
    pub fn pool_config(&self) -> &PoolConfig {
        &self.pool
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_new_sets_url_and_key() {
        let config = SupabaseConfig::new("http://localhost:54321", "my-anon-key");
        assert_eq!(config.url(), "http://localhost:54321");
        assert_eq!(config.api_key(), "my-anon-key");
    }

    #[test]
    fn test_new_defaults_schema_to_public() {
        let config = SupabaseConfig::new("http://localhost:54321", "key");
        assert_eq!(config.default_schema(), "public");
    }

    #[test]
    fn test_schema_builder_changes_schema() {
        let config = SupabaseConfig::new("http://localhost:54321", "key").schema("private");
        assert_eq!(config.default_schema(), "private");
    }

    #[test]
    fn test_new_with_string_owned() {
        let url = String::from("http://example.com");
        let key = String::from("secret");
        let config = SupabaseConfig::new(url, key);
        assert_eq!(config.url(), "http://example.com");
        assert_eq!(config.api_key(), "secret");
    }

    #[test]
    fn test_debug_redacts_supabase_key() {
        let config = SupabaseConfig::new("http://localhost:54321", "super-secret-key");
        let debug = format!("{:?}", config);
        assert!(debug.contains("supabase_key"), "{}", debug);
        assert!(debug.contains("[redacted]"), "{}", debug);
        assert!(!debug.contains("super-secret-key"), "{}", debug);
        assert!(debug.contains("http://localhost:54321"), "{}", debug);
        assert!(debug.contains("public"), "{}", debug);
    }

    #[cfg(feature = "direct-sql")]
    #[test]
    fn test_debug_redacts_database_url() {
        let config = SupabaseConfig::new("http://localhost:54321", "key")
            .database_url("postgres://user:hunter2@localhost:5432/db");
        let debug = format!("{:?}", config);
        assert!(debug.contains("database_url"), "{}", debug);
        assert!(!debug.contains("hunter2"), "{}", debug);
        assert_eq!(
            config.db_url(),
            Some("postgres://user:hunter2@localhost:5432/db")
        );
    }

    #[cfg(feature = "direct-sql")]
    #[test]
    fn test_pool_setters() {
        let config = SupabaseConfig::new("http://localhost:54321", "key")
            .max_connections(3)
            .min_connections(2)
            .acquire_timeout(Duration::from_secs(5));
        assert_eq!(config.pool_config().max_connections, 3);
        assert_eq!(config.pool_config().min_connections, 2);
        assert_eq!(config.pool_config().acquire_timeout, Duration::from_secs(5));
        let config = config.pool(PoolConfig {
            max_connections: 1,
            ..PoolConfig::default()
        });
        assert_eq!(config.pool_config().max_connections, 1);
        assert_eq!(config.pool_config().min_connections, 1);
        assert_eq!(config.db_url(), None);
    }

    #[test]
    fn test_config_clone() {
        let config = SupabaseConfig::new("http://localhost:54321", "key").schema("custom");
        let cloned = config.clone();
        assert_eq!(cloned.url(), config.url());
        assert_eq!(cloned.api_key(), config.api_key());
        assert_eq!(cloned.default_schema(), config.default_schema());
    }
}
