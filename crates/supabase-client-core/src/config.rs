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
        let safe_url = redact_url_userinfo(&self.supabase_url);
        s.field("supabase_url", &safe_url)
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

/// Redact any `user:pass@` credentials embedded in a URL before formatting.
fn redact_url_userinfo(raw: &str) -> std::borrow::Cow<'_, str> {
    if let Ok(mut parsed) = url::Url::parse(raw) {
        if !parsed.username().is_empty() || parsed.password().is_some() {
            let _ = parsed.set_username("[redacted]");
            let _ = parsed.set_password(None);
            return std::borrow::Cow::Owned(parsed.to_string());
        }
    }
    std::borrow::Cow::Borrowed(raw)
}

/// Connection pool settings (only available with `direct-sql` feature).
///
/// Start from [`PoolConfig::default()`] (or [`PoolConfig::new()`]) and
/// change settings with the chainable setters; the fields stay readable.
/// The struct is `#[non_exhaustive]`, so it cannot be built with a struct
/// literal outside this crate.
///
/// ```
/// use std::time::Duration;
/// use supabase_client_core::PoolConfig;
///
/// let pool = PoolConfig::new()
///     .max_connections(5)
///     .acquire_timeout(Duration::from_secs(10))
///     .idle_timeout(None);
/// assert_eq!(pool.max_connections, 5);
/// assert_eq!(pool.idle_timeout, None);
/// ```
#[cfg(feature = "direct-sql")]
#[cfg_attr(docsrs, doc(cfg(feature = "direct-sql")))]
#[derive(Debug, Clone)]
#[non_exhaustive]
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
    /// Prepared-statement cache capacity per connection (`None` keeps sqlx's
    /// default; set `Some(0)` for PgBouncer / Supavisor transaction poolers).
    pub statement_cache_capacity: Option<usize>,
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
            statement_cache_capacity: None,
        }
    }
}

#[cfg(feature = "direct-sql")]
impl PoolConfig {
    /// The default pool settings (same as [`Default`]): 10 connections at
    /// most, 1 kept open, a 30 s acquire timeout, a 10 min idle timeout and
    /// a 30 min maximum lifetime.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the maximum number of connections the pool keeps open.
    pub fn max_connections(mut self, n: u32) -> Self {
        self.max_connections = n;
        self
    }

    /// Set the minimum number of connections the pool keeps open.
    pub fn min_connections(mut self, n: u32) -> Self {
        self.min_connections = n;
        self
    }

    /// Set how long to wait to acquire a connection before failing.
    pub fn acquire_timeout(mut self, timeout: Duration) -> Self {
        self.acquire_timeout = timeout;
        self
    }

    /// Set how long a connection may sit idle before being closed; `None`
    /// for no limit.
    pub fn idle_timeout(mut self, timeout: impl Into<Option<Duration>>) -> Self {
        self.idle_timeout = timeout.into();
        self
    }

    /// Set the maximum lifetime of a connection before it is recycled; `None`
    /// for no limit.
    pub fn max_lifetime(mut self, lifetime: impl Into<Option<Duration>>) -> Self {
        self.max_lifetime = lifetime.into();
        self
    }

    /// Set the per-connection prepared-statement cache capacity.
    ///
    /// Pass `Some(0)` when connecting through PgBouncer or Supabase's
    /// Supavisor transaction pooler (port 6543), which does not preserve
    /// prepared statements across transactions.
    pub fn statement_cache_capacity(mut self, capacity: impl Into<Option<usize>>) -> Self {
        self.statement_cache_capacity = capacity.into();
        self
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

    #[test]
    fn test_debug_redacts_url_userinfo() {
        let config = SupabaseConfig::new("https://alice:s3cr3t@example.supabase.co", "key");
        let debug = format!("{:?}", config);
        assert!(!debug.contains("s3cr3t"), "{}", debug);
        assert!(!debug.contains("alice"), "{}", debug);
        assert!(debug.contains("example.supabase.co"), "{}", debug);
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
        let config = config.pool(PoolConfig::default().max_connections(1));
        assert_eq!(config.pool_config().max_connections, 1);
        assert_eq!(config.pool_config().min_connections, 1);
        assert_eq!(config.db_url(), None);
    }

    #[cfg(feature = "direct-sql")]
    #[test]
    fn test_pool_config_setters_cover_every_field() {
        let defaults = PoolConfig::new();
        assert_eq!(defaults.max_connections, 10);
        assert_eq!(defaults.min_connections, 1);
        assert_eq!(defaults.acquire_timeout, Duration::from_secs(30));
        assert_eq!(defaults.idle_timeout, Some(Duration::from_secs(600)));
        assert_eq!(defaults.max_lifetime, Some(Duration::from_secs(1800)));

        let pool = PoolConfig::new()
            .max_connections(4)
            .min_connections(2)
            .acquire_timeout(Duration::from_secs(3))
            .idle_timeout(Duration::from_secs(60))
            .max_lifetime(None);
        assert_eq!(pool.max_connections, 4);
        assert_eq!(pool.min_connections, 2);
        assert_eq!(pool.acquire_timeout, Duration::from_secs(3));
        assert_eq!(pool.idle_timeout, Some(Duration::from_secs(60)));
        assert_eq!(pool.max_lifetime, None);
        // `Into<Option<Duration>>` accepts `None` and `Some(..)` too.
        let pool = pool
            .idle_timeout(None)
            .max_lifetime(Some(Duration::from_secs(9)));
        assert_eq!(pool.idle_timeout, None);
        assert_eq!(pool.max_lifetime, Some(Duration::from_secs(9)));
        // Fields stay public for in-place changes.
        let mut pool = PoolConfig::new();
        pool.max_connections = 7;
        assert_eq!(pool.max_connections, 7);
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
