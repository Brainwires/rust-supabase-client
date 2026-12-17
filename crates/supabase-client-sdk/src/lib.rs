//! # supabase-client-sdk
//!
//! A Rust client for [Supabase](https://supabase.com/) with a fluent, Supabase JS-like API.
//! Uses the **PostgREST REST API by default** — no database connection needed. Opt into
//! direct PostgreSQL access via [sqlx](https://github.com/launchbadge/sqlx) with the
//! `direct-sql` feature flag.
//!
//! This is the main facade crate: it re-exports the sub-crates as modules behind
//! feature flags and adds the unified [`Error`] type.
//!
//! ## Quick Start
//!
//! ```rust,no_run
//! use std::time::Duration;
//! use supabase_client_sdk::prelude::*;
//!
//! #[tokio::main]
//! async fn main() -> Result<(), supabase_client_sdk::Error> {
//!     let client = SupabaseClient::builder("https://your-project.supabase.co", "your-anon-key")
//!         .timeout(Duration::from_secs(30))
//!         .retry(RetryConfig::new().max_retries(2))
//!         .build()?;
//!
//!     # #[cfg(feature = "query")]
//!     {
//!         let response = client.from("cities").select("*").execute().await;
//!         for row in response.into_result()? {
//!             println!("{}", row.get_as::<String>("name").unwrap());
//!         }
//!     }
//!     Ok(())
//! }
//! ```
//!
//! `SupabaseClient::new(SupabaseConfig::new(url, key))` is the same with the
//! default options. [`Error`] unifies the error types of every service, so
//! `?` works on `client.auth()?`, `client.storage()?` and their calls alike;
//! `error.status()` and `error.code()` give the HTTP status and the server's
//! error code when there is one.
//!
//! ## Module layout
//!
//! The core types ([`SupabaseClient`], [`SupabaseConfig`], [`SupabaseError`],
//! [`SupabaseResponse`], [`Row`]) are re-exported at the crate root. Each
//! service crate is re-exported as a module: [`query`], [`auth`],
//! [`storage`], [`functions`], [`graphql`], [`realtime`] (behind the feature
//! of the same name). [`prelude`] imports the commonly used items of all of
//! them.
//!
//! ## Feature Flags
//!
//! | Feature | Default | Description |
//! |---------|---------|-------------|
//! | `query` | Yes | Query builder (select, insert, update, delete, upsert, rpc) |
//! | `derive` | Yes | `#[derive(Table)]` proc macro |
//! | `auth` | No | GoTrue authentication client |
//! | `file-store` | No | `FileStore` JSON-file `SessionStore` (native only; enables `auth`) |
//! | `realtime` | No | WebSocket realtime subscriptions |
//! | `storage` | No | Object storage client |
//! | `functions` | No | Edge Functions client |
//! | `graphql` | No | GraphQL client (pg_graphql) |
//! | `direct-sql` | No | Direct PostgreSQL via sqlx (bypasses PostgREST; not on wasm32) |
//! | `full` | No | `query`, `derive`, `auth`, `realtime`, `storage`, `functions`, `graphql` |
//! | `rustls` | Yes | TLS via rustls (aws-lc-rs, OS trust store); no OpenSSL |
//! | `native-tls` | No | TLS via OpenSSL / SChannel / Secure Transport |
//!
//! To build without rustls, use `default-features = false` and list the
//! features you need plus `native-tls`.
//!
//! ## Acting as the signed-in user
//!
//! `client.auth()` returns the one auth client of that `SupabaseClient`
//! (every call hands back the same shared instance), and it shares the
//! `SupabaseClient`'s access-token slot. After a sign-in, query, storage,
//! functions, GraphQL and realtime clients created from the same
//! `SupabaseClient` send the user's JWT as `Authorization: Bearer ...` (with
//! the API key as `apikey`), so row-level security and storage policies
//! apply to that user. Sign-out clears the slot. You can also set it
//! yourself with [`SupabaseClient::set_access_token`]. Pass a session store
//! or the PKCE flow with `client.auth_with_options(...)`.

#![cfg_attr(docsrs, feature(doc_cfg))]
#![warn(missing_docs)]

#[cfg(all(feature = "direct-sql", target_arch = "wasm32"))]
compile_error!(
    "the `direct-sql` feature of supabase-client-sdk is not supported on wasm32: \
     it opens PostgreSQL connections with sqlx, which needs a native TCP stack. \
     Disable `direct-sql` for wasm32 builds and use the REST query builder."
);

// Core: the client, config, errors and response types are the crate's own
// surface, so they live at the root.
pub use supabase_client_core::row;
#[cfg(feature = "direct-sql")]
#[cfg_attr(docsrs, doc(cfg(feature = "direct-sql")))]
pub use supabase_client_core::PoolConfig;
pub use supabase_client_core::{http, platform, retry, trace, RetryConfig};
pub use supabase_client_core::{
    with_trace_context, AccessToken, AccessTokenProvider, BoxError, ClientBuilder, Extension,
    Extensions, HttpClient, Row, StatusCode, SupabaseClient, SupabaseConfig, SupabaseError,
    SupabaseResponse, SupabaseResult, TraceContext, TracePropagationConfig,
};

/// The core crate (client, config, errors, HTTP transport).
pub use supabase_client_core as core;

/// The PostgREST query builder (`client.from(..)`, `client.rpc(..)`).
#[cfg(feature = "query")]
#[cfg_attr(docsrs, doc(cfg(feature = "query")))]
pub use supabase_client_query as query;

/// The `time` crate used by the timestamp fields of the auth `User`,
/// `Identity` and `Factor`, re-exported so callers need not match its version.
#[cfg(all(feature = "auth", not(feature = "query")))]
#[cfg_attr(docsrs, doc(cfg(any(feature = "query", feature = "auth"))))]
pub use supabase_client_auth::time;
/// The `time` crate used by the date/time types in this SDK's API
/// ([`query::SqlParam`]'s date/time variants, the timestamp fields of the
/// auth `User`, `Identity` and `Factor`), re-exported so callers need not
/// match its version.
#[cfg(feature = "query")]
#[cfg_attr(docsrs, doc(cfg(any(feature = "query", feature = "auth"))))]
pub use supabase_client_query::time;

/// `#[derive(Table)]`.
#[cfg(feature = "derive")]
#[cfg_attr(docsrs, doc(cfg(feature = "derive")))]
pub use supabase_client_derive::Table;

/// Path used by code generated by `#[derive(Table)]` when only
/// `supabase-client-sdk` is a dependency. Not public API.
#[cfg(feature = "query")]
#[doc(hidden)]
pub use supabase_client_query as __query;

/// The GoTrue auth client (`client.auth()`).
#[cfg(feature = "auth")]
#[cfg_attr(docsrs, doc(cfg(feature = "auth")))]
pub use supabase_client_auth as auth;

/// The realtime (WebSocket) client (`client.realtime()`).
#[cfg(feature = "realtime")]
#[cfg_attr(docsrs, doc(cfg(feature = "realtime")))]
pub use supabase_client_realtime as realtime;

/// The storage client (`client.storage()`).
#[cfg(feature = "storage")]
#[cfg_attr(docsrs, doc(cfg(feature = "storage")))]
pub use supabase_client_storage as storage;

/// The edge functions client (`client.functions()`).
#[cfg(feature = "functions")]
#[cfg_attr(docsrs, doc(cfg(feature = "functions")))]
pub use supabase_client_functions as functions;

/// The GraphQL (pg_graphql) client (`client.graphql()`).
#[cfg(feature = "graphql")]
#[cfg_attr(docsrs, doc(cfg(feature = "graphql")))]
pub use supabase_client_graphql as graphql;

/// Cookie-based SSR authentication, 4 KB chunking, and web framework helpers.
#[cfg(feature = "ssr")]
#[cfg_attr(docsrs, doc(cfg(feature = "ssr")))]
pub use supabase_client_ssr as ssr;

/// The error of any Supabase service, for `?` in application code.
///
/// Each variant wraps one service's error type unchanged (`Display` and
/// `source()` pass through), so you can still match on the service error.
/// The enum is `#[non_exhaustive]`: match with a wildcard arm.
///
/// ```rust,no_run
/// use supabase_client_sdk::prelude::*;
///
/// async fn run(client: &SupabaseClient) -> Result<(), supabase_client_sdk::Error> {
///     # #[cfg(feature = "query")]
///     let _rows = client.from("cities").select("*").execute().await.into_result()?;
///     # #[cfg(feature = "storage")]
///     let _buckets = client.storage()?.list_buckets().await?;
///     Ok(())
/// }
/// ```
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The core client or the PostgREST query builder.
    #[error(transparent)]
    Query(#[from] SupabaseError),

    /// The auth (GoTrue) client.
    #[cfg(feature = "auth")]
    #[cfg_attr(docsrs, doc(cfg(feature = "auth")))]
    #[error(transparent)]
    Auth(#[from] supabase_client_auth::AuthError),

    /// The storage client.
    #[cfg(feature = "storage")]
    #[cfg_attr(docsrs, doc(cfg(feature = "storage")))]
    #[error(transparent)]
    Storage(#[from] supabase_client_storage::StorageError),

    /// The edge functions client.
    #[cfg(feature = "functions")]
    #[cfg_attr(docsrs, doc(cfg(feature = "functions")))]
    #[error(transparent)]
    Functions(#[from] supabase_client_functions::FunctionsError),

    /// The GraphQL client.
    #[cfg(feature = "graphql")]
    #[cfg_attr(docsrs, doc(cfg(feature = "graphql")))]
    #[error(transparent)]
    Graphql(#[from] supabase_client_graphql::GraphqlError),

    /// The realtime client.
    #[cfg(feature = "realtime")]
    #[cfg_attr(docsrs, doc(cfg(feature = "realtime")))]
    #[error(transparent)]
    Realtime(#[from] supabase_client_realtime::RealtimeError),

    /// Application-level configuration problems (for example a missing
    /// environment variable), so a `main` returning this type has a variant
    /// for its own setup errors.
    #[error("Configuration error: {0}")]
    Config(String),
}

impl Error {
    /// A [`Config`](Self::Config) error.
    pub fn config(msg: impl Into<String>) -> Self {
        Self::Config(msg.into())
    }

    /// The HTTP status behind the error, when the server answered.
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Query(e) => e.status(),
            #[cfg(feature = "auth")]
            Self::Auth(e) => e.status(),
            #[cfg(feature = "storage")]
            Self::Storage(e) => e.status(),
            #[cfg(feature = "functions")]
            Self::Functions(e) => e.status(),
            #[cfg(feature = "graphql")]
            Self::Graphql(supabase_client_graphql::GraphqlError::HttpError { status, .. }) => {
                Some(*status)
            }
            _ => None,
        }
    }

    /// The server's machine-readable error code, when it sent one: the
    /// PostgREST / PostgreSQL code (`PGRST116`, `23505`), the GoTrue code
    /// (`invalid_credentials`), or the storage code (`NoSuchKey`).
    pub fn code(&self) -> Option<&str> {
        match self {
            Self::Query(e) => e.code(),
            #[cfg(feature = "auth")]
            Self::Auth(e) => e.error_code().map(|c| c.as_str()),
            #[cfg(feature = "storage")]
            Self::Storage(e) => e.code(),
            _ => None,
        }
    }

    /// `true` if the underlying request timed out.
    pub fn is_timeout(&self) -> bool {
        match self {
            Self::Query(e) => e.is_timeout(),
            #[cfg(feature = "auth")]
            Self::Auth(supabase_client_auth::AuthError::Http(e)) => e.is_timeout(),
            #[cfg(feature = "storage")]
            Self::Storage(supabase_client_storage::StorageError::Http(e)) => e.is_timeout(),
            #[cfg(feature = "functions")]
            Self::Functions(e) => e.is_timeout(),
            #[cfg(feature = "graphql")]
            Self::Graphql(supabase_client_graphql::GraphqlError::Http(e)) => e.is_timeout(),
            #[cfg(feature = "realtime")]
            Self::Realtime(supabase_client_realtime::RealtimeError::Http(e)) => e.is_timeout(),
            _ => false,
        }
    }
}

impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Self::Query(SupabaseError::from(e))
    }
}

/// Result alias using [`Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Prelude module for convenient imports.
///
/// ```rust
/// use supabase_client_sdk::prelude::*;
/// let _ = SupabaseConfig::new("https://example.supabase.co", "anon-key");
/// ```
pub mod prelude {
    pub use crate::Error;
    pub use supabase_client_core::row;
    #[cfg(feature = "direct-sql")]
    pub use supabase_client_core::PoolConfig;
    pub use supabase_client_core::{
        with_trace_context, AccessToken, AccessTokenProvider, ClientBuilder, RetryConfig, Row,
        SupabaseClient, SupabaseConfig, SupabaseError, SupabaseResponse, SupabaseResult,
        TraceContext, TracePropagationConfig,
    };

    #[cfg(feature = "query")]
    pub use supabase_client_query::{
        serde_time, Column, CountOption, CsvResponse, CsvSelectBuilder, ExplainFormat,
        ExplainOptions, Filterable, GeoJsonResponse, GeoJsonSelectBuilder, IsValue, Modifiable,
        OpenApiBuilder, OrderDirection, PatternQuantifier, RpcMethod, ServerTime,
        SupabaseClientQueryExt, Table, TableInsert, TableUpdate, TextSearchType, TypedEnum,
    };

    #[cfg(feature = "derive")]
    pub use supabase_client_derive::Table;

    #[cfg(all(feature = "file-store", not(target_arch = "wasm32")))]
    pub use supabase_client_auth::FileStore;
    #[cfg(all(feature = "keyring-store", not(target_arch = "wasm32")))]
    pub use supabase_client_auth::{KeyringBackend, KeyringStore};

    #[cfg(feature = "auth")]
    pub use supabase_client_auth::{
        AdminUpdateMfaFactorParams,
        AmrEntry,
        // Session state management
        AuthChangeEvent,
        AuthClient,
        AuthClientOptions,
        AuthError,
        AuthErrorCode,
        AuthResponse,
        AuthStateChange,
        AuthSubscription,
        AuthenticatorAssuranceLevel,
        AuthenticatorAssuranceLevelInfo,
        AutoRefreshConfig,
        ClientBuilderAuthExt,
        CreateCustomProviderParams,
        CreateOAuthClientParams,
        CreateSsoProviderParams,
        CustomProvider,
        CustomProviderType,
        DetectSessionInUrl,
        FactorStatus,
        FactorType,
        FlowType,
        GenerateLinkParams,
        GenerateLinkProperties,
        GenerateLinkResponse,
        GenerateLinkType,
        Jwk,
        JwksResponse,
        JwtHeader,
        JwtVerifyOptions,
        // Identity linking
        LinkIdentityResponse,
        // Managed third-party OAuth grants
        ManagedOAuthGrant,
        // Session persistence
        MemoryStore,
        MfaChallengeParams,
        MfaChallengeResponse,
        // MFA types
        MfaEnrollParams,
        MfaEnrollResponse,
        MfaListFactorsResponse,
        MfaRecoveryCodesResponse,
        MfaRecoveryCodesStatus,
        MfaTotpInfo,
        MfaUnenrollResponse,
        MfaVerifyParams,
        OAuthAuthorizationClient,
        OAuthAuthorizationDetails,
        OAuthAuthorizationDetailsResponse,
        OAuthAuthorizationUser,
        OAuthAuthorizeUrlParams,
        // OAuth Server types
        OAuthClient,
        OAuthClientAuth,
        OAuthClientGrantType,
        OAuthClientListResponse,
        OAuthClientRegistrationType,
        OAuthClientResponseType,
        OAuthClientType,
        OAuthFlowUrl,
        OAuthGrant,
        OAuthGrantEvent,
        OAuthRedirect,
        OAuthTokenExchangeParams,
        OAuthTokenResponse,
        OAuthTokens,
        OpenIdConfiguration,
        Passkey,
        PasskeyAuthenticationChallenge,
        PasskeyAuthenticationOptionsParams,
        PasskeyAuthenticator,
        PasskeyRegistrationChallenge,
        PasskeyRegistrationOptionsParams,
        PkceCodeChallenge,
        // OAuth Client-Side Flow types
        PkceCodeVerifier,
        PkcePair,
        RedirectUrlOutcome,
        // Resend
        ResendParams,
        ResendType,
        ResetPasswordOptions,
        Session,
        SessionStore,
        SignInAnonymouslyParams,
        // ID Token
        SignInWithIdTokenParams,
        SignInWithOtpParams,
        SignInWithPasswordParams,
        SignOutReason,
        SignOutScope,
        SignUpParams,
        SsoDomain,
        SsoProvider,
        SsoSamlConfig,
        // SSO
        SsoSignInParams,
        SsoSignInResponse,
        SupabaseClientAuthExt,
        TokenPersister,
        UpdateCustomProviderParams,
        UpdateOAuthClientParams,
        UpdatePasskeyParams,
        UpdateSsoProviderParams,
        UpdateUserOptions,
        UpdateUserParams,
        User,
        VerifiedClaims,
        VerifyOtpOptions,
        VerifyOtpParams,
        VerifyPasskeyAuthenticationParams,
        VerifyPasskeyRegistrationParams,
        // Web3 auth
        Web3Chain,
        Web3SignInParams,
    };

    #[cfg(feature = "realtime")]
    pub use supabase_client_realtime::{
        BroadcastPersist, BroadcastReplayConfig, BroadcastSendOptions, ChannelBuilder,
        ChannelState, PostgresChangePayload, PostgresChangesEvent, PostgresChangesFilter,
        PostgresRowFilter, PresenceMeta, PresenceState, RealtimeChannel, RealtimeClient,
        RealtimeConfig, RealtimeError, ReconnectConfig, SubscriptionStatus,
        SupabaseClientRealtimeExt,
    };

    #[cfg(feature = "storage")]
    pub use supabase_client_storage::{
        Bucket,
        BucketLifecycleConfiguration,
        BucketOptions,
        CopyObjectMetadata,
        CopyOptions,
        DeleteObjectEntry,
        DownloadOptions,
        FileInfo,
        FileObject,
        FileOptions,
        ImageFormat,
        LifecycleFilter,
        LifecycleRule,
        LifecycleRuleStatus,
        MoveOptions,
        NoncurrentVersionExpiration,
        PurgeCacheOptions,
        ResizeMode,
        SearchOptions,
        SearchV2Folder,
        SearchV2Object,
        SearchV2Options,
        SearchV2Result,
        SignedUploadResponse,
        SignedUploadUrlOptions,
        SignedUploadUrlResponse,
        SignedUrlBatchEntry,
        SignedUrlResponse,
        SortByV2,
        SortOrder,
        StorageBucketApi,
        StorageClient,
        StorageError,
        SupabaseClientStorageExt,
        // Phase 7: Storage enhancements
        TransferProgress,
        TransformOptions,
        UploadResponse,
        VersionFilter,
        VersioningStatus,
    };

    #[cfg(all(feature = "functions", not(target_arch = "wasm32")))]
    pub use supabase_client_functions::StreamBody;
    #[cfg(feature = "functions")]
    pub use supabase_client_functions::{
        FunctionRegion, FunctionResponse, FunctionStream, FunctionsClient, FunctionsError,
        FunctionsErrorContext, HttpMethod, InvokeBody, InvokeOptions, MultipartForm, MultipartPart,
        SseEvent, SseStream, SupabaseClientFunctionsExt,
    };

    #[cfg(feature = "graphql")]
    pub use supabase_client_graphql::{
        json_scalar, Connection, Edge, Field, FilterOp, GqlFilter, GraphqlClient, GraphqlError,
        GraphqlResponse, IsValue as GqlIsValue, MutationBuilder, MutationKind as GqlMutationKind,
        MutationResult, OrderByDirection, PageInfo, QueryBuilder as GqlQueryBuilder,
        SupabaseClientGraphqlExt,
    };
}

#[cfg(test)]
mod error_tests {
    use super::*;
    use std::time::Duration;

    /// A real `reqwest::Error` for a request that timed out.
    async fn timeout_error() -> reqwest::Error {
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(2)))
            .mount(&server)
            .await;
        let e = reqwest::Client::builder()
            .timeout(Duration::from_millis(50))
            .build()
            .unwrap()
            .get(server.uri())
            .send()
            .await
            .unwrap_err();
        assert!(e.is_timeout(), "{e}");
        e
    }

    #[test]
    fn query_variant_passes_status_and_code_through() {
        let e = Error::from(SupabaseError::postgrest(
            409,
            "duplicate key",
            Some("23505".into()),
        ));
        assert_eq!(e.status(), Some(409));
        assert_eq!(e.code(), Some("23505"));
        assert!(!e.is_timeout());
        assert_eq!(
            e.to_string(),
            SupabaseError::postgrest(409, "duplicate key", Some("23505".into())).to_string()
        );

        for inner in [
            SupabaseError::NoRows,
            SupabaseError::MultipleRows(2),
            SupabaseError::query_builder("bad"),
            SupabaseError::serialization("bad"),
            SupabaseError::config("bad"),
            SupabaseError::http("bad"),
        ] {
            let e = Error::from(inner);
            assert_eq!(e.status(), None, "{e}");
            assert_eq!(e.code(), None, "{e}");
            assert!(!e.is_timeout(), "{e}");
        }
    }

    #[test]
    fn config_variant_has_no_status_or_code() {
        let e = Error::config("SUPABASE_URL not set");
        assert!(matches!(e, Error::Config(ref m) if m == "SUPABASE_URL not set"));
        assert_eq!(e.status(), None);
        assert_eq!(e.code(), None);
        assert!(!e.is_timeout());
        assert_eq!(e.to_string(), "Configuration error: SUPABASE_URL not set");
    }

    #[test]
    fn from_serde_json_error_is_a_query_serialization_error() {
        let json_err = serde_json::from_str::<u32>("nope").unwrap_err();
        let msg = json_err.to_string();
        let e = Error::from(json_err);
        assert!(
            matches!(e, Error::Query(SupabaseError::Serialization(ref m)) if *m == msg),
            "{e:?}"
        );
        assert_eq!(e.status(), None);
        assert_eq!(e.code(), None);
        assert!(!e.is_timeout());
    }

    #[tokio::test]
    async fn query_timeout_is_detected() {
        let e = Error::from(SupabaseError::from(timeout_error().await));
        assert!(e.is_timeout(), "{e}");
        assert_eq!(e.status(), None);
    }

    #[cfg(feature = "auth")]
    #[tokio::test]
    async fn auth_variant() {
        use supabase_client_auth::{AuthError, AuthErrorCode};
        let e = Error::from(AuthError::api(
            400,
            "Invalid login credentials",
            Some(AuthErrorCode::InvalidCredentials),
        ));
        assert_eq!(e.status(), Some(400));
        assert_eq!(e.code(), Some("invalid_credentials"));
        assert!(!e.is_timeout());

        let e = Error::from(AuthError::NoSession);
        assert_eq!((e.status(), e.code(), e.is_timeout()), (None, None, false));

        let e = Error::from(AuthError::Http(timeout_error().await));
        assert!(e.is_timeout(), "{e}");
        assert_eq!(e.status(), None);
    }

    #[cfg(feature = "storage")]
    #[tokio::test]
    async fn storage_variant() {
        use supabase_client_storage::StorageError;
        let e = Error::from(StorageError::Api {
            status: 404,
            message: "Object not found".into(),
            code: Some("NoSuchKey".into()),
            status_code: Some("404".into()),
        });
        assert_eq!(e.status(), Some(404));
        assert_eq!(e.code(), Some("NoSuchKey"));
        assert!(!e.is_timeout());

        let e = Error::from(StorageError::InvalidPath("..".into()));
        assert_eq!((e.status(), e.code(), e.is_timeout()), (None, None, false));

        let e = Error::from(StorageError::Http(timeout_error().await));
        assert!(e.is_timeout(), "{e}");
    }

    #[cfg(feature = "functions")]
    #[tokio::test]
    async fn functions_variant() {
        use supabase_client_functions::FunctionsError;
        let e = Error::from(FunctionsError::InvalidFunctionName("a/b".into()));
        assert_eq!((e.status(), e.code(), e.is_timeout()), (None, None, false));

        let e = Error::from(FunctionsError::Http(timeout_error().await));
        assert!(e.is_timeout(), "{e}");
        assert_eq!(e.status(), None);
        // Functions errors carry no machine-readable code.
        assert_eq!(e.code(), None);
    }

    #[cfg(feature = "graphql")]
    #[tokio::test]
    async fn graphql_variant() {
        use supabase_client_graphql::GraphqlError;
        let e = Error::from(GraphqlError::HttpError {
            status: 502,
            message: "Bad Gateway".into(),
        });
        assert_eq!(e.status(), Some(502));
        assert_eq!(e.code(), None);
        assert!(!e.is_timeout());

        let e = Error::from(GraphqlError::InvalidInput("x".into()));
        assert_eq!((e.status(), e.code(), e.is_timeout()), (None, None, false));

        let e = Error::from(GraphqlError::Http(timeout_error().await));
        assert!(e.is_timeout(), "{e}");
    }

    #[cfg(feature = "realtime")]
    #[tokio::test]
    async fn realtime_variant() {
        use supabase_client_realtime::RealtimeError;
        let e = Error::from(RealtimeError::ConnectionClosed);
        assert_eq!((e.status(), e.code(), e.is_timeout()), (None, None, false));
        // A realtime subscribe timeout is not an HTTP timeout.
        let e = Error::from(RealtimeError::SubscribeTimeout(Duration::from_secs(1)));
        assert!(!e.is_timeout());

        let e = Error::from(RealtimeError::Http(timeout_error().await));
        assert!(e.is_timeout(), "{e}");
        assert_eq!(e.status(), None);
    }
}
