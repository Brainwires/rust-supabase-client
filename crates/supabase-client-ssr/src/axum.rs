//! Axum / Tower middleware layer, typed extractors, and PKCE `/auth/callback`
//! handler (feature `axum`, native targets only).

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::extract::{FromRequestParts, Query};
use axum::http::request::Parts;
use axum::http::{Request, Response, StatusCode};
use axum::response::{IntoResponse, Redirect};
use supabase_client_auth::User;
use supabase_client_core::SupabaseConfig;
use tower_layer::Layer;
use tower_service::Service;
use tracing::warn;

use crate::callback::{handle_pkce_callback, CallbackQuery};
use crate::error::SsrError;
use crate::jar::InMemoryCookieJar;
use crate::server::{create_server_client_from_headers, ServerClientOptions, ServerSupabaseClient};

impl IntoResponse for SsrError {
    fn into_response(self) -> axum::response::Response {
        let status = match &self {
            Self::Unauthenticated => StatusCode::UNAUTHORIZED,
            Self::InvalidCallback(_) | Self::InvalidCookie(_) => StatusCode::BAD_REQUEST,
            Self::MissingMiddleware => StatusCode::INTERNAL_SERVER_ERROR,
            Self::Auth(e) => e
                .status()
                .and_then(|s| StatusCode::from_u16(s).ok())
                .unwrap_or(StatusCode::UNAUTHORIZED),
            Self::Core(e) => e
                .status()
                .and_then(|s| StatusCode::from_u16(s).ok())
                .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        };
        (status, self.to_string()).into_response()
    }
}

/// Tower [`Layer`] installing request-scoped Supabase SSR cookie session
/// management on an Axum router.
///
/// For each incoming request, the middleware:
/// 1. Parses incoming `Cookie` headers into a fresh [`InMemoryCookieJar`].
/// 2. Creates a request-scoped [`ServerSupabaseClient`] and calls
///    [`ServerSupabaseClient::initialize_session`] (refreshing expiring tokens
///    automatically).
/// 3. Inserts [`ServerSupabaseClient`] into request extensions so handlers can
///    extract [`ServerSupabaseClient`], [`SupabaseUser`], or
///    [`OptionalSupabaseUser`].
/// 4. Appends all mutated `Set-Cookie` headers onto the outgoing response.
#[derive(Clone)]
pub struct SupabaseSsrLayer {
    config: SupabaseConfig,
    options: ServerClientOptions,
}

impl std::fmt::Debug for SupabaseSsrLayer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SupabaseSsrLayer")
            .field("config", &self.config)
            .field("options", &self.options)
            .finish()
    }
}

impl SupabaseSsrLayer {
    /// Create a new SSR middleware layer with default secure cookie options.
    pub fn new(config: SupabaseConfig) -> Self {
        Self {
            config,
            options: ServerClientOptions::default(),
        }
    }

    /// Create a new SSR middleware layer with explicit [`ServerClientOptions`].
    pub fn with_options(config: SupabaseConfig, options: ServerClientOptions) -> Self {
        Self { config, options }
    }
}

impl<S> Layer<S> for SupabaseSsrLayer {
    type Service = SupabaseSsrService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        SupabaseSsrService {
            inner,
            config: self.config.clone(),
            options: self.options.clone(),
        }
    }
}

/// Tower [`Service`] produced by [`SupabaseSsrLayer`].
#[derive(Clone)]
pub struct SupabaseSsrService<S> {
    inner: S,
    config: SupabaseConfig,
    options: ServerClientOptions,
}

impl<S, ReqBody, ResBody> Service<Request<ReqBody>> for SupabaseSsrService<S>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    ReqBody: Send + 'static,
    ResBody: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: Request<ReqBody>) -> Self::Future {
        let mut inner = self.inner.clone();
        let config = self.config.clone();
        let options = self.options.clone();
        Box::pin(async move {
            let jar_opt: Option<Arc<InMemoryCookieJar>> = match create_server_client_from_headers(
                config,
                req.headers(),
                options,
            ) {
                Ok((server_client, jar)) => {
                    if let Err(err) = server_client.initialize_session().await {
                        warn!(error = %err, "Failed to initialize SSR session from cookies");
                    }
                    req.extensions_mut().insert(server_client);
                    Some(jar)
                }
                Err(err) => {
                    warn!(error = %err, "Failed to construct request-scoped ServerSupabaseClient");
                    None
                }
            };

            let mut response = inner.call(req).await?;
            if let Some(jar) = jar_opt {
                if let Err(err) = jar.append_to_headers(response.headers_mut()) {
                    warn!(error = %err, "Failed to serialize SSR Set-Cookie headers");
                }
            }
            Ok(response)
        })
    }
}

impl<S> FromRequestParts<S> for ServerSupabaseClient
where
    S: Send + Sync,
{
    type Rejection = SsrError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<ServerSupabaseClient>()
            .cloned()
            .ok_or(SsrError::MissingMiddleware)
    }
}

/// Axum extractor that requires a verified authenticated Supabase user
/// (verified via `GET /auth/v1/user`), rejecting unauthenticated requests with
/// `401 Unauthorized`.
#[derive(Debug, Clone)]
pub struct SupabaseUser(pub User);

impl<S> FromRequestParts<S> for SupabaseUser
where
    S: Send + Sync,
{
    type Rejection = SsrError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let client = ServerSupabaseClient::from_request_parts(parts, state).await?;
        let user = client.verified_user().await?;
        Ok(Self(user))
    }
}

/// Axum extractor that returns `Some(User)` when a verified session is present,
/// or `None` for anonymous requests (never rejects with `401`).
#[derive(Debug, Clone)]
pub struct OptionalSupabaseUser(pub Option<User>);

impl<S> FromRequestParts<S> for OptionalSupabaseUser
where
    S: Send + Sync,
{
    type Rejection = SsrError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let client = ServerSupabaseClient::from_request_parts(parts, state).await?;
        match client.verified_user().await {
            Ok(user) => Ok(Self(Some(user))),
            Err(SsrError::Unauthenticated) => Ok(Self(None)),
            Err(err) => Err(err),
        }
    }
}

/// Ready-to-mount Axum `/auth/callback` handler for OAuth / magic-link PKCE
/// code exchange.
///
/// Exchanges `?code=...` against GoTrue using the PKCE verifier stored in the
/// request's cookies, writes the session `Set-Cookie` headers via
/// [`SupabaseSsrLayer`], and redirects (`303 See Other`) to the validated safe
/// `?next=` path (defaulting to `"/"`).
pub async fn pkce_callback_handler(
    server_client: ServerSupabaseClient,
    Query(query): Query<CallbackQuery>,
) -> Result<Redirect, SsrError> {
    let outcome = handle_pkce_callback(server_client.auth(), &query, "/").await?;
    Ok(Redirect::to(&outcome.redirect_to))
}
