//! Actix-web middleware (`Transform`) and `FromRequest` extractors (feature
//! `actix`, native targets only).

use std::future::{ready, Future, Ready};
use std::pin::Pin;
use std::rc::Rc;

use actix_web::dev::{forward_ready, Payload, Service, ServiceRequest, ServiceResponse, Transform};
use actix_web::http::header::{HeaderValue, SET_COOKIE};
use actix_web::{Error, FromRequest, HttpMessage, HttpRequest, ResponseError};
use supabase_client_auth::User;
use supabase_client_core::SupabaseConfig;
use tracing::warn;

use crate::error::SsrError;
use crate::jar::InMemoryCookieJar;
use crate::server::{create_server_client, ServerClientOptions, ServerSupabaseClient};

impl ResponseError for SsrError {
    fn status_code(&self) -> actix_web::http::StatusCode {
        match self {
            Self::Unauthenticated => actix_web::http::StatusCode::UNAUTHORIZED,
            Self::InvalidCallback(_) | Self::InvalidCookie(_) => {
                actix_web::http::StatusCode::BAD_REQUEST
            }
            Self::MissingMiddleware => actix_web::http::StatusCode::INTERNAL_SERVER_ERROR,
            Self::Auth(e) => e
                .status()
                .and_then(|s| actix_web::http::StatusCode::from_u16(s).ok())
                .unwrap_or(actix_web::http::StatusCode::UNAUTHORIZED),
            Self::Core(e) => e
                .status()
                .and_then(|s| actix_web::http::StatusCode::from_u16(s).ok())
                .unwrap_or(actix_web::http::StatusCode::INTERNAL_SERVER_ERROR),
        }
    }
}

/// Actix-web [`Transform`] middleware providing request-scoped cookie session
/// refresh and `Set-Cookie` rotation.
#[derive(Clone)]
pub struct SupabaseSsrMiddleware {
    config: SupabaseConfig,
    options: ServerClientOptions,
}

impl std::fmt::Debug for SupabaseSsrMiddleware {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SupabaseSsrMiddleware")
            .field("config", &self.config)
            .field("options", &self.options)
            .finish()
    }
}

impl SupabaseSsrMiddleware {
    /// Create Actix-web SSR middleware with secure default cookie options.
    pub fn new(config: SupabaseConfig) -> Self {
        Self {
            config,
            options: ServerClientOptions::default(),
        }
    }

    /// Create Actix-web SSR middleware with explicit [`ServerClientOptions`].
    pub fn with_options(config: SupabaseConfig, options: ServerClientOptions) -> Self {
        Self { config, options }
    }
}

impl<S, B> Transform<S, ServiceRequest> for SupabaseSsrMiddleware
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = Error;
    type InitError = ();
    type Transform = SupabaseSsrMiddlewareService<S>;
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(SupabaseSsrMiddlewareService {
            service: Rc::new(service),
            config: self.config.clone(),
            options: self.options.clone(),
        }))
    }
}

/// Inner Actix-web [`Service`] produced by [`SupabaseSsrMiddleware`].
pub struct SupabaseSsrMiddlewareService<S> {
    service: Rc<S>,
    config: SupabaseConfig,
    options: ServerClientOptions,
}

impl<S, B> Service<ServiceRequest> for SupabaseSsrMiddlewareService<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>>>>;

    forward_ready!(service);

    fn call(&self, req: ServiceRequest) -> Self::Future {
        let service = Rc::clone(&self.service);
        let config = self.config.clone();
        let options = self.options.clone();

        Box::pin(async move {
            let mut raw_cookie_header = String::new();
            for val in req.headers().get_all(actix_web::http::header::COOKIE) {
                if let Ok(s) = val.to_str() {
                    if !raw_cookie_header.is_empty() {
                        raw_cookie_header.push_str("; ");
                    }
                    raw_cookie_header.push_str(s);
                }
            }
            let jar =
                std::sync::Arc::new(InMemoryCookieJar::from_cookie_header(&raw_cookie_header));
            let jar_opt = match create_server_client(config, std::sync::Arc::clone(&jar), options) {
                Ok(server_client) => {
                    if let Err(err) = server_client.initialize_session().await {
                        warn!(error = %err, "Failed to initialize Actix SSR session from cookies");
                    }
                    req.extensions_mut().insert(server_client);
                    Some(jar)
                }
                Err(err) => {
                    warn!(error = %err, "Failed to construct Actix ServerSupabaseClient");
                    None
                }
            };

            let mut res = service.call(req).await?;
            if let Some(jar) = jar_opt {
                match jar.set_cookie_headers() {
                    Ok(headers) => {
                        for raw in headers {
                            if let Ok(hv) = HeaderValue::from_str(&raw) {
                                res.headers_mut().append(SET_COOKIE, hv);
                            }
                        }
                    }
                    Err(err) => {
                        warn!(error = %err, "Failed to serialize Actix Set-Cookie headers");
                    }
                }
            }
            Ok(res)
        })
    }
}

/// Actix-web extractor wrapping a request-scoped [`ServerSupabaseClient`].
#[derive(Debug, Clone)]
pub struct ActixSupabaseClient(pub ServerSupabaseClient);

impl FromRequest for ActixSupabaseClient {
    type Error = SsrError;
    type Future = Ready<Result<Self, Self::Error>>;

    fn from_request(req: &HttpRequest, _payload: &mut Payload) -> Self::Future {
        ready(
            req.extensions()
                .get::<ServerSupabaseClient>()
                .cloned()
                .map(Self)
                .ok_or(SsrError::MissingMiddleware),
        )
    }
}

/// Actix-web extractor requiring a verified authenticated Supabase [`User`].
#[derive(Debug, Clone)]
pub struct ActixSupabaseUser(pub User);

impl FromRequest for ActixSupabaseUser {
    type Error = SsrError;
    type Future = Pin<Box<dyn Future<Output = Result<Self, Self::Error>>>>;

    fn from_request(req: &HttpRequest, _payload: &mut Payload) -> Self::Future {
        let client_res = req
            .extensions()
            .get::<ServerSupabaseClient>()
            .cloned()
            .ok_or(SsrError::MissingMiddleware);
        Box::pin(async move {
            let client = client_res?;
            let user = client.verified_user().await?;
            Ok(Self(user))
        })
    }
}

/// Actix-web extractor returning `Some(User)` if authenticated or `None` for
/// anonymous requests.
#[derive(Debug, Clone)]
pub struct ActixOptionalSupabaseUser(pub Option<User>);

impl FromRequest for ActixOptionalSupabaseUser {
    type Error = SsrError;
    type Future = Pin<Box<dyn Future<Output = Result<Self, Self::Error>>>>;

    fn from_request(req: &HttpRequest, _payload: &mut Payload) -> Self::Future {
        let client_res = req
            .extensions()
            .get::<ServerSupabaseClient>()
            .cloned()
            .ok_or(SsrError::MissingMiddleware);
        Box::pin(async move {
            let client = client_res?;
            match client.verified_user().await {
                Ok(user) => Ok(Self(Some(user))),
                Err(SsrError::Unauthenticated) => Ok(Self(None)),
                Err(err) => Err(err),
            }
        })
    }
}
