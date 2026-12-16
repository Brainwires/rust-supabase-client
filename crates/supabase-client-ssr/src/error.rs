//! Error types for `supabase-client-ssr`.

use supabase_client_auth::AuthError;
use supabase_client_core::SupabaseError;

/// Errors returned by SSR cookie storage, PKCE callback handling, and framework
/// extractors.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SsrError {
    /// Core Supabase client or configuration error.
    #[error(transparent)]
    Core(#[from] SupabaseError),

    /// GoTrue authentication error.
    #[error(transparent)]
    Auth(#[from] AuthError),

    /// A cookie name, value, or attribute failed RFC 6265 validation.
    #[error("Invalid cookie: {0}")]
    InvalidCookie(String),

    /// The SSR middleware layer was not installed on the router/app.
    #[error("Supabase SSR middleware is not installed on this route")]
    MissingMiddleware,

    /// No verified authenticated user is present on this request.
    #[error("Authentication required")]
    Unauthenticated,

    /// An OAuth / PKCE callback request was missing a code or returned an error.
    #[error("Invalid auth callback: {0}")]
    InvalidCallback(String),
}
