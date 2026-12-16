//! Lightweight SSR + WASM hydration helpers for full-stack Rust frameworks
//! ([Leptos](leptos) and [Dioxus](dioxus)).
//!
//! Both modules work with standard [`http::HeaderMap`] request/response headers
//! so they stay decoupled from fast-moving framework minor versions while
//! providing zero-boilerplate server-function session extraction and cookie
//! flush helpers.

use std::sync::Arc;

use supabase_client_core::SupabaseConfig;

use crate::error::SsrError;
use crate::jar::InMemoryCookieJar;
use crate::server::{
    create_server_client_from_headers, HydrationSession, ServerClientOptions, ServerSupabaseClient,
};

/// Result of extracting a request-scoped Supabase SSR context inside a server
/// function (`#[server]` in Leptos or Dioxus).
#[derive(Clone)]
pub struct ServerFnContext {
    /// Request-scoped Supabase client (with refreshed user JWT if signed in).
    pub supabase: ServerSupabaseClient,
    /// Cookie jar capturing any refreshed/rotated `Set-Cookie` mutations.
    pub jar: Arc<InMemoryCookieJar>,
}

impl ServerFnContext {
    /// Extract a cookie-backed [`ServerSupabaseClient`] from incoming HTTP
    /// request headers and immediately initialize/refresh the session.
    pub async fn from_request_headers(
        config: SupabaseConfig,
        request_headers: &http::HeaderMap,
        options: ServerClientOptions,
    ) -> Result<Self, SsrError> {
        let (supabase, jar) = create_server_client_from_headers(config, request_headers, options)?;
        supabase.initialize_session().await?;
        Ok(Self { supabase, jar })
    }

    /// Flush any rotated `Set-Cookie` headers onto an outgoing
    /// [`http::HeaderMap`].
    pub fn apply_response_cookies(
        &self,
        response_headers: &mut http::HeaderMap,
    ) -> Result<(), SsrError> {
        self.jar.append_to_headers(response_headers)
    }

    /// Return the serialized `Set-Cookie` header strings recorded during this
    /// server function call.
    pub fn set_cookie_headers(&self) -> Result<Vec<String>, SsrError> {
        self.jar.set_cookie_headers()
    }

    /// Verify the signed-in user and build a safe [`HydrationSession`] for
    /// client-side WASM hydration.
    pub async fn hydration_session(
        &self,
        include_access_token: bool,
    ) -> Result<Option<HydrationSession>, SsrError> {
        self.supabase.hydration_session(include_access_token).await
    }
}

/// Leptos full-stack SSR + WASM hydration helpers (feature `leptos`).
#[cfg(feature = "leptos")]
#[cfg_attr(docsrs, doc(cfg(feature = "leptos")))]
pub mod leptos {
    use std::sync::Arc;

    use supabase_client_core::SupabaseConfig;

    use crate::error::SsrError;
    use crate::frameworks::ServerFnContext;
    use crate::server::{HydrationSession, ServerClientOptions};

    /// Extract and initialize a request-scoped Supabase SSR context inside a
    /// Leptos `#[server]` function using `request_headers` (e.g. from
    /// `leptos_axum::extract::<http::HeaderMap>()`).
    ///
    /// Call [`ServerFnContext::apply_response_cookies`] on Leptos's
    /// `ResponseOptions` headers before returning so rotated session cookies
    /// reach the browser.
    pub async fn server_fn_client(
        config: SupabaseConfig,
        request_headers: &http::HeaderMap,
        options: ServerClientOptions,
    ) -> Result<ServerFnContext, SsrError> {
        ServerFnContext::from_request_headers(config, request_headers, options).await
    }

    /// Apply a hydrated [`HydrationSession`] on the browser/WASM side to a
    /// client [`supabase_client_core::SupabaseClient`] so immediate client-side
    /// queries share the verified SSR user's short-lived JWT without exposing
    /// `HttpOnly` refresh tokens to JS.
    pub fn hydrate_browser_client(
        client: &Arc<supabase_client_core::SupabaseClient>,
        hydration: Option<&HydrationSession>,
    ) {
        if let Some(token) = hydration.and_then(|h| h.access_token.as_deref()) {
            client.set_access_token(token);
        } else {
            client.clear_access_token();
        }
    }
}

/// Dioxus full-stack SSR + WASM hydration helpers (feature `dioxus`).
#[cfg(feature = "dioxus")]
#[cfg_attr(docsrs, doc(cfg(feature = "dioxus")))]
pub mod dioxus {
    use std::sync::Arc;

    use supabase_client_core::SupabaseConfig;

    use crate::error::SsrError;
    use crate::frameworks::ServerFnContext;
    use crate::server::{HydrationSession, ServerClientOptions};

    /// Extract and initialize a request-scoped Supabase SSR context inside a
    /// Dioxus `#[server]` function using incoming HTTP request headers.
    ///
    /// Call [`ServerFnContext::apply_response_cookies`] on the server function
    /// response headers before returning so refreshed session cookies are
    /// persisted by the browser.
    pub async fn server_fn_client(
        config: SupabaseConfig,
        request_headers: &http::HeaderMap,
        options: ServerClientOptions,
    ) -> Result<ServerFnContext, SsrError> {
        ServerFnContext::from_request_headers(config, request_headers, options).await
    }

    /// Apply a hydrated [`HydrationSession`] on the Dioxus client side to a
    /// [`supabase_client_core::SupabaseClient`] context.
    pub fn hydrate_client(
        client: &Arc<supabase_client_core::SupabaseClient>,
        hydration: Option<&HydrationSession>,
    ) {
        if let Some(token) = hydration.and_then(|h| h.access_token.as_deref()) {
            client.set_access_token(token);
        } else {
            client.clear_access_token();
        }
    }
}
