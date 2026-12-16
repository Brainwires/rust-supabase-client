//! # supabase-client-ssr
//!
//! Cookie-based Server-Side Rendering (SSR) authentication for
//! [`supabase-client-sdk`](https://crates.io/crates/supabase-client-sdk),
//! wire-compatible with `@supabase/ssr`.
//!
//! ## Highlights
//!
//! - **Automatic 4 KB cookie chunking** (`sb-<project-ref>-auth-token`, `.0`, `.1`, …)
//!   with `base64-` URL-safe Base64 encoding and stale-chunk cleanup.
//! - **Secure cookie defaults** (`HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=400d`)
//!   plus [`CookieOptions::dev_localhost()`] for local HTTP development.
//! - **Framework-agnostic [`CookieJar`] trait** and [`InMemoryCookieJar`]
//!   bridging any HTTP framework's `Cookie` / `Set-Cookie` headers.
//! - **PKCE `/auth/callback` helper** ([`handle_pkce_callback`]) with strict
//!   open-redirect validation ([`validate_next_redirect`]).
//! - **Drop-in framework integrations** behind feature flags:
//!   - `axum`: Tower middleware ([`axum::SupabaseSsrLayer`]), extractors
//!     ([`ServerSupabaseClient`], [`axum::SupabaseUser`], [`axum::OptionalSupabaseUser`]),
//!     and [`axum::pkce_callback_handler`].
//!   - `actix`: Actix-web [`actix::SupabaseSsrMiddleware`] and `FromRequest`
//!     extractors.
//!   - `leptos` & `dioxus`: [`ServerFnContext`] and [`HydrationSession`]
//!     helpers for `#[server]` functions and WASM client hydration.

#![forbid(unsafe_code)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![warn(missing_docs)]

pub mod callback;
pub mod chunking;
pub mod cookie;
pub mod error;
pub mod frameworks;
pub mod jar;
pub mod server;

#[cfg(all(feature = "axum", not(target_arch = "wasm32")))]
#[cfg_attr(docsrs, doc(cfg(feature = "axum")))]
pub mod axum;

#[cfg(all(feature = "actix", not(target_arch = "wasm32")))]
#[cfg_attr(docsrs, doc(cfg(feature = "actix")))]
pub mod actix;

pub use callback::{
    handle_pkce_callback, is_safe_relative_path, validate_next_redirect, CallbackOutcome,
    CallbackQuery,
};
pub use chunking::{
    build_delete_cookie_writes, build_set_cookie_writes, decode_cookie_payload,
    encode_cookie_payload, read_chunked_cookie, split_chunks, BASE64_PREFIX, MAX_CHUNK_SIZE,
};
pub use cookie::{
    encode_cookie_value, parse_cookie_header, serialize_set_cookie, validate_cookie_name,
    CookieOptions, CookieWrite, SameSite, DEFAULT_COOKIE_MAX_AGE_SECS,
};
pub use error::SsrError;
#[cfg(feature = "dioxus")]
pub use frameworks::dioxus;
#[cfg(feature = "leptos")]
pub use frameworks::leptos;
pub use frameworks::ServerFnContext;
pub use jar::{CookieJar, CookieSessionStore, InMemoryCookieJar};
pub use server::{
    create_server_client, create_server_client_from_headers, HydrationSession, ServerClientOptions,
    ServerSupabaseClient,
};
