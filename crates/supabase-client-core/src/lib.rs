//! # supabase-client-core
//!
//! Core types and client for the `supabase-client` crate family.
//!
//! This crate provides [`SupabaseClient`] (and its [`ClientBuilder`]),
//! [`SupabaseConfig`], error types, the shared HTTP transport
//! ([`http::HttpClient`]), the retry policy ([`RetryConfig`]), the per-client
//! [`Extensions`] slot and the [`SupabaseResponse`] abstraction used by all
//! other `supabase-client-*` crates.
//!
//! ```rust,no_run
//! use std::time::Duration;
//! use supabase_client_core::{RetryConfig, SupabaseClient};
//!
//! # fn main() -> supabase_client_core::SupabaseResult<()> {
//! let client = SupabaseClient::builder("https://your-project.supabase.co", "anon-key")
//!     .timeout(Duration::from_secs(30))
//!     .header("x-my-app", "1.0")
//!     .retry(RetryConfig::new().max_retries(2))
//!     .build()?;
//! # Ok(()) }
//! ```
//!
//! **Most users should depend on [`supabase-client-sdk`](https://crates.io/crates/supabase-client-sdk)
//! instead**, which re-exports this crate and adds query building, auth, realtime,
//! storage, and edge functions behind feature flags.
//!
//! ## Features
//!
//! - `rustls` (default) — TLS via rustls with the OS certificate store.
//! - `native-tls` — TLS via the platform library (OpenSSL, SChannel, Secure Transport).
//! - `direct-sql` — Enables a direct PostgreSQL connection pool via sqlx,
//!   bypassing PostgREST for queries.

#![cfg_attr(docsrs, feature(doc_cfg))]
#![warn(missing_docs)]

#[cfg(all(feature = "direct-sql", target_arch = "wasm32"))]
compile_error!(
    "the `direct-sql` feature is not supported on wasm32: it opens PostgreSQL \
     connections with sqlx, which needs a native TCP stack. Disable `direct-sql` \
     for wasm32 builds and use the REST query builder."
);

pub mod auth_token;
/// The [`SupabaseClient`] and its [`ClientBuilder`].
pub mod client;
/// Structured `X-Client-Info` header helpers.
pub mod client_info;
/// Client configuration ([`SupabaseConfig`]).
pub mod config;
#[doc(hidden)]
pub mod datetime_fmt;
/// Error types ([`SupabaseError`]) and result aliases.
pub mod error;
pub mod extensions;
pub mod http;
pub mod keys;
pub mod platform;
/// The [`SupabaseResponse`] wrapper returned by queries.
pub mod response;
pub mod retry;
/// W3C Trace Context propagation, origination, URL redaction, and optional OpenTelemetry.
pub mod trace;
/// Dynamic row values and conversions from database/JSON data.
pub mod value;

pub use auth_token::{AccessToken, AccessTokenFuture, AccessTokenProvider};
pub use client::{ClientBuilder, SupabaseClient};
#[cfg(feature = "direct-sql")]
#[cfg_attr(docsrs, doc(cfg(feature = "direct-sql")))]
pub use config::PoolConfig;
pub use config::SupabaseConfig;
pub use error::{BoxError, StatusCode, SupabaseError, SupabaseResult};
pub use extensions::{Extension, Extensions};
pub use http::HttpClient;
pub use response::SupabaseResponse;
pub use retry::RetryConfig;
pub use trace::{with_trace_context, TraceContext, TracePropagationConfig};
pub use value::Row;

#[doc(hidden)]
pub use serde_json as __serde_json;
