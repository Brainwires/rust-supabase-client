//! Supabase Edge Functions HTTP client.
//!
//! This crate provides an HTTP client for invoking Supabase Edge Functions
//! deployed at `/functions/v1/{function_name}`.
//!
//! # Usage
//!
//! ```no_run
//! use serde_json::json;
//! use supabase_client_core::{SupabaseClient, SupabaseConfig};
//! use supabase_client_functions::{InvokeOptions, SupabaseClientFunctionsExt};
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let config = SupabaseConfig::new("https://your-project.supabase.co", "your-anon-key");
//! let client = SupabaseClient::new(config)?;
//! let functions = client.functions()?;
//!
//! let response = functions.invoke("hello", InvokeOptions::new()
//!     .body(json!({"name": "World"}))
//! ).await?;
//! let data: serde_json::Value = response.json()?;
//! # Ok(()) }
//! ```

#![cfg_attr(docsrs, feature(doc_cfg))]
#![warn(missing_docs)]

/// The [`FunctionsClient`] that invokes Edge Functions.
pub mod client;
/// Error types.
pub mod error;
/// Streaming responses: raw byte streams and Server-Sent Events.
pub mod stream;
/// Invocation options, bodies, regions and response types.
pub mod types;

// Re-exports for convenient access
pub use client::FunctionsClient;
pub use error::{FunctionsApiErrorResponse, FunctionsError, FunctionsErrorContext};
pub use stream::{FunctionStream, SseEvent, SseStream, MAX_SSE_BUFFER_BYTES};
pub use types::*;

use supabase_client_core::SupabaseClient;

/// Extension trait to create a [`FunctionsClient`] from a [`SupabaseClient`].
///
/// # Example
/// ```no_run
/// use supabase_client_core::{SupabaseClient, SupabaseConfig};
/// use supabase_client_functions::{InvokeOptions, SupabaseClientFunctionsExt};
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let config = SupabaseConfig::new("https://your-project.supabase.co", "your-anon-key");
/// let client = SupabaseClient::new(config)?;
/// let functions = client.functions()?;
/// let response = functions.invoke("hello", InvokeOptions::new()).await?;
/// # Ok(()) }
/// ```
pub trait SupabaseClientFunctionsExt {
    /// Create a [`FunctionsClient`] from the client's configuration.
    ///
    /// Requires `supabase_url` and `supabase_key` to be set in the config.
    fn functions(&self) -> Result<FunctionsClient, FunctionsError>;
}

impl SupabaseClientFunctionsExt for SupabaseClient {
    /// The returned client follows the `SupabaseClient`'s access token, so
    /// once the auth client from `client.auth()` has a session, invocations
    /// carry the user's JWT.
    fn functions(&self) -> Result<FunctionsClient, FunctionsError> {
        Ok(FunctionsClient::with_http_client(
            self.supabase_url(),
            self.api_key(),
            self.http().clone(),
        )?
        .with_session_token(self.access_token_handle()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use supabase_client_core::config::SupabaseConfig;

    #[test]
    fn test_functions_extension_trait() {
        let config = SupabaseConfig::new("http://localhost:54321", "test-key");
        let client = SupabaseClient::new(config).unwrap();
        let functions = client.functions();
        assert!(functions.is_ok());
        let functions = functions.unwrap();
        assert_eq!(functions.base_url().path(), "/functions/v1");
        assert_eq!(functions.api_key(), "test-key");
    }
}
