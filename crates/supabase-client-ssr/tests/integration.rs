//! Live integration tests for `supabase-client-ssr` against a running
//! `supabase start` GoTrue instance.
//!
//! Run with: `make live-ssr`

use std::sync::Arc;

use supabase_client_auth::SignInWithPasswordParams;
use supabase_client_core::SupabaseConfig;
use supabase_client_ssr::{create_server_client, InMemoryCookieJar, ServerClientOptions};

const DEFAULT_SUPABASE_URL: &str = "http://127.0.0.1:64321";
const DEFAULT_ANON_KEY: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZS1kZW1vIiwicm9sZSI6ImFub24iLCJleHAiOjE5ODM4MTI5OTZ9.CRXP1A7WOeoJeXxjNni43kdQwgnWNReilDMblYTn_I0";

fn supabase_url() -> String {
    std::env::var("SUPABASE_URL").unwrap_or_else(|_| DEFAULT_SUPABASE_URL.to_string())
}

fn anon_key() -> String {
    std::env::var("SUPABASE_ANON_KEY").unwrap_or_else(|_| DEFAULT_ANON_KEY.to_string())
}

#[tokio::test]
async fn live_ssr_sign_in_cookie_roundtrip_and_verified_user() {
    let unique = format!("ssr-live-{}@example.com", uuid::Uuid::new_v4());
    let password = "SsrLivePassword123!";
    let config = SupabaseConfig::new(supabase_url(), anon_key());
    let opts = ServerClientOptions::dev_localhost().storage_key("sb-live-ssr");

    // Request 1: sign up + sign in via SSR client, producing Set-Cookie headers.
    let jar1 = Arc::new(InMemoryCookieJar::new());
    let ssr1 = create_server_client(config.clone(), Arc::clone(&jar1), opts.clone()).unwrap();
    let _ = ssr1
        .auth()
        .sign_up_with_email(&unique, password)
        .await
        .expect("live sign_up failed");
    let session1 = ssr1
        .auth()
        .sign_in_with_password(SignInWithPasswordParams::email(&unique, password))
        .await
        .expect("live sign_in failed");
    assert_eq!(session1.user.email.as_deref(), Some(unique.as_str()));

    // Convert outgoing Set-Cookie headers into an incoming Cookie header for request 2.
    let set_cookies = jar1.set_cookie_headers().expect("set_cookie_headers");
    assert!(!set_cookies.is_empty(), "expected at least one Set-Cookie");
    let incoming_cookie = set_cookies
        .iter()
        .filter_map(|h| h.split(';').next())
        .collect::<Vec<_>>()
        .join("; ");

    // Request 2: reconstruct session purely from cookies, verify against GoTrue, build HydrationSession.
    let jar2 = Arc::new(InMemoryCookieJar::from_cookie_header(&incoming_cookie));
    let ssr2 = create_server_client(config, Arc::clone(&jar2), opts).unwrap();
    let restored = ssr2
        .initialize_session()
        .await
        .expect("initialize_session failed")
        .expect("expected restored session");
    assert_eq!(restored.access_token, session1.access_token);

    let verified = ssr2.verified_user().await.expect("verified_user failed");
    assert_eq!(verified.email.as_deref(), Some(unique.as_str()));

    let safe_hyd = ssr2
        .hydration_session(false)
        .await
        .expect("hydration_session(false) failed")
        .expect("some hydration");
    assert!(safe_hyd.access_token.is_none());
    assert_eq!(safe_hyd.user.email.as_deref(), Some(unique.as_str()));

    let tok_hyd = ssr2
        .hydration_session(true)
        .await
        .expect("hydration_session(true) failed")
        .expect("some hydration");
    assert_eq!(
        tok_hyd.access_token.as_deref(),
        Some(session1.access_token.as_str())
    );
}
