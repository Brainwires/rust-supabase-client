//! Integration tests for supabase-client-auth.
//!
//! These tests require a running local Supabase instance started via `supabase start`.
//! Configuration is read from environment variables or falls back to defaults matching
//! the local dev instance in this project's supabase/ directory.
//!
//! Run with: cargo test -p supabase-client-auth -- --test-threads=1

use supabase_client_auth::{
    AdminClient,
    AdminCreateUserParams,
    AdminUpdateUserParams,
    // Phase 12: Session state management
    AuthChangeEvent,
    AuthClient,
    AuthError,
    AuthenticatorAssuranceLevel,
    CreateOAuthClientParams,
    MfaEnrollParams,
    MfaVerifyParams,
    OAuthAuthorizeUrlParams,
    OAuthProvider,
    OAuthTokenExchangeParams,
    ResendParams,
    ResendType,
    SignInWithIdTokenParams,
    SignOutScope,
    SsoSignInParams,
    UpdateOAuthClientParams,
    UpdateUserParams,
    User,
};

/// Default local Supabase URL (from `supabase start` output).
fn supabase_url() -> String {
    std::env::var("SUPABASE_URL").unwrap_or_else(|_| "http://127.0.0.1:64321".to_string())
}

/// Default local anon key.
fn anon_key() -> String {
    std::env::var("SUPABASE_ANON_KEY").unwrap_or_else(|_| {
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZS1kZW1vIiwicm9sZSI6ImFub24iLCJleHAiOjE5ODM4MTI5OTZ9.CRXP1A7WOeoJeXxjNni43kdQwgnWNReilDMblYTn_I0".to_string()
    })
}

/// Default local service_role key.
fn service_role_key() -> String {
    std::env::var("SUPABASE_SERVICE_ROLE_KEY").unwrap_or_else(|_| {
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZS1kZW1vIiwicm9sZSI6InNlcnZpY2Vfcm9sZSIsImV4cCI6MTk4MzgxMjk5Nn0.EGIM96RAZx35lJzdJsyH-qQwv8Hdp7fsn3W0YpN81IU".to_string()
    })
}

fn auth_client() -> AuthClient {
    AuthClient::new(&supabase_url(), &anon_key()).expect("Failed to create AuthClient")
}

fn admin_auth_client() -> AuthClient {
    AuthClient::new(&supabase_url(), &service_role_key())
        .expect("Failed to create admin AuthClient")
}

/// Generate a unique test email to avoid collisions between test runs.
fn test_email(suffix: &str) -> String {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis();
    format!("test-{}+{}@example.com", suffix, ts)
}

/// Helper: create a user via admin and return their ID, cleaning up after test.
async fn create_test_user(admin: &AdminClient<'_>, email: &str, password: &str) -> User {
    admin
        .create_user(
            AdminCreateUserParams::new()
                .email(email)
                .password(password)
                .email_confirm(true),
        )
        .await
        .expect("Admin create_user failed")
}

/// Helper: delete a user, ignoring errors (best-effort cleanup).
async fn cleanup_user(admin: &AdminClient<'_>, user_id: &str) {
    let _ = admin.delete_user(user_id).await;
}

// ─── Unit Tests (no server needed) ────────────────────────────

#[cfg(test)]
mod unit_tests {
    use super::*;

    #[test]
    fn auth_client_new_ok() {
        let client = AuthClient::new("https://example.supabase.co", "test-key");
        assert!(client.is_ok());
    }

    #[test]
    fn auth_client_base_url() {
        let client = AuthClient::new("https://example.supabase.co", "test-key").unwrap();
        assert_eq!(client.base_url().path(), "/auth/v1");
    }

    #[tokio::test]
    async fn oauth_url_google() {
        let client = AuthClient::new("https://example.supabase.co", "test-key").unwrap();
        let url = client
            .get_oauth_sign_in_url(OAuthProvider::Google, None, None)
            .await
            .unwrap();
        assert!(url.contains("/auth/v1/authorize"));
        assert!(url.contains("provider=google"));
    }

    #[tokio::test]
    async fn oauth_url_with_redirect_and_scopes() {
        let client = AuthClient::new("https://example.supabase.co", "test-key").unwrap();
        let url = client
            .get_oauth_sign_in_url(
                OAuthProvider::GitHub,
                Some("https://myapp.com/callback"),
                Some("read:user"),
            )
            .await
            .unwrap();
        assert!(url.contains("provider=github"));
        assert!(url.contains("redirect_to="));
        assert!(url.contains("scopes="));
    }

    #[tokio::test]
    async fn oauth_url_custom_provider() {
        let client = AuthClient::new("https://example.supabase.co", "test-key").unwrap();
        let url = client
            .get_oauth_sign_in_url(OAuthProvider::Custom("myidp".into()), None, None)
            .await
            .unwrap();
        assert!(url.contains("provider=myidp"));
    }

    #[test]
    fn auth_error_display() {
        let err = AuthError::InvalidConfig("missing url".into());
        assert!(err.to_string().contains("missing url"));

        let err = AuthError::SessionExpired;
        assert_eq!(err.to_string(), "Session expired");

        let err = AuthError::NoSession;
        assert_eq!(err.to_string(), "No active session");
    }

    #[test]
    fn sign_out_scope_display() {
        assert_eq!(SignOutScope::Local.to_string(), "local");
        assert_eq!(SignOutScope::Others.to_string(), "others");
        assert_eq!(SignOutScope::Global.to_string(), "global");
    }
}

// ─── Integration Tests (require running Supabase) ─────────────

#[cfg(test)]
mod integration {
    use super::*;
    use serde_json::json;

    // ─── Sign Up ───────────────────────────────────────────

    #[tokio::test]
    async fn sign_up_with_email() {
        let auth = auth_client();
        let admin = admin_auth_client();
        let email = test_email("signup");

        let resp = auth.sign_up_with_email(&email, "password123456").await;
        assert!(resp.is_ok(), "sign_up_with_email failed: {:?}", resp.err());

        let auth_resp = resp.unwrap();
        // supabase/config.toml disables email confirmations, so GoTrue
        // autoconfirms and returns a session (at the top level of the body).
        let session = auth_resp
            .session
            .as_ref()
            .expect("autoconfirm sign-up must return a session");
        let user = auth_resp
            .user
            .as_ref()
            .expect("sign-up must return the user");
        assert_eq!(session.user.id, user.id);
        assert_eq!(user.email.as_deref(), Some(email.as_str()));
        assert!(!session.access_token.is_empty());
        assert!(session.expires_at.is_some());

        // The session is stored and SignedIn was recorded.
        let stored = auth
            .get_session()
            .await
            .expect("get_session failed")
            .expect("session must be stored");
        assert_eq!(stored.access_token, session.access_token);

        // Cleanup
        cleanup_user(&admin.admin(), &user.id).await;
    }

    #[tokio::test]
    async fn sign_up_with_email_and_metadata() {
        let auth = auth_client();
        let admin = admin_auth_client();
        let email = test_email("signup-meta");

        let metadata = json!({"display_name": "Test User", "role": "tester"});
        let resp = auth
            .sign_up_with_email_and_data(&email, "password123456", Some(metadata))
            .await;
        assert!(
            resp.is_ok(),
            "sign_up_with_email_and_data failed: {:?}",
            resp.err()
        );

        let auth_resp = resp.unwrap();
        // Verify metadata was set
        if let Some(session) = &auth_resp.session {
            let user_meta = session.user.user_metadata.as_ref();
            assert!(user_meta.is_some());
            assert_eq!(
                user_meta
                    .unwrap()
                    .get("display_name")
                    .and_then(|v| v.as_str()),
                Some("Test User")
            );
            cleanup_user(&admin.admin(), &session.user.id).await;
        } else if let Some(user) = &auth_resp.user {
            cleanup_user(&admin.admin(), &user.id).await;
        }
    }

    // ─── Sign In ───────────────────────────────────────────

    #[tokio::test]
    async fn sign_in_with_password_email() {
        let auth = auth_client();
        let admin = admin_auth_client();
        let email = test_email("signin");
        let password = "password123456";

        // Create user via admin (auto-confirm email)
        let user = create_test_user(&admin.admin(), &email, password).await;

        // Sign in
        let session = auth.sign_in_with_password_email(&email, password).await;
        assert!(session.is_ok(), "sign_in failed: {:?}", session.err());

        let session = session.unwrap();
        assert!(!session.access_token.is_empty());
        assert!(!session.refresh_token.is_empty());
        assert!(session.expires_in > 0);
        assert_eq!(session.user.email.as_deref(), Some(email.as_str()));

        cleanup_user(&admin.admin(), &user.id).await;
    }

    #[tokio::test]
    async fn sign_in_invalid_credentials() {
        let auth = auth_client();

        let result = auth
            .sign_in_with_password_email("nonexistent@example.com", "wrongpassword")
            .await;
        assert!(result.is_err());

        match result.unwrap_err() {
            AuthError::Api { status, .. } => {
                assert!(
                    status == 400 || status == 401,
                    "Expected 400 or 401, got {}",
                    status
                );
            }
            other => panic!("Expected AuthError::Api, got {:?}", other),
        }
    }

    // ─── Get User ──────────────────────────────────────────

    #[tokio::test]
    async fn get_user() {
        let auth = auth_client();
        let admin = admin_auth_client();
        let email = test_email("getuser");
        let password = "password123456";

        let user = create_test_user(&admin.admin(), &email, password).await;
        let session = auth
            .sign_in_with_password_email(&email, password)
            .await
            .unwrap();

        let fetched_user = auth.get_user(&session.access_token).await;
        assert!(
            fetched_user.is_ok(),
            "get_user failed: {:?}",
            fetched_user.err()
        );

        let fetched_user = fetched_user.unwrap();
        assert_eq!(fetched_user.id, user.id);
        assert_eq!(fetched_user.email.as_deref(), Some(email.as_str()));

        cleanup_user(&admin.admin(), &user.id).await;
    }

    // ─── Update User ───────────────────────────────────────

    #[tokio::test]
    async fn update_user_metadata() {
        let auth = auth_client();
        let admin = admin_auth_client();
        let email = test_email("updateuser");
        let password = "password123456";

        let user = create_test_user(&admin.admin(), &email, password).await;
        let session = auth
            .sign_in_with_password_email(&email, password)
            .await
            .unwrap();

        let updated = auth
            .update_user(
                &session.access_token,
                UpdateUserParams::new().data(json!({"favorite_color": "blue"})),
            )
            .await;
        assert!(updated.is_ok(), "update_user failed: {:?}", updated.err());

        let updated = updated.unwrap();
        let meta = updated.user_metadata.as_ref().unwrap();
        assert_eq!(
            meta.get("favorite_color").and_then(|v| v.as_str()),
            Some("blue")
        );

        cleanup_user(&admin.admin(), &user.id).await;
    }

    // ─── Refresh Session ───────────────────────────────────

    #[tokio::test]
    async fn refresh_session() {
        let auth = auth_client();
        let admin = admin_auth_client();
        let email = test_email("refresh");
        let password = "password123456";

        let user = create_test_user(&admin.admin(), &email, password).await;
        let session = auth
            .sign_in_with_password_email(&email, password)
            .await
            .unwrap();

        let new_session = auth.refresh_session(&session.refresh_token).await;
        assert!(
            new_session.is_ok(),
            "refresh_session failed: {:?}",
            new_session.err()
        );

        let new_session = new_session.unwrap();
        assert!(!new_session.access_token.is_empty());
        assert!(!new_session.refresh_token.is_empty());

        cleanup_user(&admin.admin(), &user.id).await;
    }

    // ─── Sign Out ──────────────────────────────────────────

    #[tokio::test]
    async fn sign_out() {
        let auth = auth_client();
        let admin = admin_auth_client();
        let email = test_email("signout");
        let password = "password123456";

        let user = create_test_user(&admin.admin(), &email, password).await;
        let session = auth
            .sign_in_with_password_email(&email, password)
            .await
            .unwrap();

        let result = auth.sign_out(&session.access_token).await;
        assert!(result.is_ok(), "sign_out failed: {:?}", result.err());

        cleanup_user(&admin.admin(), &user.id).await;
    }

    #[tokio::test]
    async fn sign_out_with_local_scope() {
        let auth = auth_client();
        let admin = admin_auth_client();
        let email = test_email("signout-local");
        let password = "password123456";

        let user = create_test_user(&admin.admin(), &email, password).await;
        let session = auth
            .sign_in_with_password_email(&email, password)
            .await
            .unwrap();

        let result = auth
            .sign_out_with_scope(&session.access_token, SignOutScope::Local)
            .await;
        assert!(result.is_ok(), "sign_out local failed: {:?}", result.err());

        cleanup_user(&admin.admin(), &user.id).await;
    }

    // ─── Password Recovery ─────────────────────────────────

    #[tokio::test]
    async fn reset_password_for_email() {
        let auth = auth_client();
        let admin = admin_auth_client();
        let email = test_email("reset");
        let password = "password123456";

        let user = create_test_user(&admin.admin(), &email, password).await;

        // Should succeed (sends email via inbucket locally)
        let result = auth.reset_password_for_email(&email, None).await;
        assert!(result.is_ok(), "reset_password failed: {:?}", result.err());

        cleanup_user(&admin.admin(), &user.id).await;
    }

    // ─── Anonymous Sign In ─────────────────────────────────

    #[tokio::test]
    async fn sign_in_anonymous() {
        let auth = auth_client();
        let admin = admin_auth_client();

        let session = auth.sign_in_anonymous().await;
        assert!(
            session.is_ok(),
            "sign_in_anonymous failed: {:?}",
            session.err()
        );

        let session = session.unwrap();
        assert!(!session.access_token.is_empty());
        assert!(session.user.is_anonymous.unwrap_or(false));

        cleanup_user(&admin.admin(), &session.user.id).await;
    }

    // ─── Admin: List Users ─────────────────────────────────

    #[tokio::test]
    async fn admin_list_users() {
        let admin = admin_auth_client();

        let result = admin.admin().list_users(None, None).await;
        assert!(
            result.is_ok(),
            "admin list_users failed: {:?}",
            result.err()
        );

        let list = result.unwrap();
        // Verify we got a valid response
        let _ = list.users.len();
    }

    // ─── Admin: Create, Get, Update, Delete ────────────────

    #[tokio::test]
    async fn admin_crud_user() {
        let admin_client = admin_auth_client();
        let admin = admin_client.admin();
        let email = test_email("admin-crud");

        // Create
        let user = admin
            .create_user(
                AdminCreateUserParams::new()
                    .email(email.clone())
                    .password("admin-test-pass123")
                    .email_confirm(true)
                    .user_metadata(json!({"role": "admin-test"})),
            )
            .await;
        assert!(user.is_ok(), "admin create_user failed: {:?}", user.err());
        let user = user.unwrap();
        assert_eq!(user.email.as_deref(), Some(email.as_str()));

        // Get by ID
        let fetched = admin.get_user_by_id(&user.id).await;
        assert!(
            fetched.is_ok(),
            "admin get_user_by_id failed: {:?}",
            fetched.err()
        );
        let fetched = fetched.unwrap();
        assert_eq!(fetched.id, user.id);

        // Update
        let updated = admin
            .update_user_by_id(
                &user.id,
                AdminUpdateUserParams::new().user_metadata(json!({"role": "updated"})),
            )
            .await;
        assert!(
            updated.is_ok(),
            "admin update_user_by_id failed: {:?}",
            updated.err()
        );
        let updated = updated.unwrap();
        let meta = updated.user_metadata.as_ref().unwrap();
        assert_eq!(meta.get("role").and_then(|v| v.as_str()), Some("updated"));

        // Delete
        let deleted = admin.delete_user(&user.id).await;
        assert!(
            deleted.is_ok(),
            "admin delete_user failed: {:?}",
            deleted.err()
        );

        // Verify deleted — get should fail
        let get_after_delete = admin.get_user_by_id(&user.id).await;
        assert!(get_after_delete.is_err());
    }

    // ─── Admin: List with pagination ───────────────────────

    #[tokio::test]
    async fn admin_list_users_paginated() {
        let admin_client = admin_auth_client();
        let admin = admin_client.admin();

        // Create a few users
        let mut user_ids = Vec::new();
        for i in 0..3 {
            let email = test_email(&format!("admin-list-{}", i));
            let user = create_test_user(&admin, &email, "password123456").await;
            user_ids.push(user.id);
        }

        // List with pagination
        let result = admin.list_users(Some(1), Some(2)).await;
        assert!(
            result.is_ok(),
            "admin list_users paginated failed: {:?}",
            result.err()
        );

        // Cleanup
        for id in &user_ids {
            cleanup_user(&admin, id).await;
        }
    }

    // ─── Full Flow: Sign up → Sign in → Get User → Update → Refresh → Sign out ───

    #[tokio::test]
    async fn full_auth_flow() {
        let auth = auth_client();
        let admin = admin_auth_client();
        let email = test_email("full-flow");
        let password = "password123456";

        // 1. Sign up
        let signup = auth.sign_up_with_email(&email, password).await;
        assert!(signup.is_ok(), "signup failed: {:?}", signup.err());
        let signup = signup.unwrap();

        let user_id = signup
            .session
            .as_ref()
            .map(|s| s.user.id.clone())
            .or_else(|| signup.user.as_ref().map(|u| u.id.clone()))
            .expect("No user in signup response");

        // 2. Sign in
        let session = auth.sign_in_with_password_email(&email, password).await;
        assert!(session.is_ok(), "signin failed: {:?}", session.err());
        let session = session.unwrap();

        // 3. Get user
        let user = auth.get_user(&session.access_token).await;
        assert!(user.is_ok(), "get_user failed: {:?}", user.err());
        let user = user.unwrap();
        assert_eq!(user.email.as_deref(), Some(email.as_str()));

        // 4. Update user metadata
        let updated = auth
            .update_user(
                &session.access_token,
                UpdateUserParams::new().data(json!({"test_key": "test_value"})),
            )
            .await;
        assert!(updated.is_ok(), "update_user failed: {:?}", updated.err());

        // 5. Refresh session
        let refreshed = auth.refresh_session(&session.refresh_token).await;
        assert!(refreshed.is_ok(), "refresh failed: {:?}", refreshed.err());

        // 6. Sign out
        let signout = auth.sign_out(&refreshed.unwrap().access_token).await;
        assert!(signout.is_ok(), "signout failed: {:?}", signout.err());

        // Cleanup
        cleanup_user(&admin.admin(), &user_id).await;
    }

    // ─── MFA: TOTP Enroll ─────────────────────────────────────

    #[tokio::test]
    async fn mfa_enroll_totp() {
        let auth = auth_client();
        let admin = admin_auth_client();
        let email = test_email("mfa-enroll");
        let password = "password123456";

        let user = create_test_user(&admin.admin(), &email, password).await;
        let session = auth
            .sign_in_with_password_email(&email, password)
            .await
            .unwrap();

        let factor = auth
            .mfa_enroll(
                &session.access_token,
                MfaEnrollParams::totp().friendly_name("Test TOTP"),
            )
            .await;
        assert!(factor.is_ok(), "mfa_enroll failed: {:?}", factor.err());

        let factor = factor.unwrap();
        assert!(!factor.id.is_empty());
        assert_eq!(factor.factor_type, "totp");
        assert!(factor.totp.is_some());
        let totp_info = factor.totp.unwrap();
        assert!(!totp_info.qr_code.is_empty());
        assert!(!totp_info.secret.is_empty());
        assert!(!totp_info.uri.is_empty());

        cleanup_user(&admin.admin(), &user.id).await;
    }

    // ─── MFA: TOTP Challenge ──────────────────────────────────

    #[tokio::test]
    async fn mfa_challenge_totp() {
        let auth = auth_client();
        let admin = admin_auth_client();
        let email = test_email("mfa-challenge");
        let password = "password123456";

        let user = create_test_user(&admin.admin(), &email, password).await;
        let session = auth
            .sign_in_with_password_email(&email, password)
            .await
            .unwrap();

        let factor = auth
            .mfa_enroll(&session.access_token, MfaEnrollParams::totp())
            .await
            .unwrap();

        let challenge = auth.mfa_challenge(&session.access_token, &factor.id).await;
        assert!(
            challenge.is_ok(),
            "mfa_challenge failed: {:?}",
            challenge.err()
        );

        let challenge = challenge.unwrap();
        assert!(!challenge.id.is_empty());

        cleanup_user(&admin.admin(), &user.id).await;
    }

    // ─── MFA: Full TOTP Flow (enroll → challenge → verify) ───

    #[tokio::test]
    async fn mfa_full_totp_flow() {
        use totp_rs::{Algorithm, Builder, Secret};

        let auth = auth_client();
        let admin = admin_auth_client();
        let email = test_email("mfa-flow");
        let password = "password123456";

        let user = create_test_user(&admin.admin(), &email, password).await;
        let session = auth
            .sign_in_with_password_email(&email, password)
            .await
            .unwrap();

        // 1. Enroll
        let factor = auth
            .mfa_enroll(&session.access_token, MfaEnrollParams::totp())
            .await
            .unwrap();
        let secret = factor.totp.as_ref().unwrap().secret.clone();

        // 2. Challenge
        let challenge = auth
            .mfa_challenge(&session.access_token, &factor.id)
            .await
            .unwrap();

        // 3. Generate TOTP code from the secret
        let secret_bytes = Secret::try_from_base32(&secret).unwrap();
        let totp = Builder::new()
            .with_algorithm(Algorithm::SHA1)
            .with_digits(6)
            .with_skew(1)
            .with_step_duration(30)
            .with_secret(secret_bytes)
            .build()
            .unwrap();
        let code = totp.generate_current().to_string();

        // 4. Verify
        let new_session = auth
            .mfa_verify(
                &session.access_token,
                &factor.id,
                MfaVerifyParams::new(&challenge.id, &code),
            )
            .await;
        assert!(
            new_session.is_ok(),
            "mfa_verify failed: {:?}",
            new_session.err()
        );

        let new_session = new_session.unwrap();
        assert!(!new_session.access_token.is_empty());

        cleanup_user(&admin.admin(), &user.id).await;
    }

    // ─── MFA: challenge_and_verify convenience ────────────────

    #[tokio::test]
    async fn mfa_challenge_and_verify() {
        use totp_rs::{Algorithm, Builder, Secret};

        let auth = auth_client();
        let admin = admin_auth_client();
        let email = test_email("mfa-cav");
        let password = "password123456";

        let user = create_test_user(&admin.admin(), &email, password).await;
        let session = auth
            .sign_in_with_password_email(&email, password)
            .await
            .unwrap();

        let factor = auth
            .mfa_enroll(&session.access_token, MfaEnrollParams::totp())
            .await
            .unwrap();
        let secret = factor.totp.as_ref().unwrap().secret.clone();

        // First verify to make factor "verified" status
        let challenge = auth
            .mfa_challenge(&session.access_token, &factor.id)
            .await
            .unwrap();
        let secret_bytes = Secret::try_from_base32(&secret).unwrap();
        let totp = Builder::new()
            .with_algorithm(Algorithm::SHA1)
            .with_digits(6)
            .with_skew(1)
            .with_step_duration(30)
            .with_secret(secret_bytes)
            .build()
            .unwrap();
        let code = totp.generate_current().to_string();
        let aal2_session = auth
            .mfa_verify(
                &session.access_token,
                &factor.id,
                MfaVerifyParams::new(&challenge.id, &code),
            )
            .await
            .unwrap();

        // Now use the convenience method with the AAL2 session
        // Need to wait a moment for TOTP time window to potentially rotate
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        let code2 = totp.generate_current().to_string();
        let result = auth
            .mfa_challenge_and_verify(&aal2_session.access_token, &factor.id, &code2)
            .await;
        assert!(
            result.is_ok(),
            "mfa_challenge_and_verify failed: {:?}",
            result.err()
        );

        cleanup_user(&admin.admin(), &user.id).await;
    }

    // ─── MFA: Unenroll ────────────────────────────────────────

    #[tokio::test]
    async fn mfa_unenroll() {
        let auth = auth_client();
        let admin = admin_auth_client();
        let email = test_email("mfa-unenroll");
        let password = "password123456";

        let user = create_test_user(&admin.admin(), &email, password).await;
        let session = auth
            .sign_in_with_password_email(&email, password)
            .await
            .unwrap();

        let factor = auth
            .mfa_enroll(&session.access_token, MfaEnrollParams::totp())
            .await
            .unwrap();

        let result = auth.mfa_unenroll(&session.access_token, &factor.id).await;
        assert!(result.is_ok(), "mfa_unenroll failed: {:?}", result.err());
        assert_eq!(result.unwrap().id, factor.id);

        cleanup_user(&admin.admin(), &user.id).await;
    }

    // ─── MFA: List Factors ────────────────────────────────────

    #[tokio::test]
    async fn mfa_list_factors() {
        let auth = auth_client();
        let admin = admin_auth_client();
        let email = test_email("mfa-list");
        let password = "password123456";

        let user = create_test_user(&admin.admin(), &email, password).await;
        let session = auth
            .sign_in_with_password_email(&email, password)
            .await
            .unwrap();

        // Enroll a TOTP factor
        auth.mfa_enroll(&session.access_token, MfaEnrollParams::totp())
            .await
            .unwrap();

        let factors = auth.mfa_list_factors(&session.access_token).await;
        assert!(
            factors.is_ok(),
            "mfa_list_factors failed: {:?}",
            factors.err()
        );

        // `totp` / `phone` hold verified factors only (auth-js parity); the
        // freshly enrolled, unverified factor shows up in `all`.
        let factors = factors.unwrap();
        assert_eq!(factors.totp.len(), 0);
        assert_eq!(factors.phone.len(), 0);
        assert_eq!(factors.all.len(), 1);
        assert_eq!(factors.all[0].status, "unverified");

        cleanup_user(&admin.admin(), &user.id).await;
    }

    // ─── MFA: Get AAL ────────────────────────────────────────

    #[tokio::test]
    async fn mfa_get_aal_before_and_after() {
        use totp_rs::{Algorithm, Builder, Secret};

        let auth = auth_client();
        let admin = admin_auth_client();
        let email = test_email("mfa-aal");
        let password = "password123456";

        let user = create_test_user(&admin.admin(), &email, password).await;
        let session = auth
            .sign_in_with_password_email(&email, password)
            .await
            .unwrap();

        // Before MFA: AAL1, next_level should be AAL1 (no verified factors)
        let aal = auth
            .mfa_get_authenticator_assurance_level(&session.access_token)
            .await;
        assert!(aal.is_ok(), "mfa_get_aal failed: {:?}", aal.err());
        let aal = aal.unwrap();
        assert_eq!(aal.current_level, Some(AuthenticatorAssuranceLevel::Aal1));
        assert_eq!(aal.next_level, Some(AuthenticatorAssuranceLevel::Aal1));

        // Enroll and verify a TOTP factor
        let factor = auth
            .mfa_enroll(&session.access_token, MfaEnrollParams::totp())
            .await
            .unwrap();
        let secret = factor.totp.as_ref().unwrap().secret.clone();
        let challenge = auth
            .mfa_challenge(&session.access_token, &factor.id)
            .await
            .unwrap();
        let secret_bytes = Secret::try_from_base32(&secret).unwrap();
        let totp = Builder::new()
            .with_algorithm(Algorithm::SHA1)
            .with_digits(6)
            .with_skew(1)
            .with_step_duration(30)
            .with_secret(secret_bytes)
            .build()
            .unwrap();
        let code = totp.generate_current().to_string();
        let aal2_session = auth
            .mfa_verify(
                &session.access_token,
                &factor.id,
                MfaVerifyParams::new(&challenge.id, &code),
            )
            .await
            .unwrap();

        // After MFA verify: should be AAL2
        let aal = auth
            .mfa_get_authenticator_assurance_level(&aal2_session.access_token)
            .await
            .unwrap();
        assert_eq!(aal.current_level, Some(AuthenticatorAssuranceLevel::Aal2));
        assert_eq!(aal.next_level, Some(AuthenticatorAssuranceLevel::Aal2));

        cleanup_user(&admin.admin(), &user.id).await;
    }

    // ─── SSO: Sign In (expect error — no SSO provider) ───────

    #[tokio::test]
    async fn sign_in_with_sso_no_provider() {
        let auth = auth_client();

        let result = auth
            .sign_in_with_sso(SsoSignInParams::domain("nonexistent-domain.com"))
            .await;
        // Should fail — no SSO provider configured locally
        assert!(result.is_err());
    }

    // ─── ID Token: Sign In (expect error — no provider) ──────

    #[tokio::test]
    async fn sign_in_with_id_token_no_provider() {
        let auth = auth_client();

        let result = auth
            .sign_in_with_id_token(SignInWithIdTokenParams::new("google", "fake-token"))
            .await;
        // Should fail — no Google provider configured locally
        assert!(result.is_err());
    }

    // ─── Identity: Unlink single identity (expect error) ──────

    #[tokio::test]
    async fn unlink_single_identity_fails() {
        let auth = auth_client();
        let admin = admin_auth_client();
        let email = test_email("unlink-id");
        let password = "password123456";

        let user = create_test_user(&admin.admin(), &email, password).await;
        let session = auth
            .sign_in_with_password_email(&email, password)
            .await
            .unwrap();

        // Get the user's identity
        let fetched = auth.get_user(&session.access_token).await.unwrap();
        let identities = fetched.identities.unwrap_or_default();
        assert!(
            !identities.is_empty(),
            "User should have at least one identity"
        );

        let identity_id = identities[0]
            .identity_id
            .as_deref()
            .unwrap_or(&identities[0].id);

        // Try to unlink the only identity — should fail
        let result = auth
            .unlink_identity(&session.access_token, identity_id)
            .await;
        assert!(result.is_err(), "Should fail to unlink single identity");

        cleanup_user(&admin.admin(), &user.id).await;
    }

    // ─── Resend: OTP for nonexistent email ────────────────────

    #[tokio::test]
    async fn resend_otp_nonexistent_email() {
        let auth = auth_client();

        // GoTrue doesn't reveal user existence, so this should succeed
        let result = auth
            .resend(ResendParams::email(
                "nonexistent@example.com",
                ResendType::Signup,
            ))
            .await;
        // May succeed or return a specific error — GoTrue behavior varies
        // Just verify it doesn't panic
        let _ = result;
    }

    // ─── Reauthenticate ───────────────────────────────────────

    #[tokio::test]
    async fn reauthenticate() {
        let auth = auth_client();
        let admin = admin_auth_client();
        let email = test_email("reauth");
        let password = "password123456";

        let user = create_test_user(&admin.admin(), &email, password).await;
        let session = auth
            .sign_in_with_password_email(&email, password)
            .await
            .unwrap();

        let result = auth.reauthenticate(&session.access_token).await;
        // Reauthenticate sends a nonce email. Should succeed for a signed-in user.
        assert!(result.is_ok(), "reauthenticate failed: {:?}", result.err());

        cleanup_user(&admin.admin(), &user.id).await;
    }

    // ─── Admin: MFA List Factors ──────────────────────────────

    #[tokio::test]
    async fn admin_mfa_list_factors() {
        let auth = auth_client();
        let admin = admin_auth_client();
        let email = test_email("admin-mfa-list");
        let password = "password123456";

        let user = create_test_user(&admin.admin(), &email, password).await;
        let session = auth
            .sign_in_with_password_email(&email, password)
            .await
            .unwrap();

        // Enroll a factor
        auth.mfa_enroll(&session.access_token, MfaEnrollParams::totp())
            .await
            .unwrap();

        // Admin list factors
        let factors = admin.admin().mfa_list_factors(&user.id).await;
        assert!(
            factors.is_ok(),
            "admin mfa_list_factors failed: {:?}",
            factors.err()
        );

        let factors = factors.unwrap();
        assert!(!factors.is_empty());
        assert_eq!(factors[0].factor_type, "totp");

        cleanup_user(&admin.admin(), &user.id).await;
    }

    // ─── Admin: MFA Delete Factor ─────────────────────────────

    #[tokio::test]
    async fn admin_mfa_delete_factor() {
        let auth = auth_client();
        let admin = admin_auth_client();
        let email = test_email("admin-mfa-del");
        let password = "password123456";

        let user = create_test_user(&admin.admin(), &email, password).await;
        let session = auth
            .sign_in_with_password_email(&email, password)
            .await
            .unwrap();

        // Enroll a factor
        let factor = auth
            .mfa_enroll(&session.access_token, MfaEnrollParams::totp())
            .await
            .unwrap();

        // Admin delete factor
        let result = admin.admin().mfa_delete_factor(&user.id, &factor.id).await;
        assert!(
            result.is_ok(),
            "admin mfa_delete_factor failed: {:?}",
            result.err()
        );

        // Verify factor was deleted
        let factors = admin.admin().mfa_list_factors(&user.id).await.unwrap();
        assert!(factors.is_empty());

        cleanup_user(&admin.admin(), &user.id).await;
    }

    // ─── OAuth: Admin Client CRUD ─────────────────────────────
    //
    // NOTE: Requires GoTrue v2.186.0+ with [auth.oauth_server] enabled = true in config.toml.

    #[tokio::test]
    async fn oauth_admin_create_client() {
        let admin = admin_auth_client();

        let params = CreateOAuthClientParams::new(
            "Test OAuth App",
            vec!["https://testapp.com/callback".to_string()],
        );
        let result = admin.admin().oauth_create_client(params).await;
        assert!(
            result.is_ok(),
            "oauth_create_client failed: {:?}",
            result.err()
        );

        let client = result.unwrap();
        assert_eq!(client.client_name, "Test OAuth App");
        assert!(!client.client_id.is_empty());
        assert!(client.client_secret.is_some());
        assert_eq!(client.redirect_uris, vec!["https://testapp.com/callback"]);

        // Cleanup
        let _ = admin.admin().oauth_delete_client(&client.client_id).await;
    }

    #[tokio::test]
    async fn oauth_admin_get_client() {
        let admin = admin_auth_client();

        let params = CreateOAuthClientParams::new(
            "Get Test App",
            vec!["https://gettest.com/callback".to_string()],
        );
        let created = admin.admin().oauth_create_client(params).await.unwrap();

        let fetched = admin.admin().oauth_get_client(&created.client_id).await;
        assert!(
            fetched.is_ok(),
            "oauth_get_client failed: {:?}",
            fetched.err()
        );

        let fetched = fetched.unwrap();
        assert_eq!(fetched.client_id, created.client_id);
        assert_eq!(fetched.client_name, "Get Test App");

        // Cleanup
        let _ = admin.admin().oauth_delete_client(&created.client_id).await;
    }

    #[tokio::test]
    async fn oauth_admin_list_clients() {
        let admin = admin_auth_client();

        let params = CreateOAuthClientParams::new(
            "List Test App",
            vec!["https://listtest.com/callback".to_string()],
        );
        let created = admin.admin().oauth_create_client(params).await.unwrap();

        let list = admin.admin().oauth_list_clients(None, None).await;
        assert!(list.is_ok(), "oauth_list_clients failed: {:?}", list.err());

        let list = list.unwrap();
        assert!(
            list.clients
                .iter()
                .any(|c| c.client_id == created.client_id),
            "Created client not found in list"
        );

        // Cleanup
        let _ = admin.admin().oauth_delete_client(&created.client_id).await;
    }

    #[tokio::test]
    async fn oauth_admin_update_client() {
        let admin = admin_auth_client();

        let params = CreateOAuthClientParams::new(
            "Update Test App",
            vec!["https://updatetest.com/callback".to_string()],
        );
        let created = admin.admin().oauth_create_client(params).await.unwrap();

        let update_params = UpdateOAuthClientParams::new().client_name("Updated App Name");
        let updated = admin
            .admin()
            .oauth_update_client(&created.client_id, update_params)
            .await;
        assert!(
            updated.is_ok(),
            "oauth_update_client failed: {:?}",
            updated.err()
        );

        let updated = updated.unwrap();
        assert_eq!(updated.client_name, "Updated App Name");
        assert_eq!(updated.client_id, created.client_id);

        // Cleanup
        let _ = admin.admin().oauth_delete_client(&created.client_id).await;
    }

    #[tokio::test]
    async fn oauth_admin_delete_client() {
        let admin = admin_auth_client();

        let params = CreateOAuthClientParams::new(
            "Delete Test App",
            vec!["https://deletetest.com/callback".to_string()],
        );
        let created = admin.admin().oauth_create_client(params).await.unwrap();

        let result = admin.admin().oauth_delete_client(&created.client_id).await;
        assert!(
            result.is_ok(),
            "oauth_delete_client failed: {:?}",
            result.err()
        );

        // Verify deleted — get should fail
        let get_after = admin.admin().oauth_get_client(&created.client_id).await;
        assert!(
            get_after.is_err(),
            "Expected error getting deleted OAuth client"
        );
    }

    #[tokio::test]
    async fn oauth_admin_regenerate_secret() {
        let admin = admin_auth_client();

        let params = CreateOAuthClientParams::new(
            "Regen Secret App",
            vec!["https://regensecret.com/callback".to_string()],
        );
        let created = admin.admin().oauth_create_client(params).await.unwrap();
        let original_secret = created.client_secret.clone();

        let regenerated = admin
            .admin()
            .oauth_regenerate_client_secret(&created.client_id)
            .await;
        assert!(
            regenerated.is_ok(),
            "oauth_regenerate_client_secret failed: {:?}",
            regenerated.err()
        );

        let regenerated = regenerated.unwrap();
        assert_eq!(regenerated.client_id, created.client_id);
        // Secret should have changed
        assert_ne!(regenerated.client_secret, original_secret);

        // Cleanup
        let _ = admin.admin().oauth_delete_client(&created.client_id).await;
    }

    // ─── OAuth: Full Client Lifecycle ─────────────────────────

    #[tokio::test]
    async fn oauth_full_client_lifecycle() {
        let admin = admin_auth_client();

        // 1. Create
        let params = CreateOAuthClientParams::new(
            "Lifecycle App",
            vec!["https://lifecycle.com/callback".to_string()],
        )
        .client_uri("https://lifecycle.com");
        let created = admin.admin().oauth_create_client(params).await.unwrap();
        assert!(!created.client_id.is_empty());

        // 2. List → verify appears
        let list = admin.admin().oauth_list_clients(None, None).await.unwrap();
        assert!(list
            .clients
            .iter()
            .any(|c| c.client_id == created.client_id));

        // 3. Get → verify match
        let fetched = admin
            .admin()
            .oauth_get_client(&created.client_id)
            .await
            .unwrap();
        assert_eq!(fetched.client_name, "Lifecycle App");

        // 4. Update
        let update_params = UpdateOAuthClientParams::new()
            .client_name("Lifecycle App v2")
            .logo_uri("https://lifecycle.com/logo.png");
        let updated = admin
            .admin()
            .oauth_update_client(&created.client_id, update_params)
            .await
            .unwrap();
        assert_eq!(updated.client_name, "Lifecycle App v2");

        // 5. Regenerate secret
        let original_secret = created.client_secret.clone();
        let regen = admin
            .admin()
            .oauth_regenerate_client_secret(&created.client_id)
            .await
            .unwrap();
        assert_ne!(regen.client_secret, original_secret);

        // 6. Delete
        let deleted = admin.admin().oauth_delete_client(&created.client_id).await;
        assert!(deleted.is_ok());

        // Verify gone
        let gone = admin.admin().oauth_get_client(&created.client_id).await;
        assert!(gone.is_err());
    }

    // ─── OAuth: User Consent (error cases) ────────────────────

    #[tokio::test]
    async fn oauth_list_grants_empty() {
        let auth = auth_client();
        let admin = admin_auth_client();
        let email = test_email("oauth-grants");
        let password = "password123456";

        let user = create_test_user(&admin.admin(), &email, password).await;
        let session = auth
            .sign_in_with_password_email(&email, password)
            .await
            .unwrap();

        let grants = auth.oauth_list_grants(&session.access_token).await;
        assert!(
            grants.is_ok(),
            "oauth_list_grants failed: {:?}",
            grants.err()
        );

        let grants = grants.unwrap();
        assert!(grants.is_empty(), "Expected empty grants for new user");

        cleanup_user(&admin.admin(), &user.id).await;
    }

    #[tokio::test]
    async fn oauth_get_authorization_details_invalid() {
        let auth = auth_client();
        let admin = admin_auth_client();
        let email = test_email("oauth-auth-det");
        let password = "password123456";

        let user = create_test_user(&admin.admin(), &email, password).await;
        let session = auth
            .sign_in_with_password_email(&email, password)
            .await
            .unwrap();

        let result = auth
            .oauth_get_authorization_details(&session.access_token, "nonexistent-auth-id")
            .await;
        assert!(
            result.is_err(),
            "Expected error for invalid authorization ID"
        );

        cleanup_user(&admin.admin(), &user.id).await;
    }

    #[tokio::test]
    async fn oauth_approve_authorization_invalid() {
        let auth = auth_client();
        let admin = admin_auth_client();
        let email = test_email("oauth-approve");
        let password = "password123456";

        let user = create_test_user(&admin.admin(), &email, password).await;
        let session = auth
            .sign_in_with_password_email(&email, password)
            .await
            .unwrap();

        let result = auth
            .oauth_approve_authorization(&session.access_token, "nonexistent-auth-id")
            .await;
        assert!(
            result.is_err(),
            "Expected error for invalid authorization ID"
        );

        cleanup_user(&admin.admin(), &user.id).await;
    }

    #[tokio::test]
    async fn oauth_deny_authorization_invalid() {
        let auth = auth_client();
        let admin = admin_auth_client();
        let email = test_email("oauth-deny");
        let password = "password123456";

        let user = create_test_user(&admin.admin(), &email, password).await;
        let session = auth
            .sign_in_with_password_email(&email, password)
            .await
            .unwrap();

        let result = auth
            .oauth_deny_authorization(&session.access_token, "nonexistent-auth-id")
            .await;
        assert!(
            result.is_err(),
            "Expected error for invalid authorization ID"
        );

        cleanup_user(&admin.admin(), &user.id).await;
    }

    #[tokio::test]
    async fn oauth_revoke_grant_nonexistent() {
        let auth = auth_client();
        let admin = admin_auth_client();
        let email = test_email("oauth-revoke");
        let password = "password123456";

        let user = create_test_user(&admin.admin(), &email, password).await;
        let session = auth
            .sign_in_with_password_email(&email, password)
            .await
            .unwrap();

        // Revoking a non-existent grant — GoTrue may return success or error
        let result = auth
            .oauth_revoke_grant(&session.access_token, "nonexistent-client-id")
            .await;
        // Just verify it doesn't panic; behavior varies by GoTrue version
        let _ = result;

        cleanup_user(&admin.admin(), &user.id).await;
    }

    // ─── OAuth Client-Side Flow (Phase 9) ────────────────────

    #[tokio::test]
    async fn oauth_get_openid_configuration() {
        let auth = auth_client();

        let config = auth.oauth_get_openid_configuration().await;
        assert!(
            config.is_ok(),
            "oauth_get_openid_configuration failed: {:?}",
            config.err()
        );

        let config = config.unwrap();
        assert!(!config.issuer.is_empty());
        assert!(!config.authorization_endpoint.is_empty());
        assert!(!config.token_endpoint.is_empty());
        assert!(!config.jwks_uri.is_empty());
        assert!(config.scopes_supported.contains(&"openid".to_string()));
    }

    #[tokio::test]
    async fn oauth_get_jwks() {
        let auth = auth_client();

        let jwks = auth.oauth_get_jwks().await;
        assert!(jwks.is_ok(), "oauth_get_jwks failed: {:?}", jwks.err());

        let jwks = jwks.unwrap();
        assert!(!jwks.keys.is_empty(), "JWKS should have at least one key");
        let key = &jwks.keys[0];
        assert!(!key.kty.is_empty());
    }

    #[tokio::test]
    async fn oauth_get_userinfo() {
        let auth = auth_client();
        let admin = admin_auth_client();
        let email = test_email("oauth-userinfo");
        let password = "password123456";

        let user = create_test_user(&admin.admin(), &email, password).await;
        let session = auth
            .sign_in_with_password_email(&email, password)
            .await
            .unwrap();

        let userinfo = auth.oauth_get_userinfo(&session.access_token).await;
        assert!(
            userinfo.is_ok(),
            "oauth_get_userinfo failed: {:?}",
            userinfo.err()
        );

        let userinfo = userinfo.unwrap();
        // Should contain the user's sub (subject) claim
        assert!(
            userinfo.get("sub").is_some(),
            "userinfo should have 'sub' claim"
        );
        assert_eq!(userinfo["sub"].as_str().unwrap(), user.id);

        cleanup_user(&admin.admin(), &user.id).await;
    }

    #[tokio::test]
    async fn oauth_build_authorize_url_integration() {
        let auth = auth_client();
        let admin = admin_auth_client();

        // Create an OAuth client to use in the URL
        let params = CreateOAuthClientParams::new(
            "URL Test App",
            vec!["https://urltest.com/callback".to_string()],
        );
        let client = admin.admin().oauth_create_client(params).await.unwrap();

        // Generate PKCE pair and build authorize URL
        let pkce = AuthClient::generate_pkce_pair();
        let url_params =
            OAuthAuthorizeUrlParams::new(&client.client_id, "https://urltest.com/callback")
                .scope("openid")
                .state("test-state-123")
                .pkce(&pkce.challenge);

        let url = auth.build_oauth_authorize_url(&url_params);
        assert!(url.contains(&client.client_id));
        assert!(url.contains("response_type=code"));
        assert!(url.contains("scope=openid"));
        assert!(url.contains("state=test-state-123"));
        assert!(url.contains("code_challenge="));
        assert!(url.contains("code_challenge_method=S256"));

        // Cleanup
        let _ = admin.admin().oauth_delete_client(&client.client_id).await;
    }

    #[tokio::test]
    async fn oauth_token_exchange_invalid_code() {
        let auth = auth_client();
        let admin = admin_auth_client();

        // Create an OAuth client
        let params = CreateOAuthClientParams::new(
            "Token Exchange Test App",
            vec!["https://tokentest.com/callback".to_string()],
        );
        let client = admin.admin().oauth_create_client(params).await.unwrap();

        // Try to exchange an invalid code — should fail
        let exchange_params = OAuthTokenExchangeParams::new(
            "invalid-code",
            "https://tokentest.com/callback",
            &client.client_id,
        )
        .client_secret(client.client_secret.as_deref().unwrap_or(""));
        let result = auth.oauth_token_exchange(exchange_params).await;
        assert!(result.is_err(), "Expected error for invalid code");

        // Cleanup
        let _ = admin.admin().oauth_delete_client(&client.client_id).await;
    }

    #[tokio::test]
    async fn oauth_token_refresh_invalid() {
        let auth = auth_client();

        // Try to refresh with invalid token — should fail
        let result = auth
            .oauth_token_refresh("nonexistent-client", "invalid-refresh-token", None)
            .await;
        assert!(result.is_err(), "Expected error for invalid refresh token");
    }

    #[allow(deprecated)] // oauth_revoke_token is deprecated (no such endpoint)
    #[tokio::test]
    async fn oauth_revoke_token_invalid() {
        let auth = auth_client();

        // Revoking an invalid token — GoTrue may succeed silently or return error
        let result = auth
            .oauth_revoke_token("invalid-token", Some("access_token"))
            .await;
        // Just verify it doesn't panic
        let _ = result;
    }

    #[tokio::test]
    async fn oauth_pkce_full_flow_setup() {
        // This tests the full setup of a PKCE-based OAuth flow:
        // 1. Create OAuth client (admin)
        // 2. Generate PKCE pair
        // 3. Build authorize URL
        // 4. Verify the URL is well-formed
        // (We can't complete the flow without a browser to follow the redirect)
        let auth = auth_client();
        let admin = admin_auth_client();

        // 1. Create OAuth client
        let params = CreateOAuthClientParams::new(
            "PKCE Flow Test App",
            vec!["https://pkcetest.com/callback".to_string()],
        )
        .scope("openid");
        let client = admin.admin().oauth_create_client(params).await.unwrap();
        assert!(client.client_secret.is_some());

        // 2. Generate PKCE pair
        let pkce = AuthClient::generate_pkce_pair();
        assert_eq!(pkce.verifier.as_str().len(), 43);
        assert_eq!(pkce.challenge.as_str().len(), 43);

        // 3. Build authorize URL
        let url_params =
            OAuthAuthorizeUrlParams::new(&client.client_id, "https://pkcetest.com/callback")
                .scope("openid")
                .state("pkce-test-state")
                .pkce(&pkce.challenge);
        let authorize_url = auth.build_oauth_authorize_url(&url_params);

        // 4. Verify URL structure
        let parsed = url::Url::parse(&authorize_url).expect("Should be a valid URL");
        let query_pairs: std::collections::HashMap<_, _> =
            parsed.query_pairs().into_owned().collect();
        assert_eq!(query_pairs["client_id"], client.client_id);
        assert_eq!(query_pairs["redirect_uri"], "https://pkcetest.com/callback");
        assert_eq!(query_pairs["response_type"], "code");
        assert_eq!(query_pairs["scope"], "openid");
        assert_eq!(query_pairs["state"], "pkce-test-state");
        assert_eq!(query_pairs["code_challenge"], pkce.challenge.as_str());
        assert_eq!(query_pairs["code_challenge_method"], "S256");

        // Cleanup
        let _ = admin.admin().oauth_delete_client(&client.client_id).await;
    }

    // ─── Phase 10: get_user_identities ──────────────────────

    #[tokio::test]
    async fn get_user_identities() {
        let auth = auth_client();
        let admin_client = admin_auth_client();
        let admin = admin_client.admin();
        let email = test_email("identities");
        let password = "test-password-123!";

        let user = create_test_user(&admin, &email, password).await;

        // Sign in to get a token
        let session = auth
            .sign_in_with_password_email(&email, password)
            .await
            .expect("sign_in_with_password_email failed");

        // Get identities
        let identities = auth
            .get_user_identities(&session.access_token)
            .await
            .expect("get_user_identities failed");

        // Should have at least one identity (email)
        assert!(
            !identities.is_empty(),
            "Expected at least one identity for email user"
        );
        assert!(
            identities.iter().any(|id| id.provider == "email"),
            "Expected an 'email' identity provider, got: {:?}",
            identities.iter().map(|id| &id.provider).collect::<Vec<_>>()
        );

        cleanup_user(&admin, &user.id).await;
    }
}

// ─── Session State Management Integration Tests ─────────────────

mod session_management {
    use super::*;

    #[tokio::test]
    async fn test_sign_in_stores_session() {
        let auth = auth_client();
        let admin_auth = admin_auth_client();
        let admin = admin_auth.admin();

        let email = test_email("session-store");
        let password = "TestPassword123!";
        let user = create_test_user(&admin, &email, password).await;

        // Before sign-in, no session
        assert!(auth.get_session().await.unwrap().is_none());

        // Sign in
        let session = auth
            .sign_in_with_password_email(&email, password)
            .await
            .expect("sign_in_with_password_email failed");

        // After sign-in, session should be stored
        let stored = auth
            .get_session()
            .await
            .expect("get_session failed")
            .expect("Expected stored session");
        assert_eq!(stored.access_token, session.access_token);
        assert_eq!(stored.user.id, user.id);

        cleanup_user(&admin, &user.id).await;
    }

    #[tokio::test]
    async fn test_get_session_user() {
        let auth = auth_client();
        let admin_auth = admin_auth_client();
        let admin = admin_auth.admin();

        let email = test_email("session-user");
        let password = "TestPassword123!";
        let user = create_test_user(&admin, &email, password).await;

        // No session → error
        let err = auth.get_session_user().await;
        assert!(err.is_err());

        // Sign in
        auth.sign_in_with_password_email(&email, password)
            .await
            .expect("sign_in failed");

        // Now get_session_user should work
        let fetched_user = auth
            .get_session_user()
            .await
            .expect("get_session_user failed");
        assert_eq!(fetched_user.id, user.id);
        assert_eq!(fetched_user.email.as_deref(), Some(email.as_str()));

        cleanup_user(&admin, &user.id).await;
    }

    #[tokio::test]
    async fn test_refresh_current_session() {
        let auth = auth_client();
        let admin_auth = admin_auth_client();
        let admin = admin_auth.admin();

        let email = test_email("session-refresh");
        let password = "TestPassword123!";
        let user = create_test_user(&admin, &email, password).await;

        // Sign in
        let original = auth
            .sign_in_with_password_email(&email, password)
            .await
            .expect("sign_in failed");

        // Refresh current session
        let refreshed = auth
            .refresh_current_session()
            .await
            .expect("refresh_current_session failed");

        // New token should be different
        assert_ne!(refreshed.access_token, original.access_token);

        // Stored session should be updated
        let stored = auth
            .get_session()
            .await
            .expect("get_session failed")
            .expect("Expected stored session");
        assert_eq!(stored.access_token, refreshed.access_token);

        cleanup_user(&admin, &user.id).await;
    }

    #[tokio::test]
    async fn test_sign_out_current() {
        let auth = auth_client();
        let admin_auth = admin_auth_client();
        let admin = admin_auth.admin();

        let email = test_email("session-signout");
        let password = "TestPassword123!";
        let user = create_test_user(&admin, &email, password).await;

        // Sign in
        auth.sign_in_with_password_email(&email, password)
            .await
            .expect("sign_in failed");
        assert!(auth.get_session().await.unwrap().is_some());

        // Sign out using stored session
        auth.sign_out_current()
            .await
            .expect("sign_out_current failed");

        // Session should be cleared
        assert!(auth.get_session().await.unwrap().is_none());

        cleanup_user(&admin, &user.id).await;
    }

    #[tokio::test]
    async fn test_event_stream_sign_in_out() {
        let auth = auth_client();
        let admin_auth = admin_auth_client();
        let admin = admin_auth.admin();

        let email = test_email("session-events");
        let password = "TestPassword123!";
        let user = create_test_user(&admin, &email, password).await;

        let mut sub = auth.on_auth_state_change();
        let timeout = std::time::Duration::from_secs(5);

        // Sign in → expect SignedIn event
        let session = auth
            .sign_in_with_password_email(&email, password)
            .await
            .expect("sign_in failed");

        // The first event of every subscription is the initial session.
        let event = tokio::time::timeout(timeout, sub.next())
            .await
            .expect("Timed out waiting for InitialSession event")
            .expect("Channel closed");
        assert_eq!(event.event, AuthChangeEvent::InitialSession);
        assert!(event.session.is_some());

        let event = tokio::time::timeout(timeout, sub.next())
            .await
            .expect("Timed out waiting for SignedIn event")
            .expect("Channel closed");
        assert_eq!(event.event, AuthChangeEvent::SignedIn);
        assert!(event.session.is_some());

        // Sign out → expect SignedOut event
        auth.sign_out(&session.access_token)
            .await
            .expect("sign_out failed");

        let event = tokio::time::timeout(timeout, sub.next())
            .await
            .expect("Timed out waiting for SignedOut event")
            .expect("Channel closed");
        assert_eq!(event.event, AuthChangeEvent::SignedOut);
        assert!(event.session.is_none());

        cleanup_user(&admin, &user.id).await;
    }

    #[tokio::test]
    async fn test_refresh_emits_token_refreshed() {
        let auth = auth_client();
        let admin_auth = admin_auth_client();
        let admin = admin_auth.admin();

        let email = test_email("session-refresh-event");
        let password = "TestPassword123!";
        let user = create_test_user(&admin, &email, password).await;

        // Sign in first (consume the SignedIn event)
        let session = auth
            .sign_in_with_password_email(&email, password)
            .await
            .expect("sign_in failed");

        // Now subscribe and refresh
        let mut sub = auth.on_auth_state_change();
        let timeout = std::time::Duration::from_secs(5);

        auth.refresh_session(&session.refresh_token)
            .await
            .expect("refresh_session failed");

        let event = tokio::time::timeout(timeout, sub.next())
            .await
            .expect("Timed out waiting for InitialSession")
            .expect("Channel closed");
        assert_eq!(event.event, AuthChangeEvent::InitialSession);

        let event = tokio::time::timeout(timeout, sub.next())
            .await
            .expect("Timed out waiting for TokenRefreshed")
            .expect("Channel closed");
        assert_eq!(event.event, AuthChangeEvent::TokenRefreshed);
        assert!(event.session.is_some());

        cleanup_user(&admin, &user.id).await;
    }

    #[tokio::test]
    async fn test_set_session_and_use() {
        let auth = auth_client();
        let admin_auth = admin_auth_client();
        let admin = admin_auth.admin();

        let email = test_email("session-setuse");
        let password = "TestPassword123!";
        let user = create_test_user(&admin, &email, password).await;

        // Sign in with a separate client to get a valid session
        let auth2 = auth_client();
        let session = auth2
            .sign_in_with_password_email(&email, password)
            .await
            .expect("sign_in failed");

        // Set the session on a fresh client; the tokens are validated with GoTrue.
        let set = auth
            .set_session(&session.access_token, &session.refresh_token)
            .await
            .expect("set_session failed");
        assert_eq!(set.user.id, user.id);
        assert_eq!(set.refresh_token, session.refresh_token);

        // The stored session should be usable
        let fetched_user = auth
            .get_session_user()
            .await
            .expect("get_session_user failed after set_session");
        assert_eq!(fetched_user.id, user.id);

        cleanup_user(&admin, &user.id).await;
    }

    #[tokio::test]
    async fn test_no_session_error() {
        let auth = auth_client();

        // get_session_user without sign-in
        let err = auth.get_session_user().await;
        assert!(matches!(err, Err(AuthError::NoSession)));

        // refresh_current_session without sign-in
        let err = auth.refresh_current_session().await;
        assert!(matches!(err, Err(AuthError::NoSession)));

        // sign_out_current without sign-in
        let err = auth.sign_out_current().await;
        assert!(matches!(err, Err(AuthError::NoSession)));
    }
}

// ─── 0.4.1: auth option variants (require local Supabase) ──────

mod options_0_4_1 {
    use super::*;
    use std::sync::Arc;
    use supabase_client_auth::{
        AuthClientOptions, AuthErrorCode, FlowType, MemoryStore, OtpType, ResetPasswordOptions,
        SessionStore, UpdateUserOptions, VerifyOtpOptions, VerifyOtpParams,
    };

    /// Mailpit (`[local_smtp]` in supabase/config.toml).
    fn mailpit_url() -> String {
        std::env::var("MAILPIT_URL")
            .or_else(|_| std::env::var("INBUCKET_URL"))
            .unwrap_or_else(|_| "http://127.0.0.1:64324".to_string())
    }

    /// Wait (up to 15 s) for a mail to `to` in Mailpit and return its text
    /// and HTML bodies concatenated.
    async fn wait_for_mail(to: &str) -> String {
        let http = reqwest::Client::new();
        let base = mailpit_url();
        for _ in 0..30 {
            let search: serde_json::Value = match http
                .get(
                    url::Url::parse_with_params(
                        &format!("{base}/api/v1/search"),
                        &[("query", format!("to:\"{to}\""))],
                    )
                    .unwrap(),
                )
                .send()
                .await
            {
                Ok(resp) => resp.json().await.unwrap_or_default(),
                Err(_) => serde_json::Value::Null,
            };
            if let Some(id) = search["messages"]
                .as_array()
                .and_then(|m| m.first())
                .and_then(|m| m["ID"].as_str())
            {
                let msg: serde_json::Value = http
                    .get(format!("{base}/api/v1/message/{id}"))
                    .send()
                    .await
                    .expect("mailpit message fetch failed")
                    .json()
                    .await
                    .expect("mailpit message decode failed");
                return format!(
                    "{}\n{}",
                    msg["Text"].as_str().unwrap_or_default(),
                    msg["HTML"].as_str().unwrap_or_default()
                );
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
        panic!("no mail to {to} arrived in Mailpit at {base}");
    }

    #[tokio::test]
    async fn reset_password_for_email_with_redirect() {
        let auth = auth_client();
        let admin = admin_auth_client();
        let email = test_email("reset-opts");
        let user = create_test_user(&admin.admin(), &email, "password123456").await;

        let redirect = "http://127.0.0.1:3000/reset-done";
        let result = auth
            .reset_password_for_email_with_options(
                &email,
                ResetPasswordOptions::new().redirect_to(redirect),
            )
            .await;
        if let Err(e) = &result {
            cleanup_user(&admin.admin(), &user.id).await;
            panic!("reset_password_for_email_with_options failed: {e:?}");
        }

        // The recovery link in the mail carries the redirect.
        let body = wait_for_mail(&email).await;
        cleanup_user(&admin.admin(), &user.id).await;
        assert!(
            body.contains("reset-done"),
            "recovery mail does not carry redirect_to {redirect}: {body}"
        );
    }

    #[tokio::test]
    async fn verify_otp_with_options_bad_token() {
        let auth = auth_client();
        let admin = admin_auth_client();
        let email = test_email("verify-opts");
        let user = create_test_user(&admin.admin(), &email, "password123456").await;

        let result = auth
            .verify_otp_with_options(
                VerifyOtpParams::email(&email, "000000", OtpType::Email),
                VerifyOtpOptions::new().redirect_to("http://127.0.0.1:3000/verified"),
            )
            .await;
        cleanup_user(&admin.admin(), &user.id).await;

        let err = result.expect_err("a wrong OTP must be rejected");
        // GoTrue answers 403 `otp_expired` ("Token has expired or is invalid")
        // for an unknown token.
        assert_eq!(
            err.error_code(),
            Some(&AuthErrorCode::OtpExpired),
            "unexpected error: {err:?}"
        );
    }

    #[tokio::test]
    async fn update_user_email_change_pkce() {
        let store = Arc::new(MemoryStore::default());
        let auth = AuthClient::with_options(
            &supabase_url(),
            &anon_key(),
            AuthClientOptions::new()
                .flow_type(FlowType::Pkce)
                .storage(Arc::clone(&store)),
        )
        .expect("Failed to create PKCE AuthClient");
        let admin = admin_auth_client();
        let email = test_email("pkce-email-old");
        let new_email = test_email("pkce-email-new");
        let password = "password123456";
        let user = create_test_user(&admin.admin(), &email, password).await;

        let session = auth
            .sign_in_with_password_email(&email, password)
            .await
            .expect("sign in failed");
        let verifier_key = format!("{}-code-verifier", auth.storage_key());
        assert!(store.get_item(&verifier_key).await.unwrap().is_none());

        let result = auth
            .update_user_with_options(
                &session.access_token,
                UpdateUserParams::new().email(new_email.clone()),
                UpdateUserOptions::new().email_redirect_to("http://127.0.0.1:3000/email-changed"),
            )
            .await;
        let stored_verifier = store.get_item(&verifier_key).await.unwrap();
        let mail = match &result {
            Ok(_) => Some(wait_for_mail(&new_email).await),
            Err(_) => None,
        };
        cleanup_user(&admin.admin(), &user.id).await;

        let updated = result.expect("update_user_with_options (PKCE email change) failed");
        // double_confirm_changes = true: the change waits for confirmation,
        // so the address is unchanged for now.
        assert_eq!(updated.email.as_deref(), Some(email.as_str()));
        assert!(
            stored_verifier.is_some(),
            "PKCE verifier was not stored under {verifier_key}"
        );
        let mail = mail.unwrap();
        assert!(
            mail.contains("email-changed"),
            "email-change mail does not carry the redirect: {mail}"
        );
    }
}

// ─── Managed OAuth grant (OAuth 2.1 server, `[auth.oauth_server]`) ──────────

mod managed_oauth_grant {
    use super::*;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use supabase_client_auth::{
        ManagedOAuthGrant, OAuthClientAuth, OAuthGrantEvent, OAuthTokenExchangeParams, OAuthTokens,
    };

    const REDIRECT_URI: &str = "https://managed-grant.example/cb";

    /// A confidential OAuth client registered through the crate's admin API
    /// with `method` (`None`: GoTrue's default). Returns
    /// `(client_id, client_secret, registered method)`.
    async fn create_client(method: Option<OAuthClientAuth>) -> (String, String, OAuthClientAuth) {
        let admin = admin_auth_client();
        let mut params =
            CreateOAuthClientParams::new("Managed grant test", vec![REDIRECT_URI.to_string()]);
        if let Some(method) = method {
            params = params.token_endpoint_auth_method(method);
        }
        let client = admin
            .admin()
            .oauth_create_client(params)
            .await
            .expect("create OAuth client");
        let registered = client.client_auth().expect("a known auth method");
        (
            client.client_id.clone(),
            client.client_secret.clone().expect("a confidential client"),
            registered,
        )
    }

    /// Run the authorization-code flow as `user_token`'s user: `/authorize`
    /// (which redirects to the consent page with an `authorization_id`),
    /// read the details, approve, and return the code from the redirect.
    async fn authorize(
        auth: &AuthClient,
        user_token: &str,
        client_id: &str,
        challenge: &str,
    ) -> String {
        let authorize_url = auth.build_oauth_authorize_url(
            &OAuthAuthorizeUrlParams::new(client_id, REDIRECT_URI)
                .code_challenge(challenge, "S256"),
        );
        let resp = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap()
            .get(authorize_url)
            .send()
            .await
            .expect("GET /oauth/authorize");
        let location = resp
            .headers()
            .get("location")
            .unwrap_or_else(|| panic!("no redirect from /oauth/authorize: {}", resp.status()))
            .to_str()
            .unwrap()
            .to_string();
        let authorization_id = url::Url::parse(&location)
            .unwrap()
            .query_pairs()
            .find(|(k, _)| k == "authorization_id")
            .map(|(_, v)| v.into_owned())
            .unwrap_or_else(|| panic!("no authorization_id in {location}"));
        // Reading the details binds the authorization to the user.
        auth.oauth_get_authorization_details(user_token, &authorization_id)
            .await
            .expect("authorization details");
        let redirect = auth
            .oauth_approve_authorization(user_token, &authorization_id)
            .await
            .expect("approve authorization");
        url::Url::parse(&redirect.redirect_url)
            .unwrap()
            .query_pairs()
            .find(|(k, _)| k == "code")
            .map(|(_, v)| v.into_owned())
            .unwrap_or_else(|| panic!("no code in {}", redirect.redirect_url))
    }

    /// `POST /oauth/token` with `refresh_token`, bypassing every client-side
    /// guard. Returns the status and the error code header.
    async fn raw_refresh(
        client_id: &str,
        secret: &str,
        refresh_token: &str,
    ) -> (u16, Option<String>) {
        // `client_secret_basic` (the client's registered method). GoTrue's
        // ids and secrets need no form-urlencoding.
        let resp = reqwest::Client::new()
            .post(format!("{}/auth/v1/oauth/token", supabase_url()))
            .basic_auth(client_id, Some(secret))
            .form(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh_token),
            ])
            .send()
            .await
            .unwrap();
        let code = resp
            .headers()
            .get("x-sb-error-code")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        (resp.status().as_u16(), code)
    }

    /// The whole lifecycle against the live OAuth server: code exchange into
    /// a grant, a persisted rotation, the stateless guard refusing the
    /// rotated token locally, the server rejecting a raw replay, and a
    /// revoked grant observed as `Revoked`.
    #[tokio::test]
    async fn managed_grant_rotates_guards_and_observes_revocation() {
        let auth = auth_client();
        let admin = admin_auth_client();
        let email = test_email("managed-grant");
        let password = "test-password-123!";
        let user = create_test_user(&admin.admin(), &email, password).await;
        let session = auth
            .sign_in_with_password_email(&email, password)
            .await
            .expect("sign in");
        // GoTrue's default method, which the grant also defaults to.
        let (client_id, secret, registered) = create_client(None).await;
        assert_eq!(registered, OAuthClientAuth::Basic);

        let pkce = AuthClient::generate_pkce_pair();
        let code = authorize(
            &auth,
            &session.access_token,
            &client_id,
            pkce.challenge.as_str(),
        )
        .await;

        let saved: Arc<Mutex<Vec<OAuthTokens>>> = Arc::default();
        let grant = ManagedOAuthGrant::from_code_exchange(
            &auth,
            OAuthTokenExchangeParams::new(&code, REDIRECT_URI, &client_id)
                .client_secret(&secret)
                .pkce_verifier(&pkce.verifier),
        )
        .await
        .expect("code exchange")
        .persist({
            let saved = saved.clone();
            move |tokens: OAuthTokens| {
                saved.lock().unwrap().push(tokens);
                async { Ok::<(), std::convert::Infallible>(()) }
            }
        })
        .build()
        .unwrap();
        let mut changes = grant.on_change();
        let first = grant.tokens().await.expect("tokens");
        let rt0 = first.refresh_token.clone();
        assert_eq!(grant.access_token().await.unwrap(), first.access_token);

        // 1. A forced refresh rotates the refresh token, persisted first.
        grant.invalidate();
        let at1 = grant.access_token().await.expect("refresh");
        let second = grant.tokens().await.unwrap();
        assert_eq!(second.access_token, at1);
        assert_ne!(second.refresh_token, rt0, "GoTrue rotates on refresh");
        assert_eq!(
            saved
                .lock()
                .unwrap()
                .last()
                .map(|t| t.refresh_token.clone()),
            Some(second.refresh_token.clone())
        );
        match tokio::time::timeout(Duration::from_secs(5), changes.next()).await {
            Ok(Some(OAuthGrantEvent::TokenRefreshed(t))) => {
                assert_eq!(t.refresh_token, second.refresh_token)
            }
            other => panic!("expected TokenRefreshed, got {other:?}"),
        }

        // Rotate once more: GoTrue tolerates the parent of the current
        // token (a client whose response was lost retries with it), so the
        // replay below uses a token two steps behind.
        grant.invalidate();
        grant.access_token().await.expect("second refresh");
        let third = grant.tokens().await.unwrap();
        assert_ne!(third.refresh_token, second.refresh_token);
        let _ = tokio::time::timeout(Duration::from_secs(5), changes.next()).await;

        // 2. The stateless fn on the same client refuses the rotated tokens
        //    locally (the grant was built from `auth`, so its guard knows).
        for spent in [&rt0, &second.refresh_token] {
            let err = auth
                .oauth_token_refresh(&client_id, spent, Some(&secret))
                .await
                .unwrap_err();
            assert!(matches!(err, AuthError::RefreshTokenAlreadyUsed), "{err:?}");
        }

        // 3. Bypassing the guard: a token two steps behind, outside the
        //    reuse interval (`refresh_token_reuse_interval = 10` in
        //    supabase/config.toml), is rejected by GoTrue.
        tokio::time::sleep(Duration::from_secs(11)).await;
        let (status, code) = raw_refresh(&client_id, &secret, &rt0).await;
        assert_eq!(status, 400);
        assert_eq!(code.as_deref(), Some("refresh_token_already_used"));

        // Whether the replay also ended the grant's session depends on the
        // GoTrue version (the local one keeps the newer token valid); the
        // grant copes with both.
        grant.invalidate();
        match grant.access_token().await {
            Ok(_) => assert!(!grant.is_revoked()),
            Err(AuthError::GrantRevoked { .. }) => assert!(grant.is_revoked()),
            Err(other) => panic!("unexpected error after the replay: {other:?}"),
        }
        // Drain the refresh / revoke event of that call.
        let _ = tokio::time::timeout(Duration::from_secs(5), changes.next()).await;

        // 4. The user revokes the grant: the next refresh is rejected for
        //    good and the grant observes it.
        if !grant.is_revoked() {
            auth.oauth_revoke_grant(&session.access_token, &client_id)
                .await
                .expect("revoke grant");
            grant.invalidate();
            let err = grant.access_token().await.unwrap_err();
            assert!(matches!(err, AuthError::GrantRevoked { .. }), "{err:?}");
            match tokio::time::timeout(Duration::from_secs(5), changes.next()).await {
                Ok(Some(OAuthGrantEvent::Revoked { reason })) => assert!(
                    matches!(&*reason, AuthError::GrantRevoked { .. }),
                    "{reason:?}"
                ),
                other => panic!("expected Revoked, got {other:?}"),
            }
        }
        assert!(grant.is_revoked());
        assert!(grant.tokens().await.is_none());
        assert!(matches!(
            grant.access_token().await,
            Err(AuthError::GrantRevoked { .. })
        ));

        let _ = admin.admin().oauth_delete_client(&client_id).await;
        cleanup_user(&admin.admin(), &user.id).await;
    }

    /// A `client_secret_post` client: the grant and the stateless functions
    /// with `Post`; and the same client used with the wrong method fails
    /// client authentication, which keeps the grant (not revoked).
    #[tokio::test]
    async fn post_client_and_client_auth_failures() {
        let auth = auth_client();
        let admin = admin_auth_client();
        let email = test_email("managed-grant-post");
        let password = "test-password-123!";
        let user = create_test_user(&admin.admin(), &email, password).await;
        let session = auth
            .sign_in_with_password_email(&email, password)
            .await
            .expect("sign in");
        let (client_id, secret, registered) = create_client(Some(OAuthClientAuth::Post)).await;
        assert_eq!(registered, OAuthClientAuth::Post);

        let pkce = AuthClient::generate_pkce_pair();
        let code = authorize(
            &auth,
            &session.access_token,
            &client_id,
            pkce.challenge.as_str(),
        )
        .await;
        let grant = ManagedOAuthGrant::from_code_exchange(
            &auth,
            OAuthTokenExchangeParams::new(&code, REDIRECT_URI, &client_id)
                .client_secret(&secret)
                .pkce_verifier(&pkce.verifier)
                .client_auth(OAuthClientAuth::Post),
        )
        .await
        .expect("code exchange with client_secret_post")
        .build()
        .unwrap();
        let rt0 = grant.tokens().await.unwrap().refresh_token;
        grant.invalidate();
        grant
            .access_token()
            .await
            .expect("refresh with client_secret_post");
        let current = grant.tokens().await.unwrap();
        assert_ne!(current.refresh_token, rt0);

        // The same tokens through a grant using the wrong method: GoTrue
        // rejects the client authentication; the grant keeps its tokens.
        let wrong = ManagedOAuthGrant::builder(supabase_url(), &client_id)
            .client_secret(&secret)
            .client_auth(OAuthClientAuth::Basic)
            .tokens(current.clone())
            .build()
            .unwrap();
        wrong.invalidate();
        let err = wrong.access_token().await.unwrap_err();
        assert!(
            matches!(
                err,
                AuthError::OAuthClientAuthFailed {
                    status: Some(400),
                    ..
                }
            ),
            "{err:?}"
        );
        assert!(!wrong.is_revoked());
        assert_eq!(
            wrong.tokens().await.unwrap().refresh_token,
            current.refresh_token
        );
        // The rejected request did not spend the token: the right method
        // still refreshes with it (stateless, legacy form body = post).
        let refreshed = auth
            .oauth_token_refresh(&client_id, &current.refresh_token, Some(&secret))
            .await
            .expect("stateless refresh with client_secret_post");
        assert!(refreshed.refresh_token.is_some());

        let _ = admin.admin().oauth_delete_client(&client_id).await;
        cleanup_user(&admin.admin(), &user.id).await;
    }
}
