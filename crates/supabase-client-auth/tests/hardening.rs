//! Offline hardening tests for `supabase-client-auth`, driven through the
//! public API against a `wiremock` GoTrue.
//!
//! Every test pins the exact request (method, path, query, body, `apikey`
//! and `Authorization` headers) and the exact result, so a change to either
//! side of the wire is caught. No Supabase stack and no sleeps are needed.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use supabase_client_auth::*;
use wiremock::matchers::{any, method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

const ANON: &str = "anon-key";
const SERVICE: &str = "service-key";

// ─── Helpers ─────────────────────────────────────────────────

fn client(s: &MockServer) -> AuthClient {
    AuthClient::new(&s.uri(), ANON).unwrap()
}

fn pkce_client(s: &MockServer, store: Arc<MemoryStore>) -> AuthClient {
    AuthClient::with_options(
        &s.uri(),
        ANON,
        AuthClientOptions::new()
            .storage(store)
            .storage_key("app")
            .flow_type(FlowType::Pkce),
    )
    .unwrap()
}

/// Answer every request with `status` and the JSON `body`.
async fn respond_all(s: &MockServer, status: u16, body: Value) {
    Mock::given(any())
        .respond_with(ResponseTemplate::new(status).set_body_json(body))
        .mount(s)
        .await;
}

/// Answer `verb path` with `status` and the JSON `body`.
async fn respond(s: &MockServer, verb: &str, p: &str, status: u16, body: Value) {
    Mock::given(method(verb))
        .and(path(p))
        .respond_with(ResponseTemplate::new(status).set_body_json(body))
        .mount(s)
        .await;
}

async fn requests(s: &MockServer) -> Vec<Request> {
    s.received_requests().await.unwrap()
}

/// The one request `s` received (fails if there were more or none).
async fn single(s: &MockServer) -> Request {
    let mut all = requests(s).await;
    assert_eq!(
        all.len(),
        1,
        "expected exactly one request, got {:?}",
        all.iter()
            .map(|r| format!("{} {}", r.method, r.url))
            .collect::<Vec<_>>()
    );
    all.remove(0)
}

fn query(r: &Request) -> Vec<(String, String)> {
    r.url.query_pairs().into_owned().collect()
}

fn header(r: &Request, name: &str) -> Option<String> {
    r.headers.get(name).map(|v| v.to_str().unwrap().to_string())
}

fn body(r: &Request) -> Value {
    if r.body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&r.body).unwrap()
    }
}

fn form(r: &Request) -> Vec<(String, String)> {
    url::form_urlencoded::parse(&r.body).into_owned().collect()
}

/// Assert method, path, the full query (in order), `apikey` and
/// `Authorization` of `r`.
fn assert_req(r: &Request, verb: &str, p: &str, q: &[(&str, &str)], bearer: Option<&str>) {
    assert_eq!(r.method.as_str(), verb, "method of {}", r.url);
    assert_eq!(r.url.path(), p);
    let want: Vec<(String, String)> = q
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    assert_eq!(query(r), want, "query of {}", r.url);
    assert_eq!(header(r, "apikey").as_deref(), Some(ANON));
    assert_eq!(
        header(r, "authorization"),
        bearer.map(|b| format!("Bearer {b}")),
        "authorization of {} {}",
        r.method,
        r.url
    );
}

fn user_json(id: &str) -> Value {
    json!({"id": id, "email": "a@b.c", "aud": "authenticated", "role": "authenticated"})
}

fn session_json(access: &str) -> Value {
    json!({
        "access_token": access,
        "refresh_token": format!("rt-{access}"),
        "expires_in": 3600,
        "token_type": "bearer",
        "user": user_json("u1"),
    })
}

fn b64url(bytes: impl AsRef<[u8]>) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn jwt(header: Value, claims: Value) -> String {
    format!(
        "{}.{}.{}",
        b64url(header.to_string()),
        b64url(claims.to_string()),
        b64url("sig")
    )
}

fn hs256(claims: Value) -> String {
    jwt(json!({"alg": "HS256", "typ": "JWT"}), claims)
}

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

fn api_err(e: AuthError) -> (u16, String, Option<AuthErrorCode>) {
    match e {
        AuthError::Api {
            status,
            message,
            error_code,
            ..
        } => (status, message, error_code),
        other => panic!("expected AuthError::Api, got {other:?}"),
    }
}

fn invalid_input(e: AuthError) -> String {
    match e {
        AuthError::InvalidInput(m) => m,
        other => panic!("expected AuthError::InvalidInput, got {other:?}"),
    }
}

fn invalid_token(e: AuthError) -> String {
    match e {
        AuthError::InvalidToken(m) => m,
        other => panic!("expected AuthError::InvalidToken, got {other:?}"),
    }
}

fn storage_err(e: AuthError) -> String {
    match e {
        AuthError::Storage(m) => m,
        other => panic!("expected AuthError::Storage, got {other:?}"),
    }
}

fn oauth_client_json(id: &str) -> Value {
    json!({
        "client_id": id, "client_name": "App", "client_secret": "sec",
        "client_type": "confidential", "token_endpoint_auth_method": "client_secret_basic",
        "registration_type": "manual", "redirect_uris": ["https://app/cb"],
        "grant_types": ["authorization_code"], "response_types": ["code"],
        "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-02T00:00:00Z"
    })
}

/// A session store whose reads and/or writes can be switched to fail.
#[derive(Default)]
struct FlakyStore {
    fail_get: AtomicBool,
    fail_set: AtomicBool,
    inner: MemoryStore,
}

impl SessionStore for FlakyStore {
    fn get_item<'a>(&'a self, key: &'a str) -> StoreFuture<'a, Option<String>> {
        Box::pin(async move {
            if self.fail_get.load(Ordering::SeqCst) {
                return Err(AuthError::Storage("get failed".into()));
            }
            self.inner.get_item(key).await
        })
    }

    fn set_item<'a>(&'a self, key: &'a str, value: &'a str) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            if self.fail_set.load(Ordering::SeqCst) {
                return Err(AuthError::Storage("set failed".into()));
            }
            self.inner.set_item(key, value).await
        })
    }

    fn remove_item<'a>(&'a self, key: &'a str) -> StoreFuture<'a, ()> {
        self.inner.remove_item(key)
    }
}

// ─── Error mapping ───────────────────────────────────────────

#[tokio::test]
async fn weak_password_error_maps_code_message_and_status() {
    let s = MockServer::start().await;
    respond_all(
        &s,
        422,
        json!({
            "code": 422, "error_code": "weak_password",
            "msg": "Password should be at least 8 characters.",
            "weak_password": {"reasons": ["length"]}
        }),
    )
    .await;
    let err = client(&s)
        .sign_up(SignUpParams::email("a@b.c", "short"))
        .await
        .unwrap_err();
    assert_eq!(err.status(), Some(422));
    assert_eq!(err.error_code(), Some(&AuthErrorCode::WeakPassword));
    assert_eq!(
        err.to_string(),
        "Auth API error (422): Password should be at least 8 characters."
    );
    assert_eq!(
        err.weak_password_reasons(),
        Some(&["length".to_string()][..])
    );
    // The code is the error's source.
    let source = std::error::Error::source(&err).expect("error code as source");
    assert_eq!(source.to_string(), "weak_password");
}

fn weak_password_body() -> Value {
    json!({
        "code": 422, "error_code": "weak_password",
        "msg": "Password is known to be weak and easy to guess",
        "weak_password": {"reasons": ["length", "characters", "pwned"]}
    })
}

fn assert_weak_password(err: &AuthError) {
    assert_eq!(err.status(), Some(422));
    assert_eq!(err.error_code(), Some(&AuthErrorCode::WeakPassword));
    assert_eq!(
        err.weak_password_reasons(),
        Some(&["length".to_string(), "characters".into(), "pwned".into()][..])
    );
    match err {
        AuthError::Api {
            weak_password: Some(wp),
            ..
        } => assert_eq!(wp.reasons, ["length", "characters", "pwned"]),
        other => panic!("expected AuthError::Api with weak_password, got {other:?}"),
    }
}

#[tokio::test]
async fn weak_password_reasons_on_sign_up_update_user_and_admin() {
    let s = MockServer::start().await;
    respond_all(&s, 422, weak_password_body()).await;
    let a = client(&s);
    let err = a
        .sign_up(SignUpParams::phone("+15550001", "123"))
        .await
        .unwrap_err();
    assert_weak_password(&err);
    let err = a
        .update_user("jwt", UpdateUserParams::new().password("123"))
        .await
        .unwrap_err();
    assert_weak_password(&err);
    let admin = a.admin_with_key(SERVICE);
    let err = admin
        .create_user(AdminCreateUserParams::new().email("a@b.c").password("123"))
        .await
        .unwrap_err();
    assert_weak_password(&err);
    let err = admin
        .update_user_by_id("u1", AdminUpdateUserParams::new().password("123"))
        .await
        .unwrap_err();
    assert_weak_password(&err);
}

#[tokio::test]
async fn weak_password_reasons_edge_shapes() {
    // `weak_password` code without the object: empty reasons (supabase-js `|| []`).
    let s = MockServer::start().await;
    respond_all(
        &s,
        422,
        json!({"error_code": "weak_password", "msg": "weak"}),
    )
    .await;
    let err = client(&s)
        .sign_up(SignUpParams::email("a@b.c", "x"))
        .await
        .unwrap_err();
    assert_eq!(err.error_code(), Some(&AuthErrorCode::WeakPassword));
    assert_eq!(err.weak_password_reasons(), Some(&[][..]));

    // Older GoTrue: the object but no error code still means weak_password.
    let s = MockServer::start().await;
    respond_all(
        &s,
        422,
        json!({"code": 422, "msg": "weak", "weak_password": {"reasons": ["length"]}}),
    )
    .await;
    let err = client(&s)
        .sign_up(SignUpParams::email("a@b.c", "x"))
        .await
        .unwrap_err();
    assert_eq!(err.error_code(), Some(&AuthErrorCode::WeakPassword));
    assert_eq!(
        err.weak_password_reasons(),
        Some(&["length".to_string()][..])
    );

    // A malformed object is ignored; the rest of the body still decodes.
    let s = MockServer::start().await;
    respond_all(
        &s,
        422,
        json!({"msg": "bad", "weak_password": {"reasons": [1, 2]}}),
    )
    .await;
    let err = client(&s)
        .sign_up(SignUpParams::email("a@b.c", "x"))
        .await
        .unwrap_err();
    assert_eq!(api_err(err), (422, "bad".to_string(), None));

    // Any other error has no reasons.
    let s = MockServer::start().await;
    respond_all(
        &s,
        422,
        json!({"error_code": "same_password", "msg": "same", "weak_password": {"reasons": ["length"]}}),
    )
    .await;
    let err = client(&s)
        .update_user("jwt", UpdateUserParams::new().password("x"))
        .await
        .unwrap_err();
    assert_eq!(err.error_code(), Some(&AuthErrorCode::SamePassword));
    assert_eq!(err.weak_password_reasons(), None);
    assert_eq!(AuthError::NoSession.weak_password_reasons(), None);
    assert_eq!(
        AuthError::api(422, "m", Some(AuthErrorCode::WeakPassword)).weak_password_reasons(),
        Some(&[][..])
    );
    assert_eq!(AuthError::api(400, "m", None).weak_password_reasons(), None);
}

#[tokio::test]
async fn string_code_is_used_when_error_code_is_absent() {
    let s = MockServer::start().await;
    respond_all(
        &s,
        429,
        json!({"code": "over_email_send_rate_limit", "message": "email rate limit exceeded"}),
    )
    .await;
    let err = client(&s)
        .sign_in_with_otp_email("a@b.c")
        .await
        .unwrap_err();
    assert_eq!(
        api_err(err),
        (
            429,
            "email rate limit exceeded".to_string(),
            Some(AuthErrorCode::Unknown(
                "over_email_send_rate_limit".to_string()
            ))
        )
    );
}

#[tokio::test]
async fn over_request_rate_limit_is_a_known_code() {
    let s = MockServer::start().await;
    respond_all(
        &s,
        429,
        json!({"code": 429, "error_code": "over_request_rate_limit", "msg": "Request rate limit reached"}),
    )
    .await;
    let err = client(&s)
        .sign_in_with_password_email("a@b.c", "pw")
        .await
        .unwrap_err();
    assert_eq!(
        api_err(err),
        (
            429,
            "Request rate limit reached".to_string(),
            Some(AuthErrorCode::OverRequestRateLimit)
        )
    );
}

#[tokio::test]
async fn oauth_style_error_uses_description_and_error_as_code() {
    let s = MockServer::start().await;
    respond_all(
        &s,
        400,
        json!({"error": "invalid_grant", "error_description": "Invalid login credentials"}),
    )
    .await;
    let err = client(&s)
        .sign_in_with_password_email("a@b.c", "pw")
        .await
        .unwrap_err();
    assert_eq!(
        api_err(err),
        (
            400,
            "Invalid login credentials".to_string(),
            Some(AuthErrorCode::Unknown("invalid_grant".to_string()))
        )
    );
}

#[tokio::test]
async fn bare_error_without_description_has_no_code() {
    let s = MockServer::start().await;
    respond_all(&s, 401, json!({"error": "unauthorized", "code": 401})).await;
    let err = client(&s).get_user("jwt").await.unwrap_err();
    assert_eq!(api_err(err), (401, "unauthorized".to_string(), None));
}

#[tokio::test]
async fn message_precedence_is_msg_then_message_then_description_then_error() {
    let cases = [
        (
            json!({"msg": "m1", "message": "m2", "error_description": "m3", "error": "m4"}),
            "m1",
        ),
        (
            json!({"message": "m2", "error_description": "m3", "error": "m4"}),
            "m2",
        ),
        (json!({"error_description": "m3", "error": "m4"}), "m3"),
        (json!({"error": "m4"}), "m4"),
        (json!({}), "Unknown error"),
    ];
    for (body_json, want) in cases {
        let s = MockServer::start().await;
        respond_all(&s, 403, body_json.clone()).await;
        let err = client(&s).reauthenticate("jwt").await.unwrap_err();
        let (status, message, _) = api_err(err);
        assert_eq!(status, 403);
        assert_eq!(message, want, "body {body_json}");
    }
}

#[tokio::test]
async fn non_json_and_non_object_error_bodies_fall_back_to_the_status() {
    for (status, raw) in [
        (502u16, "<html>Bad Gateway</html>"),
        (400, "[1, 2, 3]"),
        (500, ""),
        (404, "\"not found\""),
    ] {
        let s = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(status).set_body_string(raw))
            .mount(&s)
            .await;
        let err = client(&s).get_user("jwt").await.unwrap_err();
        assert_eq!(
            api_err(err),
            (status, format!("HTTP {status}"), None),
            "body {raw:?}"
        );
    }
}

#[tokio::test]
async fn oversized_error_body_is_truncated_not_parsed() {
    let s = MockServer::start().await;
    // Valid JSON, but longer than the 64 KiB error-body cap: only a prefix
    // is read, which no longer parses.
    let huge = format!(r#"{{"msg": "{}"}}"#, "x".repeat(70 * 1024));
    Mock::given(any())
        .respond_with(ResponseTemplate::new(400).set_body_string(huge))
        .mount(&s)
        .await;
    let err = client(&s).get_user("jwt").await.unwrap_err();
    assert_eq!(api_err(err), (400, "HTTP 400".to_string(), None));
}

#[tokio::test]
async fn error_code_null_with_numeric_code_is_none() {
    let s = MockServer::start().await;
    respond_all(
        &s,
        422,
        json!({"code": 422, "error_code": null, "msg": "nope"}),
    )
    .await;
    let err = client(&s).get_user("jwt").await.unwrap_err();
    assert_eq!(api_err(err), (422, "nope".to_string(), None));
}

#[test]
fn every_known_error_code_round_trips() {
    let all = [
        ("invalid_credentials", AuthErrorCode::InvalidCredentials),
        ("user_not_found", AuthErrorCode::UserNotFound),
        ("user_already_exists", AuthErrorCode::UserAlreadyExists),
        ("email_not_confirmed", AuthErrorCode::EmailNotConfirmed),
        ("phone_not_confirmed", AuthErrorCode::PhoneNotConfirmed),
        ("session_not_found", AuthErrorCode::SessionNotFound),
        (
            "refresh_token_not_found",
            AuthErrorCode::RefreshTokenNotFound,
        ),
        ("otp_expired", AuthErrorCode::OtpExpired),
        ("otp_disabled", AuthErrorCode::OtpDisabled),
        ("weak_password", AuthErrorCode::WeakPassword),
        ("same_password", AuthErrorCode::SamePassword),
        ("validation_failed", AuthErrorCode::ValidationFailed),
        (
            "over_request_rate_limit",
            AuthErrorCode::OverRequestRateLimit,
        ),
        (
            "mfa_factor_name_conflict",
            AuthErrorCode::MfaFactorNameConflict,
        ),
        ("mfa_factor_not_found", AuthErrorCode::MfaFactorNotFound),
        ("mfa_challenge_expired", AuthErrorCode::MfaChallengeExpired),
        (
            "mfa_verification_failed",
            AuthErrorCode::MfaVerificationFailed,
        ),
        (
            "mfa_verification_rejected",
            AuthErrorCode::MfaVerificationRejected,
        ),
        (
            "mfa_ip_address_mismatch",
            AuthErrorCode::MfaIpAddressMismatch,
        ),
        ("mfa_enroll_not_enabled", AuthErrorCode::MfaEnrollNotEnabled),
        ("mfa_verify_not_enabled", AuthErrorCode::MfaVerifyNotEnabled),
        ("sso_provider_not_found", AuthErrorCode::SsoProviderNotFound),
        (
            "sso_domain_already_exists",
            AuthErrorCode::SsoDomainAlreadyExists,
        ),
        (
            "identity_already_exists",
            AuthErrorCode::IdentityAlreadyExists,
        ),
        ("identity_not_found", AuthErrorCode::IdentityNotFound),
        (
            "manual_linking_disabled",
            AuthErrorCode::ManualLinkingDisabled,
        ),
        (
            "single_identity_not_deletable",
            AuthErrorCode::SingleIdentityNotDeletable,
        ),
        ("oauth_client_not_found", AuthErrorCode::OAuthClientNotFound),
        (
            "oauth_client_already_exists",
            AuthErrorCode::OAuthClientAlreadyExists,
        ),
        ("oauth_invalid_grant", AuthErrorCode::OAuthInvalidGrant),
    ];
    let mut seen = std::collections::HashSet::new();
    for (s, code) in all {
        assert_eq!(AuthErrorCode::from(s), code, "{s}");
        assert_eq!(code.as_str(), s);
        assert_eq!(code.to_string(), s);
        assert!(seen.insert(code.as_str().to_string()), "duplicate {s}");
    }
    let unknown = AuthErrorCode::from("brand_new_code");
    assert_eq!(unknown, AuthErrorCode::Unknown("brand_new_code".into()));
    assert_eq!(unknown.as_str(), "brand_new_code");
}

#[test]
fn non_api_errors_have_no_status_or_code() {
    for err in [
        AuthError::NoSession,
        AuthError::SessionExpired,
        AuthError::PkceVerifierMissing,
        AuthError::InvalidInput("x".into()),
        AuthError::Storage("x".into()),
    ] {
        assert_eq!(err.status(), None, "{err}");
        assert_eq!(err.error_code(), None, "{err}");
    }
    assert_eq!(
        AuthError::PkceVerifierMissing.to_string(),
        "PKCE code verifier not found in session storage"
    );
    assert_eq!(
        AuthError::Storage("disk full".into()).to_string(),
        "Session storage error: disk full"
    );
    let api = AuthError::api(400, "m", None);
    assert!(std::error::Error::source(&api).is_none());
}

// ─── Client construction ─────────────────────────────────────

#[test]
fn construction_rejects_bad_urls_keys_and_storage_keys() {
    assert!(matches!(
        AuthClient::new("not a url", ANON),
        Err(AuthError::UrlParse(_))
    ));
    match AuthClient::new("mailto:someone", ANON) {
        Err(AuthError::InvalidConfig(m)) => {
            assert!(m.contains("cannot be used as a base URL"), "{m}")
        }
        other => panic!("expected InvalidConfig, got {other:?}"),
    }
    match AuthClient::new("http://localhost:54321", "bad\nkey") {
        Err(AuthError::InvalidConfig(m)) => assert!(m.contains("Invalid API key header"), "{m}"),
        other => panic!("expected InvalidConfig, got {other:?}"),
    }
    match AuthClient::with_options(
        "http://localhost:54321",
        ANON,
        AuthClientOptions::new().storage_key(""),
    ) {
        Err(AuthError::InvalidConfig(m)) => assert_eq!(m, "storage_key must not be empty"),
        other => panic!("expected InvalidConfig, got {other:?}"),
    }
}

#[test]
fn base_url_and_default_storage_key() {
    let a = AuthClient::new("https://abcd.supabase.co/", ANON).unwrap();
    assert_eq!(a.base_url().as_str(), "https://abcd.supabase.co/auth/v1");
    assert_eq!(a.storage_key(), "sb-abcd-auth-token");
    assert_eq!(a.flow_type(), FlowType::Implicit);
    let local = AuthClient::new("http://127.0.0.1:54321", ANON).unwrap();
    assert_eq!(local.storage_key(), "sb-127-auth-token");
}

// ─── Admin API ───────────────────────────────────────────────

#[tokio::test]
async fn admin_list_users_without_paging_sends_no_query() {
    let s = MockServer::start().await;
    respond_all(
        &s,
        200,
        json!({"users": [user_json("u1")], "aud": "authenticated"}),
    )
    .await;
    let a = client(&s);
    let list = a
        .admin_with_key(SERVICE)
        .list_users(None, None)
        .await
        .unwrap();
    assert_req(
        &single(&s).await,
        "GET",
        "/auth/v1/admin/users",
        &[],
        Some(SERVICE),
    );
    assert_eq!(list.users.len(), 1);
    assert_eq!(list.users[0].id, "u1");
    assert_eq!(list.aud.as_deref(), Some("authenticated"));
    assert_eq!(list.total, None);
}

#[tokio::test]
async fn admin_list_users_per_page_only() {
    let s = MockServer::start().await;
    respond_all(&s, 200, json!({"users": []})).await;
    client(&s)
        .admin_with_key(SERVICE)
        .list_users(None, Some(5))
        .await
        .unwrap();
    assert_req(
        &single(&s).await,
        "GET",
        "/auth/v1/admin/users",
        &[("per_page", "5")],
        Some(SERVICE),
    );
}

#[tokio::test]
async fn admin_list_users_page_only() {
    let s = MockServer::start().await;
    respond_all(&s, 200, json!({"users": []})).await;
    client(&s)
        .admin_with_key(SERVICE)
        .list_users(Some(3), None)
        .await
        .unwrap();
    assert_req(
        &single(&s).await,
        "GET",
        "/auth/v1/admin/users",
        &[("page", "3")],
        Some(SERVICE),
    );
}

#[tokio::test]
async fn admin_list_users_reads_pagination_headers() {
    let s = MockServer::start().await;
    let base = format!("{}/auth/v1/admin/users", s.uri());
    Mock::given(any())
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("x-total-count", "120")
                .insert_header(
                    "link",
                    format!(
                        "<{base}?page=3&per_page=50>; rel=\"next\", <{base}?page=3&per_page=50>; rel=\"last\""
                    )
                    .as_str(),
                )
                .set_body_json(json!({"users": [], "aud": "authenticated"})),
        )
        .mount(&s)
        .await;
    let list = client(&s)
        .admin_with_key(SERVICE)
        .list_users(Some(2), Some(50))
        .await
        .unwrap();
    assert_eq!(list.next_page, Some(3));
    assert_eq!(list.last_page, Some(3));
    assert_eq!(list.total, Some(120));
}

/// `list_users` against a server answering with `headers` and `body`.
async fn list_users_with(headers: &[(&str, &str)], body: Value) -> AdminUserListResponse {
    let s = MockServer::start().await;
    let mut tpl = ResponseTemplate::new(200).set_body_json(body);
    for (k, v) in headers {
        tpl = tpl.insert_header(*k, *v);
    }
    Mock::given(any()).respond_with(tpl).mount(&s).await;
    client(&s)
        .admin_with_key(SERVICE)
        .list_users(Some(1), Some(50))
        .await
        .unwrap()
}

#[tokio::test]
async fn admin_list_users_total_without_link_header() {
    let list = list_users_with(&[("x-total-count", "7")], json!({"users": []})).await;
    assert_eq!(list.total, Some(7));
    assert_eq!(list.next_page, None);
    assert_eq!(list.last_page, None);
}

#[tokio::test]
async fn admin_list_users_only_next_link() {
    let list = list_users_with(
        &[(
            "link",
            "</auth/v1/admin/users?page=2&per_page=50>; rel=\"next\"",
        )],
        json!({"users": []}),
    )
    .await;
    assert_eq!(list.next_page, Some(2));
    assert_eq!(list.last_page, None);
    assert_eq!(list.total, None);
}

#[tokio::test]
async fn admin_list_users_multi_digit_pages_and_param_order() {
    let list = list_users_with(
        &[(
            "link",
            "<http://x/admin/users?per_page=10&page=12>; rel=\"next\", <http://x/admin/users?per_page=10&page=340>; rel=\"last\"",
        )],
        json!({"users": []}),
    )
    .await;
    assert_eq!(list.next_page, Some(12));
    assert_eq!(list.last_page, Some(340));
}

#[tokio::test]
async fn admin_list_users_ignores_malformed_pagination_headers() {
    let list = list_users_with(
        &[
            ("x-total-count", "lots"),
            (
                "link",
                "garbage, <http://x/u?page=abc>; rel=\"next\", <http://x/u?per_page=5>; rel=\"last\", <http://x/u?page=4>; rel=\"prev\", http://x/u?page=9; rel=\"next\"",
            ),
        ],
        json!({"users": []}),
    )
    .await;
    assert_eq!(list.next_page, None);
    assert_eq!(list.last_page, None);
    assert_eq!(list.total, None);
}

#[tokio::test]
async fn admin_list_users_falls_back_to_body_pagination() {
    let list = list_users_with(
        &[("x-total-count", "99")],
        json!({"users": [], "nextPage": 2, "lastPage": 5, "total": 10}),
    )
    .await;
    // Headers win; body fields fill what the headers lack.
    assert_eq!(list.total, Some(99));
    assert_eq!(list.next_page, Some(2));
    assert_eq!(list.last_page, Some(5));
}

#[tokio::test]
async fn admin_errors_map_gotrue_codes() {
    let s = MockServer::start().await;
    respond_all(
        &s,
        403,
        json!({"code": 403, "error_code": "not_admin", "msg": "User not allowed"}),
    )
    .await;
    let a = client(&s);
    let admin = a.admin_with_key(SERVICE);
    let err = admin.list_users(None, None).await.unwrap_err();
    assert_eq!(
        api_err(err),
        (
            403,
            "User not allowed".to_string(),
            Some(AuthErrorCode::Unknown("not_admin".into()))
        )
    );
    let err = admin.get_user_by_id("u1").await.unwrap_err();
    assert_eq!(err.status(), Some(403));
    let err = admin.mfa_list_factors("u1").await.unwrap_err();
    assert_eq!(err.status(), Some(403));
    let err = admin.oauth_list_clients(None, None).await.unwrap_err();
    assert_eq!(err.status(), Some(403));
    let err = admin
        .generate_link(GenerateLinkParams::new(GenerateLinkType::Signup, "a@b.c"))
        .await
        .unwrap_err();
    assert_eq!(err.status(), Some(403));
    assert_eq!(requests(&s).await.len(), 5);
}

#[tokio::test]
async fn admin_without_explicit_key_uses_the_api_key_as_bearer() {
    let s = MockServer::start().await;
    respond_all(&s, 200, user_json("u9")).await;
    let a = client(&s);
    let u = a.admin().get_user_by_id("u9").await.unwrap();
    assert_eq!(u.id, "u9");
    assert_req(
        &single(&s).await,
        "GET",
        "/auth/v1/admin/users/u9",
        &[],
        Some(ANON),
    );
}

#[tokio::test]
async fn admin_invite_with_redirect_sends_it_as_query() {
    let s = MockServer::start().await;
    respond_all(&s, 200, user_json("inv")).await;
    let a = client(&s);
    let u = a
        .admin_with_key(SERVICE)
        .invite_user_by_email("inv@b.c", Some("https://app/welcome?x=1"))
        .await
        .unwrap();
    assert_eq!(u.id, "inv");
    let r = single(&s).await;
    assert_req(
        &r,
        "POST",
        "/auth/v1/invite",
        &[("redirect_to", "https://app/welcome?x=1")],
        Some(SERVICE),
    );
    assert_eq!(body(&r), json!({"email": "inv@b.c"}));
}

#[tokio::test]
async fn admin_create_and_update_user_errors() {
    let s = MockServer::start().await;
    respond_all(
        &s,
        422,
        json!({"code": 422, "error_code": "email_exists", "msg": "A user with this email address has already been registered"}),
    )
    .await;
    let a = client(&s);
    let admin = a.admin_with_key(SERVICE);
    let err = admin
        .create_user(
            AdminCreateUserParams::new()
                .email("dup@b.c")
                .phone_confirm(false)
                .ban_duration("none"),
        )
        .await
        .unwrap_err();
    assert_eq!(
        api_err(err),
        (
            422,
            "A user with this email address has already been registered".to_string(),
            Some(AuthErrorCode::Unknown("email_exists".into()))
        )
    );
    let r = single(&s).await;
    assert_req(&r, "POST", "/auth/v1/admin/users", &[], Some(SERVICE));
    assert_eq!(
        body(&r),
        json!({"email": "dup@b.c", "phone_confirm": false, "ban_duration": "none"})
    );

    let err = admin
        .update_user_by_id(
            "u1",
            AdminUpdateUserParams::new()
                .phone("+15550001")
                .password("new-pass"),
        )
        .await
        .unwrap_err();
    assert_eq!(err.status(), Some(422));
    let all = requests(&s).await;
    assert_eq!(all.len(), 2);
    assert_req(
        &all[1],
        "PUT",
        "/auth/v1/admin/users/u1",
        &[],
        Some(SERVICE),
    );
    assert_eq!(
        body(&all[1]),
        json!({"phone": "+15550001", "password": "new-pass"})
    );
}

#[tokio::test]
async fn admin_delete_user_error_and_404() {
    let s = MockServer::start().await;
    respond_all(
        &s,
        404,
        json!({"code": 404, "error_code": "user_not_found", "msg": "User not found"}),
    )
    .await;
    let a = client(&s);
    let err = a
        .admin_with_key(SERVICE)
        .delete_user_with_options("ghost", true)
        .await
        .unwrap_err();
    assert_eq!(
        api_err(err),
        (
            404,
            "User not found".to_string(),
            Some(AuthErrorCode::UserNotFound)
        )
    );
    let r = single(&s).await;
    assert_req(
        &r,
        "DELETE",
        "/auth/v1/admin/users/ghost",
        &[],
        Some(SERVICE),
    );
    assert_eq!(body(&r), json!({"should_soft_delete": true}));
}

#[tokio::test]
async fn admin_rejects_unsafe_ids_without_a_request() {
    let s = MockServer::start().await;
    respond_all(&s, 200, json!({})).await;
    let a = client(&s);
    let admin = a.admin_with_key(SERVICE);
    for bad in ["", ".", ".."] {
        let m = invalid_input(admin.get_user_by_id(bad).await.unwrap_err());
        assert!(m.contains("invalid path parameter"), "{m}");
        invalid_input(
            admin
                .update_user_by_id(bad, AdminUpdateUserParams::default())
                .await
                .unwrap_err(),
        );
        invalid_input(admin.delete_user(bad).await.unwrap_err());
        invalid_input(admin.mfa_list_factors(bad).await.unwrap_err());
        invalid_input(admin.mfa_delete_factor("u1", bad).await.unwrap_err());
        invalid_input(admin.mfa_delete_factor(bad, "f1").await.unwrap_err());
        invalid_input(admin.oauth_get_client(bad).await.unwrap_err());
        invalid_input(
            admin
                .oauth_update_client(bad, UpdateOAuthClientParams::new())
                .await
                .unwrap_err(),
        );
        invalid_input(admin.oauth_delete_client(bad).await.unwrap_err());
        invalid_input(admin.oauth_regenerate_client_secret(bad).await.unwrap_err());
    }
    assert!(requests(&s).await.is_empty());
}

#[tokio::test]
async fn admin_generate_link_body_for_every_type() {
    let cases = [
        (GenerateLinkType::Signup, "signup"),
        (GenerateLinkType::Invite, "invite"),
        (GenerateLinkType::MagicLink, "magiclink"),
        (GenerateLinkType::Recovery, "recovery"),
        (GenerateLinkType::EmailChangeNew, "email_change_new"),
        (GenerateLinkType::EmailChangeCurrent, "email_change_current"),
    ];
    for (kind, wire) in cases {
        let s = MockServer::start().await;
        respond_all(
            &s,
            200,
            json!({
                "id": "u1", "email": "a@b.c",
                "action_link": "https://x/verify?token=t", "email_otp": "123456",
                "hashed_token": "h", "redirect_to": "https://app", "verification_type": wire
            }),
        )
        .await;
        let a = client(&s);
        let link = a
            .admin_with_key(SERVICE)
            .generate_link(
                GenerateLinkParams::new(kind, "a@b.c")
                    .password("pw-1")
                    .data(json!({"k": 1}))
                    .redirect_to("https://app"),
            )
            .await
            .unwrap();
        let r = single(&s).await;
        assert_req(
            &r,
            "POST",
            "/auth/v1/admin/generate_link",
            &[],
            Some(SERVICE),
        );
        assert_eq!(
            body(&r),
            json!({
                "type": wire, "email": "a@b.c", "password": "pw-1",
                "data": {"k": 1}, "redirect_to": "https://app"
            })
        );
        assert_eq!(link.user.id, "u1");
        assert_eq!(link.properties.verification_type, wire);
        assert_eq!(link.properties.email_otp, "123456");
        assert_eq!(link.properties.hashed_token, "h");
        assert_eq!(link.properties.action_link, "https://x/verify?token=t");
    }
}

#[tokio::test]
async fn admin_generate_link_minimal_body() {
    let s = MockServer::start().await;
    respond_all(
        &s,
        200,
        json!({"properties": {"action_link": "l"}, "user": {"id": "u2"}}),
    )
    .await;
    let a = client(&s);
    let link = a
        .admin_with_key(SERVICE)
        .generate_link(GenerateLinkParams::new(
            GenerateLinkType::MagicLink,
            "m@b.c",
        ))
        .await
        .unwrap();
    assert_eq!(
        body(&single(&s).await),
        json!({"type": "magiclink", "email": "m@b.c"})
    );
    assert_eq!(link.user.id, "u2");
    assert_eq!(link.properties.action_link, "l");
    assert_eq!(link.properties.email_otp, "");
}

#[tokio::test]
async fn admin_mfa_list_and_delete_factor() {
    let s = MockServer::start().await;
    respond(
        &s,
        "GET",
        "/auth/v1/admin/users/u1/factors",
        200,
        json!([
            {"id": "f1", "factor_type": "totp", "status": "verified", "friendly_name": "phone app"},
            {"id": "f2", "factor_type": "phone", "status": "unverified", "phone": "+1555"}
        ]),
    )
    .await;
    respond(
        &s,
        "DELETE",
        "/auth/v1/admin/users/u1/factors/f%2F2",
        200,
        json!({"id": "f/2"}),
    )
    .await;
    let a = client(&s);
    let admin = a.admin_with_key(SERVICE);
    let factors = admin.mfa_list_factors("u1").await.unwrap();
    assert_eq!(factors.len(), 2);
    assert_eq!(factors[0].id, "f1");
    assert_eq!(factors[0].friendly_name.as_deref(), Some("phone app"));
    assert_eq!(factors[1].phone.as_deref(), Some("+1555"));
    admin.mfa_delete_factor("u1", "f/2").await.unwrap();
    let all = requests(&s).await;
    assert_eq!(all.len(), 2);
    assert_req(
        &all[0],
        "GET",
        "/auth/v1/admin/users/u1/factors",
        &[],
        Some(SERVICE),
    );
    assert_req(
        &all[1],
        "DELETE",
        "/auth/v1/admin/users/u1/factors/f%2F2",
        &[],
        Some(SERVICE),
    );
    assert_eq!(body(&all[1]), Value::Null);
}

#[tokio::test]
async fn admin_mfa_delete_factor_error() {
    let s = MockServer::start().await;
    respond_all(
        &s,
        404,
        json!({"error_code": "mfa_factor_not_found", "msg": "Factor not found"}),
    )
    .await;
    let a = client(&s);
    let err = a
        .admin_with_key(SERVICE)
        .mfa_delete_factor("u1", "f9")
        .await
        .unwrap_err();
    assert_eq!(
        api_err(err),
        (
            404,
            "Factor not found".to_string(),
            Some(AuthErrorCode::MfaFactorNotFound)
        )
    );
}

#[tokio::test]
async fn admin_sign_out_uses_the_user_jwt_and_keeps_the_local_session() {
    let s = MockServer::start().await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(204))
        .mount(&s)
        .await;
    let a = client(&s);
    let session: Session = serde_json::from_value(session_json("mine")).unwrap();
    a.set_session_unchecked(session).await;
    for (scope, wire) in [
        (SignOutScope::Local, "local"),
        (SignOutScope::Others, "others"),
        (SignOutScope::Global, "global"),
    ] {
        a.admin_with_key(SERVICE)
            .sign_out("user-jwt", scope)
            .await
            .unwrap();
        let all = requests(&s).await;
        assert_req(
            all.last().unwrap(),
            "POST",
            "/auth/v1/logout",
            &[("scope", wire)],
            Some("user-jwt"),
        );
    }
    // Even signing out the stored session's own token leaves it alone.
    a.admin_with_key(SERVICE)
        .sign_out("mine", SignOutScope::Global)
        .await
        .unwrap();
    assert_eq!(a.get_session().await.unwrap().unwrap().access_token, "mine");
}

#[tokio::test]
async fn admin_sign_out_error_is_returned() {
    let s = MockServer::start().await;
    respond_all(&s, 401, json!({"msg": "invalid JWT"})).await;
    let a = client(&s);
    let err = a
        .admin_with_key(SERVICE)
        .sign_out("bad", SignOutScope::Global)
        .await
        .unwrap_err();
    assert_eq!(api_err(err), (401, "invalid JWT".to_string(), None));
}

#[tokio::test]
async fn admin_oauth_clients_crud_requests() {
    let s = MockServer::start().await;
    respond(
        &s,
        "GET",
        "/auth/v1/admin/oauth/clients",
        200,
        json!({"clients": [oauth_client_json("c1")], "aud": "x"}),
    )
    .await;
    respond(
        &s,
        "POST",
        "/auth/v1/admin/oauth/clients",
        201,
        oauth_client_json("c2"),
    )
    .await;
    respond(
        &s,
        "GET",
        "/auth/v1/admin/oauth/clients/c%201",
        200,
        oauth_client_json("c 1"),
    )
    .await;
    respond(
        &s,
        "PUT",
        "/auth/v1/admin/oauth/clients/c1",
        200,
        oauth_client_json("c1"),
    )
    .await;
    respond(
        &s,
        "POST",
        "/auth/v1/admin/oauth/clients/c1/regenerate_secret",
        200,
        oauth_client_json("c1"),
    )
    .await;
    Mock::given(method("DELETE"))
        .and(path("/auth/v1/admin/oauth/clients/c1"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&s)
        .await;

    let a = client(&s);
    let admin = a.admin_with_key(SERVICE);
    let list = admin.oauth_list_clients(Some(1), Some(10)).await.unwrap();
    assert_eq!(list.clients[0].client_id, "c1");
    assert_eq!(list.clients[0].client_type, OAuthClientType::Confidential);
    assert_eq!(
        list.clients[0].registration_type,
        OAuthClientRegistrationType::Manual
    );
    let created = admin
        .oauth_create_client(
            CreateOAuthClientParams::new("App", vec!["https://app/cb".into()])
                .client_uri("https://app")
                .grant_types(vec![
                    OAuthClientGrantType::AuthorizationCode,
                    OAuthClientGrantType::RefreshToken,
                ])
                .response_types(vec![OAuthClientResponseType::Code])
                .scope("openid email"),
        )
        .await
        .unwrap();
    assert_eq!(created.client_id, "c2");
    assert_eq!(created.client_secret.as_deref(), Some("sec"));
    let got = admin.oauth_get_client("c 1").await.unwrap();
    assert_eq!(got.client_id, "c 1");
    admin
        .oauth_update_client(
            "c1",
            UpdateOAuthClientParams::new()
                .client_name("New")
                .logo_uri("https://app/logo.png")
                .redirect_uris(vec!["https://app/cb2".into()])
                .grant_types(vec![OAuthClientGrantType::RefreshToken]),
        )
        .await
        .unwrap();
    admin.oauth_regenerate_client_secret("c1").await.unwrap();
    admin.oauth_delete_client("c1").await.unwrap();

    let all = requests(&s).await;
    assert_eq!(all.len(), 6);
    assert_req(
        &all[0],
        "GET",
        "/auth/v1/admin/oauth/clients",
        &[("page", "1"), ("per_page", "10")],
        Some(SERVICE),
    );
    assert_req(
        &all[1],
        "POST",
        "/auth/v1/admin/oauth/clients",
        &[],
        Some(SERVICE),
    );
    assert_eq!(
        body(&all[1]),
        json!({
            "client_name": "App", "redirect_uris": ["https://app/cb"],
            "client_uri": "https://app",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"], "scope": "openid email"
        })
    );
    assert_req(
        &all[2],
        "GET",
        "/auth/v1/admin/oauth/clients/c%201",
        &[],
        Some(SERVICE),
    );
    assert_req(
        &all[3],
        "PUT",
        "/auth/v1/admin/oauth/clients/c1",
        &[],
        Some(SERVICE),
    );
    assert_eq!(
        body(&all[3]),
        json!({
            "client_name": "New", "logo_uri": "https://app/logo.png",
            "redirect_uris": ["https://app/cb2"], "grant_types": ["refresh_token"]
        })
    );
    assert_req(
        &all[4],
        "POST",
        "/auth/v1/admin/oauth/clients/c1/regenerate_secret",
        &[],
        Some(SERVICE),
    );
    assert_eq!(body(&all[4]), Value::Null);
    assert_req(
        &all[5],
        "DELETE",
        "/auth/v1/admin/oauth/clients/c1",
        &[],
        Some(SERVICE),
    );
}

#[tokio::test]
async fn admin_oauth_client_errors() {
    let s = MockServer::start().await;
    respond_all(
        &s,
        404,
        json!({"error_code": "oauth_client_not_found", "msg": "OAuth client not found"}),
    )
    .await;
    let a = client(&s);
    let admin = a.admin_with_key(SERVICE);
    let want = (
        404,
        "OAuth client not found".to_string(),
        Some(AuthErrorCode::OAuthClientNotFound),
    );
    assert_eq!(
        api_err(admin.oauth_get_client("c1").await.unwrap_err()),
        want
    );
    assert_eq!(
        api_err(
            admin
                .oauth_update_client("c1", UpdateOAuthClientParams::new())
                .await
                .unwrap_err()
        ),
        want
    );
    assert_eq!(
        api_err(admin.oauth_delete_client("c1").await.unwrap_err()),
        want
    );
    assert_eq!(
        api_err(
            admin
                .oauth_regenerate_client_secret("c1")
                .await
                .unwrap_err()
        ),
        want
    );
    assert_eq!(
        api_err(
            admin
                .oauth_create_client(CreateOAuthClientParams::new("A", vec![]))
                .await
                .unwrap_err()
        ),
        want
    );
    assert_eq!(requests(&s).await.len(), 5);
}

// ─── MFA ─────────────────────────────────────────────────────

#[tokio::test]
async fn mfa_enroll_totp_sends_name_and_issuer() {
    let s = MockServer::start().await;
    respond_all(
        &s,
        200,
        json!({
            "id": "f1", "type": "totp", "friendly_name": "Laptop",
            "totp": {"qr_code": "data:image/svg+xml;...", "secret": "JBSW", "uri": "otpauth://totp/x"}
        }),
    )
    .await;
    let a = client(&s);
    let resp = a
        .mfa_enroll(
            "jwt",
            MfaEnrollParams::totp()
                .friendly_name("Laptop")
                .issuer("Acme"),
        )
        .await
        .unwrap();
    let r = single(&s).await;
    assert_req(&r, "POST", "/auth/v1/factors", &[], Some("jwt"));
    assert_eq!(
        body(&r),
        json!({"factor_type": "totp", "friendly_name": "Laptop", "issuer": "Acme"})
    );
    assert_eq!(resp.id, "f1");
    assert_eq!(resp.factor_type, "totp");
    let totp = resp.totp.unwrap();
    assert_eq!(totp.secret, "JBSW");
    assert_eq!(totp.uri, "otpauth://totp/x");
    assert_eq!(resp.phone, None);
}

#[tokio::test]
async fn mfa_enroll_phone_sends_the_number() {
    let s = MockServer::start().await;
    respond_all(
        &s,
        200,
        json!({"id": "f2", "type": "phone", "phone": "+15550001"}),
    )
    .await;
    let a = client(&s);
    let resp = a
        .mfa_enroll("jwt", MfaEnrollParams::phone("+15550001"))
        .await
        .unwrap();
    assert_eq!(
        body(&single(&s).await),
        json!({"factor_type": "phone", "phone": "+15550001"})
    );
    assert_eq!(resp.factor_type, "phone");
    assert_eq!(resp.phone.as_deref(), Some("+15550001"));
    assert!(resp.totp.is_none());
}

#[tokio::test]
async fn mfa_enroll_error_maps_name_conflict() {
    let s = MockServer::start().await;
    respond_all(
        &s,
        422,
        json!({"code": 422, "error_code": "mfa_factor_name_conflict", "msg": "A factor with the friendly name \"Laptop\" for this user already exists"}),
    )
    .await;
    let err = client(&s)
        .mfa_enroll("jwt", MfaEnrollParams::totp().friendly_name("Laptop"))
        .await
        .unwrap_err();
    let (status, message, code) = api_err(err);
    assert_eq!(status, 422);
    assert!(message.contains("Laptop"), "{message}");
    assert_eq!(code, Some(AuthErrorCode::MfaFactorNameConflict));
}

#[tokio::test]
async fn mfa_challenge_default_and_with_channel() {
    let s = MockServer::start().await;
    respond_all(
        &s,
        200,
        json!({"id": "ch1", "type": "phone", "expires_at": 1_900_000_000i64}),
    )
    .await;
    let a = client(&s);
    let ch = a.mfa_challenge("jwt", "f 1").await.unwrap();
    assert_eq!(ch.id, "ch1");
    assert_eq!(ch.factor_type.as_deref(), Some("phone"));
    assert_eq!(ch.expires_at, Some(1_900_000_000));
    a.mfa_challenge_with_params(
        "jwt",
        "f 1",
        MfaChallengeParams::new().channel(OtpChannel::Whatsapp),
    )
    .await
    .unwrap();
    let all = requests(&s).await;
    assert_eq!(all.len(), 2);
    assert_req(
        &all[0],
        "POST",
        "/auth/v1/factors/f%201/challenge",
        &[],
        Some("jwt"),
    );
    assert_eq!(body(&all[0]), json!({}));
    assert_req(
        &all[1],
        "POST",
        "/auth/v1/factors/f%201/challenge",
        &[],
        Some("jwt"),
    );
    assert_eq!(body(&all[1]), json!({"channel": "whatsapp"}));
}

#[tokio::test]
async fn mfa_challenge_error_and_invalid_factor_id() {
    let s = MockServer::start().await;
    respond_all(
        &s,
        422,
        json!({"error_code": "mfa_ip_address_mismatch", "msg": "Challenge and verify IP addresses mismatch"}),
    )
    .await;
    let a = client(&s);
    let err = a.mfa_challenge("jwt", "f1").await.unwrap_err();
    assert_eq!(err.error_code(), Some(&AuthErrorCode::MfaIpAddressMismatch));
    invalid_input(a.mfa_challenge("jwt", "..").await.unwrap_err());
    invalid_input(
        a.mfa_verify("jwt", "", MfaVerifyParams::new("c", "1"))
            .await
            .unwrap_err(),
    );
    invalid_input(a.mfa_unenroll("jwt", ".").await.unwrap_err());
    assert_eq!(requests(&s).await.len(), 1);
}

#[tokio::test]
async fn mfa_verify_success_stores_the_aal2_session() {
    let s = MockServer::start().await;
    respond_all(&s, 200, session_json("aal2-token")).await;
    let a = client(&s);
    let mut sub = a.on_auth_state_change();
    assert_eq!(
        sub.next().await.unwrap().event,
        AuthChangeEvent::InitialSession
    );
    let session = a
        .mfa_verify("aal1-token", "f1", MfaVerifyParams::new("ch1", "123456"))
        .await
        .unwrap();
    let r = single(&s).await;
    assert_req(
        &r,
        "POST",
        "/auth/v1/factors/f1/verify",
        &[],
        Some("aal1-token"),
    );
    assert_eq!(body(&r), json!({"challenge_id": "ch1", "code": "123456"}));
    assert_eq!(session.access_token, "aal2-token");
    assert!(session.expires_at.is_some());
    let ev = sub.next().await.unwrap();
    assert_eq!(ev.event, AuthChangeEvent::MfaChallengeVerified);
    assert_eq!(ev.session.unwrap().access_token, "aal2-token");
    assert_eq!(
        a.get_session().await.unwrap().unwrap().access_token,
        "aal2-token"
    );
}

#[tokio::test]
async fn mfa_verify_failure_stores_nothing() {
    let s = MockServer::start().await;
    respond_all(
        &s,
        422,
        json!({"error_code": "mfa_verification_failed", "msg": "Invalid TOTP code entered"}),
    )
    .await;
    let a = client(&s);
    let err = a
        .mfa_verify("jwt", "f1", MfaVerifyParams::new("ch1", "000000"))
        .await
        .unwrap_err();
    assert_eq!(
        api_err(err),
        (
            422,
            "Invalid TOTP code entered".to_string(),
            Some(AuthErrorCode::MfaVerificationFailed)
        )
    );
    assert!(a.get_session().await.unwrap().is_none());
}

#[tokio::test]
async fn mfa_challenge_and_verify_stops_when_the_challenge_fails() {
    let s = MockServer::start().await;
    respond_all(
        &s,
        422,
        json!({"error_code": "mfa_challenge_expired", "msg": "expired"}),
    )
    .await;
    let a = client(&s);
    let err = a
        .mfa_challenge_and_verify("jwt", "f1", "123456")
        .await
        .unwrap_err();
    assert_eq!(err.error_code(), Some(&AuthErrorCode::MfaChallengeExpired));
    assert_eq!(single(&s).await.url.path(), "/auth/v1/factors/f1/challenge");
}

#[tokio::test]
async fn mfa_challenge_and_verify_uses_the_challenge_id() {
    let s = MockServer::start().await;
    respond(
        &s,
        "POST",
        "/auth/v1/factors/f1/challenge",
        200,
        json!({"id": "ch-77"}),
    )
    .await;
    respond(
        &s,
        "POST",
        "/auth/v1/factors/f1/verify",
        200,
        session_json("t2"),
    )
    .await;
    let a = client(&s);
    let session = a
        .mfa_challenge_and_verify("jwt", "f1", "654321")
        .await
        .unwrap();
    assert_eq!(session.access_token, "t2");
    let all = requests(&s).await;
    assert_eq!(all.len(), 2);
    assert_eq!(body(&all[0]), json!({}));
    assert_eq!(
        body(&all[1]),
        json!({"challenge_id": "ch-77", "code": "654321"})
    );
}

#[tokio::test]
async fn mfa_unenroll_sends_delete_and_parses_id() {
    let s = MockServer::start().await;
    respond_all(&s, 200, json!({"id": "f1"})).await;
    let a = client(&s);
    let resp = a.mfa_unenroll("jwt", "f1").await.unwrap();
    assert_eq!(resp.id, "f1");
    let r = single(&s).await;
    assert_req(&r, "DELETE", "/auth/v1/factors/f1", &[], Some("jwt"));
    assert_eq!(body(&r), Value::Null);
}

#[tokio::test]
async fn mfa_unenroll_error() {
    let s = MockServer::start().await;
    respond_all(
        &s,
        403,
        json!({"error_code": "insufficient_aal", "msg": "AAL2 required to unenroll verified factor"}),
    )
    .await;
    let err = client(&s).mfa_unenroll("jwt", "f1").await.unwrap_err();
    assert_eq!(
        api_err(err),
        (
            403,
            "AAL2 required to unenroll verified factor".to_string(),
            Some(AuthErrorCode::Unknown("insufficient_aal".into()))
        )
    );
}

#[tokio::test]
async fn mfa_list_factors_categorises_verified_factors_by_type() {
    let s = MockServer::start().await;
    let mut user = user_json("u1");
    user["factors"] = json!([
        {"id": "t1", "factor_type": "totp", "status": "verified"},
        {"id": "t2", "factor_type": "totp", "status": "unverified"},
        {"id": "p1", "factor_type": "phone", "status": "verified", "phone": "+1"},
        {"id": "p2", "factor_type": "phone", "status": "unverified"},
        {"id": "w1", "factor_type": "webauthn", "status": "verified"},
        {"id": "w2", "factor_type": "webauthn", "status": "unverified"}
    ]);
    respond_all(&s, 200, user).await;
    let a = client(&s);
    let list = a.mfa_list_factors("jwt").await.unwrap();
    assert_req(&single(&s).await, "GET", "/auth/v1/user", &[], Some("jwt"));
    let ids = |v: &[Factor]| v.iter().map(|f| f.id.clone()).collect::<Vec<_>>();
    assert_eq!(ids(&list.all), ["t1", "t2", "p1", "p2", "w1", "w2"]);
    assert_eq!(ids(&list.totp), ["t1"]);
    assert_eq!(ids(&list.phone), ["p1"]);
    // Like supabase-js: only verified WebAuthn factors are in `webauthn`.
    assert_eq!(ids(&list.webauthn), ["w1"]);
}

#[tokio::test]
async fn mfa_list_factors_without_factors_is_empty_and_errors_propagate() {
    let s = MockServer::start().await;
    respond_all(&s, 200, user_json("u1")).await;
    let list = client(&s).mfa_list_factors("jwt").await.unwrap();
    assert!(
        list.all.is_empty()
            && list.totp.is_empty()
            && list.phone.is_empty()
            && list.webauthn.is_empty()
    );

    let s = MockServer::start().await;
    respond_all(&s, 401, json!({"msg": "JWT expired"})).await;
    let err = client(&s).mfa_list_factors("jwt").await.unwrap_err();
    assert_eq!(api_err(err), (401, "JWT expired".to_string(), None));
}

#[tokio::test]
async fn mfa_assurance_level_from_amr_and_factors() {
    let s = MockServer::start().await;
    let mut user = user_json("u1");
    user["factors"] = json!([{"id": "w1", "factor_type": "webauthn", "status": "verified"}]);
    respond_all(&s, 200, user).await;
    let a = client(&s);

    // No `aal` claim; password only → aal1, a verified factor → next aal2.
    let token = hs256(json!({"amr": [{"method": "password", "timestamp": 10}], "exp": now() + 60}));
    let info = a
        .mfa_get_authenticator_assurance_level(&token)
        .await
        .unwrap();
    assert_eq!(info.current_level, Some(AuthenticatorAssuranceLevel::Aal1));
    assert_eq!(info.next_level, Some(AuthenticatorAssuranceLevel::Aal2));
    assert_eq!(info.current_authentication_methods.len(), 1);
    assert_eq!(info.current_authentication_methods[0].method, "password");
    assert_eq!(info.current_authentication_methods[0].timestamp, Some(10));

    // An MFA method in `amr` without `aal` → aal2.
    let token = hs256(json!({"amr": [{"method": "password"}, {"method": "mfa/webauthn"}]}));
    let info = a
        .mfa_get_authenticator_assurance_level(&token)
        .await
        .unwrap();
    assert_eq!(info.current_level, Some(AuthenticatorAssuranceLevel::Aal2));

    // An opaque token: no claims at all.
    let info = a
        .mfa_get_authenticator_assurance_level("opaque")
        .await
        .unwrap();
    assert_eq!(info.current_level, None);
    assert_eq!(info.next_level, Some(AuthenticatorAssuranceLevel::Aal2));
    assert!(info.current_authentication_methods.is_empty());

    let all = requests(&s).await;
    assert_eq!(all.len(), 3);
    assert_req(&all[2], "GET", "/auth/v1/user", &[], Some("opaque"));
}

#[tokio::test]
async fn mfa_assurance_level_without_verified_factors_keeps_the_current_level() {
    let s = MockServer::start().await;
    let mut user = user_json("u1");
    user["factors"] = json!([{"id": "t1", "factor_type": "totp", "status": "unverified"}]);
    respond_all(&s, 200, user).await;
    let a = client(&s);
    let token = hs256(json!({"aal": "aal1", "amr": [{"method": "otp"}]}));
    let info = a
        .mfa_get_authenticator_assurance_level(&token)
        .await
        .unwrap();
    assert_eq!(info.current_level, Some(AuthenticatorAssuranceLevel::Aal1));
    assert_eq!(info.next_level, Some(AuthenticatorAssuranceLevel::Aal1));
    let token = hs256(json!({"aal": "aal2"}));
    let info = a
        .mfa_get_authenticator_assurance_level(&token)
        .await
        .unwrap();
    assert_eq!(info.current_level, Some(AuthenticatorAssuranceLevel::Aal2));
    assert_eq!(info.next_level, Some(AuthenticatorAssuranceLevel::Aal2));
    // An unrecognised `aal` value with no amr is no level at all.
    let token = hs256(json!({"aal": "aal3"}));
    let info = a
        .mfa_get_authenticator_assurance_level(&token)
        .await
        .unwrap();
    assert_eq!(info.current_level, None);
    assert_eq!(info.next_level, None);
}

// ─── OAuth sign-in URL, SSO, identity linking ────────────────

#[tokio::test]
async fn oauth_sign_in_url_spells_every_provider() {
    let a = AuthClient::new("https://proj.supabase.co", ANON).unwrap();
    let cases = [
        (OAuthProvider::Apple, "apple"),
        (OAuthProvider::Azure, "azure"),
        (OAuthProvider::Bitbucket, "bitbucket"),
        (OAuthProvider::Discord, "discord"),
        (OAuthProvider::Facebook, "facebook"),
        (OAuthProvider::Figma, "figma"),
        (OAuthProvider::Fly, "fly"),
        (OAuthProvider::GitHub, "github"),
        (OAuthProvider::GitLab, "gitlab"),
        (OAuthProvider::Google, "google"),
        (OAuthProvider::Kakao, "kakao"),
        (OAuthProvider::Keycloak, "keycloak"),
        (OAuthProvider::LinkedIn, "linkedin"),
        (OAuthProvider::LinkedInOidc, "linkedin_oidc"),
        (OAuthProvider::Notion, "notion"),
        (OAuthProvider::Slack, "slack"),
        (OAuthProvider::SlackOidc, "slack_oidc"),
        (OAuthProvider::Spotify, "spotify"),
        (OAuthProvider::Twitch, "twitch"),
        (OAuthProvider::Twitter, "twitter"),
        (OAuthProvider::WorkOS, "workos"),
        (OAuthProvider::Zoom, "zoom"),
        (
            OAuthProvider::Custom("custom:my-oidc".into()),
            "custom:my-oidc",
        ),
    ];
    for (provider, wire) in cases {
        assert_eq!(provider.to_string(), wire);
        let url = a.get_oauth_sign_in_url(provider, None, None).await.unwrap();
        let url = url::Url::parse(&url).unwrap();
        assert_eq!(url.path(), "/auth/v1/authorize");
        let q: Vec<(String, String)> = url.query_pairs().into_owned().collect();
        assert_eq!(q, vec![("provider".to_string(), wire.to_string())]);
    }
}

#[tokio::test]
async fn pkce_oauth_sign_in_url_has_the_challenge_of_the_stored_verifier() {
    let s = MockServer::start().await;
    let store = Arc::new(MemoryStore::new());
    let a = pkce_client(&s, store.clone());
    let url = a
        .get_oauth_sign_in_url(
            OAuthProvider::GitHub,
            Some("https://app/cb?next=/home"),
            Some("repo user"),
        )
        .await
        .unwrap();
    let url = url::Url::parse(&url).unwrap();
    let q: Vec<(String, String)> = url.query_pairs().into_owned().collect();
    let verifier = store.get_item("app-code-verifier").await.unwrap().unwrap();
    assert_eq!(verifier.len(), 43);
    let challenge = b64url(Sha256::digest(verifier.as_bytes()));
    assert_eq!(
        q,
        vec![
            ("provider".to_string(), "github".to_string()),
            (
                "redirect_to".to_string(),
                "https://app/cb?next=/home".to_string()
            ),
            ("scopes".to_string(), "repo user".to_string()),
            ("code_challenge".to_string(), challenge),
            ("code_challenge_method".to_string(), "s256".to_string()),
        ]
    );
    // Building the URL makes no request.
    assert!(requests(&s).await.is_empty());
}

#[tokio::test]
async fn pkce_url_fails_when_the_verifier_cannot_be_stored() {
    let s = MockServer::start().await;
    let store = Arc::new(FlakyStore::default());
    store.fail_set.store(true, Ordering::SeqCst);
    let a = AuthClient::with_options(
        &s.uri(),
        ANON,
        AuthClientOptions::new()
            .storage(store.clone())
            .flow_type(FlowType::Pkce),
    )
    .unwrap();
    let m = storage_err(
        a.get_oauth_sign_in_url(OAuthProvider::Google, None, None)
            .await
            .unwrap_err(),
    );
    assert_eq!(m, "set failed");
    // Same for flows that would send a request: nothing is sent.
    storage_err(a.sign_in_with_otp_email("a@b.c").await.unwrap_err());
    storage_err(
        a.link_identity("jwt", OAuthProvider::Google)
            .await
            .unwrap_err(),
    );
    assert!(requests(&s).await.is_empty());
}

#[tokio::test]
async fn sso_by_domain_sends_redirect_and_skip_flag() {
    let s = MockServer::start().await;
    respond_all(&s, 200, json!({"url": "https://idp.acme.com/saml?x=1"})).await;
    let a = client(&s);
    let resp = a
        .sign_in_with_sso(SsoSignInParams::domain("acme.com").redirect_to("https://app/cb"))
        .await
        .unwrap();
    assert_eq!(resp.url, "https://idp.acme.com/saml?x=1");
    let r = single(&s).await;
    assert_req(&r, "POST", "/auth/v1/sso", &[], None);
    assert_eq!(
        body(&r),
        json!({"domain": "acme.com", "redirect_to": "https://app/cb", "skip_http_redirect": true})
    );
}

#[tokio::test]
async fn sso_by_provider_id_with_code_challenge() {
    let s = MockServer::start().await;
    respond_all(&s, 200, json!({"url": "https://idp/x"})).await;
    let a = client(&s);
    a.sign_in_with_sso(SsoSignInParams::provider_id("prov-1").code_challenge("chal", "s256"))
        .await
        .unwrap();
    assert_eq!(
        body(&single(&s).await),
        json!({
            "provider_id": "prov-1", "skip_http_redirect": true,
            "code_challenge": "chal", "code_challenge_method": "s256"
        })
    );
}

#[tokio::test]
async fn sso_pkce_sends_challenge_and_stores_verifier_for_exchange() {
    let s = MockServer::start().await;
    respond(
        &s,
        "POST",
        "/auth/v1/sso",
        200,
        json!({"url": "https://idp/x"}),
    )
    .await;
    respond(&s, "POST", "/auth/v1/token", 200, session_json("at-sso")).await;
    let store = Arc::new(MemoryStore::new());
    let a = pkce_client(&s, store.clone());
    a.sign_in_with_sso(SsoSignInParams::domain("acme.com"))
        .await
        .unwrap();
    let verifier = store
        .get_item("app-code-verifier")
        .await
        .unwrap()
        .expect("verifier stored");
    let b = body(&requests(&s).await[0]);
    assert_eq!(b["code_challenge_method"], "s256");
    assert_eq!(
        b["code_challenge"],
        b64url(Sha256::digest(verifier.as_bytes()))
    );
    assert_eq!(b["domain"], "acme.com");
    assert_eq!(b["skip_http_redirect"], true);

    a.exchange_code_for_session("code-sso", None).await.unwrap();
    let all = requests(&s).await;
    assert_eq!(
        body(&all[1]),
        json!({"auth_code": "code-sso", "code_verifier": verifier})
    );
}

#[tokio::test]
async fn sso_pkce_keeps_a_caller_supplied_challenge() {
    let s = MockServer::start().await;
    respond_all(&s, 200, json!({"url": "https://idp/x"})).await;
    let store = Arc::new(MemoryStore::new());
    let a = pkce_client(&s, store.clone());
    a.sign_in_with_sso(SsoSignInParams::provider_id("p").code_challenge("chal", "s256"))
        .await
        .unwrap();
    let b = body(&single(&s).await);
    assert_eq!(b["code_challenge"], "chal");
    assert!(store.get_item("app-code-verifier").await.unwrap().is_none());
}

#[tokio::test]
async fn sso_implicit_sends_no_challenge() {
    let s = MockServer::start().await;
    respond_all(&s, 200, json!({"url": "https://idp/x"})).await;
    client(&s)
        .sign_in_with_sso(SsoSignInParams::domain("acme.com"))
        .await
        .unwrap();
    let b = body(&single(&s).await);
    assert!(b.get("code_challenge").is_none());
    assert!(b.get("code_challenge_method").is_none());
}

#[tokio::test]
async fn sso_pkce_failure_discards_the_verifier() {
    let s = MockServer::start().await;
    respond_all(
        &s,
        404,
        json!({"error_code": "sso_provider_not_found", "msg": "nope"}),
    )
    .await;
    let store = Arc::new(MemoryStore::new());
    let a = pkce_client(&s, store.clone());
    a.sign_in_with_sso(SsoSignInParams::domain("nope.com"))
        .await
        .unwrap_err();
    assert!(body(&single(&s).await).get("code_challenge").is_some());
    assert!(store.get_item("app-code-verifier").await.unwrap().is_none());
}

#[tokio::test]
async fn sso_errors_map_codes() {
    let s = MockServer::start().await;
    respond_all(
        &s,
        404,
        json!({"error_code": "sso_provider_not_found", "msg": "No SSO provider assigned for this domain"}),
    )
    .await;
    let err = client(&s)
        .sign_in_with_sso(SsoSignInParams::domain("nope.com"))
        .await
        .unwrap_err();
    assert_eq!(
        api_err(err),
        (
            404,
            "No SSO provider assigned for this domain".to_string(),
            Some(AuthErrorCode::SsoProviderNotFound)
        )
    );
}

#[tokio::test]
async fn link_identity_implicit_request_shape() {
    let s = MockServer::start().await;
    respond_all(
        &s,
        200,
        json!({"url": "https://github.com/login/oauth?x=1"}),
    )
    .await;
    let a = client(&s);
    let resp = a.link_identity("jwt", OAuthProvider::GitHub).await.unwrap();
    assert_eq!(resp.url, "https://github.com/login/oauth?x=1");
    assert_req(
        &single(&s).await,
        "GET",
        "/auth/v1/user/identities/authorize",
        &[("provider", "github"), ("skip_http_redirect", "true")],
        Some("jwt"),
    );
}

#[tokio::test]
async fn link_identity_pkce_puts_challenge_before_skip_flag_and_failure_drops_verifier() {
    let s = MockServer::start().await;
    respond_all(
        &s,
        422,
        json!({"error_code": "manual_linking_disabled", "msg": "Manual linking is disabled"}),
    )
    .await;
    let store = Arc::new(MemoryStore::new());
    let a = pkce_client(&s, store.clone());
    let err = a
        .link_identity("jwt", OAuthProvider::Google)
        .await
        .unwrap_err();
    assert_eq!(
        err.error_code(),
        Some(&AuthErrorCode::ManualLinkingDisabled)
    );
    let r = single(&s).await;
    let keys: Vec<String> = query(&r).into_iter().map(|(k, _)| k).collect();
    assert_eq!(
        keys,
        [
            "provider",
            "code_challenge",
            "code_challenge_method",
            "skip_http_redirect"
        ]
    );
    assert!(store.get_item("app-code-verifier").await.unwrap().is_none());
}

#[tokio::test]
async fn link_identity_without_url_is_an_error() {
    for resp in [json!({}), json!({"url": ""}), json!({"url": 5})] {
        let s = MockServer::start().await;
        respond_all(&s, 200, resp.clone()).await;
        let store = Arc::new(MemoryStore::new());
        let a = pkce_client(&s, store.clone());
        let err = a
            .link_identity("jwt", OAuthProvider::Google)
            .await
            .unwrap_err();
        assert!(
            matches!(err, AuthError::Serialization(_)),
            "{resp}: {err:?}"
        );
        // The failed flow does not leave a verifier behind.
        assert!(store.get_item("app-code-verifier").await.unwrap().is_none());
    }
}

#[tokio::test]
async fn unlink_identity_request_and_errors() {
    let s = MockServer::start().await;
    respond(
        &s,
        "DELETE",
        "/auth/v1/user/identities/id%2F1",
        200,
        json!({}),
    )
    .await;
    respond(
        &s,
        "DELETE",
        "/auth/v1/user/identities/last",
        422,
        json!({"error_code": "single_identity_not_deletable", "msg": "User must have at least 1 identity after unlinking"}),
    )
    .await;
    let a = client(&s);
    a.unlink_identity("jwt", "id/1").await.unwrap();
    let err = a.unlink_identity("jwt", "last").await.unwrap_err();
    assert_eq!(
        err.error_code(),
        Some(&AuthErrorCode::SingleIdentityNotDeletable)
    );
    invalid_input(a.unlink_identity("jwt", "..").await.unwrap_err());
    let all = requests(&s).await;
    assert_eq!(all.len(), 2);
    assert_req(
        &all[0],
        "DELETE",
        "/auth/v1/user/identities/id%2F1",
        &[],
        Some("jwt"),
    );
}

#[tokio::test]
async fn get_user_identities_returns_the_list_or_empty() {
    let s = MockServer::start().await;
    let mut user = user_json("u1");
    user["identities"] = json!([
        {"id": "i1", "user_id": "u1", "provider": "email", "identity_id": "ii1"},
        {"id": "i2", "user_id": "u1", "provider": "github", "identity_data": {"login": "octo"}}
    ]);
    respond_all(&s, 200, user).await;
    let ids = client(&s).get_user_identities("jwt").await.unwrap();
    assert_req(&single(&s).await, "GET", "/auth/v1/user", &[], Some("jwt"));
    assert_eq!(ids.len(), 2);
    assert_eq!(ids[0].provider, "email");
    assert_eq!(ids[0].identity_id.as_deref(), Some("ii1"));
    assert_eq!(ids[1].identity_data.as_ref().unwrap()["login"], "octo");

    let s = MockServer::start().await;
    respond_all(&s, 200, user_json("u1")).await;
    assert!(client(&s)
        .get_user_identities("jwt")
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn sign_in_with_id_token_request_session_and_event() {
    let s = MockServer::start().await;
    respond_all(&s, 200, session_json("idt")).await;
    let a = client(&s);
    let mut sub = a.on_auth_state_change();
    assert_eq!(
        sub.next().await.unwrap().event,
        AuthChangeEvent::InitialSession
    );
    let session = a
        .sign_in_with_id_token(
            SignInWithIdTokenParams::new("apple", "id.tok.en")
                .nonce("n-1")
                .access_token("at-1"),
        )
        .await
        .unwrap();
    let r = single(&s).await;
    assert_req(
        &r,
        "POST",
        "/auth/v1/token",
        &[("grant_type", "id_token")],
        None,
    );
    assert_eq!(
        body(&r),
        json!({"provider": "apple", "id_token": "id.tok.en", "access_token": "at-1", "nonce": "n-1"})
    );
    assert_eq!(session.access_token, "idt");
    let ev = sub.next().await.unwrap();
    assert_eq!(ev.event, AuthChangeEvent::SignedIn);
    assert_eq!(ev.session.unwrap().refresh_token, "rt-idt");
}

#[tokio::test]
async fn sign_in_with_id_token_error_stores_nothing() {
    let s = MockServer::start().await;
    respond_all(
        &s,
        400,
        json!({"error_code": "bad_oauth_callback", "msg": "Unacceptable audience in id_token"}),
    )
    .await;
    let a = client(&s);
    let err = a
        .sign_in_with_id_token(SignInWithIdTokenParams::new("google", "x"))
        .await
        .unwrap_err();
    assert_eq!(err.status(), Some(400));
    assert_eq!(
        body(&single(&s).await),
        json!({"provider": "google", "id_token": "x"})
    );
    assert!(a.get_session().await.unwrap().is_none());
}

#[tokio::test]
async fn sign_in_with_web3_request_shape() {
    let s = MockServer::start().await;
    respond_all(&s, 200, session_json("w3")).await;
    let a = client(&s);
    let session = a
        .sign_in_with_web3(Web3SignInParams::new(
            Web3Chain::Solana,
            "addr",
            "msg",
            "sig",
            "nonce",
        ))
        .await
        .unwrap();
    assert_eq!(session.access_token, "w3");
    let r = single(&s).await;
    assert_req(
        &r,
        "POST",
        "/auth/v1/token",
        &[("grant_type", "web3")],
        None,
    );
    assert_eq!(
        body(&r),
        json!({"chain": "solana", "address": "addr", "message": "msg", "signature": "sig", "nonce": "nonce"})
    );
    assert_eq!(a.get_session().await.unwrap().unwrap().access_token, "w3");
}

// ─── OTP / magic link / phone ────────────────────────────────

#[tokio::test]
async fn otp_email_minimal_body_and_no_query() {
    let s = MockServer::start().await;
    respond_all(&s, 200, json!({})).await;
    client(&s).sign_in_with_otp_email("a@b.c").await.unwrap();
    let r = single(&s).await;
    assert_req(&r, "POST", "/auth/v1/otp", &[], None);
    assert_eq!(body(&r), json!({"email": "a@b.c"}));
}

#[tokio::test]
async fn otp_email_with_every_option() {
    let s = MockServer::start().await;
    respond_all(&s, 200, json!({})).await;
    client(&s)
        .sign_in_with_otp(
            SignInWithOtpParams::email("a@b.c")
                .email_redirect_to("https://app/magic")
                .should_create_user(false)
                .data(json!({"plan": "free"}))
                .captcha_token("cap"),
        )
        .await
        .unwrap();
    let r = single(&s).await;
    assert_req(
        &r,
        "POST",
        "/auth/v1/otp",
        &[("redirect_to", "https://app/magic")],
        None,
    );
    assert_eq!(
        body(&r),
        json!({
            "email": "a@b.c", "create_user": false, "data": {"plan": "free"},
            "gotrue_meta_security": {"captcha_token": "cap"}
        })
    );
}

#[tokio::test]
async fn otp_phone_defaults_to_sms_and_ignores_email_redirect() {
    let s = MockServer::start().await;
    respond_all(&s, 200, json!({})).await;
    let a = client(&s);
    a.sign_in_with_otp(
        SignInWithOtpParams::phone("+15550001")
            .email_redirect_to("https://ignored")
            .should_create_user(true),
    )
    .await
    .unwrap();
    a.sign_in_with_otp_phone("+15550002", OtpChannel::Whatsapp)
        .await
        .unwrap();
    a.sign_in_with_otp_phone_captcha("+15550003", OtpChannel::Sms, Some("cap"))
        .await
        .unwrap();
    let all = requests(&s).await;
    assert_eq!(all.len(), 3);
    for r in &all {
        assert_req(r, "POST", "/auth/v1/otp", &[], None);
    }
    assert_eq!(
        body(&all[0]),
        json!({"phone": "+15550001", "channel": "sms", "create_user": true})
    );
    assert_eq!(
        body(&all[1]),
        json!({"phone": "+15550002", "channel": "whatsapp"})
    );
    assert_eq!(
        body(&all[2]),
        json!({"phone": "+15550003", "channel": "sms", "gotrue_meta_security": {"captcha_token": "cap"}})
    );
}

#[tokio::test]
async fn otp_email_captcha_helper() {
    let s = MockServer::start().await;
    respond_all(&s, 200, json!({})).await;
    let a = client(&s);
    a.sign_in_with_otp_email_captcha("a@b.c", Some("cap"))
        .await
        .unwrap();
    a.sign_in_with_otp_email_captcha("a@b.c", None)
        .await
        .unwrap();
    let all = requests(&s).await;
    assert_eq!(
        body(&all[0]),
        json!({"email": "a@b.c", "gotrue_meta_security": {"captcha_token": "cap"}})
    );
    assert_eq!(body(&all[1]), json!({"email": "a@b.c"}));
}

#[tokio::test]
async fn otp_needs_exactly_one_of_email_or_phone() {
    let s = MockServer::start().await;
    respond_all(&s, 200, json!({})).await;
    let a = client(&s);
    let mut both = SignInWithOtpParams::email("a@b.c");
    both.phone = Some("+1".into());
    let m = invalid_input(a.sign_in_with_otp(both).await.unwrap_err());
    assert_eq!(m, "sign_in_with_otp needs exactly one of email or phone");
    let mut neither = SignInWithOtpParams::email("a@b.c");
    neither.email = None;
    invalid_input(a.sign_in_with_otp(neither).await.unwrap_err());
    assert!(requests(&s).await.is_empty());
}

#[tokio::test]
async fn otp_error_maps_otp_disabled() {
    let s = MockServer::start().await;
    respond_all(
        &s,
        422,
        json!({"error_code": "otp_disabled", "msg": "Signups not allowed for otp"}),
    )
    .await;
    let err = client(&s)
        .sign_in_with_otp_email("a@b.c")
        .await
        .unwrap_err();
    assert_eq!(
        api_err(err),
        (
            422,
            "Signups not allowed for otp".to_string(),
            Some(AuthErrorCode::OtpDisabled)
        )
    );
}

#[tokio::test]
async fn verify_otp_phone_and_token_hash_bodies() {
    let s = MockServer::start().await;
    respond_all(&s, 200, session_json("v1")).await;
    let a = client(&s);
    a.verify_otp(VerifyOtpParams::phone("+1555", "123456", OtpType::Sms))
        .await
        .unwrap();
    a.verify_otp(VerifyOtpParams::token_hash(
        "pkce_abc",
        OtpType::EmailChange,
    ))
    .await
    .unwrap();
    a.verify_otp(VerifyOtpParams::email("a@b.c", "1", OtpType::Invite))
        .await
        .unwrap();
    let all = requests(&s).await;
    assert_eq!(all.len(), 3);
    for r in &all {
        assert_req(r, "POST", "/auth/v1/verify", &[], None);
    }
    assert_eq!(
        body(&all[0]),
        json!({"token": "123456", "type": "sms", "phone": "+1555"})
    );
    assert_eq!(
        body(&all[1]),
        json!({"token": "", "type": "email_change", "token_hash": "pkce_abc"})
    );
    assert_eq!(
        body(&all[2]),
        json!({"token": "1", "type": "invite", "email": "a@b.c"})
    );
}

#[test]
fn otp_type_and_channel_wire_names() {
    let cases = [
        (OtpType::Email, "email"),
        (OtpType::Sms, "sms"),
        (OtpType::PhoneChange, "phone_change"),
        (OtpType::EmailChange, "email_change"),
        (OtpType::Signup, "signup"),
        (OtpType::Recovery, "recovery"),
        (OtpType::Invite, "invite"),
        (OtpType::MagicLink, "magiclink"),
    ];
    for (t, wire) in cases {
        assert_eq!(t.to_string(), wire);
        assert_eq!(serde_json::to_value(t).unwrap(), json!(wire));
    }
    assert_eq!(OtpChannel::Sms.to_string(), "sms");
    assert_eq!(OtpChannel::Whatsapp.to_string(), "whatsapp");
    assert_eq!(SignOutScope::Local.to_string(), "local");
    assert_eq!(SignOutScope::Others.to_string(), "others");
    assert_eq!(SignOutScope::Global.to_string(), "global");
    assert_eq!(FactorType::Totp.to_string(), "totp");
    assert_eq!(FactorType::Phone.to_string(), "phone");
    assert_eq!(FlowType::Implicit.to_string(), "implicit");
    assert_eq!(FlowType::Pkce.to_string(), "pkce");
    assert_eq!(Web3Chain::Ethereum.to_string(), "ethereum");
    assert_eq!(Web3Chain::Solana.to_string(), "solana");
    assert_eq!(AuthenticatorAssuranceLevel::Aal1.to_string(), "aal1");
    assert_eq!(AuthenticatorAssuranceLevel::Aal2.to_string(), "aal2");
}

#[tokio::test]
async fn verify_otp_expired_stores_nothing() {
    let s = MockServer::start().await;
    respond_all(
        &s,
        403,
        json!({"code": 403, "error_code": "otp_expired", "msg": "Token has expired or is invalid"}),
    )
    .await;
    let a = client(&s);
    let err = a
        .verify_otp(VerifyOtpParams::email("a@b.c", "000000", OtpType::Email))
        .await
        .unwrap_err();
    assert_eq!(
        api_err(err),
        (
            403,
            "Token has expired or is invalid".to_string(),
            Some(AuthErrorCode::OtpExpired)
        )
    );
    assert!(a.get_session().await.unwrap().is_none());
}

#[tokio::test]
async fn resend_bodies_for_email_and_phone_types() {
    let s = MockServer::start().await;
    respond_all(&s, 200, json!({})).await;
    let a = client(&s);
    a.resend(ResendParams::email("a@b.c", ResendType::Signup))
        .await
        .unwrap();
    a.resend(ResendParams::email("a@b.c", ResendType::EmailChange))
        .await
        .unwrap();
    a.resend(ResendParams::phone("+1555", ResendType::Sms))
        .await
        .unwrap();
    a.resend(ResendParams::phone("+1555", ResendType::PhoneChange))
        .await
        .unwrap();
    let all = requests(&s).await;
    assert_eq!(all.len(), 4);
    for r in &all {
        assert_req(r, "POST", "/auth/v1/resend", &[], None);
    }
    assert_eq!(body(&all[0]), json!({"type": "signup", "email": "a@b.c"}));
    assert_eq!(
        body(&all[1]),
        json!({"type": "email_change", "email": "a@b.c"})
    );
    assert_eq!(body(&all[2]), json!({"type": "sms", "phone": "+1555"}));
    assert_eq!(
        body(&all[3]),
        json!({"type": "phone_change", "phone": "+1555"})
    );
    assert_eq!(ResendType::EmailChange.to_string(), "email_change");
    assert_eq!(ResendType::PhoneChange.to_string(), "phone_change");
    assert_eq!(ResendType::Signup.to_string(), "signup");
    assert_eq!(ResendType::Sms.to_string(), "sms");
}

#[tokio::test]
async fn resend_and_reauthenticate_errors() {
    let s = MockServer::start().await;
    respond_all(
        &s,
        429,
        json!({"error_code": "over_sms_send_rate_limit", "msg": "For security purposes, you can only request this after 60 seconds."}),
    )
    .await;
    let a = client(&s);
    let err = a
        .resend(ResendParams::phone("+1", ResendType::Sms))
        .await
        .unwrap_err();
    assert_eq!(err.status(), Some(429));
    assert_eq!(
        err.error_code(),
        Some(&AuthErrorCode::Unknown("over_sms_send_rate_limit".into()))
    );
    let err = a.reauthenticate("jwt").await.unwrap_err();
    assert_eq!(err.status(), Some(429));
}

#[tokio::test]
async fn reauthenticate_request_shape() {
    let s = MockServer::start().await;
    respond_all(&s, 200, json!({})).await;
    client(&s).reauthenticate("jwt-r").await.unwrap();
    let r = single(&s).await;
    assert_req(&r, "GET", "/auth/v1/reauthenticate", &[], Some("jwt-r"));
    assert_eq!(body(&r), Value::Null);
}

// ─── Sign up / password sign-in ──────────────────────────────

#[tokio::test]
async fn sign_up_with_phone_defaults_to_sms_and_returns_unconfirmed_user() {
    let s = MockServer::start().await;
    respond_all(&s, 200, json!({"id": "u-phone", "phone": "15550001"})).await;
    let a = client(&s);
    let resp = a
        .sign_up_with_phone("+15550001", "pw-123456")
        .await
        .unwrap();
    let r = single(&s).await;
    assert_req(&r, "POST", "/auth/v1/signup", &[], None);
    assert_eq!(
        body(&r),
        json!({"password": "pw-123456", "phone": "+15550001", "channel": "sms"})
    );
    assert!(resp.session.is_none());
    assert_eq!(resp.user.unwrap().id, "u-phone");
    assert!(a.get_session().await.unwrap().is_none());
}

#[tokio::test]
async fn sign_up_phone_ignores_email_redirect_and_honours_channel() {
    let s = MockServer::start().await;
    respond_all(&s, 200, json!({"id": "u"})).await;
    let a = client(&s);
    a.sign_up(
        SignUpParams::phone("+1", "pw")
            .channel(OtpChannel::Whatsapp)
            .email_redirect_to("https://ignored")
            .data(json!({"a": 1})),
    )
    .await
    .unwrap();
    let r = single(&s).await;
    assert_req(&r, "POST", "/auth/v1/signup", &[], None);
    assert_eq!(
        body(&r),
        json!({"password": "pw", "phone": "+1", "channel": "whatsapp", "data": {"a": 1}})
    );
}

#[tokio::test]
async fn sign_up_with_email_full_sends_data_captcha_and_stores_autoconfirm_session() {
    let s = MockServer::start().await;
    respond_all(&s, 200, session_json("su")).await;
    let a = client(&s);
    let resp = a
        .sign_up_with_email_full("a@b.c", "pw-1", Some(json!({"name": "A"})), Some("cap"))
        .await
        .unwrap();
    let r = single(&s).await;
    assert_req(&r, "POST", "/auth/v1/signup", &[], None);
    assert_eq!(
        body(&r),
        json!({
            "password": "pw-1", "email": "a@b.c", "data": {"name": "A"},
            "gotrue_meta_security": {"captcha_token": "cap"}
        })
    );
    assert_eq!(resp.session.as_ref().unwrap().access_token, "su");
    assert_eq!(resp.user.unwrap().id, "u1");
    assert_eq!(a.get_session().await.unwrap().unwrap().access_token, "su");
}

#[tokio::test]
async fn sign_up_with_email_and_data_none_sends_no_data_key() {
    let s = MockServer::start().await;
    respond_all(&s, 200, json!({"user": {"id": "u5"}, "session": null})).await;
    let resp = client(&s)
        .sign_up_with_email_and_data("a@b.c", "pw", None)
        .await
        .unwrap();
    assert_eq!(
        body(&single(&s).await),
        json!({"password": "pw", "email": "a@b.c"})
    );
    assert!(resp.session.is_none());
    assert_eq!(resp.user.unwrap().id, "u5");
}

#[tokio::test]
async fn sign_up_needs_exactly_one_identifier() {
    let s = MockServer::start().await;
    respond_all(&s, 200, json!({})).await;
    let a = client(&s);
    let mut both = SignUpParams::email("a@b.c", "pw");
    both.phone = Some("+1".into());
    assert_eq!(
        invalid_input(a.sign_up(both).await.unwrap_err()),
        "sign_up needs exactly one of email or phone"
    );
    let mut neither = SignUpParams::email("a@b.c", "pw");
    neither.email = None;
    invalid_input(a.sign_up(neither).await.unwrap_err());
    assert!(requests(&s).await.is_empty());
}

#[tokio::test]
async fn sign_up_user_already_exists() {
    let s = MockServer::start().await;
    respond_all(
        &s,
        422,
        json!({"code": 422, "error_code": "user_already_exists", "msg": "User already registered"}),
    )
    .await;
    let err = client(&s)
        .sign_up_with_email("a@b.c", "pw-123456")
        .await
        .unwrap_err();
    assert_eq!(
        api_err(err),
        (
            422,
            "User already registered".to_string(),
            Some(AuthErrorCode::UserAlreadyExists)
        )
    );
}

#[tokio::test]
async fn sign_in_with_password_phone_and_captcha_variants() {
    let s = MockServer::start().await;
    respond_all(&s, 200, session_json("pw")).await;
    let a = client(&s);
    a.sign_in_with_password_phone("+1555", "secret")
        .await
        .unwrap();
    a.sign_in_with_password_phone_captcha("+1555", "secret", Some("c1"))
        .await
        .unwrap();
    a.sign_in_with_password_email_captcha("a@b.c", "secret", Some("c2"))
        .await
        .unwrap();
    a.sign_in_with_password_email_captcha("a@b.c", "secret", None)
        .await
        .unwrap();
    let all = requests(&s).await;
    assert_eq!(all.len(), 4);
    for r in &all {
        assert_req(
            r,
            "POST",
            "/auth/v1/token",
            &[("grant_type", "password")],
            None,
        );
    }
    assert_eq!(
        body(&all[0]),
        json!({"password": "secret", "phone": "+1555"})
    );
    assert_eq!(
        body(&all[1]),
        json!({"password": "secret", "phone": "+1555", "gotrue_meta_security": {"captcha_token": "c1"}})
    );
    assert_eq!(
        body(&all[2]),
        json!({"password": "secret", "email": "a@b.c", "gotrue_meta_security": {"captcha_token": "c2"}})
    );
    assert_eq!(
        body(&all[3]),
        json!({"password": "secret", "email": "a@b.c"})
    );
}

#[tokio::test]
async fn sign_in_with_password_rejects_ambiguous_params() {
    let s = MockServer::start().await;
    respond_all(&s, 200, session_json("x")).await;
    let a = client(&s);
    let mut both = SignInWithPasswordParams::email("a@b.c", "pw");
    both.phone = Some("+1".into());
    assert_eq!(
        invalid_input(a.sign_in_with_password(both).await.unwrap_err()),
        "sign_in_with_password needs exactly one of email or phone"
    );
    let mut neither = SignInWithPasswordParams::phone("+1", "pw");
    neither.phone = None;
    invalid_input(a.sign_in_with_password(neither).await.unwrap_err());
    assert!(requests(&s).await.is_empty());
}

#[tokio::test]
async fn sign_in_email_not_confirmed_keeps_no_session() {
    let s = MockServer::start().await;
    respond_all(
        &s,
        400,
        json!({"code": 400, "error_code": "email_not_confirmed", "msg": "Email not confirmed"}),
    )
    .await;
    let a = client(&s);
    let err = a
        .sign_in_with_password_email("a@b.c", "pw")
        .await
        .unwrap_err();
    assert_eq!(err.error_code(), Some(&AuthErrorCode::EmailNotConfirmed));
    assert!(a.get_session().await.unwrap().is_none());
}

#[tokio::test]
async fn session_response_that_is_not_a_session_is_a_decode_error() {
    let s = MockServer::start().await;
    respond_all(&s, 200, json!({"user": {"id": "u1"}})).await;
    let a = client(&s);
    let err = a
        .sign_in_with_password_email("a@b.c", "pw")
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::Http(_)), "{err:?}");
    assert!(a.get_session().await.unwrap().is_none());
}

#[tokio::test]
async fn session_without_expires_at_gets_one_from_expires_in() {
    let s = MockServer::start().await;
    respond_all(&s, 200, session_json("e")).await;
    let before = now();
    let session = client(&s)
        .sign_in_with_password_email("a@b.c", "pw")
        .await
        .unwrap();
    let after = now();
    let at = session.expires_at.unwrap();
    assert!(
        at >= before + 3600 && at <= after + 3600,
        "{at} not in [{}, {}]",
        before + 3600,
        after + 3600
    );
}

#[tokio::test]
async fn session_keeps_server_expires_at() {
    let s = MockServer::start().await;
    let mut body_json = session_json("e");
    body_json["expires_at"] = json!(4_000_000_000i64);
    respond_all(&s, 200, body_json).await;
    let session = client(&s).sign_in_anonymous().await.unwrap();
    assert_eq!(session.expires_at, Some(4_000_000_000));
    let r = single(&s).await;
    assert_req(&r, "POST", "/auth/v1/signup", &[], None);
    assert_eq!(body(&r), json!({}));
}

// ─── User update / sign-out / recovery ───────────────────────

#[tokio::test]
async fn update_user_with_redirect_nonce_and_data() {
    let s = MockServer::start().await;
    respond_all(&s, 200, user_json("u1")).await;
    let a = client(&s);
    let user = a
        .update_user_with_options(
            "jwt",
            UpdateUserParams::new()
                .password("new-pass")
                .nonce("123456")
                .data(json!({"theme": "dark"})),
            UpdateUserOptions::new().email_redirect_to("https://app/changed"),
        )
        .await
        .unwrap();
    assert_eq!(user.id, "u1");
    let r = single(&s).await;
    assert_req(
        &r,
        "PUT",
        "/auth/v1/user",
        &[("redirect_to", "https://app/changed")],
        Some("jwt"),
    );
    assert_eq!(
        body(&r),
        json!({"password": "new-pass", "data": {"theme": "dark"}, "nonce": "123456"})
    );
}

#[tokio::test]
async fn update_user_same_password_error() {
    let s = MockServer::start().await;
    respond_all(
        &s,
        422,
        json!({"code": 422, "error_code": "same_password", "msg": "New password should be different from the old password."}),
    )
    .await;
    let a = client(&s);
    let session: Session = serde_json::from_value(session_json("jwt")).unwrap();
    a.set_session_unchecked(session).await;
    let err = a
        .update_user("jwt", UpdateUserParams::new().password("same"))
        .await
        .unwrap_err();
    assert_eq!(err.error_code(), Some(&AuthErrorCode::SamePassword));
    // The stored user is untouched by a failed update.
    let stored = a.get_session().await.unwrap().unwrap();
    assert_eq!(stored.user.email.as_deref(), Some("a@b.c"));
}

#[tokio::test]
async fn reset_password_implicit_sends_no_challenge() {
    let s = MockServer::start().await;
    respond_all(&s, 200, json!({})).await;
    let a = client(&s);
    a.reset_password_for_email("a@b.c", Some("https://app/reset"))
        .await
        .unwrap();
    a.reset_password_for_email("a@b.c", None).await.unwrap();
    let all = requests(&s).await;
    assert_req(
        &all[0],
        "POST",
        "/auth/v1/recover",
        &[("redirect_to", "https://app/reset")],
        None,
    );
    assert_eq!(body(&all[0]), json!({"email": "a@b.c"}));
    assert_req(&all[1], "POST", "/auth/v1/recover", &[], None);
}

#[tokio::test]
async fn sign_out_current_without_session_is_no_session() {
    let s = MockServer::start().await;
    respond_all(&s, 200, json!({})).await;
    let a = client(&s);
    assert!(matches!(
        a.sign_out_current().await,
        Err(AuthError::NoSession)
    ));
    assert!(matches!(
        a.sign_out_current_with_scope(SignOutScope::Local).await,
        Err(AuthError::NoSession)
    ));
    assert!(matches!(
        a.get_session_user().await,
        Err(AuthError::NoSession)
    ));
    assert!(matches!(
        a.refresh_current_session().await,
        Err(AuthError::NoSession)
    ));
    assert!(requests(&s).await.is_empty());
}

#[tokio::test]
async fn sign_out_current_local_sends_stored_token_and_clears() {
    let s = MockServer::start().await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(204))
        .mount(&s)
        .await;
    let a = client(&s);
    let session: Session = serde_json::from_value(session_json("cur")).unwrap();
    a.set_session_unchecked(session).await;
    let mut sub = a.on_auth_state_change();
    assert_eq!(
        sub.next().await.unwrap().event,
        AuthChangeEvent::InitialSession
    );
    a.sign_out_current_with_scope(SignOutScope::Local)
        .await
        .unwrap();
    assert_req(
        &single(&s).await,
        "POST",
        "/auth/v1/logout",
        &[("scope", "local")],
        Some("cur"),
    );
    let ev = sub.next().await.unwrap();
    assert_eq!(ev.event, AuthChangeEvent::SignedOut);
    assert!(ev.session.is_none());
    assert!(a.get_session().await.unwrap().is_none());
}

#[tokio::test]
async fn sign_out_404_session_not_found_still_clears() {
    let s = MockServer::start().await;
    respond_all(
        &s,
        404,
        json!({"error_code": "session_not_found", "msg": "Session from session_id claim in JWT does not exist"}),
    )
    .await;
    let a = client(&s);
    let session: Session = serde_json::from_value(session_json("gone")).unwrap();
    a.set_session_unchecked(session).await;
    a.sign_out("gone").await.unwrap();
    assert!(a.get_session().await.unwrap().is_none());
    assert_req(
        &single(&s).await,
        "POST",
        "/auth/v1/logout",
        &[("scope", "global")],
        Some("gone"),
    );
}

#[tokio::test]
async fn sign_out_400_is_an_error_and_keeps_the_session() {
    let s = MockServer::start().await;
    respond_all(&s, 400, json!({"msg": "bad scope"})).await;
    let a = client(&s);
    let session: Session = serde_json::from_value(session_json("keep")).unwrap();
    a.set_session_unchecked(session).await;
    let err = a.sign_out("keep").await.unwrap_err();
    assert_eq!(api_err(err), (400, "bad scope".to_string(), None));
    assert_eq!(a.get_session().await.unwrap().unwrap().access_token, "keep");
}

#[tokio::test]
async fn get_session_user_uses_the_stored_access_token() {
    let s = MockServer::start().await;
    respond_all(&s, 200, user_json("me")).await;
    let a = client(&s);
    let session: Session = serde_json::from_value(session_json("stored")).unwrap();
    a.set_session_unchecked(session).await;
    let u = a.get_session_user().await.unwrap();
    assert_eq!(u.id, "me");
    assert_req(
        &single(&s).await,
        "GET",
        "/auth/v1/user",
        &[],
        Some("stored"),
    );
}

// ─── PKCE exchange ───────────────────────────────────────────

#[tokio::test]
async fn pkce_exchange_without_verifier_fails_before_any_request() {
    let s = MockServer::start().await;
    respond_all(&s, 200, session_json("x")).await;
    let a = pkce_client(&s, Arc::new(MemoryStore::new()));
    assert!(matches!(
        a.exchange_code_for_session("code", None).await,
        Err(AuthError::PkceVerifierMissing)
    ));
    assert!(requests(&s).await.is_empty());
}

#[tokio::test]
async fn pkce_exchange_with_empty_stored_verifier_is_missing() {
    let s = MockServer::start().await;
    respond_all(&s, 200, session_json("x")).await;
    let store = Arc::new(MemoryStore::new());
    store
        .set_item("app-code-verifier", "/recovery")
        .await
        .unwrap();
    let a = pkce_client(&s, store);
    assert!(matches!(
        a.exchange_code_for_session("code", None).await,
        Err(AuthError::PkceVerifierMissing)
    ));
    assert!(requests(&s).await.is_empty());
}

#[tokio::test]
async fn pkce_exchange_failure_consumes_the_stored_verifier() {
    let s = MockServer::start().await;
    respond_all(
        &s,
        400,
        json!({"code": 400, "error_code": "flow_state_not_found", "msg": "invalid flow state, no valid flow state found"}),
    )
    .await;
    let store = Arc::new(MemoryStore::new());
    store.set_item("app-code-verifier", "ver-1").await.unwrap();
    let a = pkce_client(&s, store.clone());
    let err = a
        .exchange_code_for_session("code-1", None)
        .await
        .unwrap_err();
    assert_eq!(
        api_err(err),
        (
            400,
            "invalid flow state, no valid flow state found".to_string(),
            Some(AuthErrorCode::Unknown("flow_state_not_found".into()))
        )
    );
    let r = single(&s).await;
    assert_req(
        &r,
        "POST",
        "/auth/v1/token",
        &[("grant_type", "pkce")],
        None,
    );
    assert_eq!(
        body(&r),
        json!({"auth_code": "code-1", "code_verifier": "ver-1"})
    );
    assert!(store.get_item("app-code-verifier").await.unwrap().is_none());
    assert!(a.get_session().await.unwrap().is_none());
}

#[tokio::test]
async fn pkce_exchange_with_explicit_verifier_leaves_the_stored_one() {
    let s = MockServer::start().await;
    respond_all(&s, 200, session_json("ex")).await;
    let store = Arc::new(MemoryStore::new());
    store
        .set_item("app-code-verifier", "stored-ver")
        .await
        .unwrap();
    let a = pkce_client(&s, store.clone());
    let session = a
        .exchange_code_for_session("c", Some("given-ver"))
        .await
        .unwrap();
    assert_eq!(session.access_token, "ex");
    assert_eq!(
        body(&single(&s).await),
        json!({"auth_code": "c", "code_verifier": "given-ver"})
    );
    assert_eq!(
        store
            .get_item("app-code-verifier")
            .await
            .unwrap()
            .as_deref(),
        Some("stored-ver")
    );
}

#[tokio::test]
async fn pkce_exchange_storage_read_error_is_returned() {
    let s = MockServer::start().await;
    respond_all(&s, 200, session_json("x")).await;
    let store = Arc::new(FlakyStore::default());
    store.fail_get.store(true, Ordering::SeqCst);
    let a = AuthClient::with_options(
        &s.uri(),
        ANON,
        AuthClientOptions::new()
            .storage(store)
            .flow_type(FlowType::Pkce),
    )
    .unwrap();
    assert_eq!(
        storage_err(a.exchange_code_for_session("c", None).await.unwrap_err()),
        "get failed"
    );
    assert!(requests(&s).await.is_empty());
}

#[tokio::test]
async fn implicit_exchange_without_verifier_sends_only_the_code() {
    let s = MockServer::start().await;
    respond_all(&s, 200, session_json("imp")).await;
    let a = client(&s);
    a.exchange_code_for_session("c-9", None).await.unwrap();
    assert_eq!(body(&single(&s).await), json!({"auth_code": "c-9"}));
}

// ─── Session storage ─────────────────────────────────────────

#[tokio::test]
async fn storage_read_error_fails_initialize_and_is_retried() {
    let s = MockServer::start().await;
    let store = Arc::new(FlakyStore::default());
    let mut stored = session_json("persisted");
    stored["expires_at"] = json!(now() + 3600);
    store
        .inner
        .set_item("k", &stored.to_string())
        .await
        .unwrap();
    store.fail_get.store(true, Ordering::SeqCst);
    let a = AuthClient::with_options(
        &s.uri(),
        ANON,
        AuthClientOptions::new()
            .storage(store.clone())
            .storage_key("k"),
    )
    .unwrap();
    assert_eq!(storage_err(a.initialize().await.unwrap_err()), "get failed");
    // get_session swallows (logs) the load error and reports no session.
    assert!(a.get_session().await.unwrap().is_none());
    // Once the store recovers, the next call loads the session.
    store.fail_get.store(false, Ordering::SeqCst);
    let restored = a.initialize().await.unwrap().unwrap();
    assert_eq!(restored.access_token, "persisted");
    assert_eq!(
        a.get_session().await.unwrap().unwrap().access_token,
        "persisted"
    );
    assert!(requests(&s).await.is_empty());
}

#[tokio::test]
async fn storage_write_error_keeps_the_session_in_memory() {
    let s = MockServer::start().await;
    respond_all(&s, 200, session_json("mem")).await;
    let store = Arc::new(FlakyStore::default());
    store.fail_set.store(true, Ordering::SeqCst);
    let a = AuthClient::with_options(
        &s.uri(),
        ANON,
        AuthClientOptions::new()
            .storage(store.clone())
            .storage_key("k"),
    )
    .unwrap();
    let session = a.sign_in_with_password_email("a@b.c", "pw").await.unwrap();
    assert_eq!(session.access_token, "mem");
    assert_eq!(a.get_session().await.unwrap().unwrap().access_token, "mem");
    assert!(store.inner.get_item("k").await.unwrap().is_none());
}

#[tokio::test]
async fn session_is_persisted_under_the_storage_key_and_removed_on_sign_out() {
    let s = MockServer::start().await;
    respond(&s, "POST", "/auth/v1/token", 200, session_json("p1")).await;
    Mock::given(method("POST"))
        .and(path("/auth/v1/logout"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&s)
        .await;
    let store = Arc::new(MemoryStore::new());
    let a = AuthClient::with_options(
        &s.uri(),
        ANON,
        AuthClientOptions::new()
            .storage(store.clone())
            .storage_key("my-key"),
    )
    .unwrap();
    a.sign_in_with_password_email("a@b.c", "pw").await.unwrap();
    let raw = store.get_item("my-key").await.unwrap().unwrap();
    let persisted: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(persisted["access_token"], "p1");
    assert_eq!(persisted["refresh_token"], "rt-p1");
    assert!(persisted["expires_at"].is_i64());
    assert_eq!(persisted["user"]["id"], "u1");

    // A second client on the same store and key resumes the session.
    let b = AuthClient::with_options(
        &s.uri(),
        ANON,
        AuthClientOptions::new()
            .storage(store.clone())
            .storage_key("my-key"),
    )
    .unwrap();
    assert_eq!(b.get_session().await.unwrap().unwrap().access_token, "p1");

    a.sign_out_current().await.unwrap();
    assert!(store.get_item("my-key").await.unwrap().is_none());
}

#[tokio::test]
async fn clear_session_removes_persisted_session_and_verifier() {
    let s = MockServer::start().await;
    let store = Arc::new(MemoryStore::new());
    let a = pkce_client(&s, store.clone());
    let session: Session = serde_json::from_value(session_json("c")).unwrap();
    a.set_session_unchecked(session).await;
    a.get_oauth_sign_in_url(OAuthProvider::Google, None, None)
        .await
        .unwrap();
    assert!(store.get_item("app").await.unwrap().is_some());
    assert!(store.get_item("app-code-verifier").await.unwrap().is_some());
    a.clear_session().await;
    assert!(store.get_item("app").await.unwrap().is_none());
    assert!(store.get_item("app-code-verifier").await.unwrap().is_none());
    assert!(requests(&s).await.is_empty());
}

#[cfg(feature = "file-store")]
mod file_store {
    use super::*;

    fn temp_path(name: &str) -> std::path::PathBuf {
        std::env::temp_dir()
            .join(format!("sb-auth-hardening-{}", uuid::Uuid::new_v4()))
            .join(name)
    }

    #[tokio::test]
    async fn corrupt_file_is_a_storage_error() {
        let p = temp_path("session.json");
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, b"{not json").unwrap();
        let store = FileStore::new(&p);
        assert_eq!(store.path(), p.as_path());
        let m = storage_err(store.get_item("k").await.unwrap_err());
        assert!(m.contains("is not valid JSON"), "{m}");
        // A write needs the old content too, so it fails the same way.
        let m = storage_err(store.set_item("k", "v").await.unwrap_err());
        assert!(m.contains("is not valid JSON"), "{m}");
        std::fs::remove_dir_all(p.parent().unwrap()).unwrap();
    }

    #[tokio::test]
    async fn empty_file_is_an_empty_store() {
        let p = temp_path("session.json");
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, b"").unwrap();
        let store = FileStore::new(&p);
        assert_eq!(store.get_item("k").await.unwrap(), None);
        store.remove_item("missing").await.unwrap();
        store.set_item("k", "v").await.unwrap();
        assert_eq!(store.get_item("k").await.unwrap().as_deref(), Some("v"));
        let on_disk: Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        assert_eq!(on_disk, json!({"k": "v"}));
        std::fs::remove_dir_all(p.parent().unwrap()).unwrap();
    }

    #[tokio::test]
    async fn directory_path_is_a_read_error() {
        let p = temp_path("dir");
        std::fs::create_dir_all(&p).unwrap();
        let store = FileStore::new(&p);
        let m = storage_err(store.get_item("k").await.unwrap_err());
        assert!(m.contains("cannot read session file"), "{m}");
        std::fs::remove_dir_all(p.parent().unwrap()).unwrap();
    }

    #[tokio::test]
    async fn path_without_file_name_cannot_be_written() {
        let store = FileStore::new("");
        assert_eq!(store.get_item("k").await.unwrap(), None);
        let m = storage_err(store.set_item("k", "v").await.unwrap_err());
        assert!(m.contains("has no file name"), "{m}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn file_store_backs_an_auth_client_with_0600_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let s = MockServer::start().await;
        respond_all(&s, 200, session_json("fs")).await;
        let p = temp_path("nested/session.json");
        let a = AuthClient::with_options(
            &s.uri(),
            ANON,
            AuthClientOptions::new()
                .storage(FileStore::new(&p))
                .storage_key("fk"),
        )
        .unwrap();
        a.sign_in_with_password_email("a@b.c", "pw").await.unwrap();
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let on_disk: Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        let inner: Value = serde_json::from_str(on_disk["fk"].as_str().unwrap()).unwrap();
        assert_eq!(inner["access_token"], "fs");

        let b = AuthClient::with_options(
            &s.uri(),
            ANON,
            AuthClientOptions::new()
                .storage(FileStore::new(&p))
                .storage_key("fk"),
        )
        .unwrap();
        assert_eq!(b.get_session().await.unwrap().unwrap().access_token, "fs");
        // Only the leaf's grandparent is ours to remove.
        std::fs::remove_dir_all(p.parent().unwrap().parent().unwrap()).unwrap();
    }
}

// ─── JWT / get_claims ────────────────────────────────────────

#[tokio::test]
async fn get_claims_without_token_or_session_is_no_session() {
    let s = MockServer::start().await;
    respond_all(&s, 200, user_json("u")).await;
    assert!(matches!(
        client(&s).get_claims(None).await,
        Err(AuthError::NoSession)
    ));
    assert!(requests(&s).await.is_empty());
}

#[tokio::test]
async fn get_claims_rejects_malformed_tokens_without_a_request() {
    let s = MockServer::start().await;
    respond_all(&s, 200, user_json("u")).await;
    let a = client(&s);
    let exp = now() + 600;
    let good_header = b64url(json!({"alg": "HS256"}).to_string());
    let good_payload = b64url(json!({"exp": exp}).to_string());
    let cases = [
        ("a.b".to_string(), "JWT must have 3 parts"),
        ("a.b.c.d".to_string(), "JWT must have 3 parts"),
        (
            format!("!!!.{good_payload}.c2ln"),
            "Invalid base64 in JWT header",
        ),
        (
            format!("{}.{good_payload}.c2ln", b64url("not json")),
            "Invalid JSON in JWT header",
        ),
        (
            format!("{good_header}.@@@.c2ln"),
            "Invalid base64 in JWT payload",
        ),
        (
            format!("{good_header}.{}.c2ln", b64url("[1,2]")),
            "JWT payload is not a JSON object",
        ),
        (
            format!("{good_header}.{}.c2ln", b64url("{oops")),
            "Invalid JSON in JWT payload",
        ),
        (
            format!("{good_header}.{good_payload}.***"),
            "Invalid base64 in JWT signature",
        ),
        (hs256(json!({"sub": "u"})), "Missing exp claim"),
        (hs256(json!({"exp": "soon"})), "Missing exp claim"),
        (hs256(json!({"exp": now() - 60})), "JWT has expired"),
        (
            hs256(json!({"exp": exp, "nbf": now() + 120})),
            "JWT is not valid yet",
        ),
        (hs256(json!({"exp": i64::MIN})), "JWT has expired"),
    ];
    for (token, want) in cases {
        let m = invalid_token(a.get_claims(Some(&token)).await.unwrap_err());
        assert!(m.contains(want), "token {token}: {m}");
    }
    assert!(requests(&s).await.is_empty());
}

#[tokio::test]
async fn get_claims_tolerates_clock_skew_within_the_leeway() {
    let s = MockServer::start().await;
    respond_all(&s, 200, user_json("u")).await;
    let a = client(&s);
    // Expired 2 s ago / not valid for 2 more s: inside the 5 s leeway.
    let token = hs256(json!({"sub": "u", "exp": now() - 2, "nbf": now() + 2}));
    let verified = a.get_claims(Some(&token)).await.unwrap();
    assert_eq!(verified.claims["sub"], "u");
    // Saturating arithmetic: extreme values are no panic.
    let token = hs256(json!({"exp": i64::MAX, "nbf": i64::MIN}));
    a.get_claims(Some(&token)).await.unwrap();
    assert_eq!(requests(&s).await.len(), 2);
}

#[tokio::test]
async fn get_claims_hs256_is_validated_by_gotrue() {
    let s = MockServer::start().await;
    respond_all(&s, 200, user_json("u")).await;
    let a = client(&s);
    let token = hs256(json!({"sub": "u1", "role": "authenticated", "exp": now() + 600}));
    let verified = a.get_claims(Some(&token)).await.unwrap();
    assert_req(&single(&s).await, "GET", "/auth/v1/user", &[], Some(&token));
    assert_eq!(verified.claims["sub"], "u1");
    assert_eq!(verified.claims["role"], "authenticated");
    assert_eq!(verified.header.alg.as_deref(), Some("HS256"));
    assert_eq!(verified.header.typ.as_deref(), Some("JWT"));
    assert_eq!(verified.header.kid, None);
    assert_eq!(verified.signature, b"sig");
}

#[tokio::test]
async fn get_claims_rejected_by_gotrue_is_an_api_error() {
    let s = MockServer::start().await;
    respond_all(
        &s,
        403,
        json!({"code": 403, "error_code": "bad_jwt", "msg": "invalid JWT: unable to parse or verify signature"}),
    )
    .await;
    let token = hs256(json!({"sub": "u1", "exp": now() + 600}));
    let err = client(&s).get_claims(Some(&token)).await.unwrap_err();
    assert_eq!(
        api_err(err),
        (
            403,
            "invalid JWT: unable to parse or verify signature".to_string(),
            Some(AuthErrorCode::Unknown("bad_jwt".into()))
        )
    );
}

#[tokio::test]
async fn get_claims_defaults_to_the_stored_session_token() {
    let s = MockServer::start().await;
    respond_all(&s, 200, user_json("u")).await;
    let a = client(&s);
    let token = hs256(json!({"sub": "stored", "exp": now() + 3600}));
    let mut session: Session = serde_json::from_value(session_json("x")).unwrap();
    session.access_token = token.clone();
    session.expires_at = Some(now() + 3600);
    a.set_session_unchecked(session).await;
    let verified = a.get_claims(None).await.unwrap();
    assert_eq!(verified.claims["sub"], "stored");
    assert_req(&single(&s).await, "GET", "/auth/v1/user", &[], Some(&token));
}

#[cfg(feature = "jwt-verify")]
#[tokio::test]
async fn get_claims_with_kid_missing_from_jwks_falls_back_to_gotrue() {
    let s = MockServer::start().await;
    respond(
        &s,
        "GET",
        "/auth/v1/.well-known/jwks.json",
        200,
        json!({"keys": []}),
    )
    .await;
    respond(&s, "GET", "/auth/v1/user", 200, user_json("u")).await;
    let a = client(&s);
    let token = jwt(
        json!({"alg": "RS256", "kid": "rotated-away"}),
        json!({"sub": "u", "exp": now() + 600}),
    );
    let verified = a.get_claims(Some(&token)).await.unwrap();
    assert_eq!(verified.header.kid.as_deref(), Some("rotated-away"));
    let all = requests(&s).await;
    assert_eq!(all.len(), 2);
    assert_req(&all[0], "GET", "/auth/v1/.well-known/jwks.json", &[], None);
    assert_req(&all[1], "GET", "/auth/v1/user", &[], Some(&token));
}

#[tokio::test]
async fn pinned_keys_never_fetch_and_reject_unknown_kids() {
    let s = MockServer::start().await;
    respond_all(&s, 200, user_json("u")).await;
    let a = client(&s);
    let pinned = JwksResponse::new(vec![]);
    let token = jwt(
        json!({"alg": "ES256", "kid": "k1"}),
        json!({"exp": now() + 600}),
    );
    let m = invalid_token(
        a.get_claims_with_keys(Some(&token), &pinned)
            .await
            .unwrap_err(),
    );
    #[cfg(feature = "jwt-verify")]
    assert_eq!(m, "JWT kid k1 is not one of the pinned keys");
    #[cfg(not(feature = "jwt-verify"))]
    assert!(m.contains("requires the jwt-verify feature"), "{m}");
    assert!(requests(&s).await.is_empty());
}

#[cfg(feature = "jwt-verify")]
#[tokio::test]
async fn pinned_keys_reject_algs_that_cannot_be_verified_locally() {
    let s = MockServer::start().await;
    respond_all(&s, 200, user_json("u")).await;
    let a = client(&s);
    let pinned: JwksResponse = serde_json::from_value(json!({"keys": [
        {"kty": "RSA", "kid": "k1", "alg": "PS256", "n": "AQAB", "e": "AQAB"}
    ]}))
    .unwrap();
    for alg in ["PS256", "none", "RS512"] {
        let token = jwt(
            json!({"alg": alg, "kid": "k1"}),
            json!({"exp": now() + 600}),
        );
        let m = invalid_token(
            a.get_claims_with_keys(Some(&token), &pinned)
                .await
                .unwrap_err(),
        );
        assert!(
            m.contains("cannot be verified against pinned keys"),
            "{alg}: {m}"
        );
    }
    // No alg at all is not verifiable either.
    let token = jwt(json!({"kid": "k1"}), json!({"exp": now() + 600}));
    let m = invalid_token(
        a.get_claims_with_keys(Some(&token), &pinned)
            .await
            .unwrap_err(),
    );
    assert!(m.contains("cannot be verified against pinned keys"), "{m}");
    assert!(requests(&s).await.is_empty());
}

#[tokio::test]
async fn pinned_keys_send_shared_secret_and_kidless_tokens_to_gotrue() {
    let s = MockServer::start().await;
    respond_all(&s, 200, user_json("u")).await;
    let a = client(&s);
    let pinned = JwksResponse::new(vec![]);
    let with_kid = jwt(
        json!({"alg": "HS256", "kid": "legacy"}),
        json!({"exp": now() + 600}),
    );
    a.get_claims_with_keys(Some(&with_kid), &pinned)
        .await
        .unwrap();
    let no_kid = jwt(json!({"alg": "RS256"}), json!({"exp": now() + 600}));
    a.get_claims_with_keys(Some(&no_kid), &pinned)
        .await
        .unwrap();
    let all = requests(&s).await;
    assert_eq!(all.len(), 2);
    assert_req(&all[0], "GET", "/auth/v1/user", &[], Some(&with_kid));
    assert_req(&all[1], "GET", "/auth/v1/user", &[], Some(&no_kid));
}

#[test]
fn decode_claims_unverified_accepts_padding_and_ignores_header() {
    let payload = base64::engine::general_purpose::URL_SAFE.encode(json!({"sub": "p"}).to_string());
    let token = format!("garbage.{payload}.whatever");
    let claims = AuthClient::decode_claims_unverified(&token).unwrap();
    assert_eq!(claims, json!({"sub": "p"}));
    let m = invalid_token(AuthClient::decode_claims_unverified("only.two").unwrap_err());
    assert_eq!(m, "JWT must have 3 parts separated by '.'");
    let m = invalid_token(
        AuthClient::decode_claims_unverified(&format!("h.{}.s", b64url("\"str\""))).unwrap_err(),
    );
    assert_eq!(m, "JWT payload is not a JSON object");
}

// ─── OAuth server (consent, grants) ──────────────────────────

#[tokio::test]
async fn oauth_authorization_details_variants() {
    let s = MockServer::start().await;
    respond(
        &s,
        "GET",
        "/auth/v1/oauth/authorizations/auth%201",
        200,
        json!({
            "authorization_id": "auth 1", "redirect_uri": "https://cli/cb",
            "client": {"id": "c1", "name": "CLI"}, "user": {"id": "u1", "email": "a@b.c"},
            "scope": "openid"
        }),
    )
    .await;
    respond(
        &s,
        "GET",
        "/auth/v1/oauth/authorizations/done",
        200,
        json!({"redirect_url": "https://cli/cb?code=x"}),
    )
    .await;
    let a = client(&s);
    match a
        .oauth_get_authorization_details("jwt", "auth 1")
        .await
        .unwrap()
    {
        OAuthAuthorizationDetailsResponse::Details(d) => {
            assert_eq!(d.authorization_id, "auth 1");
            assert_eq!(d.client.name, "CLI");
            assert_eq!(d.user.email.as_deref(), Some("a@b.c"));
            assert_eq!(d.scope.as_deref(), Some("openid"));
        }
        other => panic!("expected details, got {other:?}"),
    }
    match a
        .oauth_get_authorization_details("jwt", "done")
        .await
        .unwrap()
    {
        OAuthAuthorizationDetailsResponse::Redirect(r) => {
            assert_eq!(r.redirect_url, "https://cli/cb?code=x")
        }
        other => panic!("expected redirect, got {other:?}"),
    }
    let all = requests(&s).await;
    assert_req(
        &all[0],
        "GET",
        "/auth/v1/oauth/authorizations/auth%201",
        &[],
        Some("jwt"),
    );
    invalid_input(
        a.oauth_get_authorization_details("jwt", "..")
            .await
            .unwrap_err(),
    );
    assert_eq!(requests(&s).await.len(), 2);
}

#[tokio::test]
async fn oauth_approve_and_deny_post_the_action() {
    let s = MockServer::start().await;
    respond_all(&s, 200, json!({"redirect_url": "https://cli/cb?code=1"})).await;
    let a = client(&s);
    let r1 = a.oauth_approve_authorization("jwt", "a1").await.unwrap();
    let r2 = a.oauth_deny_authorization("jwt", "a1").await.unwrap();
    assert_eq!(r1.redirect_url, "https://cli/cb?code=1");
    assert_eq!(r2.redirect_url, "https://cli/cb?code=1");
    let all = requests(&s).await;
    assert_eq!(all.len(), 2);
    for r in &all {
        assert_req(
            r,
            "POST",
            "/auth/v1/oauth/authorizations/a1/consent",
            &[],
            Some("jwt"),
        );
    }
    assert_eq!(body(&all[0]), json!({"action": "approve"}));
    assert_eq!(body(&all[1]), json!({"action": "deny"}));
    invalid_input(a.oauth_approve_authorization("jwt", "").await.unwrap_err());
    invalid_input(a.oauth_deny_authorization("jwt", ".").await.unwrap_err());
}

#[tokio::test]
async fn oauth_consent_and_details_errors() {
    let s = MockServer::start().await;
    respond_all(
        &s,
        404,
        json!({"error_code": "oauth_authorization_not_found", "msg": "authorization not found"}),
    )
    .await;
    let a = client(&s);
    for err in [
        a.oauth_approve_authorization("jwt", "a1")
            .await
            .unwrap_err(),
        a.oauth_deny_authorization("jwt", "a1").await.unwrap_err(),
        a.oauth_get_authorization_details("jwt", "a1")
            .await
            .unwrap_err(),
        a.oauth_list_grants("jwt").await.unwrap_err(),
        a.oauth_revoke_grant("jwt", "c1").await.unwrap_err(),
    ] {
        assert_eq!(
            api_err(err),
            (
                404,
                "authorization not found".to_string(),
                Some(AuthErrorCode::Unknown(
                    "oauth_authorization_not_found".into()
                ))
            )
        );
    }
}

#[tokio::test]
async fn oauth_grants_list_and_revoke() {
    let s = MockServer::start().await;
    respond(
        &s,
        "GET",
        "/auth/v1/user/oauth/grants",
        200,
        json!([{"client": {"id": "c1", "name": "CLI", "uri": "https://cli"}, "scopes": ["openid", "email"], "granted_at": "2026-01-01T00:00:00Z"}]),
    )
    .await;
    Mock::given(method("DELETE"))
        .and(path("/auth/v1/user/oauth/grants"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&s)
        .await;
    let a = client(&s);
    let grants = a.oauth_list_grants("jwt").await.unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].client.id, "c1");
    assert_eq!(grants[0].client.uri.as_deref(), Some("https://cli"));
    assert_eq!(grants[0].scopes, ["openid", "email"]);
    a.oauth_revoke_grant("jwt", "c 1&x=y").await.unwrap();
    let all = requests(&s).await;
    assert_req(
        &all[0],
        "GET",
        "/auth/v1/user/oauth/grants",
        &[],
        Some("jwt"),
    );
    assert_req(
        &all[1],
        "DELETE",
        "/auth/v1/user/oauth/grants",
        &[("client_id", "c 1&x=y")],
        Some("jwt"),
    );
}

// ─── OAuth client-side flow ──────────────────────────────────

#[test]
fn build_oauth_authorize_url_method_only_with_challenge() {
    let a = AuthClient::new("https://proj.supabase.co", ANON).unwrap();
    let parse = |u: String| -> Vec<(String, String)> {
        url::Url::parse(&u)
            .unwrap()
            .query_pairs()
            .into_owned()
            .collect()
    };
    let base = vec![
        ("client_id".to_string(), "cid".to_string()),
        ("redirect_uri".to_string(), "https://app/cb".to_string()),
        ("response_type".to_string(), "code".to_string()),
    ];
    // A method without a challenge is dropped.
    let mut p = OAuthAuthorizeUrlParams::new("cid", "https://app/cb");
    p.code_challenge_method = Some("S256".into());
    assert_eq!(parse(a.build_oauth_authorize_url(&p)), base);
    // A challenge without a method goes alone.
    let mut p = OAuthAuthorizeUrlParams::new("cid", "https://app/cb");
    p.code_challenge = Some("chal".into());
    let mut want = base.clone();
    want.push(("code_challenge".into(), "chal".into()));
    assert_eq!(parse(a.build_oauth_authorize_url(&p)), want);
    // `pkce` sets both, after scope and state.
    let pair = AuthClient::generate_pkce_pair();
    let p = OAuthAuthorizeUrlParams::new("cid", "https://app/cb")
        .scope("openid profile")
        .state("st&1")
        .pkce(&pair.challenge);
    let url = a.build_oauth_authorize_url(&p);
    assert!(url.starts_with("https://proj.supabase.co/auth/v1/oauth/authorize?"));
    let mut want = base;
    want.push(("scope".into(), "openid profile".into()));
    want.push(("state".into(), "st&1".into()));
    want.push(("code_challenge".into(), pair.challenge.as_str().into()));
    want.push(("code_challenge_method".into(), "S256".into()));
    assert_eq!(parse(url), want);
    assert_eq!(
        pair.challenge.as_str(),
        b64url(Sha256::digest(pair.verifier.as_str().as_bytes()))
    );
}

#[tokio::test]
async fn oauth_token_exchange_sends_a_form() {
    let s = MockServer::start().await;
    respond_all(
        &s,
        200,
        json!({"access_token": "at", "token_type": "bearer", "expires_in": 3600, "refresh_token": "rt", "scope": "openid", "id_token": "idt"}),
    )
    .await;
    let a = client(&s);
    let tok = a
        .oauth_token_exchange(
            OAuthTokenExchangeParams::new("code 1", "https://app/cb", "cid")
                .client_secret("sec")
                .code_verifier("ver"),
        )
        .await
        .unwrap();
    assert_eq!(tok.access_token, "at");
    assert_eq!(tok.refresh_token.as_deref(), Some("rt"));
    assert_eq!(tok.id_token.as_deref(), Some("idt"));
    assert_eq!(tok.expires_in, Some(3600));
    let r = single(&s).await;
    assert_req(&r, "POST", "/auth/v1/oauth/token", &[], None);
    assert_eq!(
        header(&r, "content-type").as_deref(),
        Some("application/x-www-form-urlencoded")
    );
    let pairs = |v: &[(&str, &str)]| -> Vec<(String, String)> {
        v.iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    };
    assert_eq!(
        form(&r),
        pairs(&[
            ("grant_type", "authorization_code"),
            ("code", "code 1"),
            ("redirect_uri", "https://app/cb"),
            ("client_id", "cid"),
            ("client_secret", "sec"),
            ("code_verifier", "ver"),
        ])
    );
}

#[tokio::test]
async fn oauth_token_exchange_public_client_and_error() {
    let s = MockServer::start().await;
    respond_all(
        &s,
        400,
        json!({"error": "invalid_grant", "error_description": "code expired"}),
    )
    .await;
    let a = client(&s);
    let err = a
        .oauth_token_exchange(OAuthTokenExchangeParams::new("c", "https://app/cb", "cid"))
        .await
        .unwrap_err();
    assert_eq!(
        api_err(err),
        (
            400,
            "code expired".to_string(),
            Some(AuthErrorCode::Unknown("invalid_grant".into()))
        )
    );
    let keys: Vec<String> = form(&single(&s).await)
        .into_iter()
        .map(|(k, _)| k)
        .collect();
    assert_eq!(keys, ["grant_type", "code", "redirect_uri", "client_id"]);
}

#[tokio::test]
async fn oauth_token_refresh_form_with_and_without_secret() {
    let s = MockServer::start().await;
    respond_all(
        &s,
        200,
        json!({"access_token": "a2", "token_type": "bearer"}),
    )
    .await;
    let a = client(&s);
    let t = a.oauth_token_refresh("cid", "rt-1", None).await.unwrap();
    assert_eq!(t.access_token, "a2");
    assert_eq!(t.refresh_token, None);
    a.oauth_token_refresh("cid", "rt-2", Some("sec"))
        .await
        .unwrap();
    let all = requests(&s).await;
    assert_req(&all[0], "POST", "/auth/v1/oauth/token", &[], None);
    let own = |v: &[(&str, &str)]| -> Vec<(String, String)> {
        v.iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    };
    assert_eq!(
        form(&all[0]),
        own(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", "rt-1"),
            ("client_id", "cid")
        ])
    );
    assert_eq!(
        form(&all[1]),
        own(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", "rt-2"),
            ("client_id", "cid"),
            ("client_secret", "sec")
        ])
    );
}

#[tokio::test]
async fn oauth_token_refresh_error() {
    let s = MockServer::start().await;
    respond_all(
        &s,
        401,
        json!({"error": "invalid_client", "error_description": "client authentication failed"}),
    )
    .await;
    let err = client(&s)
        .oauth_token_refresh("cid", "rt", Some("wrong"))
        .await
        .unwrap_err();
    assert_eq!(
        api_err(err),
        (
            401,
            "client authentication failed".to_string(),
            Some(AuthErrorCode::Unknown("invalid_client".into()))
        )
    );
}

#[tokio::test]
async fn oauth_discovery_jwks_and_userinfo() {
    let s = MockServer::start().await;
    respond(
        &s,
        "GET",
        "/auth/v1/.well-known/openid-configuration",
        200,
        json!({
            "issuer": "https://proj/auth/v1", "authorization_endpoint": "https://proj/auth/v1/oauth/authorize",
            "token_endpoint": "https://proj/auth/v1/oauth/token", "jwks_uri": "https://proj/auth/v1/.well-known/jwks.json",
            "scopes_supported": ["openid"], "code_challenge_methods_supported": ["S256"]
        }),
    )
    .await;
    respond(
        &s,
        "GET",
        "/auth/v1/.well-known/jwks.json",
        200,
        json!({"keys": [{"kty": "EC", "kid": "k1", "crv": "P-256", "x": "x", "y": "y", "use": "sig", "key_ops": ["verify"], "ext": true}]}),
    )
    .await;
    respond(
        &s,
        "GET",
        "/auth/v1/oauth/userinfo",
        200,
        json!({"sub": "u1", "email": "a@b.c"}),
    )
    .await;
    let a = client(&s);
    let cfg = a.oauth_get_openid_configuration().await.unwrap();
    assert_eq!(cfg.issuer, "https://proj/auth/v1");
    assert_eq!(cfg.userinfo_endpoint, None);
    assert_eq!(cfg.code_challenge_methods_supported, ["S256"]);
    assert!(cfg.grant_types_supported.is_empty());
    let jwks = a.oauth_get_jwks().await.unwrap();
    assert_eq!(jwks.keys.len(), 1);
    assert_eq!(jwks.keys[0].kid.as_deref(), Some("k1"));
    assert_eq!(jwks.keys[0].use_.as_deref(), Some("sig"));
    assert_eq!(jwks.keys[0].ext, Some(true));
    let info = a.oauth_get_userinfo("jwt").await.unwrap();
    assert_eq!(info, json!({"sub": "u1", "email": "a@b.c"}));
    let all = requests(&s).await;
    assert_eq!(all.len(), 3);
    assert_req(
        &all[0],
        "GET",
        "/auth/v1/.well-known/openid-configuration",
        &[],
        None,
    );
    assert_req(&all[1], "GET", "/auth/v1/.well-known/jwks.json", &[], None);
    assert_req(&all[2], "GET", "/auth/v1/oauth/userinfo", &[], Some("jwt"));
}

#[tokio::test]
async fn oauth_discovery_jwks_and_userinfo_errors() {
    let s = MockServer::start().await;
    respond_all(&s, 404, json!({"msg": "OAuth server is disabled"})).await;
    let a = client(&s);
    let want = (404, "OAuth server is disabled".to_string(), None);
    assert_eq!(
        api_err(a.oauth_get_openid_configuration().await.unwrap_err()),
        want
    );
    assert_eq!(api_err(a.oauth_get_jwks().await.unwrap_err()), want);
    assert_eq!(
        api_err(a.oauth_get_userinfo("jwt").await.unwrap_err()),
        want
    );
}

// ─── Panicking stores (the driver must survive user code) ────

/// A session store whose reads and/or writes panic (a bug in user code).
#[derive(Default)]
struct PanickingStore {
    panic_get: AtomicBool,
    panic_set: AtomicBool,
    inner: MemoryStore,
}

impl SessionStore for PanickingStore {
    fn get_item<'a>(&'a self, key: &'a str) -> StoreFuture<'a, Option<String>> {
        Box::pin(async move {
            if self.panic_get.load(Ordering::SeqCst) {
                panic!("get_item panicked (test)");
            }
            self.inner.get_item(key).await
        })
    }

    fn set_item<'a>(&'a self, key: &'a str, value: &'a str) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            if self.panic_set.load(Ordering::SeqCst) {
                panic!("set_item panicked (test)");
            }
            self.inner.set_item(key, value).await
        })
    }

    fn remove_item<'a>(&'a self, key: &'a str) -> StoreFuture<'a, ()> {
        self.inner.remove_item(key)
    }
}

fn panicking_client(s: &MockServer, store: Arc<PanickingStore>) -> AuthClient {
    AuthClient::with_options(
        &s.uri(),
        ANON,
        AuthClientOptions::new().storage(store).storage_key("app"),
    )
    .unwrap()
}

/// A `set_item` that panics is a failed write, like one that returns an
/// error: logged, the session kept in memory, the sign-in completes. It
/// used to kill the driver task, after which every call waited forever.
#[tokio::test]
async fn a_panicking_store_write_does_not_hang_sign_in() {
    let s = MockServer::start().await;
    respond(&s, "POST", "/auth/v1/token", 200, session_json("at1")).await;
    let store = Arc::new(PanickingStore::default());
    store.panic_set.store(true, Ordering::SeqCst);
    let a = panicking_client(&s, store.clone());

    let result = tokio::time::timeout(
        Duration::from_secs(5),
        a.sign_in_with_password_email("a@b.c", "pw"),
    )
    .await
    .expect("sign-in must not hang on a panicking store");
    assert!(result.is_ok(), "{result:?}");
    assert!(store.inner.get_item("app").await.unwrap().is_none());
    assert_eq!(a.get_session().await.unwrap().unwrap().access_token, "at1");

    // The driver is alive: once the store behaves, writes go through.
    store.panic_set.store(false, Ordering::SeqCst);
    a.sign_in_with_password_email("a@b.c", "pw").await.unwrap();
    assert!(store.inner.get_item("app").await.unwrap().is_some());
}

/// A `get_item` that panics is a failed read, like one that returns an
/// error: `initialize()` reports a storage error, `get_session()` logs it
/// and reports no session, and the next call retries the load, instead of
/// hanging.
#[tokio::test]
async fn a_panicking_store_read_does_not_hang_get_session() {
    let s = MockServer::start().await;
    let store = Arc::new(PanickingStore::default());
    let mut stored = session_json("at1");
    stored["expires_at"] = json!(now() + 3600);
    store
        .inner
        .set_item("app", &stored.to_string())
        .await
        .unwrap();
    store.panic_get.store(true, Ordering::SeqCst);
    let a = panicking_client(&s, store.clone());

    for _ in 0..2 {
        let result = tokio::time::timeout(Duration::from_secs(5), a.initialize())
            .await
            .expect("initialize must not hang on a panicking store");
        assert!(
            matches!(&result, Err(AuthError::Storage(m)) if m.contains("panicked")),
            "{result:?}"
        );
        let result = tokio::time::timeout(Duration::from_secs(5), a.get_session())
            .await
            .expect("get_session must not hang on a panicking store");
        assert!(result.unwrap().is_none());
    }
    // Once the store behaves, the next call loads the session.
    store.panic_get.store(false, Ordering::SeqCst);
    assert_eq!(a.initialize().await.unwrap().unwrap().access_token, "at1");
    assert_eq!(a.get_session().await.unwrap().unwrap().access_token, "at1");
    assert!(requests(&s).await.is_empty());
}
