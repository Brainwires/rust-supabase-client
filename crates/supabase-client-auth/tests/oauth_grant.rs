//! Offline tests of `ManagedOAuthGrant` and of the stateless
//! `oauth_token_refresh` guard, against a `wiremock` GoTrue `/oauth/token`.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use supabase_client_auth::*;
use tokio::sync::Notify;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

const TOKEN_PATH: &str = "/auth/v1/oauth/token";

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// Tokens `at0` / `rt0` expiring `in_secs` from now.
fn tokens_expiring_in(in_secs: i64) -> OAuthTokens {
    OAuthTokens::new("at0", "rt0")
        .expires_in(3600)
        .expires_at(now() + in_secs)
        .scope("email")
}

/// Answers refresh `n` (1-based) with `at<n>` / `rt<n>`, optionally after a
/// delay.
struct Rotating {
    calls: Arc<AtomicUsize>,
    delay: Duration,
}

impl Respond for Rotating {
    fn respond(&self, _req: &Request) -> ResponseTemplate {
        let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        ResponseTemplate::new(200)
            .set_body_json(json!({
                "access_token": format!("at{n}"),
                "token_type": "bearer",
                "expires_in": 3600,
                "refresh_token": format!("rt{n}"),
            }))
            .set_delay(self.delay)
    }
}

async fn rotating_server(delay: Duration) -> (MockServer, Arc<AtomicUsize>) {
    let server = MockServer::start().await;
    let calls = Arc::new(AtomicUsize::new(0));
    Mock::given(method("POST"))
        .and(path(TOKEN_PATH))
        .respond_with(Rotating {
            calls: calls.clone(),
            delay,
        })
        .mount(&server)
        .await;
    (server, calls)
}

async fn failing_server(template: ResponseTemplate) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(TOKEN_PATH))
        .respond_with(template)
        .mount(&server)
        .await;
    server
}

async fn token_requests(server: &MockServer) -> Vec<Request> {
    server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.url.path() == TOKEN_PATH)
        .collect()
}

fn form(req: &Request) -> Vec<(String, String)> {
    url::form_urlencoded::parse(&req.body)
        .into_owned()
        .collect()
}

fn grant(server: &MockServer, tokens: OAuthTokens) -> ManagedOAuthGrant {
    ManagedOAuthGrant::builder(server.uri(), "client-1")
        .client_secret("secret-1")
        .tokens(tokens)
        .build()
        .unwrap()
}

/// The next event, or a panic after 5 s.
async fn next_event(sub: &mut OAuthGrantSubscription) -> OAuthGrantEvent {
    tokio::time::timeout(Duration::from_secs(5), sub.next())
        .await
        .expect("no grant event within 5 s")
        .expect("grant gone")
}

// ─── Request shape ────────────────────────────────────────────

/// `Authorization: Basic` as RFC 6749 §2.3.1 builds it: each part
/// form-urlencoded, then `id:secret` base64-encoded.
fn expected_basic(id: &str, secret: &str) -> String {
    use base64::Engine;
    let enc = |p: &str| url::form_urlencoded::byte_serialize(p.as_bytes()).collect::<String>();
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", enc(id), enc(secret)))
    )
}

fn pairs(items: &[(&str, &str)]) -> Vec<(String, String)> {
    items
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

#[tokio::test]
async fn default_client_auth_with_a_secret_is_basic() {
    let (server, _) = rotating_server(Duration::ZERO).await;
    let g = grant(&server, tokens_expiring_in(-10));
    assert_eq!(g.access_token().await.unwrap(), "at1");

    let reqs = token_requests(&server).await;
    assert_eq!(reqs.len(), 1);
    let req = &reqs[0];
    assert_eq!(req.method.as_str(), "POST");
    assert_eq!(req.url.query(), None);
    // Neither the id nor the secret is in the body.
    assert_eq!(
        form(req),
        pairs(&[("grant_type", "refresh_token"), ("refresh_token", "rt0")])
    );
    assert_eq!(
        req.headers.get("authorization").unwrap(),
        expected_basic("client-1", "secret-1").as_str()
    );
    assert_eq!(
        req.headers.get("content-type").unwrap(),
        "application/x-www-form-urlencoded"
    );
    // Standalone: no apikey.
    assert!(req.headers.get("apikey").is_none());
}

#[tokio::test]
async fn basic_auth_form_urlencodes_id_and_secret_before_base64() {
    let (server, _) = rotating_server(Duration::ZERO).await;
    let (id, secret) = ("client id:ü/1", "s3cr+t/=:& %é~*");
    let g = ManagedOAuthGrant::builder(server.uri(), id)
        .client_secret(secret)
        .client_auth(OAuthClientAuth::Basic)
        .tokens(tokens_expiring_in(-10))
        .build()
        .unwrap();
    assert_eq!(g.access_token().await.unwrap(), "at1");
    let req = &token_requests(&server).await[0];
    let header = req.headers.get("authorization").unwrap().to_str().unwrap();
    assert_eq!(header, expected_basic(id, secret));
    // Spelled out: space as `+`, everything else outside [A-Za-z0-9*-._]
    // percent-encoded (application/x-www-form-urlencoded).
    use base64::Engine;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(header.trim_start_matches("Basic "))
        .unwrap();
    assert_eq!(
        String::from_utf8(decoded).unwrap(),
        "client+id%3A%C3%BC%2F1:s3cr%2Bt%2F%3D%3A%26+%25%C3%A9%7E*"
    );
    assert!(!String::from_utf8_lossy(&req.body).contains("s3cr"));
}

#[tokio::test]
async fn post_client_auth_matches_the_stateless_fn() {
    let (server, _) = rotating_server(Duration::ZERO).await;
    let g = ManagedOAuthGrant::builder(server.uri(), "client-1")
        .client_secret("secret-1")
        .client_auth(OAuthClientAuth::Post)
        .tokens(tokens_expiring_in(-10))
        .build()
        .unwrap();
    assert_eq!(g.access_token().await.unwrap(), "at1");

    // The same request through the stateless fn, for comparison.
    let auth = AuthClient::new(&server.uri(), "anon").unwrap();
    auth.oauth_token_refresh("client-1", "rt0", Some("secret-1"))
        .await
        .unwrap();

    let reqs = token_requests(&server).await;
    assert_eq!(reqs.len(), 2);
    let (managed, stateless) = (&reqs[0], &reqs[1]);
    assert_eq!(
        form(managed),
        pairs(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", "rt0"),
            ("client_id", "client-1"),
            ("client_secret", "secret-1"),
        ])
    );
    assert_eq!(form(managed), form(stateless));
    assert!(managed.headers.get("authorization").is_none());
}

#[tokio::test]
async fn none_client_auth_sends_only_the_client_id() {
    let (server, _) = rotating_server(Duration::ZERO).await;
    // Explicit `None` with a secret configured: the secret is not sent.
    let g = ManagedOAuthGrant::builder(server.uri(), "client-1")
        .client_secret("secret-1")
        .client_auth(OAuthClientAuth::None)
        .tokens(tokens_expiring_in(-10))
        .build()
        .unwrap();
    assert_eq!(g.access_token().await.unwrap(), "at1");
    let req = &token_requests(&server).await[0];
    assert_eq!(
        form(req),
        pairs(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", "rt0"),
            ("client_id", "client-1"),
        ])
    );
    assert!(req.headers.get("authorization").is_none());
}

#[tokio::test]
async fn stateless_fns_take_a_client_auth_method() {
    let (server, _) = rotating_server(Duration::ZERO).await;
    let auth = AuthClient::new(&server.uri(), "anon").unwrap();
    auth.oauth_token_refresh_with_client_auth(
        "client-1",
        "rt0",
        Some("secret-1"),
        OAuthClientAuth::Basic,
    )
    .await
    .unwrap();
    // The guard covers this variant too.
    assert!(matches!(
        auth.oauth_token_refresh_with_client_auth(
            "client-1",
            "rt0",
            Some("secret-1"),
            OAuthClientAuth::Basic
        )
        .await,
        Err(AuthError::RefreshTokenAlreadyUsed)
    ));
    auth.oauth_token_exchange(
        OAuthTokenExchangeParams::new("code-1", "https://app.example/cb", "client-1")
            .client_secret("secret-1")
            .code_verifier("v")
            .client_auth(OAuthClientAuth::Basic),
    )
    .await
    .unwrap();
    // Without a method: the original form-body request.
    auth.oauth_token_exchange(
        OAuthTokenExchangeParams::new("code-2", "https://app.example/cb", "client-1")
            .client_secret("secret-1"),
    )
    .await
    .unwrap();

    let reqs = token_requests(&server).await;
    assert_eq!(reqs.len(), 3);
    assert_eq!(
        form(&reqs[0]),
        pairs(&[("grant_type", "refresh_token"), ("refresh_token", "rt0")])
    );
    assert_eq!(
        reqs[0].headers.get("authorization").unwrap(),
        expected_basic("client-1", "secret-1").as_str()
    );
    assert_eq!(
        form(&reqs[1]),
        pairs(&[
            ("grant_type", "authorization_code"),
            ("code", "code-1"),
            ("redirect_uri", "https://app.example/cb"),
            ("code_verifier", "v"),
        ])
    );
    assert_eq!(
        reqs[1].headers.get("authorization").unwrap(),
        expected_basic("client-1", "secret-1").as_str()
    );
    assert_eq!(
        form(&reqs[2]),
        pairs(&[
            ("grant_type", "authorization_code"),
            ("code", "code-2"),
            ("redirect_uri", "https://app.example/cb"),
            ("client_id", "client-1"),
            ("client_secret", "secret-1"),
        ])
    );
    assert!(reqs[2].headers.get("authorization").is_none());
}

#[tokio::test]
async fn public_client_sends_no_secret_and_builder_for_uses_the_auth_transport() {
    let (server, _) = rotating_server(Duration::ZERO).await;
    let auth = AuthClient::new(&server.uri(), "anon-key").unwrap();
    let g = ManagedOAuthGrant::builder_for(&auth, "public-client")
        .tokens(tokens_expiring_in(-10))
        .build()
        .unwrap();
    assert_eq!(g.access_token().await.unwrap(), "at1");
    let reqs = token_requests(&server).await;
    assert_eq!(
        form(&reqs[0]),
        vec![
            ("grant_type".to_string(), "refresh_token".to_string()),
            ("refresh_token".to_string(), "rt0".to_string()),
            ("client_id".to_string(), "public-client".to_string()),
        ]
    );
    assert_eq!(reqs[0].headers.get("apikey").unwrap(), "anon-key");
    assert_eq!(
        reqs[0].headers.get("content-type").unwrap(),
        "application/x-www-form-urlencoded"
    );
}

// ─── Single flight, margin, invalidate ───────────────────────

#[tokio::test]
async fn concurrent_access_token_calls_share_one_refresh() {
    let (server, calls) = rotating_server(Duration::from_millis(200)).await;
    let g = grant(&server, tokens_expiring_in(-10));
    let mut sub = g.on_change();
    let tasks: Vec<_> = (0..16)
        .map(|_| {
            let g = g.clone();
            tokio::spawn(async move { g.access_token().await })
        })
        .collect();
    for task in tasks {
        assert_eq!(task.await.unwrap().unwrap(), "at1");
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    match next_event(&mut sub).await {
        OAuthGrantEvent::TokenRefreshed(t) => {
            assert_eq!(t.access_token, "at1");
            assert_eq!(t.refresh_token, "rt1");
            // The refresh response has no scope: the granted one is kept.
            assert_eq!(t.scope.as_deref(), Some("email"));
        }
        other => panic!("unexpected event {other:?}"),
    }
    // Fresh now: no further request.
    assert_eq!(g.access_token().await.unwrap(), "at1");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn refreshes_within_the_margin_only() {
    let (server, calls) = rotating_server(Duration::ZERO).await;
    // 120 s left, default margin 60 s: served as is.
    let g = grant(&server, tokens_expiring_in(120));
    assert_eq!(g.access_token().await.unwrap(), "at0");
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // 30 s left: refreshed.
    let g = grant(&server, tokens_expiring_in(30));
    assert_eq!(g.access_token().await.unwrap(), "at1");
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // A wider margin refreshes the 120 s token too.
    let g = ManagedOAuthGrant::builder(server.uri(), "client-1")
        .tokens(tokens_expiring_in(120))
        .refresh_margin(Duration::from_secs(300))
        .build()
        .unwrap();
    assert_eq!(g.access_token().await.unwrap(), "at2");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn tokens_without_expiry_are_refreshed_only_after_invalidate() {
    let (server, calls) = rotating_server(Duration::ZERO).await;
    let g = grant(&server, OAuthTokens::new("at0", "rt0"));
    assert_eq!(g.access_token().await.unwrap(), "at0");
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let t = g.tokens().await.unwrap();
    assert_eq!((t.expires_in, t.expires_at), (None, None));
    g.invalidate();
    assert_eq!(g.access_token().await.unwrap(), "at1");
}

#[tokio::test]
async fn invalidate_forces_the_next_access_token_to_refresh() {
    let (server, calls) = rotating_server(Duration::ZERO).await;
    let g = grant(&server, tokens_expiring_in(3600));
    assert_eq!(g.access_token().await.unwrap(), "at0");
    g.invalidate();
    assert_eq!(g.access_token().await.unwrap(), "at1");
    assert_eq!(g.access_token().await.unwrap(), "at1");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(g.tokens().await.unwrap().refresh_token, "rt1");
}

// ─── Persist before visible ──────────────────────────────────

#[tokio::test]
async fn new_tokens_are_persisted_before_they_are_visible() {
    let (server, calls) = rotating_server(Duration::ZERO).await;
    let saved: Arc<Mutex<Vec<OAuthTokens>>> = Arc::default();
    let release = Arc::new(Notify::new());
    let entered = Arc::new(Notify::new());
    let g = ManagedOAuthGrant::builder(server.uri(), "client-1")
        .tokens(tokens_expiring_in(-10))
        .persist({
            let (saved, release, entered) = (saved.clone(), release.clone(), entered.clone());
            move |tokens: OAuthTokens| {
                let (saved, release, entered) = (saved.clone(), release.clone(), entered.clone());
                async move {
                    saved.lock().unwrap().push(tokens);
                    entered.notify_one();
                    release.notified().await;
                    Ok::<(), std::io::Error>(())
                }
            }
        })
        .build()
        .unwrap();
    let mut sub = g.on_change();

    let pending = tokio::spawn({
        let g = g.clone();
        async move { g.access_token().await }
    });
    entered.notified().await;
    // The refresh succeeded, the persist is out: nothing new is visible. A
    // read is answered with the old tokens (it is delivered once the
    // grant's driver has finished the persist).
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let read = tokio::spawn({
        let g = g.clone();
        async move { g.tokens().await }
    });
    assert!(!pending.is_finished());
    assert!(
        tokio::time::timeout(Duration::from_millis(100), sub.next())
            .await
            .is_err(),
        "an event before the persist completed"
    );
    {
        let saved = saved.lock().unwrap();
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].refresh_token, "rt1");
        assert!(saved[0].expires_at.is_some());
    }

    assert!(!pending.is_finished());
    release.notify_one();
    assert_eq!(pending.await.unwrap().unwrap(), "at1");
    assert_eq!(read.await.unwrap().unwrap().access_token, "at0");
    assert_eq!(g.tokens().await.unwrap().access_token, "at1");
    assert!(matches!(
        next_event(&mut sub).await,
        OAuthGrantEvent::TokenRefreshed(t) if t.access_token == "at1"
    ));
}

#[tokio::test]
async fn a_failed_persist_holds_the_tokens_and_never_resends_the_spent_token() {
    let (server, calls) = rotating_server(Duration::ZERO).await;
    let attempts = Arc::new(AtomicUsize::new(0));
    let g = ManagedOAuthGrant::builder(server.uri(), "client-1")
        .tokens(tokens_expiring_in(-10))
        .persist({
            let attempts = attempts.clone();
            move |_tokens: OAuthTokens| {
                let n = attempts.fetch_add(1, Ordering::SeqCst);
                async move {
                    if n == 0 {
                        Err("disk full".to_string())
                    } else {
                        Ok(())
                    }
                }
            }
        })
        .build()
        .unwrap();

    let err = g.access_token().await.unwrap_err();
    assert!(
        matches!(&err, AuthError::Storage(msg) if msg.contains("disk full")),
        "{err:?}"
    );
    // Held back: the old tokens are still current.
    assert_eq!(g.tokens().await.unwrap().access_token, "at0");
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // The next call persists the held tokens again instead of re-sending rt0.
    assert_eq!(g.access_token().await.unwrap(), "at1");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert_eq!(token_requests(&server).await.len(), 1);
}

#[tokio::test]
async fn store_backend_loads_persists_before_visible_and_clears_on_revoke() {
    let (server, calls) = rotating_server(Duration::ZERO).await;
    let store = Arc::new(MemoryStore::new());
    let stored = serde_json::to_string(&tokens_expiring_in(-10)).unwrap();
    store.set_item("grant", &stored).await.unwrap();
    let g = ManagedOAuthGrant::builder(server.uri(), "client-1")
        .store(store.clone(), "grant")
        .build()
        .unwrap();
    assert_eq!(g.access_token().await.unwrap(), "at1");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let saved: OAuthTokens =
        serde_json::from_str(&store.get_item("grant").await.unwrap().unwrap()).unwrap();
    assert_eq!(saved.refresh_token, "rt1");
    assert_eq!(saved.scope.as_deref(), Some("email"));

    // A revoke removes the stored tokens.
    server.reset().await;
    Mock::given(method("POST"))
        .and(path(TOKEN_PATH))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "code": 400, "error_code": "refresh_token_not_found",
            "msg": "Invalid Refresh Token: Refresh Token Not Found"
        })))
        .mount(&server)
        .await;
    g.invalidate();
    assert!(matches!(
        g.access_token().await,
        Err(AuthError::GrantRevoked { .. })
    ));
    assert_eq!(store.get_item("grant").await.unwrap(), None);
}

// ─── Terminal and transient errors ───────────────────────────

/// Every terminal rejection, in both of GoTrue's error shapes (its own and
/// RFC 6749's), and through the header alone.
fn terminal_responses() -> Vec<(&'static str, ResponseTemplate)> {
    let gotrue = |status: u16, code: &str| {
        ResponseTemplate::new(status)
            .insert_header("x-sb-error-code", code)
            .set_body_json(json!({"code": status, "error_code": code, "msg": "rejected"}))
    };
    let rfc = |status: u16, code: &str| {
        ResponseTemplate::new(status)
            .set_body_json(json!({"error": code, "error_description": "rejected"}))
    };
    vec![
        (
            "gotrue refresh_token_already_used",
            gotrue(400, "refresh_token_already_used"),
        ),
        (
            "gotrue refresh_token_not_found",
            gotrue(400, "refresh_token_not_found"),
        ),
        ("gotrue session_not_found", gotrue(404, "session_not_found")),
        ("gotrue session_expired", gotrue(400, "session_expired")),
        ("gotrue user_banned", gotrue(403, "user_banned")),
        ("rfc invalid_grant", rfc(400, "invalid_grant")),
        ("rfc unauthorized_client", rfc(400, "unauthorized_client")),
        (
            "rfc invalid_grant without description",
            ResponseTemplate::new(400).set_body_json(json!({"error": "invalid_grant"})),
        ),
        (
            "header only",
            ResponseTemplate::new(400)
                .insert_header("x-sb-error-code", "refresh_token_already_used")
                .set_body_string("not json"),
        ),
    ]
}

#[tokio::test]
async fn terminal_errors_in_both_shapes_revoke_the_grant_and_stop_requests() {
    for (name, response) in terminal_responses() {
        let server = failing_server(response).await;
        let g = grant(&server, tokens_expiring_in(-10));
        let mut sub = g.on_change();

        let err = g.access_token().await.unwrap_err();
        assert!(
            matches!(err, AuthError::GrantRevoked { .. }),
            "{name}: {err:?}"
        );
        assert!(g.is_revoked(), "{name}");
        match next_event(&mut sub).await {
            OAuthGrantEvent::Revoked { reason } => assert!(
                matches!(&*reason, AuthError::GrantRevoked { .. }),
                "{name}: {reason:?}"
            ),
            other => panic!("{name}: unexpected event {other:?}"),
        }
        assert!(g.tokens().await.is_none(), "{name}");

        // Every later call fails at once, without a request.
        g.invalidate();
        for _ in 0..3 {
            assert!(
                matches!(g.access_token().await, Err(AuthError::GrantRevoked { .. })),
                "{name}"
            );
        }
        assert_eq!(token_requests(&server).await.len(), 1, "{name}");
    }
}

#[tokio::test]
async fn grant_revoked_carries_the_rejection() {
    let server = failing_server(ResponseTemplate::new(400).set_body_json(json!({
        "code": 400, "error_code": "refresh_token_already_used",
        "msg": "Invalid Refresh Token: Already Used"
    })))
    .await;
    let g = grant(&server, tokens_expiring_in(-10));
    match g.access_token().await.unwrap_err() {
        AuthError::GrantRevoked {
            status,
            message,
            error_code,
            ..
        } => {
            assert_eq!(status, Some(400));
            assert!(message.contains("Already Used"), "{message}");
            assert_eq!(
                error_code,
                Some(AuthErrorCode::Unknown(
                    "refresh_token_already_used".to_string()
                ))
            );
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn transient_errors_keep_serving_the_unexpired_token() {
    let server =
        failing_server(ResponseTemplate::new(503).set_body_json(json!({"message": "unavailable"})))
            .await;
    // Within the margin but not expired: the old token is served.
    let g = grant(&server, tokens_expiring_in(30));
    assert_eq!(g.access_token().await.unwrap(), "at0");
    assert!(!g.is_revoked());
    assert_eq!(g.tokens().await.unwrap().refresh_token, "rt0");
    // And retried on the next call (no back-off on demand).
    assert_eq!(g.access_token().await.unwrap(), "at0");
    assert_eq!(token_requests(&server).await.len(), 2);

    // Expired: the error surfaces, the grant is kept.
    let g = grant(&server, tokens_expiring_in(-10));
    let err = g.access_token().await.unwrap_err();
    assert_eq!(err.status(), Some(503), "{err:?}");
    assert!(!g.is_revoked());

    // Invalidated: the old token is not served either.
    let g = grant(&server, tokens_expiring_in(30));
    g.invalidate();
    assert!(g.access_token().await.is_err());
}

/// Client-authentication rejections, in GoTrue's shape and RFC 6749's,
/// and a bare 401.
fn client_auth_responses() -> Vec<(&'static str, ResponseTemplate)> {
    vec![
        (
            "gotrue invalid_credentials",
            ResponseTemplate::new(400)
                .insert_header("x-sb-error-code", "invalid_credentials")
                .set_body_json(json!({
                    "code": 400, "error_code": "invalid_credentials",
                    "msg": "invalid client credentials"
                })),
        ),
        (
            "rfc invalid_client 401",
            ResponseTemplate::new(401).set_body_json(
                json!({"error": "invalid_client", "error_description": "Client authentication failed"}),
            ),
        ),
        (
            "rfc invalid_client 400",
            ResponseTemplate::new(400).set_body_json(json!({"error": "invalid_client"})),
        ),
        ("bare 401", ResponseTemplate::new(401)),
    ]
}

#[tokio::test]
async fn client_auth_failures_fail_at_once_keep_the_tokens_and_are_not_retried() {
    for (name, response) in client_auth_responses() {
        let server = failing_server(response.set_delay(Duration::from_millis(100))).await;
        // Within the margin, not expired: a transient failure would serve
        // the old token; a client-auth failure does not.
        let g = ManagedOAuthGrant::builder(server.uri(), "client-1")
            .client_secret("secret-1")
            .tokens(tokens_expiring_in(30))
            .auto_refresh_config(AutoRefreshConfig::new().check_interval(Duration::from_millis(20)))
            .build()
            .unwrap();
        // Concurrent callers share the one request and all fail with it.
        let tasks: Vec<_> = (0..4)
            .map(|_| {
                let g = g.clone();
                tokio::spawn(async move { g.access_token().await })
            })
            .collect();
        for task in tasks {
            let err = task.await.unwrap().unwrap_err();
            assert!(
                matches!(err, AuthError::OAuthClientAuthFailed { .. }),
                "{name}: {err:?}"
            );
        }
        let after_first = token_requests(&server).await.len();
        assert_eq!(after_first, 1, "{name}: one request for every caller");
        assert!(!g.is_revoked(), "{name}");
        assert_eq!(
            g.tokens().await.unwrap().refresh_token,
            "rt0",
            "{name}: tokens kept"
        );
        // Auto-refresh does not hammer the endpoint.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            token_requests(&server).await.len(),
            after_first,
            "{name}: auto-refresh retried"
        );
        // An explicit call retries (once).
        assert!(matches!(
            g.access_token().await,
            Err(AuthError::OAuthClientAuthFailed { .. })
        ));
        assert_eq!(
            token_requests(&server).await.len(),
            after_first + 1,
            "{name}"
        );
        // `invalidate()` also re-arms (the next call retries).
        g.invalidate();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(g.access_token().await.is_err());
        assert_eq!(
            token_requests(&server).await.len(),
            after_first + 2,
            "{name}"
        );
        assert!(!g.is_revoked(), "{name}");
    }
}

#[tokio::test]
async fn client_auth_failure_carries_the_rejection_and_set_tokens_resets_it() {
    let (server, calls) = rotating_server(Duration::ZERO).await;
    // Fail first, then succeed.
    let failing = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(TOKEN_PATH))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "code": 400, "error_code": "invalid_credentials", "msg": "invalid client credentials"
        })))
        .mount(&failing)
        .await;
    let g = grant(&failing, tokens_expiring_in(-10));
    match g.access_token().await.unwrap_err() {
        AuthError::OAuthClientAuthFailed {
            status,
            message,
            error_code,
            ..
        } => {
            assert_eq!(status, Some(400));
            assert!(message.contains("invalid client credentials"), "{message}");
            assert_eq!(error_code, Some(AuthErrorCode::InvalidCredentials));
        }
        other => panic!("{other:?}"),
    }
    // New tokens reset the pause; they are served without a request.
    g.set_tokens(OAuthTokens::new("new-at", "new-rt").expires_in(3600))
        .await
        .unwrap();
    assert_eq!(g.access_token().await.unwrap(), "new-at");
    assert_eq!(token_requests(&failing).await.len(), 1);
    drop(server);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn set_tokens_clears_revoked() {
    let server = failing_server(
        ResponseTemplate::new(400)
            .set_body_json(json!({"error": "invalid_grant", "error_description": "gone"})),
    )
    .await;
    let g = grant(&server, tokens_expiring_in(-10));
    let mut sub = g.on_change();
    assert!(g.access_token().await.is_err());
    assert!(g.is_revoked());
    assert!(matches!(
        next_event(&mut sub).await,
        OAuthGrantEvent::Revoked { .. }
    ));

    g.set_tokens(OAuthTokens::new("new-at", "new-rt").expires_in(3600))
        .await
        .unwrap();
    assert!(!g.is_revoked());
    assert!(matches!(
        next_event(&mut sub).await,
        OAuthGrantEvent::TokenRefreshed(t) if t.access_token == "new-at"
    ));
    assert_eq!(g.access_token().await.unwrap(), "new-at");
    let t = g.tokens().await.unwrap();
    assert_eq!(t.refresh_token, "new-rt");
    assert!(t.expires_at.unwrap() >= now() + 3590);
    assert_eq!(token_requests(&server).await.len(), 1);
}

// ─── Auto refresh ────────────────────────────────────────────

#[tokio::test]
async fn auto_refresh_refreshes_in_the_background() {
    let (server, calls) = rotating_server(Duration::ZERO).await;
    let g = ManagedOAuthGrant::builder(server.uri(), "client-1")
        .tokens(tokens_expiring_in(30))
        .auto_refresh_config(AutoRefreshConfig::new().check_interval(Duration::from_millis(20)))
        .build()
        .unwrap();
    assert!(g.is_auto_refresh_running());
    let mut sub = g.on_change();
    assert!(matches!(
        next_event(&mut sub).await,
        OAuthGrantEvent::TokenRefreshed(t) if t.access_token == "at1"
    ));
    // Fresh for an hour now: the loop keeps ticking without refreshing.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(g.access_token().await.unwrap(), "at1");

    // Off by default.
    let g = grant(&server, tokens_expiring_in(3600));
    assert!(!g.is_auto_refresh_running());
    let g = ManagedOAuthGrant::builder(server.uri(), "client-1")
        .tokens(tokens_expiring_in(3600))
        .auto_refresh(true)
        .build()
        .unwrap();
    assert!(g.is_auto_refresh_running());
}

// ─── Building ─────────────────────────────────────────────────

#[tokio::test]
async fn from_code_exchange_builds_a_grant_of_the_exchanged_tokens() {
    let server = MockServer::start().await;
    let calls = Arc::new(AtomicUsize::new(0));
    Mock::given(method("POST"))
        .and(path(TOKEN_PATH))
        .and(wiremock::matchers::body_string_contains(
            "grant_type=authorization_code",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "at0", "token_type": "bearer", "expires_in": 3600,
            "refresh_token": "rt0", "scope": "openid email", "id_token": "idt"
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(TOKEN_PATH))
        .and(wiremock::matchers::body_string_contains(
            "grant_type=refresh_token",
        ))
        .respond_with(Rotating {
            calls: calls.clone(),
            delay: Duration::ZERO,
        })
        .mount(&server)
        .await;

    let auth = AuthClient::new(&server.uri(), "anon").unwrap();
    let g = ManagedOAuthGrant::from_code_exchange(
        &auth,
        OAuthTokenExchangeParams::new("code-1", "https://app.example/cb", "client-1")
            .client_secret("secret-1")
            .code_verifier("verifier"),
    )
    .await
    .unwrap()
    .build()
    .unwrap();
    assert_eq!(g.access_token().await.unwrap(), "at0");
    let t = g.tokens().await.unwrap();
    assert_eq!(t.id_token.as_deref(), Some("idt"));
    assert_eq!(t.scope.as_deref(), Some("openid email"));

    g.invalidate();
    assert_eq!(g.access_token().await.unwrap(), "at1");
    // The exchange and the refresh both used the default `client_secret_basic`
    // with the exchange's credentials; the refresh response had no scope /
    // id_token, so both are kept.
    let reqs = token_requests(&server).await;
    assert_eq!(reqs.len(), 2);
    for req in &reqs {
        assert_eq!(
            req.headers.get("authorization").unwrap(),
            expected_basic("client-1", "secret-1").as_str()
        );
        assert!(!form(req).iter().any(|(k, _)| k == "client_secret"));
    }
    assert!(form(&reqs[1]).contains(&("refresh_token".to_string(), "rt0".to_string())));
    let t = g.tokens().await.unwrap();
    assert_eq!(t.id_token.as_deref(), Some("idt"));
    assert_eq!(t.scope.as_deref(), Some("openid email"));
}

#[test]
fn build_rejects_missing_tokens_and_bad_config() {
    let err = ManagedOAuthGrant::builder("http://localhost:54321", "c")
        .build()
        .unwrap_err();
    assert!(matches!(err, AuthError::InvalidConfig(_)), "{err:?}");
    let err = ManagedOAuthGrant::builder("http://localhost:54321", "")
        .tokens(OAuthTokens::new("a", "r"))
        .build()
        .unwrap_err();
    assert!(matches!(err, AuthError::InvalidConfig(_)), "{err:?}");
    let err = ManagedOAuthGrant::builder("not a url", "c")
        .tokens(OAuthTokens::new("a", "r"))
        .build()
        .unwrap_err();
    assert!(matches!(err, AuthError::UrlParse(_)), "{err:?}");
    // Basic / Post need a secret.
    for method in [OAuthClientAuth::Basic, OAuthClientAuth::Post] {
        let err = ManagedOAuthGrant::builder("http://localhost:54321", "c")
            .client_auth(method)
            .tokens(OAuthTokens::new("a", "r"))
            .build()
            .unwrap_err();
        assert!(matches!(err, AuthError::InvalidConfig(_)), "{err:?}");
    }
    // A store alone is enough (tokens are loaded on first use).
    ManagedOAuthGrant::builder("http://localhost:54321", "c")
        .store(Arc::new(MemoryStore::new()), "k")
        .build()
        .unwrap();
}

#[tokio::test]
async fn an_empty_store_means_no_session() {
    let g = ManagedOAuthGrant::builder("http://127.0.0.1:9", "c")
        .store(Arc::new(MemoryStore::new()), "k")
        .build()
        .unwrap();
    assert!(matches!(g.access_token().await, Err(AuthError::NoSession)));
    assert!(g.tokens().await.is_none());
    assert!(!g.is_revoked());
}

// ─── OAuthTokens ──────────────────────────────────────────────

#[test]
fn oauth_tokens_conversions_and_serde() {
    let resp: OAuthTokenResponse = serde_json::from_value(json!({
        "access_token": "a", "token_type": "bearer", "expires_in": 3600,
        "refresh_token": "r", "scope": "email"
    }))
    .unwrap();
    let t = OAuthTokens::try_from(resp).unwrap();
    assert_eq!(
        t,
        OAuthTokens::new("a", "r").expires_in(3600).scope("email")
    );

    let no_refresh: OAuthTokenResponse = serde_json::from_value(json!({
        "access_token": "a", "token_type": "bearer"
    }))
    .unwrap();
    assert!(matches!(
        OAuthTokens::try_from(no_refresh),
        Err(AuthError::InvalidInput(_))
    ));

    let t = OAuthTokens::new("a", "r")
        .expires_in(60)
        .expires_at(100)
        .token_type("DPoP")
        .id_token("i");
    let round: OAuthTokens = serde_json::from_value(serde_json::to_value(&t).unwrap()).unwrap();
    assert_eq!(round, t);
    // Minimal JSON: defaults.
    let min: OAuthTokens =
        serde_json::from_value(json!({"access_token": "a", "refresh_token": "r"})).unwrap();
    assert_eq!(min, OAuthTokens::new("a", "r"));
}

#[tokio::test]
async fn debug_output_redacts_secrets() {
    let t = OAuthTokens::new("secret-access", "secret-refresh").id_token("secret-id");
    let dbg = format!("{t:?}");
    for secret in ["secret-access", "secret-refresh", "secret-id"] {
        assert!(!dbg.contains(secret), "{dbg}");
    }
    let builder = ManagedOAuthGrant::builder("http://localhost:54321", "c")
        .client_secret("secret-client")
        .tokens(t.clone());
    let dbg = format!("{builder:?}");
    for secret in [
        "secret-access",
        "secret-refresh",
        "secret-id",
        "secret-client",
    ] {
        assert!(!dbg.contains(secret), "{dbg}");
    }
    let g = builder.build().unwrap();
    let dbg = format!("{g:?} {:?}", g.on_change());
    for secret in [
        "secret-access",
        "secret-refresh",
        "secret-id",
        "secret-client",
    ] {
        assert!(!dbg.contains(secret), "{dbg}");
    }
    let event = OAuthGrantEvent::TokenRefreshed(t);
    let dbg = format!("{event:?}");
    assert!(!dbg.contains("secret-"), "{dbg}");
}

// ─── The stateless oauth_token_refresh guard ─────────────────

#[tokio::test]
async fn stateless_refresh_refuses_a_token_it_rotated_without_a_request() {
    let (server, calls) = rotating_server(Duration::ZERO).await;
    let auth = AuthClient::new(&server.uri(), "anon").unwrap();
    let first = auth
        .oauth_token_refresh("client-1", "rt0", Some("secret-1"))
        .await
        .unwrap();
    assert_eq!(first.refresh_token.as_deref(), Some("rt1"));

    let err = auth
        .oauth_token_refresh("client-1", "rt0", Some("secret-1"))
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::RefreshTokenAlreadyUsed), "{err:?}");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    // A clone shares the guard.
    assert!(matches!(
        auth.clone()
            .oauth_token_refresh("client-1", "rt0", None)
            .await,
        Err(AuthError::RefreshTokenAlreadyUsed)
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // The new token works and is in turn spent.
    auth.oauth_token_refresh("client-1", "rt1", Some("secret-1"))
        .await
        .unwrap();
    assert!(matches!(
        auth.oauth_token_refresh("client-1", "rt1", Some("secret-1"))
            .await,
        Err(AuthError::RefreshTokenAlreadyUsed)
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    // Another client knows nothing of it.
    let other = AuthClient::new(&server.uri(), "anon").unwrap();
    other
        .oauth_token_refresh("client-1", "rt0", None)
        .await
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn stateless_guard_ignores_failures_and_unrotated_tokens() {
    // A failed refresh spends nothing.
    let server =
        failing_server(ResponseTemplate::new(503).set_body_json(json!({"message": "unavailable"})))
            .await;
    let auth = AuthClient::new(&server.uri(), "anon").unwrap();
    for _ in 0..2 {
        assert_eq!(
            auth.oauth_token_refresh("c", "rt0", None)
                .await
                .unwrap_err()
                .status(),
            Some(503)
        );
    }
    assert_eq!(token_requests(&server).await.len(), 2);

    // A server that keeps the refresh token (or omits it) spends nothing.
    for body in [
        json!({"access_token": "a", "token_type": "bearer", "refresh_token": "rt0"}),
        json!({"access_token": "a", "token_type": "bearer"}),
    ] {
        let server = failing_server(ResponseTemplate::new(200).set_body_json(body)).await;
        let auth = AuthClient::new(&server.uri(), "anon").unwrap();
        auth.oauth_token_refresh("c", "rt0", None).await.unwrap();
        auth.oauth_token_refresh("c", "rt0", None).await.unwrap();
        assert_eq!(token_requests(&server).await.len(), 2);
    }
}

#[tokio::test]
async fn the_guard_remembers_a_bounded_number_of_tokens() {
    let (server, calls) = rotating_server(Duration::ZERO).await;
    let auth = AuthClient::new(&server.uri(), "anon").unwrap();
    for i in 0..65 {
        auth.oauth_token_refresh("c", &format!("old-{i}"), None)
            .await
            .unwrap();
    }
    // The oldest of 65 fell out of the 64-entry history; the newest did not.
    auth.oauth_token_refresh("c", "old-0", None).await.unwrap();
    assert!(matches!(
        auth.oauth_token_refresh("c", "old-64", None).await,
        Err(AuthError::RefreshTokenAlreadyUsed)
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 66);
}

#[tokio::test]
async fn grants_built_from_a_client_feed_its_guard() {
    let (server, calls) = rotating_server(Duration::ZERO).await;
    let auth = AuthClient::new(&server.uri(), "anon").unwrap();
    let g = ManagedOAuthGrant::builder_for(&auth, "client-1")
        .tokens(tokens_expiring_in(-10))
        .build()
        .unwrap();
    assert_eq!(g.access_token().await.unwrap(), "at1");
    assert!(matches!(
        auth.oauth_token_refresh("client-1", "rt0", None).await,
        Err(AuthError::RefreshTokenAlreadyUsed)
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn refresh_token_already_used_is_documented_and_displayable() {
    let msg = AuthError::RefreshTokenAlreadyUsed.to_string();
    assert!(msg.contains("already used"), "{msg}");
    let _: Value = json!(msg);
}

// ─── A panicking persister ────────────────────────────────────

fn boom(_tokens: OAuthTokens) -> Result<(), String> {
    panic!("persister panicked (test)")
}

/// A persister that panics is a failed persist: the refresh fails (the
/// rotated tokens are never used unpersisted) and the call returns, instead
/// of waiting forever on a driver task the panic killed.
#[tokio::test]
async fn a_panicking_persister_fails_the_refresh_without_hanging() {
    let (server, calls) = rotating_server(Duration::ZERO).await;
    let g = ManagedOAuthGrant::builder(server.uri(), "client-1")
        .client_secret("secret-1")
        .tokens(tokens_expiring_in(-10))
        .persist(|tokens: OAuthTokens| async move { boom(tokens) })
        .build()
        .unwrap();

    let result = tokio::time::timeout(Duration::from_secs(5), g.access_token())
        .await
        .expect("access_token must not hang on a panicking persister");
    assert!(
        matches!(&result, Err(AuthError::Storage(m)) if m.contains("panicked")),
        "{result:?}"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(!g.is_revoked());
    // The driver is alive.
    let tokens = tokio::time::timeout(Duration::from_secs(5), g.tokens())
        .await
        .expect("tokens must not hang");
    assert!(tokens.is_some());
}
