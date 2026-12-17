//! Offline wiremock integration tests for `supabase-client-ssr` covering
//! cookie refresh rotation, PKCE callbacks, Axum, Actix-web, Leptos, and Dioxus.

#![cfg(not(target_arch = "wasm32"))]

use std::sync::Arc;

use serde_json::json;
use supabase_client_auth::SessionStore;
use supabase_client_core::{SupabaseClient, SupabaseConfig};
use supabase_client_ssr::{
    create_server_client, encode_cookie_payload, handle_pkce_callback, CallbackQuery,
    CookieOptions, CookieSessionStore, InMemoryCookieJar, ServerClientOptions, ServerFnContext,
};
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn sample_user_json() -> serde_json::Value {
    json!({
        "id": "00000000-0000-0000-0000-000000000042",
        "aud": "authenticated",
        "role": "authenticated",
        "email": "ssr@example.com"
    })
}

fn sample_session_json(access_token: &str, refresh_token: &str, expires_at: i64) -> String {
    json!({
        "access_token": access_token,
        "refresh_token": refresh_token,
        "expires_in": 3600,
        "expires_at": expires_at,
        "token_type": "bearer",
        "user": sample_user_json()
    })
    .to_string()
}

fn far_future_epoch() -> i64 {
    supabase_client_core::platform::now_unix_secs() + 7200
}

#[tokio::test]
async fn server_client_refreshes_expired_cookie_and_rotates_set_cookie() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/auth/v1/token"))
        .and(query_param("grant_type", "refresh_token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "fresh-jwt",
            "refresh_token": "fresh-rt",
            "expires_in": 3600,
            "token_type": "bearer",
            "user": sample_user_json()
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/auth/v1/user"))
        .and(header("authorization", "Bearer fresh-jwt"))
        .respond_with(ResponseTemplate::new(200).set_body_json(sample_user_json()))
        .expect(1)
        .mount(&server)
        .await;

    let expired_session = sample_session_json("expired-jwt", "old-rt", 100);
    let cookie_val = encode_cookie_payload(&expired_session);
    let cookie_header = format!("sb-test-auth-token={cookie_val}");

    let jar = Arc::new(InMemoryCookieJar::from_cookie_header(&cookie_header));
    let opts = ServerClientOptions::dev_localhost().storage_key("sb-test-auth-token");
    let ssr = create_server_client(
        SupabaseConfig::new(server.uri(), "anon-key"),
        Arc::clone(&jar),
        opts,
    )
    .unwrap();

    let session = ssr.initialize_session().await.unwrap().expect("refreshed");
    assert_eq!(session.access_token, "fresh-jwt");
    assert_eq!(
        ssr.client().access_token_handle().get().as_deref(),
        Some("fresh-jwt")
    );

    let user = ssr.verified_user().await.unwrap();
    assert_eq!(user.email.as_deref(), Some("ssr@example.com"));

    let set_cookies = jar.set_cookie_headers().unwrap();
    assert!(
        set_cookies
            .iter()
            .any(|h| h.starts_with("sb-test-auth-token=base64-")),
        "expected rotated session Set-Cookie, got {set_cookies:?}"
    );
}

#[tokio::test]
async fn pkce_callback_exchanges_code_and_sanitizes_next() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/auth/v1/token"))
        .and(query_param("grant_type", "pkce"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "pkce-jwt",
            "refresh_token": "pkce-rt",
            "expires_in": 3600,
            "token_type": "bearer",
            "user": sample_user_json()
        })))
        .expect(1)
        .mount(&server)
        .await;

    let jar = Arc::new(InMemoryCookieJar::new());
    let store = CookieSessionStore::new(Arc::clone(&jar), CookieOptions::dev_localhost());
    // Persist the PKCE verifier in the cookie jar as get_oauth_url would.
    store
        .set_item(
            "sb-test-auth-token-code-verifier",
            "verifier_secret_123456789012345678901234567890",
        )
        .await
        .unwrap();

    let ssr = create_server_client(
        SupabaseConfig::new(server.uri(), "anon-key"),
        Arc::clone(&jar),
        ServerClientOptions::dev_localhost().storage_key("sb-test-auth-token"),
    )
    .unwrap();

    // Malicious `next` must be rejected and replaced with `/dashboard`.
    let outcome = handle_pkce_callback(
        ssr.auth(),
        &CallbackQuery {
            code: Some("auth_code_xyz".to_string()),
            next: Some("https://evil.example/steal".to_string()),
            ..Default::default()
        },
        "/dashboard",
    )
    .await
    .unwrap();

    assert_eq!(outcome.session.access_token, "pkce-jwt");
    assert_eq!(outcome.redirect_to, "/dashboard");

    // Error callback returns InvalidCallback.
    let err = handle_pkce_callback(
        ssr.auth(),
        &CallbackQuery {
            error: Some("access_denied".to_string()),
            error_description: Some("User cancelled".to_string()),
            ..Default::default()
        },
        "/",
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("User cancelled"));
}

#[cfg(feature = "axum")]
#[tokio::test]
async fn axum_layer_extractors_and_pkce_callback_end_to_end() {
    use axum::body::Body;
    use axum::http::{header, Request, StatusCode};
    use axum::routing::get;
    use axum::Router;
    use http_body_util::BodyExt;
    use supabase_client_ssr::axum::{
        pkce_callback_handler, OptionalSupabaseUser, SupabaseSsrLayer, SupabaseUser,
    };
    use tower::ServiceExt;

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/auth/v1/user"))
        .and(header("authorization", "Bearer valid-jwt"))
        .respond_with(ResponseTemplate::new(200).set_body_json(sample_user_json()))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/auth/v1/token"))
        .and(query_param("grant_type", "pkce"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "cb-jwt",
            "refresh_token": "cb-rt",
            "expires_in": 3600,
            "token_type": "bearer",
            "user": sample_user_json()
        })))
        .mount(&server)
        .await;

    let opts = ServerClientOptions::dev_localhost().storage_key("sb-axum-auth-token");
    let app = Router::new()
        .route(
            "/me",
            get(|SupabaseUser(u): SupabaseUser| async move { u.email.unwrap_or_default() }),
        )
        .route(
            "/opt",
            get(|OptionalSupabaseUser(u): OptionalSupabaseUser| async move {
                u.map_or_else(|| "anon".to_string(), |user| user.email.unwrap_or_default())
            }),
        )
        .route("/auth/callback", get(pkce_callback_handler))
        .layer(SupabaseSsrLayer::with_options(
            SupabaseConfig::new(server.uri(), "anon-key"),
            opts,
        ));

    // 1. Anonymous request to protected route -> 401
    let res = app
        .clone()
        .oneshot(Request::builder().uri("/me").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // 2. Anonymous request to optional route -> 200 "anon"
    let res = app
        .clone()
        .oneshot(Request::builder().uri("/opt").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"anon");

    // 3. Authenticated request with valid cookie -> 200 "ssr@example.com"
    let session_json = sample_session_json("valid-jwt", "valid-rt", far_future_epoch());
    let cookie = format!(
        "sb-axum-auth-token={}",
        encode_cookie_payload(&session_json)
    );
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/me")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"ssr@example.com");

    // 4. PKCE /auth/callback exchanges code, sets session cookie, redirects safely
    let verifier_cookie = format!(
        "sb-axum-auth-token-code-verifier={}",
        encode_cookie_payload("verifier_secret_123456789012345678901234567890")
    );
    let res = app
        .oneshot(
            Request::builder()
                .uri("/auth/callback?code=ok_code&next=/welcome")
                .header(header::COOKIE, verifier_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        res.headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
        "/welcome"
    );
    assert!(res.headers().get_all(header::SET_COOKIE).iter().count() >= 1);
}

#[cfg(feature = "actix")]
#[tokio::test]
async fn actix_middleware_and_extractors_end_to_end() {
    use actix_web::{test, web, App, HttpResponse};
    use supabase_client_ssr::actix::{
        ActixOptionalSupabaseUser, ActixSupabaseUser, SupabaseSsrMiddleware,
    };

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/auth/v1/user"))
        .and(header("authorization", "Bearer actix-jwt"))
        .respond_with(ResponseTemplate::new(200).set_body_json(sample_user_json()))
        .mount(&server)
        .await;

    let opts = ServerClientOptions::dev_localhost().storage_key("sb-actix-auth-token");
    let app = test::init_service(
        App::new()
            .wrap(SupabaseSsrMiddleware::with_options(
                SupabaseConfig::new(server.uri(), "anon-key"),
                opts,
            ))
            .route(
                "/me",
                web::get().to(|ActixSupabaseUser(u): ActixSupabaseUser| async move {
                    HttpResponse::Ok().body(u.email.unwrap_or_default())
                }),
            )
            .route(
                "/opt",
                web::get().to(
                    |ActixOptionalSupabaseUser(u): ActixOptionalSupabaseUser| async move {
                        HttpResponse::Ok().body(
                            u.map_or_else(|| "anon".to_string(), |x| x.email.unwrap_or_default()),
                        )
                    },
                ),
            ),
    )
    .await;

    // Anonymous -> 401 on /me, "anon" on /opt
    let req = test::TestRequest::get().uri("/me").to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), actix_web::http::StatusCode::UNAUTHORIZED);

    let req = test::TestRequest::get().uri("/opt").to_request();
    let body = test::call_and_read_body(&app, req).await;
    assert_eq!(&body[..], b"anon");

    // Authenticated cookie -> 200 "ssr@example.com"
    let session_json = sample_session_json("actix-jwt", "actix-rt", far_future_epoch());
    let cookie = format!(
        "sb-actix-auth-token={}",
        encode_cookie_payload(&session_json)
    );
    let req = test::TestRequest::get()
        .uri("/me")
        .insert_header(("cookie", cookie))
        .to_request();
    let body = test::call_and_read_body(&app, req).await;
    assert_eq!(&body[..], b"ssr@example.com");
}

#[cfg(all(feature = "leptos", feature = "dioxus"))]
#[tokio::test]
async fn leptos_and_dioxus_server_fn_and_hydration_handoff() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/auth/v1/user"))
        .and(header("authorization", "Bearer hyd-jwt"))
        .respond_with(ResponseTemplate::new(200).set_body_json(sample_user_json()))
        .mount(&server)
        .await;

    let session_json = sample_session_json("hyd-jwt", "hyd-rt", far_future_epoch());
    let mut req_headers = http::HeaderMap::new();
    req_headers.insert(
        http::header::COOKIE,
        http::HeaderValue::from_str(&format!(
            "sb-fw-auth-token={}",
            encode_cookie_payload(&session_json)
        ))
        .unwrap(),
    );

    let opts = ServerClientOptions::dev_localhost().storage_key("sb-fw-auth-token");
    let ctx: ServerFnContext = supabase_client_ssr::leptos::server_fn_client(
        SupabaseConfig::new(server.uri(), "anon-key"),
        &req_headers,
        opts.clone(),
    )
    .await
    .unwrap();

    let hydration = ctx.hydration_session(true).await.unwrap().expect("session");
    assert_eq!(hydration.user.email.as_deref(), Some("ssr@example.com"));
    assert_eq!(hydration.access_token.as_deref(), Some("hyd-jwt"));

    // Client-side hydration sets short-lived access token (and clears on None).
    let browser_client =
        Arc::new(SupabaseClient::new(SupabaseConfig::new(server.uri(), "anon-key")).unwrap());
    supabase_client_ssr::leptos::hydrate_browser_client(&browser_client, Some(&hydration));
    assert_eq!(
        browser_client.access_token_handle().get().as_deref(),
        Some("hyd-jwt")
    );
    supabase_client_ssr::dioxus::hydrate_client(&browser_client, None);
    assert_eq!(browser_client.access_token_handle().get(), None);

    // Dioxus server_fn_client works identically and flushes response headers.
    let dctx = supabase_client_ssr::dioxus::server_fn_client(
        SupabaseConfig::new(server.uri(), "anon-key"),
        &req_headers,
        opts,
    )
    .await
    .unwrap();
    let mut resp_headers = http::HeaderMap::new();
    dctx.apply_response_cookies(&mut resp_headers).unwrap();
}

#[tokio::test]
async fn server_client_options_debug_verified_claims_and_hydration_variants() {
    use supabase_client_ssr::SsrError;

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/auth/v1/user"))
        .and(header("authorization", "Bearer hs256-jwt"))
        .respond_with(ResponseTemplate::new(200).set_body_json(sample_user_json()))
        .mount(&server)
        .await;

    let opts = ServerClientOptions::new()
        .cookie_options(CookieOptions::dev_localhost())
        .storage_key("sb-claims-auth-token");

    // 1. Anonymous client: verified_user / verified_claims -> Unauthenticated, hydration_session -> Ok(None)
    let anon_jar = Arc::new(InMemoryCookieJar::new());
    let anon_ssr = create_server_client(
        SupabaseConfig::new(server.uri(), "anon-key"),
        Arc::clone(&anon_jar),
        opts.clone(),
    )
    .unwrap();
    assert!(format!("{anon_ssr:?}").contains("ServerSupabaseClient"));
    assert!(matches!(
        anon_ssr.verified_user().await,
        Err(SsrError::Unauthenticated)
    ));
    assert!(matches!(
        anon_ssr.verified_claims().await,
        Err(SsrError::Unauthenticated)
    ));
    assert!(anon_ssr.hydration_session(false).await.unwrap().is_none());

    // 2. Authenticated client with HS256-shaped JWT: verified_claims falls back to /auth/v1/user,
    //    and hydration_session(false) omits access_token while keeping verified user.
    use base64::Engine;
    let hdr =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
    let pay = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(format!(
        r#"{{"sub":"00000000-0000-0000-0000-000000000042","email":"ssr@example.com","exp":{}}}"#,
        far_future_epoch()
    ));
    let hs256_jwt = format!("{hdr}.{pay}.c2ln");
    Mock::given(method("GET"))
        .and(path("/auth/v1/user"))
        .and(header("authorization", format!("Bearer {hs256_jwt}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(sample_user_json()))
        .mount(&server)
        .await;

    let session_json = sample_session_json(&hs256_jwt, "rt-1", far_future_epoch());
    let jar = Arc::new(InMemoryCookieJar::from_cookie_header(&format!(
        "sb-claims-auth-token={}",
        encode_cookie_payload(&session_json)
    )));
    let ssr = create_server_client(
        SupabaseConfig::new(server.uri(), "anon-key"),
        Arc::clone(&jar),
        opts,
    )
    .unwrap();
    ssr.initialize_session().await.unwrap().expect("session");

    let claims = ssr.verified_claims().await.unwrap();
    assert_eq!(
        claims.claims.get("email").and_then(|v| v.as_str()),
        Some("ssr@example.com")
    );

    let hyd_no_tok = ssr.hydration_session(false).await.unwrap().expect("hyd");
    assert_eq!(hyd_no_tok.user.email.as_deref(), Some("ssr@example.com"));
    assert!(hyd_no_tok.access_token.is_none());
}

#[cfg(feature = "axum")]
#[tokio::test]
async fn axum_error_mappings_missing_layer_and_edge_cases() {
    use axum::body::Body;
    use axum::http::{header, Request, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::get;
    use axum::Router;
    use http_body_util::BodyExt;
    use supabase_client_ssr::axum::{
        pkce_callback_handler, OptionalSupabaseUser, SupabaseSsrLayer, SupabaseUser,
    };
    use supabase_client_ssr::{ServerSupabaseClient, SsrError};
    use tower::ServiceExt;

    // 1. SsrError -> Axum StatusCode mappings
    assert_eq!(
        SsrError::Unauthenticated.into_response().status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        SsrError::InvalidCallback("missing code".into())
            .into_response()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        SsrError::InvalidCookie("bad attr".into())
            .into_response()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        SsrError::MissingMiddleware.into_response().status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(
        SsrError::Auth(supabase_client_auth::AuthError::api(403, "forbidden", None))
            .into_response()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        SsrError::Auth(supabase_client_auth::AuthError::NoSession)
            .into_response()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        SsrError::Core(supabase_client_core::SupabaseError::Config(
            "bad url".into()
        ))
        .into_response()
        .status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );

    // 2. Layer::new & Debug
    let default_layer =
        SupabaseSsrLayer::new(SupabaseConfig::new("https://example.supabase.co", "k"));
    assert!(format!("{default_layer:?}").contains("SupabaseSsrLayer"));

    // 3. Missing middleware layer -> 500 across all extractors
    let unlayered = Router::new()
        .route("/client", get(|_: ServerSupabaseClient| async { "ok" }))
        .route("/user", get(|_: SupabaseUser| async { "ok" }))
        .route("/opt", get(|_: OptionalSupabaseUser| async { "ok" }));
    for uri in ["/client", "/user", "/opt"] {
        let res = unlayered
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR, "uri={uri}");
    }

    // 4. Layered router: OptionalSupabaseUser authenticated, bad callback (400), upstream 403 error
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/auth/v1/user"))
        .and(header("authorization", "Bearer good-jwt"))
        .respond_with(ResponseTemplate::new(200).set_body_json(sample_user_json()))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/auth/v1/user"))
        .and(header("authorization", "Bearer revoked-jwt"))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({"msg": "revoked"})))
        .mount(&server)
        .await;

    let opts = ServerClientOptions::dev_localhost().storage_key("sb-axum-edge");
    let app = Router::new()
        .route(
            "/opt",
            get(|OptionalSupabaseUser(u): OptionalSupabaseUser| async move {
                u.map_or_else(|| "anon".to_string(), |x| x.email.unwrap_or_default())
            }),
        )
        .route("/auth/callback", get(pkce_callback_handler))
        .layer(SupabaseSsrLayer::with_options(
            SupabaseConfig::new(server.uri(), "anon-key"),
            opts,
        ));

    // Authenticated OptionalSupabaseUser -> Some(user)
    let good_cookie = format!(
        "sb-axum-edge={}",
        encode_cookie_payload(&sample_session_json("good-jwt", "rt", far_future_epoch()))
    );
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/opt")
                .header(header::COOKIE, good_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"ssr@example.com");

    // Revoked JWT on OptionalSupabaseUser propagates upstream 403 error
    let bad_cookie = format!(
        "sb-axum-edge={}",
        encode_cookie_payload(&sample_session_json(
            "revoked-jwt",
            "rt",
            far_future_epoch()
        ))
    );
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/opt")
                .header(header::COOKIE, bad_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    // PKCE callback missing code -> 400 Bad Request
    let res = app
        .oneshot(
            Request::builder()
                .uri("/auth/callback?next=/home")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
}

#[cfg(feature = "actix")]
#[tokio::test]
async fn actix_error_mappings_missing_middleware_refresh_and_extractors() {
    use actix_web::http::StatusCode;
    use actix_web::{test, web, App, HttpResponse, ResponseError};
    use supabase_client_ssr::actix::{
        ActixOptionalSupabaseUser, ActixSupabaseClient, ActixSupabaseUser, SupabaseSsrMiddleware,
    };
    use supabase_client_ssr::SsrError;

    // 1. ResponseError::status_code mappings
    assert_eq!(
        SsrError::Unauthenticated.status_code(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        SsrError::InvalidCallback("missing".into()).status_code(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        SsrError::InvalidCookie("bad".into()).status_code(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        SsrError::MissingMiddleware.status_code(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(
        SsrError::Auth(supabase_client_auth::AuthError::api(403, "forbidden", None)).status_code(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        SsrError::Auth(supabase_client_auth::AuthError::NoSession).status_code(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        SsrError::Core(supabase_client_core::SupabaseError::Config("bad".into())).status_code(),
        StatusCode::INTERNAL_SERVER_ERROR
    );

    // 2. Middleware::new & Debug
    let default_mw =
        SupabaseSsrMiddleware::new(SupabaseConfig::new("https://example.supabase.co", "k"));
    assert!(format!("{default_mw:?}").contains("SupabaseSsrMiddleware"));

    // 3. Missing middleware -> 500 across all 3 Actix extractors
    let unlayered = test::init_service(
        App::new()
            .route(
                "/client",
                web::get().to(|_: ActixSupabaseClient| async { HttpResponse::Ok().finish() }),
            )
            .route(
                "/user",
                web::get().to(|_: ActixSupabaseUser| async { HttpResponse::Ok().finish() }),
            )
            .route(
                "/opt",
                web::get().to(|_: ActixOptionalSupabaseUser| async { HttpResponse::Ok().finish() }),
            ),
    )
    .await;
    for uri in ["/client", "/user", "/opt"] {
        let resp =
            test::call_service(&unlayered, test::TestRequest::get().uri(uri).to_request()).await;
        assert_eq!(
            resp.status(),
            StatusCode::INTERNAL_SERVER_ERROR,
            "uri={uri}"
        );
    }

    // 4. Layered Actix: expired cookie refresh + Set-Cookie rotation + multiple Cookie headers +
    //    ActixSupabaseClient & ActixOptionalSupabaseUser authenticated
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/auth/v1/token"))
        .and(query_param("grant_type", "refresh_token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "actix-refreshed-jwt",
            "refresh_token": "actix-refreshed-rt",
            "expires_in": 3600,
            "token_type": "bearer",
            "user": sample_user_json()
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/auth/v1/user"))
        .and(header("authorization", "Bearer actix-refreshed-jwt"))
        .respond_with(ResponseTemplate::new(200).set_body_json(sample_user_json()))
        .mount(&server)
        .await;

    let opts = ServerClientOptions::dev_localhost().storage_key("sb-actix-rot");
    let app = test::init_service(
        App::new()
            .wrap(SupabaseSsrMiddleware::with_options(
                SupabaseConfig::new(server.uri(), "anon-key"),
                opts,
            ))
            .route(
                "/client",
                web::get().to(|ActixSupabaseClient(c): ActixSupabaseClient| async move {
                    HttpResponse::Ok().body(c.client().supabase_url().to_string())
                }),
            )
            .route(
                "/opt",
                web::get().to(
                    |ActixOptionalSupabaseUser(u): ActixOptionalSupabaseUser| async move {
                        HttpResponse::Ok().body(
                            u.map_or_else(|| "anon".to_string(), |x| x.email.unwrap_or_default()),
                        )
                    },
                ),
            ),
    )
    .await;

    let expired_cookie = format!(
        "sb-actix-rot={}",
        encode_cookie_payload(&sample_session_json("expired", "old-rt", 100))
    );
    let req = test::TestRequest::get()
        .uri("/opt")
        .append_header(("cookie", "theme=dark"))
        .append_header(("cookie", expired_cookie))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let has_rotated_cookie = resp
        .headers()
        .get_all(actix_web::http::header::SET_COOKIE)
        .any(|v| v.to_str().unwrap_or("").starts_with("sb-actix-rot=base64-"));
    assert!(has_rotated_cookie, "expected rotated Set-Cookie header");
    let body = test::read_body(resp).await;
    assert_eq!(&body[..], b"ssr@example.com");

    // ActixSupabaseClient extractor works cleanly
    let resp = test::call_service(&app, test::TestRequest::get().uri("/client").to_request()).await;
    assert_eq!(resp.status(), StatusCode::OK);
}
