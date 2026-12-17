//! Offline wiremock integration tests for v1.0.0 Auth capabilities:
//! - Concurrent PKCE flows (`flow_id`)
//! - `SignOutReason` on `AuthChangeEvent::SignedOut`
//! - MFA Recovery Codes (`generate`, `get_status`, `regenerate`, `unenroll`, `verify`)
//! - Passkeys / WebAuthn (`register`, `sign_in`, `list`, `update`, `delete`, admin `list`/`delete`)
//! - Admin SAML SSO Providers CRUD
//! - Admin Custom OIDC/OAuth Providers CRUD
//! - Admin Update MFA Factor

use serde_json::{json, Value as JsonValue};
use supabase_client_auth::{
    AdminUpdateMfaFactorParams, AuthChangeEvent, AuthClient, AuthClientOptions,
    CreateCustomProviderParams, CreateSsoProviderParams, CustomProviderType, FlowType,
    OAuthProvider, PasskeyAuthenticationOptionsParams, PasskeyAuthenticator, PasskeyFuture,
    PasskeyRegistrationOptionsParams, SignOutReason, SignOutScope, UpdateCustomProviderParams,
    UpdatePasskeyParams, UpdateSsoProviderParams,
};
use wiremock::matchers::{body_partial_json, header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn sample_session_json(access_token: &str, refresh_token: &str) -> JsonValue {
    json!({
        "access_token": access_token,
        "token_type": "bearer",
        "expires_in": 3600,
        "refresh_token": refresh_token,
        "user": {
            "id": "00000000-0000-0000-0000-000000000001",
            "aud": "authenticated",
            "email": "alice@example.com"
        }
    })
}

#[tokio::test]
async fn concurrent_pkce_flows_exchange_out_of_order_by_flow_id() {
    let server = MockServer::start().await;
    let auth = AuthClient::with_options(
        &server.uri(),
        "anon-key",
        AuthClientOptions::default().flow_type(FlowType::Pkce),
    )
    .unwrap();

    // Start two concurrent OAuth PKCE flows (e.g. two browser tabs)
    let flow_a = auth
        .get_oauth_sign_in_url_with_flow(OAuthProvider::GitHub, None, None)
        .await
        .unwrap();
    let flow_b = auth
        .get_oauth_sign_in_url_with_flow(OAuthProvider::Google, None, None)
        .await
        .unwrap();
    let id_a = flow_a.flow_id.expect("flow_a must carry flow_id");
    let id_b = flow_b.flow_id.expect("flow_b must carry flow_id");
    assert_ne!(id_a, id_b);

    // Exchange flow_a FIRST (out of order — even though flow_b started later!)
    Mock::given(method("POST"))
        .and(path("/auth/v1/token"))
        .and(query_param("grant_type", "pkce"))
        .and(body_partial_json(json!({ "auth_code": "code-a" })))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(sample_session_json("tok-a", "ref-a")),
        )
        .expect(1)
        .mount(&server)
        .await;

    let session_a = auth
        .exchange_code_for_session_with_flow("code-a", None, Some(&id_a))
        .await
        .expect("flow_a exchange should succeed");
    assert_eq!(session_a.access_token, "tok-a");

    // Reusing flow_a must fail (single-use)
    assert!(auth
        .exchange_code_for_session_with_flow("code-a-again", None, Some(&id_a))
        .await
        .is_err());

    // flow_b must STILL be intact and exchangeable!
    Mock::given(method("POST"))
        .and(path("/auth/v1/token"))
        .and(query_param("grant_type", "pkce"))
        .and(body_partial_json(json!({ "auth_code": "code-b" })))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(sample_session_json("tok-b", "ref-b")),
        )
        .expect(1)
        .mount(&server)
        .await;

    let session_b = auth
        .exchange_code_for_session_with_flow("code-b", None, Some(&id_b))
        .await
        .expect("flow_b exchange should still succeed");
    assert_eq!(session_b.access_token, "tok-b");
}

#[tokio::test]
async fn sign_out_reason_distinguishes_user_initiated_vs_session_expired() {
    let server = MockServer::start().await;
    let auth = AuthClient::new(&server.uri(), "anon-key").unwrap();
    let mut sub = auth.on_auth_state_change();
    let init = sub.next().await.unwrap();
    assert_eq!(init.event, AuthChangeEvent::InitialSession);
    assert_eq!(init.sign_out_reason, None);

    // 1. User-initiated sign-out
    Mock::given(method("POST"))
        .and(path("/auth/v1/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(sample_session_json("at-1", "rt-1")))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/auth/v1/logout"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;

    let session = auth
        .sign_in_with_password_email("alice@example.com", "secret")
        .await
        .unwrap();
    let signed_in = sub.next().await.unwrap();
    assert_eq!(signed_in.event, AuthChangeEvent::SignedIn);
    assert_eq!(signed_in.sign_out_reason, None);

    auth.sign_out_with_scope(&session.access_token, SignOutScope::Local)
        .await
        .unwrap();
    let signed_out = sub.next().await.unwrap();
    assert_eq!(signed_out.event, AuthChangeEvent::SignedOut);
    assert_eq!(
        signed_out.sign_out_reason,
        Some(SignOutReason::UserInitiated)
    );

    // 2. Session-expired involuntary sign-out (terminal invalid_grant on refresh)
    server.reset().await;
    Mock::given(method("POST"))
        .and(path("/auth/v1/token"))
        .and(query_param("grant_type", "password"))
        .respond_with(ResponseTemplate::new(200).set_body_json(sample_session_json("at-2", "rt-2")))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/auth/v1/token"))
        .and(query_param("grant_type", "refresh_token"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": "invalid_grant",
            "error_code": "refresh_token_not_found",
            "error_description": "Invalid Refresh Token"
        })))
        .mount(&server)
        .await;

    let s2 = auth
        .sign_in_with_password_email("alice@example.com", "secret")
        .await
        .unwrap();
    let _ = sub.next().await.unwrap(); // SignedIn

    let err = auth.refresh_session(&s2.refresh_token).await;
    assert!(err.is_err());
    let expired_evt = sub.next().await.unwrap();
    assert_eq!(expired_evt.event, AuthChangeEvent::SignedOut);
    assert_eq!(
        expired_evt.sign_out_reason,
        Some(SignOutReason::SessionExpired)
    );
}

#[tokio::test]
async fn mfa_recovery_codes_full_lifecycle() {
    let server = MockServer::start().await;
    let auth = AuthClient::new(&server.uri(), "anon-key").unwrap();
    let mut sub = auth.on_auth_state_change();
    let _ = sub.next().await.unwrap(); // InitialSession

    Mock::given(method("POST"))
        .and(path("/auth/v1/factors/recovery-codes"))
        .and(header("authorization", "Bearer user-jwt"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "rc-1",
            "codes": ["AAAA-1111", "BBBB-2222"],
            "created_at": "2026-12-17T00:00:00Z"
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/auth/v1/factors/recovery-codes"))
        .and(header("authorization", "Bearer user-jwt"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "enabled": true,
            "remaining": 2,
            "total": 2
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("PUT"))
        .and(path("/auth/v1/factors/recovery-codes"))
        .and(header("authorization", "Bearer user-jwt"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "rc-2",
            "codes": ["CCCC-3333", "DDDD-4444"]
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/auth/v1/factors/recovery-codes/verify"))
        .and(body_partial_json(json!({ "code": "CCCC-3333" })))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(sample_session_json("aal2-jwt", "aal2-rt")),
        )
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("DELETE"))
        .and(path("/auth/v1/factors/recovery-codes"))
        .and(header("authorization", "Bearer aal2-jwt"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    let gen = auth.mfa_generate_recovery_codes("user-jwt").await.unwrap();
    assert_eq!(gen.codes, vec!["AAAA-1111", "BBBB-2222"]);

    let status = auth
        .mfa_get_recovery_codes_status("user-jwt")
        .await
        .unwrap();
    assert!(status.enabled);
    assert_eq!(status.remaining, 2);

    let regen = auth
        .mfa_regenerate_recovery_codes("user-jwt")
        .await
        .unwrap();
    assert_eq!(regen.codes, vec!["CCCC-3333", "DDDD-4444"]);

    let verified = auth
        .mfa_verify_recovery_code("user-jwt", "CCCC-3333")
        .await
        .unwrap();
    assert_eq!(verified.access_token, "aal2-jwt");
    let evt = sub.next().await.unwrap();
    assert_eq!(evt.event, AuthChangeEvent::MfaChallengeVerified);

    auth.mfa_unenroll_recovery_codes("aal2-jwt").await.unwrap();
}

struct MockAuthenticator;

impl PasskeyAuthenticator for MockAuthenticator {
    fn create_credential<'a>(&'a self, options: &'a JsonValue) -> PasskeyFuture<'a, JsonValue> {
        let challenge = options["challenge"].clone();
        Box::pin(async move {
            Ok(json!({
                "id": "cred-abc",
                "type": "public-key",
                "response": { "challenge": challenge }
            }))
        })
    }

    fn get_assertion<'a>(&'a self, options: &'a JsonValue) -> PasskeyFuture<'a, JsonValue> {
        let challenge = options["challenge"].clone();
        Box::pin(async move {
            Ok(json!({
                "id": "cred-abc",
                "type": "public-key",
                "response": { "challenge": challenge }
            }))
        })
    }
}

#[tokio::test]
async fn passkeys_user_and_admin_lifecycle() {
    let server = MockServer::start().await;
    let auth = AuthClient::new(&server.uri(), "service-role-key").unwrap();
    let authenticator = MockAuthenticator;

    // Registration 2-step via register_passkey
    Mock::given(method("POST"))
        .and(path("/auth/v1/passkeys/registration/options"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "challenge_id": "ch-reg-1",
            "options": { "challenge": "reg-nonce" }
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/auth/v1/passkeys/registration/verify"))
        .and(body_partial_json(json!({
            "challenge_id": "ch-reg-1",
            "friendly_name": "MacBook Touch ID"
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "pk-1",
            "friendly_name": "MacBook Touch ID",
            "transports": ["internal"]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let pk = auth
        .register_passkey(
            "user-jwt",
            &authenticator,
            &PasskeyRegistrationOptionsParams {
                friendly_name: Some("MacBook Touch ID".into()),
            },
        )
        .await
        .unwrap();
    assert_eq!(pk.id, "pk-1");

    // Sign-in 2-step via sign_in_with_passkey
    Mock::given(method("POST"))
        .and(path("/auth/v1/passkeys/authentication/options"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "challenge_id": "ch-auth-1",
            "options": { "challenge": "auth-nonce" }
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/auth/v1/passkeys/authentication/verify"))
        .and(body_partial_json(json!({ "challenge_id": "ch-auth-1" })))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(sample_session_json("pk-jwt", "pk-rt")),
        )
        .expect(1)
        .mount(&server)
        .await;

    let session = auth
        .sign_in_with_passkey(
            &authenticator,
            &PasskeyAuthenticationOptionsParams {
                email: Some("alice@example.com".into()),
            },
        )
        .await
        .unwrap();
    assert_eq!(session.access_token, "pk-jwt");

    // User list / update / delete
    Mock::given(method("GET"))
        .and(path("/auth/v1/passkeys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "passkeys": [{ "id": "pk-1", "friendly_name": "MacBook Touch ID" }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .and(path("/auth/v1/passkeys/pk-1"))
        .and(body_partial_json(json!({ "friendly_name": "Work Laptop" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "pk-1",
            "friendly_name": "Work Laptop"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/auth/v1/passkeys/pk-1"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    assert_eq!(auth.list_passkeys("pk-jwt").await.unwrap().len(), 1);
    let updated = auth
        .update_passkey(
            "pk-jwt",
            "pk-1",
            &UpdatePasskeyParams {
                friendly_name: "Work Laptop".into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(updated.friendly_name.as_deref(), Some("Work Laptop"));
    auth.delete_passkey("pk-jwt", "pk-1").await.unwrap();

    // Admin list / delete passkeys
    Mock::given(method("GET"))
        .and(path("/auth/v1/admin/users/u-1/passkeys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            { "id": "pk-2", "friendly_name": "YubiKey" }
        ])))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/auth/v1/admin/users/u-1/passkeys/pk-2"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    let admin = auth.admin();
    assert_eq!(admin.list_passkeys("u-1").await.unwrap().len(), 1);
    admin.delete_passkey("u-1", "pk-2").await.unwrap();
}

#[tokio::test]
async fn admin_sso_custom_providers_and_update_mfa_factor() {
    let server = MockServer::start().await;
    let auth = AuthClient::new(&server.uri(), "service-role-key").unwrap();
    let admin = auth.admin();

    // 1. SAML SSO Provider CRUD
    let sso_json = json!({
        "id": "sso-1",
        "saml": { "entity_id": "https://idp.acme.com/saml" },
        "domains": [{ "domain": "acme.com" }]
    });
    Mock::given(method("POST"))
        .and(path("/auth/v1/admin/sso/providers"))
        .respond_with(ResponseTemplate::new(201).set_body_json(sso_json.clone()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/auth/v1/admin/sso/providers/sso-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(sso_json.clone()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/auth/v1/admin/sso/providers"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "items": [sso_json.clone()] })),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/auth/v1/admin/sso/providers/sso-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(sso_json.clone()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/auth/v1/admin/sso/providers/sso-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(sso_json))
        .expect(1)
        .mount(&server)
        .await;

    let mut create_sso = CreateSsoProviderParams::saml_url("https://idp.acme.com/metadata.xml");
    create_sso.domains.push("acme.com".into());
    assert_eq!(
        admin.create_sso_provider(&create_sso).await.unwrap().id,
        "sso-1"
    );
    assert_eq!(admin.get_sso_provider("sso-1").await.unwrap().id, "sso-1");
    assert_eq!(admin.list_sso_providers().await.unwrap().len(), 1);
    assert_eq!(
        admin
            .update_sso_provider(
                "sso-1",
                &UpdateSsoProviderParams {
                    domains: Some(vec!["acme.com".into()]),
                    ..Default::default()
                }
            )
            .await
            .unwrap()
            .id,
        "sso-1"
    );
    assert_eq!(
        admin.delete_sso_provider("sso-1").await.unwrap().id,
        "sso-1"
    );

    // 2. Custom OIDC / OAuth2 Provider CRUD
    let cp_json = json!({
        "identifier": "custom:acme-oidc",
        "provider_type": "oidc",
        "name": "Acme OIDC",
        "client_id": "cid-1",
        "enabled": true,
        "pkce_enabled": true,
        "scopes": ["openid", "email"]
    });
    Mock::given(method("POST"))
        .and(path("/auth/v1/admin/custom-providers"))
        .respond_with(ResponseTemplate::new(201).set_body_json(cp_json.clone()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/auth/v1/admin/custom-providers/custom:acme-oidc"))
        .respond_with(ResponseTemplate::new(200).set_body_json(cp_json.clone()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/auth/v1/admin/custom-providers"))
        .and(query_param("type", "oidc"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "providers": [cp_json.clone()] })),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/auth/v1/admin/custom-providers/custom:acme-oidc"))
        .respond_with(ResponseTemplate::new(200).set_body_json(cp_json))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/auth/v1/admin/custom-providers/custom:acme-oidc"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    let cp_params = CreateCustomProviderParams {
        provider_type: CustomProviderType::Oidc,
        identifier: "custom:acme-oidc".into(),
        name: "Acme OIDC".into(),
        client_id: "cid-1".into(),
        client_secret: "secret".into(),
        enabled: Some(true),
        pkce_enabled: Some(true),
        scopes: vec!["openid".into(), "email".into()],
        discovery_url: Some("https://idp.acme.com/.well-known/openid-configuration".into()),
        authorization_url: None,
        token_url: None,
        userinfo_url: None,
        attribute_mapping: None,
    };
    assert_eq!(
        admin
            .create_custom_provider(&cp_params)
            .await
            .unwrap()
            .identifier,
        "custom:acme-oidc"
    );
    assert_eq!(
        admin
            .get_custom_provider("custom:acme-oidc")
            .await
            .unwrap()
            .name,
        "Acme OIDC"
    );
    assert_eq!(
        admin
            .list_custom_providers(Some(CustomProviderType::Oidc))
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        admin
            .update_custom_provider(
                "custom:acme-oidc",
                &UpdateCustomProviderParams {
                    enabled: Some(false),
                    ..Default::default()
                }
            )
            .await
            .unwrap()
            .identifier,
        "custom:acme-oidc"
    );
    admin
        .delete_custom_provider("custom:acme-oidc")
        .await
        .unwrap();

    // 3. Admin Update MFA Factor
    Mock::given(method("PUT"))
        .and(path("/auth/v1/admin/users/u-1/factors/f-1"))
        .and(body_partial_json(
            json!({ "friendly_name": "Updated TOTP" }),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "f-1",
            "factor_type": "totp",
            "status": "verified",
            "friendly_name": "Updated TOTP"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let factor = admin
        .update_mfa_factor(
            "u-1",
            "f-1",
            &AdminUpdateMfaFactorParams {
                friendly_name: Some("Updated TOTP".into()),
                phone: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(factor.id, "f-1");
    assert_eq!(factor.friendly_name.as_deref(), Some("Updated TOTP"));
}
