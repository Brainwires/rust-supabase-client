//! Passkeys / WebAuthn API (`auth.passkey.*` and `auth.passkey_admin.*`).
//!
//! Provides both the explicit two-step server endpoints (`start_*` / `verify_*`)
//! and one-step high-level helpers (`register_passkey`, `sign_in_with_passkey`)
//! backed by a pluggable [`PasskeyAuthenticator`] trait (with a ready-to-use
//! browser WebAuthn implementation on `wasm32`).

use std::future::Future;
use std::pin::Pin;

use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

use crate::admin::AdminClient;
use crate::client::AuthClient;
use crate::error::AuthError;
use crate::store::MaybeSendSync;
use crate::types::{AuthChangeEvent, Session};

/// Boxed future returned by [`PasskeyAuthenticator`] implementations.
#[cfg(not(target_arch = "wasm32"))]
pub type PasskeyFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, AuthError>> + Send + 'a>>;

/// Boxed future returned by [`PasskeyAuthenticator`] implementations on `wasm32`.
#[cfg(target_arch = "wasm32")]
pub type PasskeyFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, AuthError>> + 'a>>;

/// A registered WebAuthn passkey belonging to a user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Passkey {
    /// Unique passkey identifier.
    pub id: String,
    /// Optional human-readable label (e.g. `"MacBook Touch ID"`).
    #[serde(default)]
    pub friendly_name: Option<String>,
    /// Credential ID (base64url-encoded), if returned.
    #[serde(default)]
    pub credential_id: Option<String>,
    /// Supported authenticator transports (e.g. `["internal", "hybrid"]`).
    #[serde(default)]
    pub transports: Vec<String>,
    /// Creation timestamp (ISO 8601), if returned.
    #[serde(default)]
    pub created_at: Option<String>,
    /// Last-used timestamp (ISO 8601), if returned.
    #[serde(default)]
    pub last_used_at: Option<String>,
}

/// Parameters for starting passkey registration (`POST /auth/v1/passkeys/registration/options`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PasskeyRegistrationOptionsParams {
    /// Optional friendly name to label the new passkey.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub friendly_name: Option<String>,
}

/// Challenge & `PublicKeyCredentialCreationOptions` returned by GoTrue when
/// starting passkey registration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PasskeyRegistrationChallenge {
    /// Server-side challenge identifier to echo back on verification (if provided).
    #[serde(default)]
    pub challenge_id: Option<String>,
    /// WebAuthn `PublicKeyCredentialCreationOptions` JSON object.
    #[serde(default)]
    pub options: JsonValue,
}

/// Parameters for verifying a newly created WebAuthn credential
/// (`POST /auth/v1/passkeys/registration/verify`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyPasskeyRegistrationParams {
    /// Optional server challenge identifier from [`PasskeyRegistrationChallenge`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub challenge_id: Option<String>,
    /// Optional friendly name to attach to the passkey.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub friendly_name: Option<String>,
    /// Serialized WebAuthn attestation credential (`PublicKeyCredential` JSON).
    pub credential: JsonValue,
}

/// Parameters for starting passkey sign-in (`POST /auth/v1/passkeys/authentication/options`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PasskeyAuthenticationOptionsParams {
    /// Optional user email to scope allowed credentials (omit for discoverable passkeys).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
}

/// Challenge & `PublicKeyCredentialRequestOptions` returned by GoTrue when
/// starting passkey authentication.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PasskeyAuthenticationChallenge {
    /// Server-side challenge identifier to echo back on verification (if provided).
    #[serde(default)]
    pub challenge_id: Option<String>,
    /// WebAuthn `PublicKeyCredentialRequestOptions` JSON object.
    #[serde(default)]
    pub options: JsonValue,
}

/// Parameters for verifying a WebAuthn assertion and creating a session
/// (`POST /auth/v1/passkeys/authentication/verify`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyPasskeyAuthenticationParams {
    /// Optional server challenge identifier from [`PasskeyAuthenticationChallenge`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub challenge_id: Option<String>,
    /// Serialized WebAuthn assertion credential (`PublicKeyCredential` JSON).
    pub credential: JsonValue,
}

/// Parameters for updating a passkey (`PATCH /auth/v1/passkeys/{id}`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdatePasskeyParams {
    /// New friendly name for the passkey.
    pub friendly_name: String,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum PasskeyListEnvelope {
    Wrapped { passkeys: Vec<Passkey> },
    Direct(Vec<Passkey>),
}

impl PasskeyListEnvelope {
    fn into_vec(self) -> Vec<Passkey> {
        match self {
            Self::Wrapped { passkeys } => passkeys,
            Self::Direct(v) => v,
        }
    }
}

/// Pluggable WebAuthn / CTAP2 authenticator hook used by
/// [`AuthClient::register_passkey`] and [`AuthClient::sign_in_with_passkey`].
///
/// On native platforms, implement this trait to bridge OS passkey APIs
/// (macOS `ASAuthorizationController`, Windows Hello, FIDO2/CTAP2 tokens, or
/// test mocks). On `wasm32`, use `BrowserPasskeyAuthenticator` (or your own
/// custom implementation).
pub trait PasskeyAuthenticator: MaybeSendSync {
    /// Invoke WebAuthn `navigator.credentials.create` (or native equivalent)
    /// for `options` and return the serialized attestation `PublicKeyCredential` JSON.
    fn create_credential<'a>(&'a self, options: &'a JsonValue) -> PasskeyFuture<'a, JsonValue>;

    /// Invoke WebAuthn `navigator.credentials.get` (or native equivalent)
    /// for `options` and return the serialized assertion `PublicKeyCredential` JSON.
    fn get_assertion<'a>(&'a self, options: &'a JsonValue) -> PasskeyFuture<'a, JsonValue>;
}

/// Browser WebAuthn [`PasskeyAuthenticator`] delegating to
/// `window.navigator.credentials.create` / `.get` via `js_sys::Reflect`.
#[cfg(target_arch = "wasm32")]
#[cfg_attr(docsrs, doc(cfg(target_arch = "wasm32")))]
#[derive(Debug, Default, Clone, Copy)]
pub struct BrowserPasskeyAuthenticator;

#[cfg(target_arch = "wasm32")]
impl PasskeyAuthenticator for BrowserPasskeyAuthenticator {
    fn create_credential<'a>(&'a self, options: &'a JsonValue) -> PasskeyFuture<'a, JsonValue> {
        Box::pin(async move { browser_credentials_call("create", options).await })
    }

    fn get_assertion<'a>(&'a self, options: &'a JsonValue) -> PasskeyFuture<'a, JsonValue> {
        Box::pin(async move { browser_credentials_call("get", options).await })
    }
}

#[cfg(target_arch = "wasm32")]
async fn browser_credentials_call(
    method: &str,
    options: &JsonValue,
) -> Result<JsonValue, AuthError> {
    use wasm_bindgen::JsCast;
    use wasm_bindgen::JsValue;

    let global = js_sys::global();
    let navigator =
        js_sys::Reflect::get(&global, &JsValue::from_str("navigator")).map_err(|_| {
            AuthError::InvalidConfig("navigator is unavailable in this environment".into())
        })?;
    let credentials =
        js_sys::Reflect::get(&navigator, &JsValue::from_str("credentials")).map_err(|_| {
            AuthError::InvalidConfig("WebAuthn navigator.credentials is unavailable".into())
        })?;
    if credentials.is_undefined() || credentials.is_null() {
        return Err(AuthError::InvalidConfig(
            "WebAuthn navigator.credentials is unavailable".into(),
        ));
    }

    let func = js_sys::Reflect::get(&credentials, &JsValue::from_str(method))
        .ok()
        .and_then(|v| v.dyn_into::<js_sys::Function>().ok())
        .ok_or_else(|| {
            AuthError::InvalidConfig(format!("navigator.credentials.{method} is not a function"))
        })?;

    let opts_str = serde_json::to_string(options).map_err(|e| {
        AuthError::InvalidConfig(format!("failed to serialize WebAuthn options: {e}"))
    })?;
    let js_opts = js_sys::JSON::parse(&opts_str)
        .map_err(|_| AuthError::InvalidConfig("failed to parse WebAuthn options in JS".into()))?;
    let arg = js_sys::Object::new();
    let _ = js_sys::Reflect::set(&arg, &JsValue::from_str("publicKey"), &js_opts);

    let promise_val = func
        .call1(&credentials, &arg)
        .map_err(|e| AuthError::InvalidConfig(format!("WebAuthn {method} failed: {e:?}")))?;
    let promise: js_sys::Promise = promise_val.dyn_into().map_err(|_| {
        AuthError::InvalidConfig(format!("WebAuthn {method} did not return a Promise"))
    })?;
    let cred = wasm_bindgen_futures::JsFuture::from(promise)
        .await
        .map_err(|e| AuthError::InvalidConfig(format!("WebAuthn {method} rejected: {e:?}")))?;

    let json_str = js_sys::JSON::stringify(&cred)
        .ok()
        .and_then(|s| s.as_string())
        .ok_or_else(|| {
            AuthError::InvalidConfig("failed to serialize WebAuthn credential".into())
        })?;
    serde_json::from_str(&json_str)
        .map_err(|e| AuthError::InvalidConfig(format!("invalid WebAuthn credential JSON: {e}")))
}

impl AuthClient {
    /// Start passkey registration and retrieve WebAuthn creation options
    /// (`POST /auth/v1/passkeys/registration/options`).
    #[tracing::instrument(name = "auth.start_passkey_registration", skip_all)]
    pub async fn start_passkey_registration(
        &self,
        access_token: &str,
        params: &PasskeyRegistrationOptionsParams,
    ) -> Result<PasskeyRegistrationChallenge, AuthError> {
        let url = self.fixed_url(&["passkeys", "registration", "options"]);
        let resp = self
            .http()
            .post(url)
            .bearer_auth(access_token)
            .json(params)
            .send()
            .await?;
        self.handle_json_response(resp).await
    }

    /// Complete passkey registration by submitting the authenticator's attestation
    /// (`POST /auth/v1/passkeys/registration/verify`).
    #[tracing::instrument(name = "auth.verify_passkey_registration", skip_all)]
    pub async fn verify_passkey_registration(
        &self,
        access_token: &str,
        params: &VerifyPasskeyRegistrationParams,
    ) -> Result<Passkey, AuthError> {
        let url = self.fixed_url(&["passkeys", "registration", "verify"]);
        let resp = self
            .http()
            .post(url)
            .bearer_auth(access_token)
            .json(params)
            .send()
            .await?;
        self.handle_json_response(resp).await
    }

    /// One-step passkey registration using a pluggable [`PasskeyAuthenticator`].
    ///
    /// Mirrors `supabase.auth.passkey.register()`.
    #[tracing::instrument(name = "auth.register_passkey", skip_all)]
    pub async fn register_passkey(
        &self,
        access_token: &str,
        authenticator: &dyn PasskeyAuthenticator,
        params: &PasskeyRegistrationOptionsParams,
    ) -> Result<Passkey, AuthError> {
        let challenge = self
            .start_passkey_registration(access_token, params)
            .await?;
        let credential = authenticator.create_credential(&challenge.options).await?;
        self.verify_passkey_registration(
            access_token,
            &VerifyPasskeyRegistrationParams {
                challenge_id: challenge.challenge_id,
                friendly_name: params.friendly_name.clone(),
                credential,
            },
        )
        .await
    }

    /// Start passkey authentication and retrieve WebAuthn request options
    /// (`POST /auth/v1/passkeys/authentication/options`).
    #[tracing::instrument(name = "auth.start_passkey_authentication", skip_all)]
    pub async fn start_passkey_authentication(
        &self,
        params: &PasskeyAuthenticationOptionsParams,
    ) -> Result<PasskeyAuthenticationChallenge, AuthError> {
        let url = self.fixed_url(&["passkeys", "authentication", "options"]);
        let resp = self.http().post(url).json(params).send().await?;
        self.handle_json_response(resp).await
    }

    /// Complete passkey sign-in by submitting the authenticator's assertion
    /// (`POST /auth/v1/passkeys/authentication/verify`).
    ///
    /// Stores the returned session and emits [`AuthChangeEvent::SignedIn`].
    #[tracing::instrument(name = "auth.verify_passkey_authentication", skip_all)]
    pub async fn verify_passkey_authentication(
        &self,
        params: &VerifyPasskeyAuthenticationParams,
    ) -> Result<Session, AuthError> {
        let url = self.fixed_url(&["passkeys", "authentication", "verify"]);
        let resp = self.http().post(url).json(params).send().await?;
        let session = self.handle_session_response_pub(resp).await?;
        self.store_session_pub(&session, AuthChangeEvent::SignedIn)
            .await;
        Ok(session)
    }

    /// One-step passkey sign-in using a pluggable [`PasskeyAuthenticator`].
    ///
    /// Mirrors `supabase.auth.signInWithPasskey()`.
    #[tracing::instrument(name = "auth.sign_in_with_passkey", skip_all)]
    pub async fn sign_in_with_passkey(
        &self,
        authenticator: &dyn PasskeyAuthenticator,
        params: &PasskeyAuthenticationOptionsParams,
    ) -> Result<Session, AuthError> {
        let challenge = self.start_passkey_authentication(params).await?;
        let credential = authenticator.get_assertion(&challenge.options).await?;
        self.verify_passkey_authentication(&VerifyPasskeyAuthenticationParams {
            challenge_id: challenge.challenge_id,
            credential,
        })
        .await
    }

    /// List all passkeys registered to the signed-in user (`GET /auth/v1/passkeys`).
    #[tracing::instrument(name = "auth.list_passkeys", skip_all)]
    pub async fn list_passkeys(&self, access_token: &str) -> Result<Vec<Passkey>, AuthError> {
        let url = self.fixed_url(&["passkeys"]);
        let resp = self
            .http()
            .get(url)
            .bearer_auth(access_token)
            .send()
            .await?;
        let env: PasskeyListEnvelope = self.handle_json_response(resp).await?;
        Ok(env.into_vec())
    }

    /// Update a passkey's friendly name (`PATCH /auth/v1/passkeys/{id}`).
    #[tracing::instrument(name = "auth.update_passkey", skip_all)]
    pub async fn update_passkey(
        &self,
        access_token: &str,
        passkey_id: &str,
        params: &UpdatePasskeyParams,
    ) -> Result<Passkey, AuthError> {
        let url = self.url_for(&["passkeys", passkey_id])?;
        let resp = self
            .http()
            .patch(url)
            .bearer_auth(access_token)
            .json(params)
            .send()
            .await?;
        self.handle_json_response(resp).await
    }

    /// Delete one of the signed-in user's passkeys (`DELETE /auth/v1/passkeys/{id}`).
    #[tracing::instrument(name = "auth.delete_passkey", skip_all)]
    pub async fn delete_passkey(
        &self,
        access_token: &str,
        passkey_id: &str,
    ) -> Result<(), AuthError> {
        let url = self.url_for(&["passkeys", passkey_id])?;
        let resp = self
            .http()
            .delete(url)
            .bearer_auth(access_token)
            .send()
            .await?;
        self.handle_empty_response(resp).await
    }
}

impl AdminClient<'_> {
    /// List all passkeys registered for `user_id` (`GET /auth/v1/admin/users/{user_id}/passkeys`).
    #[tracing::instrument(name = "auth.admin.list_passkeys", skip_all)]
    pub async fn list_passkeys(&self, user_id: &str) -> Result<Vec<Passkey>, AuthError> {
        let url = self
            .auth_client()
            .url_for(&["admin", "users", user_id, "passkeys"])?;
        let resp = self
            .auth_client()
            .http()
            .get(url)
            .bearer_auth(self.admin_bearer_token())
            .send()
            .await?;
        let env: PasskeyListEnvelope = self.auth_client().handle_json_response(resp).await?;
        Ok(env.into_vec())
    }

    /// Delete a specific passkey belonging to `user_id`
    /// (`DELETE /auth/v1/admin/users/{user_id}/passkeys/{passkey_id}`).
    #[tracing::instrument(name = "auth.admin.delete_passkey", skip_all)]
    pub async fn delete_passkey(&self, user_id: &str, passkey_id: &str) -> Result<(), AuthError> {
        let url = self
            .auth_client()
            .url_for(&["admin", "users", user_id, "passkeys", passkey_id])?;
        let resp = self
            .auth_client()
            .http()
            .delete(url)
            .bearer_auth(self.admin_bearer_token())
            .send()
            .await?;
        self.auth_client().handle_empty_response(resp).await
    }
}
