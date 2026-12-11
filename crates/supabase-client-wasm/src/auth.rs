//! Auth client (feature `auth`).

use wasm_bindgen::prelude::*;

use supabase_client_sdk::prelude::*;
use supabase_client_sdk::supabase_client_auth::OAuthProvider;

use crate::{from_js, get_or_init, js_err, to_js_value, WasmSupabaseClient};

#[wasm_bindgen(typescript_custom_section)]
const TS_AUTH: &'static str = r#"
/** A GoTrue user. Timestamps are ISO 8601 strings. */
export interface User {
  id: string;
  aud?: string | null;
  role?: string | null;
  email?: string | null;
  phone?: string | null;
  email_confirmed_at?: string | null;
  phone_confirmed_at?: string | null;
  confirmation_sent_at?: string | null;
  recovery_sent_at?: string | null;
  last_sign_in_at?: string | null;
  created_at?: string | null;
  updated_at?: string | null;
  user_metadata?: Record<string, unknown> | null;
  app_metadata?: Record<string, unknown> | null;
  identities?: Record<string, unknown>[] | null;
  factors?: Record<string, unknown>[] | null;
  is_anonymous?: boolean | null;
}

/** A signed-in session. */
export interface Session {
  access_token: string;
  refresh_token: string;
  /** Lifetime of `access_token` in seconds. */
  expires_in: number;
  /** Expiry as a Unix timestamp in seconds. */
  expires_at?: number | null;
  token_type: string;
  user: User;
}

/** Result of `signUp`: `session` is null when email confirmation is required. */
export interface AuthResponse {
  user: User | null;
  session: Session | null;
}
"#;

/// The tokens `setSession` needs; other `Session` fields are ignored.
#[derive(serde::Deserialize)]
struct SessionTokens {
    access_token: String,
    refresh_token: String,
}

/// Auth client for WASM/JavaScript usage.
///
/// Every `client.auth()` call returns a handle to the same auth client, so
/// the session survives between calls and is shared with the client's
/// other services.
#[wasm_bindgen]
pub struct WasmAuthClient {
    inner: AuthClient,
}

#[wasm_bindgen]
impl WasmSupabaseClient {
    /// The auth client. Created on first call; later calls return a handle
    /// to the same client and session. Sign-in, refresh and sign-out update
    /// the access token used by queries, storage, functions, GraphQL and
    /// realtime.
    pub fn auth(&self) -> Result<WasmAuthClient, JsValue> {
        let inner = get_or_init(&self.services.auth, || self.inner.auth()).map_err(js_err)?;
        Ok(WasmAuthClient { inner })
    }
}

#[wasm_bindgen]
impl WasmAuthClient {
    /// Sign up with email and password.
    #[wasm_bindgen(js_name = signUp, unchecked_return_type = "AuthResponse")]
    pub async fn sign_up(&self, email: &str, password: &str) -> Result<JsValue, JsValue> {
        let resp = self
            .inner
            .sign_up_with_email(email, password)
            .await
            .map_err(js_err)?;
        to_js_value(&resp)
    }

    /// Sign in with email and password. Resolves to the new session.
    #[wasm_bindgen(js_name = signInWithPassword, unchecked_return_type = "Session")]
    pub async fn sign_in_with_password(
        &self,
        email: &str,
        password: &str,
    ) -> Result<JsValue, JsValue> {
        let session = self
            .inner
            .sign_in_with_password_email(email, password)
            .await
            .map_err(js_err)?;
        to_js_value(&session)
    }

    /// Sign in anonymously. Resolves to the new session.
    #[wasm_bindgen(js_name = signInAnonymously, unchecked_return_type = "Session")]
    pub async fn sign_in_anonymously(&self) -> Result<JsValue, JsValue> {
        let session = self.inner.sign_in_anonymous().await.map_err(js_err)?;
        to_js_value(&session)
    }

    /// Send a magic link / OTP to an email address.
    #[wasm_bindgen(js_name = signInWithOtp)]
    pub async fn sign_in_with_otp(&self, email: &str) -> Result<(), JsValue> {
        self.inner
            .sign_in_with_otp_email(email)
            .await
            .map_err(js_err)
    }

    /// The current session, or `null` when signed out.
    #[wasm_bindgen(js_name = getSession, unchecked_return_type = "Session | null")]
    pub async fn get_session(&self) -> Result<JsValue, JsValue> {
        match self.inner.get_session().await.map_err(js_err)? {
            Some(session) => to_js_value(&session),
            None => Ok(JsValue::NULL),
        }
    }

    /// Set the current session from an access token and refresh token, for
    /// example a session saved in `localStorage`. Takes any object with
    /// `access_token` and `refresh_token` (a full `Session` works).
    ///
    /// Like supabase-js `setSession`, the tokens are validated first: an
    /// unexpired access token is checked with `GET /user`, an expired one is
    /// exchanged via the refresh token. Resolves to the stored session; its
    /// access token is used for requests from then on.
    #[wasm_bindgen(js_name = setSession, unchecked_return_type = "Session")]
    pub async fn set_session(
        &self,
        #[wasm_bindgen(unchecked_param_type = "{ access_token: string; refresh_token: string }")]
        session: JsValue,
    ) -> Result<JsValue, JsValue> {
        let tokens: SessionTokens = from_js(session)?;
        let session = self
            .inner
            .set_session(&tokens.access_token, &tokens.refresh_token)
            .await
            .map_err(js_err)?;
        to_js_value(&session)
    }

    /// Refresh the current session. Resolves to the new session.
    #[wasm_bindgen(js_name = refreshSession, unchecked_return_type = "Session")]
    pub async fn refresh_session(&self) -> Result<JsValue, JsValue> {
        let session = self.inner.refresh_current_session().await.map_err(js_err)?;
        to_js_value(&session)
    }

    /// Sign out the current user and clear the shared access token.
    #[wasm_bindgen(js_name = signOut)]
    pub async fn sign_out(&self) -> Result<(), JsValue> {
        self.inner.sign_out_current().await.map_err(js_err)
    }

    /// Fetch a user from the server: the one `accessToken` belongs to, or,
    /// without an argument, the current session's user.
    #[wasm_bindgen(js_name = getUser, unchecked_return_type = "User")]
    pub async fn get_user(&self, access_token: Option<String>) -> Result<JsValue, JsValue> {
        let user = match access_token {
            Some(token) => self.inner.get_user(&token).await,
            None => self.inner.get_session_user().await,
        }
        .map_err(js_err)?;
        to_js_value(&user)
    }

    /// Send a password reset email.
    #[wasm_bindgen(js_name = resetPasswordForEmail)]
    pub async fn reset_password_for_email(&self, email: &str) -> Result<(), JsValue> {
        self.inner
            .reset_password_for_email(email, None)
            .await
            .map_err(js_err)
    }

    /// Get an OAuth sign-in URL for a provider (`google`, `github`, `apple`,
    /// `facebook`, `twitter`, `discord`, or any other provider name).
    ///
    /// Async because in the PKCE flow the code verifier is saved to the
    /// session store first.
    #[wasm_bindgen(js_name = getOAuthUrl)]
    pub async fn get_oauth_url(&self, provider: &str) -> Result<String, JsValue> {
        let provider = match provider {
            "google" => OAuthProvider::Google,
            "github" => OAuthProvider::GitHub,
            "apple" => OAuthProvider::Apple,
            "facebook" => OAuthProvider::Facebook,
            "twitter" => OAuthProvider::Twitter,
            "discord" => OAuthProvider::Discord,
            other => OAuthProvider::Custom(other.to_string()),
        };
        self.inner
            .get_oauth_sign_in_url(provider, None, None)
            .await
            .map_err(js_err)
    }
}
