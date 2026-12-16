//! Auth client (feature `auth`).

use std::cell::{Cell, RefCell};
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};

use serde::Deserialize;
use serde_json::Value as JsonValue;
use wasm_bindgen::prelude::*;

use supabase_client_sdk::auth::{
    OAuthProvider, OtpType, ResetPasswordOptions, UpdateUserOptions, UpdateUserParams,
    VerifyOtpOptions, VerifyOtpParams,
};
use supabase_client_sdk::prelude::*;

use crate::{
    from_js, from_js_or_default, get_or_init, js_err, log_console_error, to_js_value, type_error,
    WasmSupabaseClient,
};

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

/**
 * Auth state change events, as supabase-js names them. `INITIAL_SESSION` is
 * the first event every `onAuthStateChange` callback receives, with the
 * session the client holds (loaded from storage and refreshed if due).
 */
export type AuthChangeEvent =
  | "INITIAL_SESSION"
  | "SIGNED_IN"
  | "SIGNED_OUT"
  | "TOKEN_REFRESHED"
  | "USER_UPDATED"
  | "PASSWORD_RECOVERY"
  | "MFA_CHALLENGE_VERIFIED";

/** Callback of `onAuthStateChange`. */
export type AuthStateChangeCallback = (event: AuthChangeEvent, session: Session | null) => void;

/** Attributes accepted by `updateUser(attributes, options?)`. */
export interface UpdateUserAttributes {
  email?: string;
  phone?: string;
  password?: string;
  data?: Record<string, unknown>;
  nonce?: string;
}

/** Options for `updateUser`. */
export interface UpdateUserOptions {
  emailRedirectTo?: string;
}

/** OTP verification kind for `verifyOtp`. */
export type OtpType =
  | "email"
  | "sms"
  | "phone_change"
  | "email_change"
  | "signup"
  | "recovery"
  | "invite"
  | "magiclink";

/** Parameters for `verifyOtp(params, options?)`. */
export interface VerifyOtpParams {
  type: OtpType;
  token?: string;
  email?: string;
  phone?: string;
  token_hash?: string;
}

/** Options for `verifyOtp`. */
export interface VerifyOtpOptions {
  redirectTo?: string;
  captchaToken?: string;
}

/** Options for `resetPasswordForEmail(email, options?)`. */
export interface ResetPasswordOptions {
  redirectTo?: string;
  captchaToken?: string;
}

/** Options for `getOAuthUrl(provider, options?)`. */
export interface OAuthUrlOptions {
  redirectTo?: string;
  scopes?: string;
}
"#;

/// Shared between a subscription task and its handle: set once the handle
/// unsubscribes (or is dropped); the task's waker, so it notices at once.
#[derive(Default)]
struct CancelState {
    cancelled: Cell<bool>,
    waker: RefCell<Option<Waker>>,
}

impl CancelState {
    fn cancel(&self) {
        self.cancelled.set(true);
        if let Some(waker) = self.waker.borrow_mut().take() {
            waker.wake();
        }
    }
}

/// A future that completes early (dropping the inner one) once cancelled.
struct Cancellable<F> {
    inner: Pin<Box<F>>,
    state: Rc<CancelState>,
}

impl<F: Future<Output = ()>> Future for Cancellable<F> {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.state.cancelled.get() {
            return Poll::Ready(());
        }
        *self.state.waker.borrow_mut() = Some(cx.waker().clone());
        self.inner.as_mut().poll(cx)
    }
}

/// Handle of an `onAuthStateChange` subscription: `unsubscribe()` (or
/// `free()`) stops the callback from being called again.
#[wasm_bindgen]
pub struct WasmAuthSubscription {
    state: Rc<CancelState>,
}

#[wasm_bindgen]
impl WasmAuthSubscription {
    /// Stop receiving events. Idempotent; `free()` does the same.
    pub fn unsubscribe(&self) {
        self.state.cancel();
    }
}

impl Drop for WasmAuthSubscription {
    fn drop(&mut self) {
        self.state.cancel();
    }
}

/// The tokens `setSession` needs; other `Session` fields are ignored.
#[derive(serde::Deserialize)]
struct SessionTokens {
    access_token: String,
    refresh_token: String,
}

#[derive(Default, Deserialize)]
struct JsUpdateUserAttributes {
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    phone: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    data: Option<JsonValue>,
    #[serde(default)]
    nonce: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsUpdateUserOptions {
    #[serde(default)]
    email_redirect_to: Option<String>,
}

#[derive(Deserialize)]
struct JsVerifyOtpParams {
    #[serde(rename = "type")]
    otp_type: OtpType,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    phone: Option<String>,
    #[serde(default)]
    token_hash: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsVerifyOtpOptions {
    #[serde(default)]
    redirect_to: Option<String>,
    #[serde(default)]
    captcha_token: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsResetPasswordOptions {
    #[serde(default)]
    redirect_to: Option<String>,
    #[serde(default)]
    captcha_token: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsOAuthUrlOptions {
    #[serde(default)]
    redirect_to: Option<String>,
    #[serde(default)]
    scopes: Option<String>,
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

impl WasmAuthClient {
    #[cfg(feature = "ssr")]
    pub(crate) fn from_inner(inner: AuthClient) -> Self {
        Self { inner }
    }
}

#[wasm_bindgen]
impl WasmSupabaseClient {
    /// The auth client. Created on first call (with the `auth` options the
    /// client was built with: storage, storage key, cross-tab sync, flow
    /// type; `autoRefreshToken` starts the background refresh here); later
    /// calls return a handle to the same client and session. Sign-in,
    /// refresh and sign-out update the access token used by queries,
    /// storage, functions, GraphQL and realtime.
    pub fn auth(&self) -> Result<WasmAuthClient, JsValue> {
        let setup = &self.auth_setup;
        let inner = get_or_init(&self.services.auth, || {
            let auth = self.inner.auth_with_options(setup.options.clone())?;
            if setup.auto_refresh {
                auth.start_auto_refresh();
            }
            Ok::<_, AuthError>(auth)
        })
        .map_err(js_err)?;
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

    /// Load the session from storage (`localStorage` in a browser),
    /// refreshing it if it has expired or is about to, and resolve to it
    /// (or `null`). Runs once per client: later calls return the current
    /// session. `getSession()` and `onAuthStateChange` do this for you; call
    /// it to control when the storage read and possible refresh happen
    /// (supabase-js `initialize()`).
    #[wasm_bindgen(unchecked_return_type = "Session | null")]
    pub async fn initialize(&self) -> Result<JsValue, JsValue> {
        match self.inner.initialize().await.map_err(js_err)? {
            Some(session) => to_js_value(&session),
            None => Ok(JsValue::NULL),
        }
    }

    /// Call `callback(event, session)` on every auth state change: first
    /// `INITIAL_SESSION` with the session the client holds, then
    /// `SIGNED_IN`, `TOKEN_REFRESHED`, `SIGNED_OUT`, ... as they happen,
    /// including those another tab reported (cross-tab sync). Returns a
    /// handle whose `unsubscribe()` stops the calls.
    #[wasm_bindgen(js_name = onAuthStateChange)]
    pub fn on_auth_state_change(
        &self,
        #[wasm_bindgen(unchecked_param_type = "AuthStateChangeCallback")]
        callback: js_sys::Function,
    ) -> WasmAuthSubscription {
        let mut subscription = self.inner.on_auth_state_change();
        let state = Rc::new(CancelState::default());
        let loop_state = Rc::clone(&state);
        let task = Cancellable {
            state: Rc::clone(&state),
            inner: Box::pin(async move {
                while let Some(change) = subscription.next().await {
                    if loop_state.cancelled.get() {
                        break;
                    }
                    let event = JsValue::from_str(&change.event.to_string());
                    let session = match &change.session {
                        Some(session) => to_js_value(session).unwrap_or(JsValue::NULL),
                        None => JsValue::NULL,
                    };
                    // A throwing callback is the application's bug and does
                    // not end the subscription (log it like supabase-js).
                    if let Err(err) = callback.call2(&JsValue::NULL, &event, &session) {
                        log_console_error(&err);
                    }
                }
            }),
        };
        wasm_bindgen_futures::spawn_local(task);
        WasmAuthSubscription { state }
    }

    /// Start refreshing the session in the background before it expires
    /// (every 30 s check, 90 s margin, like supabase-js). Signing out stops
    /// it; the next sign-in starts it again until `stopAutoRefresh()`. In a
    /// browser with cross-tab sync the loop pauses while the tab is hidden.
    #[wasm_bindgen(js_name = startAutoRefresh)]
    pub fn start_auto_refresh(&self) {
        self.inner.start_auto_refresh();
    }

    /// Stop the background refresh. A refresh in flight finishes.
    #[wasm_bindgen(js_name = stopAutoRefresh)]
    pub fn stop_auto_refresh(&self) {
        self.inner.stop_auto_refresh();
    }

    /// Whether the background refresh loop is running.
    #[wasm_bindgen(js_name = isAutoRefreshRunning)]
    pub fn is_auto_refresh_running(&self) -> bool {
        self.inner.is_auto_refresh_running()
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

    /// Update attributes of the currently signed-in user (email, phone,
    /// password, `data` / `user_metadata`, `nonce`). Rejects with
    /// `AuthSessionMissingError` if no session is active.
    #[wasm_bindgen(js_name = updateUser, unchecked_return_type = "User")]
    pub async fn update_user(
        &self,
        #[wasm_bindgen(unchecked_param_type = "UpdateUserAttributes")] attributes: JsValue,
        #[wasm_bindgen(unchecked_param_type = "UpdateUserOptions | null | undefined")]
        options: JsValue,
    ) -> Result<JsValue, JsValue> {
        let attrs: JsUpdateUserAttributes = from_js(attributes)?;
        let js_opts: JsUpdateUserOptions = from_js_or_default(options)?;
        let session = self
            .inner
            .get_session()
            .await
            .map_err(js_err)?
            .ok_or_else(|| js_err(AuthError::NoSession))?;

        let mut params = UpdateUserParams::new();
        if let Some(email) = attrs.email {
            params = params.email(email);
        }
        if let Some(phone) = attrs.phone {
            params = params.phone(phone);
        }
        if let Some(password) = attrs.password {
            params = params.password(password);
        }
        if let Some(data) = attrs.data {
            params = params.data(data);
        }
        if let Some(nonce) = attrs.nonce {
            params = params.nonce(nonce);
        }

        let mut opts = UpdateUserOptions::new();
        if let Some(redirect) = js_opts.email_redirect_to {
            opts = opts.email_redirect_to(redirect);
        }

        let user = self
            .inner
            .update_user_with_options(&session.access_token, params, opts)
            .await
            .map_err(js_err)?;
        to_js_value(&user)
    }

    /// Verify an OTP token (email, phone, or `token_hash`) and store the
    /// resulting session.
    #[wasm_bindgen(js_name = verifyOtp, unchecked_return_type = "Session")]
    pub async fn verify_otp(
        &self,
        #[wasm_bindgen(unchecked_param_type = "VerifyOtpParams")] params: JsValue,
        #[wasm_bindgen(unchecked_param_type = "VerifyOtpOptions | null | undefined")]
        options: JsValue,
    ) -> Result<JsValue, JsValue> {
        let js_params: JsVerifyOtpParams = from_js(params)?;
        let js_opts: JsVerifyOtpOptions = from_js_or_default(options)?;

        let verify_params = if let Some(hash) = js_params.token_hash {
            VerifyOtpParams::token_hash(&hash, js_params.otp_type)
        } else if let Some(email) = js_params.email {
            let token = js_params
                .token
                .ok_or_else(|| type_error("verifyOtp with email requires `token`"))?;
            VerifyOtpParams::email(&email, &token, js_params.otp_type)
        } else if let Some(phone) = js_params.phone {
            let token = js_params
                .token
                .ok_or_else(|| type_error("verifyOtp with phone requires `token`"))?;
            VerifyOtpParams::phone(&phone, &token, js_params.otp_type)
        } else {
            return Err(type_error(
                "verifyOtp requires `token_hash`, `email` + `token`, or `phone` + `token`",
            ));
        };

        let mut opts = VerifyOtpOptions::new();
        if let Some(redirect) = js_opts.redirect_to {
            opts = opts.redirect_to(redirect);
        }
        if let Some(captcha) = js_opts.captcha_token {
            opts = opts.captcha_token(captcha);
        }

        let session = self
            .inner
            .verify_otp_with_options(verify_params, opts)
            .await
            .map_err(js_err)?;
        to_js_value(&session)
    }

    /// Exchange a PKCE authorization code for a session. When `codeVerifier`
    /// is omitted, the verifier stored by `getOAuthUrl` / `resetPasswordForEmail`
    /// is loaded from the session store.
    #[wasm_bindgen(js_name = exchangeCodeForSession, unchecked_return_type = "Session")]
    pub async fn exchange_code_for_session(
        &self,
        code: &str,
        #[wasm_bindgen(js_name = codeVerifier)] code_verifier: Option<String>,
    ) -> Result<JsValue, JsValue> {
        let session = self
            .inner
            .exchange_code_for_session(code, code_verifier.as_deref())
            .await
            .map_err(js_err)?;
        to_js_value(&session)
    }

    /// Inspect an OAuth / magic-link / email-change redirect URL and apply the
    /// matching flow. Resolves to `{ outcome: "not_auth_redirect" }`,
    /// `{ outcome: "session", session }`, or
    /// `{ outcome: "email_change_pending", message }`.
    #[wasm_bindgen(js_name = handleRedirectUrl)]
    pub async fn handle_redirect_url(&self, url: &str) -> Result<JsValue, JsValue> {
        let outcome = self.inner.handle_redirect_url(url).await.map_err(js_err)?;
        match outcome {
            supabase_client_sdk::auth::RedirectUrlOutcome::NotAuthRedirect => {
                to_js_value(&serde_json::json!({ "outcome": "not_auth_redirect" }))
            }
            supabase_client_sdk::auth::RedirectUrlOutcome::Session(session) => {
                to_js_value(&serde_json::json!({ "outcome": "session", "session": session }))
            }
            supabase_client_sdk::auth::RedirectUrlOutcome::EmailChangePending { message } => {
                to_js_value(
                    &serde_json::json!({ "outcome": "email_change_pending", "message": message }),
                )
            }
        }
    }

    /// Send a password reset email.
    #[wasm_bindgen(js_name = resetPasswordForEmail)]
    pub async fn reset_password_for_email(
        &self,
        email: &str,
        #[wasm_bindgen(unchecked_param_type = "ResetPasswordOptions | null | undefined")]
        options: JsValue,
    ) -> Result<(), JsValue> {
        let js_opts: JsResetPasswordOptions = from_js_or_default(options)?;
        let mut opts = ResetPasswordOptions::new();
        if let Some(redirect) = js_opts.redirect_to {
            opts = opts.redirect_to(redirect);
        }
        if let Some(captcha) = js_opts.captcha_token {
            opts = opts.captcha_token(captcha);
        }
        self.inner
            .reset_password_for_email_with_options(email, opts)
            .await
            .map_err(js_err)
    }

    /// Get an OAuth sign-in URL for a provider (`google`, `github`, `apple`,
    /// `facebook`, `twitter`, `discord`, or any other provider name).
    ///
    /// Async because in the PKCE flow the code verifier is saved to the
    /// session store first.
    #[wasm_bindgen(js_name = getOAuthUrl)]
    pub async fn get_oauth_url(
        &self,
        provider: &str,
        #[wasm_bindgen(unchecked_param_type = "OAuthUrlOptions | null | undefined")]
        options: JsValue,
    ) -> Result<String, JsValue> {
        let js_opts: JsOAuthUrlOptions = from_js_or_default(options)?;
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
            .get_oauth_sign_in_url(
                provider,
                js_opts.redirect_to.as_deref(),
                js_opts.scopes.as_deref(),
            )
            .await
            .map_err(js_err)
    }
}
