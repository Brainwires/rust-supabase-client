use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

use crate::types::{
    redact_opt, FactorType, OAuthClientGrantType, OAuthClientResponseType, OtpChannel, OtpType,
    REDACTED,
};

/// Parameters for updating the current user.
///
/// Matches the `UserAttributes` parameter in Supabase JS `updateUser()`.
/// `Debug` redacts `password` and `nonce`.
#[non_exhaustive]
#[derive(Default, Clone, Serialize, Deserialize)]
pub struct UpdateUserParams {
    /// New email address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// New phone number in E.164 format.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phone: Option<String>,
    /// New password.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// Custom user metadata, replacing `user_metadata`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<JsonValue>,
    /// Nonce used to authorize a password change (reauthentication).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
}

impl UpdateUserParams {
    /// Empty params; set what should change with the setters.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the new email address.
    pub fn email(mut self, email: impl Into<String>) -> Self {
        self.email = Some(email.into());
        self
    }

    /// Set the new phone number (E.164).
    pub fn phone(mut self, phone: impl Into<String>) -> Self {
        self.phone = Some(phone.into());
        self
    }

    /// Set the new password.
    pub fn password(mut self, password: impl Into<String>) -> Self {
        self.password = Some(password.into());
        self
    }

    /// Set custom user metadata (replaces `user_metadata`).
    pub fn data(mut self, data: JsonValue) -> Self {
        self.data = Some(data);
        self
    }

    /// Set the reauthentication nonce for a password change.
    pub fn nonce(mut self, nonce: impl Into<String>) -> Self {
        self.nonce = Some(nonce.into());
        self
    }
}

impl fmt::Debug for UpdateUserParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpdateUserParams")
            .field("email", &self.email)
            .field("phone", &self.phone)
            .field("password", &redact_opt(&self.password))
            .field("data", &self.data)
            .field("nonce", &redact_opt(&self.nonce))
            .finish()
    }
}

/// Parameters for verifying an OTP token.
///
/// Matches the `VerifyOtpParams` union type in Supabase JS. `Debug` redacts
/// `token` and `token_hash`.
#[non_exhaustive]
#[derive(Clone, Serialize)]
pub struct VerifyOtpParams {
    /// The one-time code received by the user.
    pub token: String,
    /// Kind of OTP being verified.
    #[serde(rename = "type")]
    pub otp_type: OtpType,
    /// Email the code was sent to (email OTP types).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Phone the code was sent to (SMS OTP types).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phone: Option<String>,
    /// Hash of the token from a confirmation link, used instead of `token` and `email`/`phone`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_hash: Option<String>,
}

impl VerifyOtpParams {
    /// Verify a code sent to an email address (`OtpType::Email`,
    /// `Signup`, `MagicLink`, `Recovery`, `EmailChange`, `Invite`).
    pub fn email(email: &str, token: &str, otp_type: OtpType) -> Self {
        Self {
            token: token.to_string(),
            otp_type,
            email: Some(email.to_string()),
            phone: None,
            token_hash: None,
        }
    }

    /// Verify a code sent to a phone (`OtpType::Sms`, `PhoneChange`).
    pub fn phone(phone: &str, token: &str, otp_type: OtpType) -> Self {
        Self {
            token: token.to_string(),
            otp_type,
            email: None,
            phone: Some(phone.to_string()),
            token_hash: None,
        }
    }

    /// Verify a `token_hash` from an email link (or `admin.generate_link`).
    pub fn token_hash(token_hash: &str, otp_type: OtpType) -> Self {
        Self {
            token: String::new(),
            otp_type,
            email: None,
            phone: None,
            token_hash: Some(token_hash.to_string()),
        }
    }
}

impl fmt::Debug for VerifyOtpParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifyOtpParams")
            .field("token", &REDACTED)
            .field("otp_type", &self.otp_type)
            .field("email", &self.email)
            .field("phone", &self.phone)
            .field("token_hash", &redact_opt(&self.token_hash))
            .finish()
    }
}

/// Options for [`AuthClient::verify_otp_with_options`](crate::AuthClient::verify_otp_with_options).
///
/// Mirrors the `options` of `supabase.auth.verifyOtp({ ..., options: { redirectTo, captchaToken } })`.
/// `Debug` redacts `captcha_token`.
#[non_exhaustive]
#[derive(Clone, Default)]
pub struct VerifyOtpOptions {
    /// Where the user is sent after verification (`options.redirectTo`),
    /// sent as the `redirect_to` query parameter.
    pub redirect_to: Option<String>,
    /// The captcha token (`options.captchaToken`), sent as
    /// `gotrue_meta_security.captcha_token`.
    pub captcha_token: Option<String>,
}

impl VerifyOtpOptions {
    /// Empty options (no redirect, no captcha).
    pub fn new() -> Self {
        Self::default()
    }

    /// Set where the user is sent after verification.
    pub fn redirect_to(mut self, url: impl Into<String>) -> Self {
        self.redirect_to = Some(url.into());
        self
    }

    /// Set the captcha token.
    pub fn captcha_token(mut self, token: impl Into<String>) -> Self {
        self.captcha_token = Some(token.into());
        self
    }
}

impl fmt::Debug for VerifyOtpOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifyOtpOptions")
            .field("redirect_to", &self.redirect_to)
            .field("captcha_token", &redact_opt(&self.captcha_token))
            .finish()
    }
}

/// Options for [`AuthClient::reset_password_for_email_with_options`](crate::AuthClient::reset_password_for_email_with_options).
///
/// Mirrors the `options` of `supabase.auth.resetPasswordForEmail(email, { redirectTo, captchaToken })`.
/// `Debug` redacts `captcha_token`.
#[non_exhaustive]
#[derive(Clone, Default)]
pub struct ResetPasswordOptions {
    /// Where the reset link lands (`options.redirectTo`), sent as the
    /// `redirect_to` query parameter.
    pub redirect_to: Option<String>,
    /// The captcha token (`options.captchaToken`), sent as
    /// `gotrue_meta_security.captcha_token`.
    pub captcha_token: Option<String>,
}

impl ResetPasswordOptions {
    /// Empty options (no redirect, no captcha).
    pub fn new() -> Self {
        Self::default()
    }

    /// Set where the reset link lands.
    pub fn redirect_to(mut self, url: impl Into<String>) -> Self {
        self.redirect_to = Some(url.into());
        self
    }

    /// Set the captcha token.
    pub fn captcha_token(mut self, token: impl Into<String>) -> Self {
        self.captcha_token = Some(token.into());
        self
    }
}

impl fmt::Debug for ResetPasswordOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResetPasswordOptions")
            .field("redirect_to", &self.redirect_to)
            .field("captcha_token", &redact_opt(&self.captcha_token))
            .finish()
    }
}

/// Options for [`AuthClient::update_user_with_options`](crate::AuthClient::update_user_with_options).
///
/// Mirrors the `options` of `supabase.auth.updateUser(attributes, { emailRedirectTo })`.
#[non_exhaustive]
#[derive(Debug, Clone, Default)]
pub struct UpdateUserOptions {
    /// Where the email-change confirmation link lands
    /// (`options.emailRedirectTo`), sent as the `redirect_to` query parameter.
    pub email_redirect_to: Option<String>,
}

impl UpdateUserOptions {
    /// Empty options (no redirect).
    pub fn new() -> Self {
        Self::default()
    }

    /// Set where the email-change confirmation link lands.
    pub fn email_redirect_to(mut self, url: impl Into<String>) -> Self {
        self.email_redirect_to = Some(url.into());
        self
    }
}

/// Parameters for admin user creation.
///
/// Matches `AdminUserAttributes` in Supabase JS `admin.createUser()`.
/// `Debug` redacts `password`.
#[non_exhaustive]
#[derive(Default, Clone, Serialize, Deserialize)]
pub struct AdminCreateUserParams {
    /// Email address of the new user.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Phone number of the new user in E.164 format.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phone: Option<String>,
    /// Password of the new user.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// Mark the email as confirmed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_confirm: Option<bool>,
    /// Mark the phone as confirmed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phone_confirm: Option<bool>,
    /// Metadata the user can edit (`user_metadata`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_metadata: Option<JsonValue>,
    /// Server-only metadata (`app_metadata`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_metadata: Option<JsonValue>,
    /// Ban duration in Go duration syntax (e.g. `24h`); `none` lifts the ban.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ban_duration: Option<String>,
}

impl AdminCreateUserParams {
    /// Empty params; fill them in with the setters.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the email address.
    pub fn email(mut self, email: impl Into<String>) -> Self {
        self.email = Some(email.into());
        self
    }

    /// Set the phone number (E.164).
    pub fn phone(mut self, phone: impl Into<String>) -> Self {
        self.phone = Some(phone.into());
        self
    }

    /// Set the password.
    pub fn password(mut self, password: impl Into<String>) -> Self {
        self.password = Some(password.into());
        self
    }

    /// Mark the email as confirmed (or not).
    pub fn email_confirm(mut self, email_confirm: bool) -> Self {
        self.email_confirm = Some(email_confirm);
        self
    }

    /// Mark the phone as confirmed (or not).
    pub fn phone_confirm(mut self, phone_confirm: bool) -> Self {
        self.phone_confirm = Some(phone_confirm);
        self
    }

    /// Set `user_metadata`.
    pub fn user_metadata(mut self, user_metadata: JsonValue) -> Self {
        self.user_metadata = Some(user_metadata);
        self
    }

    /// Set `app_metadata`.
    pub fn app_metadata(mut self, app_metadata: JsonValue) -> Self {
        self.app_metadata = Some(app_metadata);
        self
    }

    /// Set the ban duration (Go duration syntax, e.g. `24h`; `none` lifts the ban).
    pub fn ban_duration(mut self, ban_duration: impl Into<String>) -> Self {
        self.ban_duration = Some(ban_duration.into());
        self
    }
}

impl fmt::Debug for AdminCreateUserParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        debug_admin_user_params(
            "AdminCreateUserParams",
            f,
            &self.email,
            &self.phone,
            &self.password,
            &self.email_confirm,
            &self.phone_confirm,
            &self.user_metadata,
            &self.app_metadata,
            &self.ban_duration,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn debug_admin_user_params(
    name: &str,
    f: &mut fmt::Formatter<'_>,
    email: &Option<String>,
    phone: &Option<String>,
    password: &Option<String>,
    email_confirm: &Option<bool>,
    phone_confirm: &Option<bool>,
    user_metadata: &Option<JsonValue>,
    app_metadata: &Option<JsonValue>,
    ban_duration: &Option<String>,
) -> fmt::Result {
    f.debug_struct(name)
        .field("email", email)
        .field("phone", phone)
        .field("password", &redact_opt(password))
        .field("email_confirm", email_confirm)
        .field("phone_confirm", phone_confirm)
        .field("user_metadata", user_metadata)
        .field("app_metadata", app_metadata)
        .field("ban_duration", ban_duration)
        .finish()
}

/// Parameters for admin user update.
///
/// Matches `AdminUserAttributes` in Supabase JS `admin.updateUserById()`.
/// `Debug` redacts `password`.
#[non_exhaustive]
#[derive(Default, Clone, Serialize, Deserialize)]
pub struct AdminUpdateUserParams {
    /// New email address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// New phone number in E.164 format.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phone: Option<String>,
    /// New password.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// Mark the email as confirmed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_confirm: Option<bool>,
    /// Mark the phone as confirmed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phone_confirm: Option<bool>,
    /// Metadata the user can edit (`user_metadata`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_metadata: Option<JsonValue>,
    /// Server-only metadata (`app_metadata`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_metadata: Option<JsonValue>,
    /// Ban duration in Go duration syntax (e.g. `24h`); `none` lifts the ban.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ban_duration: Option<String>,
}

impl AdminUpdateUserParams {
    /// Empty params; fill them in with the setters.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the email address.
    pub fn email(mut self, email: impl Into<String>) -> Self {
        self.email = Some(email.into());
        self
    }

    /// Set the phone number (E.164).
    pub fn phone(mut self, phone: impl Into<String>) -> Self {
        self.phone = Some(phone.into());
        self
    }

    /// Set the password.
    pub fn password(mut self, password: impl Into<String>) -> Self {
        self.password = Some(password.into());
        self
    }

    /// Mark the email as confirmed (or not).
    pub fn email_confirm(mut self, email_confirm: bool) -> Self {
        self.email_confirm = Some(email_confirm);
        self
    }

    /// Mark the phone as confirmed (or not).
    pub fn phone_confirm(mut self, phone_confirm: bool) -> Self {
        self.phone_confirm = Some(phone_confirm);
        self
    }

    /// Set `user_metadata`.
    pub fn user_metadata(mut self, user_metadata: JsonValue) -> Self {
        self.user_metadata = Some(user_metadata);
        self
    }

    /// Set `app_metadata`.
    pub fn app_metadata(mut self, app_metadata: JsonValue) -> Self {
        self.app_metadata = Some(app_metadata);
        self
    }

    /// Set the ban duration (Go duration syntax, e.g. `24h`; `none` lifts the ban).
    pub fn ban_duration(mut self, ban_duration: impl Into<String>) -> Self {
        self.ban_duration = Some(ban_duration.into());
        self
    }
}

impl fmt::Debug for AdminUpdateUserParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        debug_admin_user_params(
            "AdminUpdateUserParams",
            f,
            &self.email,
            &self.phone,
            &self.password,
            &self.email_confirm,
            &self.phone_confirm,
            &self.user_metadata,
            &self.app_metadata,
            &self.ban_duration,
        )
    }
}

/// Parameters for generating a link (admin). `Debug` redacts `password`.
#[non_exhaustive]
#[derive(Clone, Serialize)]
pub struct GenerateLinkParams {
    /// Kind of link to generate.
    #[serde(rename = "type")]
    pub link_type: GenerateLinkType,
    /// Email address of the user the link is for.
    pub email: String,
    /// Password for the new user (`Signup` links only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// Custom user metadata for the new user.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<JsonValue>,
    /// URL to redirect to after the flow completes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect_to: Option<String>,
}

impl GenerateLinkParams {
    /// Create params for `link_type` and `email`.
    pub fn new(link_type: GenerateLinkType, email: &str) -> Self {
        Self {
            link_type,
            email: email.to_string(),
            password: None,
            data: None,
            redirect_to: None,
        }
    }

    /// Set the password (for `GenerateLinkType::Signup`).
    pub fn password(mut self, password: &str) -> Self {
        self.password = Some(password.to_string());
        self
    }

    /// Set user metadata (for `GenerateLinkType::Signup`).
    pub fn data(mut self, data: JsonValue) -> Self {
        self.data = Some(data);
        self
    }

    /// Set where the link redirects after verification.
    pub fn redirect_to(mut self, url: &str) -> Self {
        self.redirect_to = Some(url.to_string());
        self
    }
}

impl fmt::Debug for GenerateLinkParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GenerateLinkParams")
            .field("link_type", &self.link_type)
            .field("email", &self.email)
            .field("password", &redact_opt(&self.password))
            .field("data", &self.data)
            .field("redirect_to", &self.redirect_to)
            .finish()
    }
}

/// Types of links that can be generated.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GenerateLinkType {
    /// Email confirmation for a new user.
    Signup,
    /// Invitation for a new user.
    Invite,
    /// Passwordless sign-in link.
    #[serde(rename = "magiclink")]
    MagicLink,
    /// Password recovery link.
    Recovery,
    /// Confirmation link for the new email address.
    #[serde(rename = "email_change_new")]
    EmailChangeNew,
    /// Confirmation link for the current email address.
    #[serde(rename = "email_change_current")]
    EmailChangeCurrent,
}

// ─── MFA Params ───────────────────────────────────────────────

/// Parameters for enrolling a new MFA factor.
///
/// Use `MfaEnrollParams::totp()` or `MfaEnrollParams::phone(number)` to create.
#[non_exhaustive]
#[derive(Debug, Clone, Serialize)]
pub struct MfaEnrollParams {
    /// Kind of factor to enroll.
    pub factor_type: FactorType,
    /// Human-readable name of the factor.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub friendly_name: Option<String>,
    /// Issuer name shown in the authenticator app (TOTP).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// Phone number to enroll (phone factors).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phone: Option<String>,
}

impl MfaEnrollParams {
    /// Create params for enrolling a TOTP factor.
    pub fn totp() -> Self {
        Self {
            factor_type: FactorType::Totp,
            friendly_name: None,
            issuer: None,
            phone: None,
        }
    }

    /// Create params for enrolling a phone factor.
    pub fn phone(number: &str) -> Self {
        Self {
            factor_type: FactorType::Phone,
            friendly_name: None,
            issuer: None,
            phone: Some(number.to_string()),
        }
    }

    /// Set a friendly name for the factor.
    pub fn friendly_name(mut self, name: &str) -> Self {
        self.friendly_name = Some(name.to_string());
        self
    }

    /// Set the TOTP issuer (only for TOTP factors).
    pub fn issuer(mut self, issuer: &str) -> Self {
        self.issuer = Some(issuer.to_string());
        self
    }
}

/// Parameters for verifying an MFA challenge. `Debug` redacts `code`.
#[non_exhaustive]
#[derive(Clone, Serialize)]
pub struct MfaVerifyParams {
    /// ID of the challenge being answered.
    pub challenge_id: String,
    /// The code from the authenticator app or SMS.
    pub code: String,
}

impl fmt::Debug for MfaVerifyParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MfaVerifyParams")
            .field("challenge_id", &self.challenge_id)
            .field("code", &REDACTED)
            .finish()
    }
}

impl MfaVerifyParams {
    /// Create new verify params.
    pub fn new(challenge_id: &str, code: &str) -> Self {
        Self {
            challenge_id: challenge_id.to_string(),
            code: code.to_string(),
        }
    }
}

/// Parameters for creating an MFA challenge.
#[non_exhaustive]
#[derive(Debug, Clone, Default, Serialize)]
pub struct MfaChallengeParams {
    /// Channel for phone factors (sms or whatsapp). Ignored for TOTP.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub channel: Option<OtpChannel>,
}

impl MfaChallengeParams {
    /// Empty params (default channel).
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the delivery channel for a phone factor's code.
    pub fn channel(mut self, channel: OtpChannel) -> Self {
        self.channel = Some(channel);
        self
    }
}

// ─── SSO Params ───────────────────────────────────────────────

/// Parameters for enterprise SAML SSO sign-in.
///
/// Use `SsoSignInParams::domain(d)` or `SsoSignInParams::provider_id(id)` to create.
#[non_exhaustive]
#[derive(Debug, Clone, Serialize)]
pub struct SsoSignInParams {
    /// Email domain of the organization to sign in to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// ID of the SSO provider.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_id: Option<String>,
    /// URL to redirect to after the flow completes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect_to: Option<String>,
    /// Always true for REST clients (prevents HTTP redirect).
    pub skip_http_redirect: bool,
    /// PKCE code challenge.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code_challenge: Option<String>,
    /// PKCE code challenge method (`s256` or `plain`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code_challenge_method: Option<String>,
}

impl SsoSignInParams {
    /// Create SSO sign-in params by domain.
    pub fn domain(domain: &str) -> Self {
        Self {
            domain: Some(domain.to_string()),
            provider_id: None,
            redirect_to: None,
            skip_http_redirect: true,
            code_challenge: None,
            code_challenge_method: None,
        }
    }

    /// Create SSO sign-in params by provider ID.
    pub fn provider_id(id: &str) -> Self {
        Self {
            domain: None,
            provider_id: Some(id.to_string()),
            redirect_to: None,
            skip_http_redirect: true,
            code_challenge: None,
            code_challenge_method: None,
        }
    }

    /// Set the redirect URL after SSO sign-in.
    pub fn redirect_to(mut self, url: &str) -> Self {
        self.redirect_to = Some(url.to_string());
        self
    }

    /// Set the PKCE code challenge.
    pub fn code_challenge(mut self, challenge: &str, method: &str) -> Self {
        self.code_challenge = Some(challenge.to_string());
        self.code_challenge_method = Some(method.to_string());
        self
    }
}

// ─── ID Token Params ──────────────────────────────────────────

/// Parameters for signing in with an external OIDC ID token.
///
/// Used for native mobile auth (e.g., Google, Apple Sign-In). `Debug`
/// redacts `id_token`, `access_token` and `nonce`.
#[non_exhaustive]
#[derive(Clone, Serialize)]
pub struct SignInWithIdTokenParams {
    /// Provider that issued the token (e.g. `google`, `apple`).
    pub provider: String,
    /// The provider-issued ID token.
    #[serde(rename = "id_token")]
    pub id_token: String,
    /// Provider access token, when the ID token carries an `at_hash` claim.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_token: Option<String>,
    /// Raw nonce whose hash is in the ID token.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
}

impl fmt::Debug for SignInWithIdTokenParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignInWithIdTokenParams")
            .field("provider", &self.provider)
            .field("id_token", &REDACTED)
            .field("access_token", &redact_opt(&self.access_token))
            .field("nonce", &redact_opt(&self.nonce))
            .finish()
    }
}

impl SignInWithIdTokenParams {
    /// Create new params.
    pub fn new(provider: &str, id_token: &str) -> Self {
        Self {
            provider: provider.to_string(),
            id_token: id_token.to_string(),
            access_token: None,
            nonce: None,
        }
    }

    /// Set the nonce for verification.
    pub fn nonce(mut self, nonce: &str) -> Self {
        self.nonce = Some(nonce.to_string());
        self
    }

    /// Set the provider's access token.
    pub fn access_token(mut self, token: &str) -> Self {
        self.access_token = Some(token.to_string());
        self
    }
}

// ─── Resend Params ────────────────────────────────────────────

/// Type of OTP/confirmation to resend.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResendType {
    /// Resend the sign-up confirmation email.
    Signup,
    /// Resend the email-change confirmation.
    EmailChange,
    /// Resend the SMS OTP.
    Sms,
    /// Resend the phone-change OTP.
    PhoneChange,
}

impl std::fmt::Display for ResendType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Signup => write!(f, "signup"),
            Self::EmailChange => write!(f, "email_change"),
            Self::Sms => write!(f, "sms"),
            Self::PhoneChange => write!(f, "phone_change"),
        }
    }
}

/// Parameters for resending an OTP or confirmation.
#[non_exhaustive]
#[derive(Debug, Clone, Serialize)]
pub struct ResendParams {
    /// Kind of message to resend.
    #[serde(rename = "type")]
    pub resend_type: ResendType,
    /// Email to resend to (`Signup`, `EmailChange`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Phone to resend to (`Sms`, `PhoneChange`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phone: Option<String>,
}

impl ResendParams {
    /// Create resend params for email-based OTP types (Signup or EmailChange).
    pub fn email(email: &str, resend_type: ResendType) -> Self {
        Self {
            resend_type,
            email: Some(email.to_string()),
            phone: None,
        }
    }

    /// Create resend params for phone-based OTP types (Sms or PhoneChange).
    pub fn phone(phone: &str, resend_type: ResendType) -> Self {
        Self {
            resend_type,
            email: None,
            phone: Some(phone.to_string()),
        }
    }
}

// ─── OAuth Client Params ─────────────────────────────────────

/// Parameters for creating an OAuth client (admin).
#[non_exhaustive]
#[derive(Debug, Clone, Serialize)]
pub struct CreateOAuthClientParams {
    /// Display name of the OAuth client (required).
    pub client_name: String,
    /// Allowed redirect URIs (required).
    pub redirect_uris: Vec<String>,
    /// URL of the client's home page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_uri: Option<String>,
    /// OAuth grant types the client may use.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grant_types: Option<Vec<OAuthClientGrantType>>,
    /// OAuth response types the client may use.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_types: Option<Vec<OAuthClientResponseType>>,
    /// Space-separated OAuth scopes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// How the client authenticates at the token endpoint. GoTrue's default
    /// for a confidential client is [`OAuthClientAuth::Basic`](crate::OAuthClientAuth::Basic); `None` (the
    /// method) registers a public client.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_endpoint_auth_method: Option<crate::types::OAuthClientAuth>,
}

impl CreateOAuthClientParams {
    /// Create params with required fields.
    pub fn new(client_name: &str, redirect_uris: Vec<String>) -> Self {
        Self {
            client_name: client_name.to_string(),
            redirect_uris,
            client_uri: None,
            grant_types: None,
            response_types: None,
            scope: None,
            token_endpoint_auth_method: None,
        }
    }

    /// Set the token endpoint authentication method.
    pub fn token_endpoint_auth_method(mut self, method: crate::types::OAuthClientAuth) -> Self {
        self.token_endpoint_auth_method = Some(method);
        self
    }

    /// Set the client URI.
    pub fn client_uri(mut self, uri: &str) -> Self {
        self.client_uri = Some(uri.to_string());
        self
    }

    /// Set the grant types.
    pub fn grant_types(mut self, types: Vec<OAuthClientGrantType>) -> Self {
        self.grant_types = Some(types);
        self
    }

    /// Set the response types.
    pub fn response_types(mut self, types: Vec<OAuthClientResponseType>) -> Self {
        self.response_types = Some(types);
        self
    }

    /// Set the scope.
    pub fn scope(mut self, scope: &str) -> Self {
        self.scope = Some(scope.to_string());
        self
    }
}

/// Parameters for updating an OAuth client (admin).
#[non_exhaustive]
#[derive(Debug, Clone, Default, Serialize)]
pub struct UpdateOAuthClientParams {
    /// Display name of the OAuth client.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
    /// URL of the client's home page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_uri: Option<String>,
    /// URL of the client's logo.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logo_uri: Option<String>,
    /// Allowed redirect URIs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect_uris: Option<Vec<String>>,
    /// OAuth grant types the client may use.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grant_types: Option<Vec<OAuthClientGrantType>>,
    /// How the client authenticates at the token endpoint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_endpoint_auth_method: Option<crate::types::OAuthClientAuth>,
}

impl UpdateOAuthClientParams {
    /// Create empty update params.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the client name.
    pub fn client_name(mut self, name: &str) -> Self {
        self.client_name = Some(name.to_string());
        self
    }

    /// Set the client URI.
    pub fn client_uri(mut self, uri: &str) -> Self {
        self.client_uri = Some(uri.to_string());
        self
    }

    /// Set the logo URI.
    pub fn logo_uri(mut self, uri: &str) -> Self {
        self.logo_uri = Some(uri.to_string());
        self
    }

    /// Set the redirect URIs.
    pub fn redirect_uris(mut self, uris: Vec<String>) -> Self {
        self.redirect_uris = Some(uris);
        self
    }

    /// Set the grant types.
    pub fn grant_types(mut self, types: Vec<OAuthClientGrantType>) -> Self {
        self.grant_types = Some(types);
        self
    }

    /// Set the token endpoint authentication method.
    pub fn token_endpoint_auth_method(mut self, method: crate::types::OAuthClientAuth) -> Self {
        self.token_endpoint_auth_method = Some(method);
        self
    }
}

// ─── OAuth Client-Side Flow Params ───────────────────────────

/// Parameters for building an OAuth authorization URL.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct OAuthAuthorizeUrlParams {
    /// OAuth client identifier.
    pub client_id: String,
    /// Where the authorization server redirects back to.
    pub redirect_uri: String,
    /// Space-separated OAuth scopes.
    pub scope: Option<String>,
    /// Opaque value echoed back to guard against CSRF.
    pub state: Option<String>,
    /// PKCE code challenge.
    pub code_challenge: Option<String>,
    /// PKCE code challenge method (`s256` or `plain`).
    pub code_challenge_method: Option<String>,
}

impl OAuthAuthorizeUrlParams {
    /// Create params with required fields.
    pub fn new(client_id: &str, redirect_uri: &str) -> Self {
        Self {
            client_id: client_id.to_string(),
            redirect_uri: redirect_uri.to_string(),
            scope: None,
            state: None,
            code_challenge: None,
            code_challenge_method: None,
        }
    }

    /// Set the scope.
    pub fn scope(mut self, scope: &str) -> Self {
        self.scope = Some(scope.to_string());
        self
    }

    /// Set the state parameter (for CSRF protection).
    pub fn state(mut self, state: &str) -> Self {
        self.state = Some(state.to_string());
        self
    }

    /// Set the PKCE code challenge from a `PkceCodeChallenge`.
    pub fn pkce(mut self, challenge: &crate::types::PkceCodeChallenge) -> Self {
        self.code_challenge = Some(challenge.as_str().to_string());
        self.code_challenge_method = Some("S256".to_string());
        self
    }

    /// Set the PKCE code challenge from a raw string (with method).
    pub fn code_challenge(mut self, challenge: &str, method: &str) -> Self {
        self.code_challenge = Some(challenge.to_string());
        self.code_challenge_method = Some(method.to_string());
        self
    }
}

/// Parameters for exchanging an authorization code for tokens.
///
/// `Debug` redacts `code`, `client_secret` and `code_verifier`.
#[non_exhaustive]
#[derive(Clone)]
pub struct OAuthTokenExchangeParams {
    /// Authorization code received at the redirect URI.
    pub code: String,
    /// Redirect URI.
    pub redirect_uri: String,
    /// OAuth client identifier.
    pub client_id: String,
    /// Client secret (confidential clients).
    pub client_secret: Option<String>,
    /// PKCE code verifier matching the challenge sent at authorization.
    pub code_verifier: Option<String>,
    /// How the client authenticates. `None` (the default) keeps the
    /// original behaviour: `client_id`, and `client_secret` if set, in the
    /// form body. Set [`OAuthClientAuth::Basic`](crate::OAuthClientAuth::Basic)
    /// for a client registered with GoTrue's default `client_secret_basic`.
    pub client_auth: Option<crate::types::OAuthClientAuth>,
}

impl fmt::Debug for OAuthTokenExchangeParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthTokenExchangeParams")
            .field("code", &REDACTED)
            .field("redirect_uri", &self.redirect_uri)
            .field("client_id", &self.client_id)
            .field("client_secret", &redact_opt(&self.client_secret))
            .field("code_verifier", &redact_opt(&self.code_verifier))
            .field("client_auth", &self.client_auth)
            .finish()
    }
}

impl OAuthTokenExchangeParams {
    /// Create params with required fields.
    pub fn new(code: &str, redirect_uri: &str, client_id: &str) -> Self {
        Self {
            code: code.to_string(),
            redirect_uri: redirect_uri.to_string(),
            client_id: client_id.to_string(),
            client_secret: None,
            code_verifier: None,
            client_auth: None,
        }
    }

    /// Choose how the client authenticates (see
    /// [`client_auth`](Self::client_auth)).
    pub fn client_auth(mut self, method: crate::types::OAuthClientAuth) -> Self {
        self.client_auth = Some(method);
        self
    }

    /// Set the client secret (for confidential clients).
    pub fn client_secret(mut self, secret: &str) -> Self {
        self.client_secret = Some(secret.to_string());
        self
    }

    /// Set the PKCE code verifier.
    pub fn code_verifier(mut self, verifier: &str) -> Self {
        self.code_verifier = Some(verifier.to_string());
        self
    }

    /// Set the PKCE code verifier from a `PkceCodeVerifier`.
    pub fn pkce_verifier(mut self, verifier: &crate::types::PkceCodeVerifier) -> Self {
        self.code_verifier = Some(verifier.as_str().to_string());
        self
    }
}

// ─── Sign-Up / Sign-In Params ────────────────────────────────

/// Parameters for `sign_up()`.
///
/// Mirrors `supabase.auth.signUp({ email | phone, password, options })`.
/// `Debug` redacts `password` and `captcha_token`.
#[non_exhaustive]
#[derive(Clone)]
pub struct SignUpParams {
    /// Email address to sign up with.
    pub email: Option<String>,
    /// Phone number to sign up with, in E.164 format.
    pub phone: Option<String>,
    /// Password for the new user.
    pub password: String,
    /// Custom user metadata (`options.data`).
    pub data: Option<JsonValue>,
    /// Where the confirmation email links back to (`options.emailRedirectTo`).
    pub email_redirect_to: Option<String>,
    /// Captcha token (`options.captchaToken`), sent as
    /// `gotrue_meta_security.captcha_token`.
    pub captcha_token: Option<String>,
    /// Delivery channel for phone sign-up (`options.channel`, default `sms`).
    pub channel: Option<OtpChannel>,
}

impl SignUpParams {
    /// Sign up with an email address and password.
    pub fn email(email: &str, password: &str) -> Self {
        Self {
            email: Some(email.to_string()),
            phone: None,
            password: password.to_string(),
            data: None,
            email_redirect_to: None,
            captcha_token: None,
            channel: None,
        }
    }

    /// Sign up with a phone number and password.
    pub fn phone(phone: &str, password: &str) -> Self {
        Self {
            email: None,
            phone: Some(phone.to_string()),
            password: password.to_string(),
            data: None,
            email_redirect_to: None,
            captcha_token: None,
            channel: None,
        }
    }

    /// Set custom user metadata.
    pub fn data(mut self, data: JsonValue) -> Self {
        self.data = Some(data);
        self
    }

    /// Set where the confirmation email links back to.
    pub fn email_redirect_to(mut self, url: &str) -> Self {
        self.email_redirect_to = Some(url.to_string());
        self
    }

    /// Set the captcha token.
    pub fn captcha_token(mut self, token: &str) -> Self {
        self.captcha_token = Some(token.to_string());
        self
    }

    /// Set the SMS/WhatsApp channel for phone sign-up.
    pub fn channel(mut self, channel: OtpChannel) -> Self {
        self.channel = Some(channel);
        self
    }
}

impl fmt::Debug for SignUpParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignUpParams")
            .field("email", &self.email)
            .field("phone", &self.phone)
            .field("password", &REDACTED)
            .field("data", &self.data)
            .field("email_redirect_to", &self.email_redirect_to)
            .field("captcha_token", &redact_opt(&self.captcha_token))
            .field("channel", &self.channel)
            .finish()
    }
}

/// Parameters for `sign_in_with_password()`.
///
/// Mirrors `supabase.auth.signInWithPassword({ email | phone, password, options })`.
/// `Debug` redacts `password` and `captcha_token`.
#[non_exhaustive]
#[derive(Clone)]
pub struct SignInWithPasswordParams {
    /// Email address to sign in with.
    pub email: Option<String>,
    /// Phone number to sign in with, in E.164 format.
    pub phone: Option<String>,
    /// Password.
    pub password: String,
    /// CAPTCHA token from the configured provider.
    pub captcha_token: Option<String>,
}

impl SignInWithPasswordParams {
    /// Sign in with an email address and password.
    pub fn email(email: &str, password: &str) -> Self {
        Self {
            email: Some(email.to_string()),
            phone: None,
            password: password.to_string(),
            captcha_token: None,
        }
    }

    /// Sign in with a phone number and password.
    pub fn phone(phone: &str, password: &str) -> Self {
        Self {
            email: None,
            phone: Some(phone.to_string()),
            password: password.to_string(),
            captcha_token: None,
        }
    }

    /// Set the captcha token.
    pub fn captcha_token(mut self, token: &str) -> Self {
        self.captcha_token = Some(token.to_string());
        self
    }
}

impl fmt::Debug for SignInWithPasswordParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignInWithPasswordParams")
            .field("email", &self.email)
            .field("phone", &self.phone)
            .field("password", &REDACTED)
            .field("captcha_token", &redact_opt(&self.captcha_token))
            .finish()
    }
}

/// Parameters for `sign_in_with_otp()` (magic link / email OTP / SMS OTP).
///
/// Mirrors `supabase.auth.signInWithOtp({ email | phone, options })`.
/// `Debug` redacts `captcha_token`.
#[non_exhaustive]
#[derive(Clone)]
pub struct SignInWithOtpParams {
    /// Email to send the OTP or magic link to.
    pub email: Option<String>,
    /// Phone number to send the OTP to, in E.164 format.
    pub phone: Option<String>,
    /// Where the magic link lands (`options.emailRedirectTo`). Email only.
    pub email_redirect_to: Option<String>,
    /// Whether to create a user if none exists (`options.shouldCreateUser`,
    /// default `true`).
    pub should_create_user: Option<bool>,
    /// Metadata for a user created by this call (`options.data`).
    pub data: Option<JsonValue>,
    /// CAPTCHA token from the configured provider.
    pub captcha_token: Option<String>,
    /// Delivery channel for phone OTP (`options.channel`, default `sms`).
    pub channel: Option<OtpChannel>,
}

impl SignInWithOtpParams {
    /// Send a magic link / OTP to an email address.
    pub fn email(email: &str) -> Self {
        Self {
            email: Some(email.to_string()),
            phone: None,
            email_redirect_to: None,
            should_create_user: None,
            data: None,
            captcha_token: None,
            channel: None,
        }
    }

    /// Send an OTP to a phone number.
    pub fn phone(phone: &str) -> Self {
        Self {
            email: None,
            phone: Some(phone.to_string()),
            email_redirect_to: None,
            should_create_user: None,
            data: None,
            captcha_token: None,
            channel: None,
        }
    }

    /// Set where the magic link lands.
    pub fn email_redirect_to(mut self, url: &str) -> Self {
        self.email_redirect_to = Some(url.to_string());
        self
    }

    /// Whether to create a user if none exists.
    pub fn should_create_user(mut self, create: bool) -> Self {
        self.should_create_user = Some(create);
        self
    }

    /// Set metadata for a newly created user.
    pub fn data(mut self, data: JsonValue) -> Self {
        self.data = Some(data);
        self
    }

    /// Set the captcha token.
    pub fn captcha_token(mut self, token: &str) -> Self {
        self.captcha_token = Some(token.to_string());
        self
    }

    /// Set the SMS/WhatsApp channel for phone OTP.
    pub fn channel(mut self, channel: OtpChannel) -> Self {
        self.channel = Some(channel);
        self
    }
}

impl fmt::Debug for SignInWithOtpParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignInWithOtpParams")
            .field("email", &self.email)
            .field("phone", &self.phone)
            .field("email_redirect_to", &self.email_redirect_to)
            .field("should_create_user", &self.should_create_user)
            .field("data", &self.data)
            .field("captcha_token", &redact_opt(&self.captcha_token))
            .field("channel", &self.channel)
            .finish()
    }
}

/// Options for `sign_in_anonymously_with()`.
///
/// Mirrors `supabase.auth.signInAnonymously({ options })`. `Debug` redacts
/// `captcha_token`.
#[non_exhaustive]
#[derive(Clone, Default)]
pub struct SignInAnonymouslyParams {
    /// Metadata for the new anonymous user (`options.data`).
    pub data: Option<JsonValue>,
    /// CAPTCHA token from the configured provider.
    pub captcha_token: Option<String>,
}

impl SignInAnonymouslyParams {
    /// Create empty params.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set metadata for the new anonymous user.
    pub fn data(mut self, data: JsonValue) -> Self {
        self.data = Some(data);
        self
    }

    /// Set the captcha token.
    pub fn captcha_token(mut self, token: &str) -> Self {
        self.captcha_token = Some(token.to_string());
        self
    }
}

impl fmt::Debug for SignInAnonymouslyParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignInAnonymouslyParams")
            .field("data", &self.data)
            .field("captcha_token", &redact_opt(&self.captcha_token))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_secrets_in_params() {
        let cases: Vec<(String, &[&str], &[&str])> = vec![
            (
                format!(
                    "{:?}",
                    UpdateUserParams {
                        email: Some("a@b.c".into()),
                        password: Some("PW-SECRET".into()),
                        nonce: Some("NONCE-SECRET".into()),
                        ..Default::default()
                    }
                ),
                &["PW-SECRET", "NONCE-SECRET"],
                &["a@b.c"],
            ),
            (
                format!(
                    "{:?}",
                    VerifyOtpParams::email("a@b.c", "OTP-SECRET", OtpType::Email)
                ),
                &["OTP-SECRET"],
                &["a@b.c", "Email"],
            ),
            (
                format!(
                    "{:?}",
                    VerifyOtpParams::token_hash("HASH-SECRET", OtpType::Recovery)
                ),
                &["HASH-SECRET"],
                &["Recovery"],
            ),
            (
                format!(
                    "{:?}",
                    AdminCreateUserParams {
                        email: Some("a@b.c".into()),
                        password: Some("PW-SECRET".into()),
                        ..Default::default()
                    }
                ),
                &["PW-SECRET"],
                &["a@b.c"],
            ),
            (
                format!(
                    "{:?}",
                    AdminUpdateUserParams {
                        password: Some("PW-SECRET".into()),
                        ban_duration: Some("24h".into()),
                        ..Default::default()
                    }
                ),
                &["PW-SECRET"],
                &["24h"],
            ),
            (
                format!(
                    "{:?}",
                    GenerateLinkParams::new(GenerateLinkType::Signup, "a@b.c")
                        .password("PW-SECRET")
                ),
                &["PW-SECRET"],
                &["a@b.c", "Signup"],
            ),
            (
                format!("{:?}", MfaVerifyParams::new("ch-1", "123456")),
                &["123456"],
                &["ch-1"],
            ),
            (
                format!(
                    "{:?}",
                    SignInWithIdTokenParams::new("google", "ID-SECRET")
                        .access_token("AT-SECRET")
                        .nonce("NONCE-SECRET")
                ),
                &["ID-SECRET", "AT-SECRET", "NONCE-SECRET"],
                &["google"],
            ),
            (
                format!(
                    "{:?}",
                    OAuthTokenExchangeParams::new("CODE-SECRET", "https://app/cb", "client-1")
                        .client_secret("CS-SECRET")
                        .code_verifier("CV-SECRET")
                ),
                &["CODE-SECRET", "CS-SECRET", "CV-SECRET"],
                &["client-1", "https://app/cb"],
            ),
            (
                format!(
                    "{:?}",
                    SignUpParams::email("a@b.c", "PW-SECRET").captcha_token("CAPTCHA-SECRET")
                ),
                &["PW-SECRET", "CAPTCHA-SECRET"],
                &["a@b.c"],
            ),
            (
                format!(
                    "{:?}",
                    SignInWithPasswordParams::phone("+15550100", "PW-SECRET")
                        .captcha_token("CAPTCHA-SECRET")
                ),
                &["PW-SECRET", "CAPTCHA-SECRET"],
                &["+15550100"],
            ),
            (
                format!(
                    "{:?}",
                    SignInWithOtpParams::email("a@b.c").captcha_token("CAPTCHA-SECRET")
                ),
                &["CAPTCHA-SECRET"],
                &["a@b.c"],
            ),
            (
                format!(
                    "{:?}",
                    SignInAnonymouslyParams::new().captcha_token("CAPTCHA-SECRET")
                ),
                &["CAPTCHA-SECRET"],
                &["SignInAnonymouslyParams"],
            ),
            (
                format!(
                    "{:?}",
                    VerifyOtpOptions::new()
                        .redirect_to("https://app/done")
                        .captcha_token("CAPTCHA-SECRET")
                ),
                &["CAPTCHA-SECRET"],
                &["VerifyOtpOptions", "https://app/done"],
            ),
            (
                format!(
                    "{:?}",
                    ResetPasswordOptions::new()
                        .redirect_to("https://app/reset")
                        .captcha_token("CAPTCHA-SECRET")
                ),
                &["CAPTCHA-SECRET"],
                &["ResetPasswordOptions", "https://app/reset"],
            ),
        ];
        for (dbg, secrets, visible) in cases {
            for secret in secrets {
                assert!(!dbg.contains(secret), "{} leaked in {}", secret, dbg);
            }
            for v in visible {
                assert!(dbg.contains(v), "{} missing from {}", v, dbg);
            }
        }
    }

    #[test]
    fn verify_otp_params_builders_serialize() {
        let json = serde_json::to_value(VerifyOtpParams::email("a@b.c", "123456", OtpType::Email))
            .unwrap();
        assert_eq!(json["email"], "a@b.c");
        assert_eq!(json["token"], "123456");
        assert_eq!(json["type"], "email");
        assert!(json.get("phone").is_none());
        let json =
            serde_json::to_value(VerifyOtpParams::phone("+1", "654321", OtpType::Sms)).unwrap();
        assert_eq!(json["phone"], "+1");
        assert_eq!(json["type"], "sms");
        let json =
            serde_json::to_value(VerifyOtpParams::token_hash("hash", OtpType::MagicLink)).unwrap();
        assert_eq!(json["token_hash"], "hash");
        assert_eq!(json["type"], "magiclink");
    }

    #[test]
    fn mfa_enroll_params_totp_builder() {
        let params = MfaEnrollParams::totp()
            .friendly_name("My Auth")
            .issuer("MyApp");
        assert_eq!(params.factor_type, FactorType::Totp);
        assert_eq!(params.friendly_name.as_deref(), Some("My Auth"));
        assert_eq!(params.issuer.as_deref(), Some("MyApp"));
        assert!(params.phone.is_none());
    }

    #[test]
    fn mfa_enroll_params_phone_builder() {
        let params = MfaEnrollParams::phone("+1234567890").friendly_name("My Phone");
        assert_eq!(params.factor_type, FactorType::Phone);
        assert_eq!(params.phone.as_deref(), Some("+1234567890"));
        assert_eq!(params.friendly_name.as_deref(), Some("My Phone"));
    }

    #[test]
    fn mfa_enroll_params_totp_serialization() {
        let params = MfaEnrollParams::totp().friendly_name("Test");
        let json = serde_json::to_value(&params).unwrap();
        assert_eq!(json["factor_type"], "totp");
        assert_eq!(json["friendly_name"], "Test");
        assert!(json.get("phone").is_none());
        assert!(json.get("issuer").is_none());
    }

    #[test]
    fn mfa_verify_params_new() {
        let params = MfaVerifyParams::new("challenge-id", "123456");
        assert_eq!(params.challenge_id, "challenge-id");
        assert_eq!(params.code, "123456");
    }

    #[test]
    fn sso_sign_in_params_domain_builder() {
        let params = SsoSignInParams::domain("company.com").redirect_to("https://app.com/callback");
        assert_eq!(params.domain.as_deref(), Some("company.com"));
        assert!(params.provider_id.is_none());
        assert_eq!(
            params.redirect_to.as_deref(),
            Some("https://app.com/callback")
        );
        assert!(params.skip_http_redirect);
    }

    #[test]
    fn sso_sign_in_params_provider_id_builder() {
        let params = SsoSignInParams::provider_id("uuid-123");
        assert!(params.domain.is_none());
        assert_eq!(params.provider_id.as_deref(), Some("uuid-123"));
        assert!(params.skip_http_redirect);
    }

    #[test]
    fn sign_in_with_id_token_params_builder() {
        let params = SignInWithIdTokenParams::new("google", "eyJ...")
            .nonce("random-nonce")
            .access_token("goog-access");
        assert_eq!(params.provider, "google");
        assert_eq!(params.id_token, "eyJ...");
        assert_eq!(params.nonce.as_deref(), Some("random-nonce"));
        assert_eq!(params.access_token.as_deref(), Some("goog-access"));
    }

    #[test]
    fn sign_in_with_id_token_serialization() {
        let params = SignInWithIdTokenParams::new("apple", "token123");
        let json = serde_json::to_value(&params).unwrap();
        assert_eq!(json["provider"], "apple");
        assert_eq!(json["id_token"], "token123");
        assert!(json.get("nonce").is_none());
    }

    #[test]
    fn resend_params_email_builder() {
        let params = ResendParams::email("user@example.com", ResendType::Signup);
        assert_eq!(params.resend_type, ResendType::Signup);
        assert_eq!(params.email.as_deref(), Some("user@example.com"));
        assert!(params.phone.is_none());
    }

    #[test]
    fn resend_params_phone_builder() {
        let params = ResendParams::phone("+1234567890", ResendType::PhoneChange);
        assert_eq!(params.resend_type, ResendType::PhoneChange);
        assert_eq!(params.phone.as_deref(), Some("+1234567890"));
        assert!(params.email.is_none());
    }

    #[test]
    fn resend_type_display() {
        assert_eq!(ResendType::Signup.to_string(), "signup");
        assert_eq!(ResendType::EmailChange.to_string(), "email_change");
        assert_eq!(ResendType::Sms.to_string(), "sms");
        assert_eq!(ResendType::PhoneChange.to_string(), "phone_change");
    }

    #[test]
    fn resend_params_serialization() {
        let params = ResendParams::email("test@example.com", ResendType::Signup);
        let json = serde_json::to_value(&params).unwrap();
        assert_eq!(json["type"], "signup");
        assert_eq!(json["email"], "test@example.com");
        assert!(json.get("phone").is_none());
    }

    // ─── OAuth Params Tests ──────────────────────────────────

    #[test]
    fn create_oauth_client_params_builder() {
        let params =
            CreateOAuthClientParams::new("My App", vec!["https://myapp.com/callback".to_string()])
                .client_uri("https://myapp.com")
                .scope("openid profile");

        assert_eq!(params.client_name, "My App");
        assert_eq!(params.redirect_uris.len(), 1);
        assert_eq!(params.client_uri.as_deref(), Some("https://myapp.com"));
        assert_eq!(params.scope.as_deref(), Some("openid profile"));
        assert!(params.grant_types.is_none());
        assert!(params.response_types.is_none());
    }

    #[test]
    fn create_oauth_client_params_serialization() {
        let params =
            CreateOAuthClientParams::new("Test App", vec!["https://test.com/cb".to_string()]);
        let json = serde_json::to_value(&params).unwrap();
        assert_eq!(json["client_name"], "Test App");
        assert_eq!(json["redirect_uris"][0], "https://test.com/cb");
        // Optional fields should be absent
        assert!(json.get("client_uri").is_none());
        assert!(json.get("grant_types").is_none());
        assert!(json.get("scope").is_none());
    }

    #[test]
    fn update_oauth_client_params_builder() {
        let params = UpdateOAuthClientParams::new()
            .client_name("Updated App")
            .logo_uri("https://app.com/logo.png")
            .redirect_uris(vec!["https://app.com/new-cb".to_string()]);

        assert_eq!(params.client_name.as_deref(), Some("Updated App"));
        assert_eq!(params.logo_uri.as_deref(), Some("https://app.com/logo.png"));
        assert!(params.redirect_uris.is_some());
        assert!(params.client_uri.is_none());
        assert!(params.grant_types.is_none());
    }

    #[test]
    fn update_oauth_client_params_serialization() {
        let params = UpdateOAuthClientParams::new().client_name("New Name");
        let json = serde_json::to_value(&params).unwrap();
        assert_eq!(json["client_name"], "New Name");
        // Optional fields should be absent
        assert!(json.get("client_uri").is_none());
        assert!(json.get("logo_uri").is_none());
        assert!(json.get("redirect_uris").is_none());
        assert!(json.get("grant_types").is_none());
    }

    // ─── OAuth Client-Side Flow Params Tests ─────────────────

    #[test]
    fn oauth_authorize_url_params_builder() {
        let params = OAuthAuthorizeUrlParams::new("client-123", "https://app.com/cb")
            .scope("openid profile")
            .state("random-state");
        assert_eq!(params.client_id, "client-123");
        assert_eq!(params.redirect_uri, "https://app.com/cb");
        assert_eq!(params.scope.as_deref(), Some("openid profile"));
        assert_eq!(params.state.as_deref(), Some("random-state"));
        assert!(params.code_challenge.is_none());
    }

    #[test]
    fn oauth_authorize_url_params_with_pkce() {
        let params = OAuthAuthorizeUrlParams::new("client-123", "https://app.com/cb")
            .code_challenge("challenge-abc", "S256");
        assert_eq!(params.code_challenge.as_deref(), Some("challenge-abc"));
        assert_eq!(params.code_challenge_method.as_deref(), Some("S256"));
    }

    #[test]
    fn oauth_token_exchange_params_builder() {
        let params = OAuthTokenExchangeParams::new("code-abc", "https://app.com/cb", "client-123")
            .client_secret("secret-456")
            .code_verifier("verifier-789");
        assert_eq!(params.code, "code-abc");
        assert_eq!(params.redirect_uri, "https://app.com/cb");
        assert_eq!(params.client_id, "client-123");
        assert_eq!(params.client_secret.as_deref(), Some("secret-456"));
        assert_eq!(params.code_verifier.as_deref(), Some("verifier-789"));
    }

    #[test]
    fn oauth_token_exchange_params_minimal() {
        let params = OAuthTokenExchangeParams::new("code-abc", "https://app.com/cb", "client-123");
        assert!(params.client_secret.is_none());
        assert!(params.code_verifier.is_none());
    }
}
