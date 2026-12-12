use serde::Deserialize;
use std::fmt;

/// Error response format from the GoTrue API.
///
/// GoTrue may return errors in different shapes; this covers the common fields.
///
/// `#[non_exhaustive]`: decode it from JSON; fields may be added.
#[derive(Debug, Clone, Deserialize)]
#[non_exhaustive]
pub struct GoTrueErrorResponse {
    /// OAuth-style error identifier (e.g. `invalid_grant`).
    #[serde(default)]
    pub error: Option<String>,
    /// OAuth-style human-readable description accompanying `error`.
    #[serde(default)]
    pub error_description: Option<String>,
    /// Human-readable message (the usual GoTrue `msg` field).
    #[serde(default)]
    pub msg: Option<String>,
    /// Human-readable message (alternate `message` field).
    #[serde(default)]
    pub message: Option<String>,
    /// GoTrue sends the HTTP status here as a number in most versions, and
    /// an error code string in some, so it is kept as raw JSON.
    #[serde(default)]
    pub code: Option<serde_json::Value>,
    /// Machine-readable GoTrue error code (e.g. `invalid_credentials`).
    #[serde(default)]
    pub error_code: Option<String>,
    /// Why a password was rejected (`weak_password` object), sent with
    /// `weak_password` errors. A malformed object is ignored.
    #[serde(default, deserialize_with = "lenient_weak_password")]
    pub weak_password: Option<WeakPassword>,
}

/// The reasons GoTrue gives for rejecting a password as too weak.
///
/// GoTrue sends `{"code": "weak_password", "weak_password": {"reasons": [...]}}`;
/// reasons are e.g. `length`, `characters` and `pwned`. Mirrors the `reasons`
/// of `supabase-js` `AuthWeakPasswordError`; read it through
/// [`AuthError::weak_password_reasons`].
///
/// `#[non_exhaustive]`: fields may be added.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[non_exhaustive]
pub struct WeakPassword {
    /// Why the password was rejected (`length`, `characters`, `pwned`, ...).
    #[serde(default)]
    pub reasons: Vec<String>,
}

/// Decode `weak_password`, treating a malformed value as absent rather than
/// failing the whole error body.
fn lenient_weak_password<'de, D>(deserializer: D) -> Result<Option<WeakPassword>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(value.and_then(|v| serde_json::from_value(v).ok()))
}

impl GoTrueErrorResponse {
    /// The machine-readable error code: `error_code`, or `code` when it is a
    /// string, or the OAuth-style `error` (e.g. `invalid_grant`) when the body
    /// has an `error_description`.
    pub fn code_str(&self) -> Option<String> {
        if let Some(code) = &self.error_code {
            return Some(code.clone());
        }
        if let Some(serde_json::Value::String(code)) = &self.code {
            return Some(code.clone());
        }
        if self.error_description.is_some() {
            return self.error.clone();
        }
        None
    }

    /// Extract the most informative error message from the response.
    pub fn error_message(&self) -> String {
        self.msg
            .as_deref()
            .or(self.message.as_deref())
            .or(self.error_description.as_deref())
            .or(self.error.as_deref())
            .unwrap_or("Unknown error")
            .to_string()
    }
}

/// Auth-specific errors.
///
/// `#[non_exhaustive]`: match with a wildcard arm.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AuthError {
    /// HTTP transport error from reqwest.
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),

    /// GoTrue API returned an error response.
    ///
    /// `#[non_exhaustive]`: match it with `AuthError::Api { status, .. }`;
    /// build one with [`AuthError::api`].
    #[error("Auth API error ({status}): {message}")]
    #[non_exhaustive]
    Api {
        /// HTTP status code of the response.
        status: u16,
        /// Most informative message extracted from the response body.
        message: String,
        /// Machine-readable GoTrue error code, when the response carried one.
        #[source]
        error_code: Option<AuthErrorCode>,
        /// Set when GoTrue rejected a password as too weak (sign-up,
        /// `update_user`, admin user create/update): the error code is then
        /// [`AuthErrorCode::WeakPassword`] and this carries the reasons
        /// (empty when GoTrue sent none), like `supabase-js`
        /// `AuthWeakPasswordError`. See [`AuthError::weak_password_reasons`].
        weak_password: Option<WeakPassword>,
    },

    /// Invalid configuration (missing URL or key).
    #[error("Invalid auth configuration: {0}")]
    InvalidConfig(String),

    /// Session has expired.
    #[error("Session expired")]
    SessionExpired,

    /// No active session.
    #[error("No active session")]
    NoSession,

    /// JSON serialization/deserialization error.
    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    /// URL parsing error.
    #[error("URL parse error: {0}")]
    UrlParse(#[from] url::ParseError),

    /// Invalid or malformed JWT token.
    #[error("Invalid token: {0}")]
    InvalidToken(String),

    /// A caller-supplied id cannot be used as a URL path segment (empty, `.`
    /// or `..`).
    #[error("Invalid input: {0}")]
    InvalidInput(String),

    /// The [`SessionStore`](crate::SessionStore) failed to read or write.
    #[error("Session storage error: {0}")]
    Storage(String),

    /// `exchange_code_for_session` was called in the PKCE flow but no code
    /// verifier was given and none is in the session store (the flow was not
    /// started by this client, or the store was cleared).
    #[error("PKCE code verifier not found in session storage")]
    PkceVerifierMissing,

    /// A managed `OAuthGrant`'s refresh token was rejected for good
    /// (`refresh_token_already_used`, `session_not_found`, `invalid_grant`,
    /// ...): the grant is revoked and every call fails with this until new
    /// tokens are set. `message` and `error_code` describe GoTrue's
    /// rejection; `status` is its HTTP status when it was an API error.
    ///
    /// `#[non_exhaustive]`: match it with `AuthError::GrantRevoked { .. }`.
    #[error("OAuth grant revoked: {message}")]
    #[non_exhaustive]
    GrantRevoked {
        /// HTTP status of the rejection, if it was an API error.
        status: Option<u16>,
        /// The rejection's message.
        message: String,
        /// GoTrue's error code, if it sent one.
        error_code: Option<AuthErrorCode>,
    },

    /// A [`ManagedOAuthGrant`](crate::ManagedOAuthGrant)'s refresh was
    /// rejected because of the *client's* authentication (GoTrue's
    /// `invalid_credentials`, RFC 6749 `invalid_client`, or another 401 from
    /// `/oauth/token`): a wrong or rotated client secret, a client
    /// authentication method that does not match the client's registration
    /// ([`OAuthClientAuth`](crate::OAuthClientAuth)), or a deleted client.
    /// The grant's tokens are kept (it is not revoked), but nothing retries
    /// with the same credentials on its own: auto-refresh pauses and callers
    /// waiting on that request fail with this, until the next
    /// `access_token()` call, `invalidate()` or `set_tokens()`.
    ///
    /// `#[non_exhaustive]`: match it with `AuthError::OAuthClientAuthFailed { .. }`.
    #[error("OAuth client authentication failed: {message}")]
    #[non_exhaustive]
    OAuthClientAuthFailed {
        /// HTTP status of the rejection.
        status: Option<u16>,
        /// The rejection's message.
        message: String,
        /// GoTrue's error code, if it sent one.
        error_code: Option<AuthErrorCode>,
    },

    /// [`AuthClient::oauth_token_refresh`](crate::AuthClient::oauth_token_refresh)
    /// was given an OAuth refresh token that this client already rotated
    /// (a refresh with it succeeded and returned a new refresh token). The
    /// call fails locally, **without a request**: GoTrue rotates the refresh
    /// token on every refresh, and re-sending a rotated token outside its
    /// short reuse interval is rejected (`refresh_token_already_used`) and
    /// may end the grant's session. Use the refresh token from the last
    /// successful response, or let a
    /// [`ManagedOAuthGrant`](crate::ManagedOAuthGrant) track it.
    #[error(
        "OAuth refresh token already used: this client rotated it; use the newest refresh token"
    )]
    RefreshTokenAlreadyUsed,
}

impl AuthError {
    /// Build an [`Api`](Self::Api) error, e.g. for tests or mocks. With
    /// [`AuthErrorCode::WeakPassword`] it carries empty weak-password
    /// reasons, otherwise none.
    pub fn api(status: u16, message: impl Into<String>, error_code: Option<AuthErrorCode>) -> Self {
        let weak_password =
            (error_code == Some(AuthErrorCode::WeakPassword)).then(WeakPassword::default);
        Self::Api {
            status,
            message: message.into(),
            error_code,
            weak_password,
        }
    }

    /// Build an [`Api`](Self::Api) error from a decoded GoTrue error body.
    ///
    /// Like `supabase-js`: a body with a non-empty `weak_password.reasons`
    /// but no error code (GoTrue before error codes) gets
    /// [`AuthErrorCode::WeakPassword`], and a `weak_password` code without
    /// the object gets empty reasons.
    pub(crate) fn from_gotrue_response(status: u16, body: GoTrueErrorResponse) -> Self {
        let mut error_code = body.code_str().as_deref().map(AuthErrorCode::from);
        let mut weak_password = body.weak_password.clone();
        if error_code.is_none()
            && weak_password
                .as_ref()
                .is_some_and(|wp| !wp.reasons.is_empty())
        {
            error_code = Some(AuthErrorCode::WeakPassword);
        }
        if error_code == Some(AuthErrorCode::WeakPassword) {
            weak_password.get_or_insert_with(WeakPassword::default);
        } else {
            weak_password = None;
        }
        Self::Api {
            status,
            message: body.error_message(),
            error_code,
            weak_password,
        }
    }

    /// The HTTP status of an [`Api`](Self::Api) error.
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Api { status, .. } => Some(*status),
            _ => None,
        }
    }

    /// The GoTrue error code of an [`Api`](Self::Api) error.
    pub fn error_code(&self) -> Option<&AuthErrorCode> {
        match self {
            Self::Api { error_code, .. } => error_code.as_ref(),
            _ => None,
        }
    }

    /// Why GoTrue rejected a password as too weak (`length`, `characters`,
    /// `pwned`, ...), for an [`Api`](Self::Api) error with code
    /// [`AuthErrorCode::WeakPassword`]. `Some(&[])` when GoTrue gave no
    /// reasons, `None` for every other error.
    ///
    /// Mirrors `AuthWeakPasswordError.reasons` in `supabase-js`.
    pub fn weak_password_reasons(&self) -> Option<&[String]> {
        match self {
            Self::Api {
                weak_password: Some(wp),
                ..
            } => Some(&wp.reasons),
            _ => None,
        }
    }
}

/// Known GoTrue error codes for programmatic matching.
///
/// `#[non_exhaustive]`: GoTrue adds codes; match with a wildcard arm.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthErrorCode {
    /// Wrong email/phone or password (`invalid_credentials`).
    InvalidCredentials,
    /// No user matches the request (`user_not_found`).
    UserNotFound,
    /// A user with this email or phone already exists (`user_already_exists`).
    UserAlreadyExists,
    /// The email address has not been confirmed yet (`email_not_confirmed`).
    EmailNotConfirmed,
    /// The phone number has not been confirmed yet (`phone_not_confirmed`).
    PhoneNotConfirmed,
    /// The session no longer exists, e.g. after sign-out (`session_not_found`).
    SessionNotFound,
    /// The refresh token is unknown or was already used (`refresh_token_not_found`).
    RefreshTokenNotFound,
    /// The one-time password or magic link has expired (`otp_expired`).
    OtpExpired,
    /// One-time-password sign-in is disabled (`otp_disabled`).
    OtpDisabled,
    /// The password does not meet the strength requirements (`weak_password`).
    WeakPassword,
    /// The new password equals the current one (`same_password`).
    SamePassword,
    /// The request body failed validation (`validation_failed`).
    ValidationFailed,
    /// Too many requests; the rate limit was hit (`over_request_rate_limit`).
    OverRequestRateLimit,
    // MFA error codes
    /// A factor with this friendly name already exists (`mfa_factor_name_conflict`).
    MfaFactorNameConflict,
    /// The MFA factor does not exist (`mfa_factor_not_found`).
    MfaFactorNotFound,
    /// The MFA challenge has expired (`mfa_challenge_expired`).
    MfaChallengeExpired,
    /// The MFA code was incorrect (`mfa_verification_failed`).
    MfaVerificationFailed,
    /// The MFA verification was rejected (`mfa_verification_rejected`).
    MfaVerificationRejected,
    /// The challenge was created from a different IP address (`mfa_ip_address_mismatch`).
    MfaIpAddressMismatch,
    /// MFA enrollment is disabled for this factor type (`mfa_enroll_not_enabled`).
    MfaEnrollNotEnabled,
    /// MFA verification is disabled for this factor type (`mfa_verify_not_enabled`).
    MfaVerifyNotEnabled,
    // SSO error codes
    /// The SSO provider does not exist (`sso_provider_not_found`).
    SsoProviderNotFound,
    /// The SSO domain is already registered (`sso_domain_already_exists`).
    SsoDomainAlreadyExists,
    // Identity error codes
    /// The identity is already linked to a user (`identity_already_exists`).
    IdentityAlreadyExists,
    /// The identity does not exist (`identity_not_found`).
    IdentityNotFound,
    /// Manual identity linking is disabled (`manual_linking_disabled`).
    ManualLinkingDisabled,
    /// A user's only identity cannot be unlinked (`single_identity_not_deletable`).
    SingleIdentityNotDeletable,
    // OAuth server error codes
    /// The OAuth client does not exist (`oauth_client_not_found`).
    OAuthClientNotFound,
    /// The OAuth client already exists (`oauth_client_already_exists`).
    OAuthClientAlreadyExists,
    /// The OAuth grant is invalid or expired (`oauth_invalid_grant`).
    OAuthInvalidGrant,
    /// A code this crate does not know; carries the raw string.
    Unknown(String),
}

impl AuthErrorCode {
    /// The code as GoTrue spells it (e.g. `invalid_credentials`).
    pub fn as_str(&self) -> &str {
        match self {
            Self::InvalidCredentials => "invalid_credentials",
            Self::UserNotFound => "user_not_found",
            Self::UserAlreadyExists => "user_already_exists",
            Self::EmailNotConfirmed => "email_not_confirmed",
            Self::PhoneNotConfirmed => "phone_not_confirmed",
            Self::SessionNotFound => "session_not_found",
            Self::RefreshTokenNotFound => "refresh_token_not_found",
            Self::OtpExpired => "otp_expired",
            Self::OtpDisabled => "otp_disabled",
            Self::WeakPassword => "weak_password",
            Self::SamePassword => "same_password",
            Self::ValidationFailed => "validation_failed",
            Self::OverRequestRateLimit => "over_request_rate_limit",
            Self::MfaFactorNameConflict => "mfa_factor_name_conflict",
            Self::MfaFactorNotFound => "mfa_factor_not_found",
            Self::MfaChallengeExpired => "mfa_challenge_expired",
            Self::MfaVerificationFailed => "mfa_verification_failed",
            Self::MfaVerificationRejected => "mfa_verification_rejected",
            Self::MfaIpAddressMismatch => "mfa_ip_address_mismatch",
            Self::MfaEnrollNotEnabled => "mfa_enroll_not_enabled",
            Self::MfaVerifyNotEnabled => "mfa_verify_not_enabled",
            Self::SsoProviderNotFound => "sso_provider_not_found",
            Self::SsoDomainAlreadyExists => "sso_domain_already_exists",
            Self::IdentityAlreadyExists => "identity_already_exists",
            Self::IdentityNotFound => "identity_not_found",
            Self::ManualLinkingDisabled => "manual_linking_disabled",
            Self::SingleIdentityNotDeletable => "single_identity_not_deletable",
            Self::OAuthClientNotFound => "oauth_client_not_found",
            Self::OAuthClientAlreadyExists => "oauth_client_already_exists",
            Self::OAuthInvalidGrant => "oauth_invalid_grant",
            Self::Unknown(code) => code,
        }
    }
}

impl fmt::Display for AuthErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for AuthErrorCode {}

impl From<&str> for AuthErrorCode {
    fn from(s: &str) -> Self {
        match s {
            "invalid_credentials" => Self::InvalidCredentials,
            "user_not_found" => Self::UserNotFound,
            "user_already_exists" => Self::UserAlreadyExists,
            "email_not_confirmed" => Self::EmailNotConfirmed,
            "phone_not_confirmed" => Self::PhoneNotConfirmed,
            "session_not_found" => Self::SessionNotFound,
            "refresh_token_not_found" => Self::RefreshTokenNotFound,
            "otp_expired" => Self::OtpExpired,
            "otp_disabled" => Self::OtpDisabled,
            "weak_password" => Self::WeakPassword,
            "same_password" => Self::SamePassword,
            "validation_failed" => Self::ValidationFailed,
            "over_request_rate_limit" => Self::OverRequestRateLimit,
            "mfa_factor_name_conflict" => Self::MfaFactorNameConflict,
            "mfa_factor_not_found" => Self::MfaFactorNotFound,
            "mfa_challenge_expired" => Self::MfaChallengeExpired,
            "mfa_verification_failed" => Self::MfaVerificationFailed,
            "mfa_verification_rejected" => Self::MfaVerificationRejected,
            "mfa_ip_address_mismatch" => Self::MfaIpAddressMismatch,
            "mfa_enroll_not_enabled" => Self::MfaEnrollNotEnabled,
            "mfa_verify_not_enabled" => Self::MfaVerifyNotEnabled,
            "sso_provider_not_found" => Self::SsoProviderNotFound,
            "sso_domain_already_exists" => Self::SsoDomainAlreadyExists,
            "identity_already_exists" => Self::IdentityAlreadyExists,
            "identity_not_found" => Self::IdentityNotFound,
            "manual_linking_disabled" => Self::ManualLinkingDisabled,
            "single_identity_not_deletable" => Self::SingleIdentityNotDeletable,
            "oauth_client_not_found" => Self::OAuthClientNotFound,
            "oauth_client_already_exists" => Self::OAuthClientAlreadyExists,
            "oauth_invalid_grant" => Self::OAuthInvalidGrant,
            other => Self::Unknown(other.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mfa_error_codes_roundtrip() {
        let codes = [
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
        ];
        for (s, expected) in &codes {
            let parsed: AuthErrorCode = (*s).into();
            assert_eq!(parsed, *expected);
            assert_eq!(parsed.to_string(), *s);
        }
    }

    #[test]
    fn sso_error_codes_roundtrip() {
        let parsed: AuthErrorCode = "sso_provider_not_found".into();
        assert_eq!(parsed, AuthErrorCode::SsoProviderNotFound);
        assert_eq!(parsed.to_string(), "sso_provider_not_found");

        let parsed: AuthErrorCode = "sso_domain_already_exists".into();
        assert_eq!(parsed, AuthErrorCode::SsoDomainAlreadyExists);
    }

    #[test]
    fn identity_error_codes_roundtrip() {
        let codes = [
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
        ];
        for (s, expected) in &codes {
            let parsed: AuthErrorCode = (*s).into();
            assert_eq!(parsed, *expected);
            assert_eq!(parsed.to_string(), *s);
        }
    }

    #[test]
    fn oauth_error_codes_roundtrip() {
        let codes = [
            ("oauth_client_not_found", AuthErrorCode::OAuthClientNotFound),
            (
                "oauth_client_already_exists",
                AuthErrorCode::OAuthClientAlreadyExists,
            ),
            ("oauth_invalid_grant", AuthErrorCode::OAuthInvalidGrant),
        ];
        for (s, expected) in &codes {
            let parsed: AuthErrorCode = (*s).into();
            assert_eq!(parsed, *expected);
            assert_eq!(parsed.to_string(), *s);
        }
    }

    #[test]
    fn weak_password_body_decodes_reasons() {
        let r: GoTrueErrorResponse = serde_json::from_str(
            r#"{"code":"weak_password","message":"weak","weak_password":{"reasons":["length","pwned"]}}"#,
        )
        .unwrap();
        let err = AuthError::from_gotrue_response(422, r);
        assert_eq!(err.error_code(), Some(&AuthErrorCode::WeakPassword));
        assert_eq!(
            err.weak_password_reasons(),
            Some(&["length".to_string(), "pwned".to_string()][..])
        );
        // Malformed `weak_password` does not fail the whole body.
        let r: GoTrueErrorResponse =
            serde_json::from_str(r#"{"msg":"x","weak_password":"nope"}"#).unwrap();
        assert_eq!(r.weak_password, None);
        assert_eq!(r.error_message(), "x");
    }

    #[test]
    fn gotrue_error_code_number_or_string() {
        let r: GoTrueErrorResponse =
            serde_json::from_str(r#"{"code":400,"error_code":"weak_password","msg":"x"}"#).unwrap();
        assert_eq!(r.code, Some(serde_json::json!(400)));
        assert_eq!(r.code_str().as_deref(), Some("weak_password"));
        let r: GoTrueErrorResponse =
            serde_json::from_str(r#"{"code":"otp_expired","message":"y"}"#).unwrap();
        assert_eq!(r.code_str().as_deref(), Some("otp_expired"));
        let r: GoTrueErrorResponse = serde_json::from_str(
            r#"{"error":"invalid_grant","error_description":"Invalid Refresh Token: Refresh Token Not Found"}"#,
        )
        .unwrap();
        assert_eq!(r.code_str().as_deref(), Some("invalid_grant"));
        assert_eq!(
            r.error_message(),
            "Invalid Refresh Token: Refresh Token Not Found"
        );
    }
}
