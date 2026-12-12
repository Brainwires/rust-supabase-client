use serde::Deserialize;
use std::fmt;

/// Error response format from the GoTrue API.
///
/// GoTrue may return errors in different shapes; this covers the common fields.
#[derive(Debug, Clone, Deserialize)]
pub struct GoTrueErrorResponse {
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub error_description: Option<String>,
    #[serde(default)]
    pub msg: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
    /// GoTrue sends the HTTP status here as a number in most versions, and
    /// an error code string in some, so it is kept as raw JSON.
    #[serde(default)]
    pub code: Option<serde_json::Value>,
    #[serde(default)]
    pub error_code: Option<String>,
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
    #[error("Auth API error ({status}): {message}")]
    Api {
        status: u16,
        message: String,
        #[source]
        error_code: Option<AuthErrorCode>,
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
}

impl AuthError {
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
}

/// Known GoTrue error codes for programmatic matching.
///
/// `#[non_exhaustive]`: GoTrue adds codes; match with a wildcard arm.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthErrorCode {
    InvalidCredentials,
    UserNotFound,
    UserAlreadyExists,
    EmailNotConfirmed,
    PhoneNotConfirmed,
    SessionNotFound,
    RefreshTokenNotFound,
    OtpExpired,
    OtpDisabled,
    WeakPassword,
    SamePassword,
    ValidationFailed,
    OverRequestRateLimit,
    // MFA error codes
    MfaFactorNameConflict,
    MfaFactorNotFound,
    MfaChallengeExpired,
    MfaVerificationFailed,
    MfaVerificationRejected,
    MfaIpAddressMismatch,
    MfaEnrollNotEnabled,
    MfaVerifyNotEnabled,
    // SSO error codes
    SsoProviderNotFound,
    SsoDomainAlreadyExists,
    // Identity error codes
    IdentityAlreadyExists,
    IdentityNotFound,
    ManualLinkingDisabled,
    SingleIdentityNotDeletable,
    // OAuth server error codes
    OAuthClientNotFound,
    OAuthClientAlreadyExists,
    OAuthInvalidGrant,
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
