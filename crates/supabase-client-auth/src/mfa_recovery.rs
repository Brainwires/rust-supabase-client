//! MFA Recovery Codes API (`auth.mfa_recovery_codes.*`).
//!
//! Covers all 5 recovery-code capabilities from `supabase/sdk`:
//! `generate`, `get_status`, `regenerate`, `unenroll`, and `verify`.

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::client::AuthClient;
use crate::error::AuthError;
use crate::types::{AuthChangeEvent, Session};

/// Response returned when generating or regenerating MFA recovery codes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MfaRecoveryCodesResponse {
    /// One-time recovery codes (returned in plaintext only at creation time).
    #[serde(default)]
    pub codes: Vec<String>,
    /// Optional factor ID associated with the recovery-code set.
    #[serde(default)]
    pub id: Option<String>,
    /// Timestamp when the recovery codes were created/rotated, if returned.
    #[serde(default)]
    pub created_at: Option<String>,
}

/// Current status of a user's MFA recovery codes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MfaRecoveryCodesStatus {
    /// Whether recovery codes are currently enabled for the user.
    #[serde(default)]
    pub enabled: bool,
    /// Number of unused recovery codes remaining.
    #[serde(default)]
    pub remaining: u32,
    /// Total recovery codes originally generated, when reported.
    #[serde(default)]
    pub total: Option<u32>,
    /// Timestamp when the codes were last created/rotated, if reported.
    #[serde(default)]
    pub created_at: Option<String>,
}

impl AuthClient {
    /// Generate a new set of MFA recovery codes for the signed-in user.
    ///
    /// Mirrors `supabase.auth.mfa.recoveryCodes.generate()`
    /// (`POST /auth/v1/factors/recovery-codes`).
    #[tracing::instrument(name = "auth.mfa_generate_recovery_codes", skip_all)]
    pub async fn mfa_generate_recovery_codes(
        &self,
        access_token: &str,
    ) -> Result<MfaRecoveryCodesResponse, AuthError> {
        let url = self.fixed_url(&["factors", "recovery-codes"]);
        let resp = self
            .http()
            .post(url)
            .bearer_auth(access_token)
            .json(&json!({}))
            .send()
            .await?;
        self.handle_json_response(resp).await
    }

    /// Retrieve the status (enabled flag and remaining count) of the user's
    /// MFA recovery codes.
    ///
    /// Mirrors `supabase.auth.mfa.recoveryCodes.getStatus()`
    /// (`GET /auth/v1/factors/recovery-codes`).
    #[tracing::instrument(name = "auth.mfa_get_recovery_codes_status", skip_all)]
    pub async fn mfa_get_recovery_codes_status(
        &self,
        access_token: &str,
    ) -> Result<MfaRecoveryCodesStatus, AuthError> {
        let url = self.fixed_url(&["factors", "recovery-codes"]);
        let resp = self
            .http()
            .get(url)
            .bearer_auth(access_token)
            .send()
            .await?;
        self.handle_json_response(resp).await
    }

    /// Invalidate existing recovery codes and generate a fresh set.
    ///
    /// Mirrors `supabase.auth.mfa.recoveryCodes.regenerate()`
    /// (`PUT /auth/v1/factors/recovery-codes`).
    #[tracing::instrument(name = "auth.mfa_regenerate_recovery_codes", skip_all)]
    pub async fn mfa_regenerate_recovery_codes(
        &self,
        access_token: &str,
    ) -> Result<MfaRecoveryCodesResponse, AuthError> {
        let url = self.fixed_url(&["factors", "recovery-codes"]);
        let resp = self
            .http()
            .put(url)
            .bearer_auth(access_token)
            .json(&json!({}))
            .send()
            .await?;
        self.handle_json_response(resp).await
    }

    /// Remove / disable all MFA recovery codes for the signed-in user.
    ///
    /// Mirrors `supabase.auth.mfa.recoveryCodes.unenroll()`
    /// (`DELETE /auth/v1/factors/recovery-codes`).
    #[tracing::instrument(name = "auth.mfa_unenroll_recovery_codes", skip_all)]
    pub async fn mfa_unenroll_recovery_codes(&self, access_token: &str) -> Result<(), AuthError> {
        let url = self.fixed_url(&["factors", "recovery-codes"]);
        let resp = self
            .http()
            .delete(url)
            .bearer_auth(access_token)
            .send()
            .await?;
        self.handle_empty_response(resp).await
    }

    /// Verify a single-use MFA recovery code, upgrading the session to AAL2.
    ///
    /// Mirrors `supabase.auth.mfa.recoveryCodes.verify({ code })`
    /// (`POST /auth/v1/factors/recovery-codes/verify`). Stores the upgraded
    /// session and emits [`AuthChangeEvent::MfaChallengeVerified`].
    #[tracing::instrument(name = "auth.mfa_verify_recovery_code", skip_all)]
    pub async fn mfa_verify_recovery_code(
        &self,
        access_token: &str,
        code: &str,
    ) -> Result<Session, AuthError> {
        let url = self.fixed_url(&["factors", "recovery-codes", "verify"]);
        let resp = self
            .http()
            .post(url)
            .bearer_auth(access_token)
            .json(&json!({ "code": code }))
            .send()
            .await?;
        let session = self.handle_session_response_pub(resp).await?;
        self.store_session_pub(&session, AuthChangeEvent::MfaChallengeVerified)
            .await;
        Ok(session)
    }
}
