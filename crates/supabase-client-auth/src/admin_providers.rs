//! Admin SAML SSO Providers (`auth.sso_admin.*`), Admin Custom OIDC/OAuth
//! Providers (`auth.admin.*_provider`), and Admin Update MFA Factor
//! (`auth.admin.update_mfa_factor`).

use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

use crate::admin::AdminClient;
use crate::error::AuthError;
use crate::types::Factor;

// ─── Admin SAML SSO Providers ─────────────────────────────────────────────────

/// Domain registered with a SAML SSO provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SsoDomain {
    /// Domain record ID.
    #[serde(default)]
    pub id: Option<String>,
    /// Verified email domain (e.g. `"acme.example.com"`).
    pub domain: String,
    /// Creation timestamp, if returned.
    #[serde(default)]
    pub created_at: Option<String>,
    /// Update timestamp, if returned.
    #[serde(default)]
    pub updated_at: Option<String>,
}

/// SAML configuration details of an SSO provider.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SsoSamlConfig {
    /// SAML Entity ID.
    #[serde(default)]
    pub entity_id: Option<String>,
    /// SAML metadata XML document.
    #[serde(default)]
    pub metadata_xml: Option<String>,
    /// SAML metadata URL.
    #[serde(default)]
    pub metadata_url: Option<String>,
    /// Attribute mapping rules (`keys` -> SAML attribute names).
    #[serde(default)]
    pub attribute_mapping: Option<JsonValue>,
    /// NameID format URI, if set.
    #[serde(default)]
    pub name_id_format: Option<String>,
}

/// Enterprise SAML SSO identity provider returned by GoTrue Admin APIs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SsoProvider {
    /// Unique SSO provider UUID.
    pub id: String,
    /// Optional human-readable resource ID.
    #[serde(default)]
    pub resource_id: Option<String>,
    /// SAML configuration details.
    #[serde(default)]
    pub saml: Option<SsoSamlConfig>,
    /// Email domains routed to this provider.
    #[serde(default)]
    pub domains: Vec<SsoDomain>,
    /// Creation timestamp, if returned.
    #[serde(default)]
    pub created_at: Option<String>,
    /// Update timestamp, if returned.
    #[serde(default)]
    pub updated_at: Option<String>,
}

/// Parameters for creating a SAML SSO provider (`POST /auth/v1/admin/sso/providers`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateSsoProviderParams {
    /// Provider type (GoTrue expects `"saml"`).
    #[serde(rename = "type")]
    pub provider_type: String,
    /// SAML metadata URL (provide either `metadata_url` or `metadata_xml`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata_url: Option<String>,
    /// Raw SAML metadata XML document.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata_xml: Option<String>,
    /// Email domains associated with this SSO provider.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
    /// Optional SAML attribute mapping JSON.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attribute_mapping: Option<JsonValue>,
    /// Optional NameID format URI.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name_id_format: Option<String>,
}

impl CreateSsoProviderParams {
    /// Construct a new SAML provider request from a metadata URL.
    pub fn saml_url(metadata_url: impl Into<String>) -> Self {
        Self {
            provider_type: "saml".to_string(),
            metadata_url: Some(metadata_url.into()),
            metadata_xml: None,
            domains: Vec::new(),
            attribute_mapping: None,
            name_id_format: None,
        }
    }

    /// Construct a new SAML provider request from raw metadata XML.
    pub fn saml_xml(metadata_xml: impl Into<String>) -> Self {
        Self {
            provider_type: "saml".to_string(),
            metadata_url: None,
            metadata_xml: Some(metadata_xml.into()),
            domains: Vec::new(),
            attribute_mapping: None,
            name_id_format: None,
        }
    }
}

/// Parameters for updating an existing SAML SSO provider
/// (`PUT /auth/v1/admin/sso/providers/{id}`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateSsoProviderParams {
    /// Updated SAML metadata URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata_url: Option<String>,
    /// Updated raw SAML metadata XML.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata_xml: Option<String>,
    /// Replacement list of email domains.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domains: Option<Vec<String>>,
    /// Updated SAML attribute mapping JSON.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attribute_mapping: Option<JsonValue>,
    /// Updated NameID format URI.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name_id_format: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum SsoProviderListEnvelope {
    Wrapped { items: Vec<SsoProvider> },
    Direct(Vec<SsoProvider>),
}

impl SsoProviderListEnvelope {
    fn into_vec(self) -> Vec<SsoProvider> {
        match self {
            Self::Wrapped { items } => items,
            Self::Direct(v) => v,
        }
    }
}

// ─── Admin Custom OIDC / OAuth2 Providers ────────────────────────────────────

/// Kind of custom identity provider (`oauth2` or `oidc`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CustomProviderType {
    /// Generic OAuth 2.0 provider.
    OAuth2,
    /// OpenID Connect (OIDC) provider.
    Oidc,
}

impl CustomProviderType {
    /// Wire string representation (`"oauth2"` or `"oidc"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OAuth2 => "oauth2",
            Self::Oidc => "oidc",
        }
    }
}

/// Custom OIDC / OAuth2 identity provider returned by GoTrue Admin APIs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CustomProvider {
    /// Unique provider ID.
    #[serde(default)]
    pub id: Option<String>,
    /// Identifier prefixed with `custom:` (e.g. `"custom:my-idp"`).
    pub identifier: String,
    /// Provider type (`"oidc"` or `"oauth2"`).
    pub provider_type: CustomProviderType,
    /// Display name.
    pub name: String,
    /// OAuth/OIDC client ID.
    pub client_id: String,
    /// Whether this provider is enabled for sign-in.
    #[serde(default)]
    pub enabled: bool,
    /// Whether PKCE is enforced.
    #[serde(default)]
    pub pkce_enabled: bool,
    /// Allowed scopes.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// OIDC discovery URL (for OIDC providers).
    #[serde(default)]
    pub discovery_url: Option<String>,
    /// Explicit authorization endpoint URL (for OAuth2 providers).
    #[serde(default)]
    pub authorization_url: Option<String>,
    /// Explicit token endpoint URL (for OAuth2 providers).
    #[serde(default)]
    pub token_url: Option<String>,
    /// Explicit userinfo endpoint URL (for OAuth2 providers).
    #[serde(default)]
    pub userinfo_url: Option<String>,
    /// Attribute mapping rules, if configured.
    #[serde(default)]
    pub attribute_mapping: Option<JsonValue>,
}

/// Parameters for creating a custom OIDC or OAuth2 provider
/// (`POST /auth/v1/admin/custom-providers`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateCustomProviderParams {
    /// Provider type (`Oidc` or `OAuth2`).
    pub provider_type: CustomProviderType,
    /// Unique provider identifier (e.g. `"custom:my-oidc"`).
    pub identifier: String,
    /// Human-readable provider name.
    pub name: String,
    /// OAuth/OIDC client ID.
    pub client_id: String,
    /// OAuth/OIDC client secret.
    pub client_secret: String,
    /// Whether the provider is enabled immediately.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Whether PKCE is enabled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pkce_enabled: Option<bool>,
    /// Scopes requested during sign-in.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    /// OIDC discovery URL (`/.well-known/openid-configuration`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub discovery_url: Option<String>,
    /// Explicit OAuth2 authorization URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorization_url: Option<String>,
    /// Explicit OAuth2 token URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_url: Option<String>,
    /// Explicit OAuth2 userinfo URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub userinfo_url: Option<String>,
    /// Optional claim/attribute mapping rules.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attribute_mapping: Option<JsonValue>,
}

/// Parameters for updating a custom OIDC or OAuth2 provider
/// (`PUT /auth/v1/admin/custom-providers/{identifier}`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateCustomProviderParams {
    /// Updated display name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Updated OAuth/OIDC client ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// Updated OAuth/OIDC client secret.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    /// Enable or disable the provider.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Enable or disable PKCE.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pkce_enabled: Option<bool>,
    /// Replacement list of scopes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<String>>,
    /// Updated OIDC discovery URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub discovery_url: Option<String>,
    /// Updated OAuth2 authorization URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorization_url: Option<String>,
    /// Updated OAuth2 token URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_url: Option<String>,
    /// Updated OAuth2 userinfo URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub userinfo_url: Option<String>,
    /// Updated attribute mapping JSON.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attribute_mapping: Option<JsonValue>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum CustomProviderListEnvelope {
    Wrapped { providers: Vec<CustomProvider> },
    Direct(Vec<CustomProvider>),
}

impl CustomProviderListEnvelope {
    fn into_vec(self) -> Vec<CustomProvider> {
        match self {
            Self::Wrapped { providers } => providers,
            Self::Direct(v) => v,
        }
    }
}

// ─── Admin Update MFA Factor ─────────────────────────────────────────────────

/// Parameters for updating a user's MFA factor as an administrator
/// (`PUT /auth/v1/admin/users/{user_id}/factors/{factor_id}`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AdminUpdateMfaFactorParams {
    /// Updated human-readable label for the MFA factor.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub friendly_name: Option<String>,
    /// Updated phone number (for phone MFA factors).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phone: Option<String>,
}

impl AdminClient<'_> {
    // ─── Admin SAML SSO Providers ─────────────────────────────────────────

    /// Create a SAML SSO provider (`POST /auth/v1/admin/sso/providers`).
    #[tracing::instrument(name = "auth.admin.create_sso_provider", skip_all)]
    pub async fn create_sso_provider(
        &self,
        params: &CreateSsoProviderParams,
    ) -> Result<SsoProvider, AuthError> {
        let url = self.auth_client().fixed_url(&["admin", "sso", "providers"]);
        let resp = self
            .auth_client()
            .http()
            .post(url)
            .bearer_auth(self.admin_bearer_token())
            .json(params)
            .send()
            .await?;
        self.auth_client().handle_json_response(resp).await
    }

    /// Get a SAML SSO provider by ID (`GET /auth/v1/admin/sso/providers/{id}`).
    #[tracing::instrument(name = "auth.admin.get_sso_provider", skip_all)]
    pub async fn get_sso_provider(&self, provider_id: &str) -> Result<SsoProvider, AuthError> {
        let url = self
            .auth_client()
            .url_for(&["admin", "sso", "providers", provider_id])?;
        let resp = self
            .auth_client()
            .http()
            .get(url)
            .bearer_auth(self.admin_bearer_token())
            .send()
            .await?;
        self.auth_client().handle_json_response(resp).await
    }

    /// List all SAML SSO providers (`GET /auth/v1/admin/sso/providers`).
    #[tracing::instrument(name = "auth.admin.list_sso_providers", skip_all)]
    pub async fn list_sso_providers(&self) -> Result<Vec<SsoProvider>, AuthError> {
        let url = self.auth_client().fixed_url(&["admin", "sso", "providers"]);
        let resp = self
            .auth_client()
            .http()
            .get(url)
            .bearer_auth(self.admin_bearer_token())
            .send()
            .await?;
        let env: SsoProviderListEnvelope = self.auth_client().handle_json_response(resp).await?;
        Ok(env.into_vec())
    }

    /// Update a SAML SSO provider (`PUT /auth/v1/admin/sso/providers/{id}`).
    #[tracing::instrument(name = "auth.admin.update_sso_provider", skip_all)]
    pub async fn update_sso_provider(
        &self,
        provider_id: &str,
        params: &UpdateSsoProviderParams,
    ) -> Result<SsoProvider, AuthError> {
        let url = self
            .auth_client()
            .url_for(&["admin", "sso", "providers", provider_id])?;
        let resp = self
            .auth_client()
            .http()
            .put(url)
            .bearer_auth(self.admin_bearer_token())
            .json(params)
            .send()
            .await?;
        self.auth_client().handle_json_response(resp).await
    }

    /// Delete a SAML SSO provider (`DELETE /auth/v1/admin/sso/providers/{id}`).
    #[tracing::instrument(name = "auth.admin.delete_sso_provider", skip_all)]
    pub async fn delete_sso_provider(&self, provider_id: &str) -> Result<SsoProvider, AuthError> {
        let url = self
            .auth_client()
            .url_for(&["admin", "sso", "providers", provider_id])?;
        let resp = self
            .auth_client()
            .http()
            .delete(url)
            .bearer_auth(self.admin_bearer_token())
            .send()
            .await?;
        self.auth_client().handle_json_response(resp).await
    }

    // ─── Admin Custom OIDC / OAuth2 Providers ─────────────────────────────

    /// Create a custom OIDC or OAuth2 provider (`POST /auth/v1/admin/custom-providers`).
    #[tracing::instrument(name = "auth.admin.create_custom_provider", skip_all)]
    pub async fn create_custom_provider(
        &self,
        params: &CreateCustomProviderParams,
    ) -> Result<CustomProvider, AuthError> {
        let url = self.auth_client().fixed_url(&["admin", "custom-providers"]);
        let resp = self
            .auth_client()
            .http()
            .post(url)
            .bearer_auth(self.admin_bearer_token())
            .json(params)
            .send()
            .await?;
        self.auth_client().handle_json_response(resp).await
    }

    /// Retrieve a custom OIDC or OAuth2 provider by identifier
    /// (`GET /auth/v1/admin/custom-providers/{identifier}`).
    #[tracing::instrument(name = "auth.admin.get_custom_provider", skip_all)]
    pub async fn get_custom_provider(&self, identifier: &str) -> Result<CustomProvider, AuthError> {
        let url = self
            .auth_client()
            .url_for(&["admin", "custom-providers", identifier])?;
        let resp = self
            .auth_client()
            .http()
            .get(url)
            .bearer_auth(self.admin_bearer_token())
            .send()
            .await?;
        self.auth_client().handle_json_response(resp).await
    }

    /// List custom OIDC / OAuth2 providers, optionally filtered by `provider_type`
    /// (`GET /auth/v1/admin/custom-providers[?type=...]`).
    #[tracing::instrument(name = "auth.admin.list_custom_providers", skip_all)]
    pub async fn list_custom_providers(
        &self,
        provider_type: Option<CustomProviderType>,
    ) -> Result<Vec<CustomProvider>, AuthError> {
        let mut url = self.auth_client().fixed_url(&["admin", "custom-providers"]);
        if let Some(pt) = provider_type {
            url.query_pairs_mut().append_pair("type", pt.as_str());
        }
        let resp = self
            .auth_client()
            .http()
            .get(url)
            .bearer_auth(self.admin_bearer_token())
            .send()
            .await?;
        let env: CustomProviderListEnvelope = self.auth_client().handle_json_response(resp).await?;
        Ok(env.into_vec())
    }

    /// Update a custom OIDC or OAuth2 provider
    /// (`PUT /auth/v1/admin/custom-providers/{identifier}`).
    #[tracing::instrument(name = "auth.admin.update_custom_provider", skip_all)]
    pub async fn update_custom_provider(
        &self,
        identifier: &str,
        params: &UpdateCustomProviderParams,
    ) -> Result<CustomProvider, AuthError> {
        let url = self
            .auth_client()
            .url_for(&["admin", "custom-providers", identifier])?;
        let resp = self
            .auth_client()
            .http()
            .put(url)
            .bearer_auth(self.admin_bearer_token())
            .json(params)
            .send()
            .await?;
        self.auth_client().handle_json_response(resp).await
    }

    /// Delete a custom OIDC or OAuth2 provider
    /// (`DELETE /auth/v1/admin/custom-providers/{identifier}`).
    #[tracing::instrument(name = "auth.admin.delete_custom_provider", skip_all)]
    pub async fn delete_custom_provider(&self, identifier: &str) -> Result<(), AuthError> {
        let url = self
            .auth_client()
            .url_for(&["admin", "custom-providers", identifier])?;
        let resp = self
            .auth_client()
            .http()
            .delete(url)
            .bearer_auth(self.admin_bearer_token())
            .send()
            .await?;
        self.auth_client().handle_empty_response(resp).await
    }

    // ─── Admin Update MFA Factor ──────────────────────────────────────────

    /// Update an existing MFA factor for a user
    /// (`PUT /auth/v1/admin/users/{user_id}/factors/{factor_id}`).
    ///
    /// Mirrors `supabase.auth.admin.mfa.updateFactor()`.
    #[tracing::instrument(name = "auth.admin.update_mfa_factor", skip_all)]
    pub async fn update_mfa_factor(
        &self,
        user_id: &str,
        factor_id: &str,
        params: &AdminUpdateMfaFactorParams,
    ) -> Result<Factor, AuthError> {
        let url = self
            .auth_client()
            .url_for(&["admin", "users", user_id, "factors", factor_id])?;
        let resp = self
            .auth_client()
            .http()
            .put(url)
            .bearer_auth(self.admin_bearer_token())
            .json(params)
            .send()
            .await?;
        self.auth_client().handle_json_response(resp).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saml_xml_and_direct_list_envelopes() {
        let params = CreateSsoProviderParams::saml_xml("<EntityDescriptor/>");
        assert_eq!(params.provider_type, "saml");
        assert!(params.metadata_url.is_none());
        assert_eq!(params.metadata_xml.as_deref(), Some("<EntityDescriptor/>"));

        let sso_direct: SsoProviderListEnvelope =
            serde_json::from_str(r#"[{"id":"p1","domains":[]}]"#).unwrap();
        assert_eq!(sso_direct.into_vec().len(), 1);

        let custom_direct: CustomProviderListEnvelope = serde_json::from_str(
            r#"[{"id":"c1","identifier":"custom:corp","provider_type":"oidc","name":"Corp","client_id":"cid-1"}]"#,
        )
        .unwrap();
        assert_eq!(custom_direct.into_vec().len(), 1);
    }
}
