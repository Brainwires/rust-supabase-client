use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use std::fmt;
use std::sync::Weak;
use std::time::Duration;
use time::OffsetDateTime;
use tokio::sync::broadcast;

use crate::client::AuthClientInner;

/// Placeholder printed instead of a secret by the `Debug` impls in this crate.
pub(crate) const REDACTED: &str = "[redacted]";

/// `"[redacted]"` when `value` is set, `"None"` otherwise, for `Debug` impls
/// of optional secrets.
pub(crate) fn redact_opt<T>(value: &Option<T>) -> &'static str {
    if value.is_some() {
        REDACTED
    } else {
        "None"
    }
}

/// A user session returned from sign-in, sign-up, or token refresh.
///
/// Matches the Supabase GoTrue session object.
///
/// The `Debug` output redacts `access_token` and `refresh_token`.
#[non_exhaustive]
#[derive(Clone, Serialize, Deserialize)]
pub struct Session {
    /// JWT access token.
    pub access_token: String,
    /// Token used to obtain a new session.
    pub refresh_token: String,
    /// Seconds until the access token expires, as of when it was issued.
    pub expires_in: i64,
    /// Expiry of the access token as a Unix timestamp in seconds.
    #[serde(default)]
    pub expires_at: Option<i64>,
    /// Token type, normally `bearer`.
    pub token_type: String,
    /// The user.
    pub user: User,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("access_token", &"[redacted]")
            .field("refresh_token", &"[redacted]")
            .field("expires_in", &self.expires_in)
            .field("expires_at", &self.expires_at)
            .field("token_type", &self.token_type)
            .field("user", &self.user)
            .finish()
    }
}

/// A GoTrue user object.
///
/// Matches the Supabase `User` type from the JS/C# client libraries.
#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    /// User ID (UUID).
    pub id: String,
    /// Audience, normally `authenticated`.
    #[serde(default)]
    pub aud: Option<String>,
    /// Postgres role of the user, normally `authenticated`.
    #[serde(default)]
    pub role: Option<String>,
    /// Email address.
    #[serde(default)]
    pub email: Option<String>,
    /// Phone number.
    #[serde(default)]
    pub phone: Option<String>,
    /// When the email was confirmed.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub email_confirmed_at: Option<OffsetDateTime>,
    /// When the phone was confirmed.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub phone_confirmed_at: Option<OffsetDateTime>,
    /// When the confirmation message was last sent.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub confirmation_sent_at: Option<OffsetDateTime>,
    /// When the recovery message was last sent.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub recovery_sent_at: Option<OffsetDateTime>,
    /// When the user last signed in.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub last_sign_in_at: Option<OffsetDateTime>,
    /// When the record was created.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub created_at: Option<OffsetDateTime>,
    /// When the record was last updated.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub updated_at: Option<OffsetDateTime>,
    /// Metadata the user can edit (`raw_user_meta_data`).
    #[serde(default)]
    pub user_metadata: Option<JsonValue>,
    /// Metadata only the server can edit (`raw_app_meta_data`), e.g. `provider` and `providers`.
    #[serde(default)]
    pub app_metadata: Option<JsonValue>,
    /// Linked identities (OAuth providers, email, phone).
    #[serde(default)]
    pub identities: Option<Vec<Identity>>,
    /// Enrolled MFA factors.
    #[serde(default)]
    pub factors: Option<Vec<Factor>>,
    /// Whether this is an anonymous user.
    #[serde(default)]
    pub is_anonymous: Option<bool>,
}

/// A linked auth provider identity.
#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Identity {
    /// Identity ID.
    pub id: String,
    /// ID of the user this identity belongs to.
    pub user_id: String,
    /// Provider-supplied profile data.
    #[serde(default)]
    pub identity_data: Option<JsonValue>,
    /// Provider name (e.g. `email`, `github`).
    pub provider: String,
    /// Stable ID of the identity, used to unlink it.
    #[serde(default)]
    pub identity_id: Option<String>,
    /// When the user last signed in.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub last_sign_in_at: Option<OffsetDateTime>,
    /// When the record was created.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub created_at: Option<OffsetDateTime>,
    /// When the record was last updated.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub updated_at: Option<OffsetDateTime>,
}

/// An MFA factor.
#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Factor {
    /// Factor ID.
    pub id: String,
    /// Human-readable name of the factor.
    #[serde(default)]
    pub friendly_name: Option<String>,
    /// Factor kind (`totp` or `phone`).
    pub factor_type: String,
    /// Verification status (`verified` or `unverified`).
    pub status: String,
    /// Phone number (phone factors).
    #[serde(default)]
    pub phone: Option<String>,
    /// When the factor was last challenged.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub last_challenged_at: Option<OffsetDateTime>,
    /// When the record was created.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub created_at: Option<OffsetDateTime>,
    /// When the record was last updated.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub updated_at: Option<OffsetDateTime>,
}

/// MFA factor type.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FactorType {
    /// Time-based one-time password (authenticator app).
    Totp,
    /// One-time code sent by SMS.
    Phone,
}

impl fmt::Display for FactorType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Totp => write!(f, "totp"),
            Self::Phone => write!(f, "phone"),
        }
    }
}

/// MFA factor status.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FactorStatus {
    /// Enrolled but not yet verified.
    Unverified,
    /// Enrolled and verified.
    Verified,
}

impl fmt::Display for FactorStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unverified => write!(f, "unverified"),
            Self::Verified => write!(f, "verified"),
        }
    }
}

/// Authenticator Assurance Level.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthenticatorAssuranceLevel {
    /// Single-factor authentication (password, OTP, etc.).
    Aal1,
    /// Multi-factor authentication (password + TOTP/phone).
    Aal2,
}

impl fmt::Display for AuthenticatorAssuranceLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Aal1 => write!(f, "aal1"),
            Self::Aal2 => write!(f, "aal2"),
        }
    }
}

/// Response from MFA enroll.
#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MfaEnrollResponse {
    /// ID of the new factor.
    pub id: String,
    /// Factor kind (`totp` or `phone`).
    #[serde(rename = "type")]
    pub factor_type: String,
    /// Human-readable name of the factor.
    #[serde(default)]
    pub friendly_name: Option<String>,
    /// TOTP enrollment data (TOTP factors).
    #[serde(default)]
    pub totp: Option<MfaTotpInfo>,
    /// Enrolled phone number (phone factors).
    #[serde(default)]
    pub phone: Option<String>,
}

/// TOTP-specific info from MFA enroll.
///
/// The `Debug` output redacts all three fields: the QR code and URI encode
/// the shared secret.
#[non_exhaustive]
#[derive(Clone, Serialize, Deserialize)]
pub struct MfaTotpInfo {
    /// QR code as an SVG data URI.
    pub qr_code: String,
    /// Shared secret for manual entry.
    pub secret: String,
    /// `otpauth://` URI for the authenticator app.
    pub uri: String,
}

impl fmt::Debug for MfaTotpInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MfaTotpInfo")
            .field("qr_code", &REDACTED)
            .field("secret", &REDACTED)
            .field("uri", &REDACTED)
            .finish()
    }
}

/// Response from MFA challenge.
#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MfaChallengeResponse {
    /// Challenge ID, passed to verify.
    pub id: String,
    /// Kind of factor challenged.
    #[serde(default, rename = "type")]
    pub factor_type: Option<String>,
    /// Challenge expiry as a Unix timestamp in seconds.
    #[serde(default)]
    pub expires_at: Option<i64>,
}

/// Response from MFA unenroll.
#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MfaUnenrollResponse {
    /// ID of the removed factor.
    pub id: String,
}

/// Categorized list of enrolled MFA factors.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct MfaListFactorsResponse {
    /// Verified TOTP factors.
    pub totp: Vec<Factor>,
    /// Verified phone factors.
    pub phone: Vec<Factor>,
    /// Verified WebAuthn factors (passkeys, security keys). Enrol them with
    /// `supabase-js` or another WebAuthn-capable client; this crate lists them.
    pub webauthn: Vec<Factor>,
    /// All factors, verified or not.
    pub all: Vec<Factor>,
}

/// Authenticator assurance level info.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct AuthenticatorAssuranceLevelInfo {
    /// Assurance level of the current session.
    pub current_level: Option<AuthenticatorAssuranceLevel>,
    /// Highest level the user can reach with their enrolled factors.
    pub next_level: Option<AuthenticatorAssuranceLevel>,
    /// Methods used to authenticate the current session.
    pub current_authentication_methods: Vec<AmrEntry>,
}

/// Authentication Method Reference entry from the JWT.
#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AmrEntry {
    /// Authentication method (e.g. `password`, `totp`, `oauth`).
    pub method: String,
    /// When the method was used, as a Unix timestamp in seconds.
    #[serde(default)]
    pub timestamp: Option<i64>,
}

/// Response from SSO sign-in.
#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SsoSignInResponse {
    /// Identity provider URL to redirect the user to.
    pub url: String,
}

/// Response from identity link (returns redirect URL).
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct LinkIdentityResponse {
    /// Provider URL to redirect the user to in order to link the identity.
    pub url: String,
}

/// Response from sign-up and some auth operations.
///
/// Mirrors Supabase JS `AuthResponse` — contains an optional session and/or user.
///
/// GoTrue's `/signup` answers in one of two shapes, both accepted here:
/// - with autoconfirm on, a session object (`access_token`, `refresh_token`,
///   `user`, ...) at the top level, which fills both `session` and `user`;
/// - when confirmation is required, a bare user object, which fills `user`.
///
/// The explicit `{ "session": ..., "user": ... }` shape is accepted too.
#[non_exhaustive]
#[derive(Debug, Clone, Serialize)]
pub struct AuthResponse {
    /// The session; `None` when email confirmation is still pending.
    pub session: Option<Session>,
    /// The user, when GoTrue returned one.
    pub user: Option<User>,
}

impl<'de> Deserialize<'de> for AuthResponse {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::Error;

        let value = JsonValue::deserialize(deserializer)?;
        let obj = value
            .as_object()
            .ok_or_else(|| D::Error::custom("expected a JSON object for AuthResponse"))?;

        // Top-level session (autoconfirm sign-up, anonymous sign-in).
        if obj.contains_key("access_token") {
            let session: Session = serde_json::from_value(value).map_err(D::Error::custom)?;
            let user = Some(session.user.clone());
            return Ok(AuthResponse {
                session: Some(session),
                user,
            });
        }

        // Explicit `{ session, user }` wrapper.
        if obj.contains_key("session") || obj.contains_key("user") {
            let session = match obj.get("session") {
                None | Some(JsonValue::Null) => None,
                Some(v) => Some(Session::deserialize(v).map_err(D::Error::custom)?),
            };
            let user = match obj.get("user") {
                None | Some(JsonValue::Null) => session.as_ref().map(|s| s.user.clone()),
                Some(v) => Some(User::deserialize(v).map_err(D::Error::custom)?),
            };
            return Ok(AuthResponse { session, user });
        }

        // Bare user (sign-up that needs email/phone confirmation).
        if obj.contains_key("id") {
            let user: User = serde_json::from_value(value).map_err(D::Error::custom)?;
            return Ok(AuthResponse {
                session: None,
                user: Some(user),
            });
        }

        Ok(AuthResponse {
            session: None,
            user: None,
        })
    }
}

/// Paginated list of users returned by admin endpoints.
#[non_exhaustive]
#[derive(Debug, Clone, Deserialize)]
pub struct AdminUserListResponse {
    /// Users on this page.
    pub users: Vec<User>,
    /// Audience of the listed users.
    #[serde(default)]
    pub aud: Option<String>,
    /// Next page number, if any.
    #[serde(default, rename = "nextPage")]
    pub next_page: Option<u32>,
    /// Last page number.
    #[serde(default, rename = "lastPage")]
    pub last_page: Option<u32>,
    /// Total number of users.
    #[serde(default)]
    pub total: Option<u64>,
}

/// Supported OAuth providers.
///
/// Matches the provider strings accepted by Supabase GoTrue.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OAuthProvider {
    /// Apple.
    Apple,
    /// Azure.
    Azure,
    /// Bitbucket.
    Bitbucket,
    /// Discord.
    Discord,
    /// Facebook.
    Facebook,
    /// Figma.
    Figma,
    /// Fly.
    Fly,
    /// GitHub.
    GitHub,
    /// GitLab.
    GitLab,
    /// Google.
    Google,
    /// Kakao.
    Kakao,
    /// Keycloak.
    Keycloak,
    /// LinkedIn.
    LinkedIn,
    /// LinkedIn (OpenID Connect).
    LinkedInOidc,
    /// Notion.
    Notion,
    /// Slack.
    Slack,
    /// Slack (OpenID Connect).
    SlackOidc,
    /// Spotify.
    Spotify,
    /// Twitch.
    Twitch,
    /// Twitter.
    Twitter,
    /// WorkOS.
    WorkOS,
    /// Zoom.
    Zoom,
    /// Any other provider, by its GoTrue name.
    Custom(String),
}

impl fmt::Display for OAuthProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Apple => write!(f, "apple"),
            Self::Azure => write!(f, "azure"),
            Self::Bitbucket => write!(f, "bitbucket"),
            Self::Discord => write!(f, "discord"),
            Self::Facebook => write!(f, "facebook"),
            Self::Figma => write!(f, "figma"),
            Self::Fly => write!(f, "fly"),
            Self::GitHub => write!(f, "github"),
            Self::GitLab => write!(f, "gitlab"),
            Self::Google => write!(f, "google"),
            Self::Kakao => write!(f, "kakao"),
            Self::Keycloak => write!(f, "keycloak"),
            Self::LinkedIn => write!(f, "linkedin"),
            Self::LinkedInOidc => write!(f, "linkedin_oidc"),
            Self::Notion => write!(f, "notion"),
            Self::Slack => write!(f, "slack"),
            Self::SlackOidc => write!(f, "slack_oidc"),
            Self::Spotify => write!(f, "spotify"),
            Self::Twitch => write!(f, "twitch"),
            Self::Twitter => write!(f, "twitter"),
            Self::WorkOS => write!(f, "workos"),
            Self::Zoom => write!(f, "zoom"),
            Self::Custom(s) => write!(f, "{}", s),
        }
    }
}

// ─── OAuth Server Types ──────────────────────────────────────

/// OAuth client grant type.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OAuthClientGrantType {
    /// `authorization_code` grant.
    #[serde(rename = "authorization_code")]
    AuthorizationCode,
    /// `refresh_token` grant.
    #[serde(rename = "refresh_token")]
    RefreshToken,
}

/// OAuth client response type.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OAuthClientResponseType {
    /// `code` response type.
    #[serde(rename = "code")]
    Code,
}

/// OAuth client type (public or confidential).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OAuthClientType {
    /// Public client that cannot keep a secret.
    Public,
    /// Confidential client with a client secret.
    Confidential,
}

/// How an OAuth client authenticates at the token endpoint: its
/// `token_endpoint_auth_method` (RFC 7591 values). GoTrue checks that the
/// method a request uses is the one the client was registered with, and
/// registers confidential clients as `client_secret_basic` unless told
/// otherwise.
///
/// `#[non_exhaustive]`: match with a wildcard arm.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OAuthClientAuth {
    /// `client_secret_basic`: `Authorization: Basic` with the client id and
    /// secret, each form-urlencoded first (RFC 6749 §2.3.1); neither is
    /// sent in the body. The default for confidential clients.
    #[serde(rename = "client_secret_basic")]
    Basic,
    /// `client_secret_post`: `client_id` and `client_secret` in the form
    /// body.
    #[serde(rename = "client_secret_post")]
    Post,
    /// `none`: a public client; only `client_id` is sent (in the body).
    #[serde(rename = "none")]
    None,
}

impl OAuthClientAuth {
    /// The RFC 7591 `token_endpoint_auth_method` value.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Basic => "client_secret_basic",
            Self::Post => "client_secret_post",
            Self::None => "none",
        }
    }

    /// Parse a `token_endpoint_auth_method` value; `None` for a method this
    /// crate does not know.
    pub fn from_method(method: &str) -> Option<Self> {
        match method {
            "client_secret_basic" => Some(Self::Basic),
            "client_secret_post" => Some(Self::Post),
            "none" => Some(Self::None),
            _ => None,
        }
    }
}

impl fmt::Display for OAuthClientAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// OAuth client registration type.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OAuthClientRegistrationType {
    /// Registered through dynamic client registration.
    Dynamic,
    /// Registered manually, e.g. by an admin.
    Manual,
}

/// A registered OAuth client.
///
/// The `Debug` output redacts `client_secret`.
#[non_exhaustive]
#[derive(Clone, Serialize, Deserialize)]
pub struct OAuthClient {
    /// OAuth client identifier.
    pub client_id: String,
    /// Display name of the OAuth client.
    pub client_name: String,
    /// Client secret; only returned when the client is created or its secret regenerated.
    #[serde(default)]
    pub client_secret: Option<String>,
    /// Whether the client is public or confidential.
    pub client_type: OAuthClientType,
    /// Client authentication method at the token endpoint.
    pub token_endpoint_auth_method: String,
    /// How the client was registered.
    pub registration_type: OAuthClientRegistrationType,
    /// URL of the client's home page.
    #[serde(default)]
    pub client_uri: Option<String>,
    /// URL of the client's logo.
    #[serde(default)]
    pub logo_uri: Option<String>,
    /// Allowed redirect URIs.
    pub redirect_uris: Vec<String>,
    /// OAuth grant types the client may use.
    pub grant_types: Vec<OAuthClientGrantType>,
    /// OAuth response types the client may use.
    pub response_types: Vec<OAuthClientResponseType>,
    /// Space-separated OAuth scopes.
    #[serde(default)]
    pub scope: Option<String>,
    /// Creation time (RFC 3339).
    pub created_at: String,
    /// Last update time (RFC 3339).
    pub updated_at: String,
}

impl OAuthClient {
    /// [`token_endpoint_auth_method`](Self::token_endpoint_auth_method) as an
    /// [`OAuthClientAuth`], if it is one this crate knows.
    pub fn client_auth(&self) -> Option<OAuthClientAuth> {
        OAuthClientAuth::from_method(&self.token_endpoint_auth_method)
    }
}

impl fmt::Debug for OAuthClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthClient")
            .field("client_id", &self.client_id)
            .field("client_name", &self.client_name)
            .field("client_secret", &redact_opt(&self.client_secret))
            .field("client_type", &self.client_type)
            .field(
                "token_endpoint_auth_method",
                &self.token_endpoint_auth_method,
            )
            .field("registration_type", &self.registration_type)
            .field("client_uri", &self.client_uri)
            .field("logo_uri", &self.logo_uri)
            .field("redirect_uris", &self.redirect_uris)
            .field("grant_types", &self.grant_types)
            .field("response_types", &self.response_types)
            .field("scope", &self.scope)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// Paginated list of OAuth clients.
#[non_exhaustive]
#[derive(Debug, Clone, Deserialize)]
pub struct OAuthClientListResponse {
    /// The OAuth clients.
    pub clients: Vec<OAuthClient>,
    /// Audience claim.
    #[serde(default)]
    pub aud: Option<String>,
}

/// OAuth authorization client info (subset shown during consent).
#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthAuthorizationClient {
    /// Client ID.
    pub id: String,
    /// Client display name.
    pub name: String,
    /// Client home page URL.
    #[serde(default)]
    pub uri: Option<String>,
    /// URL of the client's logo.
    #[serde(default)]
    pub logo_uri: Option<String>,
}

/// User info in authorization details.
#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthAuthorizationUser {
    /// User ID.
    pub id: String,
    /// User email address.
    #[serde(default)]
    pub email: Option<String>,
}

/// OAuth authorization details (consent screen data).
#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthAuthorizationDetails {
    /// ID of the pending authorization request.
    pub authorization_id: String,
    /// Redirect URI.
    pub redirect_uri: String,
    /// Client requesting access.
    pub client: OAuthAuthorizationClient,
    /// User being asked to consent.
    pub user: OAuthAuthorizationUser,
    /// Space-separated OAuth scopes.
    #[serde(default)]
    pub scope: Option<String>,
}

/// Redirect response from authorization consent.
#[non_exhaustive]
#[derive(Clone, Serialize, Deserialize)]
pub struct OAuthRedirect {
    /// URL to redirect the user to.
    pub redirect_url: String,
}

impl fmt::Debug for OAuthRedirect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Strip query/fragment (may carry OAuth authorization `?code=...` or state).
        let safe = self
            .redirect_url
            .split(['?', '#'])
            .next()
            .unwrap_or("[redacted]");
        f.debug_struct("OAuthRedirect")
            .field("redirect_url", &safe)
            .finish()
    }
}

/// Response from getAuthorizationDetails — either details or a redirect.
#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum OAuthAuthorizationDetailsResponse {
    /// User needs to consent — full details provided.
    Details(OAuthAuthorizationDetails),
    /// User already consented — redirect URL provided.
    Redirect(OAuthRedirect),
}

/// A granted OAuth permission.
#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthGrant {
    /// Client that was granted access.
    pub client: OAuthAuthorizationClient,
    /// Granted scopes.
    pub scopes: Vec<String>,
    /// When access was granted (RFC 3339).
    pub granted_at: String,
}

// ─── OAuth Client-Side Flow Types ────────────────────────────

/// PKCE code verifier (random string, 43-128 unreserved characters).
///
/// This is the secret half of the pair: whoever holds it can complete the
/// code exchange. `Debug` redacts it; `Display` and [`as_str`](Self::as_str)
/// expose it on purpose.
#[derive(Clone)]
pub struct PkceCodeVerifier(pub(crate) String);

impl PkceCodeVerifier {
    /// Get the verifier string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for PkceCodeVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("PkceCodeVerifier").field(&REDACTED).finish()
    }
}

impl fmt::Display for PkceCodeVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// PKCE code challenge (S256 hash of the verifier, base64url-encoded).
#[derive(Debug, Clone)]
pub struct PkceCodeChallenge(pub(crate) String);

impl PkceCodeChallenge {
    /// Get the challenge string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PkceCodeChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A PKCE verifier/challenge pair for OAuth 2.1 authorization code flow.
///
/// `Debug` redacts the verifier.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct PkcePair {
    /// Code verifier; keep secret and send at token exchange.
    pub verifier: PkceCodeVerifier,
    /// Code challenge derived from the verifier; send at authorization.
    pub challenge: PkceCodeChallenge,
}

/// OAuth token response from the `/oauth/token` endpoint.
///
/// `Debug` redacts `access_token`, `refresh_token` and `id_token`.
#[non_exhaustive]
#[derive(Clone, Serialize, Deserialize)]
pub struct OAuthTokenResponse {
    /// Access token (JWT).
    pub access_token: String,
    /// Token type, normally `bearer`.
    pub token_type: String,
    /// Seconds until the access token expires.
    #[serde(default)]
    pub expires_in: Option<i64>,
    /// Refresh token, if issued.
    #[serde(default)]
    pub refresh_token: Option<String>,
    /// Space-separated OAuth scopes.
    #[serde(default)]
    pub scope: Option<String>,
    /// OpenID Connect ID token, when the `openid` scope was granted.
    #[serde(default)]
    pub id_token: Option<String>,
}

impl fmt::Debug for OAuthTokenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthTokenResponse")
            .field("access_token", &REDACTED)
            .field("token_type", &self.token_type)
            .field("expires_in", &self.expires_in)
            .field("refresh_token", &redact_opt(&self.refresh_token))
            .field("scope", &self.scope)
            .field("id_token", &redact_opt(&self.id_token))
            .finish()
    }
}

/// OpenID Connect discovery document.
///
/// Fetched from `/.well-known/openid-configuration`.
#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenIdConfiguration {
    /// Issuer identifier.
    pub issuer: String,
    /// Authorization endpoint URL.
    pub authorization_endpoint: String,
    /// Token endpoint URL.
    pub token_endpoint: String,
    /// URL of the JSON Web Key Set.
    pub jwks_uri: String,
    /// UserInfo endpoint URL.
    #[serde(default)]
    pub userinfo_endpoint: Option<String>,
    /// Supported scopes.
    #[serde(default)]
    pub scopes_supported: Vec<String>,
    /// Supported response types.
    #[serde(default)]
    pub response_types_supported: Vec<String>,
    /// Supported response modes.
    #[serde(default)]
    pub response_modes_supported: Vec<String>,
    /// Supported grant types.
    #[serde(default)]
    pub grant_types_supported: Vec<String>,
    /// Supported subject identifier types.
    #[serde(default)]
    pub subject_types_supported: Vec<String>,
    /// Supported ID token signing algorithms.
    #[serde(default)]
    pub id_token_signing_alg_values_supported: Vec<String>,
    /// Supported token endpoint authentication methods.
    #[serde(default)]
    pub token_endpoint_auth_methods_supported: Vec<String>,
    /// Supported claims.
    #[serde(default)]
    pub claims_supported: Vec<String>,
    /// Supported PKCE code challenge methods.
    #[serde(default)]
    pub code_challenge_methods_supported: Vec<String>,
}

/// JSON Web Key Set response.
///
/// Fetched from the `jwks_uri` in the OIDC discovery document.
#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwksResponse {
    /// The signing keys.
    pub keys: Vec<Jwk>,
}

impl JwksResponse {
    /// A key set of `keys`, e.g. to pin for
    /// [`AuthClient::get_claims_with_keys`](crate::AuthClient::get_claims_with_keys).
    pub fn new(keys: Vec<Jwk>) -> Self {
        Self { keys }
    }
}

/// Individual JSON Web Key.
#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Jwk {
    /// Key type (e.g., "RSA", "EC").
    pub kty: String,
    /// Key ID.
    #[serde(default)]
    pub kid: Option<String>,
    /// Algorithm (e.g., "RS256", "ES256").
    #[serde(default)]
    pub alg: Option<String>,
    /// Public key use (e.g., "sig").
    #[serde(default, rename = "use")]
    pub use_: Option<String>,
    /// Key operations.
    #[serde(default)]
    pub key_ops: Option<Vec<String>>,
    // RSA fields
    /// RSA modulus.
    #[serde(default)]
    pub n: Option<String>,
    /// RSA exponent.
    #[serde(default)]
    pub e: Option<String>,
    // EC fields
    /// EC curve name (e.g., "P-256").
    #[serde(default)]
    pub crv: Option<String>,
    /// EC x coordinate.
    #[serde(default)]
    pub x: Option<String>,
    /// EC y coordinate.
    #[serde(default)]
    pub y: Option<String>,
    /// Whether this is an extractable key.
    #[serde(default)]
    pub ext: Option<bool>,
}

/// OTP delivery channel for phone-based OTP.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OtpChannel {
    /// Deliver the OTP by SMS.
    Sms,
    /// Deliver the OTP by WhatsApp.
    Whatsapp,
}

impl fmt::Display for OtpChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sms => write!(f, "sms"),
            Self::Whatsapp => write!(f, "whatsapp"),
        }
    }
}

/// Blockchain type for Web3 wallet authentication.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Web3Chain {
    /// Ethereum (EIP-4361 sign-in).
    Ethereum,
    /// Solana (sign-in with Solana).
    Solana,
}

impl fmt::Display for Web3Chain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ethereum => write!(f, "ethereum"),
            Self::Solana => write!(f, "solana"),
        }
    }
}

/// Parameters for signing in with a Web3 wallet.
#[non_exhaustive]
#[derive(Clone, Serialize)]
pub struct Web3SignInParams {
    /// Blockchain the wallet belongs to.
    pub chain: Web3Chain,
    /// Wallet address.
    pub address: String,
    /// The message the wallet signed.
    pub message: String,
    /// Signature of `message`.
    pub signature: String,
    /// Nonce included in the signed message.
    pub nonce: String,
}

impl fmt::Debug for Web3SignInParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Web3SignInParams")
            .field("chain", &self.chain)
            .field("address", &self.address)
            .field("message", &self.message)
            .field("signature", &"[redacted]")
            .field("nonce", &"[redacted]")
            .finish()
    }
}

impl Web3SignInParams {
    /// Create sign-in params from a wallet signature.
    pub fn new(
        chain: Web3Chain,
        address: impl Into<String>,
        message: impl Into<String>,
        signature: impl Into<String>,
        nonce: impl Into<String>,
    ) -> Self {
        Self {
            chain,
            address: address.into(),
            message: message.into(),
            signature: signature.into(),
            nonce: nonce.into(),
        }
    }
}

/// How the browser-redirect flows (OAuth, magic link, sign-up confirmation,
/// password recovery, identity linking) hand the session back.
///
/// Mirrors the `flowType` option of `supabase-js`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FlowType {
    /// GoTrue puts the tokens in the redirect URL fragment. The default.
    #[default]
    Implicit,
    /// Proof Key for Code Exchange: the client sends a `code_challenge` with
    /// the request, keeps the verifier in its [`SessionStore`](crate::SessionStore)
    /// under `<storage_key>-code-verifier`, and GoTrue redirects back with a
    /// `code` that [`exchange_code_for_session`](crate::AuthClient::exchange_code_for_session)
    /// turns into a session.
    Pkce,
}

impl fmt::Display for FlowType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Implicit => write!(f, "implicit"),
            Self::Pkce => write!(f, "pkce"),
        }
    }
}

/// Response from `admin.generate_link()`.
///
/// GoTrue answers with the user object plus the link fields at the top
/// level; like `supabase-js` this splits them into `properties` and `user`.
/// `Debug` redacts the link, the OTP and the hashed token.
#[non_exhaustive]
#[derive(Clone, Serialize)]
pub struct GenerateLinkResponse {
    /// The generated link and its tokens.
    pub properties: GenerateLinkProperties,
    /// The user the link was generated for.
    pub user: User,
}

/// The link-specific part of a [`GenerateLinkResponse`].
#[non_exhaustive]
#[derive(Clone, Serialize, Deserialize)]
pub struct GenerateLinkProperties {
    /// The full link to send to the user (carries the token).
    #[serde(default)]
    pub action_link: String,
    /// The OTP the user can type instead of following the link.
    #[serde(default)]
    pub email_otp: String,
    /// Hashed token, for `verify_otp` with `token_hash`.
    #[serde(default)]
    pub hashed_token: String,
    /// Where the link redirects after verification.
    #[serde(default)]
    pub redirect_to: String,
    /// The `type` the link verifies as (`signup`, `magiclink`, `recovery`, ...).
    #[serde(default)]
    pub verification_type: String,
}

impl fmt::Debug for GenerateLinkProperties {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GenerateLinkProperties")
            .field("action_link", &REDACTED)
            .field("email_otp", &REDACTED)
            .field("hashed_token", &REDACTED)
            .field("redirect_to", &self.redirect_to)
            .field("verification_type", &self.verification_type)
            .finish()
    }
}

impl fmt::Debug for GenerateLinkResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GenerateLinkResponse")
            .field("properties", &self.properties)
            .field("user", &self.user)
            .finish()
    }
}

impl<'de> Deserialize<'de> for GenerateLinkResponse {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::Error;

        const LINK_FIELDS: [&str; 5] = [
            "action_link",
            "email_otp",
            "hashed_token",
            "redirect_to",
            "verification_type",
        ];

        let mut value = JsonValue::deserialize(deserializer)?;
        // Nested `{ properties, user }` (e.g. a stored response) is accepted too.
        if value.get("properties").is_some_and(JsonValue::is_object) && value.get("user").is_some()
        {
            let properties = GenerateLinkProperties::deserialize(&value["properties"])
                .map_err(D::Error::custom)?;
            let user = User::deserialize(&value["user"]).map_err(D::Error::custom)?;
            return Ok(Self { properties, user });
        }
        let properties = GenerateLinkProperties::deserialize(&value).map_err(D::Error::custom)?;
        if let Some(obj) = value.as_object_mut() {
            for field in LINK_FIELDS {
                obj.remove(field);
            }
        }
        let user = User::deserialize(value).map_err(D::Error::custom)?;
        Ok(Self { properties, user })
    }
}

/// Scope for sign-out operations.
///
/// Matches `SignOutScope` from Supabase JS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignOutScope {
    /// Sign out from the current session only.
    Local,
    /// Sign out from all other sessions (keep current).
    Others,
    /// Sign out from all sessions including current.
    Global,
}

impl fmt::Display for SignOutScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Local => write!(f, "local"),
            Self::Others => write!(f, "others"),
            Self::Global => write!(f, "global"),
        }
    }
}

/// OTP verification type.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OtpType {
    /// Email OTP.
    Email,
    /// SMS OTP.
    Sms,
    /// Phone number change confirmation.
    #[serde(rename = "phone_change")]
    PhoneChange,
    /// Email address change confirmation.
    #[serde(rename = "email_change")]
    EmailChange,
    /// Sign-up confirmation.
    Signup,
    /// Password recovery.
    Recovery,
    /// Invitation acceptance.
    Invite,
    /// Magic link sign-in.
    #[serde(rename = "magiclink")]
    MagicLink,
}

impl fmt::Display for OtpType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Email => write!(f, "email"),
            Self::Sms => write!(f, "sms"),
            Self::PhoneChange => write!(f, "phone_change"),
            Self::EmailChange => write!(f, "email_change"),
            Self::Signup => write!(f, "signup"),
            Self::Recovery => write!(f, "recovery"),
            Self::Invite => write!(f, "invite"),
            Self::MagicLink => write!(f, "magiclink"),
        }
    }
}

// ─── Auth State Management Types ─────────────────────────────

/// Auth state change event types.
///
/// Emitted when the stored session state changes (sign-in, sign-out, refresh, etc.).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthChangeEvent {
    /// The first event every subscription receives: the session the client
    /// holds at that point (loaded from storage by `initialize()`), or `None`.
    InitialSession,
    /// User signed in (password, OTP, OAuth, anonymous, ID token, etc.).
    SignedIn,
    /// User signed out.
    SignedOut,
    /// Access token was refreshed.
    TokenRefreshed,
    /// User attributes were updated.
    UserUpdated,
    /// The user arrived through a password-recovery link: `verify_otp` with
    /// `OtpType::Recovery`, or a PKCE code exchange started by
    /// `reset_password_for_email`. Prompt for a new password.
    PasswordRecovery,
    /// An MFA challenge was verified; the session is now AAL2.
    MfaChallengeVerified,
}

impl fmt::Display for AuthChangeEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InitialSession => write!(f, "INITIAL_SESSION"),
            Self::SignedIn => write!(f, "SIGNED_IN"),
            Self::SignedOut => write!(f, "SIGNED_OUT"),
            Self::TokenRefreshed => write!(f, "TOKEN_REFRESHED"),
            Self::UserUpdated => write!(f, "USER_UPDATED"),
            Self::PasswordRecovery => write!(f, "PASSWORD_RECOVERY"),
            Self::MfaChallengeVerified => write!(f, "MFA_CHALLENGE_VERIFIED"),
        }
    }
}

/// Why an [`AuthChangeEvent::SignedOut`] event occurred (`auth.session.sign_out_reason`).
///
/// Lets listeners distinguish voluntary sign-outs from involuntary session
/// expiration, storage corruption, or cross-tab sign-outs.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignOutReason {
    /// The caller explicitly invoked `sign_out()` or `clear_session()`.
    UserInitiated,
    /// The session expired or the refresh token was rejected/revoked by GoTrue.
    SessionExpired,
    /// The persisted session could not be recovered from storage.
    UnrecoverableStorage,
    /// Another tab or process cleared the shared session store.
    RemoteSync,
}

impl fmt::Display for SignOutReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UserInitiated => write!(f, "user_initiated"),
            Self::SessionExpired => write!(f, "session_expired"),
            Self::UnrecoverableStorage => write!(f, "unrecoverable_storage"),
            Self::RemoteSync => write!(f, "remote_sync"),
        }
    }
}

/// An auth state change notification, containing the event type, optional
/// session, and (for [`AuthChangeEvent::SignedOut`]) the [`SignOutReason`].
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct AuthStateChange {
    /// The event that occurred.
    pub event: AuthChangeEvent,
    /// The session after the event; `None` when signed out.
    pub session: Option<Session>,
    /// Why the session ended when `event == AuthChangeEvent::SignedOut`;
    /// `None` for all other events.
    pub sign_out_reason: Option<SignOutReason>,
}

/// Result of starting an OAuth PKCE flow with a dedicated concurrent `flow_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthFlowUrl {
    /// The full `/auth/v1/authorize` URL to open in a browser.
    pub url: String,
    /// Unique identifier for this PKCE verifier slot (`None` in implicit flow).
    /// Pass this to [`AuthClient::exchange_code_for_session_with_flow`](crate::AuthClient::exchange_code_for_session_with_flow)
    /// to safely complete concurrent sign-in flows out of order.
    pub flow_id: Option<String>,
}

/// Subscription handle for auth state change events.
///
/// Created by [`AuthClient::on_auth_state_change()`](crate::AuthClient::on_auth_state_change). Use [`next()`](AuthSubscription::next)
/// to await the next event.
///
/// Like `supabase-js`, the first event delivered is
/// [`AuthChangeEvent::InitialSession`] with the session the client holds
/// when `next()` is first awaited (after loading it from the
/// [`SessionStore`](crate::SessionStore) and refreshing it if it is about
/// to expire). Events broadcast after the subscription was created follow.
pub struct AuthSubscription {
    pub(crate) rx: broadcast::Receiver<AuthStateChange>,
    /// Set until the `InitialSession` event has been delivered.
    pub(crate) initial: Option<Weak<AuthClientInner>>,
}

impl AuthSubscription {
    /// Await the next auth state change event.
    ///
    /// Returns `None` if the sender has been dropped (client deallocated).
    /// Skips over lagged messages automatically.
    pub async fn next(&mut self) -> Option<AuthStateChange> {
        if let Some(weak) = self.initial.take() {
            let client = crate::AuthClient {
                inner: weak.upgrade()?,
            };
            // `get_session()`, falling back to the stored session if the
            // refresh fails (network, ...).
            let session = client.initial_session().await;
            return Some(AuthStateChange {
                event: AuthChangeEvent::InitialSession,
                session,
                sign_out_reason: None,
            });
        }
        loop {
            match self.rx.recv().await {
                Ok(change) => return Some(change),
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    }
}

impl fmt::Debug for AuthSubscription {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthSubscription").finish()
    }
}

/// Refresh a session this close to its expiry (`supabase-js`
/// `EXPIRY_MARGIN_MS`: three 30 s ticks). Used by `get_session()` and as
/// [`AutoRefreshConfig::refresh_margin`]'s default.
pub const DEFAULT_REFRESH_MARGIN: Duration = Duration::from_secs(90);

/// Configuration for automatic token refresh.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct AutoRefreshConfig {
    /// How often to check if the session needs refreshing (default: 30s).
    pub check_interval: Duration,
    /// How far before expiry to trigger a refresh (default: 90s, see
    /// [`DEFAULT_REFRESH_MARGIN`]).
    pub refresh_margin: Duration,
    /// Consecutive transient refresh failures (network errors, 5xx) after
    /// which the loop backs off and retries only every `max_retries`-th
    /// check instead of every check (default: 3).
    ///
    /// Transient failures never sign the user out: the session is kept and
    /// refreshing continues until it succeeds. Only a refresh token the
    /// server rejects as invalid clears the session.
    pub max_retries: u32,
}

impl Default for AutoRefreshConfig {
    fn default() -> Self {
        Self {
            check_interval: Duration::from_secs(30),
            refresh_margin: DEFAULT_REFRESH_MARGIN,
            max_retries: 3,
        }
    }
}

impl AutoRefreshConfig {
    /// The defaults: check every 30 s, refresh 90 s before expiry, back off
    /// after 3 transient failures.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set how often the session is checked.
    pub fn check_interval(mut self, interval: Duration) -> Self {
        self.check_interval = interval;
        self
    }

    /// Set how far before expiry the session is refreshed.
    pub fn refresh_margin(mut self, margin: Duration) -> Self {
        self.refresh_margin = margin;
        self
    }

    /// Set after how many consecutive transient failures the loop backs off.
    pub fn max_retries(mut self, max_retries: u32) -> Self {
        self.max_retries = max_retries;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn factor_type_display() {
        assert_eq!(FactorType::Totp.to_string(), "totp");
        assert_eq!(FactorType::Phone.to_string(), "phone");
    }

    #[test]
    fn factor_type_serde_roundtrip() {
        let json = serde_json::to_string(&FactorType::Totp).unwrap();
        assert_eq!(json, "\"totp\"");
        let parsed: FactorType = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, FactorType::Totp);
    }

    #[test]
    fn factor_status_display() {
        assert_eq!(FactorStatus::Unverified.to_string(), "unverified");
        assert_eq!(FactorStatus::Verified.to_string(), "verified");
    }

    #[test]
    fn authenticator_assurance_level_display() {
        assert_eq!(AuthenticatorAssuranceLevel::Aal1.to_string(), "aal1");
        assert_eq!(AuthenticatorAssuranceLevel::Aal2.to_string(), "aal2");
    }

    #[test]
    fn mfa_list_factors_categorization() {
        let factors = [
            Factor {
                id: "f1".into(),
                friendly_name: Some("My TOTP".into()),
                factor_type: "totp".into(),
                status: "verified".into(),
                phone: None,
                last_challenged_at: None,
                created_at: None,
                updated_at: None,
            },
            Factor {
                id: "f2".into(),
                friendly_name: Some("My Phone".into()),
                factor_type: "phone".into(),
                status: "unverified".into(),
                phone: Some("+1234567890".into()),
                last_challenged_at: None,
                created_at: None,
                updated_at: None,
            },
        ];

        let totp: Vec<_> = factors.iter().filter(|f| f.factor_type == "totp").collect();
        let phone: Vec<_> = factors
            .iter()
            .filter(|f| f.factor_type == "phone")
            .collect();

        assert_eq!(totp.len(), 1);
        assert_eq!(totp[0].id, "f1");
        assert_eq!(phone.len(), 1);
        assert_eq!(phone[0].id, "f2");
    }

    #[test]
    fn mfa_enroll_response_deserialize() {
        let json = r#"{
            "id": "factor-uuid",
            "type": "totp",
            "friendly_name": "My Authenticator",
            "totp": {
                "qr_code": "data:image/svg+xml;...",
                "secret": "BASE32SECRET",
                "uri": "otpauth://totp/..."
            }
        }"#;
        let resp: MfaEnrollResponse = serde_json::from_str(json).unwrap();
        assert_eq!(resp.id, "factor-uuid");
        assert_eq!(resp.factor_type, "totp");
        assert!(resp.totp.is_some());
        let totp = resp.totp.unwrap();
        assert_eq!(totp.secret, "BASE32SECRET");
    }

    #[test]
    fn mfa_challenge_response_deserialize() {
        let json = r#"{"id": "challenge-uuid", "type": "totp", "expires_at": 1700000000}"#;
        let resp: MfaChallengeResponse = serde_json::from_str(json).unwrap();
        assert_eq!(resp.id, "challenge-uuid");
        assert_eq!(resp.factor_type.as_deref(), Some("totp"));
        assert_eq!(resp.expires_at, Some(1700000000));
    }

    #[test]
    fn sso_sign_in_response_deserialize() {
        let json = r#"{"url": "https://sso.example.com/login"}"#;
        let resp: SsoSignInResponse = serde_json::from_str(json).unwrap();
        assert_eq!(resp.url, "https://sso.example.com/login");
    }

    #[test]
    fn factor_with_new_fields_deserialize() {
        let json = r#"{
            "id": "f1",
            "factor_type": "phone",
            "status": "verified",
            "phone": "+1234567890",
            "last_challenged_at": "2024-01-01T00:00:00Z"
        }"#;
        let factor: Factor = serde_json::from_str(json).unwrap();
        assert_eq!(factor.phone.as_deref(), Some("+1234567890"));
        assert!(factor.last_challenged_at.is_some());
    }

    #[test]
    fn amr_entry_deserialize() {
        let json = r#"{"method": "totp", "timestamp": 1700000000}"#;
        let entry: AmrEntry = serde_json::from_str(json).unwrap();
        assert_eq!(entry.method, "totp");
        assert_eq!(entry.timestamp, Some(1700000000));
    }

    // ─── OAuth Server Type Tests ──────────────────────────────

    #[test]
    fn oauth_client_type_serde() {
        let json = serde_json::to_string(&OAuthClientType::Confidential).unwrap();
        assert_eq!(json, "\"confidential\"");
        let parsed: OAuthClientType = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, OAuthClientType::Confidential);

        let json = serde_json::to_string(&OAuthClientType::Public).unwrap();
        assert_eq!(json, "\"public\"");
        let parsed: OAuthClientType = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, OAuthClientType::Public);
    }

    #[test]
    fn oauth_client_grant_type_serde() {
        let json = serde_json::to_string(&OAuthClientGrantType::AuthorizationCode).unwrap();
        assert_eq!(json, "\"authorization_code\"");
        let parsed: OAuthClientGrantType = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, OAuthClientGrantType::AuthorizationCode);

        let json = serde_json::to_string(&OAuthClientGrantType::RefreshToken).unwrap();
        assert_eq!(json, "\"refresh_token\"");
        let parsed: OAuthClientGrantType = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, OAuthClientGrantType::RefreshToken);
    }

    #[test]
    fn oauth_client_deserialize() {
        let json = r#"{
            "client_id": "abc-123",
            "client_name": "My App",
            "client_secret": "secret-456",
            "client_type": "confidential",
            "token_endpoint_auth_method": "client_secret_post",
            "registration_type": "manual",
            "client_uri": "https://myapp.com",
            "logo_uri": "https://myapp.com/logo.png",
            "redirect_uris": ["https://myapp.com/callback"],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "scope": "openid profile",
            "created_at": "2024-01-01T00:00:00Z",
            "updated_at": "2024-01-01T00:00:00Z"
        }"#;
        let client: OAuthClient = serde_json::from_str(json).unwrap();
        assert_eq!(client.client_id, "abc-123");
        assert_eq!(client.client_name, "My App");
        assert_eq!(client.client_secret.as_deref(), Some("secret-456"));
        assert_eq!(client.client_type, OAuthClientType::Confidential);
        assert_eq!(
            client.registration_type,
            OAuthClientRegistrationType::Manual
        );
        assert_eq!(client.redirect_uris.len(), 1);
        assert_eq!(client.grant_types.len(), 2);
        assert_eq!(client.response_types.len(), 1);
        assert_eq!(client.scope.as_deref(), Some("openid profile"));
    }

    #[test]
    fn oauth_client_list_response_deserialize() {
        let json = r#"{
            "clients": [{
                "client_id": "abc",
                "client_name": "App",
                "client_type": "public",
                "token_endpoint_auth_method": "none",
                "registration_type": "dynamic",
                "redirect_uris": [],
                "grant_types": ["authorization_code"],
                "response_types": ["code"],
                "created_at": "2024-01-01T00:00:00Z",
                "updated_at": "2024-01-01T00:00:00Z"
            }],
            "aud": "authenticated"
        }"#;
        let resp: OAuthClientListResponse = serde_json::from_str(json).unwrap();
        assert_eq!(resp.clients.len(), 1);
        assert_eq!(resp.clients[0].client_id, "abc");
        assert_eq!(resp.aud.as_deref(), Some("authenticated"));
    }

    #[test]
    fn oauth_authorization_details_deserialize() {
        let json = r#"{
            "authorization_id": "auth-123",
            "redirect_uri": "https://myapp.com/callback",
            "client": {
                "id": "client-456",
                "name": "My App",
                "uri": "https://myapp.com",
                "logo_uri": "https://myapp.com/logo.png"
            },
            "user": {
                "id": "user-789",
                "email": "user@example.com"
            },
            "scope": "openid"
        }"#;
        let details: OAuthAuthorizationDetails = serde_json::from_str(json).unwrap();
        assert_eq!(details.authorization_id, "auth-123");
        assert_eq!(details.client.id, "client-456");
        assert_eq!(details.user.id, "user-789");
        assert_eq!(details.scope.as_deref(), Some("openid"));
    }

    #[test]
    fn oauth_authorization_details_response_details_variant() {
        let json = r#"{
            "authorization_id": "auth-123",
            "redirect_uri": "https://myapp.com/callback",
            "client": { "id": "c1", "name": "App" },
            "user": { "id": "u1" }
        }"#;
        let resp: OAuthAuthorizationDetailsResponse = serde_json::from_str(json).unwrap();
        match resp {
            OAuthAuthorizationDetailsResponse::Details(d) => {
                assert_eq!(d.authorization_id, "auth-123");
            }
            _ => panic!("Expected Details variant"),
        }
    }

    #[test]
    fn oauth_authorization_details_response_redirect_variant() {
        let json = r#"{"redirect_url": "https://myapp.com/callback?code=abc"}"#;
        let resp: OAuthAuthorizationDetailsResponse = serde_json::from_str(json).unwrap();
        match resp {
            OAuthAuthorizationDetailsResponse::Redirect(r) => {
                assert_eq!(r.redirect_url, "https://myapp.com/callback?code=abc");
            }
            _ => panic!("Expected Redirect variant"),
        }
    }

    #[test]
    fn oauth_grant_deserialize() {
        let json = r#"{
            "client": { "id": "c1", "name": "My App" },
            "scopes": ["openid", "profile"],
            "granted_at": "2024-01-01T00:00:00Z"
        }"#;
        let grant: OAuthGrant = serde_json::from_str(json).unwrap();
        assert_eq!(grant.client.id, "c1");
        assert_eq!(grant.scopes.len(), 2);
        assert_eq!(grant.scopes[0], "openid");
    }

    #[test]
    fn oauth_redirect_deserialize() {
        let json = r#"{"redirect_url": "https://example.com/auth?code=xyz"}"#;
        let redirect: OAuthRedirect = serde_json::from_str(json).unwrap();
        assert_eq!(redirect.redirect_url, "https://example.com/auth?code=xyz");
    }

    // ─── OAuth Client-Side Flow Type Tests ───────────────────

    #[test]
    fn pkce_code_verifier_display_and_as_str() {
        let verifier = PkceCodeVerifier("test-verifier-string".to_string());
        assert_eq!(verifier.as_str(), "test-verifier-string");
        assert_eq!(verifier.to_string(), "test-verifier-string");
    }

    #[test]
    fn pkce_code_challenge_display_and_as_str() {
        let challenge = PkceCodeChallenge("test-challenge-string".to_string());
        assert_eq!(challenge.as_str(), "test-challenge-string");
        assert_eq!(challenge.to_string(), "test-challenge-string");
    }

    #[test]
    fn oauth_token_response_deserialize() {
        let json = r#"{
            "access_token": "eyJ...",
            "token_type": "bearer",
            "expires_in": 3600,
            "refresh_token": "refresh-abc",
            "scope": "openid profile",
            "id_token": "id-token-xyz"
        }"#;
        let resp: OAuthTokenResponse = serde_json::from_str(json).unwrap();
        assert_eq!(resp.access_token, "eyJ...");
        assert_eq!(resp.token_type, "bearer");
        assert_eq!(resp.expires_in, Some(3600));
        assert_eq!(resp.refresh_token.as_deref(), Some("refresh-abc"));
        assert_eq!(resp.scope.as_deref(), Some("openid profile"));
        assert_eq!(resp.id_token.as_deref(), Some("id-token-xyz"));
    }

    #[test]
    fn oauth_token_response_minimal_deserialize() {
        let json = r#"{
            "access_token": "tok",
            "token_type": "bearer"
        }"#;
        let resp: OAuthTokenResponse = serde_json::from_str(json).unwrap();
        assert_eq!(resp.access_token, "tok");
        assert!(resp.expires_in.is_none());
        assert!(resp.refresh_token.is_none());
        assert!(resp.scope.is_none());
        assert!(resp.id_token.is_none());
    }

    #[test]
    fn openid_configuration_deserialize() {
        let json = r#"{
            "issuer": "http://localhost:64321/auth/v1",
            "authorization_endpoint": "http://localhost:64321/auth/v1/authorize",
            "token_endpoint": "http://localhost:64321/auth/v1/oauth/token",
            "jwks_uri": "http://localhost:64321/auth/v1/.well-known/jwks.json",
            "userinfo_endpoint": "http://localhost:64321/auth/v1/oauth/userinfo",
            "scopes_supported": ["openid"],
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["ES256"],
            "code_challenge_methods_supported": ["S256", "plain"]
        }"#;
        let config: OpenIdConfiguration = serde_json::from_str(json).unwrap();
        assert_eq!(config.issuer, "http://localhost:64321/auth/v1");
        assert!(config.jwks_uri.contains("jwks.json"));
        assert!(config.scopes_supported.contains(&"openid".to_string()));
        assert!(config
            .code_challenge_methods_supported
            .contains(&"S256".to_string()));
    }

    #[test]
    fn jwks_response_deserialize() {
        let json = r#"{
            "keys": [{
                "kty": "EC",
                "kid": "key-1",
                "alg": "ES256",
                "use": "sig",
                "crv": "P-256",
                "x": "abc123",
                "y": "def456"
            }]
        }"#;
        let jwks: JwksResponse = serde_json::from_str(json).unwrap();
        assert_eq!(jwks.keys.len(), 1);
        let key = &jwks.keys[0];
        assert_eq!(key.kty, "EC");
        assert_eq!(key.kid.as_deref(), Some("key-1"));
        assert_eq!(key.alg.as_deref(), Some("ES256"));
        assert_eq!(key.use_.as_deref(), Some("sig"));
        assert_eq!(key.crv.as_deref(), Some("P-256"));
        assert_eq!(key.x.as_deref(), Some("abc123"));
        assert_eq!(key.y.as_deref(), Some("def456"));
        // RSA fields should be None
        assert!(key.n.is_none());
        assert!(key.e.is_none());
    }

    #[test]
    fn jwk_rsa_deserialize() {
        let json = r#"{
            "kty": "RSA",
            "kid": "rsa-key",
            "alg": "RS256",
            "use": "sig",
            "n": "modulus-base64",
            "e": "AQAB"
        }"#;
        let key: Jwk = serde_json::from_str(json).unwrap();
        assert_eq!(key.kty, "RSA");
        assert_eq!(key.n.as_deref(), Some("modulus-base64"));
        assert_eq!(key.e.as_deref(), Some("AQAB"));
        // EC fields should be None
        assert!(key.crv.is_none());
        assert!(key.x.is_none());
        assert!(key.y.is_none());
    }

    // ─── Auth State Management Type Tests ────────────────────

    #[test]
    fn auth_change_event_display() {
        assert_eq!(
            AuthChangeEvent::InitialSession.to_string(),
            "INITIAL_SESSION"
        );
        assert_eq!(AuthChangeEvent::SignedIn.to_string(), "SIGNED_IN");
        assert_eq!(AuthChangeEvent::SignedOut.to_string(), "SIGNED_OUT");
        assert_eq!(
            AuthChangeEvent::TokenRefreshed.to_string(),
            "TOKEN_REFRESHED"
        );
        assert_eq!(AuthChangeEvent::UserUpdated.to_string(), "USER_UPDATED");
        assert_eq!(
            AuthChangeEvent::PasswordRecovery.to_string(),
            "PASSWORD_RECOVERY"
        );
        assert_eq!(
            AuthChangeEvent::MfaChallengeVerified.to_string(),
            "MFA_CHALLENGE_VERIFIED"
        );
    }

    #[test]
    fn flow_type_default_and_display() {
        assert_eq!(FlowType::default(), FlowType::Implicit);
        assert_eq!(FlowType::Implicit.to_string(), "implicit");
        assert_eq!(FlowType::Pkce.to_string(), "pkce");
    }

    #[test]
    fn generate_link_response_splits_properties_and_user() {
        let json = serde_json::json!({
            "id": "u1", "aud": "authenticated", "email": "a@b.c",
            "action_link": "https://x.supabase.co/auth/v1/verify?token=HASHED-TOKEN&type=magiclink",
            "email_otp": "123456",
            "hashed_token": "HASHED-TOKEN",
            "redirect_to": "https://app/welcome",
            "verification_type": "magiclink"
        });
        let r: GenerateLinkResponse = serde_json::from_value(json).unwrap();
        assert_eq!(r.user.id, "u1");
        assert_eq!(r.user.email.as_deref(), Some("a@b.c"));
        assert_eq!(r.properties.email_otp, "123456");
        assert_eq!(r.properties.hashed_token, "HASHED-TOKEN");
        assert_eq!(r.properties.verification_type, "magiclink");
        assert!(r.properties.action_link.contains("type=magiclink"));
        let dbg = format!("{:?}", r);
        assert!(!dbg.contains("HASHED-TOKEN"), "{}", dbg);
        assert!(!dbg.contains("123456"), "{}", dbg);
        assert!(dbg.contains("magiclink"), "{}", dbg);
        // Round-trips through its own serialized shape.
        let back: GenerateLinkResponse =
            serde_json::from_value(serde_json::to_value(&r).unwrap()).unwrap();
        assert_eq!(back.properties.hashed_token, "HASHED-TOKEN");
        assert_eq!(back.user.id, "u1");
    }

    #[test]
    fn debug_redacts_secrets_in_response_types() {
        let totp = MfaTotpInfo {
            qr_code: "data:image/svg+xml;QR-SECRET".into(),
            secret: "BASE32SECRET".into(),
            uri: "otpauth://totp/x?secret=BASE32SECRET".into(),
        };
        let dbg = format!("{:?}", totp);
        assert!(
            !dbg.contains("BASE32SECRET") && !dbg.contains("QR-SECRET"),
            "{}",
            dbg
        );
        let enroll = MfaEnrollResponse {
            id: "f1".into(),
            factor_type: "totp".into(),
            friendly_name: None,
            totp: Some(totp),
            phone: None,
        };
        let dbg = format!("{:?}", enroll);
        assert!(!dbg.contains("BASE32SECRET"), "{}", dbg);

        let client: OAuthClient = serde_json::from_value(serde_json::json!({
            "client_id": "abc", "client_name": "App", "client_secret": "CLIENT-SECRET",
            "client_type": "confidential", "token_endpoint_auth_method": "client_secret_post",
            "registration_type": "manual", "redirect_uris": [], "grant_types": [],
            "response_types": [], "created_at": "t", "updated_at": "t"
        }))
        .unwrap();
        let dbg = format!("{:?}", client);
        assert!(!dbg.contains("CLIENT-SECRET"), "{}", dbg);
        assert!(dbg.contains("abc"), "{}", dbg);

        let verifier = PkceCodeVerifier("VERIFIER-SECRET".into());
        assert!(!format!("{:?}", verifier).contains("VERIFIER-SECRET"));
        let pair = PkcePair {
            verifier,
            challenge: PkceCodeChallenge("CHALLENGE".into()),
        };
        let dbg = format!("{:?}", pair);
        assert!(!dbg.contains("VERIFIER-SECRET"), "{}", dbg);
        assert!(dbg.contains("CHALLENGE"), "{}", dbg);

        let token: OAuthTokenResponse = serde_json::from_value(serde_json::json!({
            "access_token": "ACCESS-SECRET", "token_type": "bearer",
            "refresh_token": "REFRESH-SECRET", "id_token": "ID-SECRET", "scope": "openid"
        }))
        .unwrap();
        let dbg = format!("{:?}", token);
        for secret in ["ACCESS-SECRET", "REFRESH-SECRET", "ID-SECRET"] {
            assert!(!dbg.contains(secret), "{}", dbg);
        }
        assert!(dbg.contains("openid"), "{}", dbg);
    }

    #[test]
    fn auth_change_event_equality() {
        assert_eq!(AuthChangeEvent::SignedIn, AuthChangeEvent::SignedIn);
        assert_ne!(AuthChangeEvent::SignedIn, AuthChangeEvent::SignedOut);
    }

    #[test]
    fn auto_refresh_config_default() {
        let config = AutoRefreshConfig::default();
        assert_eq!(config.check_interval, Duration::from_secs(30));
        assert_eq!(config.refresh_margin, Duration::from_secs(90));
        assert_eq!(config.refresh_margin, DEFAULT_REFRESH_MARGIN);
        assert_eq!(config.max_retries, 3);
    }

    #[test]
    fn auto_refresh_config_custom() {
        let config = AutoRefreshConfig {
            check_interval: Duration::from_secs(10),
            refresh_margin: Duration::from_secs(120),
            max_retries: 5,
        };
        assert_eq!(config.check_interval, Duration::from_secs(10));
        assert_eq!(config.refresh_margin, Duration::from_secs(120));
        assert_eq!(config.max_retries, 5);
    }

    #[test]
    fn session_debug_redacts_tokens() {
        let session: Session = serde_json::from_value(serde_json::json!({
            "access_token": "secret-access-token",
            "refresh_token": "secret-refresh-token",
            "expires_in": 3600,
            "token_type": "bearer",
            "user": { "id": "user-1" }
        }))
        .unwrap();
        let debug = format!("{:?}", session);
        assert!(debug.contains("access_token"), "{}", debug);
        assert!(debug.contains("refresh_token"), "{}", debug);
        assert!(debug.contains("[redacted]"), "{}", debug);
        assert!(!debug.contains("secret-access-token"), "{}", debug);
        assert!(!debug.contains("secret-refresh-token"), "{}", debug);
        assert!(debug.contains("user-1"), "{}", debug);
    }

    // ─── AuthResponse shapes (regression: sign-up dropped the session) ───

    #[test]
    fn auth_response_top_level_session() {
        let json = serde_json::json!({
            "access_token": "AT", "refresh_token": "RT", "expires_in": 3600,
            "expires_at": 9999999999i64, "token_type": "bearer",
            "user": {"id": "u1", "email": "a@b.c"}
        });
        let r: AuthResponse = serde_json::from_value(json).unwrap();
        let session = r.session.expect("session");
        assert_eq!(session.access_token, "AT");
        assert_eq!(r.user.expect("user").id, "u1");
    }

    #[test]
    fn auth_response_bare_user() {
        let json = serde_json::json!({"id": "u1", "aud": "authenticated", "email": "a@b.c"});
        let r: AuthResponse = serde_json::from_value(json).unwrap();
        assert!(r.session.is_none());
        assert_eq!(r.user.expect("user").email.as_deref(), Some("a@b.c"));
    }

    #[test]
    fn auth_response_wrapped() {
        let json = serde_json::json!({
            "session": {
                "access_token": "AT", "refresh_token": "RT", "expires_in": 3600,
                "token_type": "bearer", "user": {"id": "u1"}
            },
            "user": null
        });
        let r: AuthResponse = serde_json::from_value(json).unwrap();
        assert_eq!(r.session.unwrap().access_token, "AT");
        assert_eq!(r.user.unwrap().id, "u1");
        let r: AuthResponse =
            serde_json::from_value(serde_json::json!({"user": {"id": "u2"}})).unwrap();
        assert!(r.session.is_none());
        assert_eq!(r.user.unwrap().id, "u2");
    }

    #[test]
    fn auth_response_roundtrip() {
        let json = serde_json::json!({"id": "u1"});
        let r: AuthResponse = serde_json::from_value(json).unwrap();
        let back: AuthResponse = serde_json::from_value(serde_json::to_value(&r).unwrap()).unwrap();
        assert_eq!(back.user.unwrap().id, "u1");
    }

    // GoTrue sends RFC 3339 timestamps with and without a fractional part,
    // and `null` or nothing for unset ones. All must deserialize.
    #[test]
    fn user_timestamps_parse_gotrue_formats() {
        use time::macros::datetime;
        let user: User = serde_json::from_value(serde_json::json!({
            "id": "u1",
            "email_confirmed_at": "2024-01-15T10:30:00.123456Z",
            "created_at": "2024-01-15T10:30:00Z",
            "updated_at": "2024-01-15T12:30:00+02:00",
            "last_sign_in_at": null,
            "identities": [{
                "id": "i1",
                "user_id": "u1",
                "provider": "email",
                "created_at": "2024-01-15T10:30:00.5Z",
                "last_sign_in_at": null
            }],
            "factors": [{
                "id": "f1",
                "factor_type": "totp",
                "status": "verified",
                "created_at": "2024-01-15T10:30:00.123456789Z"
            }]
        }))
        .unwrap();
        assert_eq!(
            user.email_confirmed_at,
            Some(datetime!(2024-01-15 10:30:00.123456 UTC))
        );
        assert_eq!(user.created_at, Some(datetime!(2024-01-15 10:30:00 UTC)));
        // Same instant, different offset: OffsetDateTime equality is by instant.
        assert_eq!(user.updated_at, Some(datetime!(2024-01-15 10:30:00 UTC)));
        assert_eq!(user.last_sign_in_at, None); // null
        assert_eq!(user.phone_confirmed_at, None); // missing
        let identity = &user.identities.as_ref().unwrap()[0];
        assert_eq!(
            identity.created_at,
            Some(datetime!(2024-01-15 10:30:00.5 UTC))
        );
        assert_eq!(identity.last_sign_in_at, None);
        assert_eq!(identity.updated_at, None);
        let factor = &user.factors.as_ref().unwrap()[0];
        assert_eq!(
            factor.created_at,
            Some(datetime!(2024-01-15 10:30:00.123456789 UTC))
        );
        assert_eq!(factor.last_challenged_at, None);

        // Round-trips through serde (sessions are persisted by stores).
        let back: User = serde_json::from_value(serde_json::to_value(&user).unwrap()).unwrap();
        assert_eq!(back.email_confirmed_at, user.email_confirmed_at);
        assert_eq!(back.created_at, user.created_at);
        assert_eq!(back.last_sign_in_at, None);
    }

    #[test]
    fn user_timestamp_rejects_non_rfc3339() {
        let err = serde_json::from_value::<User>(serde_json::json!({
            "id": "u1",
            "created_at": "not a date"
        }));
        assert!(err.is_err());
    }
}
