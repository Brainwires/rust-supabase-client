use serde_json::json;

use crate::client::AuthClient;
use crate::error::AuthError;
use crate::params::{
    AdminCreateUserParams, AdminUpdateUserParams, CreateOAuthClientParams, GenerateLinkParams,
    UpdateOAuthClientParams,
};
use crate::types::{
    AdminUserListResponse, Factor, GenerateLinkResponse, OAuthClient, OAuthClientListResponse,
    SignOutScope, User,
};

/// Admin client for Supabase GoTrue admin operations.
///
/// Requires a privileged key: a legacy `service_role` JWT or a new-style
/// `sb_secret_...` key. These operations should only be used server-side.
///
/// Mirrors `supabase.auth.admin`.
///
/// # Example
/// ```ignore
/// let admin = auth.admin();
/// let users = admin.list_users(None, None).await?;
/// ```
pub struct AdminClient<'a> {
    auth: &'a AuthClient,
    service_role_key: Option<&'a str>,
}

impl std::fmt::Debug for AdminClient<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminClient")
            .field("auth", self.auth)
            .field(
                "service_role_key",
                &self.service_role_key.map(|_| "[redacted]"),
            )
            .finish()
    }
}

impl<'a> AdminClient<'a> {
    /// Create an admin client using the auth client's API key as the service role key.
    pub(crate) fn new(auth: &'a AuthClient) -> Self {
        warn_if_not_privileged(auth.api_key());
        Self {
            auth,
            service_role_key: None,
        }
    }

    /// Create an admin client with an explicit service role key.
    pub(crate) fn with_key(auth: &'a AuthClient, key: &'a str) -> Self {
        warn_if_not_privileged(key);
        Self {
            auth,
            service_role_key: Some(key),
        }
    }

    fn bearer_token(&self) -> &str {
        self.service_role_key.unwrap_or(self.auth.api_key())
    }

    /// List all users (paginated).
    ///
    /// Mirrors `supabase.auth.admin.listUsers({ page, perPage })`.
    pub async fn list_users(
        &self,
        page: Option<u32>,
        per_page: Option<u32>,
    ) -> Result<AdminUserListResponse, AuthError> {
        let mut url = self.auth.fixed_url(&["admin", "users"]);
        {
            let mut pairs = url.query_pairs_mut();
            if let Some(page) = page {
                pairs.append_pair("page", &page.to_string());
            }
            if let Some(per_page) = per_page {
                pairs.append_pair("per_page", &per_page.to_string());
            }
        }

        let resp = self
            .auth
            .http()
            .get(url)
            .bearer_auth(self.bearer_token())
            .send()
            .await?;

        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(parse_admin_error(status, resp).await);
        }

        let list: AdminUserListResponse = resp.json().await?;
        Ok(list)
    }

    /// Get a user by their ID.
    ///
    /// Mirrors `supabase.auth.admin.getUserById(uid)`.
    pub async fn get_user_by_id(&self, user_id: &str) -> Result<User, AuthError> {
        let url = self.auth.url_for(&["admin", "users", user_id])?;
        let resp = self
            .auth
            .http()
            .get(url)
            .bearer_auth(self.bearer_token())
            .send()
            .await?;
        self.auth.handle_user_response(resp).await
    }

    /// Create a new user (admin).
    ///
    /// Does not send confirmation emails. Use `invite_user_by_email` for that.
    ///
    /// Mirrors `supabase.auth.admin.createUser(attributes)`.
    pub async fn create_user(&self, params: AdminCreateUserParams) -> Result<User, AuthError> {
        let url = self.auth.fixed_url(&["admin", "users"]);
        let resp = self
            .auth
            .http()
            .post(url)
            .bearer_auth(self.bearer_token())
            .json(&params)
            .send()
            .await?;
        self.auth.handle_user_response(resp).await
    }

    /// Update a user by their ID (admin).
    ///
    /// Changes are applied immediately without confirmation flows.
    ///
    /// Mirrors `supabase.auth.admin.updateUserById(uid, attributes)`.
    pub async fn update_user_by_id(
        &self,
        user_id: &str,
        params: AdminUpdateUserParams,
    ) -> Result<User, AuthError> {
        let url = self.auth.url_for(&["admin", "users", user_id])?;
        let resp = self
            .auth
            .http()
            .put(url)
            .bearer_auth(self.bearer_token())
            .json(&params)
            .send()
            .await?;
        self.auth.handle_user_response(resp).await
    }

    /// Delete a user by their ID (hard delete).
    ///
    /// Mirrors `supabase.auth.admin.deleteUser(id)`.
    pub async fn delete_user(&self, user_id: &str) -> Result<(), AuthError> {
        self.delete_user_with_options(user_id, false).await
    }

    /// Delete a user by their ID with soft-delete option.
    ///
    /// When `soft_delete` is true, the user is soft-deleted (identifiable via hashed ID).
    ///
    /// Mirrors `supabase.auth.admin.deleteUser(id, shouldSoftDelete)`.
    pub async fn delete_user_with_options(
        &self,
        user_id: &str,
        soft_delete: bool,
    ) -> Result<(), AuthError> {
        let url = self.auth.url_for(&["admin", "users", user_id])?;

        let body = if soft_delete {
            json!({ "should_soft_delete": true })
        } else {
            json!({})
        };

        let resp = self
            .auth
            .http()
            .delete(url)
            .bearer_auth(self.bearer_token())
            .json(&body)
            .send()
            .await?;
        self.auth.handle_empty_response(resp).await
    }

    /// Invite a user by email.
    ///
    /// Sends a confirmation/invitation email to the user.
    pub async fn invite_user_by_email(
        &self,
        email: &str,
        redirect_to: Option<&str>,
    ) -> Result<User, AuthError> {
        let body = json!({ "email": email });
        // GoTrue reads the redirect from the query string, not the body.
        let mut url = self.auth.fixed_url(&["invite"]);
        if let Some(redirect) = redirect_to {
            url.query_pairs_mut().append_pair("redirect_to", redirect);
        }
        let resp = self
            .auth
            .http()
            .post(url)
            .bearer_auth(self.bearer_token())
            .json(&body)
            .send()
            .await?;
        self.auth.handle_user_response(resp).await
    }

    /// Generate a link (signup, invite, magic link, recovery, email change)
    /// without sending it.
    ///
    /// Mirrors `supabase.auth.admin.generateLink(params)`: the response's
    /// `properties` hold `action_link`, `email_otp`, `hashed_token`,
    /// `redirect_to` and `verification_type`; `user` is the user.
    pub async fn generate_link(
        &self,
        params: GenerateLinkParams,
    ) -> Result<GenerateLinkResponse, AuthError> {
        let url = self.auth.fixed_url(&["admin", "generate_link"]);
        let resp = self
            .auth
            .http()
            .post(url)
            .bearer_auth(self.bearer_token())
            .json(&params)
            .send()
            .await?;

        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(parse_admin_error(status, resp).await);
        }

        let link: GenerateLinkResponse = resp.json().await?;
        Ok(link)
    }

    /// Sign out the user `jwt` belongs to, server-side only.
    ///
    /// Mirrors `supabase.auth.admin.signOut(jwt, scope)`: `POST /logout?scope=...`
    /// with `jwt` as the bearer token. Unlike [`AuthClient::sign_out`], this
    /// never touches the auth client's stored session.
    pub async fn sign_out(&self, jwt: &str, scope: SignOutScope) -> Result<(), AuthError> {
        let scope_str = scope.to_string();
        let url = self
            .auth
            .fixed_url_with_query(&["logout"], &[("scope", scope_str.as_str())]);
        let resp = self.auth.http().post(url).bearer_auth(jwt).send().await?;
        self.auth.handle_empty_response(resp).await
    }

    // ─── MFA Admin ─────────────────────────────────────────────

    /// List MFA factors for a user (admin).
    ///
    /// Mirrors `supabase.auth.admin.mfa.listFactors()`.
    pub async fn mfa_list_factors(&self, user_id: &str) -> Result<Vec<Factor>, AuthError> {
        let url = self.auth.url_for(&["admin", "users", user_id, "factors"])?;
        let resp = self
            .auth
            .http()
            .get(url)
            .bearer_auth(self.bearer_token())
            .send()
            .await?;

        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(parse_admin_error(status, resp).await);
        }

        let factors: Vec<Factor> = resp.json().await?;
        Ok(factors)
    }

    // ─── OAuth Client Management ─────────────────────────────

    /// List all registered OAuth clients (paginated).
    ///
    /// Mirrors `supabase.auth.admin.oauth.listClients()`.
    pub async fn oauth_list_clients(
        &self,
        page: Option<u32>,
        per_page: Option<u32>,
    ) -> Result<OAuthClientListResponse, AuthError> {
        let mut url = self.auth.fixed_url(&["admin", "oauth", "clients"]);
        {
            let mut pairs = url.query_pairs_mut();
            if let Some(page) = page {
                pairs.append_pair("page", &page.to_string());
            }
            if let Some(per_page) = per_page {
                pairs.append_pair("per_page", &per_page.to_string());
            }
        }

        let resp = self
            .auth
            .http()
            .get(url)
            .bearer_auth(self.bearer_token())
            .send()
            .await?;

        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(parse_admin_error(status, resp).await);
        }

        let list: OAuthClientListResponse = resp.json().await?;
        Ok(list)
    }

    /// Create a new OAuth client.
    ///
    /// Mirrors `supabase.auth.admin.oauth.createClient()`.
    pub async fn oauth_create_client(
        &self,
        params: CreateOAuthClientParams,
    ) -> Result<OAuthClient, AuthError> {
        let url = self.auth.fixed_url(&["admin", "oauth", "clients"]);
        let resp = self
            .auth
            .http()
            .post(url)
            .bearer_auth(self.bearer_token())
            .json(&params)
            .send()
            .await?;

        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(parse_admin_error(status, resp).await);
        }

        let client: OAuthClient = resp.json().await?;
        Ok(client)
    }

    /// Get an OAuth client by its client ID.
    ///
    /// Mirrors `supabase.auth.admin.oauth.getClient()`.
    pub async fn oauth_get_client(&self, client_id: &str) -> Result<OAuthClient, AuthError> {
        let url = self
            .auth
            .url_for(&["admin", "oauth", "clients", client_id])?;
        let resp = self
            .auth
            .http()
            .get(url)
            .bearer_auth(self.bearer_token())
            .send()
            .await?;

        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(parse_admin_error(status, resp).await);
        }

        let client: OAuthClient = resp.json().await?;
        Ok(client)
    }

    /// Update an OAuth client.
    ///
    /// Mirrors `supabase.auth.admin.oauth.updateClient()`.
    pub async fn oauth_update_client(
        &self,
        client_id: &str,
        params: UpdateOAuthClientParams,
    ) -> Result<OAuthClient, AuthError> {
        let url = self
            .auth
            .url_for(&["admin", "oauth", "clients", client_id])?;
        let resp = self
            .auth
            .http()
            .put(url)
            .bearer_auth(self.bearer_token())
            .json(&params)
            .send()
            .await?;

        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(parse_admin_error(status, resp).await);
        }

        let client: OAuthClient = resp.json().await?;
        Ok(client)
    }

    /// Delete an OAuth client.
    ///
    /// Mirrors `supabase.auth.admin.oauth.deleteClient()`.
    pub async fn oauth_delete_client(&self, client_id: &str) -> Result<(), AuthError> {
        let url = self
            .auth
            .url_for(&["admin", "oauth", "clients", client_id])?;
        let resp = self
            .auth
            .http()
            .delete(url)
            .bearer_auth(self.bearer_token())
            .send()
            .await?;
        self.auth.handle_empty_response(resp).await
    }

    /// Regenerate the client secret for an OAuth client.
    ///
    /// Mirrors `supabase.auth.admin.oauth.regenerateClientSecret()`.
    pub async fn oauth_regenerate_client_secret(
        &self,
        client_id: &str,
    ) -> Result<OAuthClient, AuthError> {
        let url =
            self.auth
                .url_for(&["admin", "oauth", "clients", client_id, "regenerate_secret"])?;
        let resp = self
            .auth
            .http()
            .post(url)
            .bearer_auth(self.bearer_token())
            .send()
            .await?;

        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(parse_admin_error(status, resp).await);
        }

        let client: OAuthClient = resp.json().await?;
        Ok(client)
    }

    /// Delete an MFA factor for a user (admin).
    ///
    /// Mirrors `supabase.auth.admin.mfa.deleteFactor()`.
    pub async fn mfa_delete_factor(&self, user_id: &str, factor_id: &str) -> Result<(), AuthError> {
        let url = self
            .auth
            .url_for(&["admin", "users", user_id, "factors", factor_id])?;
        let resp = self
            .auth
            .http()
            .delete(url)
            .bearer_auth(self.bearer_token())
            .send()
            .await?;
        self.auth.handle_empty_response(resp).await
    }
}

async fn parse_admin_error(status: u16, resp: reqwest::Response) -> AuthError {
    crate::client::parse_gotrue_error(status, resp).await
}

/// The admin API needs a privileged key (`service_role` JWT or
/// `sb_secret_...`); an anon / publishable key makes every call fail with
/// 401 or 403. Warn so a misconfiguration is easy to spot. Unrecognisable
/// keys (test placeholders, self-hosted setups) are left alone.
fn warn_if_not_privileged(key: &str) {
    use supabase_client_core::keys::{classify_key, KeyKind};
    if classify_key(key) == KeyKind::Public {
        tracing::warn!(
            "auth admin API used with a non-privileged key (anon JWT or sb_publishable_...); \
             admin requests need the service_role / sb_secret_ key"
        );
    }
}
