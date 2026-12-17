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

    pub(crate) fn auth_client(&self) -> &AuthClient {
        self.auth
    }

    pub(crate) fn admin_bearer_token(&self) -> &str {
        self.bearer_token()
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

        // GoTrue reports pagination in the `X-Total-Count` and `Link`
        // headers (supabase-js `listUsers` reads them); body fields, if a
        // server sends them, remain the fallback.
        let pagination = parse_pagination_headers(resp.headers());
        let mut list: AdminUserListResponse = resp.json().await?;
        list.next_page = pagination.next_page.or(list.next_page);
        list.last_page = pagination.last_page.or(list.last_page);
        list.total = pagination.total.or(list.total);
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

/// Pagination read from a `GET /admin/users` response's headers.
#[derive(Debug, Default, PartialEq, Eq)]
struct Pagination {
    next_page: Option<u32>,
    last_page: Option<u32>,
    total: Option<u64>,
}

/// Parse `X-Total-Count` and `Link` (`<url?page=N&...>; rel="next", ...`).
/// Malformed values and unknown `rel`s are ignored.
fn parse_pagination_headers(headers: &reqwest::header::HeaderMap) -> Pagination {
    let mut out = Pagination {
        total: headers
            .get("x-total-count")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse().ok()),
        ..Pagination::default()
    };
    let Some(link) = headers.get("link").and_then(|v| v.to_str().ok()) else {
        return out;
    };
    for entry in link.split(',') {
        let mut parts = entry.split(';');
        let Some(target) = parts
            .next()
            .map(str::trim)
            .and_then(|t| t.strip_prefix('<'))
            .and_then(|t| t.strip_suffix('>'))
        else {
            continue;
        };
        let rel = parts.find_map(|p| {
            let (k, v) = p.split_once('=')?;
            (k.trim().eq_ignore_ascii_case("rel")).then(|| v.trim().trim_matches('"'))
        });
        let Some(page) = link_page(target) else {
            continue;
        };
        match rel {
            Some("next") => out.next_page = Some(page),
            Some("last") => out.last_page = Some(page),
            _ => {}
        }
    }
    out
}

/// The `page` query parameter of a `Link` target (absolute or relative).
fn link_page(target: &str) -> Option<u32> {
    let query = target.split_once('?')?.1;
    let query = query.split('#').next().unwrap_or(query);
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(k, _)| k == "page")
        .and_then(|(_, v)| v.trim().parse().ok())
}

#[cfg(all(test, not(target_arch = "wasm32")))] // tokio / wiremock: native-only dev-dependencies
mod tests {
    use base64::Engine;
    use serde_json::{json, Value};
    use wiremock::matchers::{body_json, header, method, path, query_param};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};

    use crate::params::{
        AdminCreateUserParams, AdminUpdateUserParams, CreateOAuthClientParams,
        UpdateOAuthClientParams,
    };
    use crate::test_support::LogCapture;
    use crate::types::{OAuthClientGrantType, OAuthClientType};
    use crate::AuthClient;

    const ANON: &str = "anon-key";
    const SERVICE: &str = "SERVICE-KEY";

    /// A mock that only matches with the service key as bearer token and
    /// the client's API key as `apikey`, and must be hit exactly once.
    fn privileged(verb: &str, p: &str) -> wiremock::MockBuilder {
        Mock::given(method(verb))
            .and(path(p))
            .and(header(
                "authorization",
                format!("Bearer {SERVICE}").as_str(),
            ))
            .and(header("apikey", ANON))
    }

    fn oauth_client_json(id: &str, secret: Option<&str>) -> Value {
        json!({
            "client_id": id, "client_name": "App", "client_secret": secret,
            "client_type": "confidential", "token_endpoint_auth_method": "client_secret_basic",
            "registration_type": "manual", "redirect_uris": ["https://app/cb"],
            "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
            "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z"
        })
    }

    fn body_of(r: &Request) -> Value {
        if r.body.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&r.body).unwrap()
        }
    }

    #[tokio::test]
    async fn user_admin_calls_send_the_service_key_and_encoded_ids() {
        let s = MockServer::start().await;
        let user = json!({"id": "a/b c?", "email": "a@b.c"});
        // `/`, ` ` and `?` in the id stay inside one percent-encoded segment.
        let encoded = "/auth/v1/admin/users/a%2Fb%20c%3F";
        privileged("GET", encoded)
            .respond_with(ResponseTemplate::new(200).set_body_json(&user))
            .expect(1)
            .mount(&s)
            .await;
        privileged("POST", "/auth/v1/admin/users")
            .and(body_json(json!({
                "email": "new@b.c", "password": "pw-123456", "email_confirm": true,
                "user_metadata": {"name": "N"}
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": "u2"})))
            .expect(1)
            .mount(&s)
            .await;
        privileged("PUT", encoded)
            .and(body_json(
                json!({"ban_duration": "24h", "app_metadata": {"plan": "pro"}}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(&user))
            .expect(1)
            .mount(&s)
            .await;
        privileged("DELETE", encoded)
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .expect(2)
            .mount(&s)
            .await;
        privileged("POST", "/auth/v1/invite")
            .and(body_json(json!({"email": "inv@b.c"})))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": "u3"})))
            .expect(1)
            .mount(&s)
            .await;

        let a = AuthClient::new(&s.uri(), ANON).unwrap();
        let admin = a.admin_with_key(SERVICE);
        let got = admin.get_user_by_id("a/b c?").await.unwrap();
        assert_eq!(got.id, "a/b c?");
        assert_eq!(got.email.as_deref(), Some("a@b.c"));
        let created = admin
            .create_user(AdminCreateUserParams {
                email: Some("new@b.c".into()),
                password: Some("pw-123456".into()),
                email_confirm: Some(true),
                user_metadata: Some(json!({"name": "N"})),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(created.id, "u2");
        admin
            .update_user_by_id(
                "a/b c?",
                AdminUpdateUserParams {
                    ban_duration: Some("24h".into()),
                    app_metadata: Some(json!({"plan": "pro"})),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        admin.delete_user("a/b c?").await.unwrap();
        admin
            .delete_user_with_options("a/b c?", true)
            .await
            .unwrap();
        let invited = admin.invite_user_by_email("inv@b.c", None).await.unwrap();
        assert_eq!(invited.id, "u3");
        s.verify().await;

        // Hard delete sends an empty object, soft delete the flag.
        let deletes: Vec<Value> = s
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.method.as_str() == "DELETE")
            .map(body_of)
            .collect();
        assert_eq!(
            deletes,
            vec![json!({}), json!({"should_soft_delete": true})]
        );
        // No query string sneaks in anywhere.
        for r in s.received_requests().await.unwrap() {
            assert!(r.url.query().is_none(), "{}", r.url);
        }
    }

    #[tokio::test]
    async fn list_users_paginates_with_query_parameters() {
        let s = MockServer::start().await;
        privileged("GET", "/auth/v1/admin/users")
            .and(query_param("page", "2"))
            .and(query_param("per_page", "50"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "users": [{"id": "u1"}, {"id": "u2"}], "aud": "authenticated",
                "nextPage": 3, "lastPage": 5, "total": 250
            })))
            .expect(1)
            .mount(&s)
            .await;
        privileged("GET", "/auth/v1/admin/users")
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"users": []})))
            .mount(&s)
            .await;
        let a = AuthClient::new(&s.uri(), ANON).unwrap();
        let admin = a.admin_with_key(SERVICE);
        let page = admin.list_users(Some(2), Some(50)).await.unwrap();
        assert_eq!(page.users.len(), 2);
        assert_eq!(page.next_page, Some(3));
        assert_eq!(page.last_page, Some(5));
        assert_eq!(page.total, Some(250));
        let first = admin.list_users(None, None).await.unwrap();
        assert!(first.users.is_empty() && first.next_page.is_none());
        let reqs = s.received_requests().await.unwrap();
        assert_eq!(reqs[1].url.query_pairs().count(), 0, "{}", reqs[1].url);
        s.verify().await;
    }

    #[tokio::test]
    async fn mfa_admin_calls() {
        let s = MockServer::start().await;
        privileged("GET", "/auth/v1/admin/users/u%201/factors")
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([
                {"id": "f1", "factor_type": "totp", "status": "verified"},
                {"id": "f2", "factor_type": "phone", "status": "unverified", "phone": "+1"}
            ])))
            .expect(1)
            .mount(&s)
            .await;
        privileged("DELETE", "/auth/v1/admin/users/u%201/factors/f%2F2")
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": "f/2"})))
            .expect(1)
            .mount(&s)
            .await;
        let a = AuthClient::new(&s.uri(), ANON).unwrap();
        let admin = a.admin_with_key(SERVICE);
        let factors = admin.mfa_list_factors("u 1").await.unwrap();
        assert_eq!(factors.len(), 2);
        assert_eq!(factors[0].factor_type, "totp");
        assert_eq!(factors[1].phone.as_deref(), Some("+1"));
        admin.mfa_delete_factor("u 1", "f/2").await.unwrap();
        s.verify().await;
    }

    #[tokio::test]
    async fn oauth_client_admin_crud_and_secret_rotation() {
        let s = MockServer::start().await;
        let base = "/auth/v1/admin/oauth/clients";
        let one = "/auth/v1/admin/oauth/clients/c%2F1";
        privileged("GET", base)
            .and(query_param("page", "1"))
            .and(query_param("per_page", "10"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "clients": [oauth_client_json("c/1", None)], "aud": "authenticated"
            })))
            .expect(1)
            .mount(&s)
            .await;
        privileged("POST", base)
            .and(body_json(json!({
                "client_name": "App", "redirect_uris": ["https://app/cb"],
                "grant_types": ["authorization_code"], "scope": "openid"
            })))
            .respond_with(
                ResponseTemplate::new(201).set_body_json(oauth_client_json("c/1", Some("S1"))),
            )
            .expect(1)
            .mount(&s)
            .await;
        privileged("GET", one)
            .respond_with(ResponseTemplate::new(200).set_body_json(oauth_client_json("c/1", None)))
            .expect(1)
            .mount(&s)
            .await;
        privileged("PUT", one)
            .and(body_json(
                json!({"client_name": "Renamed", "logo_uri": "https://app/l.png"}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(oauth_client_json("c/1", None)))
            .expect(1)
            .mount(&s)
            .await;
        privileged(
            "POST",
            "/auth/v1/admin/oauth/clients/c%2F1/regenerate_secret",
        )
        .respond_with(
            ResponseTemplate::new(200).set_body_json(oauth_client_json("c/1", Some("S2"))),
        )
        .expect(1)
        .mount(&s)
        .await;
        privileged("DELETE", one)
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&s)
            .await;

        let a = AuthClient::new(&s.uri(), ANON).unwrap();
        let admin = a.admin_with_key(SERVICE);
        let list = admin.oauth_list_clients(Some(1), Some(10)).await.unwrap();
        assert_eq!(list.clients[0].client_id, "c/1");
        let created = admin
            .oauth_create_client(
                CreateOAuthClientParams::new("App", vec!["https://app/cb".into()])
                    .grant_types(vec![OAuthClientGrantType::AuthorizationCode])
                    .scope("openid"),
            )
            .await
            .unwrap();
        assert_eq!(created.client_secret.as_deref(), Some("S1"));
        assert_eq!(created.client_type, OAuthClientType::Confidential);
        // The secret never shows up in Debug output.
        assert!(!format!("{created:?}").contains("S1"));
        admin.oauth_get_client("c/1").await.unwrap();
        admin
            .oauth_update_client(
                "c/1",
                UpdateOAuthClientParams::new()
                    .client_name("Renamed")
                    .logo_uri("https://app/l.png"),
            )
            .await
            .unwrap();
        let rotated = admin.oauth_regenerate_client_secret("c/1").await.unwrap();
        assert_eq!(rotated.client_secret.as_deref(), Some("S2"));
        admin.oauth_delete_client("c/1").await.unwrap();
        s.verify().await;
        // Bodiless calls send no body.
        for r in s.received_requests().await.unwrap() {
            if matches!(r.method.as_str(), "GET" | "DELETE") || r.url.path().ends_with("secret") {
                assert_eq!(body_of(&r), Value::Null, "{} {}", r.method, r.url);
            }
        }
    }

    #[tokio::test]
    async fn admin_without_explicit_key_uses_the_api_key_for_both_headers() {
        let s = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/auth/v1/admin/users/u1"))
            .and(header(
                "authorization",
                format!("Bearer {SERVICE}").as_str(),
            ))
            .and(header("apikey", SERVICE))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": "u1"})))
            .expect(1)
            .mount(&s)
            .await;
        let a = AuthClient::new(&s.uri(), SERVICE).unwrap();
        a.admin().get_user_by_id("u1").await.unwrap();
        s.verify().await;
    }

    fn jwt_with_role(role: &str) -> String {
        let b64 = |v: Value| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v.to_string());
        format!(
            "{}.{}.sig",
            b64(json!({"alg": "HS256", "typ": "JWT"})),
            b64(json!({"role": role, "iss": "supabase"}))
        )
    }

    const WARNING: &str = "non-privileged key";

    #[test]
    fn admin_warns_when_used_with_a_public_key() {
        let anon_jwt = jwt_with_role("anon");
        let service_jwt = jwt_with_role("service_role");
        for (key, warns) in [
            (anon_jwt.as_str(), true),
            ("sb_publishable_abc", true),
            (service_jwt.as_str(), false),
            ("sb_secret_abc", false),
            // Unrecognisable keys (placeholders, self-hosted) are left alone.
            ("test-key", false),
        ] {
            let capture = LogCapture::new();
            let _guard = capture.install();
            let a = AuthClient::new("http://localhost:54321", key).unwrap();
            let _ = a.admin();
            let logged = capture.text();
            assert_eq!(logged.contains(WARNING), warns, "{key}: {logged}");
            if warns {
                assert!(logged.contains("event WARN"), "{logged}");
                // The key itself is never logged.
                assert!(!logged.contains(key), "{logged}");
            }
        }

        // An explicit key is what is checked, not the client's API key.
        let capture = LogCapture::new();
        let _guard = capture.install();
        let a = AuthClient::new("http://localhost:54321", "sb_secret_abc").unwrap();
        let _ = a.admin_with_key("sb_publishable_abc");
        assert!(capture.text().contains(WARNING), "{}", capture.text());
        let capture2 = LogCapture::new();
        let _guard2 = capture2.install();
        let a = AuthClient::new("http://localhost:54321", "sb_publishable_abc").unwrap();
        let _ = a.admin_with_key("sb_secret_abc");
        assert!(!capture2.text().contains(WARNING), "{}", capture2.text());
    }
}
