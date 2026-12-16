# supabase-client-sdk (Rust)

[![CI](https://github.com/Brainwires/rust-supabase-client/actions/workflows/ci.yml/badge.svg)](https://github.com/Brainwires/rust-supabase-client/actions/workflows/ci.yml)
[![Lean 4 Formal Verification](https://github.com/Brainwires/rust-supabase-client/actions/workflows/formal-lean.yml/badge.svg)](https://github.com/Brainwires/rust-supabase-client/actions/workflows/formal-lean.yml)
[![crates.io](https://img.shields.io/crates/v/supabase-client-sdk.svg)](https://crates.io/crates/supabase-client-sdk)
[![docs.rs](https://img.shields.io/docsrs/supabase-client-sdk)](https://docs.rs/supabase-client-sdk)
[![MSRV](https://img.shields.io/crates/msrv/supabase-client-sdk)](#requirements)
[![License](https://img.shields.io/crates/l/supabase-client-sdk.svg)](#license)

> Unofficial: this is a community client, not maintained by Supabase.

A Rust client for [Supabase](https://supabase.com/) with a fluent, Supabase JS-like API. Uses the **PostgREST REST API by default** — no database connection needed. Opt into direct PostgreSQL access via [sqlx](https://github.com/launchbadge/sqlx) with the `direct-sql` feature flag.

**Verification & Performance:** Machine-checked [Lean 4 formal proofs & differential oracle](formal/lean/README.md) (42 theorems, 0 `sorry`, 0 custom axioms) · [8-layer QA architecture](docs/QA.md) (≥ 90% coverage, `cargo-mutants`, 20k-case proptests, headless browser tests) · [Rust vs `@supabase/supabase-js` benchmarks](BENCHMARK.md) (up to 6.0× concurrent throughput, 2.6×–5.3× lower p99 latency).

## Features

**Query Builder** - Fluent API for SELECT, INSERT, UPDATE, DELETE, and UPSERT
- 20+ filter methods (`eq`, `neq`, `gt`, `lt`, `like`, `ilike`, `in_`, `is`, `is_distinct`, `contains`, `overlaps`, `text_search`, `or_filter`, `not_filter`, ...)
- postgrest-js style `filter(column, operator, value)`, `not(column, operator, value)` and `or_raw("a.eq.1,b.gt.2")`; raw SQL conditions (direct-sql) via `raw_sql_filter`
- Modifiers: `order`, `limit`, `range`, `single`, `count`, `head`, `explain` (plan only by default; `analyze` is opt-in via `ExplainOptions`)
- Count options: `exact`, `planned`, `estimated` via `count_option()`
- Response format overrides: `.csv()` and `.geojson()` (select modifiers; `execute()` returns a `CsvResponse` / `GeoJsonResponse` with the `String` / `Value` payload, HTTP status and count)
- Per-query `.schema()` override for multi-schema databases
- Upsert with `ignore_duplicates()` for `ON CONFLICT DO NOTHING`
- RPC/stored procedure calls with `rpc()` / `rpc_typed()`, `.rollback()` for dry-run

**Derive Macros** - `#[derive(Table)]` for type-safe queries
- Automatic table/column name mapping
- `#[primary_key]`, `#[column(name = "...")]`, `#[column(skip)]` attributes
- Auto-generate support for serial/identity columns

**Auth (GoTrue)** - HTTP client for Supabase authentication
- Email/password sign-up and sign-in (with optional captcha token)
- Phone, OAuth, magic link, OTP, anonymous auth
- Web3 wallet auth (Ethereum/Solana) via `sign_in_with_web3()`
- SSO (SAML), ID token (external OIDC), identity linking/unlinking
- Token refresh, password recovery, user management, `get_user_identities()`
- Verified JWT claims via `get_claims()`: RS256/ES256/EdDSA tokens are checked locally against the project's JWKS (`jwt-verify` feature, on by default), others through `GET /user`; `decode_claims_unverified()` only decodes
- Session state management: `get_session()` (refreshes an expiring session), `set_session(access, refresh)` (validates the tokens like supabase-js), `on_auth_state_change()`
- Auto-refresh with configurable intervals via `start_auto_refresh()`
- Admin API (list/create/update/delete users, MFA factor management)
- MFA: TOTP enroll/challenge/verify, phone factors, AAL detection
- OAuth Server: consent management, grant listing/revocation, admin client CRUD
- OAuth Client-Side Flow: PKCE, token exchange/refresh/revoke, OIDC discovery, JWKS

**Realtime (WebSocket)** - Phoenix Channels v1.0.0 protocol
- Postgres Changes: listen for INSERT, UPDATE, DELETE events with filters
- Broadcast: send/receive ephemeral messages between clients
- Presence: track and sync online user state
- `set_auth()` to update token on existing connections
- Custom headers for WebSocket handshake via `RealtimeConfig`
- Automatic heartbeat and auto-reconnect with configurable backoff

**Storage** - HTTP client for Supabase Object Storage
- Bucket management: create, list, get, update, empty, delete
- File operations: upload, download, update, list, move, copy, remove (including cross-bucket)
- File metadata (`info`) and existence checking (`exists`, which reads the object info, so a missing bucket or bad token is an error rather than `false`)
- Object paths are normalized like storage-js (leading, trailing and repeated slashes dropped; `.`/`..` segments rejected; each segment percent-encoded)
- Signed URLs for time-limited access and delegated uploads
- Public URL construction for public buckets (with optional download disposition)
- Image transform options (resize, quality, format) on download, public URL, and signed URLs
- Move/copy options, `list_v2` cursor pagination, CDN cache purge, streaming and TUS resumable uploads (native), vector and analytics buckets

**Edge Functions** - HTTP client for Supabase Edge Functions
- Invoke deployed Deno/TypeScript functions
- JSON, binary, text, `multipart/form-data` (`MultipartForm`) and streamed (native) request bodies
- Streamed responses (`invoke_stream`) and Server-Sent Events (`invoke_sse`)
- Errors keep the response status, headers and body (`FunctionsError::context()`)
- Custom headers, authorization override, and region routing (`FunctionRegion::Any` sends no `x-region`)
- `set_auth()` to update default token for subsequent invocations
- Full HTTP method support (GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD)

**GraphQL** - Client for `pg_graphql` with typed query and mutation builders
- Nested selections with `Field`; `json_scalar` encodes a value for a JSON column
- `execute` returns an error when the response has `errors`, even next to partial `data`; `execute_raw` returns both

**Signed-in user context** - after `auth.sign_in_*()`, the query, storage, functions, GraphQL and realtime clients created from the same `SupabaseClient` send the user's JWT, so row-level security and storage policies apply to that user. See [Acting as the signed-in user](#acting-as-the-signed-in-user).

## Installation

Add to your `Cargo.toml`:

```toml
[dependencies]
supabase-client-sdk = "0.6"
# Or with specific features:
supabase-client-sdk = { version = "0.6", features = ["auth", "realtime"] }
```

TLS uses rustls by default (aws-lc-rs crypto, certificates from the OS trust
store), so no OpenSSL is needed. To use the platform TLS library instead:

```toml
supabase-client-sdk = { version = "0.6", default-features = false, features = ["query", "derive", "native-tls"] }
```

Building the default `rustls` backend compiles AWS-LC (`aws-lc-sys`), which
needs a C compiler; CMake is also needed on targets without pre-generated
bindings and for FIPS builds.

A native build with neither `rustls` nor `native-tls` has no TLS at all: it
can only reach plain `http://` and `ws://` URLs (for example a local
`supabase start` stack), and `https://` / `wss://` requests fail. On wasm32
the browser's `fetch` and `WebSocket` provide TLS, so no TLS feature is needed
there.

### Feature Flags

| Feature | Default | Description |
|---------|---------|-------------|
| `query` | Yes | Query builder (select, insert, update, delete, upsert, rpc) |
| `derive` | Yes | `#[derive(Table)]` proc macro |
| `auth` | No | GoTrue authentication client (with local JWT verification for `get_claims`) |
| `file-store` | No | `FileStore`, a JSON-file auth `SessionStore` for CLIs and desktop apps (native only; enables `auth`) |
| `realtime` | No | WebSocket realtime subscriptions |
| `storage` | No | Object storage client |
| `functions` | No | Edge Functions client |
| `graphql` | No | GraphQL client (pg_graphql) |
| `direct-sql` | No | Direct PostgreSQL via sqlx (bypasses PostgREST; not available on wasm32) |
| `full` | No | `query`, `derive`, `auth`, `realtime`, `storage`, `functions`, `graphql` |
| `rustls` | Yes | TLS via rustls + aws-lc-rs with the OS trust store |
| `native-tls` | No | TLS via OpenSSL / SChannel / Secure Transport |

## Quick Start

```rust
use std::time::Duration;
use supabase_client_sdk::prelude::*;

#[tokio::main]
async fn main() -> Result<(), supabase_client_sdk::Error> {
    let client = SupabaseClient::builder(
        "https://your-project.supabase.co",  // or "http://localhost:64321" for local
        "your-anon-key",
    )
    .timeout(Duration::from_secs(30))            // optional: total per-request timeout
    .header("x-my-app", "1.0")                   // optional: sent with every request
    .retry(RetryConfig::new().max_retries(2))    // optional: default is 3 retries
    .build()?; // sync — no database connection needed

    // Select all rows from a table (via PostgREST)
    let response = client.from("cities")
        .select("*")
        .execute()
        .await;

    for row in response.into_result()? {
        println!("{}", row.get_as::<String>("name").unwrap());
    }

    Ok(())
}
```

`SupabaseClient::new(SupabaseConfig::new(url, key))` creates a client with the
default options. `supabase_client_sdk::Error` wraps the error type of every
service (`SupabaseError`, `AuthError`, `StorageError`, ...), so `?` works on
`client.auth()?`, `client.storage()?` and their calls alike; `err.status()`
and `err.code()` give the HTTP status and the server's error code.

## Usage

### Query Builder

```rust
use supabase_client_sdk::prelude::*;
use serde_json::json;

// SELECT with filters and modifiers
let response = client.from("cities")
    .select("id, name, country_id")
    .eq("country_id", 1)
    .order("name", OrderDirection::Ascending)
    .limit(10)
    .execute()
    .await;
let rows = response.into_result()?;

// INSERT a single row
let response = client.from("cities")
    .insert(row![("name", "Tokyo"), ("country_id", 1)])
    .select()
    .execute()
    .await;

// INSERT multiple rows
let response = client.from("cities")
    .insert_many(vec![
        row![("name", "Tokyo"), ("country_id", 1)],
        row![("name", "Osaka"), ("country_id", 1)],
    ])
    .select()
    .execute()
    .await;

// UPDATE
let response = client.from("cities")
    .update(row![("name", "New Tokyo")])
    .eq("id", 1)
    .select()
    .execute()
    .await;

// DELETE
let response = client.from("cities")
    .delete()
    .eq("id", 1)
    .select()
    .execute()
    .await;

// UPSERT (insert or update on conflict)
let response = client.from("cities")
    .upsert(row![("id", 1), ("name", "Updated City"), ("country_id", 1)])
    .select()
    .execute()
    .await;

// UPSERT with ignore_duplicates (ON CONFLICT DO NOTHING)
let response = client.from("cities")
    .upsert(row![("name", "Existing City"), ("country_id", 1)])
    .ignore_duplicates()
    .select()
    .execute()
    .await;

// SELECT with count
let response = client.from("cities")
    .select("*")
    .count()
    .execute()
    .await;
println!("Count: {:?}", response.count);

// SELECT single row
let response = client.from("cities")
    .select("*")
    .eq("name", "Tokyo")
    .single()
    .execute()
    .await;
let city = response.into_single()?;

// RPC (stored procedures)
let response = client.rpc("get_cities_by_country", json!({"cid": 1}))?
    .execute()
    .await;

// RPC dry-run (rollback after execution)
let response = client.rpc("mutating_function", json!({"arg": 1}))?
    .rollback()
    .execute()
    .await;

// CSV response format: a modifier on the select builder, so filters, order,
// range, count, schema, no_retry etc. all still apply. The response carries
// `data`, `error`, `status` (HTTP) and `count`, like a normal select.
let csv = client.from("cities")
    .select("id, name")
    .eq("country", "NZ")
    .csv()
    .count()
    .execute()
    .await;
println!("HTTP {}, {:?} rows", csv.status, csv.count);
let csv_string: String = csv.into_result()?;

// GeoJSON response format
let geojson: serde_json::Value = client.from("locations")
    .select("id, name, geom")
    .geojson()
    .execute()
    .await
    .into_result()?;

// Count options (exact, planned, estimated)
let response = client.from("cities")
    .select("*")
    .count_option(CountOption::Estimated)
    .execute()
    .await;

// HEAD mode (count only, no row data)
let response = client.from("cities")
    .select("*")
    .count()
    .head()
    .execute()
    .await;
println!("Count: {:?}", response.count);

// EXPLAIN query plan
let response = client.from("cities")
    .select("*")
    .explain()
    .execute()
    .await;
```

### Derive Macros

```rust
use supabase_client_sdk::prelude::*;
use serde::Deserialize;
use serde_json::json;

#[derive(Table, Deserialize, Debug)]
#[table(name = "cities")]
struct City {
    #[primary_key(auto_generate)]
    pub id: i32,
    pub name: String,
    pub country_id: i32,
}
// Works with both the REST and the `direct-sql` backend; no `sqlx::FromRow` needed.

// Typed SELECT
let response = client.from_typed::<City>()
    .select()
    .eq("name", "Tokyo")
    .execute()
    .await;
let cities: Vec<City> = response.into_result()?;

// Typed RPC
let response = client.rpc_typed::<City>("get_cities_by_country", json!({"cid": 1}))?
    .execute()
    .await;
let cities: Vec<City> = response.into_result()?;
```

### Auth (GoTrue)

Requires the `auth` feature.

```rust
use supabase_client_sdk::prelude::*;

let auth = client.auth()?;

// Sign up
let response = auth.sign_up_with_email("user@example.com", "password123").await?;

// Sign in
let session = auth.sign_in_with_password_email("user@example.com", "password123").await?;
println!("Signed in as user: {}", session.user.id);

// Get current user
let user = auth.get_user(&session.access_token).await?;

// Session state management
// Restore a saved session: the tokens are validated with GoTrue first
// (GET /user, or a refresh if the access token has expired).
let restored = auth.set_session(&session.access_token, &session.refresh_token).await?;
// The current session, refreshed first if it is about to expire.
let current: Option<Session> = auth.get_session().await?;

// Listen for auth state changes
let mut subscription = auth.on_auth_state_change();
tokio::spawn(async move {
    while let Some(change) = subscription.next().await {
        println!("Auth event: {}", change.event);
    }
});

// Auto-refresh tokens in the background
auth.start_auto_refresh();

// Verified JWT claims (of the current session's token when `None`).
// Asymmetric tokens are verified locally against the cached JWKS.
let verified = auth.get_claims(Some(&session.access_token)).await?;
println!("User ID: {}", verified.claims["sub"]);
// Decode without verifying (no network call; do not trust the result)
let unverified = AuthClient::decode_claims_unverified(&session.access_token)?;

// Admin operations (requires service_role key)
let admin = auth.admin();
let users = admin.list_users(None, None).await?;
```

### Session persistence and sync across tabs/processes

`AuthClient` keeps the session in memory and mirrors it into a `SessionStore` on every sign-in, refresh and sign-out; `initialize()` (or the first `get_session()`) loads it again, so a restart or page reload resumes the signed-in user. Implementations:

- `MemoryStore`: the default; forgets everything when dropped.
- `FileStore`: a JSON file, behind the `file-store` feature (native only). Since 0.6.2 writes take an OS advisory lock on a sidecar `.<name>.lock` file next to the session file, so concurrent processes do not interleave writes.
- `LocalStorageStore`: the browser's `localStorage` (wasm32).
- Your own: implement `SessionStore` for a keychain or database.

```rust
use supabase_client_auth::{AuthClientOptions, FileStore, SupabaseClientAuthExt};

let auth = client.auth_with_options(
    AuthClientOptions::new().storage(FileStore::new("session.json")),
)?;
```

A store that other clients write too reports `SessionStore::is_shared() == true` (`FileStore` and `LocalStorageStore` do) and turns on cross-tab mode. In that mode a commit guard protects refresh token rotation: a refresh result is checked against a fresh read of the storage and discarded if another tab or process replaced or cleared the session meanwhile, so a stale client never signs everyone out. Override the default either way with `AuthClientOptions::new().cross_tab(true)` or `.cross_tab(false)`; `auth.cross_tab()` reports the effective mode.

- **Native, several processes:** there is no broadcast, so the commit guard keeps the shared file consistent and `auth.reload_session().await?` re-reads it to adopt what another process wrote (reported to subscribers as `SignedIn`, or `SignedOut` if the file was cleared).
- **Browsers:** tabs of an origin are kept in sync through a `BroadcastChannel` named after the storage key (the message shape is supabase-js's, so supabase-js tabs interoperate), and a tab that becomes visible re-reads storage (`visibilitychange`); a hidden tab pauses auto-refresh.

### OAuth Server (Auth Provider)

When Supabase acts as an OAuth 2.1 identity provider, third-party apps can register as OAuth clients and users can consent/revoke access.

```rust
use supabase_client_sdk::prelude::*;

let auth = client.auth()?;

// ── Admin: OAuth Client Management (requires service_role key) ──

let admin = auth.admin();

// Create an OAuth client
let params = CreateOAuthClientParams::new("My App", vec!["https://myapp.com/callback".into()])
    .client_uri("https://myapp.com")
    .scope("openid profile");
let new_client = admin.oauth_create_client(params).await?;
println!("Client ID: {}", new_client.client_id);
println!("Secret: {:?}", new_client.client_secret);

// List, get, update, regenerate secret, delete
let clients = admin.oauth_list_clients(None, None).await?;
let fetched = admin.oauth_get_client(&new_client.client_id).await?;
let updated = admin.oauth_update_client(
    &new_client.client_id,
    UpdateOAuthClientParams::new().client_name("Updated App"),
).await?;
let refreshed = admin.oauth_regenerate_client_secret(&new_client.client_id).await?;
admin.oauth_delete_client(&new_client.client_id).await?;

// ── User: OAuth Consent & Grants (requires user JWT) ────────

let session = auth.sign_in_with_password_email("user@example.com", "pass").await?;
let token = &session.access_token;

// Get authorization details (when redirected from OAuth client)
let details = auth.oauth_get_authorization_details(token, "auth-id-123").await?;

// Approve or deny
let redirect = auth.oauth_approve_authorization(token, "auth-id-123").await?;
let redirect = auth.oauth_deny_authorization(token, "auth-id-123").await?;

// List and revoke granted permissions
let grants = auth.oauth_list_grants(token).await?;
auth.oauth_revoke_grant(token, "client-id-456").await?;
```

### OAuth Client-Side Flow (PKCE)

When using Supabase as an OAuth 2.1 identity provider, clients can use the authorization code flow with PKCE. Includes OIDC discovery and JWKS for token verification.

```rust
use supabase_client_sdk::prelude::*;

let auth = client.auth()?;

// ── PKCE Authorization Code Flow ─────────────────────────

// 1. Generate a PKCE pair (verifier + challenge)
let pkce = AuthClient::generate_pkce_pair();

// 2. Build the authorization URL
let url_params = OAuthAuthorizeUrlParams::new("client-id", "https://myapp.com/callback")
    .scope("openid profile")
    .state("random-csrf-token")
    .pkce(&pkce.challenge);
let authorize_url = auth.build_oauth_authorize_url(&url_params);
// → Redirect the user to authorize_url

// 3. After the user approves, exchange the code for tokens
let exchange_params = OAuthTokenExchangeParams::new(
    "auth-code-from-callback",
    "https://myapp.com/callback",
    "client-id",
)
.client_secret("client-secret")
.pkce_verifier(&pkce.verifier);
let tokens = auth.oauth_token_exchange(exchange_params).await?;
println!("Access token: {}", tokens.access_token);

// 4. Refresh tokens
let new_tokens = auth.oauth_token_refresh(
    "client-id",
    tokens.refresh_token.as_deref().unwrap(),
    Some("client-secret"),
).await?;

// 5. Revoke access: the signed-in *user* revokes their grant for this client
//    (Supabase Auth has no RFC 7009 /oauth/revoke endpoint)
auth.oauth_revoke_grant(&session.access_token, "client-id").await?;

// ── Discovery & Verification ─────────────────────────────

// Fetch OIDC configuration
let config = auth.oauth_get_openid_configuration().await?;
println!("Issuer: {}", config.issuer);
println!("Token endpoint: {}", config.token_endpoint);

// Fetch JWKS for token signature verification
let jwks = auth.oauth_get_jwks().await?;
for key in &jwks.keys {
    println!("Key: {} ({})", key.kid.as_deref().unwrap_or("?"), key.kty);
}

// Fetch user info with an access token
let userinfo = auth.oauth_get_userinfo(&tokens.access_token).await?;
println!("Subject: {}", userinfo["sub"]);
```

### Third-party OAuth clients (managed grant)

An app that is an OAuth client of a Supabase project holds a refresh token per user grant, and GoTrue rotates it on every refresh: two concurrent refreshes, a rotated token lost in a crash, or a stale token sent again end the grant. `ManagedOAuthGrant` handles that: `access_token()` returns a token valid for at least the refresh margin (60 s by default), refreshing single-flight however many tasks ask; new tokens are persisted (your callback, or a `SessionStore`) **before** they are used; a refresh token the server rejects for good (`refresh_token_already_used`, `refresh_token_not_found`, `invalid_grant`, `invalid_client`, ...) moves the grant to revoked, and every call then fails with `AuthError::GrantRevoked` without a request until `set_tokens()`.

```rust
use std::time::Duration;
use supabase_client_sdk::prelude::*;

let auth = client.auth()?;
let params = OAuthTokenExchangeParams::new(&code, "https://myapp.com/callback", "client-id")
    .client_secret("client-secret")
    .pkce_verifier(&pkce.verifier);

let grant = ManagedOAuthGrant::from_code_exchange(&auth, params)
    .await?
    // Awaited before new tokens are handed out; a failure fails that call
    // and the tokens are saved again on the next one.
    .persist(|tokens: OAuthTokens| async move { db.save_tokens(&tokens).await })
    .refresh_margin(Duration::from_secs(60))
    .auto_refresh(false) // default: refresh on demand only
    .build()?;

let token = grant.access_token().await?;   // fresh; refreshed if needed
grant.invalidate();                        // after a 401: next call refreshes

let mut changes = grant.on_change();       // TokenRefreshed(tokens) / Revoked { reason }

// Next start: resume from what you saved.
let grant = ManagedOAuthGrant::builder_for(&auth, "client-id")
    .client_secret("client-secret")
    .tokens(saved_tokens)
    .build()?;
```

The client authenticates with `OAuthClientAuth::Basic` (`client_secret_basic`, GoTrue's default registration) when a secret is set and `OAuthClientAuth::None` without one; set `.client_auth(OAuthClientAuth::Post)` for a client registered with `client_secret_post` (`CreateOAuthClientParams::token_endpoint_auth_method`, `OAuthClient::client_auth()`). A rejected client authentication (`invalid_credentials`, `invalid_client`, a 401) fails with `AuthError::OAuthClientAuthFailed`: the grant keeps its tokens and is not revoked, but nothing retries on its own (auto-refresh pauses) until the next `access_token()`, `invalidate()` or `set_tokens()`.

GoTrue's OAuth server has no token revocation endpoint for clients, so there is no `grant.revoke()`: the user ends a grant with `auth.oauth_revoke_grant(user_access_token, client_id)`, and the grant then becomes revoked on its next refresh.

The stateless functions keep sending the credentials in the form body; use `oauth_token_refresh_with_client_auth(.., OAuthClientAuth::Basic)` and `OAuthTokenExchangeParams::client_auth(..)` for a `client_secret_basic` client.

The stateless `auth.oauth_token_refresh(..)` also refuses, with `AuthError::RefreshTokenAlreadyUsed` and without a request, a refresh token that the same client already rotated (stricter than GoTrue's short reuse window on purpose: the caller already has the newer tokens).

### Realtime (WebSocket)

Requires the `realtime` feature.

```rust
use supabase_client_sdk::prelude::*;
use serde_json::json;

let realtime = client.realtime()?;
// Optional since 0.6.0: `subscribe()` opens the connection itself, like
// realtime-js. Opt out with `RealtimeConfig::with_auto_connect(false)`.
realtime.connect().await?;

// Listen for database changes
let channel = realtime.channel("db-changes")
    .on_postgres_changes(
        PostgresChangesEvent::Insert,
        PostgresChangesFilter::new("public", "messages"),
        |payload| println!("New row: {:?}", payload.record),
    )
    .subscribe(|status, _err| {
        println!("Status: {status}");
    })
    .await?;

// Broadcast messages between clients
let chat = realtime.channel("chat-room")
    .on_broadcast("new-message", |payload| {
        println!("Message: {payload}");
    })
    .broadcast_self(true)
    .subscribe(|_, _| {})
    .await?;

chat.send_broadcast("new-message", json!({"text": "hello"})).await?;

// Presence tracking
let room = realtime.channel("room-1")
    .on_presence_sync(|state| println!("State: {state:?}"))
    .on_presence_join(|key, metas| println!("{key} joined: {metas:?}"))
    .on_presence_leave(|key, metas| println!("{key} left: {metas:?}"))
    .subscribe(|_, _| {})
    .await?;

room.track(json!({"user": "alice", "online_at": "2024-01-01"})).await?;

// Cleanup
realtime.remove_all_channels().await?;
realtime.disconnect().await?;
```

### Storage

Requires the `storage` feature.

```rust
use supabase_client_sdk::prelude::*;

let storage = client.storage()?;

// Bucket management
storage.create_bucket("photos", BucketOptions::new().public(true)).await?;
let buckets = storage.list_buckets().await?;

// File operations via .from("bucket")
let file_api = storage.from("photos");

// Upload
let data = std::fs::read("photo.png")?;
file_api.upload("folder/photo.png", data, FileOptions::new()
    .content_type("image/png")
    .upsert(true)
).await?;

// Download
let bytes = file_api.download("folder/photo.png").await?;

// List files
let files = file_api.list(Some("folder"), Some(SearchOptions::new()
    .limit(100)
    .sort_by("name", SortOrder::Asc)
)).await?;

// Move, copy, remove
file_api.move_file("old.png", "new.png").await?;
file_api.copy("original.png", "backup.png").await?;
file_api.remove(vec!["old.png"]).await?;

// Signed URLs (time-limited access)
let signed = file_api.create_signed_url("photo.png", 3600).await?;
println!("Signed URL: {}", signed.signed_url);

// Public URL (no HTTP call)
let public_url = file_api.get_public_url("photo.png");

// File metadata
let info = file_api.info("photo.png").await?;
println!("Size: {:?} bytes, Type: {:?}", info.size, info.content_type);

// Check if file exists
let exists = file_api.exists("photo.png").await?;

// Image transforms (resize, quality, format)
let transform = TransformOptions::new()
    .width(200)
    .height(200)
    .resize(ResizeMode::Cover)
    .quality(80);

// Download with transform
let thumb = file_api.download_with_transform("photo.png", &transform).await?;

// Public URL with transform
let url = file_api.get_public_url_with_transform("photo.png", &transform);

// Signed URL with transform
let signed = file_api.create_signed_url_with_transform("photo.png", 3600, &transform).await?;

// Cleanup
storage.empty_bucket("photos").await?;
storage.delete_bucket("photos").await?;
```

### Edge Functions

Requires the `functions` feature.

```rust
use supabase_client_sdk::prelude::*;
use serde_json::json;

let functions = client.functions()?;

// Basic JSON invocation (default: POST)
let response = functions.invoke("hello", InvokeOptions::new()
    .body(json!({"name": "World"}))
).await?;
let data: serde_json::Value = response.json()?;

// GET request
let response = functions.invoke("get-data", InvokeOptions::new()
    .method(HttpMethod::Get)
).await?;

// Custom headers + region
let response = functions.invoke("hello", InvokeOptions::new()
    .body(json!({"name": "World"}))
    .header("x-custom", "value")
    .region(FunctionRegion::UsEast1)
).await?;

// Binary body/response
let response = functions.invoke("process", InvokeOptions::new()
    .body_bytes(raw_bytes)
).await?;
let output = response.bytes();

// Override authorization (e.g., user JWT)
let response = functions.invoke("protected", InvokeOptions::new()
    .authorization(format!("Bearer {}", user_jwt))
).await?;

// Response accessors
response.status();           // u16
response.json::<T>()?;       // deserialize JSON
response.text()?;            // UTF-8 string
response.bytes();            // &[u8]
response.content_type();     // Option<&str>
response.header("x-foo");   // case-insensitive lookup
```

## Examples

Runnable examples are provided in `crates/supabase-client-sdk/examples/`. Each example works against a local Supabase instance (`supabase start`).

```bash
# Query basics: SELECT, INSERT, UPDATE, DELETE, UPSERT with filters
cargo run --example query_basics -p supabase-client-sdk

# Typed queries with #[derive(Table)]
cargo run --example typed_queries -p supabase-client-sdk

# Advanced: CSV output, count options, RPC rollback, EXPLAIN, HEAD
cargo run --example advanced_queries -p supabase-client-sdk

# Authentication: sign-up, sign-in, sessions, JWT claims, admin ops
cargo run --example auth -p supabase-client-sdk --features auth

# Realtime: broadcast, postgres changes, presence
cargo run --example realtime -p supabase-client-sdk --features realtime

# Storage: bucket CRUD, upload/download, signed URLs, image transforms
cargo run --example storage -p supabase-client-sdk --features storage

# Edge Functions: JSON/binary invocation, custom headers
cargo run --example functions -p supabase-client-sdk --features functions

# Full SDK demo: all features in one example
cargo run --example full_client -p supabase-client-sdk --features full

# WASM usage from JavaScript (see example HTML file)
wasm-pack build crates/supabase-client-wasm --target web --out-dir ../../pkg
```

## Architecture

This project is a Cargo workspace with the following crates:

| Crate | Description |
|-------|-------------|
| `supabase-client-sdk` | Facade crate with feature-gated re-exports and prelude |
| `supabase-client-core` | `SupabaseClient`, `SupabaseConfig`, connection pool, error types |
| `supabase-client-query` | Query builder, filters, modifiers, RPC |
| `supabase-client-derive` | `#[derive(Table)]` proc macro |
| `supabase-client-auth` | GoTrue auth HTTP client via reqwest |
| `supabase-client-realtime` | WebSocket realtime client via tokio-tungstenite |
| `supabase-client-storage` | Object storage HTTP client via reqwest |
| `supabase-client-functions` | Edge Functions HTTP client via reqwest |
| `supabase-client-graphql` | GraphQL (pg_graphql) client via reqwest |
| `supabase-client-wasm` | WASM/JavaScript bindings via wasm-bindgen |

Each sub-crate provides an extension trait on `SupabaseClient`:
- `SupabaseClientQueryExt` - `.from()`, `.from_typed()`, `.rpc()`
- `SupabaseClientAuthExt` - `.auth()`
- `SupabaseClientRealtimeExt` - `.realtime()`
- `SupabaseClientStorageExt` - `.storage()`
- `SupabaseClientFunctionsExt` - `.functions()`
- `SupabaseClientGraphqlExt` - `.graphql()`

## WASM / JavaScript / TypeScript

All crates compile for `wasm32-unknown-unknown`. A dedicated `supabase-client-wasm` crate provides `#[wasm_bindgen]` bindings with auto-generated TypeScript declarations.

### Building the WASM package

```bash
# Install wasm-pack if you haven't already
cargo install wasm-pack

# Build both browser and Node.js targets
make wasm

# Or build individually:
make wasm-web   # Browser (ES modules)  → pkg/web/
make wasm-node  # Node.js (CommonJS)    → pkg/node/

# Clean WASM output
make clean-wasm
```

This generates:

```
pkg/
  web/
    supabase_client_wasm.js         # ES module glue code
    supabase_client_wasm.d.ts       # TypeScript declarations
    supabase_client_wasm_bg.wasm    # WASM binary
    package.json                    # npm package metadata (type: "module")
  node/
    supabase_client_wasm.js         # CommonJS glue code
    supabase_client_wasm.d.ts       # TypeScript declarations
    supabase_client_wasm_bg.wasm    # WASM binary
    package.json                    # npm package metadata (CommonJS)
```

> **Node.js note:** The `--target nodejs` build generates CommonJS wrappers that load the WASM binary via Node.js `fs` APIs. The WASM module itself uses Web APIs internally (`fetch`, `WebSocket`). Node.js 18+ provides native `fetch` support; for older versions you may need a polyfill such as `undici`.

### WASM API Reference

The WASM bindings expose a thin, JS-friendly wrapper around the full Rust SDK. Method names are camelCase like supabase-js, values cross the boundary as plain objects, and errors are JS `Error` objects with `name`, `message` and, for API errors, `status` / `code`. The generated `.d.ts` has the full signatures. Each class maps to a sub-client:

**`WasmSupabaseClient`** — main entry point

| Method | Description |
|--------|-------------|
| `new WasmSupabaseClient(url, key)` / `withOptions(url, key, options)` | Create a new client |
| `from(table)` | Fluent PostgREST query builder (`select`, `insert`, `upsert`, `update`, `delete` + filters/modifiers + `execute()`) |
| `rpc(fnName, params?, options?)` | Call a Postgres function (returns a filterable/modifiable builder) |
| `fromSelect(table, columns)` | Shorthand SELECT query — returns rows |
| `fromInsert(table, data)` | Shorthand INSERT of a single row (object) |
| `fromUpdate(table, data, column, value)` | Shorthand UPDATE rows matching `column = value` |
| `fromDelete(table, column, value)` | Shorthand DELETE rows matching `column = value` |
| `setAccessToken(token)` / `getAccessToken()` | Set or read the shared user JWT |
| `auth()` | Get the `WasmAuthClient` |
| `realtime()` | Get the `WasmRealtimeClient` |
| `storage()` | Get the `WasmStorageClient` |
| `functions()` | Get the `WasmFunctionsClient` |
| `graphql()` | Get the `WasmGraphqlClient` |

Every `auth()`, `realtime()`, ... call returns a handle to the same sub-client, so the session (and the realtime connection) is shared.

**`WasmAuthClient`** — authentication

| Method | Description |
|--------|-------------|
| `signUp(email, password)` | Email/password sign-up — resolves to `{ user, session }` |
| `signInWithPassword(email, password)` | Email/password sign-in — resolves to the session |
| `signInAnonymously()` | Anonymous sign-in — resolves to the session |
| `signInWithOtp(email)` / `verifyOtp(params, options?)` | Send and verify magic link / email / SMS OTPs |
| `getSession()` / `initialize()` | Current session (refreshed first if about to expire), or `null` |
| `setSession({ access_token, refresh_token })` | Validate saved tokens with GoTrue and store the session |
| `refreshSession()` | Refresh the current session |
| `signOut()` | Sign out the current user |
| `getUser(accessToken?)` / `updateUser(attrs, options?)` | Fetch or update the signed-in user |
| `onAuthStateChange(callback)` | Subscribe to auth events (`INITIAL_SESSION`, `SIGNED_IN`, `SIGNED_OUT`, ...) |
| `startAutoRefresh()` / `stopAutoRefresh()` / `isAutoRefreshRunning()` | Control background token refresh |
| `resetPasswordForEmail(email, options?)` | Send a password reset email |
| `getOAuthUrl(provider, options?)` / `exchangeCodeForSession(code, verifier?)` | OAuth sign-in URL and PKCE code exchange |

**`WasmRealtimeClient`** / **`WasmRealtimeChannelBuilder`** / **`WasmRealtimeChannel`** — WebSocket realtime

| Method | Description |
|--------|-------------|
| `connect()` / `disconnect()` / `isConnected()` | Manage the WebSocket connection |
| `setAuth(token)` / `clearAuth()` | Override or reset the realtime access token |
| `channel(name, options?)` | Create a channel builder (`onBroadcast`, `onPostgresChanges`, `onPresenceSync`, `onPresenceJoin`, `onPresenceLeave`, `onSystem`, `subscribe`) |
| `sendBroadcast(event, payload)` / `httpSend(event, payload)` | Send broadcast messages on a channel (WS or HTTP) |
| `track(payload)` / `untrack()` / `presenceState()` | Track and read channel presence state |
| `updateAccessToken(token)` / `unsubscribe()` | Refresh a channel token or leave the channel |
| `removeChannel(channel)` / `removeAllChannels()` / `channels()` | Manage registered channels on the client |
| `broadcast(topic, event, payload)` | One-off HTTP broadcast without joining a channel |

**`WasmStorageClient`** / **`WasmStorageBucket`** — object storage

| Method | Description |
|--------|-------------|
| `listBuckets()`, `getBucket(id)`, `createBucket(id, options)`, `updateBucket(id, options)`, `emptyBucket(id)`, `deleteBucket(id)` | Bucket management |
| `setAuth(token)` / `clearAuth()` | Override the token for this client |
| `from(bucket)` | Get a `WasmStorageBucket` |
| `upload(path, data, options)`, `update(...)`, `download(path, options?)` | Upload/replace (`Uint8Array`) and download (with optional image transforms) |
| `list(path, options)`, `listV2(options?)`, `info(path, options?)`, `exists(path)`, `move(from, to)`, `copy(from, to)`, `remove(paths)` | File operations |
| `createSignedUrl(path, expiresIn, options?)`, `createSignedUrls(paths, expiresIn, options?)`, `getPublicUrl(path, options?)`, `tryGetPublicUrl(path, options?)` | Signed and public URLs |
| `createSignedUploadUrl(path, options?)`, `uploadToSignedUrl(path, token, data, options)` | Signed uploads |

**`WasmFunctionsClient`** — edge functions

| Method | Description |
|--------|-------------|
| `invoke(functionName, { body, headers, method, region, timeout })` | Invoke a function; JSON responses come back parsed, text as a string, anything else as a `Uint8Array` |
| `setAuth(token)` / `clearAuth()` | Override the token for this client |

**`WasmGraphqlClient`** — pg_graphql

| Method | Description |
|--------|-------------|
| `execute(query, variables, operationName?)` | Run a query — resolves to `{ data, errors }` |
| `setAuth(token)` / `clearAuth()` | Override the token for this client |

### Session persistence (browsers)

Since 0.6.0 a browser session persists to `localStorage` by default (like supabase-js `createClient`) and is synced across tabs through a `BroadcastChannel`; without `localStorage` (Node.js, workers) it stays in memory. On browser construction, the persisted session is loaded eagerly so immediate queries, storage, functions, GraphQL and realtime calls run as the signed-in user without requiring a prior `client.auth()` call. Tune it with `WasmSupabaseClient.withOptions(url, key, { auth: { persistSession, autoRefreshToken, crossTab } })`: `persistSession: false` keeps the session in memory, `autoRefreshToken: false` turns off background refresh, and `crossTab` defaults to on when the session is persisted in `localStorage`. See [`crates/supabase-client-wasm/README.md`](crates/supabase-client-wasm/README.md#session-persistence-and-cross-tab-sync).

### Usage from JavaScript/TypeScript

```typescript
import init, { WasmSupabaseClient } from './pkg/supabase_client_wasm.js';

await init();

const client = new WasmSupabaseClient(
  'https://your-project.supabase.co',
  'your-anon-key'
);

// ── Query (CRUD) ───────────────────────────────────────────
const rows = await client.fromSelect('cities', '*');
console.log('Cities:', rows);

await client.fromInsert('cities', { name: 'Tokyo', country_id: 1 });
await client.fromUpdate('cities', { name: 'New Tokyo' }, 'id', '1');
await client.fromDelete('cities', 'id', '1');

// ── Auth ───────────────────────────────────────────────────
const auth = client.auth();

// Sign in (email/password or anonymous)
const session = await auth.signInWithPassword('user@example.com', 'password');
console.log('Access token:', session.access_token);

const anonSession = await auth.signInAnonymously();

// Session management
const current = await auth.getSession();   // Session or null
await auth.refreshSession();
// Restore saved tokens (validated with GoTrue, like supabase-js setSession)
await auth.setSession({
  access_token: saved.access_token,
  refresh_token: saved.refresh_token,
});

// User info
const user = await auth.getUser();          // the current session's user
console.log('User ID:', user.id);

// OAuth
const githubUrl = await auth.getOAuthUrl('github');
// → redirect the user to githubUrl

// Password reset & sign-out
await auth.resetPasswordForEmail('user@example.com');
await auth.signOut();

// ── Realtime ───────────────────────────────────────────────
const realtime = client.realtime();
await realtime.connect();
console.log('Connected:', realtime.isConnected());
await realtime.disconnect();

// ── Storage ────────────────────────────────────────────────
const storage = client.storage();
const buckets = await storage.listBuckets();
const avatars = storage.from('avatars');
await avatars.upload('me.png', pngBytes, { contentType: 'image/png', upsert: true });
const url = await avatars.createSignedUrl('me.png', 60);

// ── Edge Functions ─────────────────────────────────────────
const functions = client.functions();
const result = await functions.invoke('hello', { body: { name: 'World' } });
console.log('Function result:', result);

// ── GraphQL ────────────────────────────────────────────────
const { data, errors } = await client.graphql().execute('query { __typename }', null);

// ── Errors ─────────────────────────────────────────────────
try {
  await auth.signInWithPassword('user@example.com', 'wrong');
} catch (err) {
  console.log(err.name, err.status, err.code); // "AuthApiError" 400 "invalid_credentials"
}
```

> **Note:** The WASM bindings (`supabase-client-wasm`) are a thin JS-friendly wrapper that exposes a subset of the full Rust SDK through `wasm_bindgen`. If you're building a Rust application targeting WASM, you can use the full SDK directly (see below) and get access to all features, filters, modifiers, and typed queries — not just the simplified JS API.

### Using in Rust WASM projects

You can also use the SDK directly in Rust code compiled to WASM (without the JS bindings crate):

```toml
[dependencies]
supabase-client-sdk = { version = "0.6", features = ["full"] }
```

On wasm32, `SupabaseClient::new` (and `ClientBuilder::build`) refuses a `service_role` / `sb_secret_` key,
since anything shipped to a browser is readable by its users. Use the anon or
publishable key there.

The platform abstraction layer automatically uses browser-compatible APIs (`fetch` via `reqwest`, `web_sys::WebSocket`, `gloo-timers`) when targeting `wasm32-unknown-unknown`.

## Configuration

```rust
// REST-only (default) — no database connection needed
let client = SupabaseClient::builder("https://your-project.supabase.co", "your-anon-key")
    .schema("public")                        // default schema, "public" unless set
    .timeout(Duration::from_secs(30))        // total per-request timeout (none by default)
    .connect_timeout(Duration::from_secs(5)) // TCP connect timeout (10 s by default, native)
    .header("x-my-app", "1.0")               // global headers; a request's own headers win
    .retry(RetryConfig::new().max_retries(3)) // see "Retries" below
    .build()?;
```

```rust
// With direct SQL (requires `direct-sql` feature)
let client = SupabaseClient::builder("https://your-project.supabase.co", "your-anon-key")
    .database_url("postgres://user:pass@host/db")
    .pool_config(PoolConfig::new().max_connections(10))
    .connect()
    .await?;
```

`SupabaseConfig::new(url, key).schema(..)` plus `SupabaseClient::new(config)` /
`SupabaseClient::with_database(config)` still work for the default HTTP options.
Every request carries an `X-Client-Info: supabase-rust/<version>` header.

- `.http_client(reqwest::Client)` — use your own `reqwest::Client` (proxies,
  custom TLS roots). Build it from `supabase_client_sdk::http::client_builder()`
  to keep the same-origin redirect policy and the connect timeout; the global
  headers, the request timeout and the retry policy are added per request
  either way.
- `.auth_options(AuthClientOptions)` (`auth` feature) — session store, storage
  key and flow type of the auth client returned by `client.auth()`.

All service clients created from the `SupabaseClient` (`client.from(..)`,
`client.auth()`, `client.storage()`, `client.functions()`, `client.graphql()`,
`client.realtime()`) share its connection pool, timeout and global headers. The
standalone constructors (`StorageClient::new(url, key)`, ...) build their own.

### Global `apikey` / `Authorization` headers (third-party auth)

As in supabase-js (`fetchWithAuth`), PostgREST queries (including RPC, CSV and
GeoJSON), Storage and Edge Functions only add their own `apikey` and
`Authorization` headers when no global header of that name is set:

| Global `Authorization` | Signed-in user | `Authorization` sent |
| --- | --- | --- |
| set | any | the global value |
| not set | yes | `Bearer <user access token>` |
| not set | no | `Bearer <API key>` |

`apikey` is the client's API key unless a global `apikey` header is set. So a
third-party auth JWT (Clerk, Auth0, Firebase, ...) set once on the builder
reaches every one of those requests, even when a Supabase Auth session is also
present:

```rust
let client = SupabaseClient::builder(url, anon_key)
    .header("Authorization", format!("Bearer {third_party_jwt}"))
    .build()?;
```

Explicit overrides still win over a global `Authorization`: Storage and
Functions `set_auth(..)`, and `InvokeOptions::authorization(..)`. GraphQL and
Realtime HTTP broadcast requests keep sending their own `apikey` /
`Authorization` (realtime-js does the same; supabase-js has no GraphQL client).

### Retries

Idempotent PostgREST requests (`GET` / `HEAD` / `OPTIONS`: selects,
`count().head()`, `rpc_get`) are retried on a `503` or `520` response and on
network errors (connection refused or reset, DNS failure, ...), as in
supabase-js: 3 retries by default, with exponential backoff from a 1 s base
delay capped at 30 s, honouring `Retry-After` (in seconds), and an
`X-Retry-Count` header on each retry. Unlike supabase-js, the backoff is
jittered, a `Retry-After` delay is capped at the max delay, and a request that
hits the client's timeout is not retried. Mutations and the other services are
never retried.

```rust
let client = SupabaseClient::builder(url, key)
    .retry(RetryConfig::new().max_retries(5).base_delay(Duration::from_millis(200)))
    .build()?;
// or RetryConfig::disabled() to turn it off for the client

// Per query:
client.from("cities").select("*").no_retry().execute().await;
```

### Observability

Request entry points open `tracing` spans (`postgrest.request`,
`auth.sign_in_with_password`, `storage.upload`, `functions.invoke`,
`graphql.execute`, ...) with the method, table / function / bucket name and
response status. Tokens, request bodies and query values are never logged.

### Acting as the signed-in user

`client.auth()` returns an auth client that shares the `SupabaseClient`'s
access-token slot. On sign-in and token refresh it stores the user's JWT
there, and on sign-out it clears it. Every client created from the same
`SupabaseClient` reads the slot, so requests carry
`Authorization: Bearer <user JWT>` (with the project key as `apikey`) and
row-level security applies to the user:

```rust
use supabase_client_sdk::prelude::*;

let auth = client.auth()?;               // create once and keep it
let storage = client.storage()?;
auth.sign_in_with_password_email("user@example.com", "password123").await?;

let rows = client.from("todos").select("*").execute().await; // as the user
let mine = storage.from("avatars").download("me.png").await?;  // as the user

auth.sign_out_current().await?;          // back to the anon key
```

Query builders take the token when they are created; storage, functions and
GraphQL clients read it on every request; realtime channels join with it, and
a refreshed token is pushed to joined channels on the next heartbeat.

For a session obtained elsewhere, call `client.set_access_token(jwt)`;
`set_auth` on the storage, functions, GraphQL and realtime clients (and
`.access_token(jwt)` on a query builder) override the token for a single
client.

## Testing

Tests require a local Supabase instance:

```bash
# Start local Supabase (from project root)
supabase start

# Unit tests only (no Supabase needed; what CI runs)
cargo test --workspace --all-features --lib

# Run all tests (use --test-threads=1 to avoid race conditions)
cargo test --workspace -- --test-threads=1

# REST integration tests (PostgREST backend, default)
cargo test -p supabase-client-query --test rest_integration -- --test-threads=1

# Direct-SQL integration tests (requires direct-sql feature)
cargo test -p supabase-client-sdk --features direct-sql -- --test-threads=1

# Run tests for a specific crate
cargo test -p supabase-client-query
cargo test -p supabase-client-auth
cargo test -p supabase-client-realtime
cargo test -p supabase-client-storage --test integration -- --test-threads=1
cargo test -p supabase-client-functions --test integration -- --test-threads=1
```

The local Supabase instance runs on custom ports (API: 64321, DB: 64322). Integration tests default to these ports and use hardcoded local development keys.

Set `SKIP_REALTIME_TESTS=1` to skip realtime integration tests if the local instance isn't running.

## Coverage

Code coverage is powered by [`cargo-llvm-cov`](https://github.com/taiki-e/cargo-llvm-cov).

```bash
# Print per-file coverage table to stdout
make coverage

# Generate an HTML report in coverage/html/
make coverage-html

# Generate lcov.info for CI (Codecov / Coveralls)
make coverage-lcov
```

## Requirements

- Rust 1.94+
- A C compiler for the default `rustls` TLS backend (see [Installation](#installation))
- Local Supabase CLI (for integration tests)
- PostgreSQL via sqlx 0.9 (only when using the `direct-sql` feature)

## License

Licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT)

at your option.
