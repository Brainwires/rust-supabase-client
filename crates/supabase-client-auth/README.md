# supabase-client-auth

Auth (GoTrue) client for supabase-client.

> **Note:** This crate is part of the [`supabase-client-sdk`](https://crates.io/crates/supabase-client-sdk) workspace. Most users should depend on `supabase-client-sdk` with the `auth` feature rather than using this crate directly.

## Key Features

- **`SupabaseClientAuthExt`** extension trait — adds `.auth()` to `SupabaseClient`
- **`AuthClient`** — full GoTrue HTTP client via reqwest
- Sign-in methods: email/password, phone, OAuth, magic link, OTP, anonymous, Web3 (Ethereum/Solana), SSO (SAML), ID token (external OIDC)
- Session management: `get_session()` (refreshes an expiring session; returns `Result<Option<Session>, _>`), `set_session(access_token, refresh_token)` (validates the tokens like supabase-js; `set_session_unchecked` stores a `Session` as is), `on_auth_state_change()`
- Auto-refresh with configurable intervals via `start_auto_refresh()` (single-flight; never undoes a sign-out)
- The session's access token is shared with the `SupabaseClient`, so other clients built from it act as the user
- Verified JWT claims via `get_claims(jwt)`: RS256/ES256/EdDSA tokens are verified locally against the project's JWKS (cached) with the `jwt-verify` feature, other tokens through `GET /user`; `decode_claims_unverified()` decodes without checking
- MFA: TOTP enroll/challenge/verify, phone factors, AAL detection
- **Admin API**: list/create/update/delete users, MFA factor management
- **OAuth Server**: consent management, grant listing/revocation, client CRUD
- **OAuth Client-Side Flow**: PKCE, token exchange/refresh/revoke, OIDC discovery, JWKS
- **`ManagedOAuthGrant`** for third-party OAuth clients: single-flight refresh against `/oauth/token`, persist-before-use of the rotated tokens (callback or `SessionStore`), terminal errors revoke the grant; the stateless `oauth_token_refresh` refuses a refresh token the client already rotated

## Usage

```rust
use supabase_client_core::{SupabaseClient, SupabaseConfig};
use supabase_client_auth::{Session, SupabaseClientAuthExt};

let client = SupabaseClient::new(SupabaseConfig::new("https://your-project.supabase.co", "your-anon-key"))?;

let auth = client.auth()?;

// Sign in with email/password
let session = auth.sign_in_with_password_email("user@example.com", "password123").await?;
println!("Access token: {}", session.access_token);

// Get current user
let user = auth.get_user(&session.access_token).await?;

// Current session (refreshed first if it is about to expire)
let current: Option<Session> = auth.get_session().await?;

// Verified claims of the current session's access token
let claims = auth.get_claims(None).await?.claims;
```

## Session persistence and sync across tabs/processes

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

## Third-party OAuth clients

```rust
use supabase_client_auth::{ManagedOAuthGrant, OAuthTokens};

let grant = ManagedOAuthGrant::builder_for(&auth, "client-id")
    .client_secret("client-secret") // client_secret_basic by default; .client_auth(..) to change
    .tokens(saved_tokens) // e.g. from `ManagedOAuthGrant::from_code_exchange`
    .persist(|tokens: OAuthTokens| async move { save(&tokens).await }) // before use
    .build()?;
let token = grant.access_token().await?; // refreshed single-flight within 60 s of expiry
```

## Architecture

The session subsystem of `AuthClient` (stored session, single-flight
refresh, spent refresh tokens, lazy storage load, auto-refresh) and
`ManagedOAuthGrant` run on one Sans-IO token state machine: a pure,
synchronous state machine that takes commands, I/O results and the current
time and returns the I/O to perform, driven by one background task per
client that does the HTTP, storage and timer work. Because the machine does
no I/O and reads no clock, it is tested deterministically on a virtual
clock: scenario tests (also run on wasm32 in Node) and a model-based
property test over random interleavings of commands, server answers and
clock jumps. Design notes: `docs/design/auth-sans-io-plan.md`.

## Cargo features

| Feature | Default | Description |
|---------|---------|-------------|
| `rustls` | Yes | TLS via rustls (aws-lc-rs) |
| `native-tls` | No | TLS via the platform library |
| `jwt-verify` | Yes | Local RS256 / ES256 / EdDSA verification in `get_claims` (pure Rust, builds on wasm32); without it `get_claims` always uses `GET /user` |
| `file-store` | No | `FileStore`, a JSON-file `SessionStore` (native only) |

Without `rustls` or `native-tls` a native build has no TLS and can only reach
`http://` URLs.

## License

Licensed under either of [Apache License, Version 2.0](http://www.apache.org/licenses/LICENSE-2.0) or [MIT license](http://opensource.org/licenses/MIT) at your option.
