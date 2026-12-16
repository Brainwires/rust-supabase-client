# supabase-client-ssr

Cookie-based SSR authentication for Rust web applications, wire-compatible with `@supabase/ssr`.

## Features

- **`CookieSessionStore`** implementing `supabase_client_auth::SessionStore` with `@supabase/ssr`-compatible `base64-` encoding, 4 KB chunking (`sb-<ref>-auth-token.0`, `.1`, …), and stale-chunk expiration.
- **Secure defaults**: `HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=400d` (or `CookieOptions::dev_localhost()` for local HTTP).
- **PKCE `/auth/callback` helper** with open-redirect protection (`validate_next_redirect`).
- **Optional framework integrations**:
  - `axum`: `SupabaseSsrLayer`, `ServerSupabaseClient`, `SupabaseUser`, `OptionalSupabaseUser`, `pkce_callback_handler`
  - `actix`: `SupabaseSsrMiddleware`, `ActixSupabaseClient`, `ActixSupabaseUser`, `ActixOptionalSupabaseUser`
  - `leptos` / `dioxus`: `ServerFnContext` + `HydrationSession` helpers for fullstack SSR + WASM hydration

## Quick Example (Axum)

```rust,no_run
use axum::{routing::get, Router};
use supabase_client_core::SupabaseConfig;
use supabase_client_ssr::axum::{
    pkce_callback_handler, OptionalSupabaseUser, SupabaseSsrLayer, SupabaseUser,
};

async fn profile(SupabaseUser(user): SupabaseUser) -> String {
    format!("Hello, {}!", user.email.unwrap_or_default())
}

async fn home(OptionalSupabaseUser(user): OptionalSupabaseUser) -> String {
    match user {
        Some(u) => format!("Signed in as {}", u.id),
        None => "Anonymous visitor".to_string(),
    }
}

fn app(config: SupabaseConfig) -> Router {
    Router::new()
        .route("/", get(home))
        .route("/profile", get(profile))
        .route("/auth/callback", get(pkce_callback_handler))
        .layer(SupabaseSsrLayer::new(config))
}
```
