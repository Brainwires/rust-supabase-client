# Axum SSR Starter (`supabase-client-ssr`)

Demonstrates cookie-based SSR authentication with Axum:
- `SupabaseSsrLayer` automatically parses chunked `@supabase/ssr` cookies, refreshes expiring JWTs, and writes rotated `Set-Cookie` headers on responses.
- `SupabaseUser` and `OptionalSupabaseUser` extractors verify the user via GoTrue.
- `pkce_callback_handler` handles `/auth/callback?code=...&next=...` with open-redirect validation.
- `ServerSupabaseClient::client()` executes RLS-protected PostgREST queries as the signed-in user.

## Run

```bash
export SUPABASE_URL="https://your-project.supabase.co"
export SUPABASE_ANON_KEY="your-anon-key"
cargo run
```
