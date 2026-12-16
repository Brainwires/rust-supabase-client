# Leptos Fullstack SSR + WASM Hydration Starter

Shows how to wire `supabase-client-ssr` (`leptos` feature) inside Leptos `#[server]` functions:
1. Extract incoming `http::HeaderMap` and call `supabase_client_ssr::leptos::server_fn_client(...)`.
2. Flush refreshed `Set-Cookie` headers through Leptos `ResponseOptions`.
3. Return a verified `HydrationSession` and hand its short-lived access token to the WASM `SupabaseClient` via `supabase_client_ssr::leptos::hydrate_browser_client(...)` while keeping `HttpOnly` refresh cookies strictly server-side.
