# Dioxus Fullstack SSR + WASM Hydration Starter

Shows how to use `supabase-client-ssr` (`dioxus` feature) inside Dioxus `#[server]` functions:
1. Extract incoming `http::HeaderMap` and initialize a request-scoped cookie session via `supabase_client_ssr::dioxus::server_fn_client(...)`.
2. Return a verified `HydrationSession` to client components and call `supabase_client_ssr::dioxus::hydrate_client(&client, hydration.as_ref())` to share the user's short-lived JWT across client-side PostgREST/Realtime calls.
