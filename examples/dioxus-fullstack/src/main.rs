//! Dioxus fullstack `#[server]` + WASM hydration starter using `supabase-client-ssr`.

use dioxus::prelude::*;
use supabase_client_ssr::HydrationSession;

#[server]
async fn get_current_session() -> Result<Option<HydrationSession>, ServerFnError> {
    use dioxus::fullstack::FullstackContext;
    use supabase_client_sdk::SupabaseConfig;
    use supabase_client_ssr::{dioxus::server_fn_client, ServerClientOptions};

    let req_headers: http::HeaderMap = FullstackContext::extract().await?;
    let config = SupabaseConfig::new(
        std::env::var("SUPABASE_URL").expect("SUPABASE_URL"),
        std::env::var("SUPABASE_ANON_KEY").expect("SUPABASE_ANON_KEY"),
    );

    let ctx = server_fn_client(config, &req_headers, ServerClientOptions::dev_localhost())
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))?;

    let mut resp_headers = http::HeaderMap::new();
    ctx.apply_response_cookies(&mut resp_headers)
        .map_err(|e| ServerFnError::new(e.to_string()))?;

    ctx.hydration_session(true)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))
}

#[component]
fn App() -> Element {
    let session = use_server_future(get_current_session)?;

    rsx! {
        main {
            h1 { "Supabase + Dioxus Fullstack SSR" }
            match session.read().as_ref() {
                Some(Ok(Some(hydration))) => rsx! {
                    p { "Signed in as {hydration.user.email.clone().unwrap_or_default()}" }
                },
                Some(Ok(None)) => rsx! {
                    p { "Anonymous visitor" }
                },
                Some(Err(err)) => rsx! {
                    p { "Auth error: {err}" }
                },
                None => rsx! {
                    p { "Loading..." }
                },
            }
        }
    }
}

fn main() {
    dioxus::launch(App);
}
