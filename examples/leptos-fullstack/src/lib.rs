//! Leptos fullstack SSR + WASM hydration starter using `supabase-client-ssr`.

use leptos::prelude::*;
use supabase_client_ssr::HydrationSession;

#[server(GetHydrationSession, "/api")]
pub async fn get_hydration_session() -> Result<Option<HydrationSession>, ServerFnError> {
    use leptos_axum::ResponseOptions;
    use supabase_client_sdk::SupabaseConfig;
    use supabase_client_ssr::{leptos::server_fn_client, ServerClientOptions};

    let req_headers: http::HeaderMap = leptos_axum::extract().await?;
    let response_opts = expect_context::<ResponseOptions>();

    let config = SupabaseConfig::new(
        std::env::var("SUPABASE_URL").expect("SUPABASE_URL"),
        std::env::var("SUPABASE_ANON_KEY").expect("SUPABASE_ANON_KEY"),
    );
    let ctx = server_fn_client(config, &req_headers, ServerClientOptions::dev_localhost())
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))?;

    // Flush any refreshed Set-Cookie headers onto the outgoing HTTP response.
    for cookie in ctx
        .set_cookie_headers()
        .map_err(|e| ServerFnError::new(e.to_string()))?
    {
        if let Ok(val) = http::HeaderValue::from_str(&cookie) {
            response_opts.append_header(http::header::SET_COOKIE, val);
        }
    }

    // Pass verified user + optional short-lived JWT (refresh token stays HttpOnly on server).
    ctx.hydration_session(true)
        .await
        .map_err(|e| ServerFnError::new(e.to_string()))
}

#[component]
pub fn App() -> impl IntoView {
    let session_res = Resource::new(|| (), |_| async { get_hydration_session().await });

    view! {
        <main>
            <h1>"Supabase + Leptos Fullstack SSR"</h1>
            <Suspense fallback=move || view! { <p>"Loading session..."</p> }>
                {move || session_res.get().map(|res| match res {
                    Ok(Some(hydration)) => view! {
                        <p>{format!("Signed in as {}", hydration.user.email.unwrap_or_default())}</p>
                    }.into_any(),
                    Ok(None) => view! {
                        <p>"Anonymous visitor — mount /auth/callback via supabase_client_ssr::axum::pkce_callback_handler"</p>
                    }.into_any(),
                    Err(e) => view! { <p>{format!("Error: {e}")}</p> }.into_any(),
                })}
            </Suspense>
        </main>
    }
}
