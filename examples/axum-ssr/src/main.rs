//! Axum SSR starter app with cookie-based PKCE authentication, automatic
//! session refresh middleware, protected routes, and RLS-backed PostgREST queries.

use axum::extract::Form;
use axum::response::{Html, Redirect};
use axum::routing::{get, post};
use axum::Router;
use serde::Deserialize;
use supabase_client_sdk::auth::OAuthProvider;
use supabase_client_sdk::prelude::*;
use supabase_client_ssr::axum::{
    pkce_callback_handler, OptionalSupabaseUser, SupabaseSsrLayer, SupabaseUser,
};
use supabase_client_ssr::{ServerClientOptions, ServerSupabaseClient};

#[derive(Deserialize)]
struct LoginForm {
    email: String,
    password: String,
}

async fn index(OptionalSupabaseUser(user): OptionalSupabaseUser) -> Html<String> {
    match user {
        Some(u) => Html(format!(
            "<h1>Welcome, {}</h1><p><a href=\"/dashboard\">Dashboard</a> · \
             <form method=\"post\" action=\"/logout\"><button>Sign out</button></form></p>",
            u.email.unwrap_or_else(|| u.id.to_string())
        )),
        None => Html(
            "<h1>Supabase Axum SSR Starter</h1>\
             <form method=\"post\" action=\"/login\">\
               <input name=\"email\" type=\"email\" placeholder=\"Email\" required />\
               <input name=\"password\" type=\"password\" placeholder=\"Password\" required />\
               <button type=\"submit\">Sign in</button>\
             </form>\
             <p><a href=\"/auth/oauth/github\">Sign in with GitHub (PKCE)</a></p>"
                .to_string(),
        ),
    }
}

async fn login(
    ssr: ServerSupabaseClient,
    Form(form): Form<LoginForm>,
) -> Result<Redirect, supabase_client_ssr::SsrError> {
    ssr.auth()
        .sign_in_with_password(SignInWithPasswordParams::email(&form.email, &form.password))
        .await?;
    Ok(Redirect::to("/dashboard"))
}

async fn oauth_github(ssr: ServerSupabaseClient) -> Result<Redirect, supabase_client_ssr::SsrError> {
    let url = ssr
        .auth()
        .get_oauth_sign_in_url(
            OAuthProvider::GitHub,
            Some("http://localhost:3000/auth/callback?next=/dashboard"),
            None,
        )
        .await?;
    Ok(Redirect::to(&url))
}

async fn logout(ssr: ServerSupabaseClient) -> Result<Redirect, supabase_client_ssr::SsrError> {
    let _ = ssr.auth().sign_out_current().await;
    Ok(Redirect::to("/"))
}

/// Protected route: `SupabaseUser` verifies the JWT via GoTrue and rejects
/// unauthenticated requests with `401 Unauthorized`. `ssr.client()` carries
/// the verified user's JWT so RLS policies apply automatically.
async fn dashboard(
    SupabaseUser(user): SupabaseUser,
    ssr: ServerSupabaseClient,
) -> Result<Html<String>, supabase_client_ssr::SsrError> {
    let notes = ssr
        .client()
        .from("notes")
        .select("id,title")
        .limit(20)
        .execute()
        .await
        .into_result()?;
    Ok(Html(format!(
        "<h1>Dashboard ({})</h1><p>Loaded {} RLS-protected notes.</p><p><a href=\"/\">Home</a></p>",
        user.email.unwrap_or_else(|| user.id.to_string()),
        notes.len()
    )))
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();

    let url = std::env::var("SUPABASE_URL").expect("SUPABASE_URL must be set");
    let key = std::env::var("SUPABASE_ANON_KEY").expect("SUPABASE_ANON_KEY must be set");
    let config = SupabaseConfig::new(url, key);

    // Use `ServerClientOptions::new()` (Secure=true) in production HTTPS!
    let options = ServerClientOptions::dev_localhost();

    let app = Router::new()
        .route("/", get(index))
        .route("/login", post(login))
        .route("/logout", post(logout))
        .route("/auth/oauth/github", get(oauth_github))
        .route("/auth/callback", get(pkce_callback_handler))
        .route("/dashboard", get(dashboard))
        .layer(SupabaseSsrLayer::with_options(config, options));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000")
        .await
        .unwrap();
    println!("Listening on http://127.0.0.1:3000");
    axum::serve(listener, app).await.unwrap();
}
