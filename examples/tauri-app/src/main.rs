//! Tauri desktop app starter demonstrating OS keychain persistence via
//! `KeyringStore` (macOS Keychain / Windows Credential Manager / Linux Secret
//! Service) and PKCE deep-link OAuth callbacks (`myapp://auth/callback`).

use std::sync::Arc;

use supabase_client_sdk::auth::OAuthProvider;
use supabase_client_sdk::prelude::*;
use tauri::{Manager, State};

struct AppState {
    supabase: SupabaseClient,
}

#[tauri::command]
async fn start_oauth_login(state: State<'_, AppState>, provider: String) -> Result<String, String> {
    let auth = state.supabase.auth().map_err(|e| e.to_string())?;
    // Stores the PKCE verifier inside the OS Keychain via KeyringStore.
    auth.get_oauth_sign_in_url(
        OAuthProvider::Custom(provider),
        Some("myapp://auth/callback"),
        None,
    )
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn handle_deep_link_callback(
    state: State<'_, AppState>,
    callback_url: String,
) -> Result<String, String> {
    let auth = state.supabase.auth().map_err(|e| e.to_string())?;
    match auth
        .handle_redirect_url(&callback_url)
        .await
        .map_err(|e| e.to_string())?
    {
        RedirectUrlOutcome::Session(session) => {
            Ok(session.user.email.unwrap_or_else(|| session.user.id.to_string()))
        }
        RedirectUrlOutcome::EmailChangePending { message } => Ok(message),
        RedirectUrlOutcome::NotAuthRedirect => Err("Not a Supabase auth redirect URL".to_string()),
    }
}

#[tauri::command]
async fn get_signed_in_email(state: State<'_, AppState>) -> Result<Option<String>, String> {
    let auth = state.supabase.auth().map_err(|e| e.to_string())?;
    let session = auth.get_session().await.map_err(|e| e.to_string())?;
    Ok(session.and_then(|s| s.user.email))
}

#[tauri::command]
async fn sign_out(state: State<'_, AppState>) -> Result<(), String> {
    let auth = state.supabase.auth().map_err(|e| e.to_string())?;
    auth.sign_out_current().await.map_err(|e| e.to_string())
}

pub fn run() {
    let url = std::env::var("SUPABASE_URL").expect("SUPABASE_URL must be set");
    let key = std::env::var("SUPABASE_ANON_KEY").expect("SUPABASE_ANON_KEY must be set");

    let keyring = Arc::new(KeyringStore::new("com.example.tauri-supabase"));
    let supabase = SupabaseClient::builder(url, key)
        .auth_options(
            AuthClientOptions::new()
                .storage(keyring)
                .flow_type(FlowType::Pkce),
        )
        .build()
        .expect("build SupabaseClient");

    tauri::Builder::default()
        .plugin(tauri_plugin_deep_link::init())
        .manage(AppState { supabase })
        .setup(|app| {
            let handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                let state = handle.state::<AppState>();
                if let Ok(auth) = state.supabase.auth() {
                    // Restore persisted session from OS Keychain on startup.
                    let _ = auth.initialize().await;
                    let _ = auth.start_auto_refresh();
                }
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            start_oauth_login,
            handle_deep_link_callback,
            get_signed_in_email,
            sign_out
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

fn main() {
    run();
}
