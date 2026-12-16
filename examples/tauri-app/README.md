# Tauri Desktop Starter (`KeyringStore` + PKCE Deep-Link OAuth)

Demonstrates native OS credential storage for Rust desktop apps & CLIs using `supabase-client-sdk` with the `keyring-store` feature:
- `KeyringStore::new("com.example.tauri-supabase")` stores sessions and PKCE verifiers in macOS Keychain, Windows Credential Manager, or Linux Secret Service.
- Restores the persisted session and starts background token auto-refresh on app startup (`auth.initialize()` + `auth.start_auto_refresh()`).
- Handles `myapp://auth/callback?code=...` deep-link OAuth redirects via `auth.handle_redirect_url(...)`.
