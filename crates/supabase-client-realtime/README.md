# supabase-client-realtime

Realtime WebSocket client for supabase-client.

> **Note:** This crate is part of the [`supabase-client-sdk`](https://crates.io/crates/supabase-client-sdk) workspace. Most users should depend on `supabase-client-sdk` with the `realtime` feature rather than using this crate directly.

## Key Features

- **`SupabaseClientRealtimeExt`** extension trait — adds `.realtime()` to `SupabaseClient`
- **`RealtimeClient`** — Phoenix Channels v1.0.0 protocol over WebSocket
- **Postgres Changes**: listen for INSERT, UPDATE, DELETE events with table/column filters
- **Broadcast**: send/receive ephemeral messages between clients (`"*"` wildcard bindings, optional server acknowledgement, HTTP fallback while the channel is not joined)
- **Presence**: track and sync online user state with join/leave callbacks
- `set_auth()` / `clear_auth()` to update or clear the token on existing connections
- Custom headers for WebSocket handshake via `RealtimeConfig` (native targets only; browser `WebSocket` APIs do not support custom handshake headers, and reserved handshake headers like `Host`/`Upgrade`/`Sec-WebSocket-*` are rejected)
- `subscribe()` connects on its own, like realtime-js (the default since 0.6.0; `RealtimeConfig::with_auto_connect(false)` requires an explicit `connect()` first)
- Automatic heartbeat and auto-reconnect with configurable backoff (forever by default, `ReconnectConfig::max_attempts` to cap); channels rejoin by themselves after `phx_error` or a join timeout
- `system` message callbacks (`on_system`); a dropped client closes its socket and stops its tasks
- Works on both native (tokio-tungstenite) and WASM (web-sys WebSocket) targets

## Feature Flags & Security Notes

- **`rustls`** (default) — TLS for `wss://` via rustls (`aws-lc-rs`, OS trust store).
- **`native-tls`** — TLS via OpenSSL / SChannel / Secure Transport.
- Disabling both TLS features allows plain `ws://` / `http://` only (`wss://` fails).
- **API key in WebSocket URL:** per the Supabase Realtime protocol, the project `api_key` is sent in the WebSocket query string (`?apikey=...&vsn=1.0.0`), which may appear in proxy/server access logs and browser DevTools. Never use a `service_role` / `sb_secret_` key in browser/WASM clients.

## Usage

```rust
use supabase_client_realtime::SupabaseClientRealtimeExt;
use supabase_client_realtime::{PostgresChangesEvent, PostgresChangesFilter};

let realtime = client.realtime()?;
realtime.connect().await?; // optional: subscribe() connects on its own

let channel = realtime.channel("db-changes")
    .on_postgres_changes(
        PostgresChangesEvent::Insert,
        PostgresChangesFilter::new("public", "messages"),
        |payload| println!("New row: {:?}", payload.record),
    )
    .subscribe(|status, _err| {
        println!("Status: {status}");
    })
    .await?;
```

## License

Licensed under either of [Apache License, Version 2.0](http://www.apache.org/licenses/LICENSE-2.0) or [MIT license](http://opensource.org/licenses/MIT) at your option.
