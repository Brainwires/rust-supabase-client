# supabase-client-core

Core types for supabase-client: connection, config, errors, response.

> **Note:** This crate is part of the [`supabase-client-sdk`](https://crates.io/crates/supabase-client-sdk) workspace. Most users should depend on `supabase-client-sdk` with the appropriate feature flag rather than using this crate directly.

## Key Features

- **`SupabaseClient`** / **`ClientBuilder`** — main client: HTTP transport, timeouts, global headers, retry policy
- **`SupabaseConfig`** — connection URL, API key, schema, and optional database pool settings
- **`http::HttpClient`** — the configured transport the service clients share (connection pool, default headers, timeout)
- **`RetryConfig`** — retry policy for idempotent PostgREST requests (`retry::send_with_retry`)
- **`Extensions`** — typed per-client slot where service crates cache state (the shared auth client)
- **`SupabaseError`** — error type of the core client and the query builder (`supabase_client_sdk::Error` unifies the services)
- **`SupabaseResponse`** — response wrapper with rows, count, and status
- **`Row`** — dynamic row type backed by `serde_json::Value`
- **`row!` macro** — convenient row construction: `row![("name", "Tokyo")]`
- Optional `direct-sql` feature for `PoolConfig` and direct PostgreSQL access via sqlx
- Platform abstraction layer for native and WASM targets

## Usage

```rust
use std::time::Duration;
use supabase_client_core::{RetryConfig, SupabaseClient, SupabaseConfig};

// Default options:
let client = SupabaseClient::new(SupabaseConfig::new(
    "https://your-project.supabase.co",
    "your-anon-key",
))?;

// Or with options:
let client = SupabaseClient::builder("https://your-project.supabase.co", "your-anon-key")
    .timeout(Duration::from_secs(30))
    .header("x-my-app", "1.0")
    .retry(RetryConfig::new().max_retries(2))
    .build()?;
```

## License

Licensed under either of [Apache License, Version 2.0](http://www.apache.org/licenses/LICENSE-2.0) or [MIT license](http://opensource.org/licenses/MIT) at your option.
