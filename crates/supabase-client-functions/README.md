# supabase-client-functions

Edge Functions client for supabase-client.

> **Note:** This crate is part of the [`supabase-client-sdk`](https://crates.io/crates/supabase-client-sdk) workspace. Most users should depend on `supabase-client-sdk` with the `functions` feature rather than using this crate directly.

## Key Features

- **`SupabaseClientFunctionsExt`** extension trait — adds `.functions()` to `SupabaseClient`
- **`FunctionsClient`** — HTTP client for invoking Supabase Edge Functions (Deno/TypeScript)
- JSON, binary, text, `multipart/form-data`, and streamed (native) request bodies
- Streamed responses (`invoke_stream`) and Server-Sent Events (`invoke_sse`)
- Errors keep the response status, headers and body (`FunctionsError::context()`)
- Custom headers, authorization override, region routing (`FunctionRegion::Any` sends no `x-region`), and per-invocation timeouts
- `set_auth()` to update default token for subsequent invocations; clients from `client.functions()` follow the signed-in session
- Full HTTP method support (GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD)

## Usage

```rust
use supabase_client_core::{SupabaseClient, SupabaseConfig};
use supabase_client_functions::SupabaseClientFunctionsExt;
use supabase_client_functions::InvokeOptions;
use serde_json::json;

let client = SupabaseClient::new(SupabaseConfig::new("https://your-project.supabase.co", "your-anon-key"))?;
let functions = client.functions()?;

let response = functions.invoke("hello", InvokeOptions::new()
    .body(json!({"name": "World"}))
).await?;
let data: serde_json::Value = response.json()?;
```

## License

Licensed under either of [Apache License, Version 2.0](http://www.apache.org/licenses/LICENSE-2.0) or [MIT license](http://opensource.org/licenses/MIT) at your option.
