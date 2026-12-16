# supabase-client-query

Query builder, filters, modifiers, and SQL/PostgREST execution for supabase-client.

> **Note:** This crate is part of the [`supabase-client-sdk`](https://crates.io/crates/supabase-client-sdk) workspace. Most users should depend on `supabase-client-sdk` with the `query` feature (enabled by default) rather than using this crate directly.

## Key Features

- **`SupabaseClientQueryExt`** extension trait — adds `.from()`, `.from_typed()`, `.rpc()`, `.rpc_get()`, `.rpc_typed()` to `SupabaseClient`
- Fluent builders: `SelectBuilder`, `InsertBuilder`, `UpdateBuilder`, `DeleteBuilder`, `UpsertBuilder`, `RpcBuilder`
- 20+ filter methods: `eq`, `neq`, `gt`, `lt`, `gte`, `lte`, `like`, `ilike`, `like_all_of`/`like_any_of`, `in_`, `is`, `is_distinct`, `contains`, `overlaps`, `text_search`, `or_filter`, `not_filter`, and more
- postgrest-js style `filter(column, operator, value)`, `not(column, operator, value)` and `or_raw("a.eq.1,b.gt.2")`
- Modifiers: `order`, `limit`, `range`, `single`, `count`, `head`, `explain`, plus `order_referenced` / `limit_referenced` / `range_referenced` for embedded tables
- RPC calls over `POST`, `GET` (`.get()`) or `HEAD` (`.head()`), with filters and modifiers on set-returning functions
- Response format overrides: `.csv()` and `.geojson()` (select modifiers returning `CsvResponse` / `GeoJsonResponse`: payload, HTTP status, count)
- Count options: `exact`, `planned`, `estimated` via `count_option()`
- RPC dry-run with `.rollback()`
- Optional `direct-sql` feature for direct PostgreSQL execution via sqlx (**note:** direct SQL connects straight to PostgreSQL and bypasses PostgREST row-level security unless you switch roles/claims yourself)

> **Security note:** Typed filter methods (`eq`, `in_`, `or_filter`, `like_any_of`, ...) quote and encode values safely. Raw escape hatches (`or_raw`, `or_raw_referenced`, `filter`/`not` list syntax, and `raw_sql_filter`) must not receive untrusted user input directly.

## Usage

```rust
use supabase_client_query::{OrderDirection, SupabaseClientQueryExt};

let response = client.from("cities")
    .select("id, name, country_id")
    .eq("country_id", 1)
    .order("name", OrderDirection::Ascending)
    .limit(10)
    .execute()
    .await;

let rows = response.into_result()?;
```

## License

Licensed under either of [Apache License, Version 2.0](http://www.apache.org/licenses/LICENSE-2.0) or [MIT license](http://opensource.org/licenses/MIT) at your option.
