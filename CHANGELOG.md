# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.2.0] - 2026-12-28

### Changed

- **Realtime (`#24`, `#42`, contributed by `@scadra`):** the client speaks Realtime protocol `2.0.0` (`vsn=2.0.0`), as supabase-js and supabase-swift do. Frames are Phoenix V2 JSON arrays (`[join_ref, ref, topic, event, payload]`), and the binary user broadcast frame the server uses for broadcasts sent from the database (`realtime.send`) or the single-message HTTP endpoint is decoded (including frame `meta` validation) and its JSON payload reaches `on_broadcast` callbacks like any other broadcast. A user broadcast with a binary payload is dropped with a warning, as the callbacks take JSON. Persisting a broadcast over WebSocket is still refused locally; use `http_send_with_options`.

## [1.1.1] - 2026-12-18

Patch release shipping three production bugfixes caught by our expanded live integration and Lean 4 differential fuzzing suites, alongside 111 machine-checked Lean 4 theorems and workspace-wide testing hardening (`#41`, `#43`).

### Fixed

- **Query (`supabase-client-query`):** Fixed `strip_nulls()` on array queries, mutations, and RPCs to send PostgREST's required `Accept: application/vnd.pgrst.array+json;nulls=stripped` header instead of `application/json;nulls=stripped` (caught by live `supabase start` integration testing).
- **Auth (`supabase-client-auth`):** Fixed cross-tab session adoption (`token_machine/sync.rs::adopt`) to call `resume_auto_refresh(now)` when adopting a signed-in session from another tab or storage after a prior local sign-out had cancelled the auto-refresh task (caught by Lean 4 lockstep trace fuzzing).
- **Functions (`supabase-client-functions`):** Fixed `SseParser::feed()` to treat empty `b""` chunks as a no-op so an empty chunk arriving between `\r` and `\n` never clears `skip_lf` and spuriously dispatches an incomplete SSE event mid-stream (caught by Lean 4 chunk-boundary invariance fuzzing).

### Testing & Formal Verification

- Expanded Lean 4 formal verification from 62 → **111 machine-checked theorems** (0 `sorry`, 0 custom axioms) across 12 modules (`StateMachineTraces`, `JwtVerify`, `StoragePathAndTus`, `SseFraming`, `CoreRetry`, plus extended `StorageRetry` and `QueryFilter`), coupled with **28 workspace differential tests** (`proptest` hex-framed fuzzing + multi-step lockstep Sans-IO state machine trace replay) and a nightly `mutants-lean-oracle` efficacy job.
- Raised offline line coverage gate to **≥ 93%** (94.36% measured), expanded live `supabase start` integration coverage to 9 crates (adding `codegen`, `ssr`, and `graphql`), added OpenTelemetry in-memory span/metric assertions, `trybuild` compile-fail `Column<T, V>` UI tests, full WASM JS binding coverage (133 Node tests + Chrome/Firefox `BrowserPasskeyAuthenticator` tests), and CI compile checks for all 4 starter examples.

## [1.1.0] - 2026-12-17

### Added

- **Realtime (`#24`, `#39`, contributed by `@scadra`):** `ChannelBuilder::postgres_changes_wait(true)` makes `subscribe` report `Subscribed` only once the server has set up the channel's `postgres_changes` bindings (`config.postgres_changes_options`, Realtime v2.130.0 or later), and `postgres_changes_wait_timeout` sets how long the server may wait (default 15 s). The join timeout grows by that wait, as in supabase-swift. The WASM wrapper takes `config.postgresChangesOptions: { wait, timeout }`.

## [1.0.0] - 2026-12-17

Stable `1.0.0` release completing 100% Auth capability-matrix parity (`#34`, `#35`), W3C Trace Context propagation/origination & OpenTelemetry observability (`#36`), automated `sdk-compliance.yaml` matrix verification, and **58 machine-checked Lean 4 theorems** with 0 `sorry` and 0 custom axioms.

### Added

- **Auth Concurrent PKCE, Sign-Out Reason & MFA Recovery Codes (`#34`):**
  - Bounded multi-slot concurrent PKCE flow storage (`PkceSlotStore`, `MAX_CONCURRENT_PKCE_FLOWS = 8`, FIFO eviction) alongside `@supabase/ssr`-compatible single-slot storage, plus `AuthClient::get_oauth_sign_in_url_with_flow` (`OAuthFlowUrl`) and `AuthClient::exchange_code_for_session_with_flow(code, verifier, flow_id)`.
  - `SignOutReason` (`UserInitiated`, `SessionExpired`, `UnrecoverableStorage`, `RemoteSync`) surfaced on `AuthStateChange::sign_out_reason` for `AuthChangeEvent::SignedOut` events across the Sans-IO token machine and cross-tab sync.
  - Complete MFA Recovery Codes lifecycle on `AuthClient`: `mfa_generate_recovery_codes`, `mfa_get_recovery_codes_status`, `mfa_regenerate_recovery_codes`, `mfa_unenroll_recovery_codes`, and `mfa_verify_recovery_code` (upgrading session to AAL2 and emitting `MfaChallengeVerified`).
- **Auth Passkeys / WebAuthn & Admin Providers (`#35`):**
  - Full WebAuthn / Passkey support: 2-step `start_passkey_registration` / `verify_passkey_registration` / `start_passkey_authentication` / `verify_passkey_authentication`, 1-step `register_passkey` / `sign_in_with_passkey` via pluggable `PasskeyAuthenticator` trait (with `BrowserPasskeyAuthenticator` on `wasm32`), user management (`list_passkeys`, `update_passkey`, `delete_passkey`), and admin management (`admin.list_passkeys`, `admin.delete_passkey`).
  - Admin SAML SSO Providers CRUD: `admin.create_sso_provider`, `get_sso_provider`, `list_sso_providers`, `update_sso_provider`, `delete_sso_provider`.
  - Admin Custom OIDC / OAuth2 Providers CRUD: `admin.create_custom_provider`, `get_custom_provider`, `list_custom_providers`, `update_custom_provider`, `delete_custom_provider`.
  - Admin MFA factor update: `admin.update_mfa_factor(user_id, factor_id, params)`.
- **Observability & Compliance (`#36`):**
  - W3C Trace Context (`traceparent` / `tracestate`) propagation (`with_trace_context`, `TraceContext`, `TracePropagationConfig`, `ClientBuilder::trace_propagation` / `disable_trace_propagation`) and automatic unsampled (`00-...-00`) trace origination for Supabase/project hosts.
  - `SupabaseError::trace_id()` (`trace_id: Option<String>` on `PostgRest` and `Http` variants) surfacing the failed request's 32-hex W3C trace ID.
  - Optional `otel` feature on `supabase-client-core` and `supabase-client-sdk` emitting OpenTelemetry `CLIENT` spans (with Supabase service classification and redacted URLs) and `http.client.request.duration` histograms.
  - Workspace-root [`sdk-compliance.yaml`](sdk-compliance.yaml) mapping all public Rust APIs to `github.com/supabase/sdk` capability IDs, verified automatically in CI.
- **Formal Verification (Lean 4):** Added [`formal/lean/SupabaseFormal/TraceAndPkce.lean`](formal/lean/SupabaseFormal/TraceAndPkce.lean) (+8 theorems, now **58 machine-checked theorems**, 0 `sorry`, 0 custom axioms) proving bounded PKCE slot capacity ceilings, isolated single-flow consumption, exact 55-char W3C `traceparent` wire format, and all-zero trace/span ID rejection, differentially verified in `lean_oracle.rs`.

## [0.9.0] - 2026-12-17

Schema codegen & compile-time typed query release (`supabase-client-codegen` / `cargo-supabase gen types`), closing the TypeScript `supabase gen types` DX gap and all 3 `database.generated_types.*` capabilities from `supabase/sdk`, plus 50 machine-checked Lean 4 theorems.

### Added

- **Codegen CLI & Library (`supabase-client-codegen`, `#33`):**
  - New workspace crate `supabase-client-codegen` with `cargo-supabase` binary (`cargo supabase gen types`) and `build.rs` library helpers (`generate_from_openapi_file_to_file`, `generate_from_url`, `generate_from_database_url`, `write_generated_file`).
  - Dual schema sources: PostgREST Swagger 2.0 / OpenAPI 3.0 (`GET /rest/v1/`, no database password required) AND direct PostgreSQL `information_schema` / `pg_catalog` introspection (behind the `postgres` feature).
  - Generates `#[derive(Table)]` row structs, typed `INSERT` (`<Table>Insert`) and partial `UPDATE` (`<Table>Update`) structs, PostgreSQL enum types, compile-time-checked column marker modules (`cities::country_id`), embedded foreign-key relation structs (`<Table>WithRelations`), and typed `pub mod rpc` wrappers (scalar & set-returning functions).
  - Golden-file snapshot & compile-verification tests proving generated Rust compiles cleanly under `#![deny(warnings)]` and executes end-to-end against `wiremock`.
- **Typed Columns & Server-Evaluated Timestamps (`supabase-client-query`, `#33`):**
  - Compile-time-checked `Column<T, V>` markers (`FilterColumn`, `AnyColumn`, `ColumnValue`, `TypedEnum`) supported directly by `Filterable` (`.eq(cities::country_id, 1)`) and `Modifiable::order` while preserving 100% backwards compatibility with `&str` column names.
  - `ServerTime<T>` (`ServerTime::Now` / `ServerTime::Value(T)`) sentinel and `SqlParam::ServerNow`, serializing as PostgreSQL's special `"now"` literal over PostgREST and untyped `"now"` over `direct-sql`.
  - `TableInsert<T>` / `TableUpdate<T>` traits and `TypedQueryBuilder::{insert_values, insert_values_many, update_values, upsert_values}`.
  - PostgREST-compatible `serde_time` modules (`timestamptz`, `timestamp`, `date`, `time_only` + `::option`) handling both RFC 3339 and Postgres `+00` / space-separated timestamp strings.
- **Formal Verification (Lean 4):** Added [`formal/lean/SupabaseFormal/CodegenIdent.lean`](formal/lean/SupabaseFormal/CodegenIdent.lean) (+8 theorems, now **50 machine-checked theorems**, 0 `sorry`, 0 custom axioms) proving Rust keyword escaping, non-raw keyword safety (`self`/`Self`/`super`/`crate`), and identifier non-emptiness, differentially verified against Rust across all 52 Rust keywords in `lean_oracle.rs`.

## [0.8.0] - 2026-12-16

Full-stack SSR & native desktop/CLI ecosystem release: `@supabase/ssr`-compatible cookie authentication crate (`supabase-client-ssr`), Axum / Actix-web middleware & extractors, Leptos & Dioxus fullstack SSR + WASM hydration helpers, native OS `KeyringStore`, starter templates, and expanded Lean 4 formal proofs (42 theorems).

### Added

- **SSR (`supabase-client-ssr`, `#29`):**
  - New workspace crate `supabase-client-ssr` (also re-exported on `supabase-client-sdk` behind optional feature `ssr`), compiling cleanly on both native and `wasm32` targets.
  - Framework-agnostic `CookieJar` trait and `InMemoryCookieJar` (`from_cookie_header`, `from_headers`, `set_cookie_headers`, `append_to_headers`).
  - `CookieSessionStore` implementing `SessionStore` with `@supabase/ssr`-compatible `base64-` URL-safe Base64 encoding, automatic 4 KB cookie chunking (`MAX_CHUNK_SIZE = 3180`, `<key>.0`, `<key>.1`, …), and stale-chunk expiration.
  - Secure cookie defaults (`HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=400d`) with `CookieOptions::dev_localhost()` for local HTTP development and RFC 6265 header-injection validation.
  - Request-scoped `create_server_client` / `create_server_client_from_headers` defaulting to `FlowType::Pkce` with automatic cookie session refresh & rotation and server-verified `verified_user()` / `verified_claims()` helpers.
  - PKCE `/auth/callback` exchange helper (`handle_pkce_callback`) with ironclad open-redirect protection (`validate_next_redirect` / `is_safe_relative_path`).
- **Axum & Actix-web Middleware & Extractors (`#30`):**
  - `axum` feature: Tower `SupabaseSsrLayer`, `FromRequestParts` extractors (`ServerSupabaseClient`, `SupabaseUser`, `OptionalSupabaseUser`), and ready-to-mount `pkce_callback_handler`.
  - `actix` feature: Actix-web `SupabaseSsrMiddleware` (`Transform`) and `FromRequest` extractors (`ActixSupabaseClient`, `ActixSupabaseUser`, `ActixOptionalSupabaseUser`).
  - Runnable starter template in [`examples/axum-ssr/`](examples/axum-ssr/).
- **Leptos & Dioxus Fullstack SSR + WASM Hydration (`#31`):**
  - `leptos` and `dioxus` features providing `ServerFnContext`, `HydrationSession`, `server_fn_client`, and client hydration helpers (`hydrate_browser_client` / `hydrate_client`) that keep `HttpOnly` refresh cookies strictly server-side.
  - Starter templates in [`examples/leptos-fullstack/`](examples/leptos-fullstack/) and [`examples/dioxus-fullstack/`](examples/dioxus-fullstack/).
- **Native OS Keyring `SessionStore` (`#32`):**
  - Optional `keyring-store` feature on `supabase-client-auth` and `supabase-client-sdk` providing `KeyringStore` (macOS Keychain, Windows Credential Manager, Linux Secret Service via pure-Rust `zbus` without `libdbus`) and pluggable `KeyringBackend` trait, offloaded onto Tokio's blocking pool.
  - Tauri desktop starter template in [`examples/tauri-app/`](examples/tauri-app/) demonstrating OS keychain persistence and PKCE deep-link OAuth callbacks.
- **Formal Verification (Lean 4):** Added [`formal/lean/SupabaseFormal/SsrCookie.lean`](formal/lean/SupabaseFormal/SsrCookie.lean) (+8 theorems, now **42 machine-checked theorems**, 0 `sorry`, 0 custom axioms) proving lossless cookie chunking round-trip, strict chunk size ceilings, and open-redirect validator soundness, wired into `supabase-oracle` and `lean_oracle.rs`.

## [0.7.0] - 2026-12-16

Major Supabase SDK capability-matrix parity release across Core/Client, Database/PostgREST, Storage (100% / 75-of-75 matrix parity), and Realtime, plus machine-checked Lean 4 formal verification, head-to-head Rust vs `@supabase/supabase-js` benchmarks, and an 8-layer QA guide.

### Added

- **Core / Client (`#26`):**
  - Structured `X-Client-Info` header (`supabase-rust/<ver>; platform=<Platform>; platform-architecture=<GOARCH>`) with validated custom library parameters (`ClientBuilder::client_info_param` / `client_info_params`) and automatic per-request `features=typed-api` tagging on typed query/RPC builders.
  - Third-party auth `AccessTokenProvider` (`ClientBuilder::access_token_provider` / `access_token_callback`) propagated per request across PostgREST, Storage, Edge Functions, GraphQL, and Realtime (falling back to the API key on `Ok(None)`, failing closed on `Err`, and disabling `client.auth()` with `AuthError::InvalidConfig`).
- **Auth (`#26`):**
  - `DetectSessionInUrl` (`Disabled` / `Enabled` / `Predicate`), `RedirectUrlOutcome` (`NotAuthRedirect`, `Session`, `EmailChangePending`), `AuthClientOptions::{detect_session_in_url, detect_session_in_url_predicate, allow_implicit_redirect_tokens}` (defaults `false` for CSRF protection), and `AuthClient::handle_redirect_url(url)` implementing the 6-row fragment-over-query precedence spec, with `wasm32` auto-detection and `history.replaceState` cleanup in `initialize()` (plus `WasmAuthClient::handleRedirectUrl`).
- **Database / PostgREST (`#27`):**
  - `client.openapi_spec()` (`OpenApiBuilder` with `.schema()`, `.access_token()`, `.no_retry()`, requesting `Accept: application/openapi+json`).
  - `Filterable::not_in`, `Filterable::regex` (`match` / SQL `~`), and `Filterable::regex_icase` (`imatch` / SQL `~*`).
  - Mutation dry-run `.rollback()` on `InsertBuilder`, `UpsertBuilder`, `UpdateBuilder`, and `DeleteBuilder` (`Prefer: tx=rollback,handling=strict` on REST; `BEGIN ... ROLLBACK` on `direct-sql`).
  - `.max_affected(u64)` on `UpdateBuilder`, `DeleteBuilder`, `RpcBuilder`, and `TypedRpcBuilder` (`Prefer: max-affected=N,handling=strict` on REST; transactional rollback with `PGRST124` on `direct-sql`).
  - `Modifiable::strip_nulls()` (`;nulls=stripped` on REST `Accept`; null-key stripping on `direct-sql`).
  - Matching `supabase-client-wasm` query bindings (`openapiSpec`, `notIn`, `regex`, `regexIcase`, `stripNulls`, `rollback`, `maxAffected`).
- **Storage — 100% capability-matrix parity (`#28`):**
  - `StorageClient::purge_project_cache(&PurgeCacheOptions)` (`DELETE /storage/v1/cdn[?transformations=true]`).
  - `StorageBucketApi::remove_entries(Vec<DeleteObjectEntry>)` and `remove_version(path, version_id)`.
  - Object versioning filters (`VersionFilter`, `noncurrent_versions`, `delete_markers`, `exact_match`) on `SearchOptions` and `SearchV2Options`, plus version metadata fields (`version`, `archived_at`, `is_delete_marker`, `is_versioned`) on `FileObject` and `SearchV2Object`.
  - `TransferProgress` callbacks across upload/update/signed-upload/download (`*_with_progress` and native streaming `*_stream_with_progress`).
  - Spec-compliant read-only `auto_retry` (`GET`, `HEAD`, `POST /object/list`, `POST /object/list-v2`, max 3 attempts, `X-Retry-Count: 1|2`, bounded `429 Retry-After` in `1..=20 s`, toggleable via `StorageClient::with_auto_retry(bool)`).
  - Matching `supabase-client-wasm` storage bindings (`purgeProjectCache`, `removeVersion`, list version filters).
- **Realtime (`#25`):**
  - Multi-condition `postgres_changes` row filtering: `PostgresChangesFilter::and_filter`, `with_filters`, and typed `PostgresRowFilter` (all 13 PostgREST operators, `.not()` / `!`, automatic value quoting for `, ( ) " \`).
  - Private channel broadcast replay (`ChannelBuilder::broadcast_replay(BroadcastReplayConfig)`) with local `private` validation.
  - Per-message broadcast persistence (`BroadcastPersist`, `BroadcastSendOptions`, `RealtimeChannel::{send_broadcast_with_options, http_send_with_options}`, `RealtimeClient::broadcast_with_options`) hitting `POST /realtime/v1/api/broadcast/{topic}/events/{event}?persist=true|persist[ttl]=<ttl>` with local non-private / WS v1.0.0 rejection and HTTP 422 message surfacing.
  - Deferred socket disconnect (`RealtimeConfig::with_disconnect_delay`), foreground 5-second liveness probe (`RealtimeClient::notify_foreground`), and network-path wake with 2-second flapping cooldown (`RealtimeClient::notify_network_available`).
  - Dynamic `RealtimeConfig::with_access_token_provider` / `with_access_token_callback` (latest-call-wins, non-blocking heartbeat/reconnect refresh, `Ok(None)` clearing to API key on joined channels, error preserving stored token).
  - Matching `supabase-client-wasm` realtime bindings (`replay`, `persist` options, `notifyForeground`, `notifyNetworkAvailable`).
- **SDK Prelude:** re-exported `AccessTokenProvider`, `OpenApiBuilder`, `DetectSessionInUrl`, `RedirectUrlOutcome`, `BroadcastPersist`, `BroadcastReplayConfig`, `BroadcastSendOptions`, `PostgresRowFilter`, `ReconnectConfig`, `DeleteObjectEntry`, `TransferProgress`, and `VersionFilter`.
- **Formal Verification (Lean 4):** Added [`formal/lean/`](formal/lean/README.md) with 34 machine-checked Lean 4 theorems (0 `sorry`, 0 custom axioms, zero Mathlib dependency) proving invariants of the Realtime Sans-IO machine, Auth redirect precedence & commit guard, Storage read-only retry policy, and PostgREST filter quoting, coupled with the `supabase-oracle` differential test suite (`make lean` + `.github/workflows/formal-lean.yml`).
- **Benchmarks & QA:** Added reproducible Rust vs `@supabase/supabase-js` head-to-head benchmarks (`./benchmarks/run.sh`, [`BENCHMARK.md`](BENCHMARK.md)) and an 8-layer QA verification guide ([`docs/QA.md`](docs/QA.md)).

### Fixed

- auth: `AuthClient::handle_redirect_url` now evaluates fragment parameters strictly before query parameters (caught across all 128 combinations by the new Lean 4 differential oracle), preventing query parameters or `message` fields from preempting a fragment `access_token` CSRF check.

### Breaking Changes

- query: `SupabaseClientQueryExt` added the `openapi_spec` method (without a default implementation). Downstreams that only call methods on `SupabaseClient` are unaffected.

## [0.6.3] - 2026-12-16

From a full production-readiness, security, documentation, and testing audit of 0.6.2, plus `supabase-client-wasm` wrapper parity.

### Security

- core: `classify_key` and `jwt_role` now trim ASCII whitespace before classifying, closing a `wasm32` privileged-key guard bypass on padded secret keys (`" sb_secret_..."`).
- core: `SupabaseConfig` redacts URL `user:pass@` userinfo in `Debug` output; `ClientBuilder::header` redacts invalid/sensitive header values in errors; `BodyReadError` strips request URLs (`e.without_url()`); `validate_config` rejects non-`http`/`https` URLs, query/fragment components on the base URL, empty API keys, and invalid schemas before opening any connection pool.
- auth: `FileStore` opens both the sidecar lock file and session file with `O_NOFOLLOW` on Unix and verifies regular-file metadata (closing a symlink-creation / TOCTOU race); `validate_times` rejects non-integer `nbf` claims; `select_signing_jwk` prefers keys marked `use: "sig"` / `key_ops: ["verify"]` with matching `alg`; `OAuthRedirect` and `Web3SignInParams` redact sensitive query/fragment/signature/nonce fields in `Debug`; `ManagedOAuthGrant` validates `project_url` and requires `client_secret` for `OAuthClientAuth::{Basic, Post}`.
- auth (wasm32): `cross_tab` rejects `INITIAL_SESSION` and non-`SIGNED_OUT` messages carrying `session: null` and avoids panicking on `JSON.stringify(undefined)`.
- query: `PatternList` (`like_all_of` / `ilike_any_of`) now quotes values through PostgREST's logic-tree quoting rules (closing filter injection inside `or=(...)`); `order` / `order_with_nulls` / `order_referenced` reject `,` and `.` separators; `on_conflict` columns are validated and quoted; `MAX_FILTER_DEPTH = 64` bounds filter recursion; PostgREST `>= 400` error bodies are read with bounded `read_error_body` before 2xx parsing, and 2xx JSON parse failures no longer embed raw database row payloads in `SupabaseError::Serialization`.
- storage: `StorageClient::request` now fails closed on invalid `set_auth` bearer tokens instead of silently falling back to the `service_role` / API key; `create_bucket` validates bucket IDs; `create_signed_urls` normalizes and validates every object path; `absolute()` validates `http`/`https` schemes on server-returned signed URLs (and resolves `create_signed_upload_url_with_options` URLs); Iceberg analytics `name_segment` rejects `\u{1f}`, `/` and C0/DEL control bytes; TUS `validate_upload_url` rejects `user:pass@` userinfo; `StorageClient` validates `supabase_url`.
- functions: `function_url` rejects ASCII control bytes (`\t`, `\n`, `\r`, C0/DEL) instead of silently stripping them; non-JSON `FunctionsError` messages are capped to 512 bytes while preserving the bounded body on `context`; `FunctionStream` strips request URLs from transport errors; `FunctionsClient` validates `supabase_url`.
- graphql: `From<reqwest::Error>` strips request URLs; `GraphqlClient` validates `supabase_url`; `render` enforces `MAX_AST_DEPTH = 64`, validates `type_name` unconditionally, bounds `first`/`last`/`offset`/`at_most` to `0..=i32::MAX`, and validates mutation arguments.
- realtime: native WebSocket transport rejects reserved handshake headers (`host`, `upgrade`, `connection`, `sec-websocket-*`) and marks custom header values sensitive; wasm32 WebSocket error messages scrub `apikey=...`.

### Added

- wasm: full wrapper parity across `supabase-client-wasm`:
  - Eager browser session loading (and eager `crossTab` listener setup) on `WasmSupabaseClient` construction so immediate queries, storage, functions, GraphQL and realtime calls use the persisted session without requiring a prior `client.auth()` call.
  - `WasmRealtimeClient`: `channel(name, options?)` (`WasmRealtimeChannelBuilder` with `onBroadcast`, `onPostgresChanges`, `onPresenceSync`, `onPresenceJoin`, `onPresenceLeave`, `onSystem`, `subscribe`), `WasmRealtimeChannel` (`topic`, `name`, `state`, `sendBroadcast`, `httpSend`, `track`, `untrack`, `presenceState`, `updateAccessToken`, `unsubscribe`), `removeChannel`, `removeAllChannels`, `channels`, `clearAuth`, and HTTP `broadcast`.
  - Fluent PostgREST query builder `client.from(table)` (`WasmQueryBuilder` / `WasmFilterBuilder` supporting `select`, `insert`, `upsert`, `update`, `delete`, filters, modifiers, `single`, `maybeSingle`, `count`, `head`, `schema`, `execute`) and `client.rpc(fnName, params?, options?)` alongside the existing `fromSelect`/`fromInsert`/`fromUpdate`/`fromDelete` shorthands.
  - `WasmAuthClient`: `updateUser`, `verifyOtp`, `exchangeCodeForSession`, and options objects on `getOAuthUrl` (`redirectTo`, `scopes`) and `resetPasswordForEmail` (`redirectTo`, `captchaToken`).
  - `WasmStorageClient` / `WasmStorageBucket`: `setAuth`, `clearAuth`, `info`, `listV2`, `tryGetPublicUrl`, `DownloadOptions` (transforms, `download`, `cacheNonce`, `versionId`) on `download`/`createSignedUrl`/`createSignedUrls`/`getPublicUrl`, `FileOptions.contentEncoding`, `BucketOptions.{type, versioningStatus}`, and `SignedUploadUrlOptions.upsert`.
  - `WasmFunctionsClient`: per-call `timeout` (ms) in `InvokeOptions`.
- auth: `JwtVerifyOptions` (`issuer`, `audience`), `AuthClient::get_claims_with_options`, and `AuthClient::get_claims_with_keys_and_options` (also re-exported in `supabase_client_sdk::prelude`).
- core: `ClientBuilder::read_timeout` (native) and `PoolConfig::statement_cache_capacity` (direct-sql).
- realtime: `RealtimeClient::clear_auth()` and `Debug` implementations for `RealtimeClient`, `RealtimeChannel`, and `ChannelBuilder`.
- sdk: re-exported `FileStore` (behind `file-store` on native targets) and `JwtVerifyOptions` in `prelude`; `derive` feature now implies `query`.
- storage: `FileInfo` now derives `Serialize`.

### Fixed

- core: `wasm32` `SpawnHandle` now detaches on drop (matching native `tokio::spawn`) and `abort(&self)` uses interior mutability; `ClientBuilder::global_headers` preserves multi-valued headers; `jitter_fraction()` uses a seeded atomic counter to avoid concurrent duplicate jitter draws; `row!` macro is now hygienic (`$crate::__serde_json`); `FromRow for Row` (`direct-sql`) handles `NULL` upfront and decodes `i16`, `f32`, `time::Date`, `time::Time`, `Vec<String>`, `Vec<i64>`, `Vec<i32>`, and `bytea`; `SupabaseResponse::error` maps PostgREST 404/409 statuses.
- derive: rejects empty `#[table(name = "")]`, `#[table(schema = "")]`, `#[column(name = "")]`, `#[primary_key = ...]` name-value syntax, and duplicate column names; strips `r#` raw-identifier prefixes consistently in `field_to_column` and `column_to_field`.
- query: `TypedQueryBuilder` honors non-`public` table schemas over REST; `on_conflict_constraint()` returns a clear error on REST; negative `limit`/`limit_referenced` and empty `schema()` overrides are rejected; `clean_select` preserves spaces inside single-quoted JSON keys; `count` is no longer fabricated from page length when `Content-Range` is missing or `/*`; `direct-sql` mutations with `single()`/`maybe_single()` roll back in a transaction on cardinality violations, `execute_typed` handles `head()`, `SqlParam::Null` binds as `UntypedNull`, and `rpc` dynamic row conversion delegates to `Row::from_row`.
- graphql: malformed 2xx response bodies map to `GraphqlError::Serialization`.
- functions: `SseParser` avoids double-copying chunks, uses `saturating_add`, and drains parsed events before reporting `ResponseTooLarge`.
- realtime: WebSocket `Send` failures and `SendTimeout` propagate directly to waiting write-dependent commands; `ChannelSm::pending_diffs` is bounded at 1024; native TLS `rustls::ClientConfig` is cached in `OnceLock`.
- storage: `append_download` / `append_url_options` use `Url::query_pairs_mut()` so `#fragment` components are preserved.
- wasm: `StorageApiError` forwards error `code`; `onAuthStateChange` re-checks cancellation before invoking JS callbacks and logs callback exceptions to `console.error`.
- repo: removed unused `"macros"` tokio feature from `supabase-client-core`, removed unmatched `"BSD-2-Clause"` from `deny.toml`, added `.DS_Store` to `.gitignore`.

### Documentation

- Updated root, `supabase-client-wasm`, `supabase-client-storage`, `supabase-client-realtime`, `supabase-client-query`, `supabase-client-auth`, `supabase-client-derive`, and `supabase-client-sdk` READMEs/rustdocs (compiling doctests, removing raw access token prints in examples, documenting injection sinks and WASM parity APIs, fixing `examples/wasm_usage.html`).

### Tests

- Added regression and security tests across `core`, `derive`, `auth`, `query`, `storage`, `functions`, `graphql`, `realtime`, and 124 Node.js WASM integration tests in `tests/wasm-node/`.

## [0.6.2] - 2026-12-12

From a production-readiness audit of 0.6.1 (security, robustness, docs, tests).

### Security

- auth, functions: a caller-supplied path segment such as `".\t."` (a factor, identity, user or client id, or a function name) passed the `.`/`..` check but became a `..` segment, because `Url` deletes ASCII tab, LF and CR after that check: `admin().mfa_delete_factor(uid, ".\t.")` would have sent `DELETE /auth/v1/admin/users/<uid>/`. The check now runs on the text `Url` keeps (storage was fixed the same way earlier).
- query: PostgREST table and RPC names that are empty, `.` or `..` (ignoring tab, LF, CR) are rejected with `SupabaseError::QueryBuilder` before any request; `.from("..")` used to request `/rest/` instead of a table.
- storage: `Debug` of `LoadTableResult` (vended cloud credentials and secret config values), `SignedUploadUrlResponse`, `SignedUrlResponse` and `SignedUrlBatchEntry` (token-bearing URLs) now prints `[redacted]` for the secrets.

### Fixed

- auth: a `SessionStore`, `TokenPersister`, token sink or event callback that panicked killed the session driver task, and every later `get_session()`, sign-in or `access_token()` waited forever. Panics in user code are now caught and handled as the failure of that call (a storage error; a transient error for a refresh), logged at `error`; should the task end anyway, every waiting and later operation fails with an error instead of hanging. An operation made outside a Tokio runtime fails with an error instead of panicking.
- auth: `FileStore` shared by several processes could lose an update (each read-modify-write was locked only within one process), restoring a spent refresh token and signing the user out on the next refresh. Writes now hold an OS advisory lock on a sidecar `.<name>.lock` file (0600, never deleted) for the whole read-modify-write, and reads a shared one; the file I/O runs on Tokio's blocking pool.
- auth: the session refresh (`/token`) and the managed OAuth grant refresh (`/oauth/token`) have a 30 s per-request timeout when the transport has no total timeout, so a server that accepts the connection and never answers cannot stall every `get_session()` / `access_token()`. A timeout is a transient failure (retried, tokens kept).
- auth: a `ManagedOAuthGrant` refresh result is now committed only if its persist is still the last storage write when it completes. A `store()`, a clear, or a removal of unreadable storage made while the result was being persisted used to be overwritten in memory (not in storage), leaving the grant on tokens storage no longer held. A superseded result is discarded; if the stored chain was kept, its rotated refresh token is remembered as spent and the result is held as its successor, so the dead token is never sent. Found by a strengthened proptest oracle (three seeds recorded; deterministic scenarios added).
- auth: an unreadable value found by the first storage load no longer removes the session (or grant) that was stored or refreshed while the load was out; it is removed only when nothing is held.
- auth: a huge `expires_in` from the server no longer overflows when `expires_at` is derived.

### Added

- sdk: `file-store` feature (forwards to `supabase-client-auth/file-store`).
- `SECURITY.md`: how to report a vulnerability privately.

### Documentation

- Session persistence and cross-tab / cross-process sync (`FileStore`, `LocalStorageStore`, `cross_tab`, `reload_session()`) documented in the root and auth READMEs; WASM session-persistence options in the root README.
- Crate-level examples of auth, functions, storage and realtime now compile (`no_run`); they called `SupabaseClient::new(..).await` although `new` is synchronous. The realtime example notes that `connect()` is optional since 0.6.0.
- Design docs marked shipped.

### Tests and CI

- Offline tests: direct-SQL parameter binding, storage wiremock suite (timeouts, malformed JSON, error-body mapping), functions error mapping, core body limits and no-retry on 4xx; offline unit tests moved out of the live-only `integration.rs` files.
- Realtime over the wasm32 transport is now tested end to end under Node against a mock Phoenix server (subscribe, broadcast with ack, presence, unsubscribe, server close with reconnect and rejoin) in the `wasm_node` CI job.
- Proptest oracles: realtime joins are checked from the frame stream alone (one in-flight join per topic, no join for an unregistered channel, rejoin timing); the auth persist-before-event invariant compares the persisted value with the reported session.
- Mutation testing also covers storage, functions and graphql.

## [0.6.1] - 2026-12-12

### Fixed

- auth: a `refresh_session(token)` whose token was not the stored one when it was sent, but became the stored session's (or grant's) refresh token while the request was out (a `set_session` / store of the same tokens, or a session adopted from another tab), left that session stored when GoTrue rejected the token for good, so the next read or auto-refresh tick sent the dead token once more before clearing. The rejection is now handled as the stored chain's: the session is cleared (the grant revoked) at once, under the commit guard in cross-tab mode, and a client-authentication rejection pauses the chain as a rejection of its own request does. Found by the 20k-case auth machine proptest (seed recorded; deterministic scenarios added).
- auth: a `refresh_session(token)` with a token that was not the stored one installed its result even when the session had been cleared (`sign_out` / `clear_session`, or a session removal from another tab) or replaced by a `set_session` / sign-in while the request was out, resurrecting a signed-out session or overwriting the newer one (sessions and managed OAuth grants, including a grant result whose persist was still in flight). It now follows auth-js's commit guard: the result is discarded when a clear ran during the request, or when the session held at the time of the call was cleared or replaced meanwhile; the caller gets the current session or `NoSession` (`GrantRevoked` for a revoked grant). A call made with no session held still installs its result when only a sign-in happened meanwhile, as in auth-js.

## [0.6.0] - 2026-12-12

### Migration notes

- realtime: `subscribe()` now connects on its own. Code that calls `connect()` first keeps working unchanged. Code that relied on `subscribe()` failing with `ConnectionClosed` while the client is not connected (never connected, after `disconnect()`, or after the reconnect gave up) must opt out with `RealtimeConfig::with_auto_connect(false)` (or `config.auto_connect = false`).
- realtime: `ChannelState::Leaving` is gone; drop it from `match` arms (it was never entered since 0.5.1).
- wasm: in a browser the session is now persisted in `window.localStorage` (key `sb-<project-ref>-auth-token`, the same as supabase-js) and synced across tabs by default. A page that must not persist the session passes `WasmSupabaseClient.withOptions(url, key, { auth: { persistSession: false } })`. Node.js and other environments without `localStorage` keep the session in memory as before.

### Added

- auth: cross-tab / cross-process session sync, the lockless scheme of auth-js 2.107+ (no Web Locks): `AuthClientOptions::cross_tab(bool)` (field `cross_tab: Option<bool>`; default follows the store's new `SessionStore::is_shared()`, `true` for `LocalStorageStore` and `FileStore`, `false` for `MemoryStore`). In cross-tab mode a refresh result is committed only if storage still holds the refresh token the request spent, and a terminal rejection clears the session only if storage still holds the rejected chain; otherwise the result is discarded and the session in storage is adopted (reported to the subscribers as `SignedIn` / `SignedOut`, never written back). Costs one storage read per commit. `AuthClient::cross_tab()` reports the mode.
- auth: `AuthClient::reload_session()`: read the `SessionStore` again after the first load and adopt what another client (tab, process) wrote there, then refresh if due; `initialize()` still reads once.
- auth: `SessionStore::is_shared()` (default `false`): a store other clients write too says so and turns cross-tab mode on by default (`FileStore` and `LocalStorageStore` do).
- auth (wasm32): `LocalStorageStore`, a `SessionStore` on `window.localStorage` (`LocalStorageStore::new()` fails with `AuthError::Storage` where there is no window, e.g. Node.js; `is_available()`), and the browser side of cross-tab mode: a `BroadcastChannel` named after the storage key posts this client's session events as `{ event, session }` (the auth-js message shape, so supabase-js tabs on the same key interoperate) and adopts received ones without re-posting them, and a `visibilitychange` listener pauses auto-refresh in a hidden tab and makes a tab that becomes visible re-read storage (and refresh if due), announcing the stored session as `SignedIn` like auth-js; a client created in a hidden tab starts paused (the visibility state is sampled at construction, as auth-js does in `initialize()`). Both are torn down when the client is dropped.
- wasm: `WasmSupabaseClient.withOptions(url, key, { auth: { persistSession, storageKey, crossTab, autoRefreshToken, flowType } })` (`ClientOptions` / `AuthOptions` in the TypeScript declarations), and on `WasmAuthClient`: `onAuthStateChange(callback)` (first `INITIAL_SESSION`, then every event including those adopted from other tabs; returns a `WasmAuthSubscription` with `unsubscribe()`), `initialize()`, `startAutoRefresh()`, `stopAutoRefresh()`, `isAutoRefreshRunning()`.

### Changed (breaking)

- realtime: auto-connect is the default (realtime-js parity: `channel.subscribe()` connects the socket). `RealtimeConfig::new` and `RealtimeConfig::default` set `auto_connect = true`, so `subscribe()` on a client that is not connected registers the channel, opens the connection and joins once it is open; a failed connection attempt fails the subscribe with the connect error and registers nothing. `with_auto_connect(false)` restores the 0.5.x behaviour (`ConnectionClosed`, nothing registered).
- wasm: `new WasmSupabaseClient(url, key)` persists the session in `localStorage` and syncs it across tabs when it runs in a browser (supabase-js `persistSession: true` parity); it used to keep every session in memory. `withOptions(..., { auth: { persistSession: false } })` restores the 0.5.x behaviour. Outside a browser (Node.js) nothing changes.
- wasm: the session is refreshed in the background by default (`autoRefreshToken: true`, supabase-js parity): `client.auth()` starts the loop `startAutoRefresh()` starts (30 s checks, 90 s margin; paused while the tab is hidden in cross-tab mode). It used to run only after an explicit `startAutoRefresh()`. `withOptions(..., { auth: { autoRefreshToken: false } })` keeps it off; `auth.free()` / `client.free()` stop it. As in auth-js, the refresh timer is unref'd in Node.js and Deno (`timeout.unref()` / `Deno.unrefTimer`), so a client that is never freed does not keep the process alive.
- auth: `FileStore::is_shared()` is `true`, so an `AuthClient` on a `FileStore` runs in cross-tab mode by default: several processes sharing one session file (CLI invocations, a daemon and a CLI) have the same stale-writer hazard as browser tabs. Cost: one extra file read per refresh commit and per terminal rejection; no behaviour change otherwise (there is no broadcast on native; `reload_session()` is the other half). `AuthClientOptions::cross_tab(false)` opts out.

### Removed

- auth: `AuthClient::oauth_revoke_token` (deprecated in 0.5.3). Supabase Auth has no `/oauth/revoke` endpoint; use `oauth_revoke_grant`.
- realtime: `ChannelState::Leaving` (deprecated in 0.5.2). Unsubscribing goes straight to `Closed`.

### Changed

- realtime: `RealtimeClient::connect()` called while another `connect()`, or a connection started by `subscribe()`, is being opened now waits for that connection and returns its outcome: `Ok(())` once it is open, the connect error if it fails, `ConnectionClosed` if `disconnect()` abandons it. It used to return `Ok(())` at once. `connect()` while connected, or while the client reconnects on its own (during a backoff or an attempt), is still an immediate `Ok(())` no-op.

### Fixed

- auth: a client that fell behind another client's refresh-token rotation on a shared store (a second browser tab, two rotations behind) got `refresh_token_already_used` and removed the stored session, signing the other tab out. In cross-tab mode (the default on `LocalStorageStore`) the rejection is checked against a fresh storage read: when storage holds another chain, that chain is adopted and nothing is cleared.
- auth: a `ManagedOAuthGrant` on a `SessionStore` whose refresh result arrived after the grant had been revoked or its tokens replaced still wrote that result to the store (the new tokens were persisted before the "still current" check), so a later load — in another process, or the first load of this one, if it was still out — resurrected a signed-out grant. The result of a chain that is no longer the stored one is now written nowhere; the caller gets the newer tokens or `NoSession` / `GrantRevoked`, as the in-memory checks already did.
- auth: a grant's refresh result that the first storage load had already read back and installed (the persisted record outliving a sign-out under the persist) was treated as "replaced while in flight", so the refresh token it had spent was forgotten and a later `refresh_session` with that token would have sent it again into GoTrue's reuse detection; it is now remembered as spent, like any rotation. Tokens the first load installs also lift a grant's revocation, an `invalidate()` and a client-authentication pause, as a store does (found by the whole-machine property test and its hunt for siblings; both are deterministic scenarios now).

### Tests and CI

- auth: 46 cross-tab scenario tests (`src/token_machine/tests/scenarios_sync.rs`: adopted events, reload, visibility, the commit guard, the stale-tab hazard above), also run on wasm32 in Node, where `make wasm-test-auth-machine` now runs the auth crate's whole `--lib` (the cross-tab component's tests included); the whole-machine property test now runs session machines in cross-tab mode at random with another tab's events, reloads, visibility changes and storage changing behind the machine's back, checking that a guarded result never commits or clears before the storage read, that a terminal rejection never deletes a chain storage replaced, and the usual exactly-once and replay-determinism invariants.
- wasm: `tests/wasm-node/auth.test.js` covers `withOptions`, `onAuthStateChange`, `initialize`, the auto-refresh default and controls, and cross-tab sync between two clients of one Node process over a real `BroadcastChannel` (Node has no `localStorage`, so the shared-storage half is covered by the Rust scenarios; no headless-browser run).

## [0.5.3] - 2026-12-12

### Added

- auth: `ManagedOAuthGrant` (module `oauth_grant`), a managed OAuth 2.1 grant for third-party clients of a Supabase project, on the same token state machine as `AuthClient`'s session. `ManagedOAuthGrant::builder(project_url, client_id)` / `builder_for(&auth, client_id)` / `from_code_exchange(&auth, params)`, then `.client_secret()`, `.client_auth(OAuthClientAuth)` (default `Basic` with a secret, `None` without), `.tokens()`, `.persist(callback)` (any `TokenPersister`; an async closure taking `OAuthTokens`) or `.store(Arc<dyn SessionStore>, key)`, `.refresh_margin()` (default 60 s), `.auto_refresh(bool)` / `.auto_refresh_config()`. `access_token()` refreshes single-flight within the margin; new tokens are persisted before they are handed out (a failed persist fails that call, holds the tokens and saves them again on the next call, never re-sending the spent refresh token); `invalidate()` forces the next refresh; `set_tokens()`; `tokens()`; `on_change()` (`OAuthGrantEvent::TokenRefreshed` / `Revoked { reason }`); `is_revoked()`. A terminal rejection (`refresh_token_already_used`, `refresh_token_not_found`, `session_not_found`, `session_expired`, `user_banned`, `invalid_grant`, `invalid_client`, `unauthorized_client`, in GoTrue's or the RFC 6749 error shape) revokes the grant: every call then fails with `AuthError::GrantRevoked` without a request until new tokens are set. Transient failures keep serving the unexpired token. A rejected client authentication (`invalid_credentials`, `invalid_client`, any other 401) fails with `AuthError::OAuthClientAuthFailed` at once, for every caller waiting on that request; the tokens are kept (not revoked) and nothing retries on its own (auto-refresh pauses) until the next `access_token()`, `invalidate()` or `set_tokens()`. GoTrue has no client-side token revocation endpoint, so there is no `revoke()`; a user ends a grant with `oauth_revoke_grant`.
- auth: `OAuthTokens`, the persisted token record of a grant (serde, redacted `Debug`, `TryFrom<OAuthTokenResponse>`), and the `TokenPersister` trait.
- auth: `OAuthClientAuth` (`Basic` / `Post` / `None`, the RFC 7591 `token_endpoint_auth_method` values `client_secret_basic` / `client_secret_post` / `none`). `CreateOAuthClientParams` and `UpdateOAuthClientParams` gain `token_endpoint_auth_method`, `OAuthClient::client_auth()` reads it back, `OAuthTokenExchangeParams::client_auth()` chooses the method of `oauth_token_exchange`, and `AuthClient::oauth_token_refresh_with_client_auth` is `oauth_token_refresh` with a method. `Basic` sends `Authorization: Basic` with the id and secret form-urlencoded (RFC 6749 §2.3.1) and neither in the body. Without a method the stateless functions behave as before (credentials in the form body), which GoTrue rejects for clients registered with its default `client_secret_basic`.
- auth: `AuthError::RefreshTokenAlreadyUsed`, `AuthError::GrantRevoked` and `AuthError::OAuthClientAuthFailed`.

### Changed

- auth: `AuthClient::oauth_token_refresh` remembers the OAuth refresh tokens it rotated (the last 64, per client, shared with grants built by `builder_for`) and fails with `AuthError::RefreshTokenAlreadyUsed`, without sending a request, when given one again. GoTrue tolerates a reused token for a short window so a client that lost a response can retry; a client that rotated the token did not lose the response, so the guard is stricter on purpose.

- auth: the session subsystem of `AuthClient` (stored session, single-flight refresh, spent refresh tokens, lazy storage load, auto-refresh loop) now runs on a Sans-IO token state machine driven by one background task per client, replacing the session `RwLock`, the refresh lock, the spent-token mutex, the auto-refresh task state and the lazy-init cell. The public API is unchanged and session behaviour is identical: the existing hardening, live and wasm suites pass unmodified.

### Deprecated

- auth: `AuthClient::oauth_revoke_token`. Supabase Auth has no RFC 7009 `/oauth/revoke` endpoint, so it always failed with 404. Use `oauth_revoke_grant` (the user revokes the client's grant); a `ManagedOAuthGrant` reports `Revoked` on its next refresh. Removal is planned for 0.6.0.

### Fixed

- auth: `clear_session()` (or a `sign_out()` of the stored token) called while the session was still being loaded from the `SessionStore` no longer loses to the load: the loaded session is discarded instead of being installed after the clear and resurrecting the signed-out user.

### Tests and CI

- auth: the token state machine is tested deterministically on a virtual wall clock (73 session and grant scenario tests, ports of the `AuthClient` session and hardening tests, also run on wasm32 in Node with `make wasm-test-auth-machine`) and by a whole-machine model-based property test over random interleavings of commands, refresh / storage / persist outcomes and clock movements, checking the machine's invariants after every step plus a determinism replay. CI runs it at 20,000 cases (`make test-auth-machine-proptest`, in the machine proptest job), and cargo-mutants covers `src/token_machine` nightly (`auth-token-machine`).
- auth: `tests/oauth_grant.rs` (wiremock) is part of the offline integration tests and of `make coverage-ci`.
- auth: the native-only dev-dependencies (tokio, wiremock, proptest, totp-rs, uuid) moved to the non-wasm32 dev-dependency table, and the unit test modules that need them are compiled on native targets only, so `cargo test -p supabase-client-auth --lib --target wasm32-unknown-unknown` builds.
- Design notes: `docs/design/auth-sans-io-plan.md` and `auth-sans-io-types.md`.

## [0.5.2] - 2026-12-12

### Added

- realtime: `RealtimeConfig::with_auto_connect(true)` (field `auto_connect`, default `false`): `subscribe()` on a client that is not connected (never connected, after `disconnect()`, or after the reconnect gave up) registers the channel, opens the connection itself and joins once it is open, like realtime-js `channel.subscribe()`. If that connection attempt fails, the subscribe returns the connect error and the channel is not registered. The default is unchanged: such a `subscribe()` fails with `ConnectionClosed`.

### Deprecated

- realtime: `ChannelState::Leaving`. It is never entered since 0.5.1 (unsubscribing goes straight to `Closed`) and will be removed in 0.6.0.

### Changed

- realtime: with a followed session token (`with_session_token` / `client.realtime()`), the first heartbeat no longer re-sends an `access_token` frame carrying the token every channel already joined with. A changed token is still pushed on the next heartbeat.

### Documentation

- realtime: `RealtimeChannel::update_access_token` and `RealtimeClient::set_auth` state the token precedence. A client-wide token (`set_auth`, or the followed session token) overwrites a channel's own token at the next sync or rejoin, as realtime-js `setAuth` does.

## [0.5.1] - 2026-12-12

### Changed

- realtime: the client now runs on a Sans-IO protocol state machine driven by one background task per client (no more per-connection tasks, locks and generation counters). The public API is unchanged, and protocol behaviour is identical: the existing protocol, hardening, live and wasm suites pass unmodified. The one observable difference: fire-and-forget calls (`set_auth`, `track`, `untrack`, `update_access_token`, `unsubscribe`, `send_broadcast` without ack) complete once the frame is queued, so a failed write no longer surfaces as an error from that call but as a reconnect (as in realtime-js).

### Added

- realtime: `RealtimeClient` and `RealtimeChannel` are `Send + Sync` on wasm32 too.

### Fixed

- realtime (wasm): `disconnect()` during an in-flight `connect()` now tears down the half-open WebSocket and its event handlers, instead of leaving the socket open and its handlers pointing at freed closures.

### Tests and CI

- realtime: the protocol state machine is tested deterministically on a virtual clock (95 scenario tests, also run on wasm32 in Node) and by model-based property tests over random interleavings of commands, server frames, connection events and clock jumps, checking the protocol invariants after every step plus a determinism replay; CI runs them at 20,000 cases, and cargo-mutants covers the machine nightly.
- Design notes: `docs/design/realtime-sans-io-plan.md` and `realtime-sans-io-types.md`.

## [0.5.0] - 2026-12-12

### Migration notes

- Rust 1.94 or newer is required (sqlx 0.9). With `direct-sql`, depend on `sqlx = "0.9"` yourself when you pass in or use a `PgPool`; in sqlx 0.9 `sqlx::query(..)` and friends take only `&'static str` or `sqlx::AssertSqlSafe(..)` for your own dynamic statements (the client's query builders need no change on your side).
- core: `PoolConfig { max_connections: 10, ..PoolConfig::default() }` → `PoolConfig::new().max_connections(10)`; `RetryConfig { .. }` struct literals → `RetryConfig::new()` plus setters (or `let mut c = RetryConfig::default(); c.max_retries = 5;`). Build a `SupabaseResponse` with `SupabaseResponse::ok(..)`, `ok_with_count`, `created`, `no_content` or `error` and adjust its `pub` fields afterwards. Add a `_ =>` arm when matching `StatusCode` or `KeyKind`.
- realtime: `RealtimeConfig`, `ReconnectConfig` and `PostgresChangesFilter` can no longer be built with struct literals outside the crate: use `RealtimeConfig::new(url, key)` / `RealtimeConfig::default()` / `ReconnectConfig::default()` / `PostgresChangesFilter::new` plus the `with_*` setters (fields stay `pub`, so `cfg.field = value` on an existing value still works). Decode the payload types from JSON instead of building them. Add a `_ =>` arm when matching `ChannelState`, `SubscriptionStatus` or `PostgresChangesEvent`.
- realtime: `PhoenixMessage`, `JoinPayload`, `JoinConfig`, `BroadcastConfig`, `PresenceConfig`, `PresenceDiff` and `PresenceEntry` were protocol internals and are no longer public; configure channels through `ChannelBuilder` (`broadcast_self`, `broadcast_ack`, `presence_key`, `presence_enabled`, `private`, `on_postgres_changes`), and read presence through the presence callbacks / `RealtimeChannel::presence_state`.
- functions: add a `_ =>` arm when matching `FunctionRegion` or `InvokeBody`; decode `FunctionsApiErrorResponse` and `SseEvent` instead of building them with struct literals. A global `x-region` header now overrides `InvokeOptions::region` / `with_region` for the header; pass `x-region` per call with `InvokeOptions::header` to override it. If your `SupabaseClient` sets a global `Content-Type` header and you relied on the computed body type, pass it per call with `InvokeOptions::content_type`.
- graphql: decode `GraphqlResponse`, `Connection`, `Edge`, `PageInfo`, `MutationResult`, `GraphqlApiError` and `GraphqlErrorLocation` instead of building them with struct literals; build `OrderByEntry` with `OrderByEntry::new(column, direction)`. Add a `_ =>` arm when matching `FilterOp`.
- auth: build `UpdateUserParams`, `AdminCreateUserParams`, `AdminUpdateUserParams`, `MfaChallengeParams`, `AuthClientOptions` and `AutoRefreshConfig` with `X::new()` / `X::default()` plus the setters (e.g. `UpdateUserParams::new().password("..")`) instead of struct literals; the other auth params use their existing constructors (`SignUpParams::email`, `VerifyOtpParams::email`, ...). Fields stay `pub`. Decode `Session`, `User`, `Factor`, `AuthResponse` and the other response types from JSON instead of building them; use `JwksResponse::new(keys)` for pinned keys and `AuthError::api(status, message, code)` to build an API error. Match `AuthError::Api { status, .. }` with `..`, and add a `_ =>` arm when matching `FactorType`, `FactorStatus`, `AuthenticatorAssuranceLevel`, `OAuthProvider`, `OtpType`, `OtpChannel`, `Web3Chain`, `AuthChangeEvent`, `GenerateLinkType`, `ResendType` or the `OAuthClient*` enums.
- storage: option types (`FileOptions`, `BucketOptions`, `SearchOptions`, `SearchV2Options`, `DownloadOptions`, `TransformOptions`, `MoveOptions`, `CopyOptions`, `CopyObjectMetadata`, `PurgeCacheOptions`, `SignedUploadUrlOptions`, `SortBy`, `SortByV2`, the analytics / vector option types and `CreateTableRequest`, `CreateIndexOptions`, `QueryVectorsOptions`, `VectorObject`, `VectorData`, `MetadataConfiguration`) can no longer be built with struct literals outside the crate: use `X::new(..)` / `X::default()` plus the setters (fields stay `pub`). Decode server types (`Bucket`, `FileObject`, `FileInfo`, `UploadResponse`, the signed-URL and list responses, analytics / vector responses, `StorageApiErrorResponse`, `ResumableUploadResult`, ...) instead of building them. Add a `_ =>` arm when matching `VersioningStatus`, `ResizeMode` or `ImageFormat`.
- query: `.csv().execute()` / `.geojson().execute()` now return `CsvResponse` / `GeoJsonResponse` instead of `Result<String, _>` / `Result<Value, _>`. Replace `.execute().await?` with `.execute().await.into_result()?` (or read `resp.data` / `resp.into_data()` after checking `resp.error`); `resp.status` and `resp.count` are new. `CsvSelectBuilder` / `GeoJsonSelectBuilder` are now aliases of `SelectBuilder<CsvFormat>` / `SelectBuilder<GeoJsonFormat>`, so every select modifier (`explain`, `head`, ...) keeps working after `.csv()` / `.geojson()`.
- query: build `ExplainOptions` with `ExplainOptions::default()` plus the setters (`.analyze(true).verbose(true).format(ExplainFormat::Text)`) instead of a struct literal; build the REST backend with `QueryBackend::rest(http, base_url, api_key, schema)` instead of `QueryBackend::Rest { .. }` and the direct-SQL backend with `QueryBackend::direct_sql(pool)` instead of `QueryBackend::DirectSql { .. }`. Add a `_ =>` arm when matching `SqlParam` or `QueryBackend`.

### Changed (breaking)

- sqlx is now built with `default-features = false` (only `runtime-tokio`,
  `postgres`, `json`, `time`, `uuid` and the TLS backend). If your code used
  sqlx's `macros`, `migrate` or `any` features through this crate's
  feature unification, enable them on your own `sqlx` dependency.
- `SupabaseResponse::with_status` / `with_count` no longer require `T: Clone`.
- core: `sqlx` 0.8 → 0.9 behind the `direct-sql` feature. The `sqlx` types in the public API (`PgPool` in `SupabaseClient::from_pool`, `pool()`, `pool_arc()`, `ClientBuilder::build_with_pool`) are now the 0.9 ones, so applications that hand a pool in or take it out must move to sqlx 0.9 as well. The TLS feature mapping is unchanged (`rustls` → `tls-rustls-aws-lc-rs`, `native-tls` → `tls-native-tls`).
- MSRV: Rust 1.94 (was 1.89), required by sqlx 0.9. The CI MSRV job checks the libraries with that toolchain.
- core: `#[non_exhaustive]` on `PoolConfig`; build it with `PoolConfig::new()` / `PoolConfig::default()` and the new chainable setters `max_connections`, `min_connections`, `acquire_timeout`, `idle_timeout`, `max_lifetime` (fields stay `pub`).
- core: `#[non_exhaustive]` on `SupabaseResponse<T>` and `RetryConfig` (fields stay `pub`; `RetryConfig` already had `new` / `Default` and setters for every field), and on the enums `StatusCode` and `keys::KeyKind` (`SupabaseError` and `http::BodyReadError` already were). `Row` (tuple newtype) and the private-field types `SupabaseConfig`, `ClientBuilder`, `HttpClient`, `AccessToken`, `Extensions` are unchanged.
- realtime: `#[non_exhaustive]` on the config types `RealtimeConfig`, `ReconnectConfig`, `PostgresChangesFilter`.
- realtime: `#[non_exhaustive]` on the server payload types `PostgresChangePayload`, `ColumnInfo`, `PresenceMeta`.
- realtime: the Phoenix wire types `PhoenixMessage`, `JoinPayload`, `JoinConfig`, `BroadcastConfig`, `PresenceConfig`, `PresenceDiff` and `PresenceEntry` are now crate-private (removed from `supabase_client_realtime::types` and the crate root); no public API took or returned them.
- realtime: `#[non_exhaustive]` on the enums `ChannelState`, `SubscriptionStatus`, `PostgresChangesEvent` (`RealtimeError` already was).
- functions: `#[non_exhaustive]` on `FunctionRegion` and `InvokeBody` (`FunctionsError` already was; `HttpMethod` stays exhaustive), and on the server-decoded structs `FunctionsApiErrorResponse` and `SseEvent`.
- functions: `Content-Type` precedence now matches functions-js (`{ ...computed, ...client headers, ...invoke headers }`): a global `Content-Type` header of the `SupabaseClient` transport now wins over the type computed from the body (`application/json`, `text/plain`, `application/octet-stream`); a per-call `InvokeOptions::content_type` or `Content-Type` header still wins over both. A multipart body keeps its boundary `Content-Type` unless overridden per call. Previously the computed type always beat the global header.
- functions: `x-region` precedence now matches functions-js: a global `x-region` header of the `SupabaseClient` transport wins over the header computed from `InvokeOptions::region` / `FunctionsClient::with_region`; a per-call `x-region` header still wins over both. The `forceFunctionRegion` query parameter still follows the computed region. Previously the computed region header beat the global one.
- graphql: `#[non_exhaustive]` on `FilterOp` (pg_graphql adds operators).
- graphql: `#[non_exhaustive]` on the response types `GraphqlResponse`, `Connection`, `Edge`, `PageInfo`, `MutationResult`, `GraphqlApiError`, `GraphqlErrorLocation`, and on `order::OrderByEntry` (`GraphqlError` already was; `IsValue`, `OrderByDirection`, `GqlFilter` and `MutationKind` stay exhaustive).
- auth: `#[non_exhaustive]` on every parameter / option type (`SignUpParams`, `SignInWithPasswordParams`, `SignInWithOtpParams`, `SignInAnonymouslyParams`, `SignInWithIdTokenParams`, `UpdateUserParams`, `VerifyOtpParams`, `ResendParams`, `SsoSignInParams`, `MfaEnrollParams`, `MfaVerifyParams`, `MfaChallengeParams`, `AdminCreateUserParams`, `AdminUpdateUserParams`, `GenerateLinkParams`, `CreateOAuthClientParams`, `UpdateOAuthClientParams`, `OAuthAuthorizeUrlParams`, `OAuthTokenExchangeParams`, `Web3SignInParams`, `AuthClientOptions`, `AutoRefreshConfig`).
- auth: `#[non_exhaustive]` on every response type (`Session`, `User`, `Identity`, `Factor`, `AuthResponse`, `MfaEnrollResponse`, `MfaTotpInfo`, `MfaChallengeResponse`, `MfaUnenrollResponse`, `MfaListFactorsResponse`, `AuthenticatorAssuranceLevelInfo`, `AmrEntry`, `SsoSignInResponse`, `LinkIdentityResponse`, `AdminUserListResponse`, `GenerateLinkResponse`, `GenerateLinkProperties`, `OAuthClient`, `OAuthClientListResponse`, `OAuthAuthorization*`, `OAuthRedirect`, `OAuthGrant`, `OAuthTokenResponse`, `OpenIdConfiguration`, `JwksResponse`, `Jwk`, `PkcePair`, `AuthStateChange`, `JwtHeader`, `VerifiedClaims`, `GoTrueErrorResponse`).
- auth: `#[non_exhaustive]` on the enums `FactorType`, `FactorStatus`, `AuthenticatorAssuranceLevel`, `OAuthProvider`, `OAuthClientGrantType`, `OAuthClientResponseType`, `OAuthClientType`, `OAuthClientRegistrationType`, `OAuthAuthorizationDetailsResponse`, `OtpType`, `OtpChannel`, `Web3Chain`, `AuthChangeEvent`, `GenerateLinkType`, `ResendType` (`AuthError` and `AuthErrorCode` already were; `FlowType` and `SignOutScope` stay exhaustive).
- auth: `AuthError::Api` gains a `weak_password: Option<WeakPassword>` field and is itself `#[non_exhaustive]`: patterns need `..`, and it can no longer be built with a struct literal outside the crate (use `AuthError::api`).
- auth: `MfaListFactorsResponse` gains a `webauthn` field.
- storage: `#[non_exhaustive]` on the option types `BucketOptions`, `FileOptions`, `MoveOptions`, `CopyObjectMetadata`, `CopyOptions`, `PurgeCacheOptions`, `SearchOptions`, `SortBy`, `SignedUploadUrlOptions`, `DownloadOptions`, `SortByV2`, `SearchV2Options`, `TransformOptions`; analytics `ListAnalyticsBucketsOptions`, `ListNamespacesOptions`, `ListTablesOptions`, `CreateTableRequest`; vectors `ListVectorBucketsOptions`, `MetadataConfiguration`, `CreateIndexOptions`, `ListIndexesOptions`, `VectorData`, `VectorObject`, `GetVectorsOptions`, `ListVectorsOptions`, `QueryVectorsOptions`.
- storage: `#[non_exhaustive]` on the server-decoded types `Bucket`, `FileObject`, `FileInfo`, `UploadResponse`, `SignedUrlResponse`, `SignedUrlBatchEntry`, `SignedUploadUrlResponse`, `SignedUploadResponse`, `SearchV2Object`, `SearchV2Folder`, `SearchV2Result`, `CreateBucketResponse`, `StorageApiErrorResponse`, `ResumableUploadResult`; analytics `AnalyticBucket`, `ListNamespacesResponse`, `NamespaceMetadata`, `UpdateNamespacePropertiesResponse`, `TableIdentifier`, `ListTablesResponse`, `LoadTableResult`, `CommitTableResponse`; vectors `EncryptionConfiguration`, `VectorBucket`, `VectorBucketName`, `ListVectorBucketsResponse`, `VectorIndex`, `VectorIndexName`, `ListIndexesResponse`, `VectorMatch`, `GetVectorsResponse`, `ListVectorsResponse`, `QueryVectorsResponse`.
- storage: `#[non_exhaustive]` on the enums `VersioningStatus`, `ResizeMode`, `ImageFormat` (`StorageError` and `LifecycleRuleStatus` already were; `SortOrder` stays exhaustive).
- storage: new public fields `FileOptions::headers` and `FileInfo::{content_encoding, updated_at, archived_at, is_delete_marker, is_versioned}` (breaking only for struct literals, which `#[non_exhaustive]` now rules out anyway).
- query: `.csv()` / `.geojson()` are now output-format modifiers on the select builder, like postgrest-js: `CsvSelectBuilder` / `GeoJsonSelectBuilder` are type aliases of `SelectBuilder<CsvFormat>` / `SelectBuilder<GeoJsonFormat>` (new uninhabited marker enums), so they keep and accept every select modifier (filters, order, limit/range, count option, schema, `explain`, `head`, `no_retry`). `execute()` returns `CsvResponse` / `GeoJsonResponse` (aliases of the new `#[non_exhaustive]` `FormattedResponse<D>`: `data`, `error`, `count`, HTTP `status`; `is_ok`, `is_err`, `into_result`, `into_data`) instead of `Result<String, SupabaseError>` / `Result<Value, SupabaseError>`. Errors are reported in `error` like a normal select, and a PostgREST JSON error body is now parsed into `SupabaseError::PostgRest { message, code }` (it used to be the raw body).
- query: `#[non_exhaustive]` on `ExplainOptions` (with `Default`), on `SqlParam`, and on `QueryBackend` and its `Rest` and `DirectSql` variants. `CountOption`, `TextSearchType`, `ExplainFormat`, `OrderDirection`, `NullsPosition`, `IsValue`, `PatternQuantifier` and `RpcMethod` stay exhaustive (fixed PostgREST / Postgres domains); the builders already had private fields; the `#[doc(hidden)]` internals of `sql` (`SqlParts`, `FilterCondition`, the operator enums) are not stable API and unchanged.

### Added

- realtime: `Default` for `RealtimeConfig` (empty URL / key, otherwise the `new` defaults); setters `RealtimeConfig::with_url`, `with_api_key`, `with_heartbeat_interval`, `with_subscribe_timeout`, `with_header`; `ReconnectConfig::with_intervals`, `with_fallback`; `PostgresChangesFilter::with_table`.
- graphql: `OrderByEntry::new(column, direction)`.
- graphql: pg_graphql filter operators `regex`, `iregex`, `contains`, `containedBy`, `overlaps` (`FilterOp::Regex`, `Iregex`, `Contains`, `ContainedBy`, `Overlaps`; `GqlFilter::regex`, `iregex`, `contains`, `contained_by`, `overlaps`).
- auth: weak-password reasons. A `weak_password` error from sign-up, `update_user` or admin user create/update now carries GoTrue's `weak_password.reasons` (`length`, `characters`, `pwned`, ...) in `AuthError::Api { weak_password: Some(WeakPassword { reasons }), .. }`; read them with `AuthError::weak_password_reasons()`. Like supabase-js `AuthWeakPasswordError`, the code stays `AuthErrorCode::WeakPassword` (also set when an older GoTrue sends only the `weak_password` object) and the reasons are empty when GoTrue sends none. New `WeakPassword` type and `GoTrueErrorResponse::weak_password`.
- auth: `MfaListFactorsResponse::webauthn` lists the user's verified WebAuthn factors, like supabase-js `mfa.listFactors()`.
- auth: `UpdateUserParams::new`, `AdminCreateUserParams::new`, `AdminUpdateUserParams::new` and setters for all their fields; `MfaChallengeParams::new` / `channel`; `AutoRefreshConfig::new` / `check_interval` / `refresh_margin` / `max_retries`; `JwksResponse::new`; `AuthError::api`.
- storage: `FileOptions::headers` with `header(name, value)` / `headers(iter)` (storage-js `FileOptions.headers`): extra request headers for `upload`, `update`, `upload_to_signed_url` and the streaming uploads; the wasm binding's `FileOptions` accepts the same as a `headers` object. They are applied last but never replace a header the crate sets: `content-type`, `content-length`, `apikey`, `authorization` always win, and `cache-control`, `x-upsert`, `x-metadata`, `content-encoding` win when their option is set (storage-js lets custom headers override everything).
- storage: `FileInfo` gains `content_encoding`, `archived_at`, `is_delete_marker`, `is_versioned` (returned by the `info` endpoint) and `updated_at` (storage-js `FileObjectV2` parity, deprecated there; current servers send `last_modified` instead, so it is usually `None`).
- storage: constructors and setters for the option types: `SortBy::new`, `SortByV2::new` / `order`; `ListVectorBucketsOptions::new` / `prefix` / `max_results` / `next_token`; `ListIndexesOptions::new` / `prefix` / `max_results` / `next_token`; `MetadataConfiguration::new` / `non_filterable_metadata_keys`; `GetVectorsOptions::new(keys)` / `return_data` / `return_metadata`; `ListVectorsOptions::new` / `max_results` / `next_token` / `return_data` / `return_metadata` / `segment_count` / `segment_index`; `CreateIndexOptions::data_type` / `metadata_configuration`; `QueryVectorsOptions::next_token`.
- query: `ExplainOptions` setters `analyze`, `verbose`, `settings`, `buffers`, `wal`, `format`; `QueryBackend::rest(http, base_url, api_key, schema)` and `QueryBackend::direct_sql(pool)` (a `PgPool` or `Arc<PgPool>`); `FormattedResponse` / `CsvResponse` / `GeoJsonResponse` and the `CsvFormat` / `GeoJsonFormat` markers (also in the `supabase-client-sdk` prelude: `CsvResponse`, `GeoJsonResponse`).

## [0.4.1] - 2026-12-12

### Security

- Storage: a bucket id or object path with a tab, CR or LF inside a dot
  segment (e.g. `".\t."`) resolved to `..` after URL parsing and sent the
  request, with the API key, outside the bucket prefix. Such ids and paths
  are now rejected with `StorageError::InvalidPath`, analytics namespace and
  table names reject them too, and URL building strips them before the
  dot-segment check.
- Query: table, schema, column, function, parameter and constraint names
  containing control characters (NUL, CR, LF, tab, DEL, C1), SQL comment
  markers (`/*`, `*/`) or a backslash are rejected (previously only `"`,
  `;` and `--`). The direct-SQL `qualified_table()` now quotes both parts.
- Core: global `apikey`, `Authorization`, `Proxy-Authorization` and
  `Cookie` headers set with `ClientBuilder::header` / `global_headers` are
  marked sensitive, so they no longer print in `Debug` output of
  `ClientBuilder`, `SupabaseClient` and `HttpClient`, and an invalid value
  is no longer echoed in the `build()` error.

### Added

- Auth: `reset_password_for_email_with_options` (`ResetPasswordOptions {
  redirect_to, captcha_token }`), `verify_otp_with_options`
  (`VerifyOtpOptions { redirect_to, captcha_token }`) and
  `update_user_with_options` (`UpdateUserOptions { email_redirect_to }`),
  matching the auth-js options. Captcha tokens are sent as
  `gotrue_meta_security.captcha_token`.
- Storage: bucket lifecycle configuration (`get_bucket_lifecycle`,
  `update_bucket_lifecycle`, `delete_bucket_lifecycle`) with
  `BucketLifecycleConfiguration`, `LifecycleRule`, `LifecycleRuleStatus`,
  `LifecycleFilter` and `NoncurrentVersionExpiration`, matching storage-js.
  A bucket without a policy fails with
  `StorageError::code() == Some("NoSuchLifecycleConfiguration")`.
- Storage: `ResumableUpload::content_encoding` sends `contentEncoding` in
  the TUS `Upload-Metadata`.
- Functions: `FunctionsClient::with_region` sets a client-wide default
  region; a per-call `InvokeOptions::region` wins and `FunctionRegion::Any`
  sends none.
- Realtime: `RealtimeChannel::http_send` always broadcasts over
  `POST /realtime/v1/api/broadcast`, even while joined, and
  `RealtimeClient::broadcast` sends a one-shot public broadcast without a
  channel or WebSocket.
- SDK prelude: the new auth option and storage lifecycle types.

### Fixed

- Auth: `update_user` with a new `email` in the PKCE flow sends
  `code_challenge` and stores the verifier, so the confirmation link can be
  completed with `exchange_code_for_session`; a failed request discards it.
- Auth: admin `list_users` fills `next_page`, `last_page` and `total` from
  GoTrue's `Link` and `X-Total-Count` response headers (malformed values are
  ignored; body fields remain the fallback), instead of always `None`.
- Auth: `sign_in_with_sso` in the PKCE flow sends `code_challenge` /
  `code_challenge_method` and stores the verifier, so the SSO callback can
  be completed with `exchange_code_for_session`; a failed request discards
  it. A caller-supplied `code_challenge` is sent unchanged.
- Auth: `link_identity` returns `AuthError::Serialization` when the
  response has no `url`, instead of `Ok` with an empty URL.
- Auth: `get_claims` calls arriving while the JWKS is being fetched now
  wait for that fetch and verify locally, instead of falling back to
  `GET /user`.
- Auth: `refresh_session` with a refresh token this client already rotated
  now returns the current session instead of re-sending the spent token,
  which GoTrue's reuse detection could treat as token theft and revoke the
  session.
- GraphQL: responses with `"errors": null` are treated as having no
  errors instead of failing to decode.
- Realtime: `remove_channel` / `remove_all_channels` on an `Errored`
  channel (after `phx_error` or a timed-out join) skipped `unsubscribe`, so
  no `phx_leave` was sent and the status callback never got `Closed`. They
  now have `unsubscribe` semantics in every state, like realtime-js
  `removeChannel`; `remove_all_channels` removes every channel even if one
  leave fails to send and returns the first error.
- Realtime: HTTP broadcasts (`RealtimeClient::broadcast`,
  `RealtimeChannel::http_send` and the `send_broadcast` fallback of a
  channel that is not joined) are bounded by `RealtimeConfig::send_timeout`
  as documented (the SDK sets it from `SupabaseClient::timeout()`), instead
  of the subscribe / channel timeout.
- Realtime: an access token changed with `set_auth` (or a session refresh)
  while a `phx_join` was waiting for its reply never reached that channel:
  the channel ended `Joined` with the old token and the new one was already
  recorded as synced. The current token is now pushed as an `access_token`
  frame as soon as such a join completes.
- Storage: resumable (TUS) uploads failed against storage-api with 400
  because every request carried a default `Content-Type: application/json`;
  the header is now sent only with JSON bodies.

### Changed

- A global `Authorization` header (for third-party auth such as Clerk,
  Auth0 or Firebase) now reaches PostgREST (queries, RPC, CSV, GeoJSON),
  Storage and Edge Functions instead of being replaced, and wins over both
  the API-key fallback and a signed-in user's token, as in supabase-js
  `fetchWithAuth`. A global `apikey` likewise replaces the client key there.
  `StorageClient::set_auth`, `FunctionsClient::set_auth` and
  `InvokeOptions::authorization` still win.
- Retries now match supabase-js postgrest-js: 1 s base delay capped at
  30 s (was 500 ms / 10 s), `OPTIONS` is retried along with `GET`/`HEAD`,
  network errors while sending (refused or reset connections, DNS
  failures) are retried but timeouts (including the connect timeout) are
  not, and each retry carries `X-Retry-Count`. Kept on purpose: equal
  jitter and a `Retry-After` capped at `max_delay`.
- Realtime: a timed-out first subscribe now keeps the channel and retries
  with backoff, reporting `TimedOut` through the status callback
  (realtime-js parity); `subscribe()` returns the channel instead of
  `SubscribeTimeout`.

### Tests and CI

- New tests across all crates, including:
  - property tests: SQL values never reach SQL text, filter values
    round-trip through the URL, storage paths never escape the bucket, the
    Phoenix frame codec round-trips and the realtime reader never panics
  - a JWT attack matrix (`alg: none`, algorithm confusion, key-type
    mismatch, broken JWKS, concurrent refetch)
  - success paths for the full auth admin API
  - realtime presence, subscribe timeout, reconnect schedule and
    `postgres_changes` routing
  - TUS conflict and cross-origin cases
  - derive compile-fail tests
- Fixed sleeps in the auth and realtime tests were replaced with
  event-driven waits.
- CI runs the new `offline` and `derive_ui` suites, enforces a 90%
  line-coverage floor, and runs cargo-mutants nightly on query, auth and
  the realtime protocol.
- New offline `hardening` suites for auth (wiremock, exact request shapes
  for every public flow) and realtime (mock Phoenix server: routing,
  presence, auth pushes, lifecycle, malformed frames, HTTP broadcast); the
  nightly mutation run uses them.
- New live tests for the 0.4.1 features (bucket lifecycle, TUS
  `contentEncoding`, HTTP broadcast, functions region, auth options, global
  `Authorization` precedence in PostgREST).
- The live test stack starts on Supabase CLI 3.x again (`[inbucket]` is now
  `[local_smtp]`).

### Documentation

- Every public item in every crate is documented; `#![warn(missing_docs)]`
  is on in all library crates.

## [0.4.0] - 2026-12-11

### Breaking changes

- **Dates and times use `time` 0.3 instead of `chrono`** (chrono is
  unmaintained, RUSTSEC-2026-0543). `SqlParam::{Timestamp, TimestampTz,
  Date, Time}` hold `time::{PrimitiveDateTime, OffsetDateTime, Date, Time}`,
  and `IntoSqlParam` is implemented for those types instead of chrono's.
  The timestamp fields of auth `User`, `Identity` and `Factor` are
  `Option<time::OffsetDateTime>`. `direct-sql` builds sqlx with its `time`
  feature, so `sqlx::FromRow` structs need `time` types for timestamp
  columns. Migration: `Utc::now()` becomes `OffsetDateTime::now_utc()` and
  `.timestamp()` becomes `.unix_timestamp()`; use
  `#[serde(with = "time::serde::rfc3339::option")]` for RFC 3339 fields,
  and the `supabase_client_sdk::time` re-export to match versions. The text
  sent to PostgREST and returned in direct-SQL rows is unchanged.
- **Core: one configured client, structured errors.** `SupabaseConfig`
  is `#[non_exhaustive]` with private fields: build it with
  `SupabaseConfig::new(url, key)` and the setters, read it with `url()`,
  `api_key()`, `default_schema()`, `db_url()`, `pool_config()`.
  `SupabaseError` is `#[non_exhaustive]`; `Http(String)` is now
  `Http { status, message, source }` (inspect with `status()`,
  `is_timeout()`, `is_connect()`, `reqwest_error()`; build with
  `SupabaseError::http`). `Database` is always present and holds a boxed
  error (`sqlx::Error` under `direct-sql`). The `Auth`, `Storage`,
  `Realtime`, `Functions` and `GraphQL` string variants and every
  `From<ServiceError> for SupabaseError` impl are gone: use
  `supabase_client_sdk::Error` or the service error. `SupabaseClient::http()`
  returns the configured `HttpClient` (`.inner()` gives the raw
  `reqwest::Client`, which skips the global headers and timeout).
  `BodyReadError` is `#[non_exhaustive]`. On wasm32 `SupabaseClient` is no
  longer `Send`/`Sync`.
- Query: `QueryBackend::Rest { http }` is an `HttpClient`, and
  `execute_rest*` take `&HttpClient`. `pub use sql::*` is replaced by an
  explicit list (`SqlParam`, `IntoSqlParam`, `IsValue`, `TextSearchType`,
  `OrderDirection`, `NullsPosition`, `CountOption`, `ExplainOptions`,
  `ExplainFormat`, `PatternQuantifier`); `SqlParts`, `FilterCondition` and
  the other internals are only under `supabase_client_query::sql` and
  hidden from the docs. `build_postgrest_rpc` was removed (use
  `build_postgrest_rpc_request`). GET/HEAD requests are now retried on
  503/520 and connect or timeout errors; call `.no_retry()` or
  `RetryConfig::disabled()` for single attempts.
- Auth: `AuthError` and `AuthErrorCode` are `#[non_exhaustive]`. The shared
  client behind `client.auth()` lives in the `SupabaseClient` instead of a
  process-wide registry, so it lasts as long as the `SupabaseClient` or a
  clone. Options passed to `auth_with_options` after the first `auth()` are
  still ignored; use `SupabaseClient::builder(..).auth_options(..)`.
- Storage, Functions, GraphQL, Realtime: the error enums are
  `#[non_exhaustive]` and their `From<_> for SupabaseError` impls are
  removed. `StorageClient::with_timeout` and `GraphqlClient::with_timeout`
  now also apply on wasm32.
- SDK: no more glob re-exports. Core types stay at the root; the rest is
  under `supabase_client_sdk::{query, auth, storage, functions, graphql,
  realtime}` (e.g. `supabase_client_sdk::QueryBuilder` becomes
  `supabase_client_sdk::query::QueryBuilder`). The prelude is unchanged and
  adds `Error`, `ClientBuilder`, `RetryConfig` and `ClientBuilderAuthExt`.
- Cargo: core pulls in `chrono` and `uuid` only with `direct-sql`;
  `wasm-bindgen-futures` in `supabase-client-wasm` is optional (enabled by
  every service feature).
- Auth: `get_session` returns `Result<Option<Session>>`. `set_session`
  takes `(access_token, refresh_token)` and validates the session; use
  `set_session_unchecked` to skip validation. `get_claims` is async and
  verifies the JWT (the old behaviour is `decode_claims_unverified`).
  `get_oauth_sign_in_url` is async. `generate_link` returns a typed
  `GenerateLinkResponse`. Subscriptions yield `InitialSession` first and
  `list_factors` returns only verified factors. The refresh margin is 90 s
  (was 60 s). New enum variants (`AuthChangeEvent::MfaChallengeVerified`,
  `AuthError::{Storage, PkceVerifierMissing}`): add wildcard arms.
- Query: `not(closure)` is now `not_filter(closure)`, and `filter(raw)` is
  now `raw_sql_filter(raw)`; `filter(col, op, val)` and `not(col, op, val)`
  are the new operator forms. `FilterCondition`, `FilterOperator` and
  `TextSearchType` have new variants. `ExplainOptions` and `SqlParts` have
  new fields (add `..Default::default()`), and `ExplainOptions::analyze`
  now defaults to `false`. `select_columns` is stored raw. Non-finite
  floats in a request body are an error. `range()` with invalid bounds is
  an error. `HTTPLog` is now `http_log`.
- Derive: a column name defaults to the serde name; a `#[column]`/serde
  mismatch is a compile error, as is `skip` with `primary_key`.
- GraphQL: the type name defaults to the collection name minus
  `Collection`; call `.type_name()` when it differs. `build()` returns
  values in the variables map instead of the query text. `execute::<T>`
  returns an error when the response carries both `errors` and `data`
  (use `execute_raw` to get both). JSON columns need `json_scalar`.
  Non-object `set`/`objects` values are rejected.
- Functions: `HttpError` and `RelayError` have a `context` field, and
  `InvokeBody` has `Multipart` and `Stream` variants; update struct
  literals and exhaustive matches.
- Storage: `StorageError::Api` has `code` and `status_code` fields and
  there is a new `StorageError::Io`. `upload_to_signed_url` returns
  `SignedUploadResponse`. `Bucket` has a `bucket_type` field, and other
  public structs gained fields. `create_signed_upload_url` errors when no
  token is returned (a token in the URL is accepted). `exists()` uses
  `GET` info, so a bad JWT or a missing bucket is now `Err`. Paths are
  normalized (`/a`, `a/`, `a//b`), and `move`/`copy`/`remove` normalize and
  validate keys. A numeric `cache_control` becomes `max-age=N`.
- Realtime: `ReconnectConfig`, `RealtimeConfig` and `PresenceConfig` have
  new fields, and `RealtimeError` has new variants. `send_broadcast` on an
  unjoined channel uses HTTP. `disconnect` fires `Closed`, `phx_close`
  unregisters the channel, broadcast event names are case-insensitive, and
  a binding mismatch fails `subscribe`. Realtime now depends on `reqwest`.
- wasm: the JS API uses camelCase names (`fromSelect`,
  `signInWithPassword`, `getSession`, `listBuckets`, `setAuth`, ...).
  `functions.invoke(name, {body, headers, method, region})` picks the
  result type from the response content type. `graphql.execute` resolves
  to `{data, errors}`. Errors are `Error` objects with `name`, `message`,
  `status` and `code`.

### Security

- `chrono` (unmaintained, RUSTSEC-2026-0543) is no longer a dependency;
  `cargo deny check advisories` passes.
- Logs no longer carry request data: the PostgREST URL (which held filter
  values), the functions error message and the realtime system payload were
  dropped from debug lines, and `reqwest` errors are stored without their
  URL.
- **All services: cross-origin redirects no longer leak the API key.**
  Every HTTP client (core, auth, storage, functions, GraphQL, realtime
  broadcast) follows redirects only within the same origin (scheme, host,
  port), up to 10 hops; a cross-origin redirect is returned as-is, so the
  `apikey` header never reaches another origin. Native only (on wasm32 the
  browser handles redirects). Shared via
  `supabase_client_core::http::{redirect_policy, client_builder}`.
- Auth: `get_claims` re-fetches the JWKS for an unknown `kid` at most once
  every 30 s (other unknown-`kid` tokens go to `GET /user`); concurrent
  misses share one fetch, no lock is held during the request, and the
  fetch has a 10 s timeout.
- Auth: `get_claims_with_keys` verifies only against the pinned keys; a
  token whose `kid` is not pinned is rejected.
- Auth: keys whose `use` is not `sig`, or whose `key_ops` lacks `verify`,
  are never used for verification; `exp`/`nbf` checks no longer overflow
  on extreme values.
- Auth: `FileStore` writes through a uniquely named `O_EXCL` temp file
  (never following a symlink), sets mode 0600 explicitly, fsyncs, then
  renames. The `file-store` feature now depends on `tempfile`.
- Query: bulk insert/upsert `columns=` quotes names containing list syntax
  (e.g. `,`), so one key can no longer be split into several columns.
- Functions: `SseStream` fails with `ResponseTooLarge` when a line or an
  event's data exceeds 1 MiB (`MAX_SSE_BUFFER_BYTES`).
- **Query: `order()`/`limit()` were silently dropped on update and
  delete, so a limited mutation changed every matching row.**
  `delete().eq("status", "stale").order(..).limit(1)` sent a `DELETE` for
  all stale rows. Over REST, `update()` and `delete()` now send the `order`
  and `limit` query parameters (rendered by the same code as `select()`).
  Modifiers a mutation cannot honour are refused with an error instead of
  being dropped: `range()`/offset on update and delete, any of
  `order`/`limit`/`range` on insert and upsert, and any of them on a
  direct-SQL mutation (Postgres has no `ORDER BY`/`LIMIT` there).
- Query: a direct-SQL upsert without a conflict target is an error, raw SQL
  filters are wrapped in parentheses, and `apikey`/`Authorization` header
  values are marked sensitive.
- Auth: secrets are redacted in the `Debug` output of about 20 types, and
  `AdminClient` warns when it is given a public key. `update_user` and
  `sign_out(token)` touch the stored session only when the token matches
  it.
- GraphQL: debug logs omit queries, values and bodies; error bodies are
  capped at 64 KiB; URLs that cannot be a base are rejected.
- Storage: resumable (TUS) uploads refuse locations on another origin.
- Dependencies: `url` 2.5.9 (RUSTSEC-2026-0592), `serde_json` 1.0.157
  (RUSTSEC-2026-0649, RUSTSEC-2026-0650, RUSTSEC-2026-0659), and the
  yanked `serde`/`serde_core`/`serde_derive` 1.0.229 and
  `pin-project-lite` 0.2.17 replaced in `Cargo.lock`.

### Added

- `pub use time` in supabase-client-query, supabase-client-auth and
  supabase-client-sdk (with the `query` or `auth` feature).
- **`SupabaseClient::builder(url, key)`** with `.schema()`, `.timeout()`,
  `.connect_timeout()`, `.header()` / `.global_headers()`,
  `.http_client(reqwest::Client)`, `.retry(RetryConfig)`, `.extension()`,
  `.allow_privileged_key()`, `.auth_options()` (via `ClientBuilderAuthExt`)
  and, with `direct-sql`, `.database_url()`, `.pool_config()`,
  `.connect()`, `.build_with_pool()`. Every service created from the client
  shares its connection pool, global headers and timeout; realtime passes
  the global headers and timeouts to the WebSocket handshake. Every request
  sends `X-Client-Info: supabase-rust/<version>`.
- **Retries:** `RetryConfig` (3 retries, 500 ms base, 10 s cap, jittered
  exponential backoff, `Retry-After` honoured) and
  `supabase_client_core::retry::send_with_retry`; `.no_retry()` on every
  query builder.
- `supabase_client_sdk::Error` and `Result<T>`, unifying the service errors
  with `status()`, `code()` and `is_timeout()`.
- `supabase_client_core::Extensions` (typed per-client state),
  `HttpClient` and `RequestBuilder`; `with_http_client` constructors on
  every service client.
- `SupabaseError::{status, code, is_timeout, is_connect, reqwest_error,
  http, database}`, `AuthError::{status, error_code}`,
  `AuthErrorCode::as_str`.
- `tracing` spans: `postgrest.request`, `auth.*`, `storage.*`,
  `functions.invoke`, `graphql.execute`. Tokens, bodies, query values and
  SQL parameters are never recorded.
- wasm: HTTP errors surface as `SupabaseHttpError` with a `status`.
- **Auth: session storage, PKCE and verified claims.** `SessionStore`
  (with `StoreFuture`, `MaybeSendSync`), `MemoryStore` and `FileStore`
  (feature `file-store`); `AuthClientOptions {storage, storage_key,
  flow_type, token_sink}` with `auth_with_options`; `FlowType::{Implicit,
  Pkce}` (PKCE for the OAuth URL, OTP, sign-up, password reset and
  `link_identity`, with the verifier stored); `initialize()`;
  `get_claims` verifies RS256, ES256 and EdDSA tokens against a cached JWKS
  and falls back to `/user`; `get_claims_with_keys`;
  `decode_claims_unverified`; `AuthClient::ptr_eq`. The `jwt-verify`
  feature (default) uses rsa 0.10, p256 0.14 and ed25519-dalek 3, which
  are pure Rust and work on wasm; the sdk's `auth` feature enables it.
- Auth: `SignUpParams`, `SignInWithPasswordParams`, `SignInWithOtpParams`
  and `SignInAnonymouslyParams` (redirect, `should_create_user`, `data`,
  captcha); `AdminClient::sign_out(jwt, scope)`;
  `AuthChangeEvent::MfaChallengeVerified`; `AuthError::{Storage,
  PkceVerifierMissing}`.
- **Storage: streaming, resumable uploads, vectors and analytics.**
  `upload_stream`, `update_stream`, `download_stream(_with_options)` and
  `ByteStream`, and TUS `resumable_upload(_file)`, `ResumableUpload`,
  `ResumableUploadResult` and `TUS_CHUNK_SIZE` (native only); `list_v2`;
  a `vectors()` client (buckets, indexes, vectors); `analytics()` for
  bucket CRUD and the Iceberg REST catalog (`analytics().from(bucket)` ->
  `AnalyticsCatalog` with namespaces and tables); `BUCKET_TYPE_*`
  constants and `BucketOptions` `bucket_type`/`versioning_status`
  (`VersioningStatus`).
- Storage: `try_get_public_url`, `get_public_url_with_options`,
  `create_signed_url_with_options`, `create_signed_urls_with_options`,
  `download_with_options` and `DownloadOptions` (including `cache_nonce`
  and `version_id`); `create_signed_upload_url_with_options`,
  `SignedUploadUrlOptions {upsert}` and `SignedUploadResponse`;
  `move_with_options`/`MoveOptions`, `copy_with_options`/`CopyOptions`
  (`copy_metadata`, `metadata`) and `CopyObjectMetadata`; `purge_cache`,
  `PurgeCacheOptions` and `StorageClient::purge_bucket_cache`;
  `info_with_version`; `FileOptions::content_encoding`;
  `StorageError::code()` and `status()`.
- **Functions: error context, streaming and multipart.**
  `FunctionsErrorContext` (status, full `HeaderMap`, body up to 64 KiB,
  JSON or text) and `FunctionsError::{context, status, is_fetch_error,
  is_timeout}`; `InvokeOptions::{body_multipart, body_stream, timeout}`
  with `MultipartForm`, `MultipartPart` and `StreamBody` (`body_stream`
  is native only); `invoke_stream` -> `FunctionStream`; `invoke_sse` ->
  `SseStream`/`SseEvent`; `FunctionResponse::{header_map, header_all}`.
- **GraphQL: field selection.** `QueryBuilder::select_fields` and
  `type_name`, `MutationBuilder::returning_fields` and `type_name`,
  `selection::Field` (re-exported at the crate root), `json_scalar`, and
  `GraphqlClient::with_timeout`.
- **Query: more filters and RPC.** `filter(col, op, val)`,
  `not(col, op, val)`, `not_filter(closure)`, `raw_sql_filter`,
  `is_distinct`, `like_all_of`/`like_any_of` and `ilike_all_of`/
  `ilike_any_of`, `or_raw` and `or_raw_referenced`; `FilterCollector`
  implements `Filterable` (the full operator set inside `or`/`not`);
  `PatternQuantifier`. `order_referenced(_with_nulls)`, `limit_referenced`
  and `range_referenced`. Insert and upsert `default_to_null`. RPC `.get()`,
  `.head()` and `.select()`, `Filterable` and `Modifiable` on `RpcBuilder`,
  `RpcMethod` and `rpc_get`. `ExplainOptions` `settings`, `buffers` and
  `wal`. `Table::updatable_columns`.
- Derive: `#[column(read_only)]` and `#[table(rename_all)]`; generics are
  supported, errors point at the offending span, and acronyms are
  snake-cased correctly.
- **Realtime: delivery and presence.** A broadcast ack waits for the
  reply (`AckTimeout`); broadcasts fall back to HTTP when the channel is
  not joined; presence `{key, enabled}` and `presence_enabled`; the `"*"`
  broadcast wildcard; `on_system`; `RealtimeConfig::{send_timeout,
  with_send_timeout, with_reconnect}`; `ReconnectConfig::{max_attempts,
  with_max_attempts, delay_for}`; `RealtimeError::{SendTimeout, AckTimeout,
  Http}`.
- **wasm: full API.** `getAccessToken`; `setSession({access_token,
  refresh_token})`, which validates the session and resolves to it;
  `getUser()` without an argument; `getOAuthUrl` is async; the complete
  storage bucket and file API (`WasmStorageBucket`); functions `setAuth`
  and `clearAuth`; GraphQL `clearAuth` and `operationName`; TypeScript
  declarations; features `auth`, `realtime`, `storage`, `functions`,
  `graphql` and `query`; a `wasm-release` build profile.
- The sdk prelude re-exports the new types.
- READMEs are updated for the new APIs. A build without a TLS feature
  supports only `http://` and `ws://`.

### Fixed

- **Query: `range_gt` and `range_lt` were swapped over REST.** They sent
  `sl` (`<<`) and `sr` (`>>`) respectively; they now send `sr` and `sl`,
  matching the direct-SQL backend (`>>`, `<<`) and postgrest-js.
- Query: `single()` and `maybe_single()` on insert, update, upsert and
  delete no longer set `limit(2)` (which, now that mutations send `limit`,
  would change which rows are written). Over REST they request a single
  object (`Accept: application/vnd.pgrst.object+json`), so PostgREST rolls
  the mutation back unless one row is affected; `maybe_single()` treats
  PostgREST's "0 rows" reply as an empty result.
- Query: mutations send `select=` for `select_columns`; `insert_many`
  unions keys, sends `columns=` and uses `missing=default`; the `explain`
  `Accept` header carries the format, `for` and options; `head()` honours
  the count option; scalar RPC fallback is escaped; error bodies are
  truncated to 1 KiB; the select cleaner keeps embeds such as
  `author(name, email)`; `Infinity`/`NaN` in filters is an error;
  `not(is not null)` no longer double-negates. Derive: `auto_generate` and
  `read_only` columns are excluded from updates.
- **Auth: auto-refresh signed the user out after transient errors.** After
  `max_retries` consecutive network or 5xx failures (about 90 seconds
  offline with the defaults) the session was cleared even though the
  refresh token was still valid. Transient failures now keep the session
  and refreshing continues; only a refresh token the server rejects clears
  it. A restart of auto-refresh no longer drops a rotated token.
- Auth: `SupabaseClient::auth()` returns one shared client (one refresh
  lock); `get_session` refreshes near expiry; `InitialSession`,
  `PasswordRecovery` and `MfaChallengeVerified` are emitted; `aal` comes
  from the JWT; session-slot sync happens under the lock; a `SystemTime`
  panic in `now_secs` on wasm is fixed; `sb_publishable_` and `sb_secret_`
  keys are covered by tests.
- **Functions: custom headers were sent twice.** A `Content-Type` or
  `Authorization` passed with `InvokeOptions::header` was added alongside
  the default (body content type, `set_auth`/session token), so the request
  carried two values. User headers now replace the defaults, as in
  functions-js: one value per header name. `Region::Any` sends no
  `x-region`, other regions use `?forceFunctionRegion=`, and
  `with_timeout` is honoured on wasm.
- GraphQL: filter, `set`, `objects` and `atMost` values are sent as typed
  variables (`$filter`, `$set`, `$objects`, `$atMost`), so enum columns
  work and JSON goes through `json_scalar`; `execute::<T>` reports errors
  before deserializing.
- Realtime: dropping the last `RealtimeClient` closes the socket and stops
  its tasks; panicking callbacks are caught; reconnecting continues
  indefinitely by default (`max_attempts` is opt-in), and giving up leaves
  the client `Errored` so `connect()` rejoins; the join reply is applied
  before events, so none are misrouted; postgres_changes bindings are
  validated against the server; system errors surface as `ChannelError`;
  sends time out instead of stalling the heartbeat, and the manual pong is
  gone; a per-channel rejoin timer runs after `phx_error` or a timeout;
  access-token sync is best-effort per channel; an unsubscribe during a
  join no longer races; `channels()` is exact; `disconnect` marks the
  client `Closed` and `connect()` rejoins; presence diffs are buffered and
  de-duplicated; wasm handlers are torn down.
- wasm: one shared client per service, so the session persists and the
  JWT reaches query, storage, functions, GraphQL and realtime;
  `setAccessToken` applies to all of them.

### Changed

- All crates are versioned 0.4.0.
- A non-UTC `OffsetDateTime` passed as a timestamptz parameter is converted
  to UTC (`+00:00`) before it is sent. A serialized auth `User` writes
  timestamps in `time`'s RFC 3339 form (`.5Z` where chrono wrote `.500Z`);
  both forms deserialize.
- Auth: `AutoRefreshConfig::max_retries` no longer signs the user out.
  After that many consecutive transient failures the loop backs off and
  retries every `max_retries`-th check instead of every check.
- Query: insert/upsert with `order`/`limit`/`range`, update/delete with
  `range()`, and direct-SQL mutations with any of them now return a
  `QueryBuilder` error (they were ignored before).
- Functions: an invalid `content_type` or region value is reported as
  `FunctionsError::InvalidConfig` before the request is sent.
- Manifests: removed the redundant `homepage` key; `repository` covers it.

### CI and tooling

- GitHub Actions are pinned by SHA. New jobs: `clippy_wasm`, `native_tls`
  (macOS and Windows), `wasm_node`, `live_integration`, `coverage` and an
  informational `semver` check. A weekly `audit.yml` workflow runs the
  security audit.
- release-plz is configured with a single version group and leaves the
  changelog untouched.
- docs.rs metadata and `doc_cfg` in every crate; new Makefile targets for
  the CI jobs.

## [0.3.0] - 2026-11-03

Security and correctness release. Users of 0.2.x should upgrade: see
"Security" below. It contains breaking changes; see "Breaking changes".

### Security

- **Storage, auth admin and functions: path traversal / query injection
  carrying the service-role key.** Bucket ids, object paths, user/factor/
  client/identity/authorization ids and function names were spliced into
  URLs, and `..` segments and `?` were honoured. For example
  `admin().delete_user("../../../../rest/v1/profiles?id=not.is.null")` sent a
  mass `DELETE` to PostgREST with the service-role bearer. Every URL is now
  built one percent-encoded segment at a time; empty, `.` and `..` segments
  are rejected (`StorageError::InvalidPath`, `AuthError::InvalidInput`,
  `FunctionsError::InvalidFunctionName`), and query strings never come from
  interpolated input.
- **Query: invalid filters were silently dropped, which could turn an
  update or delete into a whole-table operation.** A filter or order method
  whose column name failed validation logged a warning and returned the
  builder unchanged, so `delete().eq("id\"", 42)` sent an unfiltered
  `DELETE` (likewise `update`, and filters inside `not`/`or_filter`/
  `match_filter`). Invalid filters are now recorded and the request is
  refused with an error. A typed `update()` on a table without a primary
  key is an error instead of an `UPDATE` with no `WHERE`.
- **Direct-SQL injection.** The text-search config, `ON CONFLICT` columns
  and constraint, and select/returning lists were interpolated into SQL.
  They are now validated and quoted (text-search config as
  `'cfg'::regconfig`; columns as `*` or plain / double-quoted identifiers).
- **GraphQL injection.** Collection names, field names, object keys,
  filter and orderBy columns were spliced into the query, so a crafted key
  could add a second mutation (e.g. a `deleteFrom...`). All names must
  match `^[_A-Za-z][_0-9A-Za-z]*$` (`GraphqlError::InvalidInput`), strings
  are always quoted and escaped, and enum values come only from typed
  enums, so a value like `"NULL"` stays a string.
- **Private realtime channels joined as public.** `ChannelBuilder::private()`
  did not send `config.private = true`, so the channel joined as a public
  one and Realtime Authorization (RLS on `realtime.messages`) was not
  applied. It is now sent.
- **Secrets in `Debug` output.** `StorageClient`, `StorageBucketApi`,
  `FunctionsClient` (including the `set_auth` JWT), `InvokeOptions`,
  `AdminClient` and `GraphqlClient` printed the API key or tokens. They now
  have redacting `Debug` impls, and `apikey`/`Authorization` header values
  are marked sensitive.
- The `upload_to_signed_url` token is query-encoded and transport errors
  from that call no longer include the URL (and so the token).
- Error bodies are read up to 64 KiB; downloads and function responses can
  be capped (`with_max_download_size`, `with_max_response_size`) and given a
  total timeout (`with_timeout`).
- wasm32: `SupabaseClient::new` refuses a `service_role` JWT or `sb_secret_`
  key; `SupabaseClient::new_allowing_privileged_key` opts out (for wasm32
  builds that never run in a browser); sub-clients built directly log a
  warning.

### Fixed

- Auth sign-up returned and stored no session: GoTrue `/signup` answers with
  the session at the top level (autoconfirm) or a bare user (confirmation
  required). `AuthResponse` now deserializes both shapes.
- Auto-refresh could bring a session back after sign-out. Refreshes are
  single-flight (shared by the background task, `refresh_current_session`
  and `refresh_session` with the stored token) and the result is written
  back only if the stored refresh token is still the one used.
- The auto-refresh task outlived the client (it held a strong reference). It
  now holds a `Weak` reference and is aborted on drop; start/stop no longer
  drop the handle on lock contention. Sign-out stops the task; the next
  sign-in resumes it.
- Auto-refresh failures never wipe a newer session, and an invalid refresh
  token is not retried. Refresh errors keep GoTrue's message and
  `error_code`.
- `sign_out(SignOutScope::Others)` cleared the local session; it no longer
  does. A 401/403/404 from `/logout` now clears the local session (as
  supabase-js does) instead of leaving a stale one.
- Sessions without `expires_at` never refreshed; it is now filled from
  `expires_in`.
- `redirect_to` was ignored by `reset_password_for_email` and
  `admin().invite_user_by_email`; it is sent as a query parameter.
- Storage `x-metadata` is sent base64-encoded, as the storage server
  expects.
- Storage public/download URLs percent-encode path segments and
  form-encode the `download` filename.
- `StorageApiErrorResponse.status_code` and `GoTrueErrorResponse.code`
  accept a string or a number.
- `FunctionsClient::set_auth` no longer panics on a poisoned lock.
- Query: text-array elements are backslash-escaped in PostgREST values;
  column names inside `or=()`/`and=()` trees are quoted; the `Range` header
  uses checked arithmetic, is omitted for `limit(0)` and rejects negative
  values; RPC `POST` sends `Content-Profile`; `rollback()` sends
  `tx=rollback,handling=strict` (direct-SQL: runs in `BEGIN ... ROLLBACK`);
  typed `upsert()` no longer sends an insertable primary key twice;
  direct-SQL `count=exact` returns the window count and strips `__count`
  from rows (plain counted selects only).
- GraphQL: an empty or non-ASCII collection name no longer panics, and
  `errors` returned next to `data` are no longer dropped.
- Realtime: rejoining after a reconnect works (every join stores the new
  `join_ref`, registers the reply and rebuilds the postgres_changes id map;
  only channels joined on an older connection are rejoined, with the latest
  access token). postgres_changes events only reach their own bindings.
- Realtime: heartbeat tasks are tied to their connection and aborted on
  reconnect; a heartbeat still unacknowledged at the next tick drops the
  connection so it reconnects. Pong, binary and raw frames no longer end
  the stream.
- Realtime: a failed join unregisters the channel; `unsubscribe` closes and
  unregisters it; channels hold a weak client reference (no `Arc` cycle);
  `connect()` while connected or reconnecting is a no-op; connects are
  bounded by `RealtimeConfig::connect_timeout` (default 10 s); the wasm
  transport closes the socket on an open error or timeout.
- Realtime no longer panics with "Could not automatically determine the
  process-level CryptoProvider" when the application links more than one
  rustls crypto backend: `wss://` uses an explicit rustls config (the
  installed process provider, else aws-lc-rs).
- wasm bindings: results arrive as plain JS objects (not `Map`s) with 64-bit
  integers as numbers; a panic hook is installed by `new
  WasmSupabaseClient()` (and exported as `init_panic_hook()`).
- `#[derive(Table)]` works when only `supabase-client-sdk` is a dependency
  (the macro finds the query crate with proc-macro-crate, falling back to
  the sdk's hidden `__query` re-export).

### Added

- Issue #6: the signed-in user's JWT is used everywhere. `SupabaseClient`
  owns a shared `AccessToken` slot (`set_access_token`,
  `clear_access_token`, `access_token`, `bearer_token`,
  `access_token_handle`); `client.auth()` keeps it in sync with the session
  (sign-in, refresh, sign-out). Query, storage, functions, GraphQL and
  realtime clients created from the same `SupabaseClient` send it as
  `Authorization: Bearer <jwt>`, with the API key still in `apikey`; after
  sign-out they fall back to the API key. Realtime channels join with it
  and a refreshed token is pushed to joined channels on the next heartbeat.
  Lower-level APIs: `.access_token(jwt)` on `QueryBuilder`,
  `TypedQueryBuilder`, `RpcBuilder` and `TypedRpcBuilder`;
  `QueryBackend::with_access_token`/`set_access_token`;
  `with_session_token` on the storage, functions, GraphQL and realtime
  clients; `StorageClient::set_auth`/`clear_auth`,
  `FunctionsClient::clear_auth`, `GraphqlClient::clear_auth`;
  `AuthClient::with_token_sink`; `RealtimeClient::set_auth` now stores the
  token (also while disconnected); wasm `WasmSupabaseClient::set_access_token`
  and `WasmRealtimeClient::set_auth`.
- Issue #5: `rustls` (default) and `native-tls` features on the sdk and
  every crate that makes HTTP or WebSocket connections.
  `default-features = false, features = [..., "native-tls"]` builds without
  rustls, ring or aws-lc; the default build needs no OpenSSL.
- `JoinConfig::private` / `ChannelBuilder::private()` for private realtime
  channels; `RealtimeConfig::connect_timeout`.
- `AuthClient::is_auto_refresh_running`, `GoTrueErrorResponse::code_str`,
  `StorageApiErrorResponse::status_code_str`.
- `compile_error!` for the `direct-sql` feature on wasm32.
- LICENSE-MIT and LICENSE-APACHE in every published crate; docs.rs builds
  with all features.
- CI: fmt, clippy `-D warnings` on all targets and features, unit, offline
  integration and doc tests with `--locked`, MSRV, feature matrix, wasm32,
  cargo-deny.

### Changed

- Dependencies, based on community PR #4 by getong (thanks!): reqwest
  0.12 -> 0.13 (default features off, TLS chosen by our features),
  tokio-tungstenite 0.26 -> 0.30, gloo-timers 0.3 -> 0.4, getrandom 0.3 ->
  0.4, sha2 0.10 -> 0.11, rand 0.9 -> 0.10, totp-rs (dev) 5 -> 6,
  serial_test (dev) 3 -> 4. New: proc-macro-crate (derive),
  console_error_panic_hook (wasm), rustls + rustls-platform-verifier
  (realtime, `rustls` feature only).
- TLS: the `rustls` backend uses aws-lc-rs everywhere: reqwest, realtime
  `wss://`, and sqlx with `direct-sql` (`tls-rustls-aws-lc-rs`), so one
  crypto provider is compiled in (no ring). Building aws-lc-sys needs a C
  compiler, and CMake on targets without pre-generated bindings and for
  FIPS builds; use `native-tls` to avoid it.
- TLS trust store: HTTP and realtime certificates are verified against the
  **OS trust store** (rustls-platform-verifier) instead of the bundled
  webpki roots; minimal containers need a CA bundle (e.g. the
  `ca-certificates` package). sqlx (`direct-sql`) keeps its own
  webpki roots.
- MSRV is now Rust 1.89 (was declared as 1.75, which the tree no longer
  built with).
- Earlier, unreleased on crates.io: `SupabaseClient::new` validates the key
  and returns errors instead of panicking (#7); PostgREST URL building,
  header handling, timeouts and `Debug` redaction hardening (#9); the
  `Table` trait no longer requires `sqlx::FromRow` (460e189).

### Breaking changes

- Invalid filter or order columns make the request fail (error response)
  instead of being skipped; `FilterCondition` has a new `Invalid` variant.
  Typed `update()` on a table without a primary key returns an error.
- `QueryBackend::Rest` has a new `access_token` field (struct literals need
  it; use `None` or `with_access_token`).
- GraphQL: `QueryBuilder::build` and `MutationBuilder::build` return
  `Result<(String, Value), GraphqlError>`; names that are not GraphQL
  identifiers are rejected with the new `GraphqlError::InvalidInput`.
- Realtime: `JoinConfig` has a new `private` field and `RealtimeConfig` a
  new `connect_timeout` field (struct literals need them); `set_auth` no
  longer errors while disconnected; `unsubscribe` removes the channel from
  the client.
- `Table` no longer has a `sqlx::FromRow` supertrait (460e189).
- New error variants: `StorageError::{InvalidPath, ResponseTooLarge}`,
  `FunctionsError::{InvalidFunctionName, ResponseTooLarge}`,
  `AuthError::InvalidInput`, `GraphqlError::InvalidInput`.
- `StorageApiErrorResponse.status_code` is `Option<serde_json::Value>` (was
  `Option<String>`); `GoTrueErrorResponse.code` is
  `Option<serde_json::Value>` (was `Option<i32>`).
- `AuthResponse` deserializes GoTrue's real shapes; it no longer derives
  `Deserialize` with `#[serde(default)]` fields.
- `sign_out*` return `Ok(())` on 401/403/404 and clear the local session;
  `SignOutScope::Others` keeps it.
- Storage object paths and bucket ids, auth ids and function names with
  empty, `.` or `..` segments are rejected; `/` inside an auth id is
  encoded instead of creating new path segments.
- Clients created from a `SupabaseClient` (query, storage, functions,
  GraphQL, realtime) send the signed-in user's JWT instead of the API key
  as the bearer once `client.auth()` has a session, so RLS policies apply
  as that user.
- wasm32: a privileged key is refused by `SupabaseClient::new`.
- wasm bindings return plain JS objects instead of `Map`s.
- Internal crates depend on each other with `default-features = false`;
  crates that make HTTP or WebSocket connections gained a default `rustls`
  feature. If you depend on a sub-crate with `default-features = false`,
  enable `rustls` or `native-tls`.
- Workspace-level `reqwest` no longer enables reqwest's default features.
- Certificates are checked against the OS trust store instead of bundled
  webpki roots (see "Changed").
- MSRV 1.89.

## [0.2.2] - 2026-02-17

### Added

- `supabase-client-graphql` crate for `pg_graphql`: query and mutation
  builders, filters, Relay-style connections, `SupabaseClientGraphqlExt`.
- Wiremock-based tests across all crates and WASM Node.js integration tests.
- Code coverage via cargo-llvm-cov (`make coverage`).

### Changed

- Integration tests run serially (`serial_test`).

## [0.2.1] - 2026-02-12

### Added

- Per-crate `README.md` files for all 9 workspace crates so each crate page on crates.io has documentation
- `readme = "README.md"` field in all crate `Cargo.toml` files

### Changed

- Renamed `crates/supabase-client/` directory to `crates/supabase-client-sdk/` to match the published crate name

## [0.2.0] - 2026-02-12

### Added

#### WASM / JavaScript Support
- Full `wasm32-unknown-unknown` compatibility across all crates
- New `supabase-client-wasm` crate with `#[wasm_bindgen]` bindings and auto-generated TypeScript declarations
- `WasmSupabaseClient` with CRUD query methods (`from_select`, `from_insert`, `from_update`, `from_delete`)
- `WasmAuthClient` with sign-up, sign-in (password, anonymous, OTP), session management, OAuth URL generation, and password reset
- `WasmRealtimeClient` with connect/disconnect/status
- `WasmStorageClient` with bucket listing and retrieval
- `WasmFunctionsClient` for edge function invocation
- Platform abstraction layer (`platform` module in core) for task spawning and sleeping across native/WASM
- Unified WebSocket transport layer for both native and WASM environments
- Conditional dependency compilation for WASM targets across all crates

#### Query Builder
- GeoJSON response format via `.geojson()` on SELECT queries (`GeoJsonSelectBuilder`)
- Schema override on DELETE, INSERT, UPDATE, and UPSERT builders
- `ExplainOptions` and `ExplainFormat` for SELECT query plan introspection
- HEAD mode (`.head()`) for count-only queries without row data
- `ignore_duplicates()` on UPSERT for `ON CONFLICT DO NOTHING` behavior
- `count_option()` with exact, planned, and estimated modes
- REST and Direct-SQL dual-backend execution (`QueryBackend`)
- `from_typed::<T>()` and `rpc_typed::<T>()` for derive-macro-based typed queries

#### Auth (GoTrue)
- Multi-Factor Authentication (MFA): TOTP enroll/challenge/verify, phone factors, AAL detection
- OAuth server support: client CRUD, consent management, grant listing/revocation
- OAuth client-side flow: PKCE pair generation, authorization code exchange, token refresh/revoke
- OIDC discovery and JWKS endpoints for token verification
- SSO (SAML) and ID token (external OIDC) sign-in
- Web3 wallet auth (Ethereum/Solana) via `sign_in_with_web3()`
- Identity linking/unlinking and `get_user_identities()`
- `get_claims()` for JWT claims extraction without a network call
- Session state management: `get_session()`, `set_session()`, `on_auth_state_change()`
- Auto-refresh with configurable intervals via `start_auto_refresh()`
- Admin API: list/create/update/delete users, MFA factor management
- Manual linking and MFA configuration support

#### Realtime (WebSocket)
- Phoenix Channels v1.0.0 protocol implementation
- Postgres Changes: listen for INSERT, UPDATE, DELETE events with filters
- Broadcast: send/receive ephemeral messages between clients
- Presence: track and sync online user state
- `set_auth()` to update token on existing connections
- Custom headers for WebSocket handshake via `RealtimeConfig`
- Automatic heartbeat and auto-reconnect with configurable backoff
- Warm-up function for Supabase Realtime WAL listener in integration tests

#### Storage
- Full bucket management: create, list, get, update, empty, delete
- File operations: upload, download, update, list, move, copy, remove
- Cross-bucket move and copy via `move_to_bucket()` and `copy_to_bucket()`
- File metadata (`info`) and existence checking (`exists`)
- Signed URLs for time-limited access and delegated uploads
- Public URL construction with optional download disposition
- Image transform options (resize, quality, format) on download, public URL, and signed URLs

#### Edge Functions
- `FunctionsClient` for invoking Supabase Edge Functions
- JSON, binary, and text request/response bodies
- Custom headers, authorization override, and region routing
- `set_auth()` to update default token for subsequent invocations
- Full HTTP method support (GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD)

#### Derive Macros
- `#[derive(Table)]` for type-safe queries
- Automatic table/column name mapping
- `#[primary_key]`, `#[column(name = "...")]`, `#[column(skip)]` attributes
- Auto-generate support for serial/identity columns

#### Examples & Documentation
- `query_basics` — SELECT, INSERT, UPDATE, DELETE, UPSERT with filters
- `typed_queries` — derive macro usage with `from_typed`
- `advanced_queries` — CSV output, count options, RPC rollback, EXPLAIN, HEAD
- `auth` — sign-up, sign-in, sessions, JWT claims, admin operations
- `realtime` — broadcast, postgres changes, presence
- `storage` — bucket CRUD, upload/download, signed URLs, image transforms
- `functions` — JSON/binary invocation, custom headers
- `full_client` — all features combined in a single example
- `wasm_usage.html` — interactive HTML/JS reference for WASM bindings
- WASM API reference tables in README
- Comprehensive README with usage examples for all features

### Changed

- **Package rename**: `supabase-client` renamed to `supabase-client-sdk` (facade crate)
- Query execution refactored to support pluggable REST and Direct-SQL backends
- PostgREST request handling refactored to compose Prefer headers for count and return options
- Realtime and Storage client initialization simplified via `SupabaseClient` extension methods
- Dependency structure refactored for WASM compatibility (conditional native/WASM deps)

## [0.1.0] - Initial Release

- Core `SupabaseClient` and `SupabaseConfig`
- Basic query builder (SELECT, INSERT, UPDATE, DELETE)
- Filter methods and modifiers
- Workspace structure with modular crates
