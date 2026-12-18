# `rust-supabase-client` Lean 4 Formal Verification (`formal/lean/`)

Machine-checked **Lean 4** proofs (**111 headline theorems**, 0 `sorry`, 0 custom axioms, zero Mathlib dependency) of the protocol state machines, security invariants, parsers, and retry/escaping rules in `rust-supabase-client`, coupled with an executable hex-framed & trace-replay differential oracle (`supabase-oracle`) fuzzed directly against production Rust via `proptest` (**28 differential tests** across 6 workspace crates).

## Proved Modules & Theorems (111 Headline Theorems across 12 Modules)

| Crate | Lean Module | Spec / Reference | Key Machine-Checked Invariants |
|---|---|---|---|
| `supabase-client-realtime` | [`SupabaseFormal/RealtimeMachine.lean`](SupabaseFormal/RealtimeMachine.lean) (17) | Sans-IO Phoenix Machine (`machine/{conn,channel,mod}.rs`) | Channel transition graph, heartbeat/liveness-probe exclusivity, no double heartbeat on foreground wake, network-wake 2 s cooldown & non-lengthening, deferred idle disconnect safety, managed-token precedence, `postgres_changes_wait` join-timeout extension |
| `supabase-client-realtime` & `auth` | [`SupabaseFormal/StateMachineTraces.lean`](SupabaseFormal/StateMachineTraces.lean) (11) | Full multi-step lockstep traces (`machine/conn.rs`, `token_machine/`) | **Inductive trace invariants (`∀ trace, wf (runTrace init trace)`)** for both Sans-IO machines; `SendHeartbeat` only when `Open`; `Disconnect` always lands in `Disconnected`; sign-out blocks in-flight refresh resurrection (both single-tab & cross-tab); **0.5.x cross-tab terminal hazard defense**; hidden tab auto-refresh pause |
| `supabase-client-auth` | [`SupabaseFormal/AuthRedirect.lean`](SupabaseFormal/AuthRedirect.lean) (7) | `handle_redirect_url` 6-row precedence, commit guard, RFC 7636 §4.1 | `implicit_blocked_by_default` (CSRF gate), fragment-over-query precedence, stale refresh commit guard monotonicity, PKCE verifier length `[43, 128]` |
| `supabase-client-auth` | [`SupabaseFormal/JwtVerify.lean`](SupabaseFormal/JwtVerify.lean) (9) | JWT / JWKS fail-closed verification (`auth/src/jwt.rs`) | `alg=none` & HMAC (`HS*`) rejected from local JWKS path; missing `exp`, expired past 5 s leeway, and future `nbf` rejected; `iss`/`aud` fail-closed; JWK `use="sig"`, `key_ops`, `alg` binding, and `RS256↔RSA` / `ES256↔EC P-256` / `EdDSA↔OKP Ed25519` |
| `supabase-client-storage` | [`SupabaseFormal/StorageRetry.lean`](SupabaseFormal/StorageRetry.lean) (10) | Storage read-only auto-retry & `Retry-After` (`storage/src/retry.rs`) | Writes never retry, max 3 attempts (`X-Retry-Count ∈ {1, 2}`), 429 requires `Retry-After ∈ [1, 20]s`, 4xx never retry, 20 s delay cap, `parseRetryAfterDelta` range bounds |
| `supabase-client-storage` | [`SupabaseFormal/StoragePathAndTus.lean`](SupabaseFormal/StoragePathAndTus.lean) (9) | Path traversal defense & TUS 1.0.0 offset machine (`path.rs`, `resumable.rs`) | Bucket/object rejection of `.`/`..`, `/`, and WHATWG URL-stripped `\t\n\r`; strict TUS `PATCH` offset monotonicity (`offset < newOffset ≤ total`) with retry reset; `HEAD` resync bounds; positive bounded chunk lengths |
| `supabase-client-functions` | [`SupabaseFormal/SseFraming.lean`](SupabaseFormal/SseFraming.lean) (7) | WHATWG incremental SSE parser (`functions/src/stream.rs`) | **Chunk-boundary invariance (`feedChunks chunks = feedChunk chunks.flatten`)** across arbitrary byte splits including split UTF-8 BOMs and `\r\n`; empty-data suppression; NUL `id:` rejection; initial buffer invariant |
| `supabase-client-core` | [`SupabaseFormal/CoreRetry.lean`](SupabaseFormal/CoreRetry.lean) (6) | Core idempotent HTTP retry policy (`core/src/retry.rs`) | `POST`/`PUT`/`PATCH`/`DELETE` never retry; only `503`/`520` retryable; disabled / `maxRetries = 0` / attempt ceiling; `backoff` and `Retry-After` strictly bounded by `maxDelayMs` |
| `supabase-client-query` / `realtime` | [`SupabaseFormal/QueryFilter.lean`](SupabaseFormal/QueryFilter.lean) (10) | PostgREST & Realtime filter quoting, path segments, `Range` header (`postgrest.rs`) | Filter quoting & PostgREST list quoting (`quoteListValue`), `MAX_FILTER_DEPTH = 64`, table/RPC traversal rejection (`.\t.`), `range_header` non-negative closed bounds (`0 ≤ from ≤ to`) |
| `supabase-client-ssr` | [`SupabaseFormal/SsrCookie.lean`](SupabaseFormal/SsrCookie.lean) (8) | `@supabase/ssr` 4 KB cookie chunking & open-redirect validation | Lossless chunk flattening, strict size ceiling, non-empty output, open-redirect defense (`//`, `/\`, non-`/` rejected) |
| `supabase-client-codegen` | [`SupabaseFormal/CodegenIdent.lean`](SupabaseFormal/CodegenIdent.lean) (8) | Rust identifier sanitization & keyword escaping | Every Rust keyword escaped cleanly (`r#` or `_`), output never empty, never a bare keyword, PascalCase never `Self` |
| `supabase-client-core` & `auth` | [`SupabaseFormal/TraceAndPkce.lean`](SupabaseFormal/TraceAndPkce.lean) (9) | Concurrent PKCE FIFO slots, W3C `traceparent`, `SignOutReason` | Bounded PKCE capacity (`≤ cap`), FIFO eviction & isolated single-flow consume, 55-char `00-` traceparent & all-zero ID rejection, `SignOutReason` iff `SignedOut` |

## Running Locally

Install [elan](https://github.com/leanprover/elan) (`lean-toolchain` pins `leanprover/lean4:v4.20.0`), then:

```bash
# 1. Build all 12 Lean proof modules + supabase-oracle binary + run the 111-theorem axiom audit
./formal/lean/verify.sh

# 2. Run all 28 workspace Rust differential, proptest fuzzing, and lockstep trace tests
SUPABASE_LEAN_ORACLE="$PWD/formal/lean/.lake/build/bin/supabase-oracle" \
  cargo test --locked --workspace --all-features lean_oracle
```

Or run both together via `make lean`. Because `formal/lean` uses pure Lean 4 core (zero Mathlib dependency), a cold build + full 111-theorem axiom audit + native oracle compile finishes in ~10 seconds, and the entire 28-test differential `proptest` + lockstep trace suite runs in ~1 second.
