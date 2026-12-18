# Quality Assurance & Verification Architecture

`rust-supabase-client` is designed so that **no claim of correctness depends on trusting a human or an AI summary**. Every core invariant, wire format, security boundary, and regression guard is checked by automated, deterministic tools that anyone can run locally or inspect in CI.

## The 8-Layer Verification Pyramid

| Layer | Mechanism | Command / CI Workflow | What It Proves |
|---|---|---|---|
| **1. Formal Verification (Lean 4)** | Machine-checked proofs (111 theorems across 12 modules, 0 `sorry`, 0 custom axioms) + hex-framed & trace-replay differential oracle (`supabase-oracle`) fuzzed via `proptest` (28 workspace tests) | `make lean` / [`.github/workflows/formal-lean.yml`](../.github/workflows/formal-lean.yml) | Mathematical soundness of Realtime & Auth Sans-IO multi-step traces, JWT/JWKS fail-closed validation, Auth 6-row redirect precedence & CSRF gate, Storage retry/paths/TUS offsets, SSE chunk-boundary invariance, Core retry safety, PostgREST quoting/ranges, SSR chunking/redirects, Codegen escaping, and PKCE/W3C traceparent — fuzzed directly against production Rust. |
| **2. High-Volume Property Testing & Fuzzing** | `proptest` state-machine oracles (20,000 randomized traces per suite nightly) + arbitrary-JSON frame fuzzers | `make test-machine-proptest`, `make test-auth-machine-proptest` / [`.github/workflows/proptest-nightly.yml`](../.github/workflows/proptest-nightly.yml) | No sequence of commands, drops, timeouts, token rotations, or malformed server frames can violate structural invariants or panic the Realtime or Auth Sans-IO machines. |
| **3. Mutation Testing** | `cargo-mutants` injects deliberate logic bugs into production code and asserts tests fail | [`.github/workflows/mutants.yml`](../.github/workflows/mutants.yml) | Proves tests actually assert behavior rather than merely executing lines. |
| **4. Enforced Code Coverage (≥ 93%)** | `cargo-llvm-cov` line coverage gate (`COV_FAIL_UNDER_LINES = 93`) + per-crate CI summary table | `make coverage-ci` / [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) | Prevents untested code paths from landing silently. |
| **5. Offline Contract & Security Regressions** | Wiremock HTTP/WS contract tests, OpenTelemetry in-memory span/metric assertions, `trybuild` compile-fail macro & `Column<T, V>` UI tests, starter example compile checks, doc-tests, and zero-`unsafe` policy | `make ci-offline`, `./scripts/check-examples.sh` | Verifies exact wire headers/queries/bodies, path-traversal & filter-injection rejection, fail-closed auth behavior, secret redaction in `Debug` & OTel spans, compile-time column type safety, and compiling examples. |
| **6. WASM + Real Headless Browser Suite** | Node.js WASM integration (133+ tests covering 100% of JS bindings), `wasm32` core trace & Sans-IO machine tests, live `web_sys::WebSocket` mock Phoenix tests, and real headless Chrome + Firefox browser tests (`LocalStorageStore`, `BroadcastChannel`, `visibilitychange`, `BrowserPasskeyAuthenticator`) | `make wasm-test`, `make wasm-test-core`, `make wasm-test-machine`, `make wasm-test-realtime-transport`, `make wasm-test-browser` | Proves identical behavior across native Tokio and `wasm32-unknown-unknown` browser/Node runtimes. |
| **7. Live Supabase Stack Integration** | End-to-end integration suites against a real local Supabase stack (`supabase start`: PostgreSQL, PostgREST, GoTrue, Realtime, Storage, Edge Functions, `pg_graphql`) | `make live` | Verifies real server interoperability across Auth, Query, Storage, Realtime, Functions, `direct-sql`, Codegen (PostgreSQL + OpenAPI), SSR, and GraphQL. |
| **8. Supply Chain, SemVer & Performance** | `cargo-deny` (advisories, licenses, bans), `cargo-semver-checks` (via `release-plz`), and head-to-head Rust vs `@supabase/supabase-js` benchmarks | `make deny`, `./benchmarks/run.sh`, [`.github/workflows/audit.yml`](../.github/workflows/audit.yml) | Prevents vulnerable dependencies, accidental breaking changes, and performance regressions. |

## Concrete Examples: Formal Verification Catching Real Bugs

1. **Auth Redirect URL Precedence (`handle_redirect_url`)**: Exhaustive differential testing across all $2^6 \times 2 = 128$ combinations of fragment/query parameters and `allow_implicit_redirect_tokens` caught a real precedence bug where merging query and fragment parameters into one map allowed a query `?error=...` or `#message=...` to preempt a fragment `#access_token=...` CSRF check.
2. **Cross-Tab Auto-Refresh Stall (`token_machine/sync.rs::adopt`)**: Lockstep multi-step Lean 4 trace fuzzing (`lean_oracle_proptest_auth_token_machine_lockstep`) caught a real cross-tab bug where signing out locally cancelled the auto-refresh task and subsequently adopting a signed-in session from another tab (`external_change` / `adopt`) reset backoff without calling `resume_auto_refresh(now)`, leaving that tab's auto-refresh loop permanently stalled.
3. **SSE Empty-Chunk `\r\n` Spurious Dispatch (`functions/src/stream.rs::SseParser::feed`)**: Randomized chunk-split differential fuzzing (`lean_oracle_proptest_sse_chunked_parsing`) against Lean 4's `sse_split_chunks_invariance` theorem caught a real streaming parser bug where an empty `b""` chunk arriving between `\r` and `\n` prematurely cleared `skip_lf`, causing the following `\n` to be treated as a blank line and spuriously dispatch an incomplete event mid-stream.

## Quick Local QA Checklist (Before Opening a PR or Cutting a Release)

```bash
# 1. Formatting, native & wasm32 clippy (-D warnings), all offline unit/integration/doc tests, rustdoc (-D warnings)
make ci-offline

# 2. Machine-checked Lean 4 proofs (111 theorems, 0 sorry) + 28 Rust proptest/lockstep differential tests
make lean

# 3. Node.js WASM integration suite (133+ tests)
make wasm-test && make clean-wasm

# 4. Dependency advisories & license policy
make deny

# 5. Optional: high-volume proptests (20k cases each) & coverage gate
make test-machine-proptest
make test-auth-machine-proptest
make coverage-ci
```

## Contributing New Protocol Features (e.g. Realtime `#24`)

When implementing stateful protocol features (such as `postgres_changes_wait`, Protocol v2 `vsn=2.0.0`, or channel reuse):

1. Start with a deterministic Sans-IO machine scenario test in `crates/supabase-client-realtime/src/machine/tests/`.
2. Extend `Machine::check_invariants()` so all proptests automatically check your new state invariants across thousands of random traces.
3. Add or extend corresponding theorems in [`formal/lean/SupabaseFormal/`](../formal/lean/SupabaseFormal/) and verify with `make lean` (zero `sorry`, zero custom axioms).
4. Add wiremock / hardening tests for the I/O driver and run `make ci-offline`.
