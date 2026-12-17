# Quality Assurance & Verification Architecture

`rust-supabase-client` is designed so that **no claim of correctness depends on trusting a human or an AI summary**. Every core invariant, wire format, security boundary, and regression guard is checked by automated, deterministic tools that anyone can run locally or inspect in CI.

## The 8-Layer Verification Pyramid

| Layer | Mechanism | Command / CI Workflow | What It Proves |
|---|---|---|---|
| **1. Formal Verification (Lean 4)** | Machine-checked proofs (0 `sorry`, 0 custom axioms) + executable differential oracle (`supabase-oracle`) | `make lean` / [`.github/workflows/formal-lean.yml`](../.github/workflows/formal-lean.yml) | Mathematical soundness of Realtime Sans-IO state transitions, heartbeat/liveness-probe exclusivity, network-wake cooldown non-lengthening, Auth 6-row redirect URL precedence & CSRF gate, refresh commit-guard monotonicity, Storage read-only retry safety, and PostgREST filter quoting — cross-checked directly against the production Rust code. |
| **2. High-Volume Property Testing & Fuzzing** | `proptest` state-machine oracles (20,000 randomized traces per suite nightly) + arbitrary-JSON frame fuzzers | `make test-machine-proptest`, `make test-auth-machine-proptest` / [`.github/workflows/proptest-nightly.yml`](../.github/workflows/proptest-nightly.yml) | No sequence of commands, drops, timeouts, token rotations, or malformed server frames can violate structural invariants or panic the Realtime or Auth Sans-IO machines. |
| **3. Mutation Testing** | `cargo-mutants` injects deliberate logic bugs into production code and asserts tests fail | [`.github/workflows/mutants.yml`](../.github/workflows/mutants.yml) | Proves tests actually assert behavior rather than merely executing lines. |
| **4. Enforced Code Coverage (≥ 93%)** | `cargo-llvm-cov` line coverage gate (`COV_FAIL_UNDER_LINES = 93`) + per-crate CI summary table | `make coverage-ci` / [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) | Prevents untested code paths from landing silently. |
| **5. Offline Contract & Security Regressions** | Wiremock HTTP/WS contract tests, OpenTelemetry in-memory span/metric assertions, `trybuild` compile-fail macro & `Column<T, V>` UI tests, starter example compile checks, doc-tests, and zero-`unsafe` policy | `make ci-offline`, `./scripts/check-examples.sh` | Verifies exact wire headers/queries/bodies, path-traversal & filter-injection rejection, fail-closed auth behavior, secret redaction in `Debug` & OTel spans, compile-time column type safety, and compiling examples. |
| **6. WASM + Real Headless Browser Suite** | Node.js WASM integration (133+ tests covering 100% of JS bindings), `wasm32` core trace & Sans-IO machine tests, live `web_sys::WebSocket` mock Phoenix tests, and real headless Chrome + Firefox browser tests (`LocalStorageStore`, `BroadcastChannel`, `visibilitychange`, `BrowserPasskeyAuthenticator`) | `make wasm-test`, `make wasm-test-core`, `make wasm-test-machine`, `make wasm-test-realtime-transport`, `make wasm-test-browser` | Proves identical behavior across native Tokio and `wasm32-unknown-unknown` browser/Node runtimes. |
| **7. Live Supabase Stack Integration** | End-to-end integration suites against a real local Supabase stack (`supabase start`: PostgreSQL, PostgREST, GoTrue, Realtime, Storage, Edge Functions, `pg_graphql`) | `make live` | Verifies real server interoperability across Auth, Query, Storage, Realtime, Functions, `direct-sql`, Codegen (PostgreSQL + OpenAPI), SSR, and GraphQL. |
| **8. Supply Chain, SemVer & Performance** | `cargo-deny` (advisories, licenses, bans), `cargo-semver-checks` (via `release-plz`), and head-to-head Rust vs `@supabase/supabase-js` benchmarks | `make deny`, `./benchmarks/run.sh`, [`.github/workflows/audit.yml`](../.github/workflows/audit.yml) | Prevents vulnerable dependencies, accidental breaking changes, and performance regressions. |

## Concrete Example: Formal Verification Catching Real Bugs

On the very first run of the Lean 4 differential oracle (`crates/supabase-client-sdk/tests/lean_oracle.rs`), exhaustive testing across all $2^6 \times 2 = 128$ combinations of redirect URL fragment/query parameters and `allow_implicit_redirect_tokens` caught a real precedence bug in `AuthClient::handle_redirect_url`: merging query and fragment parameters into a single map allowed a query `?error=...` or `#message=...` to preempt a fragment `#access_token=...` CSRF check. Separating fragment and query evaluation fixed all 128 combinations against the proved Lean 4 specification.

## Quick Local QA Checklist (Before Opening a PR or Cutting a Release)

```bash
# 1. Formatting, native & wasm32 clippy (-D warnings), all offline unit/integration/doc tests, rustdoc (-D warnings)
make ci-offline

# 2. Machine-checked Lean 4 proofs (62 theorems, 0 sorry) + Rust differential oracle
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
