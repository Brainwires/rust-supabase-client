# Benchmarks: `rust-supabase-client` vs `@supabase/supabase-js`

Reproducible head-to-head benchmarks comparing **`supabase-client-sdk` (Rust, `--release`)** against **`@supabase/supabase-js` (Node.js)** against the **exact same local HTTP/1.1 keep-alive mock server** returning identical pre-serialized JSON payloads so server overhead is eliminated and client performance is measured apples-to-apples.

## Environment

- **Hardware**: Apple M5 Pro (macOS 27.2.1)
- **Rust**: `rustc 1.100.1` (`supabase-client-sdk` v0.7.0, `--release`)
- **JavaScript**: Node.js `v26.14.0`, `@supabase/supabase-js` `v2.120.1`

## Results

| Workload | `supabase-client-sdk` (Rust) | `@supabase/supabase-js` (Node.js) | Speedup (Rust / JS) |
|---|---:|---:|---:|
| **PostgREST Query Builder** (7 chained filters/modifiers, pure CPU) | **1,699,979 ops/s** | 564,922 ops/s | **3.0× faster** |
| **PostgREST REST + Decode (100 rows, sequential)** — typed `#[derive(Table)]` | **17,038 req/s** (p50 `56 µs`, p99 `76 µs`) | 6,302 req/s (p50 `152 µs`, p99 `402 µs`) | **2.7× throughput / 5.3× lower p99** |
| **PostgREST REST + Decode (100 rows, sequential)** — untyped `Row` | **9,986 req/s** (p50 `76 µs`, p99 `157 µs`) | 6,302 req/s (p50 `152 µs`, p99 `402 µs`) | **1.6× throughput / 2.6× lower p99** |
| **PostgREST REST + Decode (1,000 rows / ~180 KB JSON, sequential)** — typed | **3,892 req/s** (p50 `237 µs`, p99 `269 µs`) | 2,956 req/s (p50 `322 µs`, p99 `695 µs`) | **1.3× throughput / 2.6× lower p99** |
| **PostgREST Concurrent Backend Load** (100 rows × 32 concurrent workers) | **84,129 req/s** | 14,031 req/s | **6.0× faster** |
| **Realtime Phoenix Broadcast Frame Encode + Decode** | **1,676,467 ops/s** | 1,636,090 ops/s | **1.02× (on par)** |
| **Auth PKCE Verifier + S256 Challenge Generation** | **7,069,636 ops/s** | 1,050,816 ops/s | **6.7× faster** |

## Takeaways

- **Backend concurrency (6.0×)**: Under 32 concurrent callers (typical Axum/Actix/Tokio microservice load), Tokio's multi-threaded executor + `reqwest`/`hyper` connection pooling scales across cores where single-threaded Node.js saturates the event loop.
- **Tail latency (2.6×–5.3× lower p99)**: Zero garbage-collection pauses keep p99 close to p50 (`56 µs` → `76 µs` on 100-row typed queries; `237 µs` → `269 µs` on 1,000-row typed queries).
- **Typed `#[derive(Table)]` vs untyped `Row`**: Deserializing directly into a Rust struct avoids intermediate `serde_json::Value` allocations (`17,038 req/s` vs `9,986 req/s`).
- **Untyped JSON frame codec**: V8's native JSON parser is very fast on dynamic objects, so plain `serde_json` broadcast frame encode/decode is roughly on par (~1.02×).

## Reproducing Locally

```bash
./benchmarks/run.sh
```

The harness:
1. Installs `@supabase/supabase-js` in [`benchmarks/js/`](benchmarks/js/).
2. Compiles [`crates/supabase-client-sdk/examples/bench_compare.rs`](crates/supabase-client-sdk/examples/bench_compare.rs) with `--release`.
3. Starts one shared loopback HTTP/1.1 keep-alive mock server (`--serve 0`) serving identical 100-row and 1,000-row JSON payloads.
4. Runs warmup iterations, executes both clients against the same server (summing decoded `score` fields on every row to prevent dead-code elimination), and prints JSON results.
