#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "==> Installing JS benchmark dependencies (@supabase/supabase-js)"
npm ci --prefix benchmarks/js --ignore-scripts --no-audit --no-fund 2>/dev/null \
  || npm install --prefix benchmarks/js --no-audit --no-fund

echo "==> Building Rust benchmark binary (--release)"
cargo build --release -p supabase-client-sdk --features full --example bench_compare

BIN="$ROOT/target/release/examples/bench_compare"
TMP_LOG="$(mktemp)"
"$BIN" --serve 0 > "$TMP_LOG" 2>&1 &
SERVER_PID=$!
trap 'kill "$SERVER_PID" 2>/dev/null || true; wait "$SERVER_PID" 2>/dev/null || true; rm -f "$TMP_LOG"' EXIT INT TERM

URL=""
for _ in $(seq 1 50); do
  if grep -q "^READY " "$TMP_LOG"; then
    URL="$(awk '/^READY /{print $2; exit}' "$TMP_LOG")"
    break
  fi
  sleep 0.1
done
if [ -z "$URL" ]; then
  echo "ERROR: mock server failed to start" >&2
  cat "$TMP_LOG" >&2
  exit 1
fi
echo "==> Shared loopback mock server listening at $URL"

echo ""
echo "==> Running Rust (supabase-client-sdk --release)"
RUST_JSON="$("$BIN" --url "$URL")"
echo "$RUST_JSON"

echo ""
echo "==> Running Node.js (@supabase/supabase-js)"
JS_JSON="$(node benchmarks/js/bench.mjs --url "$URL")"
echo "$JS_JSON"
