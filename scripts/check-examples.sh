#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target/examples-check}"

PATCHES=(
  --config "patch.crates-io.supabase-client-sdk.path=\"$ROOT/crates/supabase-client-sdk\""
  --config "patch.crates-io.supabase-client-ssr.path=\"$ROOT/crates/supabase-client-ssr\""
  --config "patch.crates-io.supabase-client-core.path=\"$ROOT/crates/supabase-client-core\""
  --config "patch.crates-io.supabase-client-query.path=\"$ROOT/crates/supabase-client-query\""
  --config "patch.crates-io.supabase-client-auth.path=\"$ROOT/crates/supabase-client-auth\""
  --config "patch.crates-io.supabase-client-derive.path=\"$ROOT/crates/supabase-client-derive\""
  --config "patch.crates-io.supabase-client-realtime.path=\"$ROOT/crates/supabase-client-realtime\""
  --config "patch.crates-io.supabase-client-storage.path=\"$ROOT/crates/supabase-client-storage\""
  --config "patch.crates-io.supabase-client-functions.path=\"$ROOT/crates/supabase-client-functions\""
  --config "patch.crates-io.supabase-client-graphql.path=\"$ROOT/crates/supabase-client-graphql\""
)

cleanup() {
  rm -f \
    "$ROOT/examples/axum-ssr/Cargo.lock" \
    "$ROOT/examples/leptos-fullstack/Cargo.lock" \
    "$ROOT/examples/dioxus-fullstack/Cargo.lock" \
    "$ROOT/examples/tauri-app/Cargo.lock"
}
trap cleanup EXIT

check_example() {
  local name="$1"
  shift
  echo "=== Checking examples/$name ($*) ==="
  CARGO_TARGET_DIR="$TARGET_DIR" cargo check \
    --manifest-path "$ROOT/examples/$name/Cargo.toml" \
    "${PATCHES[@]}" \
    "$@"
}

check_example axum-ssr
check_example leptos-fullstack --features ssr
check_example leptos-fullstack --features hydrate
check_example dioxus-fullstack --features server
echo "All checked standalone examples compiled cleanly."
