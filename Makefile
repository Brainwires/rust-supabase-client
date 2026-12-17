.PHONY: test coverage coverage-html coverage-lcov coverage-summary clean-coverage \
       wasm wasm-web wasm-node clean-wasm wasm-test wasm-test-deps wasm-test-only wasm-test-core wasm-test-machine \
       wasm-test-realtime-transport \
       wasm-test-auth-machine wasm-test-browser test-machine-proptest test-auth-machine-proptest \
       ci-offline fmt-check clippy clippy-wasm test-offline test-offline-integration docs \
       lean coverage-ci deny audit \
       live live-build live-test live-auth live-functions live-realtime live-storage \
       live-query live-sdk live-codegen live-ssr live-graphql

# Common coverage flags: exclude WASM + derive crates, ignore platform.rs WASM branches
COV_FLAGS = --workspace \
	--exclude supabase-client-wasm \
	--exclude supabase-client-derive \
	--ignore-filename-regex 'platform\.rs'

# Run all workspace tests
test:
	cargo test --workspace

# lcov for CI: offline tests only (unit + wiremock; no Supabase stack).
# derive_table and derive_ui are not listed: the derive crate is excluded
# from coverage. Fails when line coverage drops below COV_FAIL_UNDER_LINES.
COV_FAIL_UNDER_LINES = 93
coverage-ci:
	@mkdir -p coverage
	cargo llvm-cov $(COV_FLAGS) --all-features --locked \
		--lib --test session_token --test security_regressions \
		--test wiremock_tests --test protocol_regressions --test offline \
		--test hardening --test oauth_grant \
		--fail-under-lines $(COV_FAIL_UNDER_LINES) \
		--lcov --output-path coverage/lcov.info

# Print a per-file coverage summary table to stdout
coverage:
	cargo llvm-cov $(COV_FLAGS)

# Generate an HTML report in coverage/html/
coverage-html:
	cargo llvm-cov $(COV_FLAGS) --html --output-dir coverage/html
	@echo "\nReport: coverage/html/index.html"

# Generate an lcov.info file (for CI / Codecov / Coveralls)
coverage-lcov:
	@mkdir -p coverage
	cargo llvm-cov $(COV_FLAGS) --lcov --output-path coverage/lcov.info
	@echo "\nGenerated: coverage/lcov.info"

# Print only the bottom-line totals
coverage-summary:
	cargo llvm-cov $(COV_FLAGS) 2>&1 | tail -3

# Remove generated coverage artifacts
clean-coverage:
	cargo llvm-cov clean --workspace
	rm -rf coverage/

# Build WASM for browser (ES modules)
wasm-web:
	wasm-pack build crates/supabase-client-wasm --target web --out-dir ../../pkg/web

# Build WASM for Node.js (CommonJS)
wasm-node:
	wasm-pack build crates/supabase-client-wasm --target nodejs --out-dir ../../pkg/node

# Build both WASM targets
wasm: wasm-web wasm-node

# Assemble dual-target `@brainwires/supabase-client-wasm` npm package in pkg/npm/
wasm-npm:
	node scripts/build-wasm-npm.mjs

# The Node test harness's dev dependencies (`ws`, for the mock realtime
# server), from tests/wasm-node/package-lock.json.
wasm-test-deps:
	npm ci --prefix tests/wasm-node --ignore-scripts --no-audit --no-fund

# Build WASM for Node.js and run integration tests
wasm-test: wasm-node wasm-test-deps
	node --test tests/wasm-node/*.test.js

# Run WASM integration tests only (assumes pkg/node/ already built)
wasm-test-only: wasm-test-deps
	node --test tests/wasm-node/*.test.js

# The realtime machine's deterministic scenario tests on wasm32, under Node
# (wasm-bindgen-test; the proptests are native-only). Needs node and the
# wasm-bindgen-test-runner of the wasm-bindgen version in Cargo.lock, e.g.
# `cargo install wasm-bindgen-cli --version <it>` (CI installs it), or point
# WASM_BINDGEN_TEST_RUNNER at one. Plain `cargo test` (not wasm-pack), so the
# native-only integration suites are not built for wasm32.
WASM_BINDGEN_TEST_RUNNER ?= wasm-bindgen-test-runner
wasm-test-core:
	CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=$(WASM_BINDGEN_TEST_RUNNER) \
		cargo test --locked --target wasm32-unknown-unknown \
		-p supabase-client-core --lib trace

wasm-test-machine:
	CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=$(WASM_BINDGEN_TEST_RUNNER) \
		cargo test --locked --target wasm32-unknown-unknown \
		-p supabase-client-realtime --all-features --lib machine

# The real RealtimeClient over the wasm transport (web_sys::WebSocket on
# Node's global WebSocket) against the mock Phoenix server
# (tests/wasm-node/phoenix-mock-server.js, needs `ws`: wasm-test-deps). The
# mock listens on a free port; its URL is baked into the test at compile time
# (REALTIME_MOCK_URL, wasm cannot read the environment) and the mock is
# killed however the test ends. Same runner requirements as above.
wasm-test-realtime-transport: wasm-test-deps
	@dir=$$(mktemp -d); \
	node tests/wasm-node/phoenix-mock-server.js --url-file "$$dir/url" & pid=$$!; \
	trap 'kill $$pid 2>/dev/null; wait $$pid 2>/dev/null; rm -rf "$$dir"' EXIT INT TERM; \
	for i in $$(seq 1 100); do [ -s "$$dir/url" ] && break; \
		kill -0 $$pid 2>/dev/null || { echo "mock server exited" >&2; exit 1; }; sleep 0.1; done; \
	[ -s "$$dir/url" ] || { echo "mock server did not start" >&2; exit 1; }; \
	REALTIME_MOCK_URL=$$(cat "$$dir/url") \
	CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=$(WASM_BINDGEN_TEST_RUNNER) \
		cargo test --locked --target wasm32-unknown-unknown \
		-p supabase-client-realtime --all-features --test wasm_transport

# The same for the auth crate's wasm32 unit tests: the token machine's
# scenario tests plus the cross-tab component's (`cross_tab`,
# `LocalStorageStore`); the whole `--lib` runs, since the proptests and the
# native-only unit test modules are cfg'd out on wasm32.
wasm-test-auth-machine:
	CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=$(WASM_BINDGEN_TEST_RUNNER) \
		cargo test --locked --target wasm32-unknown-unknown \
		-p supabase-client-auth --all-features --lib

# The auth crate's browser suite (crates/supabase-client-auth/tests/browser.rs):
# LocalStorageStore, two clients syncing over BroadcastChannel, the commit
# guard, visibilitychange and teardown, in a real headless browser (no
# server: the tests mock `fetch`). Needs a WebDriver for the runner:
# CHROMEDRIVER=/path/to/chromedriver (matching the installed Chrome) or
# GECKODRIVER=/path/to/geckodriver, else a chromedriver / geckodriver on PATH;
# plus the wasm-bindgen-test-runner as above. Plain `cargo test --test browser`
# (not wasm-pack, which would build the native-only integration suites too).
wasm-test-browser:
	CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=$(WASM_BINDGEN_TEST_RUNNER) \
	WASM_BINDGEN_TEST_TIMEOUT=$${WASM_BINDGEN_TEST_TIMEOUT:-120} \
		cargo test --locked --target wasm32-unknown-unknown \
		-p supabase-client-auth --all-features --test browser

# Clean WASM output
clean-wasm:
	rm -rf pkg/

# ── CI mirrors (.github/workflows/ci.yml) ────────────────────────────────────

# Offline integration tests: wiremock / in-process servers, no Supabase stack.
OFFLINE_TESTS = --test session_token --test security_regressions \
	--test wiremock_tests --test protocol_regressions --test derive_table \
	--test offline --test derive_ui --test typed_column_ui --test hardening --test oauth_grant

# Everything the offline CI jobs check (fmt, clippy, clippy wasm32, tests, docs).
ci-offline: fmt-check clippy clippy-wasm test-offline docs

fmt-check:
	cargo fmt --all --check

clippy:
	cargo clippy --workspace --all-targets --all-features --locked -- -D warnings

# Library targets only: the dev-dependency graph is native-only.
clippy-wasm:
	cargo clippy --locked --target wasm32-unknown-unknown \
		-p supabase-client-sdk --features supabase-client-sdk/full \
		-p supabase-client-wasm -- -D warnings

test-offline:
	cargo test --workspace --all-features --locked --lib
	$(MAKE) test-offline-integration
	cargo test --workspace --all-features --locked --doc

# The offline integration test binaries only (CI's "Offline integration
# tests" step runs this, so OFFLINE_TESTS is the single list).
test-offline-integration:
	cargo test --workspace --all-features --locked $(OFFLINE_TESTS)

docs:
	RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace --all-features --locked

# The realtime machine's property tests at a high case count (CI). Release
# build with debug assertions and overflow checks: the same checks (the
# machine's debug_asserts and its cfg(test) invariants) at about 20x the
# debug speed.
MACHINE_PROPTEST_CASES ?= 20000
test-machine-proptest:
	PROPTEST_CASES=$(MACHINE_PROPTEST_CASES) CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true \
		CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true \
		cargo test --locked --release -p supabase-client-realtime --all-features --lib machine

# The auth token machine's property tests, the same way.
test-auth-machine-proptest:
	PROPTEST_CASES=$(MACHINE_PROPTEST_CASES) CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true \
		CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true \
		cargo test --locked --release -p supabase-client-auth --all-features --lib token_machine

# Machine-checked Lean 4 proofs, axiom audit (0 sorry), and Rust differential oracle.
lean:
	./formal/lean/verify.sh
	SUPABASE_LEAN_ORACLE="$$PWD/formal/lean/.lake/build/bin/supabase-oracle" \
		cargo test --locked -p supabase-client-sdk --all-features --test lean_oracle

# Advisories, licenses, bans and sources (deny.toml).
deny:
	cargo deny check

# Advisories only (what .github/workflows/audit.yml runs weekly).
audit:
	cargo deny check advisories

# ── Live suites against `supabase start` (supabase/config.toml, API :64321) ──
# The suites read SUPABASE_URL / SUPABASE_ANON_KEY / SUPABASE_SERVICE_ROLE_KEY /
# DATABASE_URL and fall back to the local defaults when unset.

# Start the local stack, export its settings, run every live suite.
live:
	supabase start
	eval "$$(supabase status -o env)"; \
	export SUPABASE_URL="$$API_URL" DATABASE_URL="$$DB_URL"; \
	if [ -n "$$ANON_KEY" ]; then export SUPABASE_ANON_KEY="$$ANON_KEY"; fi; \
	if [ -n "$$SERVICE_ROLE_KEY" ]; then export SUPABASE_SERVICE_ROLE_KEY="$$SERVICE_ROLE_KEY"; fi; \
	$(MAKE) live-test

live-build:
	cargo test --locked --no-run -p supabase-client-auth -p supabase-client-functions \
		-p supabase-client-realtime -p supabase-client-storage -p supabase-client-ssr \
		-p supabase-client-graphql --test integration
	cargo test --locked --no-run -p supabase-client-codegen --features postgres --test integration
	cargo test --locked --no-run -p supabase-client-query --test rest_integration
	cargo test --locked --no-run -p supabase-client-sdk --features direct-sql --test integration

# Assumes the stack is already running.
live-test: live-auth live-functions live-realtime live-storage live-query live-sdk live-codegen live-ssr live-graphql

live-auth:
	cargo test --locked -p supabase-client-auth --test integration -- --test-threads=1
live-functions:
	cargo test --locked -p supabase-client-functions --test integration -- --test-threads=1
live-realtime:
	cargo test --locked -p supabase-client-realtime --test integration -- --test-threads=1
live-storage:
	cargo test --locked -p supabase-client-storage --test integration -- --test-threads=1
live-query:
	cargo test --locked -p supabase-client-query --test rest_integration -- --test-threads=1
live-sdk:
	cargo test --locked -p supabase-client-sdk --features direct-sql --test integration -- --test-threads=1
live-codegen:
	cargo test --locked -p supabase-client-codegen --features postgres --test integration -- --test-threads=1
live-ssr:
	cargo test --locked -p supabase-client-ssr --test integration -- --test-threads=1
live-graphql:
	cargo test --locked -p supabase-client-graphql --test integration -- --test-threads=1
