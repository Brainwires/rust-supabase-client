# `rust-supabase-client` Lean 4 Formal Verification (`formal/lean/`)

Machine-checked **Lean 4** proofs (zero `sorry`, zero custom axioms, zero Mathlib dependency) of the protocol state machines, security invariants, and retry/escaping rules in `rust-supabase-client`, coupled with an executable differential oracle (`supabase-oracle`) tested directly against the Rust crates.

## Proved Modules & Theorems (42 Headline Theorems)

| Crate | Lean Module | Spec / Reference | Key Machine-Checked Invariants |
|---|---|---|---|
| `supabase-client-realtime` | [`SupabaseFormal/RealtimeMachine.lean`](SupabaseFormal/RealtimeMachine.lean) | Sans-IO Phoenix Machine (`machine/conn.rs`, `machine/channel.rs`, `machine/mod.rs`) | `channel_step_within_graph` & `closed_cannot_skip_joining`; `heartbeat_init_wf`, `foreground_signal_preserves_wf`, `foreground_signal_no_double_send`, `heartbeat_reply_preserves_wf`, `heartbeat_deadline_preserves_wf`; `network_wake_never_lengthens_backoff`, `network_wake_respects_cooldown`, `network_wake_noop_outside_backoff`; `deferred_disconnect_only_when_idle_open` & `deferred_disconnect_enters_disconnected`; `set_auth_overrides_session` & `signed_out_falls_back_to_api_key` |
| `supabase-client-auth` | [`SupabaseFormal/AuthRedirect.lean`](SupabaseFormal/AuthRedirect.lean) | `handle_redirect_url` 6-row precedence, `token_machine.rs`, RFC 7636 §4.1 | `implicit_blocked_by_default` (CSRF gate); `fragment_error_beats_all`, `fragment_token_beats_query`, `query_error_beats_query_code`; `sign_out_blocks_stale_refresh` & `commit_refresh_gen_monotonic`; `pkce_length_bounds` (`43 ≤ len ≤ 128`) |
| `supabase-client-storage` | [`SupabaseFormal/StorageRetry.lean`](SupabaseFormal/StorageRetry.lean) | Storage `auto_retry` (`storage/src/retry.rs`) | `writes_never_retry`; `disabled_never_retries`; `max_attempts_hard_ceiling` (`attempt ≥ 2` never retries); `retry_count_header_in_one_or_two` (`X-Retry-Count ∈ {1, 2}`); `status_429_without_retry_after_never_retries`, `status_429_out_of_range_never_retries`, `status_429_valid_retry_after_retries_exact` (`Retry-After ∈ [1, 20]s`); `client_4xx_never_retries` |
| `supabase-client-query` / `realtime` | [`SupabaseFormal/QueryFilter.lean`](SupabaseFormal/QueryFilter.lean) | PostgREST filter quoting & `MAX_FILTER_DEPTH = 64` | `quote_plain_identity`; `quote_special_wrapped_in_quotes`; `escape_chars_length_ge`; `quote_special_length_ge`; `filter_depth_exceeding_max_rejected` |
| `supabase-client-ssr` | [`SupabaseFormal/SsrCookie.lean`](SupabaseFormal/SsrCookie.lean) | `@supabase/ssr` 4 KB cookie chunking & open-redirect validation | `chunkList_flatten` (lossless round-trip); `chunkList_size_bound` (`≤ cap`); `chunkList_non_empty`; `root_is_safe_redirect`; `validate_next_redirect_always_safe`; `protocol_relative_rejected`; `backslash_prefix_rejected`; `non_slash_prefix_rejected` |

## Running Locally

Install [elan](https://github.com/leanprover/elan) (`lean-toolchain` pins `leanprover/lean4:v4.20.0`), then:

```bash
# 1. Build all 4 Lean proof modules + supabase-oracle binary + run the 34-theorem axiom audit
./formal/lean/verify.sh

# 2. Run Rust differential oracle tests against the verified Lean 4 executable model
SUPABASE_LEAN_ORACLE="$PWD/formal/lean/.lake/build/bin/supabase-oracle" \
  cargo test -p supabase-client-realtime -p supabase-client-auth -p supabase-client-storage lean_oracle
```

Because `formal/lean` uses pure Lean 4 core (zero Mathlib dependency), a cold build + full 34-theorem axiom audit + native oracle compile finishes in ~10 seconds.
