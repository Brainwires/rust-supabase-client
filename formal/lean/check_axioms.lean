import SupabaseFormal

/-!
# Axiom Audit

Prints the exact axioms used by every headline theorem in `SupabaseFormal`.
CI runs `lake env lean check_axioms.lean` and asserts that `sorryAx` never
appears and only standard Lean 4 core axioms (`propext`, `Quot.sound`,
`Classical.choice`, `Lean.ofReduceBool`, `Lean.trustCompiler`) are referenced.
-/

-- Realtime Sans-IO Machine (13 theorems)
#print axioms SupabaseFormal.RealtimeMachine.channel_step_within_graph
#print axioms SupabaseFormal.RealtimeMachine.closed_cannot_skip_joining
#print axioms SupabaseFormal.RealtimeMachine.heartbeat_init_wf
#print axioms SupabaseFormal.RealtimeMachine.foreground_signal_preserves_wf
#print axioms SupabaseFormal.RealtimeMachine.foreground_signal_no_double_send
#print axioms SupabaseFormal.RealtimeMachine.heartbeat_reply_preserves_wf
#print axioms SupabaseFormal.RealtimeMachine.heartbeat_deadline_preserves_wf
#print axioms SupabaseFormal.RealtimeMachine.network_wake_never_lengthens_backoff
#print axioms SupabaseFormal.RealtimeMachine.network_wake_respects_cooldown
#print axioms SupabaseFormal.RealtimeMachine.network_wake_noop_outside_backoff
#print axioms SupabaseFormal.RealtimeMachine.deferred_disconnect_only_when_idle_open
#print axioms SupabaseFormal.RealtimeMachine.deferred_disconnect_enters_disconnected
#print axioms SupabaseFormal.RealtimeMachine.set_auth_overrides_session
#print axioms SupabaseFormal.RealtimeMachine.signed_out_falls_back_to_api_key
#print axioms SupabaseFormal.RealtimeMachine.effective_join_timeout_ge_base
#print axioms SupabaseFormal.RealtimeMachine.effective_join_timeout_wait_adds_budget
#print axioms SupabaseFormal.RealtimeMachine.effective_join_timeout_disabled_identity

-- Auth Redirect URL Precedence & Commit Guard (7 theorems)
#print axioms SupabaseFormal.AuthRedirect.implicit_blocked_by_default
#print axioms SupabaseFormal.AuthRedirect.fragment_error_beats_all
#print axioms SupabaseFormal.AuthRedirect.fragment_token_beats_query
#print axioms SupabaseFormal.AuthRedirect.query_error_beats_query_code
#print axioms SupabaseFormal.AuthRedirect.sign_out_blocks_stale_refresh
#print axioms SupabaseFormal.AuthRedirect.commit_refresh_gen_monotonic
#print axioms SupabaseFormal.AuthRedirect.pkce_length_bounds

-- Storage Read-Only Auto-Retry Policy (8 theorems)
#print axioms SupabaseFormal.StorageRetry.writes_never_retry
#print axioms SupabaseFormal.StorageRetry.disabled_never_retries
#print axioms SupabaseFormal.StorageRetry.max_attempts_hard_ceiling
#print axioms SupabaseFormal.StorageRetry.retry_count_header_in_one_or_two
#print axioms SupabaseFormal.StorageRetry.status_429_without_retry_after_never_retries
#print axioms SupabaseFormal.StorageRetry.status_429_out_of_range_never_retries
#print axioms SupabaseFormal.StorageRetry.status_429_valid_retry_after_retries_exact
#print axioms SupabaseFormal.StorageRetry.client_4xx_never_retries

-- PostgREST / Realtime Filter Escaping & Depth Bounds (5 theorems)
#print axioms SupabaseFormal.QueryFilter.quote_plain_identity
#print axioms SupabaseFormal.QueryFilter.quote_special_wrapped_in_quotes
#print axioms SupabaseFormal.QueryFilter.escape_chars_length_ge
#print axioms SupabaseFormal.QueryFilter.quote_special_length_ge
#print axioms SupabaseFormal.QueryFilter.filter_depth_exceeding_max_rejected

-- SSR Cookie Chunking & Open-Redirect Validation (8 theorems)
#print axioms SupabaseFormal.SsrCookie.chunkList_flatten
#print axioms SupabaseFormal.SsrCookie.chunkList_size_bound
#print axioms SupabaseFormal.SsrCookie.chunkList_non_empty
#print axioms SupabaseFormal.SsrCookie.root_is_safe_redirect
#print axioms SupabaseFormal.SsrCookie.validate_next_redirect_always_safe
#print axioms SupabaseFormal.SsrCookie.protocol_relative_rejected
#print axioms SupabaseFormal.SsrCookie.backslash_prefix_rejected
#print axioms SupabaseFormal.SsrCookie.non_slash_prefix_rejected

-- Codegen Identifier Sanitization & Keyword Escaping (8 theorems)
#print axioms SupabaseFormal.CodegenIdent.non_raw_subset_of_keywords
#print axioms SupabaseFormal.CodegenIdent.non_raw_keyword_gets_underscore
#print axioms SupabaseFormal.CodegenIdent.raw_escapable_keyword_gets_r_hash
#print axioms SupabaseFormal.CodegenIdent.non_keyword_unchanged
#print axioms SupabaseFormal.CodegenIdent.escapeRustIdent_never_keyword
#print axioms SupabaseFormal.CodegenIdent.sanitizeSnake_non_empty
#print axioms SupabaseFormal.CodegenIdent.sanitizePascal_non_empty
#print axioms SupabaseFormal.CodegenIdent.sanitizePascal_never_self

-- Concurrent PKCE Flow Slots & W3C Trace Context (8 theorems)
#print axioms SupabaseFormal.TraceAndPkce.pkce_insert_bounded
#print axioms SupabaseFormal.TraceAndPkce.pkce_insert_last_is_new
#print axioms SupabaseFormal.TraceAndPkce.pkce_consume_removes_target
#print axioms SupabaseFormal.TraceAndPkce.pkce_consume_preserves_other
#print axioms SupabaseFormal.TraceAndPkce.traceparent_exact_length
#print axioms SupabaseFormal.TraceAndPkce.traceparent_prefix_v00
#print axioms SupabaseFormal.TraceAndPkce.zero_trace_id_rejected
#print axioms SupabaseFormal.TraceAndPkce.zero_span_id_rejected
#print axioms SupabaseFormal.TraceAndPkce.sign_out_reason_iff_signed_out
