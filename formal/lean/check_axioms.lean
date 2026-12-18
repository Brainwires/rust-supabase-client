import SupabaseFormal

/-!
# Axiom Audit

Prints the exact axioms used by every headline theorem in `SupabaseFormal`.
CI runs `lake env lean check_axioms.lean` and asserts that `sorryAx` never
appears and only standard Lean 4 core axioms (`propext`, `Quot.sound`,
`Classical.choice`, `Lean.ofReduceBool`, `Lean.trustCompiler`) are referenced.
-/

-- Realtime Sans-IO Machine (17 theorems)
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

-- Storage Read-Only Auto-Retry Policy & Retry-After (10 theorems)
#print axioms SupabaseFormal.StorageRetry.writes_never_retry
#print axioms SupabaseFormal.StorageRetry.disabled_never_retries
#print axioms SupabaseFormal.StorageRetry.max_attempts_hard_ceiling
#print axioms SupabaseFormal.StorageRetry.retry_count_header_in_one_or_two
#print axioms SupabaseFormal.StorageRetry.status_429_without_retry_after_never_retries
#print axioms SupabaseFormal.StorageRetry.status_429_out_of_range_never_retries
#print axioms SupabaseFormal.StorageRetry.status_429_valid_retry_after_retries_exact
#print axioms SupabaseFormal.StorageRetry.client_4xx_never_retries
#print axioms SupabaseFormal.StorageRetry.retry_delay_bounded_20s
#print axioms SupabaseFormal.StorageRetry.parse_retry_after_delta_bounded

-- PostgREST / Realtime Filter Escaping, Path Safety & Range Header (10 theorems)
#print axioms SupabaseFormal.QueryFilter.quote_plain_identity
#print axioms SupabaseFormal.QueryFilter.quote_special_wrapped_in_quotes
#print axioms SupabaseFormal.QueryFilter.escape_chars_length_ge
#print axioms SupabaseFormal.QueryFilter.quote_special_length_ge
#print axioms SupabaseFormal.QueryFilter.filter_depth_exceeding_max_rejected
#print axioms SupabaseFormal.QueryFilter.quote_list_empty_quoted
#print axioms SupabaseFormal.QueryFilter.quote_list_special_wrapped
#print axioms SupabaseFormal.QueryFilter.rest_segment_rejects_traversal
#print axioms SupabaseFormal.QueryFilter.range_header_negative_offset_rejected
#print axioms SupabaseFormal.QueryFilter.range_header_closed_bounds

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

-- Concurrent PKCE Flow Slots, W3C Trace Context & SignOutReason (9 theorems)
#print axioms SupabaseFormal.TraceAndPkce.pkce_insert_bounded
#print axioms SupabaseFormal.TraceAndPkce.pkce_insert_last_is_new
#print axioms SupabaseFormal.TraceAndPkce.pkce_consume_removes_target
#print axioms SupabaseFormal.TraceAndPkce.pkce_consume_preserves_other
#print axioms SupabaseFormal.TraceAndPkce.traceparent_exact_length
#print axioms SupabaseFormal.TraceAndPkce.traceparent_prefix_v00
#print axioms SupabaseFormal.TraceAndPkce.zero_trace_id_rejected
#print axioms SupabaseFormal.TraceAndPkce.zero_span_id_rejected
#print axioms SupabaseFormal.TraceAndPkce.sign_out_reason_iff_signed_out

-- Core Idempotent HTTP Retry Policy (6 theorems)
#print axioms SupabaseFormal.CoreRetry.core_mutations_never_retry
#print axioms SupabaseFormal.CoreRetry.core_disabled_never_retries
#print axioms SupabaseFormal.CoreRetry.core_attempt_ceiling
#print axioms SupabaseFormal.CoreRetry.core_only_503_520_retryable
#print axioms SupabaseFormal.CoreRetry.core_backoff_capped
#print axioms SupabaseFormal.CoreRetry.core_delay_bounds_valid

-- Auth JWT / JWKS Fail-Closed Validation (9 theorems)
#print axioms SupabaseFormal.JwtVerify.insecure_and_hmac_algs_rejected
#print axioms SupabaseFormal.JwtVerify.missing_exp_always_rejected
#print axioms SupabaseFormal.JwtVerify.expired_past_leeway_rejected
#print axioms SupabaseFormal.JwtVerify.nbf_beyond_leeway_rejected
#print axioms SupabaseFormal.JwtVerify.valid_time_window_accepted
#print axioms SupabaseFormal.JwtVerify.iss_mismatch_rejected
#print axioms SupabaseFormal.JwtVerify.jwk_non_sig_use_rejected
#print axioms SupabaseFormal.JwtVerify.jwk_alg_mismatch_rejected
#print axioms SupabaseFormal.JwtVerify.jwk_compatible_implies_alg_and_kty

-- Storage Path Traversal Defense & TUS Resumable Upload Offset Machine (9 theorems)
#print axioms SupabaseFormal.StoragePathAndTus.bucket_rejects_traversal_cases
#print axioms SupabaseFormal.StoragePathAndTus.bucket_accepted_is_safe
#print axioms SupabaseFormal.StoragePathAndTus.object_segments_safe
#print axioms SupabaseFormal.StoragePathAndTus.object_segments_rejects_url_stripped
#print axioms SupabaseFormal.StoragePathAndTus.tus_patch_strictly_monotonic
#print axioms SupabaseFormal.StoragePathAndTus.tus_patch_rejects_regression_or_overshoot
#print axioms SupabaseFormal.StoragePathAndTus.tus_head_resync_preserves_wf
#print axioms SupabaseFormal.StoragePathAndTus.tus_chunk_len_positive_and_bounded
#print axioms SupabaseFormal.StoragePathAndTus.tus_transient_preserves_wf

-- Edge Functions SSE Incremental Framing Parser (7 theorems)
#print axioms SupabaseFormal.SseFraming.sse_feed_empty_noop
#print axioms SupabaseFormal.SseFraming.sse_chunk_boundary_invariance
#print axioms SupabaseFormal.SseFraming.sse_split_chunks_invariance
#print axioms SupabaseFormal.SseFraming.sse_dispatch_requires_data
#print axioms SupabaseFormal.SseFraming.sse_nul_id_ignored
#print axioms SupabaseFormal.SseFraming.sse_bom_stripped_identically
#print axioms SupabaseFormal.SseFraming.sse_init_wf

-- Full Multi-Step Sans-IO State Machine Traces (11 theorems)
#print axioms SupabaseFormal.StateMachineTraces.rt_init_wf
#print axioms SupabaseFormal.StateMachineTraces.rt_step_preserves_wf
#print axioms SupabaseFormal.StateMachineTraces.rt_trace_preserves_wf
#print axioms SupabaseFormal.StateMachineTraces.rt_send_heartbeat_only_when_open
#print axioms SupabaseFormal.StateMachineTraces.rt_disconnect_always_leaves_disconnected
#print axioms SupabaseFormal.StateMachineTraces.auth_init_wf
#print axioms SupabaseFormal.StateMachineTraces.auth_step_preserves_wf
#print axioms SupabaseFormal.StateMachineTraces.auth_trace_preserves_wf
#print axioms SupabaseFormal.StateMachineTraces.auth_clear_blocks_inflight_resurrection
#print axioms SupabaseFormal.StateMachineTraces.auth_cross_tab_terminal_never_clears_other_chain
#print axioms SupabaseFormal.StateMachineTraces.auth_hidden_tab_no_auto_refresh
