/-!
# Formal Verification of `supabase-client-storage` Read-Only Auto-Retry Policy

Machine-checked Lean 4 proofs (zero `sorry`, zero custom axioms) of the storage
retry policy implemented in `crates/supabase-client-storage/src/retry.rs` per
the Supabase Storage SDK capability specification:

1. **Read-Only Safety**: Non-idempotent write requests (`PUT`, `DELETE`,
   `PATCH`, and any `POST` other than `/object/list` or `/object/list-v2`)
   NEVER retry under any HTTP status or attempt count.
2. **Strict Attempt Ceiling**: At most 3 total requests (`attempt ∈ {0, 1, 2}`);
   `attempt ≥ 2` NEVER retries, so `X-Retry-Count` is strictly in `{1, 2}`.
3. **HTTP 429 Bounded `Retry-After`**: Status `429` retries if and only if the
   server supplied a valid `Retry-After` delay in `[1, 20]` seconds (and
   `attempt < 2` on a read-only request).
4. **Non-Retryable Client Errors**: `400`, `401`, `403`, `404`, `409`, `422`
   NEVER retry.
-/

namespace SupabaseFormal.StorageRetry

def maxAttempts : Nat := 3
def retryAfterMinSec : Nat := 1
def retryAfterMaxSec : Nat := 20

inductive HttpMethod where
  | get
  | head
  | postList
  | postListV2
  | postWrite
  | put
  | delete
  | patch
  deriving DecidableEq, Repr

/-- Exact mirror of read-only classification in `storage/src/retry.rs`. -/
def isReadOnly : HttpMethod → Bool
  | .get        => true
  | .head       => true
  | .postList   => true
  | .postListV2 => true
  | .postWrite  => false
  | .put        => false
  | .delete     => false
  | .patch      => false

/-- Transient statuses eligible without `Retry-After`. -/
def isUnconditionalRetryStatus (status : Nat) : Bool :=
  status == 408 || status == 500 || status == 502 || status == 503 || status == 504 ||
  (520 ≤ status && status ≤ 524) || status == 530

inductive RetryDecision where
  | doNotRetry
  | retryAfterMs (delayMs : Nat) (nextRetryCountHeader : Nat)
  deriving DecidableEq, Repr

/-- Full-jitter upper cap in milliseconds for 0-based `attempt`
    (matches `jittered_delay(attempt + 1)` in `storage/src/retry.rs`:
    `min(20_000, 500 * 2^attempt)`). -/
def retryCapMs (attempt : Nat) : Nat :=
  Nat.min 20000 (500 * (2 ^ (Nat.min attempt 16)))

/-- Outcome of parsing a `Retry-After` header (mirrors `RetryAfter` in `storage/src/retry.rs`). -/
inductive RetryAfterResult where
  | waitSec (sec : Nat)
  | tooLong
  | unusable
  deriving DecidableEq, Repr

/-- Exact mirror of delta-seconds parsing in `parse_retry_after` (`storage/src/retry.rs`). -/
def parseRetryAfterDelta (raw : String) : RetryAfterResult :=
  let t := raw.trim
  if t.isEmpty then
    .unusable
  else if t.toList.all Char.isDigit then
    match t.toNat? with
    | some 0 => .unusable
    | some sec =>
        if sec ≤ retryAfterMaxSec then .waitSec sec else .tooLong
    | none => .tooLong
  else
    .unusable

/-- Exact mirror of `storage/src/retry.rs` retry decision for attempt index
    `attempt` (0 = first request, 1 = first retry, 2 = second/final retry).
    For unconditional statuses, `delayMs` is the full-jitter cap `retryCapMs attempt`
    (so the actual randomized sleep is guaranteed to lie in `[0, delayMs]`). -/
def decideRetry
    (enabled : Bool)
    (method : HttpMethod)
    (attempt : Nat)
    (status : Nat)
    (retryAfterSec : Option Nat) : RetryDecision :=
  if !enabled || !isReadOnly method || attempt + 1 ≥ maxAttempts then
    .doNotRetry
  else if status == 429 then
    match retryAfterSec with
    | some sec =>
        if retryAfterMinSec ≤ sec && sec ≤ retryAfterMaxSec then
          .retryAfterMs (sec * 1000) (attempt + 1)
        else
          .doNotRetry
    | none => .doNotRetry
  else if isUnconditionalRetryStatus status then
    match retryAfterSec with
    | some sec =>
        if sec == 0 then
          .retryAfterMs (retryCapMs attempt) (attempt + 1)
        else if sec ≤ retryAfterMaxSec then
          .retryAfterMs (sec * 1000) (attempt + 1)
        else
          .doNotRetry
    | none =>
        .retryAfterMs (retryCapMs attempt) (attempt + 1)
  else
    .doNotRetry

/-- **Theorem 1**: Write operations (`PUT`, `DELETE`, `PATCH`, `postWrite`)
    NEVER retry for any status, attempt count, or `Retry-After` header. -/
theorem writes_never_retry (enabled : Bool) (m : HttpMethod) (attempt status : Nat)
    (ra : Option Nat) (hwrite : isReadOnly m = false) :
    decideRetry enabled m attempt status ra = .doNotRetry := by
  simp [decideRetry, hwrite]

/-- **Theorem 2**: When `auto_retry` is disabled (`enabled = false`), nothing
    ever retries. -/
theorem disabled_never_retries (m : HttpMethod) (attempt status : Nat) (ra : Option Nat) :
    decideRetry false m attempt status ra = .doNotRetry := by
  simp [decideRetry]

/-- **Theorem 3**: Once `attempt ≥ 2` (the 3rd total request has completed),
    `decideRetry` ALWAYS returns `.doNotRetry`. -/
theorem max_attempts_hard_ceiling (enabled : Bool) (m : HttpMethod) (attempt status : Nat)
    (ra : Option Nat) (hge : attempt ≥ 2) :
    decideRetry enabled m attempt status ra = .doNotRetry := by
  have h : attempt + 1 ≥ maxAttempts := by
    unfold maxAttempts; omega
  simp [decideRetry, h]

/-- **Theorem 4**: Whenever `decideRetry` returns `.retryAfterMs _ headerVal`,
    the `X-Retry-Count` header value is strictly `1` or `2`. -/
theorem retry_count_header_in_one_or_two (enabled : Bool) (m : HttpMethod)
    (attempt status delay hdr : Nat) (ra : Option Nat)
    (h : decideRetry enabled m attempt status ra = .retryAfterMs delay hdr) :
    hdr = 1 ∨ hdr = 2 := by
  unfold decideRetry at h
  by_cases hguard : (!enabled || !isReadOnly m || decide (attempt + 1 ≥ maxAttempts)) = true
  · simp [hguard] at h
  · simp only [hguard, Bool.false_eq_true, ↓reduceIte] at h
    have hlt : attempt + 1 < maxAttempts := by
      simp only [Bool.or_eq_true, Bool.not_eq_true', decide_eq_true_eq, not_or] at hguard
      omega
    have hbound : attempt = 0 ∨ attempt = 1 := by
      unfold maxAttempts at hlt; omega
    by_cases h429 : (status == 429) = true
    · simp only [h429, ↓reduceIte] at h
      cases ra with
      | none => simp at h
      | some sec =>
          by_cases hrange : (decide (retryAfterMinSec ≤ sec) && decide (sec ≤ retryAfterMaxSec)) = true
          · simp only [hrange, ↓reduceIte, RetryDecision.retryAfterMs.injEq] at h
            rcases hbound with rfl | rfl <;> omega
          · simp [hrange] at h
    · simp only [h429, Bool.false_eq_true, ↓reduceIte] at h
      by_cases hst : isUnconditionalRetryStatus status = true
      · simp only [hst, ↓reduceIte] at h
        cases ra with
        | none =>
            simp only [RetryDecision.retryAfterMs.injEq] at h
            rcases hbound with rfl | rfl <;> omega
        | some sec =>
            by_cases h0 : (sec == 0) = true
            · simp only [h0, ↓reduceIte, RetryDecision.retryAfterMs.injEq] at h
              rcases hbound with rfl | rfl <;> omega
            · simp only [h0, Bool.false_eq_true, ↓reduceIte] at h
              by_cases hle : sec ≤ retryAfterMaxSec
              · simp only [hle, ↓reduceIte, RetryDecision.retryAfterMs.injEq] at h
                rcases hbound with rfl | rfl <;> omega
              · simp [hle] at h
      · simp [hst] at h

/-- **Theorem 5**: HTTP `429` without a `Retry-After` header NEVER retries. -/
theorem status_429_without_retry_after_never_retries
    (enabled : Bool) (m : HttpMethod) (attempt : Nat) :
    decideRetry enabled m attempt 429 none = .doNotRetry := by
  unfold decideRetry
  split
  · rfl
  · simp

/-- **Theorem 6**: HTTP `429` with `Retry-After` outside `[1, 20]` NEVER retries. -/
theorem status_429_out_of_range_never_retries
    (enabled : Bool) (m : HttpMethod) (attempt sec : Nat)
    (hout : sec < 1 ∨ sec > 20) :
    decideRetry enabled m attempt 429 (some sec) = .doNotRetry := by
  unfold decideRetry
  split
  · rfl
  · have hfalse : (retryAfterMinSec ≤ sec && sec ≤ retryAfterMaxSec) = false := by
      unfold retryAfterMinSec retryAfterMaxSec
      simp only [Bool.and_eq_false_iff, decide_eq_false_iff_not]
      omega
    simp [hfalse]

/-- **Theorem 7**: HTTP `429` with `Retry-After ∈ [1, 20]` on an enabled
    read-only request with `attempt < 2` ALWAYS retries with exact delay
    `sec * 1000 ms` bounded in `[1000, 20000]`. -/
theorem status_429_valid_retry_after_retries_exact
    (m : HttpMethod) (attempt sec : Nat)
    (hro : isReadOnly m = true) (hatt : attempt < 2)
    (hlo : 1 ≤ sec) (hhi : sec ≤ 20) :
    decideRetry true m attempt 429 (some sec) = .retryAfterMs (sec * 1000) (attempt + 1) ∧
    1000 ≤ sec * 1000 ∧ sec * 1000 ≤ 20000 := by
  have hnotceil : ¬ (attempt + 1 ≥ maxAttempts) := by unfold maxAttempts; omega
  have hrange : (retryAfterMinSec ≤ sec && sec ≤ retryAfterMaxSec) = true := by
    unfold retryAfterMinSec retryAfterMaxSec
    simp only [Bool.and_eq_true, decide_eq_true_eq]
    omega
  refine ⟨?_, by omega, by omega⟩
  simp [decideRetry, hro, hnotceil, hrange]

/-- **Theorem 8**: Common non-retryable 4xx statuses (`400`, `401`, `403`,
    `404`, `409`, `422`) NEVER retry. -/
theorem client_4xx_never_retries (enabled : Bool) (m : HttpMethod) (attempt : Nat)
    (ra : Option Nat) :
    decideRetry enabled m attempt 400 ra = .doNotRetry ∧
    decideRetry enabled m attempt 401 ra = .doNotRetry ∧
    decideRetry enabled m attempt 403 ra = .doNotRetry ∧
    decideRetry enabled m attempt 404 ra = .doNotRetry ∧
    decideRetry enabled m attempt 409 ra = .doNotRetry ∧
    decideRetry enabled m attempt 422 ra = .doNotRetry := by
  repeat' constructor
  all_goals (unfold decideRetry isUnconditionalRetryStatus; split <;> simp)

/-- **Theorem 9**: Every retry delay (or jitter cap) returned by `decideRetry`
    is strictly bounded by 20,000 ms (`MAX_DELAY = 20 s`). -/
theorem retry_delay_bounded_20s (enabled : Bool) (m : HttpMethod)
    (attempt status delay hdr : Nat) (ra : Option Nat)
    (h : decideRetry enabled m attempt status ra = .retryAfterMs delay hdr) :
    delay ≤ 20000 := by
  unfold decideRetry at h
  by_cases hguard : (!enabled || !isReadOnly m || decide (attempt + 1 ≥ maxAttempts)) = true
  · simp [hguard] at h
  · simp only [hguard, Bool.false_eq_true, ↓reduceIte] at h
    by_cases h429 : (status == 429) = true
    · simp only [h429, ↓reduceIte] at h
      cases ra with
      | none => simp at h
      | some sec =>
          by_cases hrange : (decide (retryAfterMinSec ≤ sec) && decide (sec ≤ retryAfterMaxSec)) = true
          · simp only [hrange, ↓reduceIte, RetryDecision.retryAfterMs.injEq] at h
            simp only [Bool.and_eq_true, decide_eq_true_eq, retryAfterMinSec, retryAfterMaxSec] at hrange
            omega
          · simp [hrange] at h
    · simp only [h429, Bool.false_eq_true, ↓reduceIte] at h
      by_cases hst : isUnconditionalRetryStatus status = true
      · simp only [hst, ↓reduceIte] at h
        cases ra with
        | none =>
            simp only [RetryDecision.retryAfterMs.injEq] at h
            rw [← h.1]; unfold retryCapMs; exact Nat.min_le_left _ _
        | some sec =>
            by_cases h0 : (sec == 0) = true
            · simp only [h0, ↓reduceIte, RetryDecision.retryAfterMs.injEq] at h
              rw [← h.1]; unfold retryCapMs; exact Nat.min_le_left _ _
            · simp only [h0, Bool.false_eq_true, ↓reduceIte] at h
              by_cases hle : sec ≤ retryAfterMaxSec
              · simp only [hle, ↓reduceIte, RetryDecision.retryAfterMs.injEq] at h
                unfold retryAfterMaxSec at hle
                omega
              · simp [hle] at h
      · simp [hst] at h

/-- **Theorem 10**: Any `waitSec sec` parsed by `parseRetryAfterDelta` is
    strictly in `[1, 20]`. -/
theorem parse_retry_after_delta_bounded (raw : String) (sec : Nat)
    (h : parseRetryAfterDelta raw = .waitSec sec) :
    1 ≤ sec ∧ sec ≤ 20 := by
  simp only [parseRetryAfterDelta] at h
  split at h
  · cases h
  · split at h
    · cases hnat : raw.trim.toNat? with
      | none => simp [hnat] at h
      | some n =>
          simp only [hnat] at h
          cases n with
          | zero => cases h
          | succ k =>
              by_cases hle : k + 1 ≤ retryAfterMaxSec
              · simp only [hle, ↓reduceIte, RetryAfterResult.waitSec.injEq] at h
                unfold retryAfterMaxSec at hle
                omega
              · simp [hle] at h
    · cases h

end SupabaseFormal.StorageRetry
