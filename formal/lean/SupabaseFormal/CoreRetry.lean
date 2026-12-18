/-!
# Formal Verification of `supabase-client-core` Idempotent HTTP Retry Policy

Machine-checked Lean 4 proofs (zero `sorry`, zero custom axioms) of the core
PostgREST/HTTP retry policy in `crates/supabase-client-core/src/retry.rs`:

1. **Mutation Safety**: Only `GET`, `HEAD`, and `OPTIONS` ever retry; `POST`,
   `PUT`, `PATCH`, and `DELETE` NEVER retry.
2. **Status Scope**: Only HTTP `503` and `520` are retryable response statuses.
3. **Config & Attempt Ceiling**: Disabled configs (`enabled = false`),
   `maxRetries = 0`, and `attempt ≥ maxRetries` NEVER retry.
4. **Equal-Jitter & `Retry-After` Cap Bounds**: Every computed backoff or
   `Retry-After` delay is strictly bounded by `maxDelayMs` with valid lower
   bound `lo ≤ hi ≤ maxDelayMs`.
-/

namespace SupabaseFormal.CoreRetry

inductive CoreMethod where
  | get
  | head
  | options
  | post
  | put
  | patch
  | delete
  deriving DecidableEq, Repr

/-- Exact mirror of `is_retryable_method` (`core/src/retry.rs:165`). -/
def isRetryableMethod : CoreMethod → Bool
  | .get     => true
  | .head    => true
  | .options => true
  | .post    => false
  | .put     => false
  | .patch   => false
  | .delete  => false

/-- Exact mirror of `is_retryable_status` (`core/src/retry.rs:144`). -/
def isRetryableStatus (status : Nat) : Bool :=
  status == 503 || status == 520

structure CoreRetryConfig where
  enabled    : Bool
  maxRetries : Nat
  baseDelayMs : Nat
  maxDelayMs : Nat
  deriving DecidableEq, Repr

def CoreRetryConfig.isActive (cfg : CoreRetryConfig) : Bool :=
  cfg.enabled && decide (cfg.maxRetries > 0)

/-- Exact mirror of the exponential cap in `RetryConfig::backoff` (`core/src/retry.rs:122`). -/
def backoffUpperMs (cfg : CoreRetryConfig) (attempt : Nat) : Nat :=
  let shift := Nat.min attempt 31
  Nat.min cfg.maxDelayMs (cfg.baseDelayMs * (2 ^ shift))

/-- Closed `[lo, hi]` interval in milliseconds that `RetryConfig::delay_for` can return. -/
def delayBoundsMs (cfg : CoreRetryConfig) (attempt : Nat) (retryAfterSec : Option Nat) :
    Nat × Nat :=
  match retryAfterSec with
  | some sec =>
      let capped := Nat.min (sec * 1000) cfg.maxDelayMs
      (capped, capped)
  | none =>
      let hi := backoffUpperMs cfg attempt
      let lo := hi / 2
      (lo, hi)

/-- Whether a request with `(method, attempt, status)` should retry under `cfg`. -/
def shouldRetryResponse (cfg : CoreRetryConfig) (m : CoreMethod) (attempt status : Nat) : Bool :=
  cfg.isActive && isRetryableMethod m && decide (attempt < cfg.maxRetries) && isRetryableStatus status

/-- **Theorem 1**: Non-idempotent mutations (`POST`, `PUT`, `PATCH`, `DELETE`)
    NEVER retry under any configuration, attempt count, or status code. -/
theorem core_mutations_never_retry (cfg : CoreRetryConfig) (attempt status : Nat) :
    shouldRetryResponse cfg .post attempt status = false ∧
    shouldRetryResponse cfg .put attempt status = false ∧
    shouldRetryResponse cfg .patch attempt status = false ∧
    shouldRetryResponse cfg .delete attempt status = false := by
  simp [shouldRetryResponse, isRetryableMethod]

/-- **Theorem 2**: Disabled configs or `maxRetries = 0` NEVER retry. -/
theorem core_disabled_never_retries (cfg : CoreRetryConfig) (m : CoreMethod)
    (attempt status : Nat) (h : cfg.enabled = false ∨ cfg.maxRetries = 0) :
    shouldRetryResponse cfg m attempt status = false := by
  rcases h with he | hm
  · simp [shouldRetryResponse, CoreRetryConfig.isActive, he]
  · simp [shouldRetryResponse, CoreRetryConfig.isActive, hm]

/-- **Theorem 3**: Once `attempt ≥ maxRetries`, `shouldRetryResponse` is ALWAYS false. -/
theorem core_attempt_ceiling (cfg : CoreRetryConfig) (m : CoreMethod) (attempt status : Nat)
    (hge : attempt ≥ cfg.maxRetries) :
    shouldRetryResponse cfg m attempt status = false := by
  have hnot : ¬ (attempt < cfg.maxRetries) := by omega
  simp [shouldRetryResponse, hnot]

/-- **Theorem 4**: Only HTTP `503` and `520` are retryable statuses. -/
theorem core_only_503_520_retryable (status : Nat) :
    isRetryableStatus status = true ↔ (status = 503 ∨ status = 520) := by
  unfold isRetryableStatus
  simp [Bool.or_eq_true, beq_iff_eq]

/-- **Theorem 5**: `backoffUpperMs` NEVER exceeds `maxDelayMs`. -/
theorem core_backoff_capped (cfg : CoreRetryConfig) (attempt : Nat) :
    backoffUpperMs cfg attempt ≤ cfg.maxDelayMs := by
  unfold backoffUpperMs
  exact Nat.min_le_left _ _

/-- **Theorem 6**: For any `Retry-After` value (even huge ones), `delayBoundsMs`
    ALWAYS satisfies `lo ≤ hi ∧ hi ≤ cfg.maxDelayMs`. -/
theorem core_delay_bounds_valid (cfg : CoreRetryConfig) (attempt : Nat) (ra : Option Nat) :
    let (lo, hi) := delayBoundsMs cfg attempt ra
    lo ≤ hi ∧ hi ≤ cfg.maxDelayMs := by
  cases ra with
  | none =>
      dsimp only [delayBoundsMs]
      exact ⟨Nat.div_le_self _ 2, core_backoff_capped cfg attempt⟩
  | some sec =>
      dsimp only [delayBoundsMs]
      exact ⟨Nat.le_refl _, Nat.min_le_right _ _⟩

end SupabaseFormal.CoreRetry
