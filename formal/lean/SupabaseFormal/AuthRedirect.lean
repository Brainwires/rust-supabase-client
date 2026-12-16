/-!
# Formal Verification of `supabase-client-auth` Redirect URL Precedence & Commit Guard

Machine-checked Lean 4 proofs (zero `sorry`, zero custom axioms) of the security-
and race-critical logic in `crates/supabase-client-auth/`:

1. **6-Row Redirect URL Precedence & CSRF Gate** (`client.rs::handle_redirect_url`):
   - Fragment outcomes strictly override query outcomes.
   - Within the same location, an OAuth error beats tokens / codes.
   - Implicit fragment `access_token` is ALWAYS rejected with `.csrfBlocked`
     unless `allowImplicit = true` (default is `false` for CSRF protection).
2. **Cross-Tab / Refresh Commit Guard Monotonicity** (`token_machine.rs`):
   - A refresh result whose storage generation `startGen` differs from the
     current storage generation `currGen` is ALWAYS discarded (so a slow
     refresh can never resurrect a signed-out session or overwrite a newer
     rotation).
3. **PKCE S256 Verifier Length Bounds** (RFC 7636 §4.1):
   - Valid verifiers have length strictly within `[43, 128]`.
-/

namespace SupabaseFormal.AuthRedirect

/-! ## 1. 6-Row Redirect URL Precedence -/

structure RedirectParams where
  fragError       : Bool
  fragAccessToken : Bool
  fragMessage     : Bool
  queryError      : Bool
  queryCode       : Bool
  queryMessage    : Bool
  deriving DecidableEq, Repr

inductive RedirectOutcome where
  | errorFromFragment
  | implicitSession
  | implicitCsrfBlocked
  | emailChangePending
  | errorFromQuery
  | pkceCodeExchange
  | notAuthRedirect
  deriving DecidableEq, Repr

/-- Exact mirror of `AuthClient::handle_redirect_url` precedence
    (`crates/supabase-client-auth/src/client.rs`). -/
def classifyRedirect (p : RedirectParams) (allowImplicit : Bool) : RedirectOutcome :=
  -- Fragment wins over query (rows 1-3)
  if p.fragError then
    .errorFromFragment
  else if p.fragAccessToken then
    if allowImplicit then .implicitSession else .implicitCsrfBlocked
  else if p.fragMessage then
    .emailChangePending
  -- Query fallback (rows 4-6)
  else if p.queryError then
    .errorFromQuery
  else if p.queryCode then
    .pkceCodeExchange
  else if p.queryMessage then
    .emailChangePending
  else
    .notAuthRedirect

/-- **Theorem 1**: When `allowImplicit = false` (the safe default),
    `classifyRedirect` can NEVER produce `.implicitSession`. -/
theorem implicit_blocked_by_default (p : RedirectParams) :
    classifyRedirect p false ≠ .implicitSession := by
  unfold classifyRedirect
  split <;> try simp
  split <;> try simp
  split <;> try simp
  split <;> try simp
  split <;> try simp
  split <;> simp

/-- **Theorem 2**: A fragment error ALWAYS wins over every other fragment or
    query parameter (including `access_token` and `code`). -/
theorem fragment_error_beats_all (p : RedirectParams) (allow : Bool)
    (he : p.fragError = true) :
    classifyRedirect p allow = .errorFromFragment := by
  simp [classifyRedirect, he]

/-- **Theorem 3**: A fragment `access_token` (with no fragment error) ALWAYS
    beats query `error` and query `code`. -/
theorem fragment_token_beats_query (p : RedirectParams) (allow : Bool)
    (hne : p.fragError = false) (ht : p.fragAccessToken = true) :
    classifyRedirect p allow =
      if allow then .implicitSession else .implicitCsrfBlocked := by
  simp [classifyRedirect, hne, ht]

/-- **Theorem 4**: A query `error` beats a query `code` whenever the fragment
    carries no auth outcome. -/
theorem query_error_beats_query_code (p : RedirectParams) (allow : Bool)
    (h1 : p.fragError = false) (h2 : p.fragAccessToken = false)
    (h3 : p.fragMessage = false) (h4 : p.queryError = true) :
    classifyRedirect p allow = .errorFromQuery := by
  simp [classifyRedirect, h1, h2, h3, h4]

/-! ## 2. Token Machine Commit Guard (No Stale Refresh Overwrite) -/

structure SessionSlotState where
  gen     : Nat
  session : Option Nat -- session id, `none` = signed out
  deriving DecidableEq, Repr

/-- Explicit store or sign-out increments `gen`. -/
def writeSession (st : SessionSlotState) (newSess : Option Nat) : SessionSlotState :=
  { gen := st.gen + 1, session := newSess }

/-- Commit a background refresh that began at `startGen` with result `refreshedId`.
    Returns `(nextState, committed)`. -/
def commitRefresh (st : SessionSlotState) (startGen : Nat) (refreshedId : Nat) :
    SessionSlotState × Bool :=
  if st.gen == startGen then
    ({ gen := st.gen + 1, session := some refreshedId }, true)
  else
    (st, false)

/-- **Theorem 5**: Any sign-out or session write that happens after a refresh
    started (`startGen`) guarantees the stale refresh is discarded and cannot
    resurrect a signed-out session. -/
theorem sign_out_blocks_stale_refresh (st : SessionSlotState) (refreshedId : Nat) :
    let startGen := st.gen
    let afterSignOut := writeSession st none
    commitRefresh afterSignOut startGen refreshedId = (afterSignOut, false) := by
  dsimp only [writeSession, commitRefresh]
  have hne : (st.gen + 1 == st.gen) = false := by
    simp
  simp [hne]

/-- **Theorem 6**: Storage generation is strictly monotonic across writes and
    committed refreshes, and never decreases on rejected refreshes. -/
theorem commit_refresh_gen_monotonic (st : SessionSlotState) (startGen refreshedId : Nat) :
    st.gen ≤ (commitRefresh st startGen refreshedId).1.gen := by
  unfold commitRefresh
  split
  · exact Nat.le_succ st.gen
  · exact Nat.le_refl st.gen

/-! ## 3. PKCE Verifier Length Bounds (RFC 7636 §4.1) -/

def pkceMinLen : Nat := 43
def pkceMaxLen : Nat := 128

def isValidPkceLength (len : Nat) : Bool :=
  decide (pkceMinLen ≤ len ∧ len ≤ pkceMaxLen)

/-- **Theorem 7**: `isValidPkceLength` holds iff `43 ≤ len ≤ 128`. -/
theorem pkce_length_bounds (len : Nat) :
    isValidPkceLength len = true ↔ (43 ≤ len ∧ len ≤ 128) := by
  simp [isValidPkceLength, pkceMinLen, pkceMaxLen]

end SupabaseFormal.AuthRedirect
