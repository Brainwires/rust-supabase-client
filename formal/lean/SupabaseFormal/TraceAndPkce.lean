namespace SupabaseFormal.TraceAndPkce

/-!
# Concurrent PKCE Flow Slots & W3C Trace Context (`v1.0.0`)

Formal specifications and machine-checked proofs for:
1. `crates/supabase-client-auth/src/pkce.rs` — bounded FIFO concurrent PKCE flow
   slots (`MAX_CONCURRENT_PKCE_FLOWS = 8`), verifying strict capacity ceilings,
   immediate lookup of newly inserted flows, and isolated single-flow consumption.
2. `crates/supabase-client-core/src/trace.rs` — W3C Trace Context (`traceparent`
   version `00`) formatting, exact 55-character wire length, and all-zero ID rejection.
-/

-- ─── Part 1: Bounded Concurrent PKCE Flow Slot Store ─────────────────────────

structure PkceEntry where
  flowId   : String
  verifier : String
  recovery : Bool
  deriving DecidableEq, Repr

/-- Lookup a PKCE entry by `flowId`. -/
def pkceLookup (slots : List PkceEntry) (fid : String) : Option PkceEntry :=
  slots.find? (fun e => e.flowId == fid)

/-- Insert `(fid, ver, rec)` into `slots`, replacing any prior entry with the
    same `flowId` and evicting the oldest entries so `length ≤ cap`. -/
def pkceInsert (slots : List PkceEntry) (cap : Nat) (fid ver : String) (rec : Bool) :
    List PkceEntry :=
  let dedup := slots.filter (fun e => e.flowId != fid)
  let appended := dedup ++ [{ flowId := fid, verifier := ver, recovery := rec }]
  if appended.length > cap then
    appended.drop (appended.length - cap)
  else
    appended

/-- Consume (remove) the entry with `flowId = fid`, returning the removed entry
    and the remaining slots. -/
def pkceConsume (slots : List PkceEntry) (fid : String) :
    Option PkceEntry × List PkceEntry :=
  (pkceLookup slots fid, slots.filter (fun e => e.flowId != fid))

/-- Theorem 1: `pkceInsert` ALWAYS enforces the bounded capacity ceiling `≤ cap`. -/
theorem pkce_insert_bounded (slots : List PkceEntry) (cap : Nat) (fid ver : String) (rec : Bool) :
    (pkceInsert slots cap fid ver rec).length ≤ cap := by
  unfold pkceInsert
  by_cases h : (slots.filter (fun (e : PkceEntry) => e.flowId != fid) ++ [{ flowId := fid, verifier := ver, recovery := rec : PkceEntry }]).length > cap
  · simp only [h, ↓reduceIte, List.length_drop]
    omega
  · simp only [h, ↓reduceIte]
    omega

/-- Theorem 2: For any positive capacity `cap > 0`, the newly inserted entry is
    preserved at the tail of the bounded ring. -/
theorem pkce_insert_last_is_new (slots : List PkceEntry) (cap : Nat) (hcap : 0 < cap)
    (fid ver : String) (rec : Bool) :
    (pkceInsert slots cap fid ver rec).getLast? =
      some { flowId := fid, verifier := ver, recovery := rec } := by
  unfold pkceInsert
  let xs := slots.filter (fun e => e.flowId != fid)
  let entry : PkceEntry := { flowId := fid, verifier := ver, recovery := rec }
  change (if (xs ++ [entry]).length > cap then (xs ++ [entry]).drop ((xs ++ [entry]).length - cap) else xs ++ [entry]).getLast? = some entry
  have hlast_app : (xs ++ [entry]).getLast? = some entry := by
    induction xs with
    | nil => rfl
    | cons a as ih =>
        cases as with
        | nil => rfl
        | cons b bs => simpa using ih
  by_cases h : (xs ++ [entry]).length > cap
  · simp only [h, ↓reduceIte]
    have hlt : (xs ++ [entry]).length - cap < (xs ++ [entry]).length := by omega
    rw [List.getLast?_drop]
    have hnotle : ¬((xs ++ [entry]).length ≤ (xs ++ [entry]).length - cap) := by omega
    simp only [hnotle, ↓reduceIte]
    exact hlast_app
  · simp only [h, ↓reduceIte]
    exact hlast_app

/-- Theorem 3: Consuming `fid` leaves zero entries matching `fid` in storage
    (single-use verifier invariant). -/
theorem pkce_consume_removes_target (slots : List PkceEntry) (fid : String) :
    pkceLookup (pkceConsume slots fid).2 fid = none := by
  unfold pkceConsume pkceLookup
  simp only
  induction slots with
  | nil => rfl
  | cons e es ih =>
      simp only [List.filter]
      by_cases h : (e.flowId != fid) = true
      · simp only [h, ↓reduceIte, List.find?]
        have hneq : (e.flowId == fid) = false := by
          cases heq : (e.flowId == fid)
          · rfl
          · simp [bne, heq] at h
        simp only [hneq]
        exact ih
      · simp only [h, ↓reduceIte]
        exact ih

/-- Theorem 4: Consuming `fid` NEVER removes or alters any sibling flow `other ≠ fid`. -/
theorem pkce_consume_preserves_other (slots : List PkceEntry) (fid other : String)
    (hne : fid ≠ other) :
    pkceLookup (pkceConsume slots fid).2 other = pkceLookup slots other := by
  unfold pkceConsume pkceLookup
  simp only
  induction slots with
  | nil => rfl
  | cons e es ih =>
      simp only [List.filter, List.find?]
      by_cases hkeep : (e.flowId != fid) = true
      · simp only [hkeep, ↓reduceIte, List.find?]
        cases hmatch : (e.flowId == other)
        · exact ih
        · rfl
      · simp only [hkeep, ↓reduceIte]
        have heq_fid : e.flowId = fid := by
          cases hcmp : (e.flowId == fid)
          · exfalso
            exact hkeep (by simp [bne, hcmp])
          · exact beq_iff_eq.mp hcmp
        have hnot_other : (e.flowId == other) = false := by
          rw [heq_fid]
          cases hcmp : (fid == other)
          · rfl
          · exact absurd (beq_iff_eq.mp hcmp) hne
        simp only [hnot_other]
        exact ih

-- ─── Part 2: W3C Trace Context (`traceparent` version 00) ────────────────────

def isLowerHexChar (c : Char) : Bool :=
  ('0' ≤ c && c ≤ '9') || ('a' ≤ c && c ≤ 'f')

def isValidHexId (s : String) (expectedLen : Nat) : Bool :=
  s.length == expectedLen && s.toList.all isLowerHexChar && s.toList.any (· != '0')

def hexDigit (n : Nat) : Char :=
  match n % 16 with
  | 0 => '0' | 1 => '1' | 2 => '2' | 3 => '3'
  | 4 => '4' | 5 => '5' | 6 => '6' | 7 => '7'
  | 8 => '8' | 9 => '9' | 10 => 'a' | 11 => 'b'
  | 12 => 'c' | 13 => 'd' | 14 => 'e' | _ => 'f'

def formatHexByte (b : Nat) : String :=
  String.mk [hexDigit ((b % 256) / 16), hexDigit (b % 16)]

/-- Format a W3C `traceparent` version-00 header (`00-<trace_id>-<span_id>-<flags>`). -/
def formatTraceparent (traceId spanId : String) (flags : Nat) : String :=
  "00-" ++ traceId ++ "-" ++ spanId ++ "-" ++ formatHexByte flags

/-- Strict W3C `traceparent` version-00 validator (matches `TraceContext::parse_traceparent`). -/
def isValidTraceparent (raw : String) : Bool :=
  if raw.length != 55 then false
  else
    match raw.splitOn "-" with
    | [ver, tid, sid, fl] =>
        ver == "00" &&
        isValidHexId tid 32 &&
        isValidHexId sid 16 &&
        fl.length == 2 &&
        fl.toList.all isLowerHexChar
    | _ => false

def zeroTraceId : String := "00000000000000000000000000000000"
def zeroSpanId  : String := "0000000000000000"

/-- Theorem 5: Every formatted W3C `traceparent` from valid 32-hex `traceId` and
    16-hex `spanId` has exact wire length 55. -/
theorem traceparent_exact_length (tid sid : String) (flags : Nat)
    (ht : tid.length = 32) (hs : sid.length = 16) :
    (formatTraceparent tid sid flags).length = 55 := by
  unfold formatTraceparent formatHexByte
  simp [String.length_append, ht, hs]
  decide

/-- Theorem 6: Every formatted `traceparent` starts with the W3C version prefix `"00-"`. -/
theorem traceparent_prefix_v00 (tid sid : String) (flags : Nat) :
    (formatTraceparent tid sid flags).data.take 3 = ['0', '0', '-'] := by
  unfold formatTraceparent
  change (['0', '0', '-'] ++ tid.data ++ ['-'] ++ sid.data ++ ['-'] ++ (formatHexByte flags).data).take 3 = ['0', '0', '-']
  rfl

/-- Theorem 7: W3C all-zero `trace-id` is ALWAYS rejected by `isValidHexId`. -/
theorem zero_trace_id_rejected :
    isValidHexId zeroTraceId 32 = false := by
  decide

/-- Theorem 8: W3C all-zero `parent-id` (`span-id`) is ALWAYS rejected by `isValidHexId`. -/
theorem zero_span_id_rejected :
    isValidHexId zeroSpanId 16 = false := by
  decide

-- ─── Part 3: Auth Sign-Out Reason Classification (`SignOutReason`) ───────────

inductive SignOutReason where
  | userInitiated
  | sessionExpired
  | unrecoverableStorage
  | remoteSync
  deriving DecidableEq, Repr

inductive AuthEventKind where
  | initialSession
  | signedIn
  | tokenRefreshed
  | userUpdated
  | signedOut (reason : SignOutReason)
  deriving DecidableEq, Repr

def eventSignOutReason : AuthEventKind → Option SignOutReason
  | .signedOut r => some r
  | _            => none

/-- Theorem 9: An auth state change carries a `SignOutReason` if and only if
    the event is `SignedOut`. -/
theorem sign_out_reason_iff_signed_out (ev : AuthEventKind) :
    (eventSignOutReason ev).isSome = true ↔ ∃ r, ev = .signedOut r := by
  cases ev with
  | signedOut r =>
      constructor
      · intro _; exact ⟨r, rfl⟩
      · intro _; rfl
  | initialSession =>
      constructor
      · intro h; simp [eventSignOutReason] at h
      · intro ⟨_, h⟩; cases h
  | signedIn =>
      constructor
      · intro h; simp [eventSignOutReason] at h
      · intro ⟨_, h⟩; cases h
  | tokenRefreshed =>
      constructor
      · intro h; simp [eventSignOutReason] at h
      · intro ⟨_, h⟩; cases h
  | userUpdated =>
      constructor
      · intro h; simp [eventSignOutReason] at h
      · intro ⟨_, h⟩; cases h

end SupabaseFormal.TraceAndPkce
