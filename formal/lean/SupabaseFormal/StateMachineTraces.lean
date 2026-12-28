import SupabaseFormal.RealtimeMachine

/-!
# Full Multi-Step Sans-IO State Machine Trace Verification (`RealtimeMachine` & `AuthTokenMachine`)

Machine-checked Lean 4 proofs (zero `sorry`, zero custom axioms) of **inductive
multi-step trace invariants** over arbitrary sequences of events for both of
the SDK's Sans-IO state machines:

1. **`RealtimeConnMachine`** (`crates/supabase-client-realtime/src/machine/conn.rs`):
   Full connection + heartbeat + foreground liveness probe + reconnect backoff +
   network-path wake + deferred idle disconnect step loop.
   - `rt_trace_preserves_wf`: EVERY arbitrary trace preserves `Heartbeat.wf`
     and `Backoff` attempt bounds (`attempt < maxAttempts`).
   - `rt_send_heartbeat_only_when_open`: `SendHeartbeat` is NEVER emitted outside `Open`.
   - `rt_disconnect_always_leaves_disconnected`: `Disconnect` always lands in `.disconnected`.
2. **`AuthTokenTraceMachine`** (`crates/supabase-client-auth/src/token_machine/`):
   Full single-flight refresh + cross-tab commit guard (`Stage::Verifying`) +
   visibility gating + external tab adoption + sign-out/clear race prevention.
   - `auth_trace_preserves_wf`: EVERY arbitrary trace preserves the structural
     invariants (`Verifying` only in `crossTab` mode; at most one refresh in flight).
   - `auth_clear_blocks_inflight_resurrection`: A `Clear`/sign-out while a refresh
     is in flight guarantees its `RefreshOk` NEVER emits `PersistSome` or resurrects
     a session.
   - `auth_cross_tab_terminal_never_clears_other_chain`: **The 0.5.x cross-tab hazard**
     — in `crossTab = true`, a terminal refresh rejection whose storage read finds
     another tab's chain NEVER emits `PersistNone` / `EmitSignedOut`, and adopts
     storage instead.
   - `auth_hidden_tab_no_auto_refresh`: While `hidden = true`, `AutoRefreshTick`
     NEVER starts a refresh.
-/

namespace SupabaseFormal.StateMachineTraces

open SupabaseFormal.RealtimeMachine

/-! ## Part 1: Full Multi-Step `RealtimeConnMachine` -/

inductive RtConnectKind where
  | initial
  | reconnect (attempt : Nat)
  deriving DecidableEq, Repr

inductive RtConn where
  | disconnected
  | connecting (kind : RtConnectKind)
  | openConn (hb : Heartbeat)
  | backoff (attempt : Nat) (untilMs : Nat)
  | gaveUp
  deriving DecidableEq, Repr

structure RtConfig where
  maxAttempts : Option Nat
  backoffBaseMs : Nat
  deriving DecidableEq, Repr

structure RtState where
  cfg                : RtConfig
  conn               : RtConn
  lastAttemptStarted : Option Nat
  activeChannels     : Nat
  deriving DecidableEq, Repr

inductive RtEvent where
  | connect (nowMs : Nat)
  | disconnect (nowMs : Nat)
  | connected (nowMs : Nat)
  | connectFailed (nowMs : Nat)
  | connectionLost (nowMs : Nat)
  | heartbeatTick (nowMs : Nat)
  | heartbeatAck (nowMs : Nat)
  | foregroundSignal (nowMs : Nat)
  | livenessProbeTick (nowMs : Nat)
  | networkPathWake (nowMs : Nat)
  | backoffTick (nowMs : Nat)
  | deferredDisconnectTick (nowMs : Nat)
  | setActiveChannels (n : Nat)
  deriving DecidableEq, Repr

inductive RtAction where
  | openSocket
  | closeSocket
  | sendHeartbeat
  | snapshotConnected (connected : Bool)
  deriving DecidableEq, Repr

/-- Constant/linear deterministic backoff delay helper for trace lockstep
    (matches `ReconnectConfig::fixed(backoffBaseMs)`). -/
def rtBackoffDelay (cfg : RtConfig) : Nat :=
  cfg.backoffBaseMs

/-- Structural well-formedness invariant on `RtState`. -/
def RtState.wf (st : RtState) : Prop :=
  match st.conn with
  | .openConn hb => hb.wf
  | .backoff attempt _ =>
      match st.cfg.maxAttempts with
      | some m => attempt < m
      | none   => True
  | _ => True

def RtState.init (cfg : RtConfig) : RtState :=
  { cfg := cfg, conn := .disconnected, lastAttemptStarted := none, activeChannels := 0 }

def enterBackoff (st : RtState) (nowMs : Nat) (attempt : Nat) : RtState :=
  match st.cfg.maxAttempts with
  | some m =>
      if attempt ≥ m then
        { st with conn := .gaveUp }
      else
        { st with conn := .backoff attempt (nowMs + rtBackoffDelay st.cfg) }
  | none =>
      { st with conn := .backoff attempt (nowMs + rtBackoffDelay st.cfg) }

/-- Exact mirror of `Machine` connection-lifecycle transitions (`machine/conn.rs`). -/
def rtStep (st : RtState) (ev : RtEvent) : RtState × List RtAction :=
  match ev with
  | .setActiveChannels n =>
      ({ st with activeChannels := n }, [])

  | .connect nowMs =>
      match st.conn with
      | .disconnected | .gaveUp =>
          ({ st with conn := .connecting .initial, lastAttemptStarted := some nowMs },
           [.openSocket])
      | _ => (st, [])

  | .disconnect _ =>
      match st.conn with
      | .disconnected | .gaveUp =>
          ({ st with conn := .disconnected }, [])
      | .connecting _ =>
          ({ st with conn := .disconnected }, [.closeSocket])
      | .openConn _ =>
          ({ st with conn := .disconnected }, [.snapshotConnected false, .closeSocket])
      | .backoff _ _ =>
          ({ st with conn := .disconnected }, [])

  | .connected _ =>
      match st.conn with
      | .connecting _ =>
          ({ st with conn := .openConn Heartbeat.init }, [.snapshotConnected true])
      | .openConn _ =>
          (st, [])
      | .disconnected | .backoff _ _ | .gaveUp =>
          (st, [.closeSocket])

  | .connectFailed nowMs =>
      match st.conn with
      | .connecting .initial =>
          ({ st with conn := .disconnected }, [])
      | .connecting (.reconnect attempt) =>
          (enterBackoff st nowMs (attempt + 1), [])
      | _ => (st, [])

  | .connectionLost nowMs =>
      match st.conn with
      | .openConn _ =>
          (enterBackoff st nowMs 0, [.snapshotConnected false, .closeSocket])
      | _ => (st, [])

  | .heartbeatTick nowMs =>
      match st.conn with
      | .openConn hb =>
          if !hb.timerArmed then
            (st, [])
          else if hb.unacked then
            (enterBackoff st nowMs 0, [.snapshotConnected false, .closeSocket])
          else
            ({ st with conn := .openConn { hb with timerArmed := true, unacked := true } },
             [.sendHeartbeat])
      | _ => (st, [])

  | .heartbeatAck _ =>
      match st.conn with
      | .openConn hb =>
          ({ st with conn := .openConn (heartbeatReplyOpen hb) }, [])
      | _ => (st, [])

  | .foregroundSignal _ =>
      match st.conn with
      | .openConn hb =>
          let res := foregroundSignalOpen hb
          let acts := if res.sentFrame then [.sendHeartbeat] else []
          ({ st with conn := .openConn res.hb }, acts)
      | _ => (st, [])

  | .livenessProbeTick nowMs =>
      match st.conn with
      | .openConn hb =>
          if !hb.probeArmed then
            (st, [])
          else if hb.unacked then
            match st.cfg.maxAttempts with
            | some 0 =>
                ({ st with conn := .gaveUp },
                 [.snapshotConnected false, .closeSocket])
            | _ =>
                ({ st with conn := .connecting (.reconnect 0),
                           lastAttemptStarted := some nowMs },
                 [.snapshotConnected false, .closeSocket, .openSocket])
          else
            ({ st with conn := .openConn { hb with probeArmed := false, timerArmed := true } }, [])
      | _ => (st, [])

  | .networkPathWake nowMs =>
      match st.conn with
      | .backoff attempt untilMs =>
          let earliest := match st.lastAttemptStarted with
            | some t => t + networkWakeCooldownMs
            | none   => nowMs
          if nowMs ≥ earliest then
            ({ st with conn := .connecting (.reconnect attempt),
                       lastAttemptStarted := some nowMs },
             [.openSocket])
          else if earliest < untilMs then
            ({ st with conn := .backoff attempt earliest }, [])
          else
            (st, [])
      | _ => (st, [])

  | .backoffTick nowMs =>
      match st.conn with
      | .backoff attempt _ =>
          ({ st with conn := .connecting (.reconnect attempt),
                     lastAttemptStarted := some nowMs },
           [.openSocket])
      | _ => (st, [])

  | .deferredDisconnectTick _ =>
      match st.conn with
      | .openConn _ =>
          if st.activeChannels == 0 then
            ({ st with conn := .disconnected }, [.snapshotConnected false, .closeSocket])
          else
            (st, [])
      | _ => (st, [])

def rtRunTrace (st : RtState) : List RtEvent → RtState × List (List RtAction)
  | [] => (st, [])
  | ev :: rest =>
      let (st1, acts) := rtStep st ev
      let (stFinal, restActs) := rtRunTrace st1 rest
      (stFinal, acts :: restActs)

private theorem enterBackoff_wf (st : RtState) (nowMs attempt : Nat) :
    (enterBackoff st nowMs attempt).wf := by
  unfold enterBackoff
  cases hm : st.cfg.maxAttempts with
  | none =>
      simp [RtState.wf, hm]
  | some m =>
      by_cases hge : attempt ≥ m
      · simp [RtState.wf, hge]
      · simp only [hge, ↓reduceIte, RtState.wf, hm]
        omega

/-- **Theorem 1**: Initial `RtState` is well-formed. -/
theorem rt_init_wf (cfg : RtConfig) : (RtState.init cfg).wf := by
  trivial

/-- **Theorem 2**: Every single `rtStep` preserves `RtState.wf`. -/
theorem rt_step_preserves_wf (st : RtState) (ev : RtEvent) (hwf : st.wf) :
    (rtStep st ev).1.wf := by
  cases ev with
  | setActiveChannels n =>
      simpa [rtStep, RtState.wf] using hwf
  | connect nowMs =>
      unfold rtStep
      cases hc : st.conn with
      | disconnected => trivial
      | gaveUp => trivial
      | connecting _ => exact hwf
      | openConn hb => exact hwf
      | backoff a u => exact hwf
  | disconnect _ =>
      unfold rtStep
      cases st.conn <;> trivial
  | connected _ =>
      unfold rtStep
      cases hc : st.conn with
      | connecting _ => exact heartbeat_init_wf
      | openConn hb => exact hwf
      | disconnected => exact hwf
      | backoff a u => exact hwf
      | gaveUp => exact hwf
  | connectFailed nowMs =>
      unfold rtStep
      cases hc : st.conn with
      | connecting k =>
          cases k with
          | initial => trivial
          | reconnect a => exact enterBackoff_wf st nowMs (a + 1)
      | _ => exact hwf
  | connectionLost nowMs =>
      unfold rtStep
      cases hc : st.conn with
      | openConn _ => exact enterBackoff_wf st nowMs 0
      | _ => exact hwf
  | heartbeatTick nowMs =>
      unfold rtStep
      cases hc : st.conn with
      | openConn hb =>
          dsimp only
          by_cases ht : (!hb.timerArmed) = true
          · simp only [ht, ↓reduceIte]; exact hwf
          · simp only [ht, Bool.false_eq_true, ↓reduceIte]
            by_cases hu : hb.unacked = true
            · simp only [hu, ↓reduceIte]; exact enterBackoff_wf st nowMs 0
            · simp only [hu, Bool.false_eq_true, ↓reduceIte]
              exact ⟨Or.inl rfl, fun _ => rfl⟩
      | _ => exact hwf
  | heartbeatAck _ =>
      unfold rtStep
      cases hc : st.conn with
      | openConn hb =>
          simp only [RtState.wf] at hwf ⊢
          rw [hc] at hwf
          exact heartbeat_reply_preserves_wf hb hwf
      | _ => exact hwf
  | foregroundSignal _ =>
      unfold rtStep
      cases hc : st.conn with
      | openConn hb =>
          exact foreground_signal_preserves_wf hb
      | _ => exact hwf
  | livenessProbeTick nowMs =>
      unfold rtStep
      cases hc : st.conn with
      | openConn hb =>
          dsimp only
          by_cases hp : (!hb.probeArmed) = true
          · simp only [hp, ↓reduceIte]; exact hwf
          · simp only [hp, Bool.false_eq_true, ↓reduceIte]
            by_cases hu : hb.unacked = true
            · simp only [hu, ↓reduceIte]
              cases st.cfg.maxAttempts with
              | none => trivial
              | some m =>
                  cases m <;> trivial
            · simp only [hu, Bool.false_eq_true, ↓reduceIte]
              exact ⟨Or.inl rfl, fun h => by cases h⟩
      | _ => exact hwf
  | networkPathWake nowMs =>
      unfold rtStep
      cases hc : st.conn with
      | backoff a u =>
          dsimp only
          by_cases h1 : nowMs ≥ match st.lastAttemptStarted with
              | some t => t + networkWakeCooldownMs
              | none   => nowMs
          · simp [h1, RtState.wf]
          · simp only [h1, ↓reduceIte]
            by_cases h2 : (match st.lastAttemptStarted with
                | some t => t + networkWakeCooldownMs
                | none   => nowMs) < u
            · simp only [h2, ↓reduceIte, RtState.wf]
              simp only [RtState.wf, hc] at hwf
              exact hwf
            · simp only [h2, ↓reduceIte]
              exact hwf
      | _ => exact hwf
  | backoffTick _ =>
      unfold rtStep
      cases st.conn with
      | backoff _ _ => trivial
      | _ => exact hwf
  | deferredDisconnectTick _ =>
      unfold rtStep
      cases st.conn with
      | openConn _ =>
          dsimp only
          split
          · trivial
          · exact hwf
      | _ => exact hwf

/-- **Theorem 3 (Multi-Step Inductive Trace Invariant)**: For ANY arbitrary
    event trace `trace : List RtEvent`, `rtRunTrace` preserves `RtState.wf`! -/
theorem rt_trace_preserves_wf (st : RtState) (trace : List RtEvent) (hwf : st.wf) :
    (rtRunTrace st trace).1.wf := by
  induction trace generalizing st with
  | nil => exact hwf
  | cons ev rest ih =>
      unfold rtRunTrace
      exact ih (rtStep st ev).1 (rt_step_preserves_wf st ev hwf)

/-- **Theorem 4**: `SendHeartbeat` is NEVER emitted when `st.conn` is not `Open`. -/
theorem rt_send_heartbeat_only_when_open (st : RtState) (ev : RtEvent)
    (hnot : ∀ hb, st.conn ≠ .openConn hb) :
    RtAction.sendHeartbeat ∉ (rtStep st ev).2 := by
  cases hc : st.conn with
  | openConn hb => exact absurd hc (hnot hb)
  | disconnected =>
      cases ev <;> simp [rtStep, hc]
  | connecting k =>
      cases ev <;> (try cases k) <;> simp [rtStep, hc]
  | backoff a u =>
      cases ev <;> simp [rtStep, hc]
      cases st.lastAttemptStarted <;> dsimp only
      · simp
      · split
        · simp
        · split <;> simp
  | gaveUp =>
      cases ev <;> simp [rtStep, hc]

/-- **Theorem 5**: `Disconnect` ALWAYS transitions `st.conn` to `.disconnected`
    (never schedules a reconnect). -/
theorem rt_disconnect_always_leaves_disconnected (st : RtState) (nowMs : Nat) :
    (rtStep st (.disconnect nowMs)).1.conn = .disconnected := by
  unfold rtStep
  cases st.conn <;> rfl

/-! ## Part 2: Full Multi-Step `AuthTokenTraceMachine` -/

inductive AuthFlight where
  | inFlight (spentChain : Nat) (snapshot : Option Nat)
  | verifyingOk (spentChain : Nat) (snapshot : Option Nat) (newChain : Nat)
  | verifyingTerminal (spentChain : Nat) (snapshot : Option Nat)
  deriving DecidableEq, Repr

structure AuthState where
  crossTab    : Bool
  hidden      : Bool
  autoEnabled : Bool
  tokens      : Option Nat
  flight      : Option AuthFlight
  deriving DecidableEq, Repr

inductive AuthEvent where
  | store (chainId : Nat)
  | clear
  | externalChange (incoming : Option Nat)
  | visibility (visible : Bool)
  | setAutoRefresh (enabled : Bool)
  | requestRefresh
  | autoRefreshTick
  | refreshOk (newChain : Nat)
  | refreshTransient
  | refreshTerminal
  | storageLoaded (stored : Option Nat)
  deriving DecidableEq, Repr

inductive AuthAction where
  | startRefresh (chainId : Nat)
  | loadStored
  | persistSome (chainId : Nat)
  | persistNone
  | emitSignedIn (chainId : Nat)
  | emitRefreshed (chainId : Nat)
  | emitSignedOut
  | emitAdopted (chainId : Option Nat)
  deriving DecidableEq, Repr

def AuthState.init (crossTab hidden autoEnabled : Bool) : AuthState :=
  { crossTab := crossTab
    hidden := hidden && crossTab
    autoEnabled := autoEnabled
    tokens := none
    flight := none }

/-- Structural invariant on `AuthState`:
    `verifyingOk` / `verifyingTerminal` ONLY exist when `crossTab = true`. -/
def AuthState.wf (st : AuthState) : Prop :=
  match st.flight with
  | some (.verifyingOk _ _ _) | some (.verifyingTerminal _ _) => st.crossTab = true
  | _ => True

/-- Exact mirror of `TokenMachine` single-flight refresh, commit guard,
    cross-tab adoption, and visibility pause (`token_machine/{mod,refresh,sync}.rs`). -/
def authStep (st : AuthState) (ev : AuthEvent) : AuthState × List AuthAction :=
  match ev with
  | .store c =>
      ({ st with tokens := some c }, [.persistSome c, .emitSignedIn c])

  | .clear =>
      ({ st with tokens := none }, [.persistNone, .emitSignedOut])

  | .externalChange incoming =>
      if st.tokens == incoming then
        (st, [])
      else
        ({ st with tokens := incoming }, [.emitAdopted incoming])

  | .visibility visible =>
      ({ st with hidden := !visible }, [])

  | .setAutoRefresh enabled =>
      ({ st with autoEnabled := enabled }, [])

  | .requestRefresh =>
      match st.flight, st.tokens with
      | none, some c =>
          ({ st with flight := some (.inFlight c (some c)) }, [.startRefresh c])
      | _, _ => (st, [])

  | .autoRefreshTick =>
      if st.hidden || !st.autoEnabled then
        (st, [])
      else
        match st.flight, st.tokens with
        | none, some c =>
            ({ st with flight := some (.inFlight c (some c)) }, [.startRefresh c])
        | _, _ => (st, [])

  | .refreshOk newChain =>
      match st.flight with
      | some (.inFlight spent snap) =>
          if st.crossTab then
            ({ st with flight := some (.verifyingOk spent snap newChain) }, [.loadStored])
          else if st.tokens != some spent then
            -- Session was cleared or replaced while refresh was in flight: discard!
            ({ st with flight := none }, [])
          else
            ({ st with tokens := some newChain, flight := none },
             [.persistSome newChain, .emitRefreshed newChain])
      | _ => (st, [])

  | .refreshTransient =>
      match st.flight with
      | some (.inFlight _ _) =>
          ({ st with flight := none }, [])
      | _ => (st, [])

  | .refreshTerminal =>
      match st.flight with
      | some (.inFlight spent snap) =>
          if st.crossTab then
            ({ st with flight := some (.verifyingTerminal spent snap) }, [.loadStored])
          else if st.tokens != some spent then
            -- Replaced or cleared meanwhile: do NOT clear!
            ({ st with flight := none }, [])
          else
            ({ st with tokens := none, flight := none }, [.persistNone, .emitSignedOut])
      | _ => (st, [])

  | .storageLoaded stored =>
      match st.flight with
      | some (.verifyingOk spent snap newChain) =>
          if stored == snap then
            if st.tokens != some spent then
              ({ st with flight := none }, [])
            else
              ({ st with tokens := some newChain, flight := none },
               [.persistSome newChain, .emitRefreshed newChain])
          else
            let acts := if st.tokens == stored then [] else [.emitAdopted stored]
            ({ st with tokens := stored, flight := none }, acts)
      | some (.verifyingTerminal spent snap) =>
          if stored == snap then
            if st.tokens != some spent then
              ({ st with flight := none }, [])
            else
              ({ st with tokens := none, flight := none }, [.persistNone, .emitSignedOut])
          else
            -- Cross-tab hazard defense: storage holds another chain or was
            -- already cleared; NEVER emit PersistNone / SignedOut here!
            let acts := if st.tokens == stored then [] else [.emitAdopted stored]
            ({ st with tokens := stored, flight := none }, acts)
      | _ => (st, [])

def authRunTrace (st : AuthState) : List AuthEvent → AuthState × List (List AuthAction)
  | [] => (st, [])
  | ev :: rest =>
      let (st1, acts) := authStep st ev
      let (stFinal, restActs) := authRunTrace st1 rest
      (stFinal, acts :: restActs)

/-- **Theorem 6**: Initial `AuthState` satisfies `AuthState.wf`. -/
theorem auth_init_wf (ct hid auto : Bool) : (AuthState.init ct hid auto).wf := by
  trivial

/-- **Theorem 7**: Every single `authStep` preserves `AuthState.wf`. -/
theorem auth_step_preserves_wf (st : AuthState) (ev : AuthEvent) (hwf : st.wf) :
    (authStep st ev).1.wf := by
  cases ev with
  | store _ => exact hwf
  | clear => exact hwf
  | externalChange inc =>
      dsimp only [authStep]
      split <;> exact hwf
  | visibility vis =>
      exact hwf
  | setAutoRefresh _ => exact hwf
  | requestRefresh =>
      dsimp only [authStep]
      cases st.flight with
      | none =>
          cases st.tokens with
          | none => exact hwf
          | some _ => trivial
      | some _ => exact hwf
  | autoRefreshTick =>
      dsimp only [authStep]
      by_cases hskip : (st.hidden || !st.autoEnabled) = true
      · simp only [hskip, ↓reduceIte]; exact hwf
      · simp only [hskip, Bool.false_eq_true, ↓reduceIte]
        cases st.flight with
        | none =>
            cases st.tokens with
            | none => exact hwf
            | some _ => trivial
        | some _ => exact hwf
  | refreshOk newC =>
      dsimp only [authStep]
      cases st.flight with
      | some fl =>
          cases fl with
          | inFlight sp sn =>
              dsimp only
              cases hct : st.crossTab with
              | true => simp [AuthState.wf, hct]
              | false =>
                  simp only [Bool.false_eq_true, ↓reduceIte]
                  split <;> trivial
          | _ => exact hwf
      | none => exact hwf
  | refreshTransient =>
      dsimp only [authStep]
      cases st.flight with
      | some fl =>
          cases fl with
          | inFlight _ _ => trivial
          | _ => exact hwf
      | none => exact hwf
  | refreshTerminal =>
      dsimp only [authStep]
      cases st.flight with
      | some fl =>
          cases fl with
          | inFlight sp sn =>
              dsimp only
              cases hct : st.crossTab with
              | true => simp [AuthState.wf, hct]
              | false =>
                  simp only [Bool.false_eq_true, ↓reduceIte]
                  split <;> trivial
          | _ => exact hwf
      | none => exact hwf
  | storageLoaded stored =>
      dsimp only [authStep]
      cases st.flight with
      | some fl =>
          cases fl with
          | verifyingOk _ _ _ =>
              dsimp only
              split
              · split <;> trivial
              · trivial
          | verifyingTerminal _ _ =>
              dsimp only
              split
              · split <;> trivial
              · trivial
          | inFlight _ _ => exact hwf
      | none => exact hwf

/-- **Theorem 8 (Multi-Step Inductive Trace Invariant)**: For ANY arbitrary
    event trace `trace : List AuthEvent`, `authRunTrace` preserves `AuthState.wf`! -/
theorem auth_trace_preserves_wf (st : AuthState) (trace : List AuthEvent) (hwf : st.wf) :
    (authRunTrace st trace).1.wf := by
  induction trace generalizing st with
  | nil => exact hwf
  | cons ev rest ih =>
      unfold authRunTrace
      exact ih (authStep st ev).1 (auth_step_preserves_wf st ev hwf)

/-- **Theorem 9 (No Sign-Out Resurrection)**: If `Clear` runs while a refresh
    is in flight, a subsequent `RefreshOk` (even if `crossTab = true` and the
    subsequent `storageLoaded` still sees the pre-clear snapshot) NEVER emits
    `persistSome` and NEVER resurrects the signed-out session! -/
theorem auth_clear_blocks_inflight_resurrection
    (st : AuthState) (spent newC : Nat) (snap : Option Nat)
    (hfl : st.flight = some (.inFlight spent snap)) :
    let afterClear := (authStep st .clear).1
    let (afterOk, actsOk) := authStep afterClear (.refreshOk newC)
    let (afterLoad, actsLoad) := authStep afterOk (.storageLoaded snap)
    afterOk.tokens = none ∧
    AuthAction.persistSome newC ∉ actsOk ∧
    afterLoad.tokens = none ∧
    AuthAction.persistSome newC ∉ actsLoad := by
  dsimp only [authStep]
  rw [hfl]
  cases hct : st.crossTab with
  | false =>
      simp [authStep]
  | true =>
      simp [authStep]

/-- **Theorem 10 (Cross-Tab Terminal Hazard Defense)**: When a terminal
    refresh rejection enters `verifyingTerminal` and the storage read returns
    a DIFFERENT chain `other` (`some other ≠ snap`), `storageLoaded` NEVER
    emits `persistNone` or `emitSignedOut`, and adopts `some other`. -/
theorem auth_cross_tab_terminal_never_clears_other_chain
    (st : AuthState) (spent other : Nat) (snap : Option Nat)
    (hfl : st.flight = some (.verifyingTerminal spent snap))
    (hne : some other ≠ snap) :
    let (st', acts) := authStep st (.storageLoaded (some other))
    st'.tokens = some other ∧
    AuthAction.persistNone ∉ acts ∧
    AuthAction.emitSignedOut ∉ acts := by
  dsimp only [authStep]
  rw [hfl]
  have hbeq : ((some other : Option Nat) == snap) = false := by
    cases h : ((some other : Option Nat) == snap)
    · rfl
    · exact absurd (beq_iff_eq.mp h) hne
  simp only [hbeq, Bool.false_eq_true, ↓reduceIte]
  split <;> simp

/-- **Theorem 11 (Hidden Tab Auto-Refresh Pause)**: While `st.hidden = true`,
    `autoRefreshTick` NEVER starts a refresh and is a strict no-op. -/
theorem auth_hidden_tab_no_auto_refresh (st : AuthState) (hhid : st.hidden = true) :
    authStep st .autoRefreshTick = (st, []) := by
  simp [authStep, hhid]

end SupabaseFormal.StateMachineTraces
