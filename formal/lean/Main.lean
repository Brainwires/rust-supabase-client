import SupabaseFormal

/-!
# `supabase-oracle`: Executable Differential-Testing Oracle

Exposes all formally verified Lean 4 specifications (`SupabaseFormal.*`) as a
fast line-oriented CLI (`supabase-oracle batch`) so Rust `cargo test` and
`proptest` suites can cross-check production Rust crates directly against the
machine-checked models — including lossless hex-framed UTF-8/byte inputs and
full multi-step Sans-IO state machine trace replay.

Usage:
  `supabase-oracle batch`       — reads one command per line from stdin, writes one result per line
  `supabase-oracle <cmd> ...`   — runs a single command
-/

open SupabaseFormal.RealtimeMachine
open SupabaseFormal.AuthRedirect
open SupabaseFormal.StorageRetry
open SupabaseFormal.QueryFilter
open SupabaseFormal.SsrCookie
open SupabaseFormal.CodegenIdent
open SupabaseFormal.TraceAndPkce
open SupabaseFormal.CoreRetry
open SupabaseFormal.JwtVerify
open SupabaseFormal.StoragePathAndTus
open SupabaseFormal.SseFraming
open SupabaseFormal.StateMachineTraces

-- ─── Primitive Parsers & Hex Framing ─────────────────────────────────────────

private def parseBoolBit (s : String) : Option Bool :=
  match s with
  | "0" | "false" => some false
  | "1" | "true"  => some true
  | _             => none

private def boolBit (b : Bool) : String :=
  if b then "1" else "0"

private def hexVal (c : Char) : Option Nat :=
  if '0' ≤ c && c ≤ '9' then some (c.toNat - '0'.toNat)
  else if 'a' ≤ c && c ≤ 'f' then some (c.toNat - 'a'.toNat + 10)
  else if 'A' ≤ c && c ≤ 'F' then some (c.toNat - 'A'.toNat + 10)
  else none

private def hexDecodeBytesAux : List Char → Option (List UInt8)
  | [] => some []
  | c1 :: c2 :: rest => do
      let hi ← hexVal c1
      let lo ← hexVal c2
      let tl ← hexDecodeBytesAux rest
      pure (UInt8.ofNat (hi * 16 + lo) :: tl)
  | _ => none

/-- Decode hex string (`"-"` represents empty byte sequence). -/
private def hexDecodeBytes (s : String) : Option (List UInt8) :=
  if s == "-" then some [] else hexDecodeBytesAux s.toList

private def hexDecodeStr (s : String) : Option String := do
  let bs ← hexDecodeBytes s
  String.fromUTF8? (ByteArray.mk bs.toArray)

private def hexNibble (n : Nat) : Char :=
  match n % 16 with
  | 0 => '0' | 1 => '1' | 2 => '2' | 3 => '3'
  | 4 => '4' | 5 => '5' | 6 => '6' | 7 => '7'
  | 8 => '8' | 9 => '9' | 10 => 'a' | 11 => 'b'
  | 12 => 'c' | 13 => 'd' | 14 => 'e' | _ => 'f'

private def hexEncodeBytes (bs : List UInt8) : String :=
  if bs.isEmpty then "-"
  else
    let chars := bs.foldr (fun b acc =>
      hexNibble (b.toNat / 16) :: hexNibble (b.toNat % 16) :: acc) []
    String.mk chars

private def hexEncodeStr (s : String) : String :=
  hexEncodeBytes s.toUTF8.toList

private def parseOptNat (s : String) : Option (Option Nat) :=
  if s == "-" then some none else s.toNat?.map some

private def parseOptInt (s : String) : Option (Option Int) :=
  if s == "-" then some none else s.toInt?.map some

private def parseOptStr (s : String) : Option String :=
  if s == "-" then none else some s

private def parseCsvList (s : String) : List String :=
  if s == "-" then [] else s.splitOn ","

private def parseMethod (s : String) : Option HttpMethod :=
  match s with
  | "GET"        => some .get
  | "HEAD"       => some .head
  | "POST_LIST"  => some .postList
  | "POST_LIST2" => some .postListV2
  | "POST_WRITE" => some .postWrite
  | "PUT"        => some .put
  | "DELETE"     => some .delete
  | "PATCH"      => some .patch
  | _            => none

private def parseCoreMethod (s : String) : Option CoreMethod :=
  match s with
  | "GET"     => some .get
  | "HEAD"    => some .head
  | "OPTIONS" => some .options
  | "POST"    => some .post
  | "PUT"     => some .put
  | "PATCH"   => some .patch
  | "DELETE"  => some .delete
  | _         => none

private def fmtRedirectOutcome : RedirectOutcome → String
  | .errorFromFragment   => "error_fragment"
  | .implicitSession     => "implicit_session"
  | .implicitCsrfBlocked => "implicit_csrf_blocked"
  | .emailChangePending  => "email_change_pending"
  | .errorFromQuery      => "error_query"
  | .pkceCodeExchange    => "pkce_code"
  | .notAuthRedirect     => "not_auth"

-- ─── State Machine Trace Serializers / Parsers ───────────────────────────────

private def parseRtEvent (tok : String) : Option RtEvent :=
  match tok.splitOn ":" with
  | ["connect", t]     => t.toNat?.map .connect
  | ["disconnect", t]  => t.toNat?.map .disconnect
  | ["connected", t]   => t.toNat?.map .connected
  | ["fail", t]        => t.toNat?.map .connectFailed
  | ["lost", t]        => t.toNat?.map .connectionLost
  | ["hb_tick", t]     => t.toNat?.map .heartbeatTick
  | ["hb_ack", t]      => t.toNat?.map .heartbeatAck
  | ["fg", t]          => t.toNat?.map .foregroundSignal
  | ["probe_tick", t]  => t.toNat?.map .livenessProbeTick
  | ["wake", t]        => t.toNat?.map .networkPathWake
  | ["backoff_tick", t]=> t.toNat?.map .backoffTick
  | ["defer_tick", t]  => t.toNat?.map .deferredDisconnectTick
  | ["chans", n]       => n.toNat?.map .setActiveChannels
  | _                  => none

private def fmtRtConn : RtConn → String
  | .disconnected => "disc"
  | .connecting .initial => "conn_init"
  | .connecting (.reconnect a) => s!"conn_re:{a}"
  | .openConn hb => s!"open:{boolBit hb.timerArmed}{boolBit hb.unacked}{boolBit hb.probeArmed}"
  | .backoff a u => s!"backoff:{a}:{u}"
  | .gaveUp => "gave_up"

private def fmtRtAction : RtAction → String
  | .openSocket => "open"
  | .closeSocket => "close"
  | .sendHeartbeat => "hb"
  | .snapshotConnected true => "snap1"
  | .snapshotConnected false => "snap0"

private def runRtTraceFormatted (st : RtState) : List RtEvent → List String
  | [] => []
  | ev :: rest =>
      let (st1, acts) := rtStep st ev
      let actStr := if acts.isEmpty then "-" else String.intercalate "," (acts.map fmtRtAction)
      s!"{fmtRtConn st1.conn}|{actStr}" :: runRtTraceFormatted st1 rest

private def parseAuthEvent (tok : String) : Option AuthEvent :=
  match tok.splitOn ":" with
  | ["store", c]        => c.toNat?.map .store
  | ["clear"]           => some .clear
  | ["ext", "-"]        => some (.externalChange none)
  | ["ext", c]          => c.toNat?.map (fun n => .externalChange (some n))
  | ["vis", b]          => (parseBoolBit b).map .visibility
  | ["auto", b]         => (parseBoolBit b).map .setAutoRefresh
  | ["req_ref"]         => some .requestRefresh
  | ["auto_tick"]       => some .autoRefreshTick
  | ["ref_ok", c]       => c.toNat?.map .refreshOk
  | ["ref_tr"]          => some .refreshTransient
  | ["ref_term"]        => some .refreshTerminal
  | ["load", "-"]       => some (.storageLoaded none)
  | ["load", c]         => c.toNat?.map (fun n => .storageLoaded (some n))
  | _                   => none

private def fmtAuthFlight : Option AuthFlight → String
  | none => "idle"
  | some (.inFlight s _) => s!"flight:{s}"
  | some (.verifyingOk s _ n) => s!"vok:{s}:{n}"
  | some (.verifyingTerminal s _) => s!"vterm:{s}"

private def fmtAuthAction : AuthAction → String
  | .startRefresh c => s!"ref:{c}"
  | .loadStored => "load"
  | .persistSome c => s!"ps:{c}"
  | .persistNone => "pn"
  | .emitSignedIn c => s!"in:{c}"
  | .emitRefreshed c => s!"rf:{c}"
  | .emitSignedOut => "out"
  | .emitAdopted none => "ad:-"
  | .emitAdopted (some c) => s!"ad:{c}"

private def runAuthTraceFormatted (st : AuthState) : List AuthEvent → List String
  | [] => []
  | ev :: rest =>
      let (st1, acts) := authStep st ev
      let tokStr := match st1.tokens with | some c => toString c | none => "-"
      let actStr := if acts.isEmpty then "-" else String.intercalate "," (acts.map fmtAuthAction)
      s!"{tokStr}/{fmtAuthFlight st1.flight}/{boolBit st1.hidden}|{actStr}" :: runAuthTraceFormatted st1 rest

private def fmtSseEvent (ev : SseEvent) : String :=
  let idStr := match ev.id with | some s => hexEncodeStr s | none => "NONE"
  let retryStr := match ev.retry with | some n => toString n | none => "NONE"
  s!"{hexEncodeStr ev.event}:{hexEncodeStr ev.data}:{idStr}:{retryStr}"

-- ─── Command Dispatcher ──────────────────────────────────────────────────────

private def handleCommand (tokens : List String) : String :=
  match tokens with
  -- ── Realtime single-step rules ──
  | ["rt-network-wake", attemptS, untilS, nowS, lastS] =>
      match attemptS.toNat?, untilS.toNat?, nowS.toNat? with
      | some attempt, some untilMs, some nowMs =>
          let last := if lastS == "-" then none else lastS.toNat?
          match networkPathWake (.backoff attempt untilMs) nowMs last with
          | (.connecting a, true)   => s!"open {a}"
          | (.backoff a u', false)  => s!"backoff {a} {u'}"
          | _                       => "ERROR unexpected"
      | _, _, _ => "ERROR bad args"
  | ["rt-fg-probe", timerS, unackedS, probeS] =>
      match parseBoolBit timerS, parseBoolBit unackedS, parseBoolBit probeS with
      | some t, some u, some p =>
          let res := foregroundSignalOpen { timerArmed := t, unacked := u, probeArmed := p }
          s!"{boolBit res.hb.timerArmed} {boolBit res.hb.unacked} {boolBit res.hb.probeArmed} {boolBit res.sentFrame}"
      | _, _, _ => "ERROR bad args"
  | ["rt-join-timeout", baseS, waitBit, waitS] =>
      match baseS.toNat?, parseBoolBit waitBit, waitS.toNat? with
      | some baseMs, some pgWait, some waitMs =>
          toString (effectiveJoinTimeout baseMs pgWait waitMs)
      | _, _, _ => "ERROR bad args"
  | ["rt-deferred-disconnect", openBit, activeS] =>
      match parseBoolBit openBit, activeS.toNat? with
      | some isOp, some active =>
          let conn : ConnState := if isOp then .openConn Heartbeat.init else .disconnected
          let (nextC, closed) := deferredDisconnectFire conn active
          let stName := match nextC with | .disconnected => "disc" | .openConn _ => "open" | _ => "other"
          s!"{boolBit closed} {stName}"
      | _, _ => "ERROR bad args"
  | ["rt-managed-token", setAuthS, slotS, apiKey] =>
      let setAuth := parseOptStr setAuthS
      let slot : Option SessionSlot :=
        if slotS == "unobs" then some .unobserved
        else if slotS == "out" then some .signedOut
        else if slotS.startsWith "in:" then some (.signedIn (slotS.drop 3))
        else none
      match slot with
      | some sl =>
          match managedToken setAuth sl apiKey with
          | some tok => tok
          | none     => "-"
      | none => "ERROR bad slot"

  -- ── Auth redirect, commit guard, sign-out reason ──
  | ["auth-redirect", feS, fatS, fmS, qeS, qcS, qmS, allowS] =>
      match parseBoolBit feS, parseBoolBit fatS, parseBoolBit fmS,
            parseBoolBit qeS, parseBoolBit qcS, parseBoolBit qmS,
            parseBoolBit allowS with
      | some fe, some fat, some fm, some qe, some qc, some qm, some allow =>
          let p : RedirectParams := {
            fragError := fe, fragAccessToken := fat, fragMessage := fm,
            queryError := qe, queryCode := qc, queryMessage := qm
          }
          fmtRedirectOutcome (classifyRedirect p allow)
      | _, _, _, _, _, _, _ => "ERROR bad args"
  | ["auth-commit-guard", genS, startGenS, refreshedS] =>
      match genS.toNat?, startGenS.toNat?, refreshedS.toNat? with
      | some g, some sg, some rid =>
          let (st', committed) := commitRefresh { gen := g, session := none } sg rid
          s!"{boolBit committed} {st'.gen}"
      | _, _, _ => "ERROR bad args"
  | ["auth-sign-out-reason", evS] =>
      let evOpt : Option AuthEventKind := match evS with
        | "init"     => some .initialSession
        | "in"       => some .signedIn
        | "ref"      => some .tokenRefreshed
        | "upd"      => some .userUpdated
        | "out:user" => some (.signedOut .userInitiated)
        | "out:exp"  => some (.signedOut .sessionExpired)
        | "out:stor" => some (.signedOut .unrecoverableStorage)
        | "out:sync" => some (.signedOut .remoteSync)
        | _          => none
      match evOpt with
      | none => "ERROR bad event"
      | some ev =>
          match eventSignOutReason ev with
          | none => "none"
          | some .userInitiated => "user"
          | some .sessionExpired => "exp"
          | some .unrecoverableStorage => "stor"
          | some .remoteSync => "sync"

  -- ── Storage retry & Retry-After ──
  | ["storage-retry", enabledS, methodS, attemptS, statusS, raS] =>
      match parseBoolBit enabledS, parseMethod methodS, attemptS.toNat?, statusS.toNat? with
      | some enabled, some m, some attempt, some status =>
          let ra := if raS == "-" then none else raS.toNat?
          match decideRetry enabled m attempt status ra with
          | .doNotRetry => "no"
          | .retryAfterMs delayMs hdr => s!"retry {delayMs} {hdr}"
      | _, _, _, _ => "ERROR bad args"
  | ["storage-retry-after-hex", rawHex] =>
      match hexDecodeStr rawHex with
      | some raw =>
          match parseRetryAfterDelta raw with
          | .waitSec s => s!"wait {s}"
          | .tooLong   => "too_long"
          | .unusable  => "unusable"
      | none => "ERROR bad hex"

  -- ── Storage paths & TUS resumable upload state machine ──
  | ["storage-bucket-hex", rawHex] =>
      match hexDecodeStr rawHex with
      | some raw => match bucketSegment raw with | some _ => "ok" | none => "err"
      | none => "ERROR bad hex"
  | ["storage-obj-hex", rawHex] =>
      match hexDecodeStr rawHex with
      | some raw =>
          match normalizeObjectPath raw with
          | some norm => s!"ok {hexEncodeStr norm}"
          | none      => "err"
      | none => "ERROR bad hex"
  | ["tus-patch", totS, offS, csS, retS, maxRS, newOffS] =>
      match totS.toNat?, offS.toNat?, csS.toNat?, retS.toNat?, maxRS.toNat?, newOffS.toNat? with
      | some tot, some off, some cs, some ret, some maxR, some newOff =>
          let st : TusState := { total := tot, offset := off, chunkSize := cs, retries := ret, maxRetries := maxR }
          match tusOnPatchOk st newOff with
          | some st' => s!"ok {st'.offset} {st'.retries}"
          | none     => "err"
      | _, _, _, _, _, _ => "ERROR bad args"
  | ["tus-head", totS, offS, csS, retS, maxRS, srvOffS] =>
      match totS.toNat?, offS.toNat?, csS.toNat?, retS.toNat?, maxRS.toNat?, srvOffS.toNat? with
      | some tot, some off, some cs, some ret, some maxR, some srvOff =>
          let st : TusState := { total := tot, offset := off, chunkSize := cs, retries := ret, maxRetries := maxR }
          match tusOnHeadResync st srvOff with
          | some st' => s!"ok {st'.offset}"
          | none     => "err"
      | _, _, _, _, _, _ => "ERROR bad args"
  | ["tus-transient", statusS, conflictBit] =>
      match statusS.toNat?, parseBoolBit conflictBit with
      | some st, some c => boolBit (tusStatusTransient st c)
      | _, _ => "ERROR bad args"

  -- ── Core PostgREST retry policy ──
  | ["core-retry", enS, maxRS, baseS, maxDS, methodS, attS, statusS, raS] =>
      match parseBoolBit enS, maxRS.toNat?, baseS.toNat?, maxDS.toNat?,
            parseCoreMethod methodS, attS.toNat?, statusS.toNat?, parseOptNat raS with
      | some en, some maxR, some baseMs, some maxD, some m, some att, some status, some ra =>
          let cfg : CoreRetryConfig := {
            enabled := en, maxRetries := maxR, baseDelayMs := baseMs, maxDelayMs := maxD
          }
          let doRetry := shouldRetryResponse cfg m att status
          let (lo, hi) := delayBoundsMs cfg att ra
          s!"{boolBit doRetry} {lo} {hi}"
      | _, _, _, _, _, _, _, _ => "ERROR bad args"

  -- ── PostgREST & Realtime filter quoting, path segments, Range header ──
  | "pg-quote" :: rest =>
      let raw := String.intercalate " " rest
      quoteFilterValue raw
  | ["pg-quote-hex", rawHex] =>
      match hexDecodeStr rawHex with
      | some raw => hexEncodeStr (quoteFilterValue raw)
      | none     => "ERROR bad hex"
  | ["q-quote-list-hex", rawHex] =>
      match hexDecodeStr rawHex with
      | some raw => hexEncodeStr (quoteListValue raw)
      | none     => "ERROR bad hex"
  | ["q-rest-seg-hex", rawHex] =>
      match hexDecodeStr rawHex with
      | some raw => boolBit (restPathSegmentValid raw)
      | none     => "ERROR bad hex"
  | ["q-range", offS, limS] =>
      match parseOptInt offS, parseOptInt limS with
      | some off, some lim =>
          match rangeHeader off lim with
          | none => "err"
          | some none => "none"
          | some (some (f, none)) => s!"{f}-"
          | some (some (f, some t)) => s!"{f}-{t}"
      | _, _ => "ERROR bad args"

  -- ── SSR open-redirect & cookie chunking ──
  | ["ssr-safe-next", nextS, defaultS] =>
      let nextOpt := if nextS == "-" then none else some nextS
      validateNextRedirect nextOpt defaultS
  | ["ssr-safe-next-hex", nextHex, defHex] =>
      let nextOpt : Option (Option String) :=
        if nextHex == "NONE" then some none else (hexDecodeStr nextHex).map some
      match nextOpt, hexDecodeStr defHex with
      | some no, some d => hexEncodeStr (validateNextRedirect no d)
      | _, _ => "ERROR bad hex"
  | ["ssr-chunk-count", lenS, capS] =>
      match lenS.toNat?, capS.toNat? with
      | some len, some cap =>
          if hcap : 0 < cap then
            let xs := List.replicate len 'a'
            let chunks := chunkList xs cap hcap
            s!"{chunks.length} {chunks.flatten.length}"
          else
            "ERROR cap must be > 0"
      | _, _ => "ERROR bad args"

  -- ── Codegen identifier sanitization ──
  | ["codegen-snake", raw] =>
      sanitizeSnake (if raw == "-" then "" else raw)
  | ["codegen-pascal", raw] =>
      sanitizePascal (if raw == "-" then "" else raw)
  | ["codegen-snake-hex", rawHex] =>
      match hexDecodeStr rawHex with
      | some raw => hexEncodeStr (sanitizeSnake raw)
      | none     => "ERROR bad hex"
  | ["codegen-pascal-hex", rawHex] =>
      match hexDecodeStr rawHex with
      | some raw => hexEncodeStr (sanitizePascal raw)
      | none     => "ERROR bad hex"

  -- ── W3C Trace Context & PKCE slots ──
  | ["trace-valid", raw] =>
      boolBit (isValidTraceparent (if raw == "-" then "" else raw))
  | ["trace-valid-hex", rawHex] =>
      match hexDecodeStr rawHex with
      | some raw => boolBit (isValidTraceparent raw)
      | none     => "ERROR bad hex"
  | ["trace-format", tid, sid, flagsS] =>
      match flagsS.toNat? with
      | some f => formatTraceparent tid sid f
      | none => "ERROR bad flags"
  | ["pkce-evict", countS, capS] =>
      match countS.toNat?, capS.toNat? with
      | some n, some cap =>
          let finalSlots := (List.range n).foldl (fun acc i =>
            pkceInsert acc cap s!"f{i}" s!"v{i}" false) []
          let headId := match finalSlots.head? with | some e => e.flowId | none => "-"
          let lastId := match finalSlots.getLast? with | some e => e.flowId | none => "-"
          s!"{finalSlots.length} {headId} {lastId}"
      | _, _ => "ERROR bad args"
  | "pkce-ops" :: capS :: ops =>
      match capS.toNat? with
      | none => "ERROR bad cap"
      | some cap =>
          let finalSlots := ops.foldl (fun acc op =>
            match op.splitOn ":" with
            | ["I", fid, ver, r] => pkceInsert acc cap fid ver (r == "1")
            | ["C", fid]         => (pkceConsume acc fid).2
            | _                  => acc) []
          let ids := if finalSlots.isEmpty then "-"
                     else String.intercalate "," (finalSlots.map (·.flowId))
          s!"{finalSlots.length} {ids}"

  -- ── JWT / JWKS fail-closed validation ──
  | ["jwt-alg-hex", algHex] =>
      match hexDecodeStr algHex with
      | some alg => boolBit (isLocallyVerifiable alg)
      | none     => "ERROR bad hex"
  | ["jwt-times", expS, nbfS, nowS] =>
      match parseOptInt expS, nowS.toInt? with
      | some exp, some now =>
          let nbfOpt : Option (Option (Option Int)) :=
            if nbfS == "none" then some none
            else if nbfS == "bad" then some (some none)
            else if nbfS.startsWith "int:" then ((nbfS.drop 4).toInt?.map (fun n => some (some n)))
            else none
          match nbfOpt with
          | some nbf => boolBit (validateTimes exp nbf now)
          | none     => "ERROR bad nbf"
      | _, _ => "ERROR bad args"
  | ["jwt-iss-aud", expIssS, actIssS, expAudS, actAudsS] =>
      boolBit (validateIssAud (parseOptStr expIssS) (parseOptStr actIssS)
                              (parseOptStr expAudS) (parseCsvList actAudsS))
  | ["jwt-jwk", alg, kty, crvS, useS, opsS, jwkAlgS] =>
      let opsOpt : Option (List String) :=
        if opsS == "-" then none
        else if opsS == "EMPTY" then some []
        else some (opsS.splitOn ",")
      let jwk : JwkMeta := {
        kty := kty, crv := parseOptStr crvS,
        useOpt := parseOptStr useS, keyOps := opsOpt,
        algOpt := parseOptStr jwkAlgS
      }
      boolBit (jwkCompatible alg jwk)

  -- ── Edge Functions SSE incremental framing ──
  | "sse-feed-hex" :: maxBufS :: chunkHexes =>
      match maxBufS.toNat?, chunkHexes.mapM hexDecodeBytes with
      | some maxBuf, some chunks =>
          match feedChunks maxBuf SseState.init chunks with
          | none => "err"
          | some (_, evs) =>
              if evs.isEmpty then "ok 0"
              else s!"ok {evs.length} {String.intercalate " " (evs.map fmtSseEvent)}"
      | _, _ => "ERROR bad args"

  -- ── Full lockstep state machine traces ──
  | "rt-trace" :: maxAttS :: backoffS :: evToks =>
      match parseOptNat maxAttS, backoffS.toNat?, evToks.mapM parseRtEvent with
      | some maxAtt, some backoffMs, some evs =>
          let st0 := RtState.init { maxAttempts := maxAtt, backoffBaseMs := backoffMs }
          String.intercalate ";" (runRtTraceFormatted st0 evs)
      | _, _, _ => "ERROR bad rt-trace"
  | "auth-trace" :: ctS :: hidS :: autoS :: evToks =>
      match parseBoolBit ctS, parseBoolBit hidS, parseBoolBit autoS, evToks.mapM parseAuthEvent with
      | some ct, some hid, some auto, some evs =>
          let st0 := AuthState.init ct hid auto
          String.intercalate ";" (runAuthTraceFormatted st0 evs)
      | _, _, _, _ => "ERROR bad auth-trace"

  | _ => "ERROR unknown command"

private def runLine (line : String) : String :=
  let trimmed := line.trim
  if trimmed.isEmpty then ""
  else handleCommand (trimmed.splitOn " ")

partial def batchLoop (stdin : IO.FS.Stream) (stdout : IO.FS.Stream) : IO Unit := do
  let line ← stdin.getLine
  if line.isEmpty then
    return ()
  let out := runLine line
  if !out.isEmpty then
    stdout.putStrLn out
    stdout.flush
  batchLoop stdin stdout

def main (args : List String) : IO Unit := do
  match args with
  | ["batch"] =>
      let stdin ← IO.getStdin
      let stdout ← IO.getStdout
      batchLoop stdin stdout
  | _ =>
      IO.println (handleCommand args)
