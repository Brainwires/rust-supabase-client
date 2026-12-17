import SupabaseFormal

/-!
# `supabase-oracle`: Executable Differential-Testing Oracle

Exposes the formally verified Lean 4 specifications (`SupabaseFormal.*`) as a
fast line-oriented CLI so Rust `cargo test` suites can cross-check
`supabase-client-realtime`, `supabase-client-auth`, and
`supabase-client-storage` directly against the machine-checked models.

Usage:
  `supabase-oracle batch`   — reads one command per line from stdin, writes one result per line
  `supabase-oracle <cmd> ...` — runs a single command
-/

open SupabaseFormal.RealtimeMachine
open SupabaseFormal.AuthRedirect
open SupabaseFormal.StorageRetry
open SupabaseFormal.QueryFilter
open SupabaseFormal.SsrCookie
open SupabaseFormal.CodegenIdent
open SupabaseFormal.TraceAndPkce

private def parseBoolBit (s : String) : Option Bool :=
  match s with
  | "0" | "false" => some false
  | "1" | "true"  => some true
  | _             => none

private def boolBit (b : Bool) : String :=
  if b then "1" else "0"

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

private def fmtRedirectOutcome : RedirectOutcome → String
  | .errorFromFragment   => "error_fragment"
  | .implicitSession     => "implicit_session"
  | .implicitCsrfBlocked => "implicit_csrf_blocked"
  | .emailChangePending  => "email_change_pending"
  | .errorFromQuery      => "error_query"
  | .pkceCodeExchange    => "pkce_code"
  | .notAuthRedirect     => "not_auth"

private def handleCommand (tokens : List String) : String :=
  match tokens with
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
  | ["storage-retry", enabledS, methodS, attemptS, statusS, raS] =>
      match parseBoolBit enabledS, parseMethod methodS, attemptS.toNat?, statusS.toNat? with
      | some enabled, some m, some attempt, some status =>
          let ra := if raS == "-" then none else raS.toNat?
          match decideRetry enabled m attempt status ra with
          | .doNotRetry => "no"
          | .retryAfterMs delayMs hdr => s!"retry {delayMs} {hdr}"
      | _, _, _, _ => "ERROR bad args"
  | "pg-quote" :: rest =>
      let raw := String.intercalate " " rest
      quoteFilterValue raw
  | ["ssr-safe-next", nextS, defaultS] =>
      let nextOpt := if nextS == "-" then none else some nextS
      validateNextRedirect nextOpt defaultS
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
  | ["codegen-snake", raw] =>
      sanitizeSnake (if raw == "-" then "" else raw)
  | ["codegen-pascal", raw] =>
      sanitizePascal (if raw == "-" then "" else raw)
  | ["trace-valid", raw] =>
      boolBit (isValidTraceparent (if raw == "-" then "" else raw))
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
