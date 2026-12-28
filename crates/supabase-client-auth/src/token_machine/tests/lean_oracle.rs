//! Lockstep differential tests cross-checking the real Rust Sans-IO
//! `TokenMachine` against the formally verified Lean 4 executable oracle
//! (`SupabaseFormal.TraceAndPkce` + `SupabaseFormal.StateMachineTraces`).
//!
//! Runs automatically when `formal/lean/.lake/build/bin/supabase-oracle` exists
//! or when `SUPABASE_LEAN_ORACLE` is set (required in CI `formal-lean.yml`).

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Mutex, OnceLock};

use proptest::prelude::*;

use super::harness::{fast_refresh, ms, session, Harness, EPOCH};
use super::proptest_config;
use crate::token_machine::{
    AuthChangeEvent, Change, Holder, MachineConfig, Output, Pending, Stage, TokenSet,
};
use crate::types::SignOutReason;

struct LeanOracle {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl LeanOracle {
    fn spawn() -> Option<Self> {
        let bin = std::env::var_os("SUPABASE_LEAN_ORACLE")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("../../formal/lean/.lake/build/bin/supabase-oracle")
            });
        if !bin.exists() {
            if std::env::var_os("SUPABASE_LEAN_ORACLE").is_some() {
                panic!("SUPABASE_LEAN_ORACLE set to {:?}, but file not found", bin);
            }
            return None;
        }
        let mut child = Command::new(&bin)
            .arg("batch")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn supabase-oracle");
        let stdin = child.stdin.take().expect("oracle stdin");
        let stdout = BufReader::new(child.stdout.take().expect("oracle stdout"));
        Some(Self {
            child,
            stdin,
            stdout,
        })
    }

    fn query(&mut self, cmd: &str) -> String {
        writeln!(self.stdin, "{cmd}").expect("write to oracle");
        self.stdin.flush().expect("flush oracle");
        let mut line = String::new();
        self.stdout.read_line(&mut line).expect("read from oracle");
        line.trim_end_matches(['\r', '\n']).to_string()
    }
}

impl Drop for LeanOracle {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn with_oracle<R>(f: impl FnOnce(&mut LeanOracle) -> R) -> Option<R> {
    static ORACLE: OnceLock<Mutex<Option<LeanOracle>>> = OnceLock::new();
    let mutex = ORACLE.get_or_init(|| Mutex::new(LeanOracle::spawn()));
    let mut guard = mutex.lock().unwrap_or_else(|e| e.into_inner());
    guard.as_mut().map(f)
}

fn oracle_available() -> bool {
    with_oracle(|_| ()).is_some()
}

fn chain_id_of(rt: &str) -> u64 {
    rt.strip_prefix("rt-")
        .and_then(|s| s.parse::<u64>().ok())
        .expect("chain refresh token format rt-<id>")
}

fn make_chain_session(chain_id: u64, now_secs: i64) -> TokenSet {
    // Expiry within the 60 s auto-refresh margin so AutoRefreshTick always
    // triggers a refresh when visible & enabled.
    session(
        &format!("at-{chain_id}"),
        &format!("rt-{chain_id}"),
        Some(now_secs + 10),
    )
}

fn serialize_chain_json(chain_id: u64, now_secs: i64) -> String {
    let set = make_chain_session(chain_id, now_secs);
    serde_json::to_string(&set.to_session().expect("session")).expect("serialize session")
}

fn fmt_rust_auth_state(h: &Harness) -> String {
    let tok = match h.m.tokens() {
        Some(t) => chain_id_of(&t.refresh_token).to_string(),
        None => "-".to_string(),
    };
    let fl = match h.m.flight() {
        None => "idle".to_string(),
        Some(f) => {
            let spent = match &f.holder {
                Holder::Stored { used, .. } => chain_id_of(used),
                Holder::Unknown { token, .. } => chain_id_of(token),
            };
            match &f.stage {
                Stage::Requesting { .. } => format!("flight:{spent}"),
                Stage::Verifying(v) => match &v.pending {
                    Pending::Ok(set) => format!("vok:{spent}:{}", chain_id_of(&set.refresh_token)),
                    Pending::Terminal(_) => format!("vterm:{spent}"),
                },
                Stage::Persisting { .. } => "persisting".to_string(),
            }
        }
    };
    let hidden = u8::from(h.m.auto().is_hidden());
    format!("{tok}/{fl}/{hidden}")
}

fn drain_rust_auth_actions(h: &mut Harness) -> String {
    let mut acts = Vec::new();
    while let Some(out) = h.log.pop_front() {
        match out {
            Output::Refresh { refresh_token, .. } => {
                acts.push(format!("ref:{}", chain_id_of(&refresh_token)));
            }
            Output::LoadStored => acts.push("load".to_string()),
            Output::Persist {
                value: Some(raw), ..
            } => {
                let s: crate::types::Session = serde_json::from_str(&raw).unwrap();
                acts.push(format!("ps:{}", chain_id_of(&s.refresh_token)));
            }
            Output::Persist { value: None, .. } => acts.push("pn".to_string()),
            Output::Emit(Change::Session(ev)) => match ev.event {
                AuthChangeEvent::SignedIn => {
                    let c = chain_id_of(&ev.session.as_ref().unwrap().refresh_token);
                    acts.push(format!("in:{c}"));
                }
                AuthChangeEvent::TokenRefreshed => {
                    let c = chain_id_of(&ev.session.as_ref().unwrap().refresh_token);
                    acts.push(format!("rf:{c}"));
                }
                AuthChangeEvent::SignedOut => acts.push("out".to_string()),
                _ => {}
            },
            Output::Emit(Change::Adopted(ev)) => {
                let c = ev
                    .session
                    .as_ref()
                    .map(|s| chain_id_of(&s.refresh_token).to_string())
                    .unwrap_or_else(|| "-".to_string());
                acts.push(format!("ad:{c}"));
            }
            _ => {}
        }
    }
    if acts.is_empty() {
        "-".to_string()
    } else {
        acts.join(",")
    }
}

// ─── SignOutReason & Commit Guard Verification Against Real TokenMachine ─────

#[test]
fn lean_oracle_auth_sign_out_reason_and_commit_guard_match_real_machine() {
    if !oracle_available() {
        return;
    }

    // 1. Verify SignOutReason classification matches Lean `TraceAndPkce.eventSignOutReason`.
    let mut h = Harness::cross_tab_sessions();
    h.initialize();
    h.loaded(Ok(None));
    h.log.clear();

    // SignedIn -> sign_out_reason is None
    h.sign_in(make_chain_session(1, h.now_secs()));
    let signed_in = h
        .log
        .iter()
        .find_map(|o| match o {
            Output::Emit(Change::Session(ev)) => Some(ev.clone()),
            _ => None,
        })
        .expect("SignedIn event");
    assert_eq!(
        signed_in.sign_out_reason, None,
        "SignedIn must have no SignOutReason"
    );
    assert_eq!(
        with_oracle(|o| o.query("auth-sign-out-reason in")).unwrap(),
        "none"
    );

    // Explicit clear -> UserInitiated
    h.log.clear();
    h.clear();
    let user_out = h
        .log
        .iter()
        .find_map(|o| match o {
            Output::Emit(Change::Session(ev)) => Some(ev.clone()),
            _ => None,
        })
        .expect("SignedOut event");
    assert_eq!(user_out.sign_out_reason, Some(SignOutReason::UserInitiated));
    assert_eq!(
        with_oracle(|o| o.query("auth-sign-out-reason out:user")).unwrap(),
        "user"
    );

    // External sign-out -> RemoteSync
    h.sign_in(make_chain_session(2, h.now_secs()));
    h.log.clear();
    h.step(|m, n| m.external_change(n, AuthChangeEvent::SignedOut, None));
    let remote_out = h
        .log
        .iter()
        .find_map(|o| match o {
            Output::Emit(Change::Adopted(ev)) => Some(ev.clone()),
            _ => None,
        })
        .expect("Adopted SignedOut event");
    assert_eq!(remote_out.sign_out_reason, Some(SignOutReason::RemoteSync));
    assert_eq!(
        with_oracle(|o| o.query("auth-sign-out-reason out:sync")).unwrap(),
        "sync"
    );

    // 2. Verify commit guard blocks stale refresh resurrection (Lean AuthRedirect + StateMachineTraces).
    assert_eq!(
        with_oracle(|o| o.query("auth-commit-guard 2 1 99")).unwrap(),
        "0 2"
    );
    assert_eq!(
        with_oracle(|o| o.query("auth-commit-guard 2 2 99")).unwrap(),
        "1 3"
    );
}

// ─── Full Multi-Step Lockstep Trace Proptest ─────────────────────────────────

#[derive(Debug, Clone, Copy)]
enum AuthTraceOp {
    Store,
    Clear,
    ExternalChangeSome,
    ExternalChangeNone,
    HideTab,
    RequestRefresh,
    AutoRefreshTick,
    RefreshOk,
    RefreshTransient,
    RefreshTerminal,
    StorageLoadedSame,
    StorageLoadedOther,
    StorageLoadedEmpty,
}

fn arb_auth_op() -> impl Strategy<Value = AuthTraceOp> {
    prop_oneof![
        3 => Just(AuthTraceOp::Store),
        2 => Just(AuthTraceOp::Clear),
        2 => Just(AuthTraceOp::ExternalChangeSome),
        2 => Just(AuthTraceOp::ExternalChangeNone),
        1 => Just(AuthTraceOp::HideTab),
        3 => Just(AuthTraceOp::RequestRefresh),
        3 => Just(AuthTraceOp::AutoRefreshTick),
        3 => Just(AuthTraceOp::RefreshOk),
        2 => Just(AuthTraceOp::RefreshTransient),
        3 => Just(AuthTraceOp::RefreshTerminal),
        3 => Just(AuthTraceOp::StorageLoadedSame),
        3 => Just(AuthTraceOp::StorageLoadedOther),
        2 => Just(AuthTraceOp::StorageLoadedEmpty),
    ]
}

proptest! {
    #![proptest_config(proptest_config(200))]

    /// Full multi-step lockstep differential verification of `TokenMachine`:
    /// generates random configs (single-tab & cross-tab, hidden & visible,
    /// auto-refresh on & off) and random event traces (up to 30 steps), feeds
    /// them through BOTH real Rust `TokenMachine` AND Lean 4
    /// `StateMachineTraces.authStep`, asserting identical held chain, flight
    /// stage, and emitted actions on EVERY step!
    #[test]
    fn lean_oracle_proptest_auth_token_machine_lockstep(
        cross_tab in any::<bool>(),
        start_hidden in any::<bool>(),
        auto_enabled in any::<bool>(),
        ops in prop::collection::vec(arb_auth_op(), 1..30),
    ) {
        if !oracle_available() {
            return Ok(());
        }

        let eff_hidden = start_hidden && cross_tab;
        let cfg = MachineConfig::user_session()
            .cross_tab(cross_tab)
            .hidden(eff_hidden);
        let mut h = Harness::new(&cfg);
        h.now = EPOCH;

        // Finish lazy init cleanly with empty storage so both models start loaded & empty.
        h.initialize();
        h.loaded(Ok(None));
        if auto_enabled {
            let _ = h.start_auto(fast_refresh());
        }
        h.log.clear();

        let mut next_chain: u64 = 1;
        let mut lean_events: Vec<String> = Vec::with_capacity(ops.len());
        let mut rust_snapshots: Vec<String> = Vec::with_capacity(ops.len());

        for op in ops {
            h.log.clear();
            let now_secs = h.now_secs();

            let lean_tok = match op {
                AuthTraceOp::Store => {
                    let c = next_chain;
                    next_chain += 1;
                    h.sign_in(make_chain_session(c, now_secs));
                    format!("store:{c}")
                }
                AuthTraceOp::Clear => {
                    h.clear();
                    "clear".to_string()
                }
                AuthTraceOp::ExternalChangeSome => {
                    let c = next_chain;
                    next_chain += 1;
                    let set = make_chain_session(c, now_secs);
                    h.step(|m, n| m.external_change(n, AuthChangeEvent::SignedIn, Some(set)));
                    format!("ext:{c}")
                }
                AuthTraceOp::ExternalChangeNone => {
                    if h.m.tokens().is_some() {
                        h.step(|m, n| m.external_change(n, AuthChangeEvent::SignedOut, None));
                        "ext:-".to_string()
                    } else {
                        continue;
                    }
                }
                AuthTraceOp::HideTab => {
                    h.visibility(false);
                    "vis:0".to_string()
                }
                AuthTraceOp::RequestRefresh => {
                    if h.m.flight().is_some() {
                        continue;
                    }
                    h.refresh_current();
                    "req_ref".to_string()
                }
                AuthTraceOp::AutoRefreshTick => {
                    if h.m.flight().is_some() {
                        continue;
                    }
                    h.now += ms(25);
                    if h.m.poll_timeout().is_some_and(|t| t <= h.now) {
                        h.step(|m, n| m.handle_timeout(n));
                    }
                    "auto_tick".to_string()
                }
                AuthTraceOp::RefreshOk => {
                    let c = next_chain;
                    next_chain += 1;
                    if h.m
                        .flight()
                        .is_some_and(|fl| matches!(fl.stage, Stage::Requesting { .. }))
                    {
                        let set = make_chain_session(c, h.now_secs());
                        h.refresh_ok(set);
                    }
                    format!("ref_ok:{c}")
                }
                AuthTraceOp::RefreshTransient => {
                    if h.m
                        .flight()
                        .is_some_and(|fl| matches!(fl.stage, Stage::Requesting { .. }))
                    {
                        h.refresh_transient();
                    }
                    "ref_tr".to_string()
                }
                AuthTraceOp::RefreshTerminal => {
                    if h.m
                        .flight()
                        .is_some_and(|fl| matches!(fl.stage, Stage::Requesting { .. }))
                    {
                        h.refresh_invalid();
                    }
                    "ref_term".to_string()
                }
                AuthTraceOp::StorageLoadedSame => {
                    let snap = h.m.flight().and_then(|f| match &f.stage {
                        Stage::Verifying(v) => v.snapshot.as_deref().map(chain_id_of),
                        _ => None,
                    });
                    if let Some(c) = snap {
                        let raw = serialize_chain_json(c, h.now_secs());
                        h.loaded(Ok(Some(raw)));
                        format!("load:{c}")
                    } else {
                        continue;
                    }
                }
                AuthTraceOp::StorageLoadedOther => {
                    let is_verifying = h
                        .m
                        .flight()
                        .is_some_and(|f| matches!(f.stage, Stage::Verifying(_)));
                    if is_verifying {
                        let c = next_chain;
                        next_chain += 1;
                        let raw = serialize_chain_json(c, h.now_secs());
                        h.loaded(Ok(Some(raw)));
                        format!("load:{c}")
                    } else {
                        continue;
                    }
                }
                AuthTraceOp::StorageLoadedEmpty => {
                    let is_verifying = h
                        .m
                        .flight()
                        .is_some_and(|f| matches!(f.stage, Stage::Verifying(_)));
                    if is_verifying {
                        h.loaded(Ok(None));
                        "load:-".to_string()
                    } else {
                        continue;
                    }
                }
            };

            let rust_state = fmt_rust_auth_state(&h);
            let rust_acts = drain_rust_auth_actions(&mut h);
            rust_snapshots.push(format!("{rust_state}|{rust_acts}"));
            lean_events.push(lean_tok);
        }

        if lean_events.is_empty() {
            return Ok(());
        }

        let cmd = format!(
            "auth-trace {} {} {} {}",
            u8::from(cross_tab),
            u8::from(eff_hidden),
            u8::from(auto_enabled),
            lean_events.join(" ")
        );
        let lean_out = with_oracle(|o| o.query(&cmd)).unwrap();
        let lean_snapshots: Vec<&str> = lean_out.split(';').collect();
        prop_assert_eq!(
            rust_snapshots.len(),
            lean_snapshots.len(),
            "trace length mismatch for cmd={}",
            cmd
        );
        for (idx, (rust_s, lean_s)) in rust_snapshots.iter().zip(lean_snapshots.iter()).enumerate() {
            prop_assert_eq!(
                rust_s.as_str(),
                *lean_s,
                "divergence at step {} ({}) of trace: {}",
                idx,
                lean_events[idx],
                cmd
            );
        }
    }
}
