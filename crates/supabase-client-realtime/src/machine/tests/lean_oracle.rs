//! Lockstep differential tests cross-checking the real Rust Sans-IO
//! `RealtimeMachine` against the formally verified Lean 4 executable oracle
//! (`SupabaseFormal.RealtimeMachine` + `SupabaseFormal.StateMachineTraces`).
//!
//! Runs automatically when `formal/lean/.lake/build/bin/supabase-oracle` exists
//! or when `SUPABASE_LEAN_ORACLE` is set (required in CI `formal-lean.yml`).

use proptest::prelude::*;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Mutex, OnceLock};

use super::harness::{ms, secs, spec, Harness, JOIN_TIMEOUT};
use super::proptest_config;
use crate::machine::conn::ConnectKind;
use crate::machine::{Command as MachineCmd, ConnState, LostReason, Output, SnapshotDelta};
use crate::types::{PostgresChangesEvent, PostgresChangesFilter, ReconnectConfig};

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

/// Format Rust `Machine::conn()` identically to Lean `fmtRtConn`.
fn fmt_rust_conn(conn: &ConnState) -> String {
    match conn {
        ConnState::Disconnected => "disc".to_string(),
        ConnState::Connecting {
            kind: ConnectKind::Initial { .. } | ConnectKind::Auto { .. },
        } => "conn_init".to_string(),
        ConnState::Connecting {
            kind: ConnectKind::Reconnect { attempt },
        } => format!("conn_re:{attempt}"),
        ConnState::Open { heartbeat } => format!(
            "open:{}{}{}",
            u8::from(heartbeat.timer.is_some()),
            u8::from(heartbeat.unacked.is_some()),
            u8::from(heartbeat.probe_timer.is_some()),
        ),
        ConnState::Backoff { attempt, until, .. } => {
            format!("backoff:{attempt}:{}", until.as_millis())
        }
        ConnState::GaveUp => "gave_up".to_string(),
    }
}

/// Extract connection-level actions from `Harness::log` in Lean `fmtRtAction` format.
fn drain_rust_actions(h: &mut Harness) -> String {
    let mut acts = Vec::new();
    while let Some(out) = h.log.pop_front() {
        match out {
            Output::OpenSocket => acts.push("open"),
            Output::CloseSocket => acts.push("close"),
            Output::Send(msg) if msg.topic == "phoenix" && msg.event == "heartbeat" => {
                acts.push("hb")
            }
            Output::Snapshot(SnapshotDelta::Connected(true)) => acts.push("snap1"),
            Output::Snapshot(SnapshotDelta::Connected(false)) => acts.push("snap0"),
            _ => {}
        }
    }
    if acts.is_empty() {
        "-".to_string()
    } else {
        acts.join(",")
    }
}

// ─── Real Rust-vs-Lean Single-Step Rule Verification ─────────────────────────

#[test]
fn lean_oracle_realtime_rules_match_real_rust_machine() {
    if !oracle_available() {
        return;
    }

    // 1. Foreground probe (idle vs already-unacked) against real Rust Machine.
    {
        let mut h = Harness::with_defaults();
        h.connect_ok();
        h.log.clear();

        // Idle heartbeat -> ForegroundSignal sends frame and arms both timers.
        let expected_idle = with_oracle(|o| o.query("rt-fg-probe 1 0 0")).unwrap();
        let _ = h.command(|op| MachineCmd::ForegroundSignal { op });
        let sent_frame = h.log.iter().any(
            |o| matches!(o, Output::Send(m) if m.topic == "phoenix" && m.event == "heartbeat"),
        );
        let ConnState::Open { heartbeat } = h.machine.conn() else {
            panic!("expected Open");
        };
        let got_idle = format!(
            "{} {} {} {}",
            u8::from(heartbeat.timer.is_some()),
            u8::from(heartbeat.unacked.is_some()),
            u8::from(heartbeat.probe_timer.is_some()),
            u8::from(sent_frame),
        );
        assert_eq!(got_idle, expected_idle, "idle foreground probe mismatch");

        // Already-unacked -> ForegroundSignal sends NO frame and pauses regular timer.
        h.log.clear();
        let expected_unacked = with_oracle(|o| o.query("rt-fg-probe 1 1 1")).unwrap();
        let _ = h.command(|op| MachineCmd::ForegroundSignal { op });
        let sent_frame2 = h.log.iter().any(
            |o| matches!(o, Output::Send(m) if m.topic == "phoenix" && m.event == "heartbeat"),
        );
        let ConnState::Open { heartbeat } = h.machine.conn() else {
            panic!("expected Open");
        };
        let got_unacked = format!(
            "{} {} {} {}",
            u8::from(heartbeat.timer.is_some()),
            u8::from(heartbeat.unacked.is_some()),
            u8::from(heartbeat.probe_timer.is_some()),
            u8::from(sent_frame2),
        );
        assert_eq!(
            got_unacked, expected_unacked,
            "unacked foreground probe mismatch"
        );
    }

    // 2. Network path wake cooldown & non-lengthening against real Rust Machine.
    {
        let cfg = Harness::default_config().with_reconnect(ReconnectConfig {
            intervals: vec![secs(10)],
            fallback: secs(10),
            max_attempts: None,
        });
        let mut h = Harness::new(&cfg);
        // Connect at t=1000ms so last_attempt_started = Some(1000ms).
        h.now = ms(1000);
        h.connect_ok();
        h.drop_connection(LostReason::Eof); // enters Backoff(0, 11000ms)
        h.log.clear();

        // Wake at t=1500ms (< 1000 + 2000 = 3000ms): shortens backoff to 3000ms without opening.
        h.now = ms(1500);
        let expected = with_oracle(|o| o.query("rt-network-wake 0 11000 1500 1000")).unwrap();
        let _ = h.command(|op| MachineCmd::NetworkPathWake { op });
        let got = match h.machine.conn() {
            ConnState::Backoff { attempt, until, .. } => {
                format!("backoff {attempt} {}", until.as_millis())
            }
            ConnState::Connecting {
                kind: ConnectKind::Reconnect { attempt },
            } => format!("open {attempt}"),
            other => panic!("unexpected conn state: {other:?}"),
        };
        assert_eq!(got, expected, "cooldown network wake mismatch");

        // Wake at t=3500ms (>= 3000ms): opens immediately.
        h.now = ms(3500);
        let expected2 = with_oracle(|o| o.query("rt-network-wake 0 3000 3500 1000")).unwrap();
        let _ = h.command(|op| MachineCmd::NetworkPathWake { op });
        let got2 = match h.machine.conn() {
            ConnState::Connecting {
                kind: ConnectKind::Reconnect { attempt },
            } => format!("open {attempt}"),
            other => panic!("expected immediate open, got {other:?}"),
        };
        assert_eq!(got2, expected2, "post-cooldown network wake mismatch");
    }

    // 3. postgres_changes_wait effective join timeout against real Rust Machine.
    for (pg_wait, wait_ms) in [(false, 15_000u64), (true, 15_000u64), (true, 4_250u64)] {
        let base_ms = JOIN_TIMEOUT.as_millis() as u64;
        let expected_ms: u64 = with_oracle(|o| {
            o.query(&format!(
                "rt-join-timeout {base_ms} {} {wait_ms}",
                u8::from(pg_wait)
            ))
        })
        .unwrap()
        .parse()
        .unwrap();

        let mut h = Harness::with_defaults();
        h.connect_ok();
        h.log.clear();
        let mut s = spec();
        s.postgres_changes
            .push(PostgresChangesFilter::new("public", "items").event(PostgresChangesEvent::All));
        s.postgres_changes_wait = pg_wait.then_some(ms(wait_ms));
        let _ = h.subscribe_with("pg-wait-check", s, vec![], JOIN_TIMEOUT);
        // Next timeout is either heartbeat (25s) or join timeout; inspect timers directly:
        // Join timeout must fire at exact `expected_ms` (before 25s heartbeat when <= 20s).
        let join_deadline = h.machine.poll_timeout().unwrap();
        assert_eq!(
            join_deadline.as_millis() as u64,
            expected_ms,
            "join timeout mismatch for pg_wait={pg_wait} wait_ms={wait_ms}"
        );
    }

    // 4. Managed token precedence against real Rust Machine.
    {
        for (set_auth, session_tok, slot_arg) in [
            (None, None, "unobs"),
            (Some("override"), None, "unobs"),
            (None, Some(None), "out"),
            (None, Some(Some("sess-jwt")), "in:sess-jwt"),
            (Some("override"), Some(Some("sess-jwt")), "in:sess-jwt"),
        ] {
            let mut m = Harness::with_defaults();
            if let Some(obs) = session_tok {
                m.observe_token(obs);
            }
            if let Some(tok) = set_auth {
                m.set_auth(Some(tok));
            }
            let sa_arg = set_auth.unwrap_or("-");
            let expected =
                with_oracle(|o| o.query(&format!("rt-managed-token {sa_arg} {slot_arg} anon-key")))
                    .unwrap();
            let got = m.machine.managed_token().unwrap_or("-");
            assert_eq!(got, expected);
        }
    }

    // 5. Deferred disconnect idle safety against real Rust Machine.
    {
        let cfg = Harness::default_config().with_disconnect_delay(secs(5));
        let mut h = Harness::new(&cfg);
        h.connect_ok();
        let (ch, _) = h.join_ok("room");
        h.unsubscribe(ch); // last channel removed -> arms 5s deferred disconnect
        h.log.clear();

        let expected = with_oracle(|o| o.query("rt-deferred-disconnect 1 0")).unwrap();
        h.advance(secs(5));
        let closed = h.log.iter().any(|o| matches!(o, Output::CloseSocket));
        let st_name = if matches!(h.machine.conn(), ConnState::Disconnected) {
            "disc"
        } else {
            "open"
        };
        assert_eq!(format!("{} {st_name}", u8::from(closed)), expected);
    }
}

// ─── Full Multi-Step Lockstep Trace Proptest ─────────────────────────────────

#[derive(Debug, Clone, Copy)]
enum TraceOp {
    Connect,
    Disconnect,
    Connected,
    ConnectFailed,
    ConnectionLost,
    FireNextTimer,
    HeartbeatAck,
    ForegroundSignal,
    NetworkPathWake,
}

fn arb_trace_op() -> impl Strategy<Value = TraceOp> {
    prop_oneof![
        3 => Just(TraceOp::Connect),
        2 => Just(TraceOp::Disconnect),
        3 => Just(TraceOp::Connected),
        2 => Just(TraceOp::ConnectFailed),
        2 => Just(TraceOp::ConnectionLost),
        5 => Just(TraceOp::FireNextTimer),
        3 => Just(TraceOp::HeartbeatAck),
        3 => Just(TraceOp::ForegroundSignal),
        3 => Just(TraceOp::NetworkPathWake),
    ]
}

proptest! {
    #![proptest_config(proptest_config(200))]

    /// Full multi-step lockstep differential verification: generates random
    /// configs and random event traces (up to 35 steps), feeds them through
    /// BOTH real Rust `RealtimeMachine` AND Lean 4 `StateMachineTraces.rtStep`,
    /// asserting identical connection state, heartbeat timer/unacked/probe
    /// flags, and emitted socket/heartbeat/snapshot actions on EVERY step!
    #[test]
    fn lean_oracle_proptest_realtime_machine_lockstep(
        max_attempts in prop_oneof![Just(None), Just(Some(0u32)), Just(Some(1)), Just(Some(2)), Just(Some(3))],
        backoff_ms in prop_oneof![Just(1000u64), Just(3000), Just(5000)],
        steps in prop::collection::vec((arb_trace_op(), 0u64..1500), 1..35),
    ) {
        if !oracle_available() {
            return Ok(());
        }

        let rc = ReconnectConfig {
            intervals: vec![ms(backoff_ms)],
            fallback: ms(backoff_ms),
            max_attempts,
        };
        let cfg = Harness::default_config()
            .with_reconnect(rc)
            .with_heartbeat_interval(secs(25));
        let mut h = Harness::new(&cfg);

        // Pre-build the Lean trace command while driving Rust step-by-step.
        let mut lean_events: Vec<String> = Vec::with_capacity(steps.len());
        let mut rust_snapshots: Vec<String> = Vec::with_capacity(steps.len());

        let mut now_ms: u64 = 0;
        for (op, dt) in steps {
            h.log.clear();

            let lean_tok = match op {
                TraceOp::FireNextTimer => {
                    // Advance to the exact next armed deadline in the real Rust
                    // timer queue (preserving `Machine::check_invariants()`!).
                    let Some(next_dl) = h.machine.poll_timeout() else {
                        continue;
                    };
                    let dl_ms = next_dl.as_millis() as u64;
                    if dl_ms > now_ms {
                        now_ms = dl_ms;
                    }
                    h.now = ms(now_ms);
                    let kind_tok = match h.machine.conn() {
                        ConnState::Backoff { .. } => format!("backoff_tick:{now_ms}"),
                        ConnState::Open { heartbeat } => {
                            if heartbeat.probe_timer.is_some() {
                                format!("probe_tick:{now_ms}")
                            } else {
                                format!("hb_tick:{now_ms}")
                            }
                        }
                        _ => continue,
                    };
                    h.step(|m, n| m.handle_timeout(n));
                    kind_tok
                }
                other => {
                    // Advance virtual clock by `dt`, capped strictly before any
                    // pending deadline so we don't silently skip over due timers.
                    let mut next_now = now_ms + dt;
                    if let Some(dl) = h.machine.poll_timeout() {
                        let dl_ms = dl.as_millis() as u64;
                        if next_now >= dl_ms {
                            next_now = dl_ms.saturating_sub(1).max(now_ms);
                        }
                    }
                    now_ms = next_now;
                    h.now = ms(now_ms);
                    match other {
                        TraceOp::Connect => {
                            let _ = h.connect();
                            format!("connect:{now_ms}")
                        }
                        TraceOp::Disconnect => {
                            let _ = h.disconnect();
                            format!("disconnect:{now_ms}")
                        }
                        TraceOp::Connected => {
                            h.connected();
                            format!("connected:{now_ms}")
                        }
                        TraceOp::ConnectFailed => {
                            h.connect_refused();
                            format!("fail:{now_ms}")
                        }
                        TraceOp::ConnectionLost => {
                            h.drop_connection(LostReason::Eof);
                            format!("lost:{now_ms}")
                        }
                        TraceOp::HeartbeatAck => {
                            if let ConnState::Open { heartbeat } = h.machine.conn() {
                                if let Some(r) = heartbeat.unacked {
                                    let ref_str = r.to_string();
                                    h.ack_heartbeat(&ref_str);
                                }
                            }
                            format!("hb_ack:{now_ms}")
                        }
                        TraceOp::ForegroundSignal => {
                            let _ = h.command(|op| MachineCmd::ForegroundSignal { op });
                            format!("fg:{now_ms}")
                        }
                        TraceOp::NetworkPathWake => {
                            let _ = h.command(|op| MachineCmd::NetworkPathWake { op });
                            format!("wake:{now_ms}")
                        }
                        TraceOp::FireNextTimer => unreachable!(),
                    }
                }
            };

            let rust_state = fmt_rust_conn(h.machine.conn());
            let rust_acts = drain_rust_actions(&mut h);
            rust_snapshots.push(format!("{rust_state}|{rust_acts}"));
            lean_events.push(lean_tok);
        }

        if lean_events.is_empty() {
            return Ok(());
        }

        let max_arg = max_attempts.map_or("-".to_string(), |m| m.to_string());
        let cmd = format!(
            "rt-trace {max_arg} {backoff_ms} {}",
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
