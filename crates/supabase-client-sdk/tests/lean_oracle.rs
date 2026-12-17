//! Differential tests cross-checking production Rust implementations against
//! the formally verified Lean 4 executable oracle (`formal/lean/supabase-oracle`).
//!
//! Run after `./formal/lean/verify.sh`:
//! ```bash
//! SUPABASE_LEAN_ORACLE="$PWD/formal/lean/.lake/build/bin/supabase-oracle" \
//!   cargo test -p supabase-client-sdk --all-features --test lean_oracle
//! ```

#![cfg(all(
    not(target_arch = "wasm32"),
    feature = "auth",
    feature = "realtime",
    feature = "storage"
))]

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use supabase_client_sdk::auth::{AuthClient, AuthClientOptions, RedirectUrlOutcome};
use supabase_client_sdk::realtime::PostgresRowFilter;
use supabase_client_sdk::storage::StorageClient;
use wiremock::matchers::any;
use wiremock::{Mock, MockServer, ResponseTemplate};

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
            eprintln!(
                "skipping lean_oracle test: {:?} not built (run ./formal/lean/verify.sh)",
                bin
            );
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

#[test]
fn lean_oracle_pg_filter_quoting_matches_rust() {
    let Some(mut oracle) = LeanOracle::spawn() else {
        return;
    };
    let cases = [
        "simple",
        "42",
        "hello_world-123",
        "a,b",
        "(parens)",
        "has\"quote",
        r"has\slash",
        r#"combo,"a"(b)\c"#,
        "foo bar",
        "a,b,c",
    ];
    for val in cases {
        let expected_quoted = oracle.query(&format!("pg-quote {val}"));
        let rust_filter = PostgresRowFilter::eq("col", val).to_string();
        assert_eq!(
            rust_filter,
            format!("col=eq.{expected_quoted}"),
            "mismatch for value {val:?}"
        );
    }
}

#[tokio::test]
async fn lean_oracle_auth_redirect_precedence_matches_rust() {
    let Some(mut oracle) = LeanOracle::spawn() else {
        return;
    };
    let server = MockServer::start().await;
    // Respond with a dummy user / token error if Rust attempts network exchange
    // (we only need to distinguish which branch Rust took).
    Mock::given(any())
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "00000000-0000-0000-0000-000000000001",
            "aud": "authenticated",
            "email": "user@example.com"
        })))
        .mount(&server)
        .await;

    let mut checked = 0usize;
    for mask in 0u8..64 {
        let fe = (mask & 1) != 0;
        let fat = (mask & 2) != 0;
        let fm = (mask & 4) != 0;
        let qe = (mask & 8) != 0;
        let qc = (mask & 16) != 0;
        let qm = (mask & 32) != 0;

        for allow_implicit in [false, true] {
            let expected = oracle.query(&format!(
                "auth-redirect {} {} {} {} {} {} {}",
                u8::from(fe),
                u8::from(fat),
                u8::from(fm),
                u8::from(qe),
                u8::from(qc),
                u8::from(qm),
                u8::from(allow_implicit),
            ));

            let mut query_parts = Vec::new();
            if qe {
                query_parts.push("error=access_denied&error_description=query_err");
            }
            if qc {
                query_parts.push("code=pkce_code_123");
            }
            if qm {
                query_parts.push("message=query_msg");
            }

            let mut frag_parts = Vec::new();
            if fe {
                frag_parts.push("error=server_error&error_description=frag_err");
            }
            if fat {
                frag_parts.push(
                    "access_token=imp_jwt&refresh_token=imp_rt&expires_in=3600&token_type=bearer",
                );
            }
            if fm {
                frag_parts.push("message=frag_msg");
            }

            let mut url = "https://app.example.com/callback".to_string();
            if !query_parts.is_empty() {
                url.push('?');
                url.push_str(&query_parts.join("&"));
            }
            if !frag_parts.is_empty() {
                url.push('#');
                url.push_str(&frag_parts.join("&"));
            }

            let opts = AuthClientOptions::default().allow_implicit_redirect_tokens(allow_implicit);
            let auth = AuthClient::with_options(&server.uri(), "anon-key", opts).unwrap();
            let res = auth.handle_redirect_url(&url).await;

            match expected.as_str() {
                "error_fragment" => {
                    let msg = res.unwrap_err().to_string();
                    assert!(
                        msg.contains("frag_err") || msg.contains("server_error"),
                        "mask={mask} allow={allow_implicit}: expected fragment error, got {msg}"
                    );
                }
                "implicit_csrf_blocked" => {
                    let msg = res.unwrap_err().to_string();
                    assert!(
                        msg.contains("allow_implicit_redirect_tokens") || msg.contains("implicit"),
                        "mask={mask} allow={allow_implicit}: expected CSRF rejection, got {msg}"
                    );
                }
                "implicit_session" => {
                    assert!(
                        matches!(res.unwrap(), RedirectUrlOutcome::Session(_)),
                        "mask={mask} allow={allow_implicit}: expected implicit Session"
                    );
                }
                "email_change_pending" => {
                    assert!(
                        matches!(res.unwrap(), RedirectUrlOutcome::EmailChangePending { .. }),
                        "mask={mask} allow={allow_implicit}: expected EmailChangePending"
                    );
                }
                "error_query" => {
                    let msg = res.unwrap_err().to_string();
                    assert!(
                        msg.contains("query_err") || msg.contains("access_denied"),
                        "mask={mask} allow={allow_implicit}: expected query error, got {msg}"
                    );
                }
                "pkce_code" => {
                    // Without a stored PKCE verifier, handle_redirect_url enters the
                    // PKCE exchange path and fails with missing verifier (not NotAuthRedirect).
                    assert!(
                        res.is_err(),
                        "mask={mask} allow={allow_implicit}: expected PKCE exchange attempt"
                    );
                }
                "not_auth" => {
                    assert!(
                        matches!(res.unwrap(), RedirectUrlOutcome::NotAuthRedirect),
                        "mask={mask} allow={allow_implicit}: expected NotAuthRedirect"
                    );
                }
                other => panic!("unexpected oracle response: {other}"),
            }
            checked += 1;
        }
    }
    assert_eq!(checked, 128, "all 128 redirect combinations verified");
}

#[tokio::test]
async fn lean_oracle_storage_retry_policy_matches_rust() {
    let Some(mut oracle) = LeanOracle::spawn() else {
        return;
    };

    // Cross-check non-retryable writes & non-retryable 4xx / 429 without Retry-After
    // against live wiremock request counts.
    let cases = [
        ("GET", 404u16, None),
        ("GET", 400, None),
        ("GET", 422, None),
        ("GET", 429, None),
        ("GET", 429, Some("25")),
        ("PUT", 503, None),
        ("DELETE", 503, None),
    ];

    for (method_name, status, retry_after) in cases {
        let ra_arg = retry_after.unwrap_or("-");
        let oracle_decision = oracle.query(&format!(
            "storage-retry 1 {method_name} 0 {status} {ra_arg}"
        ));
        assert_eq!(
            oracle_decision, "no",
            "oracle expected no retry for {method_name} {status} ra={ra_arg}"
        );

        let server = MockServer::start().await;
        let mut tpl = ResponseTemplate::new(status);
        if let Some(ra) = retry_after {
            tpl = tpl.insert_header("Retry-After", ra);
        }
        Mock::given(any())
            .respond_with(tpl)
            .expect(1)
            .mount(&server)
            .await;

        let st = StorageClient::new(&server.uri(), "service-key").unwrap();
        let result: Result<_, _> = match method_name {
            "GET" => st.get_bucket("b").await.map(|_| ()),
            "PUT" => st
                .from("b")
                .update("a.txt", b"hi".to_vec(), Default::default())
                .await
                .map(|_| ()),
            "DELETE" => st.delete_bucket("b").await,
            _ => unreachable!(),
        };
        assert!(result.is_err());
        // Drop of `server` asserts `.expect(1)` (zero retries!).
    }
}

#[test]
fn lean_oracle_realtime_rules_roundtrip() {
    let Some(mut oracle) = LeanOracle::spawn() else {
        return;
    };
    // Cooldown prevents premature open and shortens backoff to last + 2000ms.
    assert_eq!(
        oracle.query("rt-network-wake 1 11000 1500 1000"),
        "backoff 1 3000"
    );
    // Never lengthens an existing shorter wait (until = 1000 < 2000).
    assert_eq!(oracle.query("rt-network-wake 0 1000 0 0"), "backoff 0 1000");
    // Past cooldown opens immediately.
    assert_eq!(oracle.query("rt-network-wake 2 13000 5000 3000"), "open 2");
    // Foreground probe with idle heartbeat sends a frame and arms both timers.
    assert_eq!(oracle.query("rt-fg-probe 1 0 0"), "1 1 1 1");
    // Foreground probe with already-unacked heartbeat sends NO frame and pauses regular timer.
    assert_eq!(oracle.query("rt-fg-probe 1 1 0"), "0 1 1 0");
    // postgres_changes_wait extends join timeout by server wait budget; disabled keeps base.
    assert_eq!(oracle.query("rt-join-timeout 10000 1 15000"), "25000");
    assert_eq!(oracle.query("rt-join-timeout 10000 0 15000"), "10000");
}

#[cfg(feature = "ssr")]
#[test]
fn lean_oracle_ssr_chunking_and_redirect_match_rust() {
    let Some(mut oracle) = LeanOracle::spawn() else {
        return;
    };

    // Cross-check open-redirect validator against proved Lean 4 spec.
    let cases = [
        ("/dashboard", "/"),
        ("/", "/home"),
        ("/a/b?x=1#y", "/"),
        ("//evil.com", "/home"),
        (r"/\evil.com", "/home"),
        ("https://evil.com", "/home"),
        ("javascript:alert(1)", "/home"),
        ("relative-no-slash", "/home"),
        ("//evil.com", "//also-evil.com"),
    ];
    for (next, default) in cases {
        let expected = oracle.query(&format!("ssr-safe-next {next} {default}"));
        let got = supabase_client_sdk::ssr::validate_next_redirect(Some(next), default);
        assert_eq!(
            got, expected,
            "mismatch for next={next:?} default={default:?}"
        );
    }

    // Cross-check cookie chunking counts and lossless total byte count.
    for (len, cap) in [
        (1usize, 3180usize),
        (3180, 3180),
        (3181, 3180),
        (10_000, 3180),
        (25, 7),
    ] {
        let expected = oracle.query(&format!("ssr-chunk-count {len} {cap}"));
        let payload = "a".repeat(len);
        let chunks = supabase_client_sdk::ssr::split_chunks(&payload, cap);
        let total: usize = chunks.iter().map(String::len).sum();
        assert_eq!(
            format!("{} {total}", chunks.len()),
            expected,
            "mismatch for len={len} cap={cap}"
        );
    }
}

#[test]
fn lean_oracle_codegen_ident_matches_rust() {
    let Some(mut oracle) = LeanOracle::spawn() else {
        return;
    };

    // Exhaustively cross-check every Rust keyword + tricky edge cases against Lean 4.
    let mut inputs: Vec<&str> = supabase_client_codegen::ident::RUST_KEYWORDS.to_vec();
    inputs.extend_from_slice(&[
        "country_id",
        "camelCaseCol",
        "123col",
        "foo-bar.baz",
        "___",
        "-", // maps to empty string in oracle
        "2fa_codes",
        "order_status",
        "in-progress",
        "userProfile",
        "HTTPSServer",
    ]);

    for raw in inputs {
        let rust_input = if raw == "-" { "" } else { raw };
        let expected_snake = oracle.query(&format!("codegen-snake {raw}"));
        let got_snake = supabase_client_codegen::sanitize_snake_ident(rust_input);
        assert_eq!(
            got_snake, expected_snake,
            "snake mismatch for raw={rust_input:?}"
        );

        let expected_pascal = oracle.query(&format!("codegen-pascal {raw}"));
        let got_pascal = supabase_client_codegen::sanitize_pascal_ident(rust_input);
        assert_eq!(
            got_pascal, expected_pascal,
            "pascal mismatch for raw={rust_input:?}"
        );
    }
}

#[test]
fn lean_oracle_traceparent_and_pkce_slots_match_rust() {
    let Some(mut oracle) = LeanOracle::spawn() else {
        return;
    };

    // Cross-check W3C traceparent validator against Lean 4
    let trace_cases = [
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00",
        "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
        "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
        "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
        "00-short-00f067aa0ba902b7-01",
        "-",
    ];
    for raw in trace_cases {
        let rust_in = if raw == "-" { "" } else { raw };
        let expected = oracle.query(&format!("trace-valid {raw}")) == "1";
        let got = supabase_client_sdk::TraceContext::parse_traceparent(rust_in).is_some();
        assert_eq!(
            got, expected,
            "traceparent validity mismatch for {rust_in:?}"
        );
    }

    // Cross-check W3C traceparent formatter
    let ctx = supabase_client_sdk::TraceContext::new(
        "4bf92f3577b34da6a3ce929d0e0e4736",
        "00f067aa0ba902b7",
        1,
        None,
    )
    .unwrap();
    assert_eq!(
        ctx.format_traceparent(),
        oracle.query("trace-format 4bf92f3577b34da6a3ce929d0e0e4736 00f067aa0ba902b7 1")
    );

    // Cross-check bounded concurrent PKCE FIFO eviction against Lean 4
    #[cfg(feature = "auth")]
    for n in [1usize, 4, 8, 9, 15] {
        let cap = supabase_client_sdk::auth::MAX_CONCURRENT_PKCE_FLOWS;
        let expected = oracle.query(&format!("pkce-evict {n} {cap}"));
        let mut store = supabase_client_sdk::auth::PkceSlotStore::default();
        for i in 0..n {
            store.insert(format!("f{i}"), format!("v{i}"), false);
        }
        let head = store
            .entries
            .first()
            .map(|e| e.flow_id.as_str())
            .unwrap_or("-");
        let last = store
            .entries
            .last()
            .map(|e| e.flow_id.as_str())
            .unwrap_or("-");
        assert_eq!(
            format!("{} {head} {last}", store.len()),
            expected,
            "PKCE slot eviction mismatch for n={n}"
        );
    }
}
