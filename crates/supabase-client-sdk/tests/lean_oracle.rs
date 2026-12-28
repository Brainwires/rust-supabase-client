//! Differential tests cross-checking production Rust implementations against
//! the formally verified Lean 4 executable oracle (`formal/lean/supabase-oracle`),
//! combining exhaustive enumeration, wiremock HTTP verification, and randomized
//! `proptest` fuzzing over lossless hex-framed UTF-8 inputs.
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
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use proptest::prelude::*;
use supabase_client_core::retry::{is_retryable_method, is_retryable_status, RetryConfig};
use supabase_client_sdk::auth::{AuthClient, AuthClientOptions, RedirectUrlOutcome};
use supabase_client_sdk::realtime::PostgresRowFilter;
use supabase_client_sdk::storage::StorageClient;
use wiremock::matchers::{any as wm_any, header};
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

/// Shared warm `supabase-oracle batch` process across all tests and `proptest`
/// iterations in this binary (thousands of differential queries/second).
fn with_oracle<R>(f: impl FnOnce(&mut LeanOracle) -> R) -> Option<R> {
    static ORACLE: OnceLock<Mutex<Option<LeanOracle>>> = OnceLock::new();
    let mutex = ORACLE.get_or_init(|| Mutex::new(LeanOracle::spawn()));
    let mut guard = mutex.lock().unwrap_or_else(|e| e.into_inner());
    guard.as_mut().map(f)
}

fn oracle_available() -> bool {
    with_oracle(|_| ()).is_some()
}

fn hex_encode_bytes(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "-".to_string();
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_encode_str(s: &str) -> String {
    hex_encode_bytes(s.as_bytes())
}

fn hex_decode_str(hex: &str) -> String {
    if hex == "-" {
        return String::new();
    }
    assert!(hex.len().is_multiple_of(2), "odd hex length: {hex:?}");
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex"))
        .collect();
    String::from_utf8(bytes).expect("valid utf8 from oracle")
}

fn proptest_cfg(default_cases: u32) -> ProptestConfig {
    let mut cfg = ProptestConfig::default();
    if std::env::var_os("PROPTEST_CASES").is_none() {
        cfg.cases = default_cases;
    }
    cfg
}

// ─── Exhaustive & Live Wiremock Differential Tests ───────────────────────────

#[tokio::test]
async fn lean_oracle_auth_redirect_precedence_matches_rust() {
    if !oracle_available() {
        return;
    }
    let server = MockServer::start().await;
    Mock::given(wm_any())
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
            let expected = with_oracle(|o| {
                o.query(&format!(
                    "auth-redirect {} {} {} {} {} {} {}",
                    u8::from(fe),
                    u8::from(fat),
                    u8::from(fm),
                    u8::from(qe),
                    u8::from(qc),
                    u8::from(qm),
                    u8::from(allow_implicit),
                ))
            })
            .unwrap();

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
async fn lean_oracle_storage_retry_policy_matches_rust_both_arms() {
    if !oracle_available() {
        return;
    }

    // 1. Non-retryable cases: writes, 4xx, 429 without Retry-After, Retry-After > 20s, disabled.
    let no_retry_cases = [
        (true, "GET", 404u16, None),
        (true, "GET", 400, None),
        (true, "GET", 422, None),
        (true, "GET", 429, None),
        (true, "GET", 429, Some("25")),
        (true, "PUT", 503, None),
        (true, "DELETE", 503, None),
        (false, "GET", 503, None),
    ];

    for (enabled, method_name, status, retry_after) in no_retry_cases {
        let ra_arg = retry_after.unwrap_or("-");
        let oracle_decision = with_oracle(|o| {
            o.query(&format!(
                "storage-retry {} {method_name} 0 {status} {ra_arg}",
                u8::from(enabled)
            ))
        })
        .unwrap();
        assert_eq!(
            oracle_decision, "no",
            "oracle expected no retry for enabled={enabled} {method_name} {status} ra={ra_arg}"
        );

        let server = MockServer::start().await;
        let mut tpl = ResponseTemplate::new(status);
        if let Some(ra) = retry_after {
            tpl = tpl.insert_header("Retry-After", ra);
        }
        Mock::given(wm_any())
            .respond_with(tpl)
            .expect(1)
            .mount(&server)
            .await;

        let st = StorageClient::new(&server.uri(), "service-key")
            .unwrap()
            .with_auto_retry(enabled);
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
    }

    // 2. Retryable cases: GET 503 retries twice (3 total requests) with X-Retry-Count: 1, 2
    //    and stops at attempt=2 as proved by `max_attempts_hard_ceiling`.
    let d0 = with_oracle(|o| o.query("storage-retry 1 GET 0 503 -")).unwrap();
    let d1 = with_oracle(|o| o.query("storage-retry 1 GET 1 503 -")).unwrap();
    let d2 = with_oracle(|o| o.query("storage-retry 1 GET 2 503 -")).unwrap();
    assert_eq!(d0, "retry 500 1");
    assert_eq!(d1, "retry 1000 2");
    assert_eq!(d2, "no");

    let server = MockServer::start().await;
    Mock::given(header("x-retry-count", "2"))
        .respond_with(ResponseTemplate::new(503))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(header("x-retry-count", "1"))
        .respond_with(ResponseTemplate::new(503))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(wm_any())
        .respond_with(ResponseTemplate::new(503))
        .expect(1)
        .mount(&server)
        .await;

    let st = StorageClient::new(&server.uri(), "service-key").unwrap();
    let err = st.get_bucket("b").await.unwrap_err();
    assert!(err.to_string().contains("503"));
}

#[test]
fn lean_oracle_codegen_all_rust_keywords_match_rust() {
    if !oracle_available() {
        return;
    }
    for &raw in supabase_client_codegen::ident::RUST_KEYWORDS {
        let hex = hex_encode_str(raw);
        let expected_snake =
            hex_decode_str(&with_oracle(|o| o.query(&format!("codegen-snake-hex {hex}"))).unwrap());
        let got_snake = supabase_client_codegen::sanitize_snake_ident(raw);
        assert_eq!(got_snake, expected_snake, "snake mismatch for {raw:?}");

        let expected_pascal = hex_decode_str(
            &with_oracle(|o| o.query(&format!("codegen-pascal-hex {hex}"))).unwrap(),
        );
        let got_pascal = supabase_client_codegen::sanitize_pascal_ident(raw);
        assert_eq!(got_pascal, expected_pascal, "pascal mismatch for {raw:?}");
    }
}

// ─── Randomized `proptest` Differential Fuzzing Against Lean 4 ───────────────

proptest! {
    #![proptest_config(proptest_cfg(256))]

    /// Fuzz `PostgresRowFilter::eq` quoting over arbitrary UTF-8 (including
    /// spaces, quotes, backslashes, parens, commas, Unicode) against Lean 4.
    #[test]
    fn lean_oracle_proptest_pg_filter_quoting(val in "\\PC{0,48}") {
        if !oracle_available() {
            return Ok(());
        }
        let hex = hex_encode_str(&val);
        let expected = hex_decode_str(
            &with_oracle(|o| o.query(&format!("pg-quote-hex {hex}"))).unwrap()
        );
        let rust_filter = PostgresRowFilter::eq("col", &val).to_string();
        prop_assert_eq!(rust_filter, format!("col=eq.{expected}"));
    }

    /// Fuzz `sanitize_snake_ident` and `sanitize_pascal_ident` over arbitrary
    /// ASCII/Unicode identifiers against the verified Lean 4 spec.
    #[test]
    fn lean_oracle_proptest_codegen_ident(raw in "[a-zA-Z0-9_\\-\\. ]{0,32}") {
        if !oracle_available() {
            return Ok(());
        }
        let hex = hex_encode_str(&raw);
        let expected_snake = hex_decode_str(
            &with_oracle(|o| o.query(&format!("codegen-snake-hex {hex}"))).unwrap()
        );
        let expected_pascal = hex_decode_str(
            &with_oracle(|o| o.query(&format!("codegen-pascal-hex {hex}"))).unwrap()
        );
        prop_assert_eq!(supabase_client_codegen::sanitize_snake_ident(&raw), expected_snake);
        prop_assert_eq!(supabase_client_codegen::sanitize_pascal_ident(&raw), expected_pascal);
    }

    /// Fuzz W3C `traceparent` parser on arbitrary strings AND valid generated
    /// traceparent headers against Lean 4 `TraceAndPkce`.
    #[test]
    fn lean_oracle_proptest_traceparent_arbitrary(raw in "[0-9a-fA-F\\-xyz ]{0,70}") {
        if !oracle_available() {
            return Ok(());
        }
        let hex = hex_encode_str(&raw);
        let expected = with_oracle(|o| o.query(&format!("trace-valid-hex {hex}"))).unwrap() == "1";
        let got = supabase_client_sdk::TraceContext::parse_traceparent(&raw).is_some();
        prop_assert_eq!(got, expected);
    }

    /// Fuzz `TraceContext::format_traceparent` over random non-zero trace/span IDs and flags.
    #[test]
    fn lean_oracle_proptest_traceparent_format(
        t_hi in 1u64..=u64::MAX,
        t_lo in any::<u64>(),
        span in 1u64..=u64::MAX,
        flags in any::<u8>(),
    ) {
        if !oracle_available() {
            return Ok(());
        }
        let tid = format!("{t_hi:016x}{t_lo:016x}");
        let sid = format!("{span:016x}");
        let expected = with_oracle(|o| {
            o.query(&format!("trace-format {tid} {sid} {flags}"))
        })
        .unwrap();
        let ctx = supabase_client_sdk::TraceContext::new(&tid, &sid, flags, None).unwrap();
        let formatted = ctx.format_traceparent();
        prop_assert_eq!(&formatted, &expected);
        // Formatted header must always parse as valid in both Rust and Lean.
        let valid_lean = with_oracle(|o| {
            o.query(&format!("trace-valid-hex {}", hex_encode_str(&formatted)))
        })
        .unwrap();
        prop_assert_eq!(valid_lean, "1");
        prop_assert!(supabase_client_sdk::TraceContext::parse_traceparent(&formatted).is_some());
    }

    /// Fuzz random sequences of PKCE slot inserts and consumes against Lean 4
    /// `TraceAndPkce::pkceInsert` / `pkceConsume`.
    #[test]
    fn lean_oracle_proptest_pkce_slot_sequences(
        ops in prop::collection::vec((any::<bool>(), 0u8..12, any::<bool>()), 1..30)
    ) {
        if !oracle_available() {
            return Ok(());
        }
        let cap = supabase_client_sdk::auth::MAX_CONCURRENT_PKCE_FLOWS;
        let mut store = supabase_client_sdk::auth::PkceSlotStore::default();
        let mut cmd_parts = vec!["pkce-ops".to_string(), cap.to_string()];
        for (is_insert, id_num, rec) in ops {
            let fid = format!("f{id_num}");
            if is_insert {
                let ver = format!("v{id_num}");
                store.insert(fid.clone(), ver.clone(), rec);
                cmd_parts.push(format!("I:{fid}:{ver}:{}", u8::from(rec)));
            } else {
                let _ = store.remove_flow(&fid);
                cmd_parts.push(format!("C:{fid}"));
            }
        }
        let expected = with_oracle(|o| o.query(&cmd_parts.join(" "))).unwrap();
        let ids = if store.entries.is_empty() {
            "-".to_string()
        } else {
            store
                .entries
                .iter()
                .map(|e| e.flow_id.as_str())
                .collect::<Vec<_>>()
                .join(",")
        };
        prop_assert_eq!(format!("{} {ids}", store.len()), expected);
    }

    /// Fuzz `supabase-client-core`'s `RetryConfig` (`is_retryable_method`,
    /// `is_retryable_status`, `is_active`, and `backoff` equal-jitter bounds)
    /// against Lean 4 `CoreRetry`.
    #[test]
    fn lean_oracle_proptest_core_retry(
        enabled in any::<bool>(),
        max_retries in 0u32..8,
        base_ms in 10u64..5_000,
        max_ms in 10u64..60_000,
        method_idx in 0usize..7,
        attempt in 0u32..10,
        status_code in prop_oneof![
            Just(200u16), Just(400), Just(429), Just(500), Just(502), Just(503), Just(504), Just(520), Just(521)
        ],
    ) {
        if !oracle_available() {
            return Ok(());
        }
        let methods = [
            ("GET", reqwest::Method::GET),
            ("HEAD", reqwest::Method::HEAD),
            ("OPTIONS", reqwest::Method::OPTIONS),
            ("POST", reqwest::Method::POST),
            ("PUT", reqwest::Method::PUT),
            ("PATCH", reqwest::Method::PATCH),
            ("DELETE", reqwest::Method::DELETE),
        ];
        let (m_name, method) = &methods[method_idx];
        let out = with_oracle(|o| {
            o.query(&format!(
                "core-retry {} {max_retries} {base_ms} {max_ms} {m_name} {attempt} {status_code} -",
                u8::from(enabled)
            ))
        })
        .unwrap();
        let parts: Vec<&str> = out.split(' ').collect();
        let lean_should_retry = parts[0] == "1";
        let lean_lo: u128 = parts[1].parse().unwrap();
        let lean_hi: u128 = parts[2].parse().unwrap();

        let cfg = RetryConfig::new()
            .enabled(enabled)
            .max_retries(max_retries)
            .base_delay(Duration::from_millis(base_ms))
            .max_delay(Duration::from_millis(max_ms));
        let status = reqwest::StatusCode::from_u16(status_code).unwrap();
        let rust_should_retry = cfg.is_active()
            && is_retryable_method(method)
            && attempt < cfg.max_retries
            && is_retryable_status(status);
        prop_assert_eq!(rust_should_retry, lean_should_retry);

        let d = cfg.backoff(attempt).as_millis();
        prop_assert!(
            d >= lean_lo && d <= lean_hi,
            "backoff {d}ms outside Lean equal-jitter bounds [{lean_lo}, {lean_hi}]"
        );
    }
}

#[cfg(feature = "ssr")]
proptest! {
    #![proptest_config(proptest_cfg(256))]

    /// Fuzz `validate_next_redirect` over arbitrary redirect paths (including
    /// protocol-relative, backslash, scheme, control chars) against Lean 4 `SsrCookie`.
    #[test]
    fn lean_oracle_proptest_ssr_safe_next(
        next in prop::option::of(prop_oneof![
            "/[a-zA-Z0-9/_\\?=#\\-]{0,24}",
            "//[a-zA-Z0-9\\.]{1,16}",
            "/\\\\[a-zA-Z0-9\\.]{1,16}",
            "https?://[a-zA-Z0-9\\.]{1,16}",
            "\\PC{0,24}",
        ]),
        default in prop_oneof![Just("/".to_string()), Just("/home".to_string()), Just("//evil.com".to_string()), "\\PC{0,16}"],
    ) {
        if !oracle_available() {
            return Ok(());
        }
        let next_arg = match &next {
            None => "NONE".to_string(),
            Some(s) => hex_encode_str(s),
        };
        let def_arg = hex_encode_str(&default);
        let expected = hex_decode_str(
            &with_oracle(|o| o.query(&format!("ssr-safe-next-hex {next_arg} {def_arg}"))).unwrap()
        );
        let got = supabase_client_sdk::ssr::validate_next_redirect(next.as_deref(), &default);
        prop_assert_eq!(got, expected);
    }

    /// Fuzz `split_chunks` over arbitrary non-empty payload sizes and chunk capacities against Lean 4 `SsrCookie`.
    #[test]
    fn lean_oracle_proptest_ssr_chunking(len in 1usize..5000, cap in 1usize..4000) {
        if !oracle_available() {
            return Ok(());
        }
        let expected = with_oracle(|o| o.query(&format!("ssr-chunk-count {len} {cap}"))).unwrap();
        let payload = "a".repeat(len);
        let chunks = supabase_client_sdk::ssr::split_chunks(&payload, cap);
        let total: usize = chunks.iter().map(String::len).sum();
        prop_assert_eq!(format!("{} {total}", chunks.len()), expected);
    }
}
