//! Head-to-head benchmark binary & shared HTTP/1.1 keep-alive mock server for
//! comparing `supabase-client-sdk` (Rust) against `@supabase/supabase-js` (Node.js).
//!
//! Run via `./benchmarks/run.sh`.

use std::hint::black_box;
use std::sync::Arc;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use serde_json::json;
use supabase_client_sdk::prelude::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

#[derive(Debug, Clone, Serialize, Deserialize, Table)]
#[table(name = "items_100")]
struct Item100 {
    #[primary_key]
    id: i64,
    name: String,
    email: String,
    score: i64,
    active: bool,
    role: String,
    created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Table)]
#[table(name = "items_1000")]
struct Item1000 {
    #[primary_key]
    id: i64,
    name: String,
    email: String,
    score: i64,
    active: bool,
    role: String,
    created_at: String,
}

fn make_rows_json(count: usize) -> Vec<u8> {
    let rows: Vec<serde_json::Value> = (0..count)
        .map(|i| {
            json!({
                "id": i as i64 + 1,
                "name": format!("User Number {i}"),
                "email": format!("user{i}@example.supabase.co"),
                "score": ((i * 37) % 1000) as i64,
                "active": i % 2 == 0,
                "role": match i % 3 { 0 => "admin", 1 => "editor", _ => "viewer" },
                "created_at": "2026-12-16T12:00:00Z"
            })
        })
        .collect();
    serde_json::to_vec(&rows).unwrap()
}

fn make_http_response(body: &[u8]) -> Vec<u8> {
    let header = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: keep-alive\r\n\r\n",
        body.len()
    );
    let mut buf = Vec::with_capacity(header.len() + body.len());
    buf.extend_from_slice(header.as_bytes());
    buf.extend_from_slice(body);
    buf
}

async fn run_mock_server(port: u16) {
    let resp_100 = Arc::new(make_http_response(&make_rows_json(100)));
    let resp_1000 = Arc::new(make_http_response(&make_rows_json(1000)));

    let listener = TcpListener::bind(("127.0.0.1", port))
        .await
        .expect("bind mock server");
    let addr = listener.local_addr().unwrap();
    println!("READY http://{addr}");

    loop {
        let Ok((mut socket, _)) = listener.accept().await else {
            continue;
        };
        let _ = socket.set_nodelay(true);
        let r100 = Arc::clone(&resp_100);
        let r1000 = Arc::clone(&resp_1000);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 8192];
            let mut filled = 0usize;
            loop {
                let n = match socket.read(&mut buf[filled..]).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => n,
                };
                filled += n;
                while let Some(hdr_end) = buf[..filled].windows(4).position(|w| w == b"\r\n\r\n") {
                    let req_line_end = buf[..hdr_end]
                        .windows(2)
                        .position(|w| w == b"\r\n")
                        .unwrap_or(hdr_end);
                    let req_line = std::str::from_utf8(&buf[..req_line_end]).unwrap_or("");
                    let response = if req_line.contains("items_1000") {
                        &r1000
                    } else {
                        &r100
                    };
                    if socket.write_all(response).await.is_err() {
                        return;
                    }
                    let consumed = hdr_end + 4;
                    buf.copy_within(consumed..filled, 0);
                    filled -= consumed;
                }
            }
        });
    }
}

fn percentile(sorted_us: &[f64], p: f64) -> f64 {
    if sorted_us.is_empty() {
        return 0.0;
    }
    let idx = ((sorted_us.len() - 1) as f64 * p).round() as usize;
    sorted_us[idx.min(sorted_us.len() - 1)]
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() >= 3 && args[1] == "--serve" {
        let port: u16 = args[2].parse().expect("port");
        run_mock_server(port).await;
        return;
    }
    let url = args
        .windows(2)
        .find(|w| w[0] == "--url")
        .map(|w| w[1].clone())
        .expect("pass --url http://127.0.0.1:<port>");

    let client = SupabaseClient::builder(&url, "bench-anon-key")
        .build()
        .expect("build client");

    // 1. Pure CPU Query Builder (50,000 iterations)
    let qb_iters = 50_000usize;
    // Warmup
    for _ in 0..1_000 {
        let q = client
            .from("items")
            .select("id,name,email,score,active,role")
            .eq("active", true)
            .neq("role", "banned")
            .gt("score", 50)
            .in_("role", vec!["admin", "editor", "viewer"])
            .or_raw("score.gt.900,active.is.true")
            .order("score", OrderDirection::Descending)
            .range(0, 99);
        black_box(q);
    }
    let t0 = Instant::now();
    for _ in 0..qb_iters {
        let q = client
            .from("items")
            .select("id,name,email,score,active,role")
            .eq("active", true)
            .neq("role", "banned")
            .gt("score", 50)
            .in_("role", vec!["admin", "editor", "viewer"])
            .or_raw("score.gt.900,active.is.true")
            .order("score", OrderDirection::Descending)
            .range(0, 99);
        black_box(q);
    }
    let qb_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let qb_ops = qb_iters as f64 / (qb_ms / 1000.0);

    // 2. REST 100 rows sequential (untyped Row)
    let rest100_iters = 500usize;
    for _ in 0..20 {
        let res = client
            .from("items_100")
            .select("*")
            .eq("active", true)
            .limit(100)
            .execute()
            .await
            .into_result()
            .unwrap();
        assert_eq!(res.len(), 100);
    }
    let mut lat_100 = Vec::with_capacity(rest100_iters);
    let t0 = Instant::now();
    let mut checksum: i64 = 0;
    for _ in 0..rest100_iters {
        let s = Instant::now();
        let rows = client
            .from("items_100")
            .select("*")
            .eq("active", true)
            .limit(100)
            .execute()
            .await
            .into_result()
            .unwrap();
        for r in &rows {
            checksum = checksum.wrapping_add(r.get_as::<i64>("score").unwrap_or(0));
        }
        lat_100.push(s.elapsed().as_secs_f64() * 1_000_000.0);
    }
    let rest100_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let rest100_rps = rest100_iters as f64 / (rest100_ms / 1000.0);
    lat_100.sort_by(|a, b| a.total_cmp(b));
    black_box(checksum);

    // 2b. REST 100 rows sequential (typed #[derive(Table)])
    let mut lat_100_typed = Vec::with_capacity(rest100_iters);
    let t0 = Instant::now();
    let mut checksum_typed: i64 = 0;
    for _ in 0..rest100_iters {
        let s = Instant::now();
        let rows = client
            .from_typed::<Item100>()
            .select()
            .eq("active", true)
            .limit(100)
            .execute()
            .await
            .into_result()
            .unwrap();
        for r in &rows {
            checksum_typed = checksum_typed.wrapping_add(r.score);
        }
        lat_100_typed.push(s.elapsed().as_secs_f64() * 1_000_000.0);
    }
    let rest100_typed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let rest100_typed_rps = rest100_iters as f64 / (rest100_typed_ms / 1000.0);
    lat_100_typed.sort_by(|a, b| a.total_cmp(b));
    black_box(checksum_typed);

    // 3. REST 1000 rows sequential (typed & untyped)
    let rest1000_iters = 200usize;
    for _ in 0..10 {
        let rows = client
            .from_typed::<Item1000>()
            .select()
            .limit(1000)
            .execute()
            .await
            .into_result()
            .unwrap();
        assert_eq!(rows.len(), 1000);
    }
    let mut lat_1000_typed = Vec::with_capacity(rest1000_iters);
    let t0 = Instant::now();
    let mut c1000: i64 = 0;
    for _ in 0..rest1000_iters {
        let s = Instant::now();
        let rows = client
            .from_typed::<Item1000>()
            .select()
            .limit(1000)
            .execute()
            .await
            .into_result()
            .unwrap();
        for r in &rows {
            c1000 = c1000.wrapping_add(r.score);
        }
        lat_1000_typed.push(s.elapsed().as_secs_f64() * 1_000_000.0);
    }
    let rest1000_typed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let rest1000_typed_rps = rest1000_iters as f64 / (rest1000_typed_ms / 1000.0);
    lat_1000_typed.sort_by(|a, b| a.total_cmp(b));
    black_box(c1000);

    // 4. REST 100 rows concurrent (1,000 requests, concurrency = 32, typed)
    let conc_total = 1_000usize;
    let sem = Arc::new(Semaphore::new(32));
    let t0 = Instant::now();
    let mut handles = Vec::with_capacity(conc_total);
    for _ in 0..conc_total {
        let c = client.clone();
        let permit = Arc::clone(&sem).acquire_owned().await.unwrap();
        handles.push(tokio::spawn(async move {
            let _p = permit;
            let rows = c
                .from_typed::<Item100>()
                .select()
                .eq("active", true)
                .limit(100)
                .execute()
                .await
                .into_result()
                .unwrap();
            rows.iter().map(|r| r.score).sum::<i64>()
        }));
    }
    let mut conc_sum = 0i64;
    for h in handles {
        conc_sum = conc_sum.wrapping_add(h.await.unwrap());
    }
    let conc_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let conc_rps = conc_total as f64 / (conc_ms / 1000.0);
    black_box(conc_sum);

    // 5. Realtime Phoenix frame encode + decode (50,000 iterations)
    #[derive(Serialize, Deserialize)]
    struct BenchPhoenixFrame {
        event: String,
        topic: String,
        payload: serde_json::Value,
        #[serde(rename = "ref")]
        msg_ref: Option<String>,
        join_ref: Option<String>,
    }
    let rt_iters = 50_000usize;
    let sample_frame = BenchPhoenixFrame {
        event: "broadcast".to_string(),
        topic: "realtime:chat-room-42".to_string(),
        payload: json!({
            "type": "broadcast",
            "event": "cursor_move",
            "payload": { "x": 412, "y": 891, "user_id": "u_99182", "ts": 1700000000000u64 }
        }),
        msg_ref: Some("42".to_string()),
        join_ref: Some("1".to_string()),
    };
    let t0 = Instant::now();
    for _ in 0..rt_iters {
        let encoded = serde_json::to_string(&sample_frame).unwrap();
        let decoded: BenchPhoenixFrame = serde_json::from_str(&encoded).unwrap();
        black_box(decoded);
    }
    let rt_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let rt_ops = rt_iters as f64 / (rt_ms / 1000.0);

    // 6. Auth PKCE pair generation (5,000 iterations)
    let pkce_iters = 5_000usize;
    let t0 = Instant::now();
    for _ in 0..pkce_iters {
        let pair = AuthClient::generate_pkce_pair();
        black_box(pair);
    }
    let pkce_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let pkce_ops = pkce_iters as f64 / (pkce_ms / 1000.0);

    let report = json!({
        "runtime": "rust",
        "query_builder_ops_sec": qb_ops.round() as u64,
        "rest_100_row_rps": rest100_rps.round() as u64,
        "rest_100_row_p50_us": percentile(&lat_100, 0.50).round() as u64,
        "rest_100_row_p99_us": percentile(&lat_100, 0.99).round() as u64,
        "rest_100_typed_rps": rest100_typed_rps.round() as u64,
        "rest_100_typed_p50_us": percentile(&lat_100_typed, 0.50).round() as u64,
        "rest_100_typed_p99_us": percentile(&lat_100_typed, 0.99).round() as u64,
        "rest_1000_typed_rps": rest1000_typed_rps.round() as u64,
        "rest_1000_typed_p50_us": percentile(&lat_1000_typed, 0.50).round() as u64,
        "rest_1000_typed_p99_us": percentile(&lat_1000_typed, 0.99).round() as u64,
        "rest_100_conc32_rps": conc_rps.round() as u64,
        "realtime_codec_ops_sec": rt_ops.round() as u64,
        "auth_pkce_ops_sec": pkce_ops.round() as u64,
    });
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
}
