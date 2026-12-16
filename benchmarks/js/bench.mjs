import { createClient } from "@supabase/supabase-js";
import { createHash, randomBytes } from "node:crypto";
import { performance } from "node:perf_hooks";

const urlIdx = process.argv.indexOf("--url");
if (urlIdx === -1 || !process.argv[urlIdx + 1]) {
  console.error("Usage: node bench.mjs --url http://127.0.0.1:<port>");
  process.exit(1);
}
const url = process.argv[urlIdx + 1];

const supabase = createClient(url, "bench-anon-key", {
  auth: { persistSession: false, autoRefreshToken: false },
});

function percentile(sorted, p) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.round((sorted.length - 1) * p));
  return sorted[idx];
}

// 1. Pure CPU Query Builder (50,000 iterations)
const qbIters = 50_000;
let sink = null;
for (let i = 0; i < 1_000; i++) {
  sink = supabase
    .from("items")
    .select("id,name,email,score,active,role")
    .eq("active", true)
    .neq("role", "banned")
    .gt("score", 50)
    .in("role", ["admin", "editor", "viewer"])
    .or("score.gt.900,active.is.true")
    .order("score", { ascending: false })
    .range(0, 99);
}
let t0 = performance.now();
for (let i = 0; i < qbIters; i++) {
  sink = supabase
    .from("items")
    .select("id,name,email,score,active,role")
    .eq("active", true)
    .neq("role", "banned")
    .gt("score", 50)
    .in("role", ["admin", "editor", "viewer"])
    .or("score.gt.900,active.is.true")
    .order("score", { ascending: false })
    .range(0, 99);
}
const qbMs = performance.now() - t0;
const qbOps = qbIters / (qbMs / 1000);

// 2. REST 100 rows sequential (500 iterations)
const rest100Iters = 500;
for (let i = 0; i < 20; i++) {
  const { data, error } = await supabase
    .from("items_100")
    .select("*")
    .eq("active", true)
    .limit(100);
  if (error || data.length !== 100) throw new Error("warmup 100 failed");
}
const lat100 = [];
let checksum = 0;
t0 = performance.now();
for (let i = 0; i < rest100Iters; i++) {
  const s = performance.now();
  const { data, error } = await supabase
    .from("items_100")
    .select("*")
    .eq("active", true)
    .limit(100);
  if (error) throw error;
  for (let j = 0; j < data.length; j++) checksum += data[j].score;
  lat100.push((performance.now() - s) * 1000);
}
const rest100Ms = performance.now() - t0;
const rest100Rps = rest100Iters / (rest100Ms / 1000);
lat100.sort((a, b) => a - b);

// 3. REST 1000 rows sequential (200 iterations)
const rest1000Iters = 200;
for (let i = 0; i < 10; i++) {
  const { data, error } = await supabase.from("items_1000").select("*").limit(1000);
  if (error || data.length !== 1000) throw new Error("warmup 1000 failed");
}
const lat1000 = [];
t0 = performance.now();
for (let i = 0; i < rest1000Iters; i++) {
  const s = performance.now();
  const { data, error } = await supabase.from("items_1000").select("*").limit(1000);
  if (error) throw error;
  for (let j = 0; j < data.length; j++) checksum += data[j].score;
  lat1000.push((performance.now() - s) * 1000);
}
const rest1000Ms = performance.now() - t0;
const rest1000Rps = rest1000Iters / (rest1000Ms / 1000);
lat1000.sort((a, b) => a - b);

// 4. REST 100 rows concurrent (1,000 requests, concurrency = 32)
const concTotal = 1_000;
const concurrency = 32;
t0 = performance.now();
let nextIdx = 0;
async function worker() {
  let local = 0;
  while (true) {
    const idx = nextIdx++;
    if (idx >= concTotal) break;
    const { data, error } = await supabase
      .from("items_100")
      .select("*")
      .eq("active", true)
      .limit(100);
    if (error) throw error;
    for (let j = 0; j < data.length; j++) local += data[j].score;
  }
  return local;
}
const sums = await Promise.all(Array.from({ length: concurrency }, worker));
checksum += sums.reduce((a, b) => a + b, 0);
const concMs = performance.now() - t0;
const concRps = concTotal / (concMs / 1000);

// 5. Realtime Phoenix frame encode + decode (50,000 iterations)
const rtIters = 50_000;
const sampleFrame = {
  event: "broadcast",
  topic: "realtime:chat-room-42",
  payload: {
    type: "broadcast",
    event: "cursor_move",
    payload: { x: 412, y: 891, user_id: "u_99182", ts: 1700000000000 },
  },
  ref: "42",
  join_ref: "1",
};
t0 = performance.now();
for (let i = 0; i < rtIters; i++) {
  const encoded = JSON.stringify(sampleFrame);
  sink = JSON.parse(encoded);
}
const rtMs = performance.now() - t0;
const rtOps = rtIters / (rtMs / 1000);

// 6. Auth PKCE pair generation (5,000 iterations)
const pkceIters = 5_000;
t0 = performance.now();
for (let i = 0; i < pkceIters; i++) {
  const verifier = randomBytes(32).toString("base64url");
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  sink = challenge;
}
const pkceMs = performance.now() - t0;
const pkceOps = pkceIters / (pkceMs / 1000);

if (!sink && checksum < 0) console.error("unreachable");

console.log(
  JSON.stringify(
    {
      runtime: "node-supabase-js",
      node_version: process.version,
      query_builder_ops_sec: Math.round(qbOps),
      rest_100_rps: Math.round(rest100Rps),
      rest_100_p50_us: Math.round(percentile(lat100, 0.5)),
      rest_100_p99_us: Math.round(percentile(lat100, 0.99)),
      rest_1000_rps: Math.round(rest1000Rps),
      rest_1000_p50_us: Math.round(percentile(lat1000, 0.5)),
      rest_1000_p99_us: Math.round(percentile(lat1000, 0.99)),
      rest_100_conc32_rps: Math.round(concRps),
      realtime_codec_ops_sec: Math.round(rtOps),
      auth_pkce_ops_sec: Math.round(pkceOps),
    },
    null,
    2
  )
);
