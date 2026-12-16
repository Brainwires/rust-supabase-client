#!/usr/bin/env node
// Assemble the dual-target (`web` ESM + `node` CJS) `@brainwires/supabase-client-wasm`
// npm package under `pkg/npm/` from the workspace version in `Cargo.toml`.

import { execFileSync } from "node:child_process";
import { copyFileSync, cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const CRATE_DIR = join(ROOT, "crates", "supabase-client-wasm");
const OUT_DIR = join(ROOT, "pkg", "npm");
const WEB_DIR = join(OUT_DIR, "web");
const NODE_DIR = join(OUT_DIR, "node");

const cargoToml = readFileSync(join(ROOT, "Cargo.toml"), "utf8");
const versionMatch = cargoToml.match(/^version\s*=\s*"([^"]+)"/m);
if (!versionMatch) {
  throw new Error("Could not read workspace.package.version from Cargo.toml");
}
const version = versionMatch[1];

const modeFlag = process.env.WASM_PROFILE === "dev" ? "--dev" : "--release";
const skipBuild = process.argv.includes("--skip-build");

function runWasmPack(target, outDir) {
  console.log(`Building supabase-client-wasm (${target}, ${modeFlag}) -> ${outDir}`);
  execFileSync(
    "wasm-pack",
    [
      "build",
      CRATE_DIR,
      "--target",
      target,
      modeFlag,
      "--out-dir",
      outDir,
      "--out-name",
      "supabase_client_wasm",
    ],
    { stdio: "inherit", cwd: ROOT },
  );
  // Strip wasm-pack's per-target package.json / .gitignore so the root package.json governs exports.
  for (const extra of ["package.json", ".gitignore", "README.md", "LICENSE-APACHE", "LICENSE-MIT"]) {
    rmSync(join(outDir, extra), { force: true });
  }
}

rmSync(OUT_DIR, { recursive: true, force: true });
mkdirSync(WEB_DIR, { recursive: true });
mkdirSync(NODE_DIR, { recursive: true });

if (skipBuild) {
  cpSync(join(ROOT, "pkg", "web"), WEB_DIR, { recursive: true });
  cpSync(join(ROOT, "pkg", "node"), NODE_DIR, { recursive: true });
  for (const dir of [WEB_DIR, NODE_DIR]) {
    for (const extra of ["package.json", ".gitignore", "README.md", "LICENSE-APACHE", "LICENSE-MIT"]) {
      rmSync(join(dir, extra), { force: true });
    }
  }
} else {
  runWasmPack("web", WEB_DIR);
  runWasmPack("nodejs", NODE_DIR);
}

// Mark node/ explicitly CommonJS so Node treats node/supabase_client_wasm.js as CJS
// even though the root package is `"type": "module"`.
writeFileSync(join(NODE_DIR, "package.json"), JSON.stringify({ type: "commonjs" }, null, 2) + "\n");

copyFileSync(join(CRATE_DIR, "README.md"), join(OUT_DIR, "README.md"));
copyFileSync(join(ROOT, "LICENSE-MIT"), join(OUT_DIR, "LICENSE-MIT"));
copyFileSync(join(ROOT, "LICENSE-APACHE"), join(OUT_DIR, "LICENSE-APACHE"));

const pkgJson = {
  name: "@brainwires/supabase-client-wasm",
  version,
  description: "WASM/TypeScript bindings for Brainwires rust-supabase-client (Auth, PostgREST, Storage, Realtime, Functions, GraphQL, SSR)",
  type: "module",
  main: "./node/supabase_client_wasm.js",
  module: "./web/supabase_client_wasm.js",
  types: "./web/supabase_client_wasm.d.ts",
  sideEffects: false,
  exports: {
    ".": {
      browser: {
        types: "./web/supabase_client_wasm.d.ts",
        import: "./web/supabase_client_wasm.js",
      },
      deno: {
        types: "./web/supabase_client_wasm.d.ts",
        import: "./web/supabase_client_wasm.js",
      },
      import: {
        types: "./web/supabase_client_wasm.d.ts",
        default: "./web/supabase_client_wasm.js",
      },
      require: {
        types: "./node/supabase_client_wasm.d.ts",
        default: "./node/supabase_client_wasm.js",
      },
    },
    "./web": {
      types: "./web/supabase_client_wasm.d.ts",
      import: "./web/supabase_client_wasm.js",
    },
    "./node": {
      types: "./node/supabase_client_wasm.d.ts",
      require: "./node/supabase_client_wasm.js",
      default: "./node/supabase_client_wasm.js",
    },
    "./wasm": "./web/supabase_client_wasm_bg.wasm",
    "./package.json": "./package.json",
  },
  files: [
    "web/",
    "node/",
    "README.md",
    "LICENSE-MIT",
    "LICENSE-APACHE",
  ],
  keywords: [
    "supabase",
    "supabase-ssr",
    "wasm",
    "webassembly",
    "rust",
    "typescript",
    "denext",
    "deno",
  ],
  license: "MIT OR Apache-2.0",
  repository: {
    type: "git",
    url: "https://github.com/Brainwires/rust-supabase-client.git",
    directory: "crates/supabase-client-wasm",
  },
  homepage: "https://github.com/Brainwires/rust-supabase-client#readme",
  publishConfig: {
    access: "public",
  },
};

writeFileSync(join(OUT_DIR, "package.json"), JSON.stringify(pkgJson, null, 2) + "\n");
console.log(`Assembled @brainwires/supabase-client-wasm@${version} in ${OUT_DIR}`);
