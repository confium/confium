#!/usr/bin/env node
// Enforce per-subsystem WASM byte-size budgets (issue #456).
// Each subsystem is built standalone (`--no-default-features --features <feat>`)
// with `wasm-opt -O3` via wasm-pack to guarantee verifier tree-shaking stays effective.
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";

const here = dirname(fileURLToPath(import.meta.url));
const crateDir = resolve(here, "..");

// Budgets in KiB (raw .wasm and gzipped .wasm). Generous enough for normal
// rustc/dependency patch movement, tight enough to catch accidental feature
// leakage (e.g. pulling signing crates or unrelated crypto into a verifier).
const BUDGETS = [
  { name: "minimal (ecdsa-p256 only)", features: [], rawKiB: 140, gzKiB: 60 },
  { name: "verify-transparency", features: ["verify-transparency"], rawKiB: 420, gzKiB: 160 },
  { name: "verify-attributes", features: ["verify-attributes"], rawKiB: 230, gzKiB: 100 },
  { name: "verify-composite", features: ["verify-composite"], rawKiB: 280, gzKiB: 125 },
  { name: "verify-pki", features: ["verify-pki"], rawKiB: 580, gzKiB: 210 },
  { name: "threshold-pqc (ML-DSA)", features: ["threshold-pqc"], rawKiB: 200, gzKiB: 80 },
  // brainpoolP512r1 rides the generic primefield Montgomery backend (no
  // fiat-synthesized backend exists for it), which is larger than the
  // NIST curves' backends — hence the wider ceiling.
  { name: "verify-ecdsa (P-256/384/521/brainpoolP512r1)", features: ["verify-ecdsa"], rawKiB: 340, gzKiB: 140 },
  { name: "verify-signatif", features: ["verify-signatif"], rawKiB: 700, gzKiB: 260 },
];

const workDir = mkdtempSync(join(tmpdir(), "confium-wasm-budgets-"));
let failed = false;

try {
  console.log("| Subsystem | Raw (KiB) | Budget | Gzip (KiB) | Budget | Status |");
  console.log("|---|---:|---:|---:|---:|---|");

  for (const b of BUDGETS) {
    const args = [
      "build",
      crateDir,
      "--target",
      "web",
      "--release",
      "--scope",
      "confium",
      "--",
      "--no-default-features",
    ];
    if (b.features.length > 0) {
      args.push("--features", b.features.join(","));
    }
    execFileSync("wasm-pack", args, { stdio: "pipe", cwd: crateDir });

    // wasm-pack writes to <crate>/pkg by default; read from there.
    const defaultPkg = join(crateDir, "pkg");
    const wasm = readFileSync(join(defaultPkg, "confium_wasm_bg.wasm"));
    const rawKiB = statSync(join(defaultPkg, "confium_wasm_bg.wasm")).size / 1024;
    const gzKiB = gzipSync(wasm, { level: 9 }).length / 1024;
    rmSync(defaultPkg, { recursive: true, force: true });
    const ok = rawKiB <= b.rawKiB && gzKiB <= b.gzKiB;
    if (!ok) failed = true;
    console.log(
      `| ${b.name} | ${rawKiB.toFixed(1)} | <= ${b.rawKiB} | ${gzKiB.toFixed(1)} | <= ${b.gzKiB} | ${ok ? "PASS" : "FAIL"} |`,
    );
  }
} finally {
  rmSync(workDir, { recursive: true, force: true });
}

if (failed) {
  console.error("One or more WASM subsystem size budgets were exceeded.");
  process.exit(1);
}
