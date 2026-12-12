#!/usr/bin/env node
// Assemble the multi-variant @confium/confium-wasm npm package (issue #456):
//   - pkg/web/     (browser ESM, --target web, wasm-opt -O3)
//   - pkg/bundler/ (Vite/Webpack/Rollup, --target bundler, wasm-opt -O3)
//   - pkg/node/    (Node.js CJS/ESM sync load, --target nodejs, wasm-opt -O3)
//   - Thin TypeScript facade + conditional exports map (., ./transparency,
//     ./signatif, ./pki, ./composite, ./pqc).
import { execFileSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";

const here = dirname(fileURLToPath(import.meta.url));
const crateDir = resolve(here, "..");
const repoRoot = resolve(crateDir, "..", "..");
const outDir = resolve(process.argv[2] ?? join(crateDir, "pkg"));

const rootCargo = readFileSync(join(repoRoot, "Cargo.toml"), "utf8");
const wsVersion = rootCargo.match(/^version\s*=\s*"([^"]+)"/m)?.[1];
if (!wsVersion) {
  throw new Error("could not extract workspace version from Cargo.toml");
}

const fullFeatures = "verify-signatif,threshold-pqc,verify-ecdsa";

const stageDir = mkdtempSync(join(tmpdir(), "confium-wasm-pkg-"));
const defaultPkg = join(crateDir, "pkg");

const variants = [
  { name: "web", target: "web" },
  { name: "bundler", target: "bundler" },
  { name: "node", target: "nodejs" },
];

const sizes = {};
try {
  for (const v of variants) {
    const targetDir = join(stageDir, v.name);
    rmSync(defaultPkg, { recursive: true, force: true });
    execFileSync(
      "wasm-pack",
      [
        "build",
        crateDir,
        "--target",
        v.target,
        "--release",
        "--scope",
        "confium",
        "--",
        "--features",
        fullFeatures,
      ],
      { stdio: "inherit", cwd: crateDir },
    );
    cpSync(defaultPkg, targetDir, { recursive: true });
    rmSync(defaultPkg, { recursive: true, force: true });
    // Remove wasm-pack's nested package.json/.gitignore so the root package.json
    // governs exports and npm packing cleanly.
    for (const extra of ["package.json", ".gitignore", "README.md"]) {
      const p = join(targetDir, extra);
      if (existsSync(p)) rmSync(p);
    }
    const wasmPath = join(targetDir, "confium_wasm_bg.wasm");
    const rawBytes = statSync(wasmPath).size;
    const gzBytes = gzipSync(readFileSync(wasmPath), { level: 9 }).length;
    sizes[v.name] = { raw_bytes: rawBytes, gzip_bytes: gzBytes };
  }

  rmSync(outDir, { recursive: true, force: true });
  mkdirSync(outDir, { recursive: true });
  for (const v of variants) {
    cpSync(join(stageDir, v.name), join(outDir, v.name), { recursive: true });
  }
} finally {
  rmSync(stageDir, { recursive: true, force: true });
}

// Copy the thin facade files (.mjs, .cjs, .d.ts).
const facadeDir = join(crateDir, "facade");
for (const f of readdirSync(facadeDir)) {
  cpSync(join(facadeDir, f), join(outDir, f));
}

if (existsSync(join(crateDir, "README.md"))) {
  cpSync(join(crateDir, "README.md"), join(outDir, "README.md"));
}
if (existsSync(join(repoRoot, "LICENSE"))) {
  cpSync(join(repoRoot, "LICENSE"), join(outDir, "LICENSE"));
}

const subEntry = (name) => ({
  types: `./${name}.d.ts`,
  browser: `./${name}.web.mjs`,
  node: {
    import: `./${name}.node.mjs`,
    require: `./${name}.node.cjs`,
  },
  import: `./${name}.web.mjs`,
  require: `./${name}.node.cjs`,
  default: `./${name}.web.mjs`,
});

const pkgJson = {
  name: "@confium/confium-wasm",
  version: wsVersion,
  description:
    "Browser and Node.js verifier package for Confium — ECDSA, ML-DSA (FIPS 204), SIGNATIF, composite signatures, transparency proofs, and PKI.",
  license: "BSD-2-Clause",
  repository: {
    type: "git",
    url: "https://github.com/confium/confium.git",
    directory: "crates/confium-wasm",
  },
  homepage: "https://www.confium.org/",
  sideEffects: false,
  main: "./index.node.cjs",
  module: "./index.web.mjs",
  types: "./index.d.ts",
  exports: {
    ".": subEntry("index"),
    "./transparency": subEntry("transparency"),
    "./signatif": subEntry("signatif"),
    "./pki": subEntry("pki"),
    "./composite": subEntry("composite"),
    "./pqc": subEntry("pqc"),
    "./web": {
      types: "./web/confium_wasm.d.ts",
      import: "./web/confium_wasm.js",
    },
    "./bundler": {
      types: "./bundler/confium_wasm.d.ts",
      import: "./bundler/confium_wasm.js",
    },
    "./node": {
      types: "./node/confium_wasm.d.ts",
      require: "./node/confium_wasm.js",
    },
    "./package.json": "./package.json",
  },
  files: [
    "*.mjs",
    "*.cjs",
    "*.d.ts",
    "web/",
    "bundler/",
    "node/",
    "BUILT_FROM.json",
    "README.md",
    "LICENSE",
  ],
};

writeFileSync(join(outDir, "package.json"), JSON.stringify(pkgJson, null, 2) + "\n");

const sha =
  process.env.GITHUB_SHA ??
  execFileSync("git", ["-C", repoRoot, "rev-parse", "HEAD"], { encoding: "utf8" }).trim();
const ref = process.env.GITHUB_REF ?? "local";
const wasmPackVer = execFileSync("wasm-pack", ["--version"], { encoding: "utf8" })
  .trim()
  .split(/\s+/)[1];

const provenance = {
  source_commit: sha,
  source_ref: ref,
  workspace_version: wsVersion,
  wasm_pack_version: wasmPackVer,
  wasm_opt: "-O3",
  features: fullFeatures.split(","),
  variants: Object.keys(sizes),
  sizes,
  built_at: new Date().toISOString(),
};
writeFileSync(join(outDir, "BUILT_FROM.json"), JSON.stringify(provenance, null, 2) + "\n");
console.log("assembled @confium/confium-wasm@" + wsVersion, JSON.stringify(sizes));
