// End-to-end tests for the multi-variant @confium/confium-wasm facade
// (issue #456): ESM + CJS entrypoints, per-subsystem re-exports, and all
// 24 shared conformance corpus vectors (ECDSA P-256/384/521 + ML-DSA-44/65/87).
import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";

const require_ = createRequire(import.meta.url);
const pkgDir = new URL("../pkg/", import.meta.url).pathname;

if (!existsSync(join(pkgDir, "index.node.mjs"))) {
  console.warn("multi-variant pkg/ not built; skipping facade tests");
  process.exit(0);
}

const corpusDir =
  process.env.CONFIUM_CONFORMANCE_DIR ??
  new URL("../../confium-conformance/fixtures/", import.meta.url).pathname;

test("ESM and CJS root + per-subsystem entrypoints load cleanly", async () => {
  const esm = await import(join(pkgDir, "index.node.mjs"));
  await esm.default();
  assert.match(esm.version(), /^\d+\.\d+\.\d+/);
  assert.equal(esm.coreVersion(), esm.version());

  const cjs = require_(join(pkgDir, "index.node.cjs"));
  assert.equal(cjs.version(), esm.version());
  assert.equal(typeof cjs.verify, "function");
  assert.equal(typeof cjs.verifySignatif, "function");

  const transparency = await import(join(pkgDir, "transparency.node.mjs"));
  assert.equal(typeof transparency.MerkleTree, "function");
  assert.equal(typeof transparency.compute_artifact_hash, "function");
  const digest = transparency.compute_artifact_hash(new Uint8Array([1, 2, 3]));
  assert.equal(digest.length, 32);

  const signatif = await import(join(pkgDir, "signatif.node.mjs"));
  assert.equal(typeof signatif.verifySignatif, "function");

  const pki = await import(join(pkgDir, "pki.node.mjs"));
  assert.equal(typeof pki.canonicalize_xml, "function");
  assert.equal(pki.canonicalize_xml("<a>1\r\n2</a>"), "<a>1\n2</a>");

  const composite = await import(join(pkgDir, "composite.node.mjs"));
  assert.equal(typeof composite.CompositeSignature, "function");

  const pqc = await import(join(pkgDir, "pqc.node.mjs"));
  assert.equal(typeof pqc.MlDsaVerifier, "function");
  assert.equal(typeof pqc.EcdsaVerifier, "function");
});

test("typed verify() facade replays all 28 conformance corpus vectors", async () => {
  const esm = await import(join(pkgDir, "index.node.mjs"));
  const cjs = require_(join(pkgDir, "index.node.cjs"));
  const schemes = [
    "CMP20-ECDSA-P256",
    "CMP20-ECDSA-P384",
    "CMP20-ECDSA-P521",
    "CMP20-ECDSA-BP512",
    "Threshold-ML-DSA-44",
    "Threshold-ML-DSA-65",
    "Threshold-ML-DSA-87",
  ];

  let checked = 0;
  for (const scheme of schemes) {
    const file = join(corpusDir, `${scheme.toLowerCase().replaceAll("-", "_")}.json`);
    assert.ok(existsSync(file), `missing fixture ${file}`);
    const corpus = JSON.parse(readFileSync(file, "utf8"));
    assert.equal(corpus.schema, 1);
    const pk = Buffer.from(corpus.public_key_hex, "hex");
    for (const tc of corpus.cases) {
      const msg = Buffer.from(tc.message_hex, "hex");
      const sig = Buffer.from(tc.signature_hex, "hex");
      assert.equal(
        esm.verify(scheme, pk, msg, sig),
        tc.verdict,
        `ESM ${scheme} / ${tc.name}`,
      );
      assert.equal(
        cjs.verify(scheme, pk, msg, sig),
        tc.verdict,
        `CJS ${scheme} / ${tc.name}`,
      );
      checked += 1;
    }
  }
  assert.ok(checked >= 28, `expected at least 28 corpus cases, ran ${checked}`);
  assert.throws(() => esm.verify("UNKNOWN-ALG", new Uint8Array(), new Uint8Array(), new Uint8Array()));
});

test("package metadata exports all variants and BUILT_FROM.json provenance", () => {
  const pkg = JSON.parse(readFileSync(join(pkgDir, "package.json"), "utf8"));
  for (const sub of [".", "./transparency", "./signatif", "./pki", "./composite", "./pqc", "./web", "./bundler", "./node"]) {
    assert.ok(pkg.exports[sub], `missing export ${sub}`);
  }
  const prov = JSON.parse(readFileSync(join(pkgDir, "BUILT_FROM.json"), "utf8"));
  assert.deepEqual(prov.variants, ["web", "bundler", "node"]);
  assert.equal(prov.wasm_opt, "-O3");
  assert.ok(prov.sizes.web.raw_bytes > 0);
  assert.ok(prov.sizes.node.raw_bytes > 0);
});
