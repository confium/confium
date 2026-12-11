// Replay the ML-DSA corpus through the wasm MlDsaVerifier (issue #452).
//
// The wasm verify contract THROWS on malformed inputs (unknown
// parameter set, wrong lengths); a throw counts as a rejection here —
// the corpus's verdict semantics are "accepted or not".

import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";
import { createRequire } from "node:module";

const require_ = createRequire(import.meta.url);
const pkgPath = new URL("../pkg-node-test/confium_wasm.js", import.meta.url).pathname;
if (!existsSync(pkgPath)) {
  console.warn("wasm package not built (pkg-node-test missing); skipping conformance replay");
  process.exit(0);
}
const confium = require_(pkgPath);

const corpusDir =
  process.env.CONFIUM_CONFORMANCE_DIR ??
  new URL("../../confium-conformance/fixtures/", import.meta.url).pathname;

const schemes = ["Threshold-ML-DSA-44", "Threshold-ML-DSA-65", "Threshold-ML-DSA-87"];
let checked = 0;

for (const scheme of schemes) {
  const file = `${scheme.toLowerCase().replaceAll("-", "_")}.json`;
  const path = `${corpusDir}/${file}`;
  if (!existsSync(path)) continue;
  const corpus = JSON.parse(readFileSync(path, "utf8"));
  assert.equal(corpus.schema, 1, `${file}: corpus schema`);
  const vk = new confium.MlDsaVerifier(scheme.replace("Threshold-", "ML-DSA-"));
  const pk = Buffer.from(corpus.public_key_hex, "hex");
  for (const c of corpus.cases) {
    const msg = Buffer.from(c.message_hex, "hex");
    const sig = Buffer.from(c.signature_hex, "hex");
    let got;
    try {
      got = vk.verify(pk, msg, sig);
    } catch {
      got = false;
    }
    assert.equal(got, c.verdict, `${corpus.scheme} / ${c.name}: got ${got}, want ${c.verdict}`);
    checked += 1;
  }
}

assert.ok(checked >= 12, `expected at least 12 ML-DSA cases, ran ${checked}`);
console.log(`wasm conformance: ${checked} cases replayed`);
