// Replay the ML-DSA corpus through the napi MlDsa verifier (issue #452).
// Malformed inputs throw per the binding's contract; a throw counts as
// a rejection — the corpus's verdict semantics are "accepted or not".
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";
import { createRequire } from "node:module";

const require_ = createRequire(import.meta.url);
const candidates = [
  new URL(`../binaries/${process.platform}-${process.arch}.node`, import.meta.url).pathname,
  new URL("../confium-node.node", import.meta.url).pathname,
  new URL("../index.node", import.meta.url).pathname,
];
const bindingPath = candidates.find(existsSync);
if (!bindingPath) {
  console.warn("confium-node native binary not built; skipping conformance replay");
  process.exit(0);
}
const confium = require_(bindingPath);
if (!confium.MlDsa) {
  console.warn("confium-node built without threshold-pqc; skipping conformance replay");
  process.exit(0);
}

const corpusDir =
  process.env.CONFIUM_CONFORMANCE_DIR ??
  new URL("../../confium-conformance/fixtures/", import.meta.url).pathname;

test("node conformance corpus replays", () => {
  const schemes = ["Threshold-ML-DSA-44", "Threshold-ML-DSA-65", "Threshold-ML-DSA-87"];
  let checked = 0;
  for (const scheme of schemes) {
    const file = `${corpusDir}/${scheme.toLowerCase().replaceAll("-", "_")}.json`;
    assert.ok(existsSync(file), `missing fixture ${file}`);
    const corpus = JSON.parse(readFileSync(file, "utf8"));
    assert.equal(corpus.schema, 1, `${file}: corpus schema`);
    const params = scheme.replace("Threshold-", "");
    const pk = Buffer.from(corpus.public_key_hex, "hex");
    for (const c of corpus.cases) {
      const msg = Buffer.from(c.message_hex, "hex");
      const sig = Buffer.from(c.signature_hex, "hex");
      let got;
      try {
        got = confium.MlDsa.verify(pk, msg, sig, params);
      } catch {
        got = false;
      }
      assert.equal(got, c.verdict, `${corpus.scheme} / ${c.name}: got ${got}, want ${c.verdict}`);
      checked += 1;
    }
  }
  assert.ok(checked >= 12, `expected at least 12 ML-DSA cases, ran ${checked}`);
});
