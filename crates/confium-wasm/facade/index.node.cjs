"use strict";

const raw = require("./node/confium_wasm.js");

async function init() {
  return raw;
}

function version() {
  return raw.version();
}

function coreVersion() {
  return raw.core_version();
}

function verify(scheme, publicKey, message, signature) {
  const s = String(scheme).trim().toUpperCase();
  if (s === "ML-DSA-44" || s === "ML-DSA-65" || s === "ML-DSA-87" || s.startsWith("THRESHOLD-ML-DSA-")) {
    const param = s.replace("THRESHOLD-", "");
    const vk = new raw.MlDsaVerifier(param);
    try {
      return vk.verify(publicKey, message, signature);
    } catch {
      return false;
    } finally {
      vk.free();
    }
  }
  if (
    s === "P-256" || s === "P256" || s === "CMP20-ECDSA-P256" ||
    s === "P-384" || s === "P384" || s === "CMP20-ECDSA-P384" ||
    s === "P-521" || s === "P521" || s === "CMP20-ECDSA-P521" ||
    s === "BP512" || s === "BRAINPOOLP512R1" || s === "CMP20-ECDSA-BP512"
  ) {
    const vk = new raw.EcdsaVerifier(s);
    try {
      return vk.verify(publicKey, message, signature);
    } catch {
      return false;
    } finally {
      vk.free();
    }
  }
  throw new Error(`unsupported verification scheme: ${scheme}`);
}

function verifySignatif(artifact, bundle, graph, registry, options = {}) {
  const toJson = (v) => (typeof v === "string" ? v : JSON.stringify(v));
  const out = raw.verifyTrustedArtifact(
    toJson(artifact),
    toJson(bundle),
    toJson(graph),
    toJson(registry),
    options ? toJson(options) : "",
  );
  return JSON.parse(out);
}

module.exports = {
  ...raw,
  default: init,
  init,
  version,
  coreVersion,
  verify,
  verifySignatif,
};
