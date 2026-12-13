import initWasm, * as raw from "./web/confium_wasm.js";

let initialized = null;

export default function init(input) {
  if (!initialized) {
    initialized = initWasm(input);
  }
  return initialized;
}

export { init };

export function version() {
  return raw.version();
}

export function coreVersion() {
  return raw.core_version();
}

export function verify(scheme, publicKey, message, signature) {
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

export function verifySignatif(artifact, bundle, graph, registry, options = {}) {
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

export const {
  CompositeSignature,
  CompositeVerificationResult,
  MerkleTree,
  InclusionProof,
  compute_artifact_hash,
  compute_leaf_hash,
  tree_head_from_json,
  verify_inclusion_with_head,
  Predicate,
  Certificate,
  SignedData,
  canonicalize_xml,
  canonicalize_exclusive_xml,
  MlDsaVerifier,
  EcdsaVerifier,
  verifyTrustedArtifact,
} = raw;
