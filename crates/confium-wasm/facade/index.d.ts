export * from "./web/confium_wasm.d.ts";
import type { InitInput, InitOutput } from "./web/confium_wasm.d.ts";

export type VerifyScheme =
  | "P-256"
  | "P-384"
  | "P-521"
  | "CMP20-ECDSA-P256"
  | "CMP20-ECDSA-P384"
  | "CMP20-ECDSA-P521"
  | "ML-DSA-44"
  | "ML-DSA-65"
  | "ML-DSA-87"
  | "Threshold-ML-DSA-44"
  | "Threshold-ML-DSA-65"
  | "Threshold-ML-DSA-87";

export interface SignatifOptions {
  transparency_included?: boolean;
  time_anchored?: boolean;
  time_attested_at?: string;
  accepted_labels?: string[];
  [key: string]: unknown;
}

export interface SignatifCoverage {
  paths_found?: number;
  [key: string]: unknown;
}

export interface SignatifVerdict {
  label: string;
  accept: boolean;
  coverage: SignatifCoverage;
  [key: string]: unknown;
}

/** Initialize the WASM module (browser: loads WASM binary; Node.js: resolves immediately). */
export default function init(input?: InitInput | Promise<InitInput>): Promise<InitOutput>;
export { init };

/** Package version matching the workspace version. */
export function version(): string;

/** Confium core version this WASM artifact was compiled against. */
export function coreVersion(): string;

/** Verify a standard ECDSA (P-256/384/521) or FIPS 204 ML-DSA (44/65/87) signature. */
export function verify(
  scheme: VerifyScheme | string,
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
): boolean;

/** Verify a SIGNATIF trusted artifact and return the parsed verdict object. */
export function verifySignatif(
  artifact: string | Record<string, unknown>,
  bundle: string | Record<string, unknown>,
  graph: string | Record<string, unknown>,
  registry: string | Record<string, unknown>,
  options?: string | SignatifOptions,
): SignatifVerdict;
