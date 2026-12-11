/// Confium Node.js bindings (napi 3).

export interface Cmp20Keygen {
  /** Per-party share blobs, 71 bytes each; distribute to N parties. */
  shares: Buffer[];
  /** Joint P-256 public key (SEC1 compressed, 33 bytes). */
  publicKey: Buffer;
}

/** CMP20 threshold-ECDSA over P-256. */
export declare class Cmp20 {
  /** Non-interactive CMP20 DKG for `partyCount` parties at `threshold`. */
  static keygen(threshold: number, partyCount: number): Cmp20Keygen;
  /** Threshold-sign `message` with `shares` (raw (r,s) signature). */
  static sign(shares: Buffer[], threshold: number, message: Buffer): Buffer;
  /** Batch: one ceremony, one signature per message. */
  static signBatch(shares: Buffer[], threshold: number, messages: Buffer[]): Buffer[];
}

/** GG18 threshold-ECDSA over P-256 (legacy; prefer Cmp20). */
export declare class Gg18 {
  static keygen(threshold: number, partyCount: number): Cmp20Keygen;
  static sign(shares: Buffer[], threshold: number, message: Buffer): Buffer;
}

export interface FrostKeypair {
  publicKey: Buffer;
  secretKey: Buffer;
}

/** FROST threshold-Schnorr over P-256. */
export declare class FrostP256 {
  static generateKeypair(): FrostKeypair;
}

export interface MlDsaKeypair {
  publicKey: Buffer;
  secretKey: Buffer;
}

export interface MlDsaDealerOutput {
  shares: Buffer[];
  publicKey: Buffer;
  commitments: Buffer[];
  commitmentDigest: Buffer;
}

/** Threshold ML-DSA (FIPS 204) dealer ceremonies and verification. */
export declare class MlDsa {
  /** Fresh ML-DSA keypair (`params`: "ML-DSA-44"/"ML-DSA-65"/"ML-DSA-87"). */
  static generateKey(params: string): MlDsaKeypair;
  /** Dealer-split an expanded signing key. */
  static dealerKeygen(
    expandedKey: Buffer,
    threshold: number,
    partyCount: number,
    params: string,
  ): MlDsaDealerOutput;
  /** Threshold-sign `message` with `shares`; output is standard FIPS 204. */
  static thresholdSign(
    shares: Buffer[],
    threshold: number,
    message: Buffer,
    params: string,
  ): Buffer;
  /** Verify a standard ML-DSA signature (empty context). */
  static verify(publicKey: Buffer, message: Buffer, signature: Buffer, params: string): boolean;
}

export interface MlKemKeypair {
  encapsulationKey: Buffer;
  decapsulationSeed: Buffer;
}

export interface MlKemEncapsulation {
  ciphertext: Buffer;
  sharedSecret: Buffer;
}

/** Threshold ML-KEM (FIPS 203) keygen, encapsulation, T-of-N decapsulation. */
export declare class MlKem {
  static keygen(params: string): MlKemKeypair;
  static encapsulate(encapsulationKey: Buffer, params: string): MlKemEncapsulation;
  static decapsulate(shares: Buffer[], threshold: number, ciphertext: Buffer, params: string): Buffer;
  static dealerKeygen(
    decapsulationSeed: Buffer,
    threshold: number,
    partyCount: number,
    params: string,
  ): MlDsaDealerOutput;
}

/** Engine and core versions. */
export declare function version(): string;
export declare function coreVersion(): string;
JS
node --check "$W/crates/confium-node/index.js" && echo "JS OK"; python3 -c "
import json
p = '/Users/mulgogi/src/confium/confium/.claude/worktrees/wave/crates/confium-node/package.json'
d = json.load(open(p))
d['version'] = '0.10.6'
d['files'] = ['index.js', 'index.d.ts', 'README.md', 'binaries/', 'confium-node.node']
d['main'] = 'index.js'
json.dump(d, open(p, 'w'), indent=2)
print('package.json:', d['version'])
"
