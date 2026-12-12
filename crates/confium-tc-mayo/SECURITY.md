# Security notes — `confium-tc-mayo`

**Status: research prototype. No production claims. Not audited.**

This crate implements Threshold MAYO (ePrint 2026/710) adapted to the
NIST on-ramp Round 3 MAYO specification (MDS whipping schedules plus the
hash-derived linear term `lambda`), producing byte-standard MAYO-1,
MAYO-2, MAYO-3, and MAYO-5 public keys and signatures.

## Trust model and caveats

1. **Trusted offline preprocessing dealer.** Key generation
   (`dealer_keygen`) and offline presignature preprocessing
   (`preprocess_presignatures`) run inside a trusted, zeroizing dealer
   that distributes Shamir shares over `GF(16)` of `(O, L)`, vinegar
   vectors `V`, precomputed `(V * L, V * P1 * V^T, O_blk * S, V + O_blk * r)`,
   blinding matrices `(R, S, r)`, and Beaver matrix triples, then
   zeroizes all plaintext intermediates. Replacing the offline dealer
   with distributed Beaver-triple generation (SPDZ/MASCOT over `F_16`)
   is future work.
2. **Semi-honest online security.** The online 4-round Beaver protocol
   has no MACs or zero-knowledge proofs of share consistency; a
   malicious party can cause verification failure (detected by the final
   standard MAYO verify check) or probe rank failure.
3. **Not constant-time.** Field arithmetic, Gaussian elimination, and
   share serialization prioritize clarity over side-channel hardening.
4. **No NIST CSOR OID.** MAYO is a NIST Round 3 on-ramp candidate; wire
   format follows the Round 3 reference submission (`mayo-sys`).
