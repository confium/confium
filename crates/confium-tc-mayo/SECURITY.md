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
3. **Partially constant-time.** The `GF(16)` scalar arithmetic is
   branch-free: `mul`/`mul_limb` are carry-less multiplies built from
   `wrapping_sub` bit masks passed through `core::hint::black_box`, so
   LLVM cannot loop-unswitch the invariant scalar bits into branches;
   `inv` is a fixed squaring chain (`a^14`, zero maps to zero), and the
   matrix sweeps (`mvec_mul_add`, `mat_mul`) process every entry
   unconditionally with no zero-skip branch. `is_full_rank` and
   `solve_linear_system` run a masked Gauss-Jordan elimination: the
   pivot row is chosen by constant-time select over all rows, and
   normalization, elimination and the final scatter into `x` use
   `subtle` selects with no secret-dependent branch or secret-indexed
   memory access. Share serialization (`encode_nibbles`, `pack_mvecs`,
   Shamir sharing) is index/length driven — loop-index parity, public
   lengths and roster indices — and branches only on public
   configuration; the protocol control flow branches on public
   roster/parameter structure and on the documented rank-restart abort
   (`RestartRequired`), which is a semi-honest protocol signal rather
   than a secret-value branch.
4. **No NIST CSOR OID.** MAYO is a NIST Round 3 on-ramp candidate; wire
   format follows the Round 3 reference submission (`mayo-sys`).
