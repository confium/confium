# Fully distributed SLH-DSA: feasibility and construction

Status: research feasibility report for issue #629 (acceptance criterion:
written report when a fully network-distributed prototype is not yet
feasible).

## What exists today

`confium_tc_slh_dsa::mpc_prf` is a computation-grade threshold-PRF
prototype for the six `SLH-DSA-SHAKE-*` parameter sets:

- Zero-round `GF(2^8)` Lagrange conversion turns Shamir shares of
  `(SK.seed ‖ SK.prf)` into XOR-additive Boolean shares.
- `PRF_msg`, `PRF`, FORS leaf generation, and WOTS+ chain evaluation run
  inside Boolean MPC over Keccak-f[1600] / SHAKE256. Neither seed is
  reconstructed; sibling secret leaves and sibling WOTS+ chain values
  never open.
- Output signatures are bit-identical to unmodified `slh-dsa` for the
  same parameters, verified in tests.

The prototype is deliberately **in-process and semi-honest**: all party
shares and the streaming Beaver triple source are held by one driver.
It is not yet a distributed network protocol.

## Gap to fully distributed signing

1. **Distributed preprocessing.** Replace the trusted OS-seeded SHAKE256
   Beaver source (`StreamingBeaverSource`) with distributed triple
   generation (OT-based MASCOT/SPDZ-style preprocessing) over
   Noise_XX-encrypted channels. This removes the single trusted
   preprocessor.
2. **Active security.** Upgrade XOR-additive shares to SPDZ-authenticated
   shares with `GF(2^64)` MACs and a Fiat-Shamir batch check, mirroring
   `confium_tc_ml_kem::mpc_spdz` (already shipped for ML-KEM). That gives
   `2^-64` soundness against active corruption and catches tampering
   mid-Keccak.
3. **Distributed online engine.** Each Keccak-f[1600] permutation is
   currently 600 lane Beaver triples across 24 rounds; the network
   session must run one round counter per permutation, exchange opened
   AND-gate values, and synchronize. Reuse the `confium-tc-core` session
   registry and `confium-net-noise` transport for party-to-party channels
   and the coordinator/signerd deployment for session orchestration.
4. **SHA2 parameter sets.** Only SHAKE (Keccak) sets have Boolean-MPC
   circuits. SHA2 sets need Boolean-MPC SHA-256/SHA-512 circuits and the
   FIPS 205 SHA2 HMAC-bound instantiations; this is a separate circuit
   effort, not a parameter change.
5. **Distributed keygen (`PK.root`).** Current joint-entropy DKG
   (`dkg_dealerless`) commits/shares the seed but evaluates `PK.root`
   control-grade. Full distribution requires evaluating the top XMSS
   trees over the same MPC F/H circuits during DKG.
6. **Constant-time posture.** The prototype states are not constant-time;
   a networked hardening pass is required before production claims.

## Measured anchor and first-layer cost estimate

The published cost table (`docs/threshold/reference/cost-table.mdx`)
records **0.3 ms** (debug, in-process) for one `SLH-DSA-SHAKE-128f`
MPC-PRF message hash, 24 online rounds.

For `SLH-DSA-SHAKE-128f` (`n=16, d=22, h'=3, wots_len=35`), a top XMSS
tree has `2^3 = 8` leaves. One leaf's WOTS+ public key is 35 chains × 15
`F` steps = 525 `F` hashes, so one top tree is ≈ 4,200 MPC F-hashes.
At the measured per-PRF order of 0.3 ms in-process (debug), a first
distributed tree is therefore order **seconds** of MPC hashing before
network round-trip cost; the full 22-layer 128f signature is ≈
`22 × 8 × 525 ≈ 92,400` F-hashes — order minutes in the current
single-threaded prototype. Network rounds (24 per Keccak permutation)
and batching/parallelism will dominate deployed latency; a first
distributed layer should therefore target one top XMSS tree with
batched AND-gate openings per Keccak round.

## Construction required for the first distributed layer

- **Security model:** 3-party honest-majority (or 2-party with
  semi-honest preprocessing + active online MACs) over the existing
  SPDZ `GF(2^64)` share representation.
- **Offline:** distributed OT-based Beaver AND triples for the top XMSS
  tree's Keccak calls (`~8 × 525` F-hashes plus tree hashing), consumed
  streaming.
- **Online:** one AND-sharing round per Keccak round; each AND gate opens one
  bit; batch MAC check per permutation; abort with identifiable
  corruptor when a MAC check fails.
- **Output:** the same public leaf/chain digests and final standard
  SLH-DSA signature as `mpc_prf`, so unmodified FIPS 205 verifiers
  accept it.

## Deliberate boundaries

- This reports the gap; the existing `mpc_prf` prototype remains the
  tested, in-process computation-grade layer for SHAKE sets.
- Do not describe `mpc_prf` or this report as a production distributed
  signing implementation. The authoritative boundary remains
  [SECURITY.md](../SECURITY.md).
