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

## Delivered first layer: SPDZ-authenticated top XMSS tree (#664)

`confium_tc_slh_dsa::mpc_spdz_prf` implements the first distributed
layer described below for the SHAKE parameter sets:

- **Authenticated SHAKE256.** Single-absorb-block `SHAKE256(public_prefix
  ‖ secret_middle)` on SPDZ/TinyOT `GF(2^64)` authenticated lanes
  (`confium_tc::boolean_mpc::spdz`) with the shared authenticated
  `Keccak-f[1600]` permutation
  (`confium_tc::boolean_mpc::spdz_keccak`). Every permutation ends with a
  Fiat-Shamir batch MAC check and aborts with `Error::MacCheckFailed`.
- **Authenticated chain.** `spdz_prf_sk` (`PRF(PK.seed, [SK.seed], ADRS)`)
  yields authenticated shares of the WOTS+ secret; `spdz_f_chain`
  iterates `F` on those shares without opening intermediates; `spdz_open`
  opens only the public endpoint after the MAC check.
- **One XMSS tree.** `spdz_xmss_layer` evaluates one layer
  (`2^{h'}` WOTS+ leaves) byte-identically to the semi-honest
  `mpc_xmss_layer`: a `SLH-DSA-SHAKE-128f` tree is ≈ 4,220 Keccak
  permutations = ≈ 2.53M authenticated lane triples (600 per
  permutation), with the tree hashing above the opened WOTS+ public keys
  computed on public data.
- **Top-layer signing.** `mpc_prf::mpc_sign_shake_top_layer_spdz` runs
  the full FIPS 205 signature with the top hypertree layer under SPDZ
  (lower layers semi-honest) and verifies with the unmodified `slh-dsa`
  verifier.
- **Full SPDZ signing.** `spdz_sign_shake` / `spdz_sign_shake_internal`
  evaluate the complete FIPS 205 signing computation — `PRF_msg`
  (multi-block authenticated SHAKE256, `spdz_prf_msg`), every FORS tree
  (`spdz_fors_tree`) and every XMSS hypertree layer
  (`spdz_xmss_layer_with_ctx`) — on the SPDZ lanes with a batch MAC check
  per permutation. Output is byte-identical to deterministic FIPS 205
  signing; a `SLH-DSA-SHAKE-128f` signature is ~92k permutations
  (≈55M triples).
- **Networked permutation session.** `confium_tc::schemes::spdz_keccak`
  registers the `SPDZ-KECCAK-MPC` session scheme: one SPDZ-authenticated
  `Keccak-f[1600]` permutation across `n >= 2` parties over the framework
  round engine in 26 framework rounds (24 Keccak-round broadcasts of the
  25 masked `chi` operands per party, the batch MAC-check contribution
  round with the `SpdzContext::verify_mac_batch` Fiat-Shamir derivation,
  and the verification round). Active corruption aborts; a corrupted MAC
  share is identified for `n >= 3` (`mac_check_failed_parties`). The
  trusted-dealer input seam is `spdz::trusted_preprocessing` /
  `spdz::share_lanes_trusted` / `spdz::share_owned_lane_trusted`; the
  honest path is exercised end to end over `confium-net-noise`
  (`confium-it/tests/spdz_keccak_noise_e2e.rs`) against plain
  `keccak::f1600`. `SessionParams.message` may carry one byte `k`
  (`0..=25`) to open the first `k` output lanes through the MAC-checked
  opening path (27 framework rounds, `OPEN_SESSION_ROUNDS`): the noise e2e
  also runs a single-block `SHAKE256(prefix ‖ secret ‖ suffix)` absorb
  (XOR-shared secret, public prefix/padding) with `k = 2` and matches the
  `shake` crate's 16-byte digest.

- **Networked top-XMSS-tree driver.** `confium_tc_slh_dsa::xmss_session`
  runs the top XMSS layer permutation-by-permutation as `n`-party
  `SPDZ-KECCAK-MPC` sessions over the framework round engine
  (`Session::round_step`): each `PRF` and each `F` chain step is one
  26-round session (27 with MAC-checked output-lane opening for the
  public WOTS+ signature elements and chain endpoints), all sessions of
  the tree share one global MAC key `alpha`, and a session's output state
  share feeds directly into the next session under freshly preprocessed
  triples (`spdz::trusted_triples` under the caller-held `alpha`). A
  failed check aborts with `Error::MacCheckFailed { parties }`,
  identifying the corrupt party for `n >= 3`. `SessionSponge` exposes the
  chained sponge (`prf_sk`, `f_chain`),
  `xmss_session::mpc_xmss_layer_session_spdz` evaluates one layer, and
  `xmss_session::mpc_sign_shake_top_layer_session_spdz` produces the full
  FIPS 205 signature with the top layer over sessions (verified by the
  unmodified `slh-dsa` verifier and bit-identical to deterministic
  signing). Because each permutation is its own session, the 26-round
  session budget never accumulates across the tree's ≈ 4.2k sequential
  permutations.

Still open: OT-based distributed preprocessing (replacing the OS-RNG
trusted preprocessor — the shared `confium_tc_core::boolean_mpc::ot`
stack now provides Chou–Orlandi base OT, IKNP extension (with the ALSZ15
malicious-receiver consistency check, minimum κ extended OTs), COT/ROT,
two-party semi-honest triple/daBit generation and OT-generated
authenticated 64-lane triples and authenticated daBits for `SpdzContext` /
`ZqContext` (`from_preprocessed_two_party`), with IKNP exercised over
`confium-net-noise`; n > 2 authenticated preprocessing remains, and it is
not yet wired into the SLH-DSA SPDZ signing), a single-session tree (the
framework's `Session` round counter is a `u8`, i.e. at most 255 rounds
per session; the networked driver instead chains per-permutation
sessions), running the chained tree sessions over real network transports
per session (the scheme itself is exercised over `confium-net-noise`),
SHA2 parameter sets, and distributed keygen.
`mpc_spdz_prf::spdz_pk_root` now derives `PK.root` from the seed shares
under the SPDZ top-XMSS-tree layer (MPC keygen derivation); cheater
identification on abort is available for `n >= 3` (degree-1 Shamir/RS MAC
sharing; `MacCheckFailed { parties }`).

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
  SPDZ `GF(2^64)` share representation. — implemented in-process by
  `mpc_spdz_prf` for a top XMSS tree and for the full signature
  (`spdz_sign_shake`); a single corrupt MAC share is identified for
  `n >= 3` via the degree-1 Shamir/RS MAC sharing.
- **Offline:** distributed OT-based Beaver AND triples for the top XMSS
  tree's Keccak calls (`~8 × 525` F-hashes plus tree hashing), consumed
  streaming. — the current simulator seeds the triples from the OS RNG
  (trusted preprocessor); OT-based generation remains open.
- **Online:** one AND-sharing round per Keccak round; each AND gate opens one
  bit; batch MAC check per permutation; abort with identifiable
  corruptor when a MAC check fails. — implemented in-process by
  `mpc_spdz_prf`, as the networked `SPDZ-KECCAK-MPC` session scheme for
  one permutation (26 framework rounds, active security with
  single-cheater identification for `n >= 3`, over `confium-net-noise`),
  and as the chained per-permutation top-XMSS-tree session driver
  `xmss_session` (one framework `Session` per permutation; a full top
  XMSS tree completes under the `u8` round counter because no session
  exceeds 27 rounds).
- **Output:** the same public leaf/chain digests and final standard
  SLH-DSA signature as `mpc_prf`, so unmodified FIPS 205 verifiers
  accept it. — byte-identical output verified against the semi-honest
  layer; `mpc_sign_shake_top_layer_spdz` and the session-driven
  `mpc_sign_shake_top_layer_session_spdz` yield standard-verifier
  signatures with the top tree under SPDZ.

## Deliberate boundaries

- This reports the gap; the existing `mpc_prf` prototype remains the
  tested, in-process computation-grade layer for SHAKE sets.
- Do not describe `mpc_prf` or this report as a production distributed
  signing implementation. The authoritative boundary remains
  [SECURITY.md](../SECURITY.md).
