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
  runs the top XMSS layer hash-by-hash as `n`-party SPDZ sessions over the
  framework round engine (`Session::round_step`): for the six
  `SLH-DSA-SHAKE-*` sets each `PRF` and each `F` chain step is one 26-round
  `SPDZ-KECCAK-MPC` session (27 with MAC-checked output-lane opening for the
  public WOTS+ signature elements and chain endpoints), and for the six
  `SLH-DSA-SHA2-*` sets each `PRF`/`F` is one `SPDZ-SHA2-MPC` session
  running one SHA-256 compression over the public `PK.seed` prefix midstate
  (2,288 gate-batch rounds, 4,200 authenticated triples per party, plus the
  optional digest-word opening round and the two MAC-check rounds: 2,290
  rounds hidden, 2,291 with opening — see below). All sessions of the tree
  share one global MAC key `alpha`, and a session's output state share
  feeds directly into the next session under freshly preprocessed triples
  (`spdz::trusted_triples` under the caller-held `alpha`). A failed check
  aborts with `Error::MacCheckFailed { parties }`, identifying the corrupt
  party for `n >= 3`. `SessionSponge` exposes the chained sponge
  (`prf_sk`, `f_chain`),
  `xmss_session::mpc_xmss_layer_session_spdz` evaluates one layer, and
  `xmss_session::mpc_sign_shake_top_layer_session_spdz` /
  `mpc_sign_sha2_top_layer_session_spdz` produce the full FIPS 205
  signature with the top layer over sessions (verified by the unmodified
  `slh-dsa` verifier and bit-identical to deterministic signing). Because
  each hash is its own session, the round budget never accumulates across
  the tree's thousands of sequential hashes.

- **Networked SHA2 session scheme (`SPDZ-SHA2-MPC`, #767).**
  `confium_tc::schemes::spdz_sha2` registers the SHA-2 compression session
  scheme: one SPDZ-authenticated SHA-256 (4,200 triples, 2,288 gate-batch
  rounds) or SHA-512 (6,072 triples, 3,272 gate-batch rounds) compression
  across `n >= 2` parties over the framework round engine. Each circuit
  dependency-level batch broadcasts the parties' masked Beaver operands
  (`d_p`, `e_p` per gate), recording the opened values and own MAC shares
  in the flat MAC-check transcript; `SessionParams.message` may carry one
  byte `k` (`0..=4` SHA-256, `0..=8` SHA-512) to open the first `k` digest
  words through the MAC-checked opening path (one extra round); the batch
  MAC-check contribution and verification rounds close the session. Active
  corruption aborts (`mac_check_failed_parties`, identified for `n >= 3`).
  The input blob carries the party's 8-lane state share, 16-lane block
  share, the compression's triples and `alpha` (≈ 6.5 MB per party for
  SHA-256, ≈ 9.5 MB for SHA-512). `xmss_session::SessionSponge` selects the
  scheme from the parameter set's hash suite: FIPS 205 SHA2 `PRF` and `F`
  for all six `SLH-DSA-SHA2-*` sets are
  `Trunc_n(SHA-256(PK.seed ‖ 0^(64−n) ‖ ADRS^c ‖ secret))`, exactly one
  SHA-256 compression per hash, so the top XMSS tree of a SHA2 set runs
  over `SPDZ-SHA2-MPC` sessions with the same chained-state driver as the
  SHAKE sets (the SHAKE `SPDZ-KECCAK-MPC` path is unchanged). For a
  two-party roster both families also run on the OT-preprocessed session
  path (`SessionSponge::new_two_party_ot_for_suite`, #767): the SHA2 sets
  draw 4,200 OT triple-generations per SHA-256 compression (≈ 7× the
  Keccak permutation's 600), so the SHA2 OT path is offline-heavy.

Still open: n > 2 authenticated preprocessing (#738), the streaming
SLH-DSA/ML-DSA consumers still evaluate both parties' OT views in one
process (the OT round transport itself is exposed at the preprocessing
layer, #766), running the chained tree sessions over real network
transports per session (the schemes themselves are exercised over
`confium-net-noise` for Keccak), and distributed keygen.
**Two-party OT preprocessing (#739, #767) — wired.** The shared
`confium_tc_core::boolean_mpc::ot` stack (Chou–Orlandi base OT, IKNP
extension with the ALSZ15 malicious-receiver consistency check, minimum κ
extended OTs, COT/ROT, OT-generated authenticated 64-lane triples and
both-domain daBits) now drives the SLH-DSA SPDZ layers for a two-party
roster with no trusted preprocessor, covering all twelve FIPS 205
parameter sets:
`mpc_spdz_prf::spdz_xmss_layer_ot_two_party`,
`spdz_sign_shake_internal_ot_two_party`,
`spdz_sign_sha2_internal_ot_two_party`, `spdz_sign_shake_ot_two_party`,
`spdz_sign_sha2_ot_two_party`, `spdz_pk_root_ot_two_party`,
`xmss_session::SessionSponge::new_two_party_ot` /
`new_two_party_ot_for_suite`,
`mpc_xmss_layer_session_spdz_ot_two_party`,
`mpc_sign_shake_top_layer_session_spdz_ot_two_party` and
`mpc_sign_sha2_top_layer_session_spdz_ot_two_party`. They consume the
streaming `ot::TwoPartyOtPreprocessor` / `SpdzContext::from_two_party_ot`:
MAC key shares are the two parties' OT key shares (`α = Δ0 ⊕ Δ1`), each
Keccak permutation's 600 authenticated triples (SHAKE sets) or SHA-256
compression's 4,200 triples (SHA2 sets) are drawn from OT in bounded
batches on demand (consumed triples reclaimed), owned `SK.seed`/`SK.prf`
inputs are authenticated through COT authenticated bits plus the owner's
public one-time-padded difference, and public sponge words use each
party's own `alpha` share. The OS-RNG `SpdzContext::generate` /
`trusted_preprocessing` / `trusted_triples` entry points remain the
`n > 2` path and the tamper-injection fixtures.
**Transport-driven OT preprocessing (#766) — wired.** The two-party OT
exchange is exposed as a per-party protocol in
`confium_tc_core::boolean_mpc::ot_transport`: `TwoPartyOtParty` holds only
its own Boolean and `Z_q` MAC key shares (`Δ_p`) and runs `triples`,
`dabits`, `authenticate_owned_lanes` and `authenticate_owned_zq` in
lockstep with its peer over an `OtRoundChannel`, exchanging serializable
`TwoPartyOtMessage` rounds — the four IKNP/base-OT rounds (`IkmpMsg1`..
`IkmpMsg4`, carrying the Chou–Orlandi base-OT payloads) plus the public
value-share opening (`OpenLaneMask` / `OpenLaneDifference`,
`OpenZqMask` / `OpenZqDifference`) of OT-authenticated inputs, encoded
with a compact length-prefixed binary codec (`encode_two_party_ot_round` /
`decode_two_party_ot_round`). `confium-it/tests/ot_preprocessing_noise_e2e.rs`
drives two parties over a loopback `noise://` connection
(`confium-net-noise`): the default test exchanges triples, daBits and both
owners' Boolean/`Z_q` inputs and checks the MAC invariants plus the
in-process `SpdzContext` / `ZqContext` consumers; the ignored heavy test
generates one permutation's 600 triples and 25 state lanes over Noise and
runs a `SPDZ-KECCAK-MPC` session over the same connection. The streaming
SLH-DSA/ML-DSA consumers (`SpdzContext::from_two_party_ot*`,
`SessionSponge::new_two_party_ot_for_suite`, `TwoPartyOtPreprocessor`) still
evaluate both parties' views in one process; the transport protocol is the
per-party seam they can be driven over. Streaming triple refills of at
least 512 64-lane triples are split into independent chunks of at least
256 triples generated concurrently
(`lane_triples_two_party_parallel_with_key`).

**Cost.** 600 authenticated 64-lane triples per Keccak permutation is
≈ 38.4k bit-ANDs = 460,800 IKNP OTs per permutation (768 OTs per 64-lane
triple: 128 bidirectional-COT OTs for its 128 authenticated bits plus 512
authenticated-AND OTs — 2 value + 6 MAC OTs per bit-lane): a
`SLH-DSA-SHAKE-128f` top XMSS tree (≈ 4.2k permutations) needs ≈ 2.5M
triples ≈ 1.9B OTs and a full 128f signature (≈ 92k permutations) ≈ 55M
triples ≈ 42B OTs, so full OT-preprocessed signatures remain offline-heavy
`#[ignore]` tests (`spdz_sign_shake_full_ot_two_party_matches_single_holder`,
`mpc_sign_shake_top_layer_session_spdz_ot_two_party_verifies`). The OT
wiring is covered at bounded scale over the same per-permutation circuits
by the `#[ignore]` heavy tests
`spdz_prf_sk_and_f_chain_ot_two_party_match_plaintext` and
`session_sponge_two_party_ot_prf_and_f_chain_match_plaintext` in the
`confium-tc-slh-dsa` unit tests, and at the preprocessing layer over
`confium-net-noise` by `confium-it/tests/ot_preprocessing_noise_e2e.rs`.
Streaming triple refills of at least 512 64-lane triples split into
independent chunks generated concurrently by up to 8 workers of ≥ 256
triples (`lane_triples_two_party_parallel_with_key`; wired into
`SpdzContext::from_two_party_ot_with_key` and
`SessionSponge::new_two_party_ot_for_suite`). Measured on the shared 10-core host
(dev test profile, opt-level 3 for the OT/crypto crates, load average
≈ 300–440): `spdz_prf_sk_and_f_chain_ot_two_party_match_plaintext` passed
in **219.15 s** (2 OT-preprocessed Keccak permutations; 1200 consumed
triples = 921,600 circuit OTs, 2048 generated triples = 1,572,864 IKNP
OTs in two 1024-triple parallel refills, plus 1,024 owned-input COT OTs)
and `session_sponge_two_party_ot_prf_and_f_chain_match_plaintext` passed
in **204.25 s** (3 permutations; 1800 consumed triples = 1,382,400
circuit OTs, one 2048-triple parallel refill = 1,572,864 IKNP OTs, plus
2,048 owned-input COT OTs) — an effective ≈ 7.2k–7.7k generated OTs/s
under that load. The full-signature `#[ignore]` tests
(`spdz_sign_shake_full_ot_two_party_matches_single_holder`,
`mpc_sign_shake_top_layer_session_spdz_ot_two_party_verifies`) were **not
run**: at that throughput the 128f full signature (≈ 55M triples ≈ 42B
OTs) and the top XMSS tree (≈ 2.5M triples ≈ 1.9B OTs) remain
offline-heavy beyond a practical wall-time budget on this hardware
(option (b) of #766 — the bounded full-path indicators above are the
closest run indicators, and no unrun full signature is claimed). The
`confium-it` loopback Noise e2e tests passed on the same host under the
same load: `two_party_ot_preprocessing_over_noise_transport` in
**322.94 s** (2 triples, 24 daBits, both owners' Boolean/`Z_q` inputs over
loopback `noise://`) and the ignored heavy
`spdz_keccak_session_with_noise_transported_ot_triples` in **503.79 s**
(600 OT triples + 25 owned state lanes generated over Noise, then one
`SPDZ-KECCAK-MPC` session over the same connection).

**SHA2 OT cost (#767).** A SHA-256 compression consumes 4,200 authenticated
64-lane triples ≈ 3.23M IKNP OTs at the same 768 OTs per triple, so the
SHA2 two-party OT path is ≈ 7× the SHAKE path per hash: a
`SLH-DSA-SHA2-128f` top XMSS tree is ≈ 4.5k compressions ≈ 18.8M triples
≈ 14.5B IKNP OTs and a full SHA2-128f signature ≈ 92k compressions
≈ 380M triples ≈ 292B IKNP OTs. Bounded coverage is provided by the
`#[ignore]` heavy one-SHA-256-compression tests
`spdz_sha2_prf_sk_ot_two_party_matches_plaintext` and
`session_sponge_two_party_ot_sha2_prf_matches_plaintext` (4,200 consumed
triples each). Measured on an 18-core Apple M5 Max host (dev test profile,
opt-level 3 for the OT/crypto crates, load average ≈ 42–50 from
concurrent jobs): `spdz_sha2_prf_sk_ot_two_party_matches_plaintext`
passed in **16.28 s** (4,200 consumed triples = 3,225,600 circuit OTs;
5,120 generated triples = 3,932,160 IKNP OTs in five 1024-triple parallel
refills, plus owned-input COT OTs) and
`session_sponge_two_party_ot_sha2_prf_matches_plaintext` passed in
**9.72 s** (4,200 consumed triples = 3,225,600 circuit OTs; one
4,200-triple parallel refill = 3,225,600 IKNP OTs across 8 workers, plus
owned-input COT OTs) — an effective ≈ 240k–330k generated OTs/s on that
host. The full-scale SHA2 OT tests
(`spdz_sign_sha2_full_ot_two_party_matches_single_holder`,
`mpc_sign_sha2_top_layer_session_spdz_ot_two_party_verifies`) were **not
run**: even at the measured throughput the SHA2-128f top XMSS tree
(≈ 14.5B IKNP OTs) is ≈ 12–17 hours and a full SHA2-128f signature
(≈ 292B IKNP OTs) is ≈ 10–14 days of CPU-bound OT generation, far beyond
a practical wall-time budget; the bounded one-compression tests above are
the closest run indicators, and no unrun full SHA2 OT signature is
claimed. The same feasibility-ceiling reasoning as #766 applies.

**SHA2 parameter sets (#740) — wired.** The shared Boolean-MPC SHA-256 /
SHA-512 circuits (`confium_tc_core::boolean_mpc::sha2`) and the FIPS 205
SHA2 HMAC-bound instantiations cover the six `SLH-DSA-SHA2-*` sets in both
the semi-honest (`mpc_prf`) and the SPDZ-authenticated (`mpc_spdz_prf`)
layers, byte-identical to deterministic FIPS 205 signing. The networked
`SPDZ-SHA2-MPC` framework session scheme (#767) and the `xmss_session` SHA2
mode are described above; all twelve FIPS 205 parameter sets are supported
in the networked session layer (SHAKE via `SPDZ-KECCAK-MPC`, SHA2 via
`SPDZ-SHA2-MPC`).
`mpc_spdz_prf::spdz_pk_root` now derives `PK.root` from the seed shares
under the SPDZ top-XMSS-tree layer (MPC keygen derivation); cheater
identification on abort is available for `n >= 3` (degree-1 Shamir/RS MAC
sharing; `MacCheckFailed { parties }`).

**SHA2 measured runs (2027-01-01, #767).** Measured on a shared 10-core
host whose load average was 250–480 while these runs were in flight (dev
test profile, opt-level 3 for `confium-tc-core`, `confium-tc`,
`confium-tc-slh-dsa` and the hash crates); under that load the pure
CPU-bound test processes received only ≈ 1–3% of one core (the SPDZ tests,
which repeatedly call `getrandom` for preprocessing refills, received
≈ 40–50%). Default (non-ignored) tests: the `spdz_sha2` scheme unit tests
passed in **22.49 s** (9 tests), `spdz_keccak` in **2.58 s** (10 tests),
and the `xmss_session` tests in **47.77 s** (7 passed, 5 ignored). Heavy
`#[ignore]` tests that completed by passing:

- `full_mpc_sign_sha2_128f_matches_single_holder_bit_for_bit`: **1626.81 s**
  — byte-identical to deterministic FIPS 205 signing and accepted by the
  unmodified `slh-dsa` verifier.
- `spdz_pk_root_sha2_matches_the_verification_key_root` (SHA2-128f top
  XMSS tree, ≈ 4.5k SHA-256 compressions): **753.96 s**.
- `spdz_sha2_xmss_layer_matches_semi_honest_layer` (SHA2-128f top XMSS
  layer, ≈ 4.5k SHA-256 compressions ≈ 18.8M triples): **766.44 s**.
- `joint_entropy_dkg_sha2_128f_then_threshold_sign_and_verify`: **693.63 s**.

Not completed in this environment (attempted in the background at the
same ≈ 1–2% CPU share; the tests remain `#[ignore]`d for a faster host):
the semi-honest full-signing tests for `SHA2-256f` (≈ 328k compressions),
`SHA2-128s` (≈ 2.1M), `SHA2-192s` (≈ 3.5M) and `SHA2-256s` (≈ 2.9M); the
SPDZ full signing `spdz_sign_sha2_full_matches_single_holder` (≈ 92k
compressions under SPDZ); and the SHA2 session-layer top-XMSS-tree tests
(`mpc_xmss_layer_session_spdz_sha2_matches_semi_honest_layer`,
`mpc_sign_sha2_top_layer_session_spdz_verifies_and_matches_single_holder`,
≈ 4.5k SHA-256 compression sessions × 2,290 framework rounds).
`full_mpc_sign_sha2_128f` and `full_mpc_sign_sha2_192f` were already run
in #740.

## Gap to fully distributed signing

1. **Distributed preprocessing.** Replace the trusted OS-seeded SHAKE256
   Beaver source (`StreamingBeaverSource`) with distributed triple
   generation (OT-based MASCOT/SPDZ-style preprocessing) over
   Noise_XX-encrypted channels. This removes the single trusted
   preprocessor. The two-party OT path (#739) does this for the SPDZ
   layers' two-party roster (`SpdzContext::from_two_party_ot`,
   `SessionSponge::new_two_party_ot`), and the OT rounds are exposed as a
   per-party protocol for any `OtRoundChannel` and exercised over
   `confium-net-noise` (#766); the semi-honest `StreamingBeaverSource`,
   n > 2 rosters and wiring the transported OT protocol into the streaming
   SLH-DSA/ML-DSA consumers remain.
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
4. **SHA2 parameter sets.** The shared Boolean-MPC SHA-256 / SHA-512
   circuits (`confium_tc_core::boolean_mpc::sha2`) and the FIPS 205 SHA2
   HMAC-bound instantiations now cover the six `SLH-DSA-SHA2-*` sets in
   both the semi-honest (`mpc_prf`) and the SPDZ-authenticated
   (`mpc_spdz_prf`) layers (#740), byte-identical to deterministic FIPS
   205 signing, and the networked `SPDZ-SHA2-MPC` framework session scheme
   with its `xmss_session` driver covers the SHA2 top XMSS tree (#767).
   The SHA2 sets also have the two-party OT-preprocessed SPDZ and session
   entry points (#767), at 4,200 OT triples per SHA-256 compression
   (≈ 7× the SHAKE path; see the cost note above).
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
  streaming. — the default simulator seeds the triples from the OS RNG
  (trusted preprocessor); the two-party OT path (#739, #767,
  `SessionSponge::new_two_party_ot_for_suite` /
  `SpdzContext::from_two_party_ot`) generates them from OT in bounded
  batches on demand for both SHAKE and SHA2 sets. Multi-party OT
  preprocessing (#738) remains open; the OT rounds are exposed as a
  per-party protocol for any `OtRoundChannel` and exercised over
  `confium-net-noise` (#766), while the `SessionSponge`/`SpdzContext`
  consumers still run both parties in-process.
- **Online:** one AND-sharing round per Keccak round (or gate-batch
  dependency level of the SHA-2 circuit); each AND gate opens one bit;
  batch MAC check per permutation / compression; abort with identifiable
  corruptor when a MAC check fails. — implemented in-process by
  `mpc_spdz_prf`, as the networked `SPDZ-KECCAK-MPC` session scheme for
  one permutation (26 framework rounds, active security with
  single-cheater identification for `n >= 3`, over `confium-net-noise`),
  as the networked `SPDZ-SHA2-MPC` session scheme for one SHA-256
  compression (2,288 gate-batch rounds + MAC check, 4,200 triples) or
  SHA-512 compression (3,272 gate-batch rounds, 6,072 triples), and as the
  chained top-XMSS-tree session driver `xmss_session` (one framework
  `Session` per hash; the framework `Session` round counter is a `u32` and
  the informational `Message::round` label wraps a `u8`, so a 2,290-round
  SHA2 compression session runs in one session).
- **Output:** the same public leaf/chain digests and final standard
  SLH-DSA signature as `mpc_prf`, so unmodified FIPS 205 verifiers
  accept it. — byte-identical output verified against the semi-honest
  layer; `mpc_sign_shake_top_layer_spdz`, `mpc_sign_sha2_top_layer_spdz`,
  `mpc_sign_shake_top_layer_session_spdz` and
  `mpc_sign_sha2_top_layer_session_spdz` yield standard-verifier
  signatures with the top tree under SPDZ.

## Deliberate boundaries

- This reports the gap; the existing `mpc_prf` prototype remains the
  tested, in-process computation-grade layer for SHAKE sets.
- Do not describe `mpc_prf` or this report as a production distributed
  signing implementation. The authoritative boundary remains
  [SECURITY.md](../SECURITY.md).
