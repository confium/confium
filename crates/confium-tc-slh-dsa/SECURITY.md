# Security notes — `confium-tc-slh-dsa`

**Status: research prototype. No production claims. Not audited. Do not
deploy this crate as a production threshold signer, and do not use it
for RNP release signing or any other real signing authority.**

This document states what the construction gives, what it does not, the
assumptions it relies on, and the cost properties that distinguish it
from the (essentially nonexistent) threshold-SLH-DSA literature. It is
the authoritative caveat for the `Threshold-SLH-DSA-<FAMILY>-<level><variant>`
and `Threshold-SLH-DSA-<FAMILY>-<level><variant>-DEALER` registered
schemes (all twelve FIPS 205 parameter sets).

## What is implemented

- Standard FIPS 205 keygen, signing, and verification for **all twelve
  parameter sets** (SHAKE and SHA2 families, 128/192/256 levels, `s`
  and `f` variants) via the unmodified RustCrypto `slh-dsa` crate, with
  the crate's standard byte encodings: the `2n`-byte verification key
  `PK.seed ‖ PK.root` and the `2n`-byte signing seed
  `(SK.seed ‖ SK.prf)` as the shared private material (`n` is
  set-dependent: 16, 24, or 32 bytes).
- Dealer-based sharing of an **existing** signing seed: byte-wise
  Shamir over GF(2^8) (the AES field, reduction polynomial
  x^8+x^4+x^3+x+1), one independent degree-(T−1) polynomial per seed
  byte, evaluated at the 1-based party indices. Like XOR-Lagrange
  constructions this is information-theoretic: any T−1 shares are
  uniform and independent of the seed.
- Per-party SHAKE256 self-commitments (domain-separated) over the
  party's full material, a digest over the commitment list embedded in
  every blob, and list cross-verification
  (`verify_against_commitment_list`), so tampered or substituted blobs
  are rejected at parse/combine time.
- **Threshold-controlled signing**: a combiner (in the all-to-all
  driver model, every ceremony participant) verifies T shares,
  reconstructs the seed with Lagrange interpolation at zero, builds the
  standard signing key (`slh_keygen_internal` — deterministic in
  `(SK.seed, SK.prf, PK.seed)`), signs the message with the standard
  deterministic FIPS 205 path, **self-verifies** the signature against
  the embedded verification key, and zeroizes the reconstructed seed.
- **Joint-entropy dealer-less DKG (`dkg_dealerless`)**: removes
  single-dealer entropy bias by having all `N` parties jointly commit
  to `PK.seed` contributions and Shamir-share additive `(SK.seed_i,
  SK.prf_i)` contributions over `hybrid://`, with identifiable abort on
  equivocating or tampered shares. Deriving `PK.root` from the joint
  seed (`seal_joint_shares_into_blobs`) remains control-grade until
  full MPC XMSS keygen (Aker/PRAWNS; see `docs/HAYSTACK-ALIGNMENT.md`).
- Zeroization of every secret buffer the crate itself creates: parsed
  share bytes, dealer polynomial coefficients, the reconstructed seed,
  and the `slh-dsa` signing key (the crate's own `zeroize` feature is
  enabled, so `SigningKey` clears itself on drop).

## The central boundary: control layer vs computation-grade `mpc_prf` layer

1. **Registered schemes (`Threshold-SLH-DSA-*`, `dealer`, `session`, `inprocess`)**:
   provide T-of-N *control* over signing (the combiner transiently
   reconstructs `(SK.seed ‖ SK.prf)` in memory and zeroizes it).
2. **Computation-grade threshold-PRF signing (`mpc_prf`, issues #488,
   #740)**: implements PRAWNS/Aker-style Boolean-MPC `Keccak-f[1600]` /
   `SHAKE256` for all six `SLH-DSA-SHAKE-*` parameter sets and the shared
   Boolean-MPC `SHA-256` / `SHA-512` circuits
   (`confium_tc_core::boolean_mpc::sha2`) with the FIPS 205 SHA2
   HMAC-bound instantiations (`PRF_msg` via HMAC-SHA-256 / HMAC-SHA-512,
   `H_msg` via MGF1, `PRF`/`F` via the `PK.seed`-prefixed SHA-256) for all
   six `SLH-DSA-SHA2-*` sets, so `PRF_msg`, FORS leaf generation, and
   WOTS+ chains execute over secret-shared `(SK.seed, SK.prf)` without
   ever reconstructing either seed or opening sibling secret leaves
   (verified bit-for-bit against unmodified `slh-dsa`).

| Property | Control layer (`dealer`/`session`) | Computation layer (`mpc_prf`) |
|---|---|---|
| No coalition below T can sign | yes — T−1 shares reveal nothing | yes — T−1 shares reveal nothing |
| Signatures are standard FIPS 205 (bit-identical) | yes | yes (all 12 FIPS 205 parameter sets: SHAKE and SHA2) |
| No party ever sees `SK.seed` or `SK.prf` during signing | **no** (combiner holds seed) | **yes** (semi-honest online Boolean MPC) |
| Offline preprocessing / active security | trusted dealer | trusted streaming Beaver preprocessor; `mpc_prf` is semi-honest (no SPDZ MACs), the SPDZ top-XMSS-tree layer `mpc_spdz_prf` aborts on tamper; the SPDZ layers have a two-party OT-preprocessing path (#739, #767, all twelve FIPS 205 parameter sets) |

### Actively secure top-XMSS-tree layer (`mpc_spdz_prf`, #664, #740)

`mpc_spdz_prf` is the first distributed layer from
`docs/DISTRIBUTED-FEASIBILITY.md`: one XMSS tree (the top hypertree layer
whose root is `PK.root`) evaluated on the shared SPDZ/TinyOT
`GF(2^64)` authenticated-lane layer (`confium_tc::boolean_mpc::spdz`),
using the shared authenticated `Keccak-f[1600]` permutation
(`confium_tc::boolean_mpc::spdz_keccak`) for the six `SLH-DSA-SHAKE-*`
parameter sets and the shared authenticated SHA-256 / SHA-512 compression
circuits (`confium_tc::boolean_mpc::sha2`) for the six `SLH-DSA-SHA2-*`
sets.

- **Authenticated sponge / hash.** Secret bytes are shared as
  authenticated lanes (`AuthLane`); every `Keccak-f[1600]` permutation and
  every SHA-256 / SHA-512 compression ends with a Fiat-Shamir batch MAC
  check and aborts with `Error::MacCheckFailed` (soundness 2^-64) —
  active tampering is detected per permutation / compression.
- **No secret opening.** `PRF(PK.seed, [SK.seed], ADRS)` yields
  authenticated shares of the WOTS+ secret; the `F` chain iterates on
  those shares and opens only the public signature/chain endpoint after
  its MAC check. Sibling WOTS+ secrets never leave MPC. The SHA-2 circuit
  is a bit-sliced wire-arena circuit over the same authenticated lanes:
  Kogge-Stone parallel-prefix adders and 3:2 carry-save adders for the
  multi-operand sums, rotated/shifted/XORed state for the sigma functions,
  and batched `and_auth_lanes` gate calls (one per carry-save stage and per
  carry-lookahead level).
- **Byte-identical output.** `mpc_spdz_prf::spdz_xmss_layer` produces the
  same WOTS+ signature, authentication path and XMSS root as the
  semi-honest `mpc_prf::mpc_xmss_layer`, for SHAKE and SHA2 parameter
  sets; `mpc_prf::mpc_sign_shake_top_layer_spdz` /
  `mpc_prf::mpc_sign_sha2_top_layer_spdz` run the full FIPS 205 signature
  with the top tree under SPDZ (lower layers semi-honest);
  `mpc_spdz_prf::spdz_sign_shake` / `spdz_sign_sha2` run the **entire**
  signing computation (PRF_msg, all FORS trees, all hypertree layers)
  under SPDZ. All verify with the unmodified `slh-dsa` verifier.
- **Cost.** 600 authenticated lane triples and one batch MAC check per
  Keccak permutation; a SHA-256 compression is ≈4.1k authenticated lane
  triples (≈5.2k for SHA-512, used only by SHA2 `PRF_msg` HMAC-SHA-512 at
  categories 3/5). A `SLH-DSA-SHAKE-128f` top XMSS tree is ~4.1k
  permutations (≈2.4M triples), a full 128f signature ~92k permutations
  (≈55M triples); a `SLH-DSA-SHA2-128f` top XMSS tree is ~4.2k SHA-256
  compressions (≈17M triples), a full SHA2-128f signature ~92k
  compressions (≈380M triples). `SpdzContext` reclaims consumed triple
  storage so memory stays bounded.
- **Networked session driver (`xmss_session`, #664, #767).** The top XMSS
  tree of all twelve FIPS 205 parameter sets runs hash-by-hash as `n`-party
  SPDZ sessions over the framework round engine (`Session::round_step`):
  - **SHAKE sets (`SPDZ-KECCAK-MPC`).** Each `Keccak-f[1600]` permutation is
    one session (26 rounds per hidden permutation, 27 when opening output
    lanes): the input blob carries the authenticated 25-lane state share,
    the 600 authenticated Beaver triples and `alpha`; 24 opening rounds
    broadcast the 25 masked `chi` operands per party, followed by the batch
    MAC-check contribution and verification rounds.
  - **SHA2 sets (`SPDZ-SHA2-MPC`, #767).** FIPS 205 §11.2.1 defines `PRF`
    and `F` for all six `SLH-DSA-SHA2-*` sets as
    `Trunc_n(SHA-256(PK.seed ‖ 0^(64−n) ‖ ADRS^c ‖ secret))`, i.e. one
    SHA-256 compression over the public `PK.seed` prefix midstate. Each
    hash is one `SPDZ-SHA2-MPC` session running the shared
    `boolean_mpc::sha2` Kogge-Stone / carry-save circuit: 2,288 gate-batch
    rounds (one broadcast of the masked Beaver operands per circuit
    dependency level), 4,200 authenticated triples per party (6,072 /
    3,272 rounds for a SHA-512 compression, also supported by the scheme),
    an optional MAC-checked digest-word opening round, the batch MAC-check
    sigma round and the verification round (2,290 rounds per hidden hash,
    2,291 with opening). The SHAKE `SPDZ-KECCAK-MPC` path is unchanged.

  All sessions of one tree share a global MAC key `alpha`: the output state
  share of one session feeds directly into the next session under fresh
  triples, and only public WOTS+ signature elements / chain endpoints open
  through the scheme's MAC-checked output path. Active tampering aborts;
  for `n >= 3` the corrupt party is identified (`Error::MacCheckFailed {
  parties }`) from the scheme's per-party MAC-check contribution code.
  One Keccak permutation session also runs over `confium-net-noise`
  (`confium-it/tests/spdz_keccak_noise_e2e.rs`); the tree driver itself
  currently drives all `n` framework `Session`s in-process. Because a
  SHA-2 compression is one session of 2,290 rounds (and the framework
  `Message::round` label is a wrapping `u8`), the SHA2 session driver
  chains per-compression sessions rather than one per tree. Cost: a
  `SLH-DSA-SHA2-128f` top tree is ≈ 4.5k compressions ≈ 18.8M triples;
  each compression's input blob carries its 4,200 triples (≈ 6.5 MB per
  party), so preprocessing traffic dominates the session layer.
- **Two-party OT preprocessing (#739, #767).** For a two-party roster, both
  the in-process SPDZ layer (`mpc_spdz_prf`) and the networked session
  driver (`xmss_session`) have an OT-preprocessing path with **no trusted
  preprocessor** covering all twelve FIPS 205 parameter sets (SHAKE and
  SHA2): `mpc_spdz_prf::spdz_xmss_layer_ot_two_party`,
  `spdz_sign_shake_internal_ot_two_party`,
  `spdz_sign_sha2_internal_ot_two_party`, `spdz_sign_shake_ot_two_party`,
  `spdz_sign_sha2_ot_two_party`, `spdz_pk_root_ot_two_party`,
  `xmss_session::SessionSponge::new_two_party_ot` /
  `new_two_party_ot_for_suite`,
  `xmss_session::mpc_xmss_layer_session_spdz_ot_two_party`,
  `mpc_sign_shake_top_layer_session_spdz_ot_two_party` and
  `mpc_sign_sha2_top_layer_session_spdz_ot_two_party`. They use the
  streaming `confium_tc::boolean_mpc::ot::TwoPartyOtPreprocessor` /
  `SpdzContext::from_two_party_ot`: the Boolean MAC key shares are the two
  parties' OT key shares (`α = Δ0 ⊕ Δ1`), every Keccak permutation's 600
  authenticated 64-lane triples (SHAKE sets) / every SHA-256 compression's
  4,200 triples (SHA2 sets) are generated from the OT stack (Chou–Orlandi
  base OT, IKNP extension with the ALSZ15 malicious-receiver consistency
  check, COT) in bounded refill batches on demand (and consumed triples
  are reclaimed), the `SK.seed`/`SK.prf` owned inputs are authenticated
  through fresh COT authenticated bits plus the owner's public
  one-time-padded difference, and the public sponge words use each party's
  own `alpha` share. No plaintext global `alpha` is used on this path. The
  existing OS-RNG `SpdzContext::generate` / `trusted_preprocessing` /
  `trusted_triples` entry points remain the `n > 2` path (multi-party OT
  preprocessing is #738) and the fault-injection test fixtures.
  Caveats: the streaming SLH-DSA consumers above are an **in-process
  simulation** of the two-party OT protocol (both parties' OT views are
  computed in one process, as everywhere in `boolean_mpc::ot`), the OT
  layer has no external audit, and the OT preprocessing cost is
  offline-heavy and family-dependent: 600 triples per Keccak permutation
  means ≈ 2.5M triples (≈ 1.9B IKNP OTs) for a `SLH-DSA-SHAKE-128f` top
  XMSS tree and ≈ 55M triples (≈ 42B IKNP OTs) for a full 128f signature;
  4,200 triples per SHA-256 compression means ≈ 18.8M triples (≈ 14.5B
  IKNP OTs, ≈ 7× the SHAKE top tree) for a `SLH-DSA-SHA2-128f` top XMSS
  tree and ≈ 380M triples (≈ 292B IKNP OTs) for a full SHA2-128f
  signature. Full-signature OT tests are therefore `#[ignore]` heavy; the
  OT wiring is exercised at bounded scale by the OT two-party SPDZ/session
  tests (`spdz_prf_sk_and_f_chain_ot_two_party_match_plaintext`,
  `session_sponge_two_party_ot_prf_and_f_chain_match_plaintext`,
  `spdz_sha2_prf_sk_ot_two_party_matches_plaintext` and
  `session_sponge_two_party_ot_sha2_prf_matches_plaintext`) over the same
  per-hash circuits; measured throughput and extrapolated costs are
  recorded in `docs/DISTRIBUTED-FEASIBILITY.md`.
- **Transport-driven OT rounds (#766).**
  `confium_tc::boolean_mpc::ot_transport` exposes the two-party OT
  preprocessing exchange as a per-party state machine (`TwoPartyOtParty`)
  whose only communication is serializable round messages
  (`TwoPartyOtMessage`: the four IKNP/base-OT rounds `IkmpMsg1`..
  `IkmpMsg4` plus the public value-share opening of OT-authenticated
  inputs) over any `OtRoundChannel`. Each party holds only its own
  Boolean/`Z_q` MAC key shares (`Δ_p`) — never the global `α`/`α_q` or the
  peer's key share — and derives its degree-1 alpha share locally. The
  `confium-it` loopback `noise://` e2e test
  (`ot_preprocessing_noise_e2e.rs`) drives triples, daBits and both
  owners' Boolean/`Z_q` inputs between two parties over
  `confium-net-noise` and verifies the MAC invariants; its ignored heavy
  variant generates one permutation's 600 triples and the 25 state lanes
  over Noise and runs a `SPDZ-KECCAK-MPC` session over the same
  connection. The streaming `SpdzContext::from_two_party_ot*` /
  `SessionSponge::new_two_party_ot_for_suite` consumers still evaluate both
  parties' OT views in one process; the transport protocol is the
  per-party seam they can be driven over.
- **Remaining boundaries.** Default preprocessing (MAC key and
  authenticated triples) is OS-random — the simulator is the trusted
  preprocessor — except on the two-party OT paths above; `SK.seed` enters
  through the zero-round `GF(2^8)` Lagrange conversion of
  the Dealer shares; a failed MAC check identifies a single corrupt MAC
  share for `n >= 3` (`Error::MacCheckFailed { parties }`, degree-1
  Shamir/RS MAC sharing) and aborts with an empty party list otherwise;
  multi-party OT preprocessing (#738), wiring the per-party
  transport-driven OT protocol (`boolean_mpc::ot_transport`, #766) into
  the streaming consumers, and distributed keygen remain open; the
  distributed layers' constant-time posture is in the next section.
### The one-time-leak consideration

During every threshold signing ceremony the **full reconstructed seed**
`(SK.seed ‖ SK.prf)` exists whole, unshared, in the combiner's memory.
Whoever controls the combiner at that moment — or reads its memory,
swap, or core dumps — holds the key outright, regardless of T. This is
the same trust point the ML-KEM control-grade construction
(`confium-tc-ml-kem`) accepts for its combiner. Consequences:

- The threshold protects the key **at rest** and against any coalition
  below T *outside* a ceremony.
- It provides **no protection against the combiner during a ceremony**:
  a malicious or compromised combiner learns the long-term seed from a
  single ceremony and can sign forever after. A coalition of T−1
  parties plus a corrupt combiner defeats the threshold entirely.
- A deployment that needs the standard threshold-security notion
  (no party ever holds the key, even during signing) needs the FORS
  key derivation, the WOTS+ chains, and the hypertree walk evaluated
  over secret-shared state under MPC — with FIPS 205's serial
  structure (the hypertree signs the FORS root across `d` layers and
  `h'` trees) making that protocol substantially heavier than its
  lattice counterpart. The `mpc_prf` layer above implements this
  computation for all twelve FIPS 205 parameter sets (SHAKE and SHA2) as a
  research prototype; the SPDZ-authenticated top-XMSS-tree layer
  (`mpc_spdz_prf`, #664/#740) adds active security for one XMSS tree for
  all twelve sets, `xmss_session` runs the top tree over the framework
  session layer as chained `SPDZ-KECCAK-MPC` (SHAKE) / `SPDZ-SHA2-MPC`
  (SHA2) sessions, and the dealer-less DKG derives `PK.root` under the
  SPDZ top-XMSS-tree layer for all twelve sets
  (`dkg_dealerless::mpc_pk_root_from_joint`). Multi-party OT-based
  distributed preprocessing (#738), active security for the remaining
  layers, and performance remain open (two-party OT preprocessing for the
  SPDZ layers landed in #739 for SHAKE and #767 for SHA2, and its
  per-party round protocol over `confium-net-noise` in #766). The
  construction required for a first network-distributed layer and a
  measured cost estimate are in
  [`docs/DISTRIBUTED-FEASIBILITY.md`](docs/DISTRIBUTED-FEASIBILITY.md).

## Cost claim: signing cost is the standard single-holder cost

This section covers the control layer; the `mpc_prf` layer has its own
measured costs in `docs/HAYSTACK-ALIGNMENT.md`. In the control
construction there is no distributed signing computation, and there is
no partial-signature aggregation to speak of. FIPS 205 signing is
inherently serial: FORS signs the message digest, then the hypertree
signs the FORS root layer by layer (`d` XMSS layers over `h'` trees);
the WOTS+ leaf computations dominate and are only split across parties
by the `mpc_prf` threshold-PRF layer, not by the control combiner.

Therefore:

- **The control threshold layer adds zero asymptotic signing advantage
  and no distributed-signing speedup.** A T-of-N ceremony costs the
  same FORS + hypertree work a single-holder signature costs, plus
  O(T·2n) GF(2^8) interpolation (microseconds against a
  hundreds-of-milliseconds signature) and one standard verification
  for the combiner's self-check — which is itself the same order as
  signing, so the measured ceremony cost sits at roughly 1.5–2x the
  single-holder sign, not at a constant.
- Measured (release build, median of 5, `tests/cost_note.rs`;
  `cargo test -p confium-tc-slh-dsa --test cost_note -- --ignored
  --nocapture`): **128s — single-holder sign 831 ms, 2-of-3 threshold
  sign 1265 ms (ratio 1.52); 128f — 38.6 ms vs 75.9 ms (ratio 1.97);
  dealer share 0.004 ms** on an Apple-silicon laptop. The ratio is the
  sign-plus-self-verify structure, not distributed-computation
  overhead; there is no configuration of this construction where
  threshold signing is *cheaper* than single-holder signing.
- Dealer sharing is one SHAKE256 commitment + O(N·2n) field
  multiplications per ceremony — negligible.

## Parameter-set coverage and its test budget

All twelve FIPS 205 parameter sets are implemented — nothing in the
construction is SHAKE- or level-specific (the Shamir layer is
byte-wise GF(2^8) over whatever seed length the set prescribes; the
FIPS 205 layer is the unmodified `slh-dsa` crate). The original
SHAKE-128s/128f coverage was the RNP-relevant scoping; the remaining
ten sets are the mechanical addition the scoping anticipated.

The default test suite exercises real-keygen round trips for the
128-bit level (SHAKE `128s`/`128f`) plus `SHA2-128s` and `SHAKE-192s`
— the cheapest representatives of the new families and levels. The
other eight sets have one round trip each behind `#[ignore]`
(`cargo test -p confium-tc-slh-dsa --test parameter_sets
-- --include-ignored`): the 192/256 `s` variants are minutes-scale in
a debug build, and the CI budget is deliberately dominated by the
128-level suites. Blob-format and length handling for all twelve sets
is exercised cost-free (no FIPS 205 computation) in the dealer unit
tests.

## Constant-time and side-channel posture

The GF(2^8) arithmetic is branch-free (`gf::mul` is a fixed 8-step
loop, `gf::inv` a fixed squaring chain, `gf::pow` a fixed 16-step
loop), so the byte-wise Shamir/Lagrange share arithmetic no longer
loops over operand bits. The share-blob header parsing branches only on
public wire lengths and parameter tags; the Shamir/Lagrange
coefficients depend only on the public party indices. Commitment,
commitment-list digest, and share-digest comparisons use
`subtle::ConstantTimeEq`. The control-layer combiner still transiently
reconstructs the full `(SK.seed ‖ SK.prf)` seed in memory (see the
one-time-leak analysis above) and hands it to the upstream `slh-dsa`
signing core; that seed-reconstruction boundary is architectural
(control-grade) rather than a timing branch. Do not expose the
threshold paths to a local timing adversary; a distributed signing
construction is required before any production use.

### The distributed MPC layers (`mpc_prf`, `mpc_spdz_prf`, `xmss_session`)

Constant-time audit (2026-12-31, #744) of the Boolean-MPC / SPDZ layers and
the shared `confium-tc-core::boolean_mpc::{spdz, spdz_keccak, sha2}` path
they use: the layers have the same shape as the audited full-MPC ML-DSA /
ML-KEM layers (#667). The `SPDZ-SHA2-MPC` session scheme (#767) runs the
same shared `boolean_mpc::sha2` circuit with the same fixed gate-batch
structure as the in-process SPDZ SHA-2 layers.

- Every share is a uniformly random XOR/additive share of 64-bit lanes
  (`GF(2^64)` authenticated lanes in the SPDZ layers), so a party's local
  view of any intermediate is independent of the secret. The gate algebra
  (`gf2_64_mul`, `AuthLane::xor`, `xor_public`, `public_lane_share`) is
  fixed-iteration and mask-based: `gf2_64_mul` runs a fixed 64-step masked
  loop, `gf2_64_mul_point` loops over the public party point `x_p = p + 1`,
  and public constants are folded with `wrapping_sub` masks.
- Control flow depends only on public data: the parameter set (dimension
  loops `wots_len`, `leaf_count`, `d`, `h'`, `a`, `k`), the round structure
  (`SESSION_ROUNDS` / `OPEN_SESSION_ROUNDS`, `KECCAK_TRIPLES`;
  `Sha2Algorithm::session_rounds`, `SHA256_TRIPLES` / `SHA512_TRIPLES`),
  `idx_leaf` / `idx_tree` / `layer`, the WOTS+ / FORS indices derived from
  the public message digest, and the party index. `selected_local` (the FORS
  leaf index) and `idx_leaf` are public digest-derived indices; the selected
  FORS leaf `sk` is part of the public signature and is opened by design.
- No secret value indexes memory: tables are indexed by public loop
  counters; `shamir_to_xor_seed_shares` uses public Lagrange coefficients
  and branch-free `gf::mul`. Openings are limited to the protocol's public
  outputs (WOTS+ signature elements, chain endpoints, opened output lanes
  after the MAC check, opened bits of the Beaver `d`/`e` in the `chi`
  round / SHA-2 circuit gate batch). The shared `spdz` MAC-check and
  line-check code operates on the opened/broadcast `sigma` contributions;
  the `keccak_f1600` gate loop uses an explicit `match` (semantics-
  preserving, #726). The SHA-2 circuit (`boolean_mpc::sha2`) is fixed
  straight-line wire code: loop bounds and wire indices depend only on the
  public parameter set / compression structure, and gates are queued and
  flushed in fixed dependency-level batches (no secret-dependent control
  flow or indexing).

Caveats: (a) the layers are research prototypes with trusted (OS-RNG)
preprocessing and an in-process framework session driver — network/IO
timing and allocator behavior are outside this structural audit, as for the
ML-DSA and ML-KEM MPC layers; (b) `mpc_prf` consumes `StreamingBeaverSource`
(OS-seeded SHAKE256, `shake` crate timing); (c) no dudect timing harness
runs on these layers yet — do not describe them as audited constant-time
until the external security review (#517).

## Trust model and assumptions

1. **The dealer is trusted and air-gapped.** It holds the seed,
   distributes shares, and is assumed to zeroize its copy (the crate
   zeroizes every parsed copy; use `inprocess::zeroize_seed` for the
   caller's own buffer). The dealer is modelled as roster slot 0 in the
   registered `*-DEALER` schemes.
2. **Commitments are binding, not verifiable sharing.** The per-party
   SHAKE256 commitments detect tampering with a blob after
   distribution, and the embedded digest ties each blob to a specific
   commitment list. A party cannot, however, verify that its share is
   consistent with the *other* parties' shares (there is no algebraic
   VSS over GF(2^8) here). A malicious dealer can hand out inconsistent
   shares; the first signing ceremony then fails the combiner's
   self-verification. This is *detectable*, not *preventable*, and
   differs from VSS-based DKG protocols.
3. **Share distribution is integrity-protected, not confidential, in
   the framework.** The framework's messages are plaintext in the
   in-process driver; in deployment the transport must be
   authenticated and private, because a share blob is itself the
   secret-shared key material.
4. **The combiner is a trusted component — see the one-time-leak
   analysis above.** It reconstructs the full seed in memory. Whoever
   controls the combiner controls the key for the duration of one
   signature and, having seen the seed once, forever.
5. **Randomness comes from the OS** (`getrandom`). Sharing
   coefficients are drawn per seed byte; OS-RNG failure aborts the
   dealer ceremony (`Error::Randomness`) rather than falling back to
   predictable coefficients. FIPS 205 signing itself is deterministic
   (`opt_rand = PK.seed`) in the path this crate uses, so signing
   does not depend on ceremony RNG quality beyond the sharing layer.
6. **The combiner self-verifies before emitting.** The reconstructed
   signature is checked against the embedded verification key; a
   ceremony whose shares do not reconstruct the advertised key aborts
   (`Error::SignatureVerificationFailed`) instead of emitting a
   signature. This is a correctness check (it cannot detect a combiner
   that exfiltrates the seed), but it makes inconsistent-share attacks
   fail loudly.
7. **No proactive refresh / resharing.** Shares are static for the
   lifetime of the key; there is no epoch refresh, no share
   redistribution, and no protection against gradual share compromise
   over time.
8. **No formal security proof and no audit.** The control analysis
   above is an engineering argument, not a reduction.

## Relation to the literature

There is essentially **no published threshold-SLH-DSA construction**
with a standard verifier. Stateless hash-based signatures resist the
usual MPC treatments: every signing input depends on the message digest
(FORS key derivation), the structures are trees walked serially, and
there is no homomorphic structure to share through. Known directions
(threshold SPHINCS+ feasibility discussions, MPC-in-the-head for hash
functions) remain research-grade. This crate deliberately does **not**
claim any of that literature: it is the custody-and-control
construction, documented as such, and is the baseline against which any
future MPC construction would be measured — its security *and* its
honest cost (no signing speedup is available from thresholding, only
availability).

## Testing evidence

- T-of-N signatures are **byte-identical** to a plain `slh-dsa`
  signature produced with the original seed (deterministic FIPS 205
  path), over 2-of-3 and 3-of-5 rosters including non-prefix subsets.
  The default suite covers SHAKE-128s/128f, SHA2-128s, and SHAKE-192s;
  every remaining parameter set has the same round trip behind
  `#[ignore]` in `tests/parameter_sets.rs` (see the parameter-set
  coverage section above).
- **Distributed SHA2 signing (#740).** `mpc_prf::mpc_sign_sha2`
  (semi-honest Boolean MPC with the SHA-256 / SHA-512 circuits) and
  `mpc_spdz_prf::spdz_sign_sha2` (SPDZ-authenticated) produce standard
  FIPS 205 signatures for the six `SLH-DSA-SHA2-*` parameter sets that
  verify with the unmodified `slh-dsa` verifier and are bit-identical to
  deterministic single-holder signing; the clear-text FIPS 205 SHA2 hash
  primitives and the MPC PRF/F/PRF_msg primitives are unit-tested for all
  six SHA2 sets, and active tampering in a SHA-2 compression aborts with
  `Error::MacCheckFailed`. The heavy full-signature tests are `#[ignore]`d
  (run with `--release --ignored`).
- **Networked SHA2 session scheme (`SPDZ-SHA2-MPC`, #767).** The
  `confium_tc::schemes::spdz_sha2` scheme is exercised for 2- and 3-party
  SHA-256 and SHA-512 compressions against the plain `sha2` crate's
  compression (hidden and opened digest words, tampered openings, corrupt
  MAC-share attribution for `n >= 3`, unattributable 2-party abort, malformed
  blobs, and exact round counts: 2,290/2,291 rounds for SHA-256,
  3,274/3,275 for SHA-512). The `xmss_session::SessionSponge` SHA2 mode
  chains FIPS 205 SHA2 `PRF`/`F` over `SPDZ-SHA2-MPC` sessions matching
  plaintext hashing for two and three parties and all three `n` sizes
  (16/24/32); the full `SLH-DSA-SHA2-128f` top XMSS layer and top-layer
  session signing tests are `#[ignore]`d heavy tests.
- **Measured SHA2 runs (2027-01-01, #767).** On a shared 10-core host at
  load average 250–480 (dev test profile, opt-level 3 for the hot crates)
  the `spdz_sha2` scheme unit tests passed in 22.49 s (9 tests) and the
  `xmss_session` tests in 47.77 s (7 passed, 5 ignored). Heavy `#[ignore]`
  tests that passed: `full_mpc_sign_sha2_128f_matches_single_holder_bit_for_bit`
  (1626.81 s), `spdz_pk_root_sha2_matches_the_verification_key_root`
  (753.96 s), `spdz_sha2_xmss_layer_matches_semi_honest_layer` (766.44 s)
  and `joint_entropy_dkg_sha2_128f_then_threshold_sign_and_verify`
  (693.63 s). The remaining semi-honest full-signing heavy tests
  (`SHA2-256f`, `SHA2-128s`, `SHA2-192s`, `SHA2-256s`), the SPDZ full
  signing test and the SHA2 session-layer top-tree heavy tests were not
  completed under that host's CPU starvation; the exact list and timings
  are recorded in `docs/DISTRIBUTED-FEASIBILITY.md`.
- Standard-verifier acceptance with the unmodified `slh-dsa`
  `VerifyingKey`; fewer than T shares cannot sign; tampered shares,
  duplicated share indices, mixed ceremonies, wrong parameter sets, and
  wrong-size messages are rejected with distinct error codes.
- **Transport-driven OT preprocessing (#766).**
  `confium-it/tests/ot_preprocessing_noise_e2e.rs` runs two
  `TwoPartyOtParty` state machines over a loopback `noise://` connection
  and validates the transported triples, daBits and owned-input MAC
  invariants, and (ignored heavy) a `SPDZ-KECCAK-MPC` session whose 600
  triples and 25 state lanes are generated over the same Noise connection
  against plain `keccak::f1600`.
- **Two-party OT preprocessing for SHA2 (#767).** The two-party
  OT-preprocessed SPDZ and session entry points now cover all twelve FIPS
  205 parameter sets: `spdz_xmss_layer_ot_two_party` (family filter relaxed
  to both families), `spdz_sign_sha2_internal_ot_two_party`,
  `spdz_sign_sha2_ot_two_party`,
  `SessionSponge::new_two_party_ot_for_suite` (SHAKE delegation unchanged),
  `mpc_xmss_layer_session_spdz_ot_two_party` and
  `mpc_sign_sha2_top_layer_session_spdz_ot_two_party`. Fast tests cover the
  OT sponge suite accessors and input/roster rejection for the SHA2 OT
  entry points without generating OT preprocessing. Bounded one-SHA-256-
  compression OT tests passed:
  `spdz_sha2_prf_sk_ot_two_party_matches_plaintext` in **16.28 s** (4,200
  consumed triples, 5,120 generated = 3,932,160 IKNP OTs) and
  `session_sponge_two_party_ot_sha2_prf_matches_plaintext` in **9.72 s**
  (4,200 consumed and generated = 3,225,600 IKNP OTs), both on an 18-core
  Apple M5 Max host at load average ≈ 42–50 (dev test profile, opt-level 3
  for the OT/crypto crates); each opened output matched plaintext FIPS 205
  SHA2 `PRF`. The full-scale SHA2 OT tests
  (`spdz_sign_sha2_full_ot_two_party_matches_single_holder`,
  `mpc_sign_sha2_top_layer_session_spdz_ot_two_party_verifies`) were
  **not run**: at 4,200 triples (≈ 3.23M IKNP OTs) per SHA-256 compression
  the SHA2-128f top XMSS tree (≈ 18.8M triples ≈ 14.5B OTs) is ≈ 12–17
  hours and a full SHA2-128f signature (≈ 380M triples ≈ 292B OTs)
  ≈ 10–14 days at the measured throughput; an OT-preprocessed full SHA2
  XMSS layer (`spdz_xmss_layer_ot_two_party` /
  `mpc_xmss_layer_session_spdz_ot_two_party`, ≈ 4.5k compressions per
  layer) was not run either, and is covered by the same per-hash circuits
  as the bounded tests plus the trusted-preprocessor SHA2 layer tests; see
  `docs/DISTRIBUTED-FEASIBILITY.md`.
- Share-blob format, tags, and per-set lengths for **all twelve** sets
  are exercised in the dealer unit tests without any FIPS 205
  computation.
- See `tests/threshold_signing.rs`, `tests/parameter_sets.rs`, and the
  cost note in `tests/cost_note.rs`.

## SOTA context

The literature frontier for threshold HBS is [Haystack](docs/HAYSTACK-ALIGNMENT.md) (Kelsey/Lucks/Lang) — see the alignment analysis for the trust-model comparison against this crate's control-grade construction.
