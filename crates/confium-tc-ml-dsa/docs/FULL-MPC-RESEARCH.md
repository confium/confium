# Full-MPC threshold ML-DSA: research report and prototype design

Status: research report + in-process prototype for issue #628. No
production claims, no audit. The authoritative trust model is
[SECURITY.md](../SECURITY.md).

## 1. The problem: why masked aggregation is not enough

The five-round masked-aggregation protocol (`src/sign.rs`) and the TALUS
one-round protocol (`src/talus.rs`) both require an aggregating party (in
practice: every participant, since all-to-all broadcast is used) to
reconstruct `w`, `c·s2` and `c·t0` in the clear to run the FIPS 204
checks:

```text
w1      = HighBits(w)
z       = y + c·s1
r0      = LowBits(w − c·s2)
h       = MakeHint(−c·t0, w − c·s2 + c·t0)
reject unless ‖z‖∞ < γ1 − β ∧ ‖r0‖∞ < γ2 − β ∧ wt(h) ≤ ω
```

The challenge `c` is public and multiplication by `c` is linear over
`R_q = Z_q[X]/(X^256+1)`. A participant that observes `w`, `c·s2` and
`c·t0` obtains `c·s1 = z − Σ y_i` (because `w = A·Σ y_i` is invertible for
`k ≥ l`) and then recovers `s1 = c⁻¹·(c·s1)`, `s2 = c⁻¹·(c·s2)` and
`t0 = c⁻¹·(c·t0)` with one signature. [SECURITY.md](../SECURITY.md) states
this as the *central limitation* of the current crate.

The standard threshold notion (nothing beyond the signature leaks, even
to a coalition of `T − 1` participants, and honest-majority or
dishonest-majority MPC bounds for the signing parties) requires computing
the challenge, the decomposition, the hint and the rejection predicates
**under MPC** so that no single entity ever holds `y`, `w`, `c·s2`,
`c·t0`, `r0`, or `Σ y_i`.

## 2. Literature survey

- **del Pino, Katsumata, Maller, Mouhartem, Prest and Saarinen,
  "Threshold Cryptography on Lattices" (CRYPTO 2022).** The reference
  construction for threshold lattice signatures with a *standard*
  verifier. A small honest-majority party set runs an MPC over `Z_q` that
  keeps the mask, the challenge product and the decomposition secret and
  opens only the signature fields; the rejection predicate is evaluated
  inside the MPC so the rejection bit is the only leakage. Our design
  follows the same shape: secret-share `(s1, s2, t0)`, sample the mask
  interactively, evaluate `Decompose`/`MakeHint`/norm checks in MPC, open
  `w1`, `h` and `z` only on acceptance.
- **TALUS (arXiv:2603.22109).** The one-round-online construction already
  implemented in `src/talus.rs`. It moves the mask/decomposition work into
  a message-independent offline preprocessing phase run by a trusted
  enclave, at the price of that enclave seeing `(y, w)`. TALUS is a
  latency optimisation, not a privacy improvement over the participants.
  Full-MPC and TALUS are complementary: a deployed full-MPC protocol can
  precompute its preprocessing material offline and keep the online phase
  short, and a TALUS deployment can replace its enclave with this
  protocol's offline phase.
- **NIST MPTS threshold ML-DSA evaluations.** The threshold-ML-DSA
  submissions reviewed in the NIST MPTS process all carry the same
  structure: distributed key generation (often with a trusted dealer as a
  bootstrap), a secret-shared mask, an MPC evaluation of the FIPS 204
  decomposition and rejection checks, and a standard signature output.
  The differences are the preprocessing mechanism (OT vs. homomorphic),
  the rejection-sampling strategy (abort/restart vs. rejection-free mask
  tuning) and the party count (3-party honest majority vs. `T`-of-`N`).
- **MPC building blocks.** The prototype reuses the in-process Boolean
  MPC style already used by this workspace for ML-KEM (`confium-tc-ml-kem`:
  bit-sliced 64-lane Boolean shares, `A2B` via `daBits`, `LaneBeaverPool`)
  and for SLH-DSA (`confium-tc-slh-dsa::mpc_prf`). `daBits` (random
  `(Boolean, arithmetic)` bit pairs) turn XOR-shared random bits into
  additive shares over `Z_q` in one opening, which is what makes exact
  distributed mask sampling cheap.

## 3. Threat model and security goal (prototype)

- `N ≥ T` participants each hold a Shamir share of `s1, s2, t0` (from the
  existing trusted dealer). Any qualifying subset converts its shares
  locally to additive shares by scaling with the Lagrange coefficients at
  zero (standard, non-interactive).
- Participants may be **malicious** (active corruption): the authenticated
  entry point (`mpc::sign_authenticated`) MAC-authenticates both the
  Boolean and the `Z_q` layers and aborts on tampering (identifying a
  single corrupt party for `n >= 3`); the semi-honest reference path
  (`mpc::sign`) remains for cost comparison.
- **Trusted preprocessing:** the simulator generates `daBits` and 64-lane
  Beaver triples from the OS RNG. In a deployed protocol these are
  produced by an OT-based preprocessing phase that no single party
  controls.
- **What leaves the MPC** (and is therefore public, like the signature
  itself): `w1`, the hint `h`, the response `z`, and **one acceptance bit
  per attempt** (`pass = ‖r0‖∞ < γ2−β ∧ ‖z‖∞ < γ1−β ∧ wt(h) ≤ ω`).
- **Nothing else** leaves: `y`, `w`, `c·s2`, `c·t0`, `r0`, `c·s1`, `Σ y_i`
  are never reconstructed by any participant.

## 4. Protocol (one signing attempt)

Inputs: additive shares `[s1], [s2], [t0]` over `Z_q`; public `A_hat`,
`pk`, `μ = H(tr ‖ 0x00 ‖ len(ctx) ‖ ctx ‖ M)`.

1. **Distributed exact mask.** Party `p` samples a uniform
   `z_bits`-bit string `a_p` per coefficient (`z_bits = 18` for ML-DSA-44,
   `20` for 65/87). `a = XOR_p a_p` is uniform in `[0, 2γ1)`. `daBit` B2A
   converts every bit to an additive share mod `q`; weighted summation
   gives `[a]`; `[y] = γ1 − [a]` is a sharing of a coefficient uniform in
   `[−γ1+1, γ1]`, the **exact** FIPS 204 mask distribution. (This removes
   the `√N` statistical-distance weakening documented in SECURITY.md.)
2. **`w = A·y`.** Each party evaluates `A · y_p` locally in the NTT domain.
3. **`w1 = HighBits(w)`.** `A2B` converts the additive shares of `w` to
   23-bit Boolean shares; the bit-sliced `Decompose` circuit produces
   `[HighBits(w)]` and `[LowBits(w)]`; `w1` is opened and `LowBits(w)`
   discarded. `c_tilde = H(μ ‖ w1Encode(w1))` and `c = SampleInBall(c_tilde)`
   are public.
4. **Linear shared terms** (local share arithmetic, zero communication):
   `[z] = [y] + [c·s1]`, `[r] = [w] − [c·s2]`, `[u] = [r] + [c·t0]`.
5. **Predicates in MPC.**
   - `A2B` + `Decompose` on `[r]` → `[r1]`, `[r0]`; `A2B` + `Decompose`
     on `[u]` → `[u1]`.
   - `[h] = [r1 ≠ u1]` (lane-wise OR of the XOR bit-planes).
   - `[r0 ok]`: `‖[r0]‖∞ < γ2 − β` per coefficient, AND-reduced.
   - `[z ok]`: `A2B` on `[z]`, `‖[z]‖∞ < γ1 − β` per coefficient,
     AND-reduced.
   - `[weight ok]`: the `k·N` hint bits summed by a lane-parallel adder
     tree + horizontal fold, compared with `ω`.
   - Open the single bit `pass = [r0 ok] ∧ [z ok] ∧ [weight ok]`.
6. **Reject:** return to 1 with a fresh mask (only `pass = 0` is revealed).
   **Accept:** open `z` and `h`, assemble `(c_tilde, z, h)` in the FIPS 204
   encoding, self-verify with the unmodified `ml_dsa` verifier, return.

### Why `‖r0‖∞`, `‖z‖∞` and `wt(h)` are sufficient

These are the FIPS 204 rejection conditions verbatim (Algorithm 7). When
they hold, `UseHint(h, w') == w1` is guaranteed by the correctness of
`MakeHint` and `HighBits`, and the standard verifier accepts. The
`q − 1` edge case of `Decompose` is handled inside the circuit (long
division + `r1_pre == (q−1)/(2γ2)` test, below).

## 5. Circuits

All arithmetic is over 64-lane bit-sliced `u64` words: one `SlicedBits`
plane is one `u64` per party, and its 64 bit-lanes are 64 independent
coefficients. One Beaver triple evaluates 64 lane-wise AND gates.

- **`A2B` (`a2b_64`).** Pack each party's 23-bit share into a `SlicedBits`;
  add shares pairwise with a modular ripple-carry adder (`mpc_add`: 1 AND
  per bit) and an oblivious conditional subtract of `q` (`mpc_sub_const` +
  `mpc_mux`). Two shares sum to `< 2q < 2^24`, so a 24-bit sum suffices.
- **`Decompose` (`decompose_64`).** Restoring long division of `x ∈ [0, q)`
  by `2γ2`: for `j = j_max … 0`, subtract `2γ2·2^j` obliquely and keep the
  quotient bit (`j_max = 5` for ML-DSA-44 where `(q−1)/2γ2 = 44`, `4` for
  65/87 where it is `16`). `r0 = too_high ? raw + (q − 2γ2) : raw` with
  `too_high = raw ≥ γ2 + 1`; `r1_pre = quotient + too_high`; the `q − 1`
  edge case is `2γ2·r1_pre = q − 1`, i.e. `r1_pre == (q−1)/(2γ2)`, on which
  `r1 = 0` and `r0 = r0 − 1 mod q` — identical to `poly::decompose_m`.
- **`MakeHint` (`hint_64`).** OR of the XOR bit-planes of `r1_r` and `r1_u`.
- **Norm bound (`norm_bound_64`).** `q − x = (~x) + (q + 1)` (free NOT +
  constant add), `abs = min(x, q − x)` via a secret-secret subtractor
  (`mpc_lt`), then `borrow` of `abs − bound`.
- **Reductions (`mpc_and_all_lanes`, `mpc_sum_lanes_le`).** Lane bit-planes
  are reduced across chunks with Beaver ANDs and then folded horizontally
  by shifts (`x & (x >> 32)`, …, or the adder equivalent) so that one
  `u64` lane carries the final bit/total.

### Cost model

Counted per 64-lane chunk (a triple is one 64-lane AND gate, a daBit is
one `(Boolean, arithmetic)` bit pair):

- **`A2B`** — per party after the first: 23 (adder) + 24 (sub-const) +
  23 (mux) = 70 triples.
- **`Decompose`** — 431 triples for ML-DSA-44 (6 division steps), 385 for
  ML-DSA-65/87 (5 steps).
- **Norm bound** — 23 (negate) + 23 (secret-secret compare) + 23 (mux) +
  23 (compare) = 92 triples.
- **Hint** — 5 triples for ML-DSA-44 (`w1` 6 bits), 3 for 65/87 (4 bits).
- **Reductions** — 16–32 chunk ANDs, 6 horizontal folds, hint-weight
  adder tree and compare: ≈ 160–190 triples total.

Measured end-to-end by the `full_mpc_cost_is_within_the_documented_budget`
test (triples are exact; `n` is the number of participating parties):

| Parameter set | chunks (`k`, `l`) | triples/attempt | daBits/attempt | measured |
|---|---:|---:|---:|---|
| ML-DSA-44 | 16, 16 | 28,318 (`n=2`), +4,480 per extra party | 18,432 | 28,318 |
| ML-DSA-65 | 24, 20 | 38,441 (`n=2`) | 25,600 | 38,441 |
| ML-DSA-87 | 32, 28 | 60,128 (`n=3`) | 35,840 | 60,128 |

At `n = 3` parties a triple is 64 bytes, so one attempt needs ≈ 2–4 MB of
preprocessing material — trivial in-process, and small enough that the
offline/online split of a deployed protocol is dominated by preprocessing
*communication*, not by storage. The number of attempts is the standard
FIPS 204 rejection rate: the cost test observed 20–28 attempts over four
signatures per parameter set (5–7 per signature), consistent with the
nominal FIPS 204 rates. Rejected attempts cost the same as accepted ones,
so expected work is `E[attempts] ×` the table.

## 6. Complexity boundary: what the prototype does and does not achieve

Implemented in `src/mpc/`:

- Exact distributed mask sampling with the FIPS 204 distribution
  (`sample_mask_shares`, using `daBit` B2A).
- `A2B`, `Decompose`, `MakeHint`, norm-bound and hint-weight circuits
  over `q = 8380417` for both moduli (`2γ2 = (q−1)/44` and `(q−1)/16`).
- A full FIPS 204 signing driver whose only public outputs are `w1`, `h`,
  `z` and one acceptance bit, with end-to-end `ml_dsa` verification.

Not implemented (deliberately out of scope for the research prototype):

1. **Network distribution.** All shares are in one process; "opening" is
   an XOR-sum. A network protocol must exchange one message per AND layer
   and synchronize rounds (the circuits batch naturally, but the round
   count of a full attempt is in the hundreds before batching).
2. **Active security (in-process complete).** `mpc::sign_authenticated`
   runs the Boolean layer on the shared SPDZ/TinyOT `GF(2^64)` MAC layer
   (`confium_tc_core::boolean_mpc::spdz`): every gate and opening is
   MAC-authenticated under a secret-shared key, each opening phase ends
   with a Fiat-Shamir batch MAC check, and tampering aborts with
   `Error::MacCheckFailed { parties }` (soundness 2^-64). MAC shares are
   degree-1 Shamir/Reed-Solomon evaluations, so a single corrupt MAC share
   is identified for `n >= 3`; a corrupted opened value or `n = 2` aborts
   with an empty party list. The `Z_q`
   additive shares (key shares, mask shares, `w = A·y`, linear `z`/`r`/`u`
   arithmetic, the final `z` opening) are authenticated with the SPDZ
   `Z_q` MAC layer (`confium_tc_core::boolean_mpc::zq_spdz`) with the same
   degree-1 RS MAC sharing, and every
   `A2B` conversion is daBit-based with authenticated daBits (22-bit
   Boolean mask `r`, MAC-checked `c = x − r`, authenticated adder) linking
   the arithmetic and Boolean domains. Preprocessing is still OS-random
   (trusted preprocessor).
3. **Distributed preprocessing.** `daBits` and triples are OS-random in
   the simulator; a deployed protocol needs OT-extension-based generation
   and a correlated-randomness check.
4. **Distributed key generation (dealer-less VSS wired in).**
   `mpc::dkg::derive_t_from_s1_s2` evaluates `t = A·s1 + s2` inside the
   full-MPC pipeline: authenticated `Z_q` shares → `A2B` → bit-sliced FIPS 204
   `Power2Round` → opens **only** `t1` (matches the public key) and returns
   additive shares of `t0` via the authenticated daBit B2A conversion.
   The dealer-less Feldman VSS ceremony now feeds the full-MPC path:
   `dkg_dealerless::run_dealerless_mpc_dkg_inprocess` returns Shamir
   `(s1, s2)` shares (`MpcDkgShare`), and `mpc::keys_from_dealerless_dkg`
   scales a qualifying subset by its Lagrange coefficients, runs the MPC
   derivation for `t0`, checks the opened `t1` against the DKG public key,
   and returns `MpcKeyShare`s ready for `mpc::sign_authenticated`.
   The SLH-DSA `PK.root` analogue is `mpc_spdz_prf::spdz_pk_root`.
5. **Formal proof and constant time.** No UC/simulation proof; the
   circuits branch on public lengths only, but the simulator is not
   constant-time or hardened.
6. **Rejection leakage beyond one bit.** The acceptance bit is public;
   over many attempts this leaks the standard abort statistics (the
   published constructions have the same property). No attempt is spent on
   proving that a single bit is all that leaks, nor on rejection-free mask
   tuning that would avoid retries.
7. **Preprocessing-layer deduplication (done).** The 64-lane Beaver pool
   and the SPDZ `GF(2^64)` authenticated-lane layer are one shared module
   (`confium_tc_core::boolean_mpc`, re-exported by `confium-tc`), used by
   ML-KEM, ML-DSA and available to SLH-DSA (#676, #678).

## 7. Staged plan toward a deployable protocol

1. **This prototype** — circuits, driver, end-to-end tests, documentation. (#628) — **done**
2. **Shared Boolean-MPC layer** — one `boolean_mpc` module (pool +
   SPDZ authenticated lanes) used by ML-KEM, ML-DSA and SLH-DSA (#676,
   #678) — **done**. The round-counting driver that turns the in-process
   simulator into a networked session on the `confium-tc-core` session
   registry is **done for full-MPC signing** (`mpc::network`, #663):
   `Full-MPC-ML-DSA-44/65/87` are registered `Signature` schemes that run
   the same circuits round by round — one session per FIPS 204 signing
   attempt, one framework round per AND-gate batch, opening batch and
   batch MAC check, with per-party shares only (no participant holds any
   other party's share). `mpc::network::sign_networked` drives the
   rejection loop over the framework session engine with fresh
   preprocessing per attempt (`mpc::network::preprocess_attempt`) and
   returns a standard signature verified by the unmodified `ml_dsa`
   verifier; the Boolean and `Z_q` batch checks identify a single
   corrupt party for `n >= 3` (`mac_abort_code` scheme error codes). The
   session round counter was widened from `u8` to `u32` for the ≈ 17k
   rounds per ML-DSA-44 attempt; a full attempt is ≈ 1.8 s wall over the
   in-process framework driver (three worker threads). Wiring the
   per-exchange driver to `confium-net-noise` (as the `SPDZ-KECCAK-MPC`
   session e2e test does) is still open.
3. **Active security** — SPDZ MAC shares over `GF(2^64)` for the Boolean
   layer and SPDZ `Z_q` MACs for the additive shares: **done in-process**
   as `mpc::sign_authenticated` (#663) with authenticated daBits linking
   the two domains, a batch MAC check after every opening phase, abort on
   tampering and degree-1 Shamir/RS cheater identification (`n >= 3`) —
   **done**.
4. **Distributed preprocessing** — OT-extension-based triple/daBit
   generation; offline phase can be shared with TALUS presignature
   generation. **In progress**: `confium_tc_core::boolean_mpc::ot` now
   provides a real OT stack — Chou–Orlandi base OT (P-256), IKNP OT
   extension (κ = 128, serializable four-round messages with the ALSZ15
   malicious-receiver consistency check over all column pairs — round-based
   instances require at least κ extended OTs so the statistical `u`-column
   distinctness check never rejects an honest receiver, shorter requests are
   padded — exercised over the `confium-net-noise` transport), COT/ROT, two-party semi-honest
   64-lane Beaver triple and daBit generation, COT-based authenticated bits,
   and OT-based authenticated AND gates / 64-lane triples matching the
   `SpdzContext` degree-1 MAC layout — consumed through
   `SpdzContext::from_preprocessed_two_party` instead of the OS-RNG
   generator (which stays as the trusted mode for the in-process
   simulators; the n-party `ot_n` bundle covers `n >= 3` below) — and
   OT-generated authenticated daBits valid in both MAC domains
   (`authenticated_dabits_two_party`, consumed through
   `ZqContext::from_preprocessed_two_party` / `SpdzContext`, two parties).
   `ot::preprocess_two_party` produces the complete two-party bundle under
   one shared Boolean [`AuthKey`] and `Z_q` key pair — 64-lane triples,
   daBits in both domains, and the matching `SpdzContext` / `ZqContext`
   alpha shares (`spdz_context()` / `zq_context()`), i.e. one consistent
   distributed-preprocessing run instead of per-primitive fresh keys. The
   arithmetic layer consumes OT-generated daBits through
   `AuthDaBitSource::Ot` (the `fresh_auth_dabits` seam, covered by an
   A2B/B2A round-trip test over the bundle's daBits); the workspace dev
   profile builds the P-256 base-OT crates with `opt-level = 3` so the OT
   tests run in seconds.
   The IKNP exchange is also exposed as a registry-registered
   `SessionImpl` setup scheme (`OT-Preprocessing-2PC`, 5 framework rounds,
   serde JSON payloads) in `confium-tc`. `SpdzContext::generate_distributed_two_party`
   is the distributed two-party constructor (the OS-RNG `generate` remains the
   trusted mode for the in-process simulators; `ot_n::preprocess_n_party`
   is the distributed `n >= 3` constructor).
   The online Boolean layer has its first registry-registered piece: the
   3-round `SPDZ-AND-2PC` setup session (`confium-tc`) executes one
   degree-1-MAC-authenticated 64-lane SPDZ AND gate over the session round
   engine — masked opening `d = x ⊕ a`, `e = y ⊕ b`, then a Fiat-Shamir
   batch MAC contribution checked by the degree-1 relation
   `σ₁ = 2·σ₀` — and is exercised end to end over `confium-net-noise`
   (`confium-it/tests/spdz_and_layer_noise_e2e.rs`).
   The same round engine now carries a full active-secure Keccak
   permutation: the `SPDZ-KECCAK-MPC` setup session (`confium-tc`)
   executes one SPDZ-authenticated `Keccak-f[1600]` across `n >= 2`
   parties in 26 framework rounds (one 400-byte opening broadcast per
   Keccak round, then the batch MAC-check share and verification rounds),
   aborts on tampering and identifies a corrupted MAC share for `n >= 3`
   (exercised in-process for 2/3 parties and end to end over
   `confium-net-noise` against plain `keccak::f1600`); it uses the same
   Fiat-Shamir MAC-check derivation as `SpdzContext::verify_mac_batch`.
   A one-byte session message may request opening the first `k` output
   lanes through the MAC-checked opening path (27 rounds; the noise e2e
   opens a 16-byte single-block SHAKE256 digest).
   `spdz::trusted_preprocessing` / `spdz::share_lanes_trusted` expose the
   trusted-dealer input seam for session blobs.
   The n-party (`n >= 3`) path now exists in
   `confium_tc_core::boolean_mpc::ot_n`: `ot_n::preprocess_n_party`
   generates authenticated 64-lane Boolean triples and daBits in both MAC
   domains from the same pairwise OT stack (TinyOT-style pairwise-COT bits,
   GMW/OT-based AND, prefix-XOR OT bit-to-arithmetic conversion, committed
   additive-to-degree-1 resharing), consumed through
   `SpdzContext::from_preprocessed` / `ZqContext::from_preprocessed`, with
   identifiable abort (ALSZ15 IKNP receiver rejection, degree-1 RS cheater
   identification, resharing dispute resolution). It is an in-process
   simulator: resharing evaluations assume pairwise authenticated private
   channels, the degree-1 Shamir MAC layout hides the key from one corrupt
   party only, the additive phase is checked before resharing (the additive
   Boolean/`Z_q` MAC relations and AND value relation must hold) and a
   deviating additive-phase party is identified from the pairwise-transcript
   dispute evidence while a corrupted bundle consumed online still aborts
   with `parties: []`, and soundness rests on the pre-reshare check plus the
   online batch MAC check (no separate sacrifice check).
   **Two-party OT wiring (#739) — done.** `ot::TwoPartyOtPreprocessor` is a
   streaming two-party OT source under one Boolean `AuthKey` and one `Z_q`
   key pair: it generates 64-lane authenticated triples, both-domain daBits
   and OT-authenticated owned inputs (`Z_q` input rows via fresh OT daBits +
   public one-time-padded difference; Boolean owned lanes via COT
   authenticated bits) in bounded batches on demand.
   `SpdzContext::from_two_party_ot` / `from_two_party_ot_with_key` build a
   streaming context that refills its triple pool from OT lazily
   (`ensure_triples`) and uses OT input sharing instead of the dealer's
   `alpha`. `mpc::network::preprocess_attempt_ot_two_party` builds the same
   `PartyBlob` attempt format from that source, and
   `mpc::network::sign_networked` selects it whenever the roster has exactly
   two participants.
   **n-party OT wiring (#765) — done.**
   `mpc::network::preprocess_attempt_ot_n_party` (and the dispatching
   `preprocess_attempt_ot` for any `n >= 2`) builds the same `PartyBlob`
   format from `ot_n::preprocess_n_party`: the reshared triples map directly
   to `AuthLaneBeaverShare` rows, the single-bit daBits are repacked into
   the blob's plane/arithmetic batch layout, the owners' key-share rows are
   authenticated under the bundle's `Z_q` key via
   `ZqContext::from_preprocessed` + `authenticate_owned_many`, and the
   per-party alpha shares are the bundle's degree-1 Shamir shares.
   `sign_networked` now selects OT preprocessing for every party count; the
   trusted-dealer `preprocess_attempt` remains an explicit test seam (and
   the `tampered_blobs` fixture). Internally `ot_n` runs long pairwise
   exchanges in independent IKNP chunks across worker threads and batches
   OS-RNG reads for masks and resharing slopes, so transient buffers stay
   bounded. The IKNP `mask`/`decrypt` passes were moved to
   transposed per-OT words and the ALSZ15 check hashes stream the column
   XORs, so full-attempt OT triple generation stays linear with bounded
   buffers. Costs: an ML-DSA-44 attempt draws ≈ 28k 64-lane triples
   (≈ 21.5M IKNP OTs) plus ≈ 109k daBits (≈ 0.5M OTs) plus ≈ 6k owned `Z_q`
   key coefficients (≈ 0.7M OTs) for two parties, and ≈ 33k triples plus
   ≈ 109k daBits (≈ 50M IKNP OTs over the six ordered party pairs) for three
   parties; the full two-party and three-party networked signing tests are
   `#[ignore]` heavy (`networked_two_party_signing_from_ot_preprocessing`,
   `networked_three_party_signing_from_ot_preprocessing`).
   Measured: the two-party test passed in **583.93 s** on a shared 10-core
   host at load average ≈ 230–350 (dev test profile, opt-level 3 for
   `confium-tc-core` / `confium-tc` / `confium-tc-ml-dsa` / P-256 / SHAKE /
   SHA3; triple chunks generated across up to 8 worker threads), producing
   a standard FIPS 204 signature accepted by the unmodified `ml_dsa`
   verifier.
   Remaining: a network transport for the OT rounds in the streaming
   drivers — the two-party protocol is exposed per party in
   `boolean_mpc::ot_transport` (`TwoPartyOtParty` / `TwoPartyOtMessage`
   over any `OtRoundChannel`) and exercised over `confium-net-noise`
   (#766), with wiring it into the in-process consumers still open, while
   the n-party pairwise OT messages and the additive-phase dispute
   transcript have no transport yet — and OT-based owned-input
   authentication for `n >= 3` (the key rows still draw random slopes from
   the OS RNG under the distributed `Z_q` key).
5. **DKG + audit** — the dealer-less VSS shares are wired into the
   `t1 = A·s1 + s2` derivation (`keys_from_dealerless_dkg`), so the
   full-MPC signing path runs without a trusted dealer. The DKG hardening
   questions are settled by construction (#743): the round-4 Module-LWE
   Feldman commitment checks run locally per party on its own received
   shares against the public commitments (`round4_verify_aggregate`, also
   executed by the MPC finalizer `round4_verify_and_finalize_mpc`) before
   any MPC key derivation is accepted — no share is opened, so the check
   does not need to run inside the MPC circuit; and `rho` is public key
   material by design (FIPS 204 `pk = rho ‖ t1`; committed in round 1,
   revealed in round 2, checked in round 3, then folded public-coin into
   `ExpandA`), so sampling it in the clear reveals nothing beyond `pk`.
   Remaining: external review before any production claim (see the RNP
   scope statement in SECURITY.md).

## 8. Relationship to the other threshold ML-DSA modes in this crate

| Mode | Online rounds | Privacy from participants | Preprocessing assumption |
|---|---|---|---|
| `sign.rs` (5-round masked aggregation) | 5 | none (`w`, `c·s2`, `c·t0` visible) | none |
| `talus.rs` (TALUS one-round) | 1 | none beyond the enclave boundary | trusted offline enclave sees `(y, w)` |
| `mpc/` (this prototype) | 1 per AND layer (in-process simulator) | yes — nothing but `w1`, `h`, `z`, one bit | trusted `daBits`+triples preprocessor (`sign` semi-honest; `sign_authenticated` SPDZ-authenticated Boolean and `Z_q` layers, abort on tamper) |

The three are complementary: `mpc/` is the privacy-preserving path, TALUS
is the low-latency path, and the masked-aggregation protocol remains the
scaffold that established the FIPS 204 plumbing.
