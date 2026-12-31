# Security notes — `confium-tc-ml-dsa`

**Status: research prototype. No production claims. Not audited. Do not
deploy this crate as a production threshold signer, and do not use it for
RNP release signing.**

This document states the assumptions the implementation relies on, the
leakage its protocol design produces, and where it differs from the
published threshold-lattice literature. It is the authoritative caveat
for the `Threshold-ML-DSA-44/65/87` and `Threshold-ML-DSA-*-DEALER`
registered schemes.

## What is implemented

- Dealer-based sharing of an **existing expanded** ML-DSA key
  (`rho ‖ K ‖ tr ‖ s1 ‖ s2 ‖ t0`): coefficient-wise Shamir shares of
  s1, s2 and t0 over Z_q, per-party hash commitments, and the unchanged
  standard ML-DSA public key `pk = rho ‖ t1`, where `t = A·s1 + s2`.
- Five-round T-of-N aggregation producing a standard FIPS 204 signature
  `(c̃, z, h)` in the FIPS 204 §7.2 encoding, verified before emission
  with the unmodified `ml_dsa` crate
  (`ml_dsa::VerifyingKey::<P>::verify`).
- Restart-on-rejection with fresh masks, and an in-session
  self-verification against the aggregate public key before the result
  is emitted.
- **TALUS one-round-online signing (`talus`)**: offline BCC-filtered
  presignatures (`||LowBits(A·y)||_∞ < γ₂ − β`), single-use non-`Clone`
  `PresignatureShare`, single online signing round `z_i = y_i + c·s1_i`,
  public hint derivation, verified under unmodified `ml_dsa`.
- **Full-MPC signing prototype (`mpc`, #628)**: in-process Boolean-MPC
  evaluation of FIPS 204 signing that keeps `y`, `w`, `c·s2`, `c·t0`,
  `r0`, `c·s1` and `Σ y_i` secret-shared and opens only the public
  signature fields (`w1`, `h`, `z`) plus one acceptance bit per attempt.
  See "Full-MPC signing prototype" below and
  `docs/FULL-MPC-RESEARCH.md`.
- **Dealer-less Module-LWE Feldman VSS DKG (`dkg_dealerless`)**: removes
  the trusted dealer from ML-DSA-44/65/87 key generation via commit-reveal
  `rho`, local small `(s1_i, s2_i)` sampling in `[-1, 1]`, NTT-domain
  Feldman commitments `C_{i, m} = A·a_{i, m} + b_{i, m}` with identifiable
  abort on Byzantine shares, outputting `TalusKeyShare`s directly
  consumable by `talus::sign_one_round`. Round 4 verifies every peer's
  Module-LWE Feldman equation locally on the party's own received shares
  against the public commitments before the shares enter the full-MPC key
  derivation (`keys_from_dealerless_dkg`; `round4_verify_and_finalize_mpc`
  identifies a failing peer). `rho` is public key material by FIPS 204
  (`pk = rho ‖ t1`) and is derived public-coin from the round-1
  commitments and round-2 reveals, so it is opened by design.
- Zeroization of secret state on drop and on `SessionImpl::destroy`.

## Trust model and assumptions

1. **The dealer is trusted and air-gapped.** It holds the expanded
   signing key, distributes shares, and is assumed to zeroize its copy.
   The crate zeroizes every parsed copy of the key material, but the
   caller owns its input buffer (use
   `confium_tc_ml_dsa::inprocess::zeroize_expanded_key`). The dealer is
   modelled as roster slot 0 in the registered `*-DEALER` schemes.
2. **Share distribution is integrity-protected, not verifiable.** Each
   share blob carries a SHAKE256 commitment over its material and the
   dealer publishes the commitment list plus a digest. A tampered blob
   fails to parse. A party cannot, however, check that its share is
   consistent with the other parties' shares (there is no VSS/Feldman
   commitment scheme over Z_q here). A malicious dealer can hand out
   inconsistent shares; the first signing ceremony then fails the final
   verification. This is *detectable*, not *preventable*, and differs
   from VSS-based DKG protocols.
3. **The session transport is authenticated and private in
   deployment.** The framework's messages are plaintext in the
   in-process driver. Directed share delivery in the dealer ceremony is
   confidential only if the transport is.
4. **All participants compute the aggregate** (all-to-all broadcast).
   There is no separate trusted coordinator; every participating
   session performs the same aggregation computation. Statements about
   "the coordinator" below therefore apply to every participant.
5. **Randomness comes from the OS** (`getrandom`). There is no
   deterministic nonce derivation (unlike RFC 9591's H3 in FROST);
   repeated mask reuse never happens in the protocol as written, but an
   RNG failure or fork-safety bug in the caller's environment would be
   catastrophic for a threshold lattice signer just as for single-party
   ML-DSA.
6. **Parameter sets are the FIPS 204 sets verbatim.** The mask bound is
   scaled (see below); the signature encoding is not.

## What the transcript hides

Individual secrets are never transmitted:

- Individual shares s1_i, s2_i, t0_i never leave a party.
- Individual masks y_i never leave a party.
- Every secret-dependent transmission is a vector of polynomials
  masked by a uniform one-time pad over Z_q (samples from SHAKE256 with
  rejection sampling), and the pads cancel exactly in the aggregate
  because the participant with the lowest x-coordinate (the
  *canceller*) uses the negated sum of the others' pads.
- Seeds are bound by SHAKE256 commitments in round 1 and revealed in
  round 2; a participant that deviates from its commitment is detected
  and the ceremony aborts (`InvalidCommitment`).

## What the transcript reveals — the central limitation

The FIPS 204 checks and the signature itself require aggregate values,
and in this architecture those aggregates are visible to every
participant:

| Value | How it becomes visible | Consequence |
|---|---|---|
| `w = A·Σ y_i` | sum of the round-3 masked `A·y_i` shares | linear image of the aggregate mask |
| `z = Σ y_i + c·s1` | final signature (public) and sum of round-4 shares | public in the signature |
| `c·s2` | sum of the round-4 `λ_i·c·s2_i` shares (needed for `r0`) | direct multiple of a secret vector |
| `c·t0` | sum of the round-4 `λ_i·c·t0_i` shares (needed for the hint) | direct multiple of a secret vector |
| `r0 = LowBits(w − c·s2)`, hint `h` | computed in the aggregator; `h` is public | range information about `c·s2` |

The challenge `c = SampleInBall(c̃)` is public (derivable from the
signature), and multiplication by `c` is linear over `R_q =
Z_q[X]/(X^256+1)`. Therefore a participant that performs the
aggregation can compute:

```text
c·s1 = z − Σ y_i        (Σ y_i is recoverable from w for k ≥ l,
                         which holds for all three parameter sets)
c·s2 = Σ λ_i·c·s2_i     (revealed for the r0 check)
c·t0 = Σ λ_i·c·t0_i     (revealed for the hint check)
```

and then recover the long-term secrets by multiplying with `c⁻¹` in
`R_q` (generically invertible; `q ≡ 1 mod 512`, so `X^256 + 1` splits
completely and the NTT is invertible pointwise). **One signature is
sufficient for a participant to recover s1, s2 and t0.** Even without
inverting `c`, the leaked multiples are devastating: the *norms* of
`c·s2` and `c·t0` are checked and the hint exposes per-coefficient
comparisons.

Consequently:

- The construction protects key material **at rest** and against a
  party that holds a share but does **not** participate in an
  aggregation. It distributes custody and availability, but it does
  **not** provide signing privacy against any participant of a signing
  ceremony.
- Any deployment that needs the standard threshold-security notion
  (nothing beyond the signature leaks, even to a curious coalition)
  must compute the challenge, the `r0`/hint checks, and the rejection
  decisions under MPC so that no single entity sees `w`, `c·s2`,
  `c·t0`, or `Σ y_i`. That is a substantially larger protocol and is
  explicitly out of scope for this prototype.

This limitation is inherited from the task-shaped protocol in which a
single "coordinator" derives `w`, `r0` and the hint; the TODO
(`TODO.pqc/04-threshold-ml-dsa.md`) flagged the hint computation as an
open question for exactly this reason.

## Full-MPC signing prototype (`mpc`, #628)

`src/mpc/` is a research prototype of the full-MPC protocol that removes
the central limitation above for the signing phase. The additive shares
of `s1`, `s2`, `t0` are never combined in the clear:

- **What it computes.** The exact FIPS 204 mask distribution
  (`y ∈ [−γ1+1, γ1]`) is sampled *distributedly*: each party contributes a
  uniform XOR share, `daBit` B2A turns the bits into additive shares, and
  `y = γ1 − a` is shared. `w = A·y` is evaluated locally per share;
  `A2B` + a bit-sliced `Decompose` circuit produce `w1 = HighBits(w)`
  (opened, as in any signature); `z = y + c·s1`, `r = w − c·s2`,
  `u = r + c·t0` stay shared; `MakeHint`, `‖LowBits(r)‖∞ < γ2 − β`,
  `‖z‖∞ < γ1 − β` and `wt(h) ≤ ω` are evaluated as Boolean circuits and
  combined with a Boolean AND; only the single acceptance bit is opened.
  On acceptance `z` and
  `h` are opened, the standard signature is assembled, and it is verified
  with the unmodified `ml_dsa` verifier. The mask distribution is the
  exact FIPS 204 distribution, so the `√N` statistical-distance
  weakening above does not apply to this mode.
- **What leaves the MPC.** `w1`, `h`, `z` (public signature fields) and
  one acceptance bit per attempt (the standard abort statistics of
  threshold Dilithium). No participant ever holds `y`, `w`, `c·s2`,
  `c·t0`, `r0`, `c·s1` or `Σ y_i`; `h` and `z` are opened only after the
  acceptance bit is 1.
- **Trust model of the prototype.** It is an **in-process simulator**:
  all parties' shares live in one process, `daBits` and 64-lane Beaver
  triples are generated from the OS RNG (the simulator plays the trusted
  preprocessor), and "opening" is an XOR-sum rather than a network
  exchange. It is not distributed, not constant-time, and has no formal
  proof or audit.
- **Semi-honest vs. actively secure entry points.** `mpc::sign` is the
  semi-honest XOR-sharing reference path. `mpc::sign_authenticated` runs
  the identical circuits on the shared SPDZ/TinyOT `GF(2^64)` layer
  (`confium_tc_core::boolean_mpc::spdz`): every Boolean gate and opening
  is MAC-authenticated under a secret-shared key `[alpha]`, each opening
  phase is followed by a Fiat-Shamir batch MAC check, and any active
  tampering aborts with `Error::MacCheckFailed` (soundness 2^-64). It
  also authenticates the `Z_q` additive-share layer with the SPDZ `Z_q`
  MAC layer (`confium_tc_core::boolean_mpc::zq_spdz`): key shares, the
  mask shares, `w = A·y`, the linear `z`/`r`/`u` share arithmetic and the
  final `z` opening carry `[alpha_q]` MACs, and every `A2B` conversion
  uses authenticated daBits (random 22-bit Boolean mask `r`, opened and
  Z_q-MAC-checked `c = x − r`, then an authenticated bit-sliced adder) so
  the Boolean and arithmetic readings of every converted value are
  consistent. Both MAC layers share MACs as degree-1 Shamir/Reed-Solomon
  evaluations at public points (`x_p = p + 1`), so a failed batch check
  identifies a single corrupt MAC share for `n >= 3` and reports the
  offending party indices in `Error::MacCheckFailed { parties }` (an empty
  list when the fault cannot be attributed, e.g. a corrupted opened value
  or `n = 2`). The in-process simulator's default preprocessing (MAC keys,
  Beaver triples and daBits) comes from the OS RNG (trusted preprocessor);
  the two-party OT paths below remove that assumption.
- **n-party OT preprocessing (`boolean_mpc::ot_n`, #738, wired in
  #765).**
  `confium_tc_core::boolean_mpc::ot_n::preprocess_n_party` generates
  n-party (`n >= 3`) authenticated 64-lane Boolean Beaver triples and
  authenticated daBits in both the Boolean `GF(2^64)` and `Z_q` degree-1
  Shamir MAC layouts from the existing pairwise OT stack only
  (Chou–Orlandi base OT over P-256, IKNP OT extension with the ALSZ15
  malicious-receiver consistency check, COT/ROT): TinyOT-style n-party
  bits and GMW/OT-based Boolean AND with `[αa]·b` MAC shares, a
  prefix-XOR OT bit-to-arithmetic conversion for the daBits' `Z_q` value
  and MAC shares, and a committed additive-to-degree-1 resharing into the
  `SpdzContext` / `ZqContext` layouts. Active cheating is detected with
  identifiable abort where the layout allows: an IKNP receiver rejected
  by the sender's ALSZ15 check is named (`NPartyOtError::Abort
  { parties }`), a single corrupt final MAC share is located by the
  degree-1 Reed-Solomon MAC check (`MacCheckFailed { parties }` /
  `ZqMacCheckFailed { parties }`), and a dishonest resharer is resolved
  from the resharing commitments and openings
  (`resolve_reshare_dispute`); the generator runs that transcript check
  before exporting a bundle (and `NPartyPreprocessing::dispute_resharing`
  re-checks a bundle), so a resharing cheat is named before the material
  leaves preprocessing. A **pre-reshare consistency check** runs
  before any resharing or consumption: the additive Boolean and `Z_q`
  MAC relations and the AND value relation must hold. A party deviating
  in the additive/OT phase (e.g. using OT choices other than its declared
  value shares) is identified through the additive dispute evidence — the
  simulator compares each receiver's opened OT choice bits with its
  declared value shares, the pairwise transcript opening a deployed
  protocol obtains from the sender masks and receiver messages — and
  aborts with `NPartyOtError::Abort { parties }` / `MacCheckFailed
  { parties }` before the material is reshared. Caveats: the module is
  an in-process simulator (pairwise authenticated private channels are
  assumed for the resharing evaluations and IKNP rounds; the additive
  dispute is resolved from the simulator's views); the degree-1 Shamir
  layout hides the key from one corrupt party, not from colluding pairs;
  a corrupted bundle that is nevertheless consumed (every reshared share
  on a line with the wrong constant term) still aborts unattributably
  (`parties: []`), since attributing it needs the additive-phase
  transcript opening through a dispute round; and soundness rests on the
  pre-reshare check plus the online batch MAC check when the material is
  consumed (there is no separate preprocessing sacrifice check).
- **Networked session scheme (`mpc::network`, #663).**
  `Full-MPC-ML-DSA-44/65/87` are registry-registered `Signature` schemes
  that run the same full-MPC circuits round by round over the framework
  session engine: each participant holds only its own share of every wire,
  and every AND-gate batch, opening batch and batch MAC check is one
  framework round of broadcast messages. One session is one FIPS 204
  signing attempt (result `0x01 ‖ signature` on acceptance, `0x00` on
  rejection); `mpc::network::sign_networked` drives the rejection loop
  with fresh preprocessing per attempt and returns a standard signature
  verified by the unmodified `ml_dsa` verifier. Boolean and `Z_q` batch
  MAC checks reveal one Fiat-Shamir contribution `σ_p` per party and check
  the degree-1 line through the origin, identifying a single corrupt MAC
  share for `n >= 3` (scheme error code `mac_abort_code`, decoded by
  `error::mac_check_failed_parties`); corrupted opened values and `n = 2`
  abort unattributed.
- **Two-party OT preprocessing for the networked scheme (#739).**
  For a **two-party** roster `mpc::network::sign_networked` (and the
  exported `mpc::network::preprocess_attempt_ot_two_party`) no longer uses
  the trusted dealer: every per-attempt blob is generated by the two-party
  OT stack (`confium_tc::boolean_mpc::ot`: Chou–Orlandi base OT over
  P-256, IKNP extension with the ALSZ15 malicious-receiver consistency
  check, COT, and OT-based authenticated AND/triple and daBit generation)
  through the streaming `ot::TwoPartyOtPreprocessor`:
  - the per-attempt 64-lane authenticated Beaver triples are drawn from
    OT in bounded batches (`OT_TRIPLE_BATCH` words per refill);
  - the daBit batches are OT-generated authenticated daBits valid in both
    MAC domains, repacked into the blob's plane/arithmetic layout;
  - the owners' key-share input rows are OT-authenticated `Z_q` inputs
    (fresh OT daBits + the owner's public one-time-padded difference),
    authenticated under the same `Z_q` key;
  - the per-party `alpha` shares are the two parties' own OT key shares
    (`α = Δ0 ⊕ Δ1`, `α_q = Δ0 + Δ1`); no plaintext global `alpha` is
    formed as a secret known to one party.
  The blob format is unchanged (`PartyBlob` / `encode_party_blob`), so the
  session scheme, MAC checks and corrupt-party attribution are identical.
  Caveats: this is still an **in-process simulation** of the two-party OT
  protocol (both parties' OT views are computed in one process, exactly
  like the rest of `boolean_mpc::ot`; the per-party transport-driven
  protocol in `boolean_mpc::ot_transport`, #766, exposes the IKNP/base-OT
  round messages and owned-input openings over any `OtRoundChannel` and is
  exercised over `confium-net-noise` in `confium-it`, but this driver still
  consumes the in-process source), the OT layer has no external audit, and
  the OT preprocessing cost is offline-heavy (an ML-DSA-44 attempt draws
  ≈ 28k 64-lane triples ≈ 21.5M IKNP OTs plus ≈ 109k daBits ≈ 0.5M OTs;
  see `docs/FULL-MPC-RESEARCH.md` §7 for measured timings).
- **n-party OT preprocessing for the networked scheme (#765).**
  For a roster of **three or more** participants `mpc::network::sign_networked`
  (and the exported `mpc::network::preprocess_attempt_ot_n_party`, or
  `preprocess_attempt_ot` for any `n >= 2`) no longer uses the trusted
  dealer either: every per-attempt blob is generated by
  `boolean_mpc::ot_n::preprocess_n_party` and packed by
  `pack_ot_n_party_blobs`, which maps the bundle into the same
  `PartyBlob` / `encode_party_blob` format:
  - the per-party 64-lane Boolean Beaver triples are the bundle's
    `AuthLaneBeaverShare` rows (degree-1 Shamir MAC shares under one
    `GF(2^64)` key);
  - the bundle's single-bit authenticated daBits (Boolean + `Z_q`) are
    repacked into the blob's plane/arithmetic batch layout;
  - the owners' key-share input rows are authenticated under the same
    OT-derived `Z_q` key via `ZqContext::from_preprocessed` +
    `authenticate_owned_many` (fresh random slopes from the OS RNG under
    the distributed key — not a trusted dealer key);
  - the per-party `alpha` shares are the bundle's degree-1 Shamir shares.
  `sign_networked` therefore uses OT preprocessing for every party count
  (`n == 2` two-party OT, `n >= 3` n-party OT); the trusted-dealer
  `preprocess_attempt` is an explicit test seam and is not selected by
  the driver. Caveats: the n-party OT module is an in-process simulator
  (pairwise OT rounds are not transported over the network yet), the
  degree-1 Shamir MAC layout protects against one corrupt party rather
  than colluding pairs, the key-row authentication samples slopes from
  the OS RNG under the distributed `Z_q` key (no OT-based owned-input
  sharing for `n >= 3` yet), and the n-party OT cost is offline-heavy
  (≈ 33k triples and ≈ 109k daBits per ML-DSA-44 attempt, ≈ 50M IKNP OTs
  over all ordered party pairs; the heavy e2e test is `#[ignore]`).
- **What a deployed protocol still needs.** Transporting the OT rounds
  in the streaming drivers: the two-party per-party transport protocol
  (`boolean_mpc::ot_transport`, #766 — exercised over `confium-net-noise`)
  still needs wiring into the streaming consumers, and the n-party pairwise
  OT messages and the additive-phase dispute transcript have no transport
  yet; full-MPC DKG integration, an OT-based `n >= 3` owned-input
  authentication path (replacing the OS-RNG-slope key rows), constant-time
  hardening and external review; the staged plan is in
  `docs/FULL-MPC-RESEARCH.md` §7.
- **Status.** Research prototype for #628; active security for the Boolean
  and `Z_q` layers (`sign_authenticated`), the networked framework
  session scheme (`mpc::network::sign_networked`, `Full-MPC-ML-DSA-*`) for
  #663, two-party OT preprocessing for the networked scheme for #739, and
  n-party OT preprocessing for the networked scheme for #765 (no trusted
  preprocessor in the networked path for any party count).
  The registered
  `Threshold-ML-DSA-44/65/87` schemes are still the masked-aggregation
  protocol described above, and production claims remain out of scope.

## Mask distribution and statistical distance

FIPS 204 samples the single-party mask uniformly from `[−γ1+1, γ1]`.
This implementation samples each party's mask uniformly from
`[−(γ1−β)/N, (γ1−β)/N]` so that the sum over any `T ≤ N` participants
stays inside the FIPS range and the rejection checks can succeed. The
aggregate mask is a sum of uniforms (bell-shaped, bounded), not a
single uniform:

- The aggregate mask variance is roughly `γ1²/(3·N)` instead of
  `γ1²/3`, i.e. the noise in `z` is about `√N` times smaller than in
  single-party ML-DSA.
- The statistical distance between the distributions of `z` under two
  different secrets scales roughly as `β·√N/γ1` rather than
  `β/γ1`. For ML-DSA-44 (`β = 78`, `γ1 = 2^17`) and N = 5 this is
  about 0.0013 versus 0.0006 — small, but a real weakening, and it
  grows with N and with `β/γ1` (ML-DSA-65/87 have `β/γ1 ≈ 3.7·10⁻⁴`,
  a factor `√N` larger in this construction).
- The published constructions avoid this by sampling the aggregate mask
  from the exact target distribution (distributed sampling / MPC), or
  by choosing parameter sets with additional noise slack. Both are out
  of scope here because the signature must remain a *standard* FIPS 204
  signature.

## Rejection / abort leakage

- **Honest executions almost never reject.** Because the mask support
  is bounded by `γ1−β`, `‖z‖∞ < γ1−β` and `‖r0‖∞ < γ2−β` hold with
  probability overwhelming in the honest case; `‖c·t0‖∞ < γ2` and
  `wt(h) ≤ ω` are the binding checks (they depend on fresh masks too).
  The retry loop therefore mostly guards against malicious deviations.
- **Abort bits are public.** Every participant learns whether each
  attempt was accepted (fresh `w`, fresh pads, no signature). The
  leakage of a rejected attempt in this architecture is subsumed by the
  aggregate leakage above: the aggregator already holds `w`, `c·s2`
  and `c·t0`. The rejection predicate only reveals range comparisons
  on values it already sees.
- **A malicious participant can grind aborts.** It can force
  restarts (denial of service) by sending malformed masked shares;
  the budget `MAX_SIGN_ATTEMPTS = 256` bounds the work per call. The
  protocol does not identify the offending party (no identifiable
  abort): the final verification failure is attributed to the whole
  coalition.
- **Mask grinding is prevented for honest parties** because masks are
  committed before the challenge is known (round-1 commitment over the
  seeds, round-2 reveal). A participant cannot choose `y_i` after
  seeing `w` or `c` without breaking its commitment.

## Constant-time and side-channel posture

The scalar arithmetic of the polynomial layer is branch-free: `add`,
`sub`, `neg`, `centered_abs`, `mod_pm_m`, `decompose_m`, `use_hint_m`
and `poly_infinity_norm` use constant-time selects, and `mod_pm_m` /
`decompose_m` divide via a Barrett-style reciprocal (`mu = floor(2^32 /
m)` from the public modulus, then one correction step) instead of a
secret-dependent branch or division on the secret dividend. `mul`'s
constant-modulus `% Q` lowers to a compile-time multiply-and-shift.
`ct_divrem` is pinned against std `/`/`%` by unit tests. Commitment,
commitment-list digest, and share-digest comparisons use
`subtle::ConstantTimeEq`.

The share-blob encoding/decoding (`encode.rs`) is bit-length driven:
loop bounds depend on public widths and coefficient counts, and
value-dependent branches occur only in wire-input validation (a decoded
field out of range). Sampling (`sampling.rs`) uses rejection loops over
SHAKE output — `ExpandA` from the public `rho`, `SampleInBall` from the
public challenge `c_tilde`, `sample_uniform` from hash output — not
over secret-key material. Protocol control flow branches on public
roster/length/round structure; the FIPS 204 norm-bound rejection checks
run on the aggregate values that the ceremony participants already see.
The `ml-dsa` crate's own signing path is upstream and out of scope, so
the threshold layer as a whole is still unsuitable wherever a local
timing adversary can observe signing.

### The `mpc` (full-MPC) prototype

The Boolean-MPC layer (`src/mpc`) has a different shape from the
masked-aggregation protocol, and its timing posture follows from the
share representation rather than from branch-free scalar code:

- Every gate operates on **uniformly random shares** (XOR-shared bit
  planes in 64-lane words, additive shares mod `q`) or on public
  constants, so a party's local view of any intermediate is
  statistically independent of the secret — including the bit-sliced
  `Decompose`, norm and hint circuits, whose widths and chunk counts
  are public functions of the parameter set.
- Control flow depends only on public data: roster size, parameter-set
  widths, the pool refill policy (`REFILL_TRIPLES`), and the retry loop,
  which branches on the **public acceptance bit** that the protocol
  opens by design.
- Openings (XOR-sums) are limited to the masked daBit `e` values, the
  Beaver `d`/`e` values, and the protocol's public outputs (`w1`, the
  hint, `z`, the acceptance bit). Nothing else is reconstructed.
- Party-local NTT and matrix products run on shares with public
  twiddles; they call the branch-free scalar helpers documented above.

On the authenticated backend (`sign_authenticated`) the MAC shares and
the batch MAC check are branch-free over the transcript, which is a
public function of the circuit shape; a corrupt opening changes only
whether the check aborts with `MacCheckFailed`, and abort is the
protocol's public failure signal anyway. The `Z_q` MAC layer uses masked
modular add/sub and reduction modulo the public modulus; its check
coefficients are Fiat-Shamir values over the public opening transcript.

Remaining gaps (tracked in #667): the simulator holds all shares in one
process, so no cross-process timing boundary has been exercised; there
has been no hardened pass over the opened-value paths (for example a
`subtle`-based comparison on the acceptance bit) or over intermediate
`Vec` zeroization beyond `Drop`; and the `ml-dsa` crate's signing path
remains out of scope. Do not describe the prototype as constant-time.

## Differences from published threshold Dilithium constructions

The reference construction for threshold lattice signatures with a
standard verifier is del Pino, Katsumata, Maller, Mouhartem, Prest and
Saarinen, "Threshold Cryptography on Lattices" (CRYPTO 2022) (and the
line of follow-up work on threshold ML-DSA reviewed in the NIST MPTS
process). This implementation differs in ways that matter:

1. **No MPC for the challenge and checks.** The published
   constructions keep `w`, the aggregate response intermediate, and
   the rejection predicates secret-shared and evaluate the
   decomposition/hint logic with MPC subprotocols. Here every
   participant computes them in the clear, which is exactly the
   aggregate leakage analysed above. The `mpc` prototype implements the
   MPC evaluation for research purposes but is not wired into the
   registered schemes.
2. **Dealer-based only, no distributed key generation.** There is no
   VSS/Feldman commitment for the key generation phase (Z_q has no
   suitable group of known order in this setting) and therefore no
   complaint/identification round; the dealer is trusted.
3. **Scaled mask support instead of distributed uniform sampling.**
   See the statistical-distance analysis above.
4. **Hash commitments instead of algebraic commitments.** Round-1
   commitments are SHAKE256 hashes of seeds. They are binding for a
   computationally bounded party but provide no fairness: a party can
   abort after seeing others' seeds (it just cannot change its own
   mask).
5. **No proactive refresh / resharing.** Shares are static for the
   lifetime of the key; there is no epoch refresh, no share
   redistribution, and no protection against gradual share compromise
   over time.
6. **No formal security proof and no audit.** The argument above is an
   engineering analysis, not a reduction.

## Scope statement for RNP

ML-DSA-87 is implemented and tested because it is the RNP 0.19
release-key parameter set (ML-DSA-87+Ed448, RFC 9980), but **this crate
must not be used to sign RNP releases.** The RNP release story needs a
threshold ML-DSA-87 construction with the MPC-based aggregation privacy
outlined above, reviewed and audited, plus the Ed448 component and the
composite AND-combination. This crate is the lattice-arithmetic and
protocol scaffold toward that goal.

## Testing evidence

- Dealer sharing reproduces the original expanded key's s1 exactly
  when all N shares are interpolated, and the recomputed public key is
  byte-identical to `ml_dsa`'s for all three parameter sets.
- T-of-N signatures verify with the unmodified `ml_dsa` verifier for
  all three parameter sets; fewer than T shares cannot sign; tampered
  shares, wrong parameter sets, and tampered signatures are rejected.
- See `tests/threshold.rs` and the benchmark in `benches/aggregation.rs`
  (2-of-3 and 3-of-5 at ML-DSA-65 and ML-DSA-87).
