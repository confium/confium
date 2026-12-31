# Haystack/PRAWNS alignment analysis for `confium-tc-slh-dsa`

Status: analysis note for confium/confium#415. Research context only —
this crate remains a research prototype with no production claims (see
`SECURITY.md`).

## What we ship today

`confium-tc-slh-dsa` implements **control-grade** threshold SLH-DSA (all
twelve FIPS 205 parameter sets; the measurements below are the original
SHAKE-128 coverage): a dealer XOR-shares the `(SK.seed, SK.prf)` seed
pair over GF(2^8) with binding commitments; a combiner verifies `t`
shares, reconstructs the seed in memory, signs with the unmodified FIPS
205 construction, self-verifies against the standard verification key,
and zeroizes. Measured cost
(`tests/latency_breakdown.rs`, release build, median of runs on this
machine):

| Phase | SHAKE-128s (2-of-3) | SHAKE-128f (2-of-3) |
|---|---|---|
| parse shares (t× commitment checks) | 0.02 ms | 0.02 ms |
| reconstruct seed (Lagrange, GF(2^8)) | 0.004 ms | 0.003 ms |
| key rebuild (`slh_keygen_internal`) | 35.3 ms | 2 294.8 ms |
| FORS + hypertree sign | 839.8 ms | 17 643.0 ms |
| self-verify | 51.1 ms | 16.2 ms |
| single-holder baseline | 875.2 ms | 19 096.2 ms |
| **threshold end-to-end (2 sessions)** | **1 823.7 ms** | **41 656.7 ms** |

The overhead is structural: the framework driver runs one full signing
session per supplied share (all-to-all model), so every phase except
reconstruction is paid t times. The per-session cost (911.9 ms for 128s)
is within ~4% of the single-holder baseline.

## What the literature ships

- **Haystack** (Kelsey, Lucks, Lang — NIST Threshold Call preview writeup
  v0.1, 2026-01-21; published as [KLL25]) targets **stateful** HBS
  (LMS/XMSS, SP 800-208), not SLH-DSA. Its model: a trusted dealer, a
  large common reference string (0.1–10 GiB), point-to-point
  communications only, trustees holding a single PRF key plus small
  state, and an aggregator that coordinates. Signing cost for the
  aggregator and trustees is "about the same amount of computation done
  during a normal LMS or XMSS signature". Signatures are standard
  LMS/XMSS.
- **Dealing Haystack** (ePrint 2026/1804) removes the trusted dealer in
  the optimistic setting — still for stateful LMS/XMSS, not SLH-DSA.
- **PRAWNS** (ePrint 2026/2142) builds threshold signatures from
  threshold PRFs, citing Haystack as the combinatorial baseline.
- **Aker** (ePrint 2026/2899) targets **stateless** FIPS 205 SLH-DSA
  directly in the 2-party threshold setting, distributing the FORS and
  hypertree seed derivations without stateful leaf-index tracking or a
  GiB-scale CRS.

## Comparison against our construction

| Property | confium-tc-slh-dsa (control-grade) | Haystack / Dealing Haystack | Aker (2026/2899) |
|---|---|---|---|
| Target scheme | SLH-DSA (stateless, FIPS 205) | LMS/XMSS (stateful, SP 800-208) | SLH-DSA (stateless, FIPS 205) |
| Party model | T-of-N | T-of-N | 2-of-2 |
| Signature produced | standard SLH-DSA | standard LMS/XMSS | standard SLH-DSA |
| Dealer | trusted dealer (ceremony #412 flow) | trusted dealer (CRS) / optimistic DKG (2026/1804) | distributed 2-party |
| Trust during signing | combiner holds the whole seed transiently | trustees hold only a PRF key; seed never reconstructed | no single party holds `SK.seed` |
| Signer computation | t × (full FIPS 205 sign) | ~1 normal-signature computation per party | distributed FORS + hypertree MPC |
| State | none (stateless) | per-signature state to prevent reuse | none (stateless) |
| CRS | none | 0.1–10 GiB | none |

The decisive boundary correction for confium/confium#415: **Dealing
Haystack is NOT an SLH-DSA protocol** — its state machine and GiB CRS
belong to stateful LMS/XMSS (SP 800-208). For stateless FIPS 205
SLH-DSA, **Aker (ePrint 2026/2899)** is the direct literature target
for 2-party computation-grade threshold signing, while **PRAWNS
(ePrint 2026/2142)** explores the general T-of-N threshold-PRF route.
Our construction remains the honest control-grade T-of-N baseline
(arbitrary T-of-N, zero CRS, stateless, standard FIPS 205 output) until
a threshold-PRF / Aker-style distributed-seed layer replaces combiner
reconstruction.

## Upgrade path (revised for #415)

1. **2-party stateless path (Aker-aligned)**: evaluate distributed
   SHAKE256/SHA-256 PRF evaluation (2PC/garbled circuits or MPC-friendly
   PRF emulation) for `(SK.seed, SK.prf)` so neither party sees the seed
   while emitting standard FIPS 205 SLH-DSA signatures.
2. **T-of-N threshold-PRF path (PRAWNS-aligned)**: track PRAWNS
   (2026/2142) for T-of-N distributed FORS + hypertree leaf generation
   without stateful reuse constraints.
3. **Stateful LMS/XMSS (separate scope)**: if Confium later adds SP
   800-208 LMS/XMSS, Haystack + Dealing Haystack (2026/1804) apply
   directly as a separate crate rather than inside `confium-tc-slh-dsa`.
4. **Verification unchanged**: every path above must keep the final
   signature a standard FIPS 205 SLH-DSA signature.

## Upgrade shipped in #488: computation-grade `mpc_prf` (PRAWNS/Aker-aligned)

`confium_tc_slh_dsa::mpc_prf` implements computation-grade T-of-N
threshold-PRF signing over Boolean-MPC `Keccak-f[1600]` / `SHAKE256`
for all six `SLH-DSA-SHAKE-*` parameter sets and over the shared
Boolean-MPC `SHA-256` / `SHA-512` circuits for all six `SLH-DSA-SHA2-*`
parameter sets (#740):

- Zero-round `GF(2^8)` Lagrange conversion from Shamir shares to
  XOR-additive `(SK.seed, SK.prf)` shares (`shamir_to_xor_seed_shares`).
- Boolean-MPC `PRF_msg([SK.prf], opt_rand, M)` -> opens only `R`.
- Boolean-MPC `PRF(PK.seed, [SK.seed], ADRS)` + `F`-chain evaluation ->
  non-signed FORS sibling leaves and sibling XMSS WOTS+ chains stay
  secret-shared inside MPC and open only their public leaf/chain digests.
- Verified bit-for-bit against unmodified `slh-dsa` for full 17,088-byte
  `SLH-DSA-SHAKE-128f` signatures (non-prefix 2-of-3 subset).
- Verified bit-for-bit against unmodified `slh-dsa` for `SLH-DSA-SHA2-*`
  signatures too (SHA-2 HMAC `PRF_msg`, `PK.seed`-prefixed SHA-256
  `PRF`/`F`, MGF1 `H_msg`; SHA-512 `H`/`T_l` in the clear).
- Honest research caveats: trusted streaming Beaver preprocessor,
  semi-honest online security (no SPDZ MACs yet).

## Sources

- Haystack preview writeup v0.1 (Kelsey, Lucks, Lang; NIST Threshold
  Call), fetched 2026-12-09 from
  csrc.nist.gov/csrc/media/Projects/threshold-cryptography/documents/TCall-1/Haystack-PW01.pdf
- MPTS 2026 session 3a6 slides (same authors)
- Dealing Haystack, ePrint 2026/1804 (LMS/XMSS, stateful)
- PRAWNS, ePrint 2026/2142 (threshold PRFs)
- Aker, ePrint 2026/2899 (2-party stateless SLH-DSA)
