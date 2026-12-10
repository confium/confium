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
  the optimistic setting.
- **PRAWNS** (ePrint 2026/2142) builds threshold signatures from
  threshold PRFs, citing Haystack as the combinatorial baseline.

## Comparison against our construction

| Property | confium-tc-slh-dsa (control-grade) | Haystack |
|---|---|---|
| Target scheme | SLH-DSA (stateless, FIPS 205) | LMS/XMSS (stateful, SP 800-208) |
| Signature produced | standard SLH-DSA | standard LMS/XMSS |
| Dealer | trusted dealer (ceremony #412 flow) | trusted dealer ( CRS setup); trustless variant published separately |
| Trust during signing | combiner holds the whole seed transiently | trustees hold only a PRF key; the seed never exists in one place |
| Signer computation | t × (full FIPS 205 sign) | ~1 normal-signature computation per party |
| State | none (stateless) | per-signature state to prevent reuse |
| CRS | none | 0.1–10 GiB |

The decisive difference: Haystack distributes the **leaf computation**
across trustees with only a PRF key each, so no party ever holds the
master seed and per-party work stays at single-signature level. Our
construction concentrates the seed in the combiner and therefore
multiplies the sign cost by t. Haystack's trade-offs are the CRS (GiB
scale) and the stateful-reuse discipline; SLH-DSA is stateless by design,
so Haystack's own state machinery does not transfer directly.

## Upgrade path (design sketch for #415 implementation work)

1. **FORS layer distribution**: SLH-DSA's FORS key pairs are independent
   per leaf index; a coordinator can assign disjoint leaf sets per
   trustee (each trustee derives only its assigned FORS private values
   from a PRF over (SK.seed, leaf index)) so no trustee sees the whole
   seed — the Haystack "PRF key + index state" pattern applied to
   SLH-DSA's FORS layer.
2. **Hypertree layer**: XMSS-style subtrees of the hypertree can likewise
   be partitioned; signing a leaf's auth path touches only subtrees on
   the leaf's chain, so a per-subtree share split mirrors Haystack's
   Merkle-tree splitting.
3. **Trustless dealing**: apply the Dealing-Haystack optimistic protocol
   to replace our trusted dealer ceremony (issue #412's transcript flow
   already records the dealing step the optimistic protocol would verify).
4. **Verification unchanged**: every step above must keep the final
   signature a standard FIPS 205 SLH-DSA signature, as both our current
   construction and Haystack do.

## Sources

- Haystack preview writeup v0.1 (Kelsey, Lucks, Lang; NIST Threshold
  Call), fetched 2026-12-09 from
  csrc.nist.gov/csrc/media/Projects/threshold-cryptography/documents/TCall-1/Haystack-PW01.pdf
- MPTS 2026 session 3a6 slides (same authors)
- Dealing Haystack, ePrint 2026/1804
- PRAWNS, ePrint 2026/2142
