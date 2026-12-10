# Security notes — `confium-tc-slh-dsa`

**Status: research prototype. No production claims. Not audited. Do not
deploy this crate as a production threshold signer, and do not use it
for RNP release signing or any other real signing authority.**

This document states what the construction gives, what it does not, the
assumptions it relies on, and the cost properties that distinguish it
from the (essentially nonexistent) threshold-SLH-DSA literature. It is
the authoritative caveat for the `Threshold-SLH-DSA-SHAKE-128s`,
`Threshold-SLH-DSA-SHAKE-128f`, and `Threshold-SLH-DSA-SHAKE-*-DEALER`
registered schemes.

## What is implemented

- Standard FIPS 205 SLH-DSA-SHAKE-128s/128f keygen, signing, and
  verification via the unmodified RustCrypto `slh-dsa` crate, with the
  crate's standard byte encodings: the 32-byte verification key
  `PK.seed ‖ PK.root` and the 32-byte signing seed
  `(SK.seed ‖ SK.prf)` as the shared private material.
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
- Zeroization of every secret buffer the crate itself creates: parsed
  share bytes, dealer polynomial coefficients, the reconstructed seed,
  and the `slh-dsa` signing key (the crate's own `zeroize` feature is
  enabled, so `SigningKey` clears itself on drop).

## The central boundary: control, not computation

**This crate provides T-of-N *control* over signing. It does not
provide T-of-N *computation* — and no MPC construction is claimed.**

What that means concretely:

| Property | Status |
|---|---|
| No coalition below T can sign | yes — T−1 shares reveal nothing (information-theoretic) |
| Key custody distributed; quorum-gated availability | yes |
| Signatures are standard FIPS 205, verifiable by any conformant verifier | yes — byte-identical to a single-holder key's output (tested) |
| No party ever sees the signing key | **no** — the combiner and every ceremony participant transiently hold the reconstructed seed in memory |
| Signing observable only through the public signature | **no** — the combiner's memory, swap, and side channels see the seed during signing |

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
  lattice counterpart. That work is future research and is **not**
  started here.

## Cost claim: signing cost is the standard single-holder cost

There is no distributed signing computation in this construction, and
there is no partial-signature aggregation to speak of. FIPS 205 signing
is inherently serial: FORS signs the message digest, then the hypertree
signs the FORS root layer by layer (`d` XMSS layers over `h'` trees);
the WOTS+ leaf computations dominate and cannot be split across parties
without an MPC protocol this crate does not attempt.

Therefore:

- **The threshold layer adds zero asymptotic signing advantage and no
  distributed-signing speedup.** A T-of-N ceremony costs the same FORS
  + hypertree work a single-holder signature costs, plus O(T·32) GF(2^8)
  interpolation (microseconds against a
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
- Dealer sharing is one SHAKE256 commitment + O(N·32) field
  multiplications per ceremony — negligible.

## Why only SHAKE-128s and SHAKE-128f

The prototype scopes to the SHAKE-based 128-bit-level family — the
parameter sets relevant to the RNP roadmap — in both variants: `128s`
(smallest signature, 7856 B) and `128f` (fastest signing, 17088 B).
Adding the remaining FIPS 205 sets (SHA2 family, 192/256 levels) is
mechanical: one enum variant, one tag, one bridge impl, and the
signature size. They are omitted only to keep the research surface
minimal; nothing in the construction is SHAKE-specific.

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
  path), for both parameter sets, over 2-of-3 and 3-of-5 rosters
  including non-prefix subsets.
- Standard-verifier acceptance with the unmodified `slh-dsa`
  `VerifyingKey`; fewer than T shares cannot sign; tampered shares,
  duplicated share indices, mixed ceremonies, wrong parameter sets, and
  wrong-size messages are rejected with distinct error codes.
- See `tests/threshold_signing.rs` and the cost note in
  `tests/cost_note.rs`.

## SOTA context

The literature frontier for threshold HBS is [Haystack](docs/HAYSTACK-ALIGNMENT.md) (Kelsey/Lucks/Lang) — see the alignment analysis for the trust-model comparison against this crate's control-grade construction.
