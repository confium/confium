# Security notes — `confium-tc-hqc`

**Status: research prototype. No production claims. Not audited. Do not
deploy this crate as a production threshold KEM, and do not rely on it
for key custody without a review of the combiner and transport
assumptions below.**

This document states what the construction gives, what it does not, the
assumptions it relies on, and where it differs from published threshold
PQC KEM constructions. It is the authoritative caveat for the
`Threshold-HQC-128/192/256` and `Threshold-HQC-*-DEALER` registered
schemes.

## What is implemented

- Standard FIPS 207 HQC-128/192/256 key generation, encapsulation, and
  decapsulation via `confium-hqc` (which wraps the pure-Rust `hqc-kem`
  crate), with the crate's standard byte encodings: the FIPS 207
  encapsulation key (2,241 / 4,514 / 7,237 bytes), ciphertext
  (4,433 / 8,978 / 14,421 bytes), 32-byte shared secret, and the 32-byte
  key-generation seed from which both keys are derived deterministically.
- Dealer-based sharing of an **existing** key-generation seed: byte-wise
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
- **Threshold-controlled decapsulation**: a combiner (in the all-to-all
  driver model, every ceremony participant) verifies T shares,
  reconstructs the seed with Lagrange interpolation at zero, derives the
  decapsulation key with standard `confium-hqc` key generation,
  decapsulates the ciphertext, and zeroizes the reconstructed seed and
  derived key immediately afterwards.
- Proactive share refresh (`refresh`): each party contributes shares of
  the all-zero secret (zero constant term), changing every party's share
  bytes and commitments while preserving the aggregate seed, the
  encapsulation key, and threshold decapsulation.
- Zeroization of every secret buffer the crate itself creates: parsed
  share bytes, dealer polynomial coefficients, the reconstructed seed,
  derived decapsulation keys, and intermediate shared secrets.

## The central boundary: control-grade only

1. **Registered schemes (`Threshold-HQC-*`, `dealer`, `session`,
   `inprocess`)**: provide T-of-N *control* over decapsulation (the
   combiner transiently reconstructs the 32-byte seed and the derived
   decapsulation key in memory and zeroizes them).
2. **No computation-grade MPC layer for HQC.** Unlike
   `confium-tc-ml-kem`, this crate has no MPC-over-FO decapsulation, no
   dealer-less DKG, and no PQ-wrapped share envelopes. Hiding the
   decapsulation key material from every party would require a future
   MPC construction (research only; not implemented).
3. **No dealer-less DKG.** Key generation is always dealer-based.

| Property | Control layer (`dealer`/`session`) |
|---|---|
| No coalition below T can decapsulate | yes — T−1 shares reveal nothing |
| Decapsulation output matches FIPS 207 bit-for-bit | yes |
| No party ever reconstructs the seed or decapsulation key | **no** (the combiner holds both transiently) |
| Offline preprocessing / active security | trusted dealer |

The crate is a **research prototype** (partially constant-time: the
GF(2^8) arithmetic is branch-free, the rest is not audited; not formally
audited; no malicious-security MACs).

## Trust model and assumptions

1. **The dealer is trusted and air-gapped.** It holds the 32-byte seed,
   distributes shares, and is assumed to zeroize its copy (the crate
   zeroizes every parsed copy; use `inprocess::zeroize_seed` for the
   caller's own buffer). The dealer is modelled as roster slot 0 in the
   registered `*-DEALER` schemes.
2. **Commitments are binding, not verifiable sharing.** The per-party
   SHAKE256 commitments detect tampering with a blob after distribution,
   and the embedded digest ties each blob to a specific commitment list.
   A party cannot, however, verify that its share is consistent with the
   *other* parties' shares (there is no algebraic VSS over GF(2^8)
   here). A malicious dealer can hand out inconsistent shares; the first
   decapsulation ceremony then fails at reconstruction. This is
   *detectable*, not *preventable*, and differs from VSS-based DKG
   protocols.
3. **Share distribution is integrity-protected, not confidential, in
   the framework.** The framework's messages are plaintext in the
   in-process driver; in deployment the transport must be authenticated
   and private, because a share blob is itself the secret-shared key
   material.
4. **The combiner is a trusted component.** It reconstructs the full
   seed and derives the decapsulation key in memory. Whoever controls the
   combiner controls the key for the duration of one decapsulation,
   regardless of the threshold.
5. **Randomness comes from the OS** (`getrandom`). The key-generation
   seed and sharing coefficients are drawn fresh; OS-RNG failure aborts
   key generation or the dealer ceremony (`Error::Randomness`) rather
   than falling back to predictable values.
6. **Implicit rejection is inherited, not enforced.** Decapsulation of a
   corrupted ciphertext never errors: the underlying `hqc-kem`
   implicit-rejection path returns a pseudorandom 32-byte value instead
   of the encapsulator's secret. The threshold layer detects share
   tampering via commitments, but *ciphertext* tampering surfaces only
   as a different (pseudorandom) shared secret. Consumers MUST use the
   shared secret inside an authenticated cipher (AEAD) or verify
   agreement out of band.
7. **Refresh contributions are trusted to be well-formed.** The refresh
   API does not verify that a party's contribution is a valid zero-secret
   sharing; a malicious contributor can change the aggregate seed and
   make the key unusable (denial of service). Refresh assumes honest
   contributions (`generate_refresh_contributions`) or a transport that
   authenticates parties and their contributions.

## Constant-time and side-channel posture

The GF(2^8) arithmetic is branch-free (`gf::mul` is a fixed 8-step
loop, `gf::inv` a fixed squaring chain, `gf::pow` a fixed 16-step
loop). Commitment, commitment-list digest, and share-digest comparisons
use `subtle::ConstantTimeEq`. Share-blob header parsing branches only on
public wire lengths and parameter tags; the Shamir/Lagrange reconstruction
coefficients depend only on public party indices. The single-party
primitives are the `confium-hqc` / `hqc-kem` crates' own; this crate adds
no hardening of its own around them. Where a local timing or memory
adversary can observe the combiner, the reconstructed seed and derived
decapsulation key are exposed — which is the control-not-computation
boundary above, not an incidental gap.

## Differences from published threshold PQC KEM constructions

1. **No MPC-over-FO layer.** The registered `Threshold-HQC-*` schemes
   reconstruct the seed and decapsulation key in the combiner; there is
   no computation-grade MPC path for HQC. The ML-KEM sibling crate's
   `mpc_fo_decaps` construction does not apply unchanged because HQC is
   code-based rather than module-lattice-based.
2. **Dealer-based only, no distributed key generation.** HQC key
   generation from a 32-byte seed is deterministic, so a future DKG over
   the seed is possible, but there is no VSS/Feldman layer over GF(2^8)
   beyond hash commitments, and no complaint/identification round.
3. **Hash commitments instead of algebraic commitments.** Binding for
   computationally bounded adversaries; no fairness (a dealer can abort
   after seeing parties' commitments — it just cannot substitute shares
   undetected).
4. **Refresh is unverified and single-epoch.** Shares can be refreshed
   over GF(2^8), but contributions are not verifiably zero-secret
   sharings, there is no epoch tracking or authenticated contribution
   channel, and a malicious contributor can cause denial of service.
5. **No formal security proof and no audit.** The argument above is an
   engineering analysis, not a reduction.

## Scope statement

`confium-hqc` provides the standard single-party FIPS 207 artifacts.
This crate adds only dealer-based T-of-N control over decapsulation of
those artifacts. Production threshold custody for HQC keys would
additionally require a code-based threshold decapsulation construction,
verifiable refresh, an active-security analysis, and an audit.

## Testing evidence

- Encapsulate with the standard key → threshold decapsulate reproduces
  the shared secret `confium-hqc::decapsulate` derives from the original
  seed, for all three parameter sets (2-of-3 and 3-of-5, prefix and
  non-prefix subsets).
- Fewer than T shares are rejected; duplicate share indices are
  rejected; tampered shares fail the commitment check; inconsistent
  share sets (different keys, thresholds, or commitment digests) are
  rejected at combine time.
- Bad magic, bad version, and unsupported parameter-tag blobs are
  rejected; a share produced for one parameter set is rejected by a
  session registered for another.
- A tampered ciphertext decapsulates to a pseudorandom value distinct
  from the encapsulated secret (implicit rejection), matching the
  underlying `hqc-kem` semantics.
- Refresh preserves threshold decapsulation, produces fresh commitments,
  and a stale share mixed with a refreshed one does not combine.
- All six scheme names register with the expected `Kem` / `Dkg` kinds.
- See `crates/confium-tc-hqc/src` (unit tests per module) and
  `tests/threshold_decapsulation.rs` (end-to-end tests).
