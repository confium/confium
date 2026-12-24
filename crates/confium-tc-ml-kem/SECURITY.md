# Security notes — `confium-tc-ml-kem`

**Status: research prototype. No production claims. Not audited. Do not
deploy this crate as a production threshold KEM, and do not rely on it
for key custody without a review of the combiner and transport
assumptions below.**

This document states what the construction gives, what it does not, the
assumptions it relies on, and where it differs from published threshold
PQC KEM constructions. It is the authoritative caveat for the
`Threshold-ML-KEM-512/768/1024` and `Threshold-ML-KEM-*-DEALER`
registered schemes.

## What is implemented

- Standard FIPS 203 ML-KEM-512/768/1024 keygen, encapsulation, and
  decapsulation via the unmodified RustCrypto `ml-kem` crate, with the
  crate's standard byte encodings: the FIPS 203 §7.2 encapsulation key
  and the 64-byte decapsulation seed `(d, z)` (FIPS 203 §7.1) as the
  crate's preferred dk serialization.
- Dealer-based sharing of an **existing** decapsulation seed: byte-wise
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
- **Threshold-controlled decapsulation**: a combiner (in the
  all-to-all driver model, every ceremony participant) verifies T
  shares, reconstructs the seed with Lagrange interpolation at zero,
  decapsulates the ciphertext with the standard `ml-kem` crate, and
  zeroizes the reconstructed seed immediately afterwards.
- Zeroization of every secret buffer the crate itself creates: parsed
  share bytes, dealer polynomial coefficients and parsed seed, the
  reconstructed seed, and intermediate shared secrets.

## The central boundary: control vs computation layers

1. **Registered schemes (`Threshold-ML-KEM-*`, `dealer`, `session`, `inprocess`)**:
   provide T-of-N *control* over decapsulation (the combiner transiently
   reconstructs `(d, z)` in memory and zeroizes it).
2. **Computation-grade MPC-over-FO (`mpc_fo_decaps`, `mpc_fo`, `mpc_keccak`,
   `mpc_circuits`)**: implements the full ePrint 2026/2220 pipeline across
   ML-KEM-512/768/1024 so no party ever observes `(d, z)`, `s`, `m'`, `r'`,
   `c'`, `K'`, `K_perp`, or the equality bit `b` (see
   `docs/MPC-FO-ALIGNMENT.md`).
3. **Dealer-less Module-LWE Feldman VSS DKG (`dkg_dealerless`)**: removes
   the trusted dealer from key generation entirely — parties jointly
   coin-flip `rho`, locally sample `(s_i, e_i, z_i)`, exchange Shamir
   shares over `hybrid://` with algebraic Module-LWE Feldman commitments
   and identifiable abort on Byzantine shares, and produce `MpcFoKeyShare`
   shares ready for `mpc_fo_decapsulate` with standard FIPS 203 `ek`.
   Share-distribution confidentiality rests on the pairwise `hybrid://`
   transport; key-noise variance scales linearly with `N` (documented for
   small threshold quorums `N <= 5`).

| Property | Control layer (`dealer`/`session`) | MPC-over-FO layer (`mpc_fo_decaps`) |
|---|---|---|
| No coalition below T can decapsulate | yes — T−1 shares reveal nothing | yes — T−1 shares reveal nothing |
| Decapsulation output matches FIPS 203 bit-for-bit | yes | yes (valid and tampered implicit rejection) |
| No party ever reconstructs `dk`, `s`, `m'`, `r'`, `c'`, `b` | **no** (combiner holds seed) | **yes** (semi-honest online MPC) |
| Offline preprocessing / active security | trusted dealer | trusted Beaver/`daBit` preprocessor; semi-honest (no SPDZ MACs) |

Both layers remain **research prototypes** (partially constant-time:
the GF(2^8) arithmetic is branch-free, the rest is not audited; not
formally audited; no malicious-security MACs yet).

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
   shares; the first decapsulation ceremony then fails at
   reconstruction. This is *detectable*, not *preventable*, and differs
   from VSS-based DKG protocols.
3. **Share distribution is integrity-protected, not confidential, in
   the framework.** The framework's messages are plaintext in the
   in-process driver; in deployment the transport must be
   authenticated and private, because a share blob is itself the
   secret-shared key material.
4. **The combiner is a trusted component.** It reconstructs the full
   seed in memory. Whoever controls the combiner controls the key for
   the duration of one decapsulation, regardless of the threshold.
5. **Randomness comes from the OS** (`getrandom`). Sharing coefficients
   are drawn per seed byte; OS-RNG failure aborts the dealer ceremony
   (`Error::Randomness`) rather than falling back to predictable
   coefficients.
6. **Implicit rejection is inherited, not enforced.** Decapsulation of
   a corrupted ciphertext never errors: the FIPS 203 §7.2
   implicit-rejection path returns a pseudorandom 32-byte value derived
   from the key's rejection seed `z`. The threshold layer detects share
   tampering via commitments, but *ciphertext* tampering surfaces only
   as a different (pseudorandom) shared secret. Consumers MUST use the
   shared secret inside an authenticated cipher (AEAD) or verify
   agreement out of band.

## Constant-time and side-channel posture

The GF(2^8) arithmetic is branch-free (`gf::mul` is a fixed 8-step
loop, `gf::inv` a fixed squaring chain, `gf::pow` a fixed 16-step
loop). The MPC-over-FO arithmetic is branch-free as well: `q_add` and
`q_sub` use masked arithmetic, `q_mul` uses the constant modulus 3329,
`poly_mul` sweeps every coefficient unconditionally, and the bit-slicing
and transcript packing (`pack_party`, `share_auth_lane`, MAC
accumulation) write bits without branching. Commitment, commitment-list
digest, and share-digest comparisons use `subtle::ConstantTimeEq`.
Branches in the MPC layer are on public protocol structure (party
indices, opened mask values, lengths). Share-blob header parsing
branches only on public wire lengths and parameter tags; the
Shamir/Lagrange reconstruction coefficients depend only on public party
indices. The single-party primitives are the `ml-kem` crate's own; this
crate adds no hardening of its own around them. Where a local timing or
memory adversary can observe the combiner, the reconstructed seed is
exposed — which is the control-not-computation boundary above, not an
incidental gap.

## Differences from published threshold PQC KEM constructions

1. **Trusted offline preprocessing and semi-honest online security in
   `mpc_fo_decaps`.** The `mpc_fo_decaps` layer keeps `s`, `m'`, `r'`,
   `c'`, `K'`, `K_perp`, and `b` secret-shared through the full FO
   transform, while the registered `Threshold-ML-KEM-*` control-layer
   schemes still reconstruct `(d, z)` in the combiner. The MPC layer
   uses a trusted Beaver/`daBit` preprocessor and has no SPDZ MACs yet.
2. **Dealer-based only, no distributed key generation.** ML-KEM keygen
   from `(d, z)` is deterministic, so a future DKG over the seed pair is
   possible, but there is no VSS/Feldman layer over GF(2^8) beyond hash
   commitments, and no complaint/identification round.
3. **Hash commitments instead of algebraic commitments.** Binding for
   computationally bounded adversaries; no fairness (a dealer can abort
   after seeing parties' commitments — it just cannot substitute shares
   undetected).
4. **No proactive refresh / resharing.** Shares are static for the
   lifetime of the key; there is no epoch refresh and no protection
   against gradual share compromise over time.
5. **No formal security proof and no audit.** The argument above is an
   engineering analysis, not a reduction.

## Scope statement for RNP

RNP 0.19 uses ML-KEM-768+X25519 and ML-KEM-1024+X448. This crate covers
only the ML-KEM component of those hybrids; the X25519/X448 components,
the hybrid combiner, and the production threshold-custody story for RNP
keys are out of scope and would additionally require the MPC over the Fujisaki-Okamoto transform
construction described above.

## Testing evidence

- Encapsulate with the standard key → threshold decapsulate reproduces
  the shared secret the `ml-kem` crate's own decapsulation produces with
  the original dk, for all three parameter sets (2-of-3 and 3-of-5,
  prefix and non-prefix subsets).
- Fewer than T shares are rejected; duplicate share indices are
  rejected; tampered shares fail the commitment check; inconsistent
  share sets (different keys, thresholds, or commitment digests) are
  rejected at combine time.
- A tampered ciphertext decapsulates to a pseudorandom value distinct
  from the encapsulated secret (implicit rejection), matching FIPS 203
  §7.2 semantics.
- See `crates/confium-tc-ml-kem/src` (unit tests per module) and the
  end-to-end test in `src/lib.rs`.
