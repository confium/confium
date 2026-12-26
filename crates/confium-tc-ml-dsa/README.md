# confium-tc-ml-dsa

> **Internal crate.** Implementation detail of the [`confium`](https://crates.io/crates/confium) package.
> Depend on `confium` instead and use `confium::tc_ml_dsa` (feature `research`); this crate's API is not a stable surface.

Parameterised threshold ML-DSA (FIPS 204) for Confium — research implementation.

One core implementation instantiates ML-DSA-44, ML-DSA-65 and ML-DSA-87.
The dealer ceremony shares an existing expanded signing key (s1, s2, t0)
coefficient-wise over Z_q with Feldman-style commitments; signing
aggregates T-of-N masked responses into a standard FIPS 204 signature
that verifies with an unmodified ML-DSA verifier under the original
public key.

Schemes registered: `Threshold-ML-DSA-44/65/87` (Signature) and
`Threshold-ML-DSA-44/65/87-DEALER` (Dkg). ML-DSA-87 is the RNP 0.19
release-key parameter set (ML-DSA-87+Ed448).

## Status

Research. Read `SECURITY.md` for the protocol assumptions, the abort /
rejection analysis, and the differences from published threshold
Dilithium work. Do not use in production until the security review is
complete.

## Verify without Confium

Signatures are standard ML-DSA: verify with the RustCrypto `ml-dsa`
crate, OpenSSL 3.5+, or Botan 3.14.1.
