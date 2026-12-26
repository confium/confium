# confium-tc-frost-ml-dsa-87

> **Internal crate.** Implementation detail of the [`confium`](https://crates.io/crates/confium) package.
> Depend on `confium` instead and use `confium::tc_frost_ml_dsa_87` (feature `research`); this crate's API is not a stable surface.

Threshold ML-DSA-87 (FIPS 204, NIST category 5) for Confium — research
façade over `confium-tc-ml-dsa`.

ML-DSA-87 is the parameter set of the RNP 0.19 release key
(ML-DSA-87+Ed448). The scheme produces standard FIPS 204 signatures
verifiable with an unmodified ML-DSA-87 verifier; the public key never
changes when an existing key is shared through the dealer ceremony.

Registered schemes: `Threshold-ML-DSA-87` (Signature) and
`Threshold-ML-DSA-87-DEALER` (Dkg).

## Status

Research. See `confium-tc-ml-dsa/SECURITY.md` for assumptions and the
rejection-sampling analysis. No production claims.
