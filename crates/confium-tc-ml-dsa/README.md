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

## Full-MPC research prototype (#628)

`confium_tc_ml_dsa::mpc` evaluates FIPS 204 signing under Boolean MPC so
that no participant ever sees `y`, `w`, `c·s2`, `c·t0`, `r0` or `Σ y_i`;
only the public signature fields (`w1`, `h`, `z`) and one acceptance bit
per attempt are opened. `mpc::sign` is the semi-honest XOR-sharing
reference path; `mpc::sign_authenticated` runs the same circuits on the
shared SPDZ/TinyOT `GF(2^64)` Boolean MAC layer and the SPDZ `Z_q`
arithmetic MAC layer (linked by authenticated daBits) and aborts on
active tampering. `mpc::sign_networked` runs the same circuits over the
framework session engine as the registered `Full-MPC-ML-DSA-44/65/87`
schemes (one session per signing attempt, one framework round per gate,
opening or MAC-check batch; identifiable abort for three or more parties).
`mpc::sign` / `mpc::sign_authenticated` are in-process simulators with
OS-seeded preprocessing; the networked scheme takes OT-preprocessed
blobs per attempt (`mpc::network::preprocess_attempt_ot`: two-party OT for
`n == 2`, n-party OT for `n >= 3`; no trusted preprocessor for any party
count) —
see `docs/FULL-MPC-RESEARCH.md` for the protocol, cost model and staged
plan, and `SECURITY.md` for the trust model.

## Verify without Confium

Signatures are standard ML-DSA: verify with the RustCrypto `ml-dsa`
crate, OpenSSL 3.5+, or Botan 3.14.1.
