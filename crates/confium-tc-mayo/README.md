# `confium-tc-mayo`

Research prototype of **Threshold MAYO** for NIST Round 3 multivariate
signatures (MAYO-1, MAYO-2, MAYO-3, MAYO-5), following ePrint 2026/710
and extended with NIST Round 3's MDS whipping schedules and hash-derived
linear term `lambda`.

## Properties

- **Pure Rust, `#![forbid(unsafe_code)]`**: builds on every platform
  without a C toolchain.
- **Unmodified NIST Round 3 verification**: public keys and signatures
  use the exact NIST Round 3 MAYO wire format and verify with both the
  built-in pure-Rust verifier and the official reference C verifier
  (`mayo-sys`).
- **T-of-N over `GF(16)`**: secret key `(O, L)` is Shamir-shared over
  `F_16^*` (`1 <= T <= N <= 15`).
- **Oblivious linear solve**: online signing solves `A x = y` over
  `F_16` via masked `A_tilde = R * A * S`, `y_tilde = R * (y - A * r)`
  using preprocessed Beaver matrix triples, without reconstructing `O`,
  `L`, `V`, `A`, `y`, `R`, `S`, or `r`.

See [`SECURITY.md`](SECURITY.md) for the research trust boundary.
