# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Transport-driven two-party OT preprocessing and Noise e2e ([#766](https://github.com/confium/confium/pull/766)) by @[object]

### Other

- Release v0.10.44 by @[object]

### Added

- Transport-driven two-party OT preprocessing and Noise e2e ([#766](https://github.com/confium/confium/pull/766)) by @[object]

### Added

- Wire n-party OT preprocessing into networked full-MPC ML-DSA by @[object]

### Added

- Wire streaming two-party OT preprocessing into networked ML-DSA and SLH-DSA SPDZ paths by @[object]

### Added

- N-party authenticated OT preprocessing by @[object]

### Other

- DKG hardening analysis — public-coin rho and local Feldman checks by @[object]

### Added

- Networked full-MPC signing over the framework session engine by @[object]

### Added

- MAC-checked output-lane opening in the SPDZ Keccak session by @[object]
- Networked SPDZ Keccak-f[1600] session scheme by @[object]

### Added

- Consume OT-generated daBits in the arithmetic layer by @[object]

### Fixed

- Require KAPPA OTs for the IKNP consistency check by @[object]

### Added

- Combined two-party OT preprocessing bundle with shared MAC keys by @[object]
- ALSZ15 malicious-receiver consistency check in IKNP OT extension by @[object]
- SPDZ-AND-2PC session scheme over the registry round engine by @[object]
- Wire dealer-less VSS shares into the full-MPC key derivation by @[object]
- SpdzContext::generate_distributed_two_party (OT-generated triples as the named distributed constructor) by @[object]

### Added

- OT-Preprocessing-2PC session scheme over the registry round engine by @[object]
- Full-MPC key derivation t = A*s1 + s2 with Power2Round and B2A by @[object]
- OT-generated two-party authenticated daBits valid in both MAC domains by @[object]

### Added

- OT-generated authenticated 2-party triples and SpdzContext::from_preprocessed_two_party by @[object]
- COT-based two-party authenticated bits matching the SpdzContext MAC invariant by @[object]
- OT stack — base OT, IKNP extension, COT and OT-based preprocessed randomness ([#663](https://github.com/confium/confium/pull/663)) by @[object]
- Identifiable abort via degree-1 Shamir/RS MAC sharing ([#663](https://github.com/confium/confium/pull/663)) by @[object]
- Authenticated Z_q arithmetic MAC layer for full-MPC signing ([#663](https://github.com/confium/confium/pull/663)) by @[object]

### Fixed

- Satisfy clippy 1.101 needless-range-loop in arith test by @[object]

### Added

- Active-security full-MPC ML-DSA over SPDZ GF(2^64) lanes by @[object]

### Other

- Extract the shared SPDZ GF(2^64) MAC layer by @[object]
- Extract the shared 64-lane Boolean-MPC triple pool by @[object]

### Added

- Kani proofs for FIPS 204 Decomposition, mod± and the hint lemma ([#666](https://github.com/confium/confium/pull/666)) by @[object]

### Other

- Constant-time posture of the full-MPC prototype ([#667](https://github.com/confium/confium/pull/667)) by @[object]

### Added

- Full-MPC threshold ML-DSA research prototype ([#628](https://github.com/confium/confium/pull/628)) by @[object]

### Other

- Fix typos and rustdoc links in the full-MPC prototype by @[object]
- Mark internal crates as internal and add the facade migration map ([#651](https://github.com/confium/confium/pull/651)) by @[object]

### Other

- Record audit of remaining constant-time layers by @[object]

### Added

- Constant-time hash comparisons in threshold PQC by @[object]
- Constant-time scalar and GF(2^8) arithmetic by @[object]

### Fixed

- Avoid private intra-doc links to ct_divrem by @[object]

### Added

- Proactive share refresh ([#530](https://github.com/confium/confium/pull/530)) by @[object]

### Fixed

- Clear the MSRV 1.95-gated clippy lints across the workspace by @[object]

### Other

- Do not intra-doc link the private share_vector by @[object]

### Added

- PRAWNS/Aker SLH-DSA MPC-PRF, dealer-less ML-DSA DKG, SPDZ ML-KEM MACs, MPTS suite (#488, #489, #490) by @[object]

### Fixed

- Retry TALUS online signing with fresh presignature batches by @[object]
- Bound dealer-less DKG test roster N <= eta so TALUS never flakes by @[object]

### Added

- Wire pqc-* profiles into the CLI; fix the N>T mask bound; claims script ([#391](https://github.com/confium/confium/pull/391)) by @[object]
- TALUS one-round ML-DSA, Threshold MAYO, MPC-over-FO ML-KEM, SLH-DSA alignment by @[object]

### Other

- Cargo fmt by @[object]

### Fixed

- Honor the hint-weight restart in all builds by @[object]
