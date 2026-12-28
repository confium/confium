# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Identifiable abort via degree-1 Shamir/RS MAC sharing ([#663](https://github.com/confium/confium/pull/663)) by @[object]
- Authenticated Z_q arithmetic MAC layer for full-MPC signing ([#663](https://github.com/confium/confium/pull/663)) by @[object]

### Other

- Release v0.10.26 by @[object]

### Added

- Identifiable abort via degree-1 Shamir/RS MAC sharing ([#663](https://github.com/confium/confium/pull/663)) by @[object]
- Authenticated Z_q arithmetic MAC layer for full-MPC signing ([#663](https://github.com/confium/confium/pull/663)) by @[object]

### Added

- Active-security full-MPC ML-DSA over SPDZ GF(2^64) lanes by @[object]

### Other

- Share the SPDZ Keccak-f[1600] permutation by @[object]
- Extract the shared SPDZ GF(2^64) MAC layer by @[object]
- Extract the shared 64-lane Boolean-MPC triple pool by @[object]

### Other

- Mark internal crates as internal and add the facade migration map ([#651](https://github.com/confium/confium/pull/651)) by @[object]

### Other

- Kani proofs for wire framing length prefixes by @[object]

### Other

- Record audit of remaining constant-time layers by @[object]

### Added

- Constant-time MPC-over-FO arithmetic by @[object]

### Added

- Constant-time hash comparisons in threshold PQC by @[object]
- Constant-time GF(16) arithmetic and CT timing coverage by @[object]
- Constant-time scalar and GF(2^8) arithmetic by @[object]

### Added

- Remaining proactive refresh + drop the mock reshare modules (#530, #553) by @[object]

### Fixed

- Clear the MSRV 1.95-gated clippy lints across the workspace by @[object]

### Added

- PRAWNS/Aker SLH-DSA MPC-PRF, dealer-less ML-DSA DKG, SPDZ ML-KEM MACs, MPTS suite (#488, #489, #490) by @[object]

### Added

- Dealer-less DKG over hybrid:// with identifiable abort ([#483](https://github.com/confium/confium/pull/483)) by @[object]
- Full computation-grade FIPS 203 MPC-over-FO decapsulation ([#417](https://github.com/confium/confium/pull/417)) by @[object]

### Added

- TALUS one-round ML-DSA, Threshold MAYO, MPC-over-FO ML-KEM, SLH-DSA alignment by @[object]

### Added

- ML-KEM-wrapped share envelopes and hybrid PQ transport by @[object]

### Other

- Let the ShareEnvelope link resolve by label by @[object]
- Point the ShareEnvelope link at confium_tc by @[object]
- Satisfy clippy in the hybrid and pq_wrap test modules by @[object]

### Added

- Threshold ML-KEM 512/768/1024 dealer sharing and controlled decapsulation by @[object]

### Fixed

- Spell out Fujisaki-Okamoto for the typos gate by @[object]
- Use error sub-code base 0x2500 by @[object]

### Other

- Release v0.5.1 by @[object]

### Other

- Release v0.5.1 by @[object]
- Release v0.5.0 by @[object]

### Other

- Release v0.5.0 by @[object]

### Other

- Release v0.5.0 by @[object]
