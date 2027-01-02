# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Two-party OT preprocessing for the SLH-DSA-SHA2 sets by @[object]

### Other

- Release v0.10.46 by @[object]

### Added

- Two-party OT preprocessing for the SLH-DSA-SHA2 sets by @[object]

### Added

- Transport-driven two-party OT preprocessing and Noise e2e ([#766](https://github.com/confium/confium/pull/766)) by @[object]

### Added

- SPDZ-SHA2-MPC networked session scheme for SHA2 sets ([#767](https://github.com/confium/confium/pull/767)) by @[object]

### Other

- Record SHA2 measured test timings and heavy-test status ([#767](https://github.com/confium/confium/pull/767)) by @[object]

### Added

- Distributed SLH-DSA-SHA2 parameter sets ([#740](https://github.com/confium/confium/pull/740)) by @[object]

### Other

- Escape Keccak-f[1600] in dkg_dealerless doc comments by @[object]
- SPDZ-authenticated SHA2 FORS tree coverage ([#740](https://github.com/confium/confium/pull/740)) by @[object]

### Added

- Wire streaming two-party OT preprocessing into networked ML-DSA and SLH-DSA SPDZ paths by @[object]

### Added

- Derive dealer-less DKG PK.root under SPDZ MPC by @[object]

### Other

- Constant-time audit of the SLH-DSA distributed MPC layers by @[object]

### Added

- Networked top-XMSS-tree signing over SPDZ-KECCAK-MPC sessions by @[object]

### Added

- MAC-checked output-lane opening in the SPDZ Keccak session by @[object]
- Networked SPDZ Keccak-f[1600] session scheme by @[object]

### Fixed

- Require KAPPA OTs for the IKNP consistency check by @[object]

### Added

- ALSZ15 malicious-receiver consistency check in IKNP OT extension by @[object]
- SpdzContext::generate_distributed_two_party (OT-generated triples as the named distributed constructor) by @[object]

### Added

- Derive PK.root from seed shares in the SPDZ top-XMSS-tree layer by @[object]
- OT-generated two-party authenticated daBits valid in both MAC domains by @[object]

### Added

- OT-generated authenticated 2-party triples and SpdzContext::from_preprocessed_two_party by @[object]
- OT stack — base OT, IKNP extension, COT and OT-based preprocessed randomness ([#663](https://github.com/confium/confium/pull/663)) by @[object]
- Identifiable abort via degree-1 Shamir/RS MAC sharing ([#663](https://github.com/confium/confium/pull/663)) by @[object]
- Authenticated Z_q arithmetic MAC layer for full-MPC signing ([#663](https://github.com/confium/confium/pull/663)) by @[object]
- Full SPDZ-authenticated SLH-DSA-SHAKE signing ([#664](https://github.com/confium/confium/pull/664)) by @[object]

### Added

- SPDZ-authenticated top XMSS tree layer ([#664](https://github.com/confium/confium/pull/664)) by @[object]

### Other

- Mark internal crates as internal and add the facade migration map ([#651](https://github.com/confium/confium/pull/651)) by @[object]

### Added

- Distributed SLH-DSA feasibility report and session Kani proof by @[object]

### Other

- Reconcile crate docs with the mpc_prf layer by @[object]

### Other

- Record audit of remaining constant-time layers by @[object]

### Added

- Constant-time hash comparisons in threshold PQC by @[object]
- Constant-time scalar and GF(2^8) arithmetic by @[object]

### Fixed

- Branch-free low-s normalization + SLH-DSA/classical CT posture docs ([#518](https://github.com/confium/confium/pull/518)) by @[object]

### Added

- Remaining proactive refresh + drop the mock reshare modules (#530, #553) by @[object]

### Fixed

- Clear the MSRV 1.95-gated clippy lints across the workspace by @[object]

### Added

- PRAWNS/Aker SLH-DSA MPC-PRF, dealer-less ML-DSA DKG, SPDZ ML-KEM MACs, MPTS suite (#488, #489, #490) by @[object]

### Added

- Dealer-less DKG over hybrid:// with identifiable abort ([#483](https://github.com/confium/confium/pull/483)) by @[object]

### Added

- TALUS one-round ML-DSA, Threshold MAYO, MPC-over-FO ML-KEM, SLH-DSA alignment by @[object]

### Other

- Release v0.10.6 by @[object]

### Added

- Extend threshold research prototype to all twelve FIPS 205 parameter sets by @[object]

### Other

- Release v0.10.6 by @[object]

### Added

- Extend threshold research prototype to all twelve FIPS 205 parameter sets by @[object]

### Other

- Rustfmt the latency test by @[object]
- Point README/SECURITY at the Haystack analysis by @[object]
- Haystack/PRAWNS alignment analysis and latency breakdown by @[object]
