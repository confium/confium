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
- SPDZ-SHA2-MPC networked session scheme for SHA2 sets ([#767](https://github.com/confium/confium/pull/767)) by @[object]

### Added

- Distributed SLH-DSA-SHA2 parameter sets ([#740](https://github.com/confium/confium/pull/740)) by @[object]

### Added

- Wire streaming two-party OT preprocessing into networked ML-DSA and SLH-DSA SPDZ paths by @[object]

### Added

- N-party authenticated OT preprocessing by @[object]

### Fixed

- Avoid clippy needless_range_loop in ot_n tests by @[object]

### Fixed

- Avoid rustc 1.98 miscompile of `?` on and_auth_lanes in keccak_f1600 by @[object]

### Other

- Allow clippy::question_mark on the keccak_f1600 match by @[object]

### Added

- Networked full-MPC signing over the framework session engine by @[object]

### Added

- Networked top-XMSS-tree signing over SPDZ-KECCAK-MPC sessions by @[object]

### Added

- MAC-checked output-lane opening in the SPDZ Keccak session by @[object]
- Networked SPDZ Keccak-f[1600] session scheme by @[object]

### Fixed

- Write linear_round outputs in place by @[object]

### Fixed

- Require KAPPA OTs for the IKNP consistency check by @[object]

### Added

- Combined two-party OT preprocessing bundle with shared MAC keys by @[object]
- ALSZ15 malicious-receiver consistency check in IKNP OT extension by @[object]
- SpdzContext::generate_distributed_two_party (OT-generated triples as the named distributed constructor) by @[object]

### Added

- OT-Preprocessing-2PC session scheme over the registry round engine by @[object]
- OT-generated two-party authenticated daBits valid in both MAC domains by @[object]

### Added

- OT-generated authenticated 2-party triples and SpdzContext::from_preprocessed_two_party by @[object]
- COT-based two-party authenticated bits matching the SpdzContext MAC invariant by @[object]
- OT stack — base OT, IKNP extension, COT and OT-based preprocessed randomness ([#663](https://github.com/confium/confium/pull/663)) by @[object]
- Identifiable abort via degree-1 Shamir/RS MAC sharing ([#663](https://github.com/confium/confium/pull/663)) by @[object]
- Authenticated Z_q arithmetic MAC layer for full-MPC signing ([#663](https://github.com/confium/confium/pull/663)) by @[object]

### Added

- SPDZ-authenticated top XMSS tree layer ([#664](https://github.com/confium/confium/pull/664)) by @[object]
- Active-security full-MPC ML-DSA over SPDZ GF(2^64) lanes by @[object]

### Fixed

- Keep the SPDZ batch MAC check branch-free and table-free by @[object]

### Other

- Share the SPDZ Keccak-f[1600] permutation by @[object]
- Extract the shared SPDZ GF(2^64) MAC layer by @[object]
- Extract the shared 64-lane Boolean-MPC triple pool by @[object]

### Other

- Mark internal crates as internal and add the facade migration map ([#651](https://github.com/confium/confium/pull/651)) by @[object]

### Added

- Distributed SLH-DSA feasibility report and session Kani proof by @[object]

### Added

- Kani proof for share framing bounds by @[object]

### Other

- Forbid unsafe code in confium-tc-core; fix unsafe-code counts in architecture doc by @[object]
- Document public items and enable #![warn(missing_docs)] ([#538](https://github.com/confium/confium/pull/538)) by @[object]
- Triage TODO/FIXME markers to issue references ([#536](https://github.com/confium/confium/pull/536)) by @[object]

### Added

- Remaining proactive refresh + drop the mock reshare modules (#530, #553) by @[object]

### Other

- Exclude confium-tc for the reshare removal; drop unused tc-core jiff by @[object]

### Other

- Enforce unsafe_code lints, exclude attic from packaging, add CodeQL by @[object]

### Other

- Migrate chrono to jiff by @[object]

### Other

- Release v0.5.1 by @[object]

### Fixed

- Migrate to the RustCrypto 0.11 wave and dalek/napi/ureq majors by @[object]

### Other

- Release v0.5.1 by @[object]
- Release v0.5.0 by @[object]

### Fixed

- Migrate to the RustCrypto 0.11 wave and dalek/napi/ureq majors by @[object]

### Other

- Release v0.5.0 by @[object]

### Other

- Release v0.5.0 by @[object]
