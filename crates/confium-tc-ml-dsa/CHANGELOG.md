# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Constant-time hash comparisons in threshold PQC by @[object]
- Constant-time scalar and GF(2^8) arithmetic by @[object]

### Fixed

- Avoid private intra-doc links to ct_divrem by @[object]

### Other

- Release v0.10.18 by @[object]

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
