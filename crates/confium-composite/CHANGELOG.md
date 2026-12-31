# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Add brainpoolP384r1 backend and ML-DSA-65 + ECDSA-brainpoolP384r1 pair by @[object]

### Other

- Release v0.10.42 by @[object]

### Added

- Add brainpoolP384r1 backend and ML-DSA-65 + ECDSA-brainpoolP384r1 pair by @[object]

### Added

- Interop-only ML-DSA-87 + ECDSA-brainpoolP512r1 pair by @[object]

### Other

- Mark internal crates as internal and add the facade migration map ([#651](https://github.com/confium/confium/pull/651)) by @[object]

### Added

- Kani proofs for the COSE CBOR reader bounds by @[object]

### Fixed

- Clear the MSRV 1.95-gated clippy lints across the workspace by @[object]

### Added

- Level-matched composite pairs (128/192/256) with P-521 by @[object]

### Other

- Demote feature-gated doc links to code spans by @[object]

### Other

- Update Cargo.toml dependencies by @[object]

### Other

- Remove stale code by @[object]

### Added

- Wycheproof vector harness behind a feature flag by @[object]

### Fixed

- Keep run_ecdsa_p256 as a deprecated shim by @[object]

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

### Added

- SLH-DSA-SHA2-128s — stateless hash-based post-quantum (FIPS 205) by @[object]
- Real ML-DSA-65 — classical+PQC transition composite by @[object]

### Fixed

- Move cross-crate tests to unpublished confium-it crate by @[object]
- Keep verify_mldsa65's String error type for 0.4.x semver by @[object]

### Other

- Release v0.5.0 by @[object]

### Added

- SLH-DSA-SHA2-128s — stateless hash-based post-quantum (FIPS 205) by @[object]
- Real ML-DSA-65 — classical+PQC transition composite by @[object]

### Fixed

- Keep verify_mldsa65's String error type for 0.4.x semver by @[object]
