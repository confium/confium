# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Other

- Release v0.10.23 by @[object]
- Mark internal crates as internal and add the facade migration map ([#651](https://github.com/confium/confium/pull/651)) by @[object]

### Other

- Mark internal crates as internal and add the facade migration map ([#651](https://github.com/confium/confium/pull/651)) by @[object]

### Added

- P-521 threshold ECDH; threshold hybrid KEM for every instance ([#531](https://github.com/confium/confium/pull/531)) by @[object]

### Fixed

- Append Curve::P521 after Bp512 to keep variant discriminants stable by @[object]

### Added

- BrainpoolP512r1 curve, RFC 9980 OpenPGP PQC, rnp-rs 0.1.21 (#449, #461, #383) by @[object]

### Fixed

- WASM brainpoolP512r1 verifier arm, semver exclusions for the new curve variant by @[object]
