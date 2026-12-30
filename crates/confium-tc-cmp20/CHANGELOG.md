# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Networked full-MPC signing over the framework session engine by @[object]

### Other

- Release v0.10.32 by @[object]

### Added

- Networked full-MPC signing over the framework session engine by @[object]

### Other

- Mark internal crates as internal and add the facade migration map ([#651](https://github.com/confium/confium/pull/651)) by @[object]

### Fixed

- Branch-free low-s normalization + SLH-DSA/classical CT posture docs ([#518](https://github.com/confium/confium/pull/518)) by @[object]

### Fixed

- Clear the MSRV 1.95-gated clippy lints across the workspace by @[object]

### Added

- Generic proactive refresh over every Cmp20Curve ([#530](https://github.com/confium/confium/pull/530)) by @[object]
- CMP20-ECDSA-secp256k1 threshold signing ([#522](https://github.com/confium/confium/pull/522)) by @[object]

### Other

- Enforce unsafe_code lints, exclude attic from packaging, add CodeQL by @[object]

### Added

- BrainpoolP512r1 curve, RFC 9980 OpenPGP PQC, rnp-rs 0.1.21 (#449, #461, #383) by @[object]

### Fixed

- 1-of-1 DKG assembles from self-deal (#386 single-holder AC) by @[object]

### Added

- Threshold ECDSA over P-521 by @[object]

### Added

- Curve abstraction, P-384 schemes, dealer-based sharing by @[object]

### Fixed

- Drop unused crypto-bigint dependency by @[object]

### Fixed

- MtA runs under the initiators Paillier key (BREAKING) by @[object]

### Other

- Remove the deprecated MtA demo path and fabricated stamp (BREAKING) by @[object]

### Added

- Range proofs on every MtA ciphertext (GG18 App. A) by @[object]

### Fixed

- Drop the pipeline commitment_keys field — semver additive by @[object]
- Keep the legacy MtA API verbatim — semver-clean patch by @[object]

### Fixed

- Rejection-sampled scalar reductions batch; OTS empty-branch rejection (BREAKING) by @[object]

### Fixed

- Zero the share vector with fill, not a manual loop by @[object]

### Other

- Release v0.5.1 by @[object]

### Other

- Release v0.5.1 by @[object]
- Release v0.5.0 by @[object]

### Other

- Release v0.5.0 by @[object]

### Fixed

- Move cross-crate tests to unpublished confium-it crate by @[object]

### Other

- Release v0.5.0 by @[object]
