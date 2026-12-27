# Changelog — confium-threshold

All notable changes to the **Confium uthreshold** product facade are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the project follows [Semantic Versioning](https://semver.org/).

For cross-product changes, see the workspace CHANGELOG at <https://github.com/confium/confium/releases>.

## [Unreleased]

### Other

- Release v0.10.23 by @[object]
- Mark internal crates as internal and add the facade migration map ([#651](https://github.com/confium/confium/pull/651)) by @[object]

### Other

- Mark internal crates as internal and add the facade migration map ([#651](https://github.com/confium/confium/pull/651)) by @[object]

### Other

- Enable #![warn(missing_docs)] on the 16 fully documented crates ([#538](https://github.com/confium/confium/pull/538)) by @[object]
- Triage TODO/FIXME markers to issue references ([#536](https://github.com/confium/confium/pull/536)) by @[object]

### Added

- Conformance fixture, binding verifiers, profile ([#522](https://github.com/confium/confium/pull/522)) by @[object]

### Added

- Add confium-tc-frost-secp256k1 (Shamir + secp256k1 ECDSA FROST) by @[object]

### Added

- BrainpoolP512r1 curve, RFC 9980 OpenPGP PQC, rnp-rs 0.1.21 (#449, #461, #383) by @[object]

### Fixed

- WASM brainpoolP512r1 verifier arm, semver exclusions for the new curve variant by @[object]

### Added

- Threshold profiles and threshold doctor by @[object]
- Registry-derived security profiles by @[object]

### Added

- ML-DSA checkpoint and manifest signing; keyless quorum option by @[object]

### Added

- CFRG concrete hybrid KEM combiners with threshold variants by @[object]
- Threshold ECDH over X25519/X448/P-256/P-384 with dealer mode by @[object]
- Threshold SLH-DSA research prototype (dealer-shared seed, controlled signing) by @[object]
- RFC 9980 ML-DSA-87+Ed448 threshold signature assembly by @[object]
- Threshold Ed448 (FROST-Ed448) with dealer mode by @[object]

### Other

- Rustfmt the re-export ordering by @[object]

### Added

- Add Shoup threshold RSA (2048/3072/4096) with dealer mode by @[object]

### Fixed

- Re-export the rsa scheme behind its feature by @[object]

No unreleased changes yet.

## [0.4.0] — 2026-08-07

### Added
- Real CLI implementations: `confium threshold {dkg,sign,verify,psi,dp,...}` now wires to
  underlying crates instead of printing "coming soon".
- Cookbook recipes for threshold flows.
- Browser playground at <https://www.confium.org/playground/> for interactive demos.
- Production deployment artifacts (K8s manifests, Docker Compose, Grafana dashboards).
- Per-product CHANGELOG (this file).

### Changed
- Workspace version bumped to 0.4.0; all confium-* crates now require 0.4.0 deps.

## [0.3.0] — 2026-08-07

### Added
- Initial release of the `confium-threshold` product facade.
- Re-exports all component crates behind feature flags.
- See <https://www.confium.org/threshold/> for the product overview.

### Migration from 0.2.x
- See <https://github.com/confium/confium/blob/main/docs/migrations/0.2-to-0.3.mdx>.
