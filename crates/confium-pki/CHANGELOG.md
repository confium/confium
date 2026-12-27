# Changelog — confium-pki

All notable changes to the **Confium upki** product facade are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the project follows [Semantic Versioning](https://semver.org/).

For cross-product changes, see the workspace CHANGELOG at <https://github.com/confium/confium/releases>.

## [Unreleased]

### Other

- Release v0.10.23 by @[object]
- Mark internal crates as internal and add the facade migration map ([#651](https://github.com/confium/confium/pull/651)) by @[object]

### Other

- Mark internal crates as internal and add the facade migration map ([#651](https://github.com/confium/confium/pull/651)) by @[object]

### Added

- Hardware-rooted composite, sealed share, and attestation identity by @[object]

### Other

- Enable #![warn(missing_docs)] on the remaining nested pki and transparency modules ([#538](https://github.com/confium/confium/pull/538)) by @[object]
- Enable #![warn(missing_docs)] on the 16 fully documented crates ([#538](https://github.com/confium/confium/pull/538)) by @[object]
- Triage TODO/FIXME markers to issue references ([#536](https://github.com/confium/confium/pull/536)) by @[object]

### Fixed

- Clear the MSRV 1.95-gated clippy lints across the workspace by @[object]

### Added

- ML-DSA and SLH-DSA OIDs, SPKI/CSR and CMS support by @[object]

### Other

- Demote feature-gated doc links to code spans by @[object]

### Fixed

- Keep not_before_chrono/not_after_chrono as deprecated aliases by @[object]

### Other

- Migrate chrono to jiff by @[object]

### Added

- CertError::der_offset exposes the DER decode position by @[object]

### Other

- Release v0.5.1 by @[object]

### Fixed

- Migrate to the RustCrypto 0.11 wave and dalek/napi/ureq majors by @[object]

### Other

- Release v0.5.1 by @[object]
- Chore(deps)(deps): bump the cargo-dependencies group across 1 directory with 23 updates by @[object]

### Fixed

- Migrate to the RustCrypto 0.11 wave and dalek/napi/ureq majors by @[object]

### Other

- Chore(deps)(deps): bump the cargo-dependencies group across 1 directory with 23 updates by @[object]

No unreleased changes yet.

## [0.4.0] — 2026-08-07

### Added
- Real CLI implementations: `confium pki {dkg,sign,verify,psi,dp,...}` now wires to
  underlying crates instead of printing "coming soon".
- Cookbook recipes for pki flows.
- Browser playground at <https://www.confium.org/playground/> for interactive demos.
- Production deployment artifacts (K8s manifests, Docker Compose, Grafana dashboards).
- Per-product CHANGELOG (this file).

### Changed
- Workspace version bumped to 0.4.0; all confium-* crates now require 0.4.0 deps.

## [0.3.0] — 2026-08-07

### Added
- Initial release of the `confium-pki` product facade.
- Re-exports all component crates behind feature flags.
- See <https://www.confium.org/pki/> for the product overview.

### Migration from 0.2.x
- See <https://github.com/confium/confium/blob/main/docs/migrations/0.2-to-0.3.mdx>.
