# Changelog — confium-transparency

All notable changes to the **Confium utransparency** product facade are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the project follows [Semantic Versioning](https://semver.org/).

For cross-product changes, see the workspace CHANGELOG at <https://github.com/confium/confium/releases>.

## [Unreleased]

### Other

- Release v0.10.23 by @[object]
- Mark internal crates as internal and add the facade migration map ([#651](https://github.com/confium/confium/pull/651)) by @[object]

### Other

- Mark internal crates as internal and add the facade migration map ([#651](https://github.com/confium/confium/pull/651)) by @[object]

### Added

- Kani proofs for the OTS wire parser cursor ([#521](https://github.com/confium/confium/pull/521)) by @[object]

### Other

- Enable #![warn(missing_docs)] on the remaining nested pki and transparency modules ([#538](https://github.com/confium/confium/pull/538)) by @[object]
- Enable #![warn(missing_docs)] on the 16 fully documented crates ([#538](https://github.com/confium/confium/pull/538)) by @[object]
- Triage TODO/FIXME markers to issue references ([#536](https://github.com/confium/confium/pull/536)) by @[object]

### Fixed

- Clear the MSRV 1.95-gated clippy lints across the workspace by @[object]

### Added

- First machine-checked proof — Merkle pow2 split total+correct ([#521](https://github.com/confium/confium/pull/521)) by @[object]

### Other

- Enforce unsafe_code lints, exclude attic from packaging, add CodeQL by @[object]

### Added

- ML-DSA checkpoint and manifest signing; keyless quorum option by @[object]

### Fixed

- Iterate levels directly in inclusion proof generation by @[object]

### Other

- Migrate chrono to jiff by @[object]

### Other

- Remove the deprecated MtA demo path and fabricated stamp (BREAKING) by @[object]

### Added

- Real OpenTimestamps wire protocol by @[object]

### Fixed

- Cfg-gate the calendar stub helpers (workspace -D warnings) by @[object]
- Calendar HTTP behind a feature; Windows stub close race by @[object]

### Fixed

- Gate unverifiable sig-possession; publication gates + adversarial pairing (BREAKING) by @[object]

### Fixed

- Rejection-sampled scalar reductions batch; OTS empty-branch rejection (BREAKING) by @[object]

### Other

- Release v0.5.1 by @[object]

### Other

- Release v0.5.1 by @[object]
- Chore(deps)(deps): bump the cargo-dependencies group across 1 directory with 23 updates by @[object]

### Other

- Chore(deps)(deps): bump the cargo-dependencies group across 1 directory with 23 updates by @[object]

No unreleased changes yet.

## [0.4.0] — 2026-08-07

### Added
- Real CLI implementations: `confium transparency {dkg,sign,verify,psi,dp,...}` now wires to
  underlying crates instead of printing "coming soon".
- Cookbook recipes for transparency flows.
- Browser playground at <https://www.confium.org/playground/> for interactive demos.
- Production deployment artifacts (K8s manifests, Docker Compose, Grafana dashboards).
- Per-product CHANGELOG (this file).

### Changed
- Workspace version bumped to 0.4.0; all confium-* crates now require 0.4.0 deps.

## [0.3.0] — 2026-08-07

### Added
- Initial release of the `confium-transparency` product facade.
- Re-exports all component crates behind feature flags.
- See <https://www.confium.org/transparency/> for the product overview.

### Migration from 0.2.x
- See <https://github.com/confium/confium/blob/main/docs/migrations/0.2-to-0.3.mdx>.
