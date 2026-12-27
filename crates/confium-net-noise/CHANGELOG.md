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

### Fixed

- Clear the MSRV 1.95-gated clippy lints across the workspace by @[object]

### Added

- Selectable CFRG hybrid KEM combiners on hybrid:// ([#482](https://github.com/confium/confium/pull/482)) by @[object]

### Fixed

- Preserve UnwindSafe/RefUnwindSafe on HybridListener by @[object]

### Added

- ML-KEM-wrapped share envelopes and hybrid PQ transport by @[object]

### Other

- Satisfy clippy in the hybrid and pq_wrap test modules by @[object]
- Size the hybrid framing test's recv buffer to the payload by @[object]

### Other

- Chore(deps)(deps): bump the cargo-dependencies group across 1 directory with 3 updates by @[object]

### Fixed

- Bound the handshake with a 10s read deadline by @[object]

### Added

- Noise_XX encrypted transport for coordinator sessions (BREAKING) by @[object]

### Fixed

- Correct unused-dependency findings by @[object]

### Other

- Clippy-clean tamper assertion by @[object]
- Clippy-clean listen_url construction by @[object]
- Clippy-clean lock handling in noise tests by @[object]
