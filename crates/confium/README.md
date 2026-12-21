# confium

[![crates.io](https://img.shields.io/crates/v/confium.svg)](https://crates.io/crates/confium)
[![docs.rs](https://img.shields.io/docsrs/confium)](https://docs.rs/confium)
[![license](https://img.shields.io/badge/license-BSD--2--Clause-blue.svg)](LICENSE)

**The one crate to add.** [Confium](https://www.confium.org/) is a
multi-stakeholder threshold cryptography framework: add `confium` and
pick the use-case features you need — or take the default `full` build,
which enables everything portable.

```toml
[dependencies]
confium = "0.10"
```

Each module re-exports the matching workspace crate:

| Module | What it provides |
| --- | --- |
| `engine` | Plugin engine: loader, registry, FFI entry points |
| `api` | Public Rust API and plugin SDK |
| `macros` | Proc-macros for plugin authors (`#[plugin_interface]`, `#[export]`) |
| `threshold` | Threshold product facade — T-of-N distributed signing |
| `pki` | X.509 certificates, CMS, XMLDSig, delegation |
| `transparency` | RFC 6962 Merkle logs, OTS anchoring, ERS archival |
| `signatif` | SIGNATIF framework: trust graph, co-signed artifacts, verification pipeline |
| `keyless` | OIDC-based keyless threshold signing |
| `verify` | Multi-language verification facade |

## Use-case features

`default = ["full"]` enables every portable feature. Disable default
features and pick only what you use:

| Feature | What it adds |
| --- | --- |
| `threshold` | Threshold product facade and every production scheme — CMP20, GG18, FROST, threshold RSA / ECDH / ML-KEM, HQC, hybrid KEM |
| `research` | *Opt-in* research schemes — threshold ML-DSA / SLH-DSA / MAYO / BLS / ECIES / BFV, ring signatures (not in `full`) |
| `pki`, `adapters` | Certificates, composite signatures, PKCS#11 / OpenSSL / JCE / TLS adapters |
| `transparency`, `registry`, `publish` | Transparency log, plugin catalogue |
| `signatif`, `keyless`, `verify` | SIGNATIF, keyless signing, verification facade |
| `verify-pqc` | NIST on-ramp Round 3 verify-only backends (pure Rust); `onramp-c` adds the vendored-C SQIsign / MAYO backends (not in `full`, POSIX + C toolchain) |
| `store` (+ `store-pkcs11`, `store-openpgp-card`) | Compartmentalized key storage; `store-tpm` and `store-cloud` are opt-in |
| `net` (+ `net-tcp`, `net-quic`, `net-ws`, `net-noise`) | Multi-party transports |
| `services` | Coordinator, daemon, out-of-process sandbox; `sandbox-wasm` (wasmtime) is opt-in |
| `crypto-vss`, `crypto-zk`, `privacy`, `patterns` | VSS/NIZK, ZK proofs, privacy tools, deployment patterns |
| `observability`, `deployment`, `ceremony`, `cbom`, `conformance`, `testing` | Operations and tooling |

```toml
# Minimal threshold-signing build
[dependencies]
confium = { version = "0.10", default-features = false, features = ["threshold"] }
```

## License

BSD-2-Clause, same as the rest of Confium.
