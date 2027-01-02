//! # Confium — the one crate to add
//!
//! Confium is a multi-stakeholder threshold cryptography framework.
//! This crate is the single Rust entry point for users: add `confium`
//! and pick the use-case features you need — or take the default `full`
//! build, which enables everything portable.
//!
//! Each module re-exports the matching workspace crate:
//!
//! | Module | What it provides |
//! |---|---|
//! | [`engine`] | Plugin engine: loader, registry, FFI entry points |
//! | [`api`] | Public Rust API and plugin SDK |
//! | [`macros`] | Proc-macros for plugin authors (`#[plugin_interface]`, `#[export]`) |
//! | [`threshold`] | Threshold product facade — T-of-N distributed signing |
//! | [`pki`] | X.509 certificates, CMS, XMLDSig, delegation |
//! | [`transparency`] | RFC 6962 Merkle logs, OTS anchoring, ERS archival |
//! | [`signatif`] | SIGNATIF framework: trust graph, co-signed artifacts, verification pipeline |
//! | [`keyless`] | OIDC-based keyless threshold signing |
//! | [`verify`] | Multi-language verification facade |
//!
//! # Use-case features
//!
//! `default = ["full"]` enables every portable feature below. Disable
//! default features and pick only what you use:
//!
//! - `threshold` — threshold product facade and every production scheme
//!   (CMP20, GG18, FROST, threshold RSA / ECDH / ML-KEM / HQC, hybrid KEM)
//! - `research` — *opt-in* research schemes (threshold ML-DSA / SLH-DSA /
//!   MAYO / BLS / ECIES / BFV, ring signatures)
//! - `pki`, `adapters` — certificates, composite signatures, PKCS#11 /
//!   OpenSSL / JCE / TLS adapters
//! - `transparency`, `registry`, `publish` — transparency log, plugin catalogue
//! - `signatif`, `keyless`, `verify` — verification surface
//! - `store` (+ `store-pkcs11`, `store-openpgp-card`; opt-in: `store-tpm`,
//!   `store-cloud`)
//! - `net` (+ `net-tcp`, `net-quic`, `net-ws`, `net-noise`)
//! - `services` — coordinator, daemon, out-of-process sandbox; opt-in:
//!   `sandbox-wasm`
//! - `crypto-vss`, `crypto-zk`, `privacy`, `patterns`, `observability`,
//!   `deployment`, `ceremony`, `cbom`, `testing`
//!
//! Workspace crates that are `publish = false` (`confium-verify-pqc`,
//! `confium-conformance`, `confium-tc-mayo`) cannot be dependencies of a
//! published crate, so they are not re-exported here.
//!
//! Migrating from a standalone `confium-*` crate: replace the crate dependency
//! with `confium` and swap the crate name for the matching module path
//! (e.g. `confium_tc_ml_kem::` → `confium::tc_ml_kem::`). Each internal
//! crate's README and docs page carry its module path; the repository's
//! `docs/migrations/standalone-crates-to-confium.mdx` has the full table.

#![forbid(unsafe_code)]

pub use confium_api as api;
pub use confium_core as engine;
pub use confium_macros as macros;

#[cfg(feature = "threshold")]
pub use confium_bp384 as bp384;
#[cfg(feature = "threshold")]
pub use confium_bp512 as bp512;
#[cfg(feature = "threshold")]
pub use confium_hqc as hqc;
#[cfg(feature = "threshold")]
pub use confium_hybrid_kem as hybrid_kem;
#[cfg(feature = "threshold")]
pub use confium_tc as tc;
#[cfg(feature = "threshold")]
pub use confium_tc_cmp20 as tc_cmp20;
#[cfg(feature = "threshold")]
pub use confium_tc_core as tc_core;
#[cfg(feature = "threshold")]
pub use confium_tc_ecdh as tc_ecdh;
#[cfg(feature = "threshold")]
pub use confium_tc_elgamal_p256 as tc_elgamal_p256;
#[cfg(feature = "threshold")]
pub use confium_tc_frost_ed448 as tc_frost_ed448;
#[cfg(feature = "threshold")]
pub use confium_tc_frost_ed25519 as tc_frost_ed25519;
#[cfg(feature = "threshold")]
pub use confium_tc_frost_p256 as tc_frost_p256;
#[cfg(feature = "threshold")]
pub use confium_tc_frost_secp256k1 as tc_frost_secp256k1;
#[cfg(feature = "threshold")]
pub use confium_tc_gg18 as tc_gg18;
#[cfg(feature = "threshold")]
pub use confium_tc_hqc as tc_hqc;
#[cfg(feature = "threshold")]
pub use confium_tc_keys as tc_keys;
#[cfg(feature = "threshold")]
pub use confium_tc_ml_kem as tc_ml_kem;
#[cfg(feature = "threshold")]
pub use confium_tc_rsa as tc_rsa;
#[cfg(feature = "threshold")]
pub use confium_threshold as threshold;

#[cfg(feature = "research")]
pub use confium_ring as ring;
#[cfg(feature = "research")]
pub use confium_tc_bls as tc_bls;
#[cfg(feature = "research")]
pub use confium_tc_ecies_p256 as tc_ecies_p256;
#[cfg(feature = "research")]
pub use confium_tc_fhe_bfv as tc_fhe_bfv;
#[cfg(feature = "research")]
pub use confium_tc_frost_ml_dsa_65 as tc_frost_ml_dsa_65;
#[cfg(feature = "research")]
pub use confium_tc_frost_ml_dsa_87 as tc_frost_ml_dsa_87;
#[cfg(feature = "research")]
pub use confium_tc_ml_dsa as tc_ml_dsa;
#[cfg(feature = "research")]
pub use confium_tc_slh_dsa as tc_slh_dsa;

#[cfg(feature = "pki")]
pub use confium_attributes as attributes;
#[cfg(feature = "pki")]
pub use confium_composite as composite;
#[cfg(feature = "pki")]
pub use confium_composite_threshold as composite_threshold;
#[cfg(feature = "pki")]
pub use confium_pki as pki;
#[cfg(feature = "pki")]
pub use confium_pki_tc as pki_tc;

#[cfg(feature = "adapters")]
pub use confium_jce_provider as jce_provider;
#[cfg(feature = "adapters")]
pub use confium_openssl_provider as openssl_provider;
#[cfg(feature = "adapters")]
pub use confium_pkcs11_server as pkcs11_server;
#[cfg(feature = "adapters")]
pub use confium_tls_signer as tls_signer;

#[cfg(feature = "transparency")]
pub use confium_transparency as transparency;

#[cfg(feature = "signatif")]
pub use confium_signatif as signatif;

#[cfg(feature = "keyless")]
pub use confium_keyless as keyless;
#[cfg(feature = "keyless")]
pub use confium_oidc as oidc;

#[cfg(feature = "verify")]
pub use confium_verify as verify;
#[cfg(feature = "verify")]
pub use confium_verify_server as verify_server;

#[cfg(feature = "store")]
pub use confium_store as store;

#[cfg(feature = "store-pkcs11")]
pub use confium_store_pkcs11 as store_pkcs11;

#[cfg(feature = "store-tpm")]
pub use confium_store_tpm as store_tpm;

#[cfg(feature = "store-cloud")]
pub use confium_store_cloud as store_cloud;

#[cfg(feature = "store-openpgp-card")]
pub use confium_store_openpgp_card as store_openpgp_card;

#[cfg(feature = "net")]
pub use confium_net as net;

#[cfg(feature = "net-tcp")]
pub use confium_net_tcp as net_tcp;

#[cfg(feature = "net-quic")]
pub use confium_net_quic as net_quic;

#[cfg(feature = "net-ws")]
pub use confium_net_ws as net_ws;

#[cfg(feature = "net-noise")]
pub use confium_net_noise as net_noise;

#[cfg(feature = "services")]
pub use confium_coordinator as coordinator;
#[cfg(feature = "services")]
pub use confium_daemon as daemon;
#[cfg(feature = "services")]
pub use confium_sandbox_process as sandbox_process;

#[cfg(feature = "sandbox-wasm")]
pub use confium_sandbox_wasm as sandbox_wasm;

#[cfg(feature = "crypto-vss")]
pub use confium_crypto_vss as crypto_vss;

#[cfg(feature = "crypto-zk")]
pub use confium_crypto_zk as crypto_zk;

#[cfg(feature = "privacy")]
pub use confium_privacy as privacy;

#[cfg(feature = "patterns")]
pub use confium_patterns as patterns;

#[cfg(feature = "observability")]
pub use confium_observability as observability;

#[cfg(feature = "deployment")]
pub use confium_deployment as deployment;

#[cfg(feature = "ceremony")]
pub use confium_ceremony as ceremony;

#[cfg(feature = "cbom")]
pub use confium_cbom as cbom;

#[cfg(feature = "registry")]
pub use confium_registry as registry;

#[cfg(feature = "publish")]
pub use confium_publish as publish;

#[cfg(feature = "testing")]
pub use confium_mock_plugin as mock_plugin;
#[cfg(feature = "testing")]
pub use confium_test_harness as test_harness;
