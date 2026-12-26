//! **Internal implementation crate of [`confium`](https://docs.rs/confium):** depend
//! on `confium` and use `confium::threshold` (feature `threshold`); this crate's API is not a
//! stable surface.
//!
//! Single-entry-point crate for the Confium **Threshold** product.
//!
//! Re-exports the threshold-cryptography crates that comprise the product
//! behind feature flags. Consumers depend on `confium-threshold` instead
//! of pulling 5–12 separate crates.
//!
//! # Example
//!
//! ```toml
//! confium-threshold = { version = "0.3", features = ["cmp20", "frost-p256"] }
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// Core session interface for scheme plugins.
pub use confium_tc_core as core;

/// Registry-derived security profiles (issue #386).
pub mod profile;

pub use profile::{Capabilities, Family, Profile, Scheme};

#[cfg(feature = "cmp20")]
/// CMP20 threshold ECDSA over P-256.
pub use confium_tc_cmp20 as cmp20;

#[cfg(feature = "gg18")]
/// GG18 threshold ECDSA over P-256 (legacy; prefer CMP20).
pub use confium_tc_gg18 as gg18;

#[cfg(feature = "frost-p256")]
/// FROST over P-256.
pub use confium_tc_frost_p256 as frost_p256;

#[cfg(feature = "frost-ed25519")]
/// FROST over Ed25519.
pub use confium_tc_frost_ed25519 as frost_ed25519;

#[cfg(feature = "frost-ed448")]
/// FROST over Ed448.
pub use confium_tc_frost_ed448 as frost_ed448;

#[cfg(feature = "frost-secp256k1")]
/// FROST over secp256k1.
pub use confium_tc_frost_secp256k1 as frost_secp256k1;

#[cfg(feature = "frost-ml-dsa-65")]
/// Threshold ML-DSA-65 (FIPS 204, category 3) — research scheme,
/// opt-in and excluded from `full` (same policy as the
/// `slh-dsa-research` feature): dealer-shared and in-process T-of-N
/// signing with no production claims.
pub use confium_tc_frost_ml_dsa_65 as frost_ml_dsa_65;

#[cfg(feature = "frost-ml-dsa-87")]
/// Threshold ML-DSA-87 (FIPS 204, category 5) — research scheme,
/// opt-in and excluded from `full` (same policy as the
/// `slh-dsa-research` feature).
pub use confium_tc_frost_ml_dsa_87 as frost_ml_dsa_87;

#[cfg(feature = "composite")]
/// RFC 9980 composite threshold signatures (ML-DSA-87+Ed448).
pub use confium_composite_threshold as composite;

#[cfg(feature = "bls")]
/// Threshold BLS.
pub use confium_tc_bls as bls;

#[cfg(feature = "elgamal-p256")]
/// Threshold ElGamal encryption over P-256.
pub use confium_tc_elgamal_p256 as elgamal_p256;

#[cfg(feature = "rsa")]
/// Shoup threshold RSA for existing keys.
pub use confium_tc_rsa as rsa;

#[cfg(feature = "ecdh")]
/// Threshold ECDH key agreement over X25519, X448, P-256, and P-384.
pub use confium_tc_ecdh as ecdh;

#[cfg(feature = "hybrid-kem")]
/// PQ/T hybrid KEM combiners per the CFRG concrete hybrid KEMs draft
/// (ML-KEM-768+X25519, ML-KEM-768+P-256, ML-KEM-1024+P-384,
/// ML-KEM-1024+P-521), with threshold variants.
pub use confium_hybrid_kem as hybrid_kem;
#[cfg(feature = "slh-dsa-research")]
/// Threshold SLH-DSA (FIPS 205) research prototype — dealer-shared
/// seed, T-of-N **controlled** signing.
///
/// Opt-in and deliberately excluded from `full`: this crate is
/// research-grade (no production claims, not audited — see its
/// `SECURITY.md`). It provides T-of-N *control* over an SLH-DSA key,
/// not distributed signing: the combiner transiently holds the
/// reconstructed seed and the signing cost is identical to
/// single-holder SLH-DSA. Production binaries must never inherit it
/// through a blanket feature.
pub use confium_tc_slh_dsa as slh_dsa_research;

#[cfg(feature = "coordinator")]
/// Multi-round orchestration coordinator.
pub use confium_coordinator as coordinator;

#[cfg(feature = "keys")]
/// Threshold key lifecycle, HSM protection, BIP-32.
pub use confium_tc_keys as keys;
