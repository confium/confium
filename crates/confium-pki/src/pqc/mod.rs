//! Post-quantum (PQC) algorithm support: OIDs, SPKI/CSR, and CMS.
//!
//! This module implements the PQC layer of issue #379:
//!
//! - [`oids`] — the NIST CSOR OID table for ML-DSA (FIPS 204) and
//!   SLH-DSA (FIPS 205), plus RFC 10073 composite ML-DSA identifiers
//!   (always compiled; no feature required).
//! - [`mldsa`] — ML-DSA-44/65/87 key generation, SPKI construction,
//!   PKCS#10 CSR creation/parse/verify, self-signed certificate
//!   creation, and RFC 9882 CMS SignedData sign/verify behind the
//!   `ml-dsa-pki` feature.
//! - [`slhdsa`] — SLH-DSA-SHA2-128s / SLH-DSA-SHAKE-128s key
//!   generation, SPKI and CSR support behind the `slh-dsa-pki` feature.
//!
//! Key encodings follow the standards: ML-DSA public keys are the raw
//! ρ‖t₁ encoding (1312/1952/2592 bytes per FIPS 204) and signatures the
//! raw encoded c̃‖z‖h (2420/3309/4627 bytes); SLH-DSA-SHA2-128s /
//! SHAKE-128s public keys are 32 bytes and signatures 7856 bytes (FIPS
//! 205). AlgorithmIdentifier parameters are ABSENT for all pure PQC
//! algorithm identifiers (RFC 9881 §4 / RFC 9909 §4). Composite
//! *certificates* (X-Wing and other hybrid cert formats) are out of
//! scope; only the composite algorithm identifiers are provided.
//!
//! # Example
//!
//! ```
//! # #[cfg(feature = "ml-dsa-pki")]
//! # fn example() -> Result<(), confium_pki::pqc::PqcError> {
//! use core::str::FromStr as _;
//! use confium_pki::pqc::mldsa::{MlDsaAlgorithm, MlDsaCsr, MlDsaKeyPair, create_mldsa_csr};
//! use x509_cert::name::Name;
//!
//! let key_pair = MlDsaKeyPair::generate(MlDsaAlgorithm::MlDsa65);
//! let subject = Name::from_str("CN=pqc.example.confium")?;
//! let csr_der = create_mldsa_csr(&subject, &key_pair)?;
//! let csr = MlDsaCsr::from_der(&csr_der)?;
//! csr.verify_self_signature()?;
//! # Ok(())
//! # }
//! # #[cfg(not(feature = "ml-dsa-pki"))]
//! # fn example() -> Result<(), confium_pki::pqc::PqcError> { Ok(()) }
//! ```

pub mod oids;

#[cfg(feature = "ml-dsa-pki")]
pub mod mldsa;

#[cfg(feature = "slh-dsa-pki")]
pub mod slhdsa;

pub use oids::*;

#[cfg(feature = "ml-dsa-pki")]
pub use mldsa::*;

#[cfg(feature = "slh-dsa-pki")]
pub use slhdsa::*;

/// Errors raised by the PQC modules.
#[derive(Debug, thiserror::Error)]
pub enum PqcError {
    /// DER encode/decode failure.
    #[error("DER encode/decode error: {0}")]
    Der(#[from] der::Error),

    /// The algorithm OID is not one this crate implements.
    #[error("unsupported algorithm OID: {0}")]
    UnsupportedAlgorithm(String),

    /// The public key bytes are not a valid key for this parameter set.
    #[error("invalid {set} public key: expected {expected} bytes, got {found}")]
    InvalidPublicKey {
        /// The parameter-set name (e.g. `"ML-DSA-65"`).
        set: &'static str,
        /// The expected encoded length in bytes.
        expected: usize,
        /// The length that was supplied.
        found: usize,
    },

    /// The signature bytes are not a valid signature for this parameter set.
    #[error("invalid {set} signature: expected {expected} bytes, got {found}")]
    InvalidSignature {
        /// The parameter-set name (e.g. `"ML-DSA-65"`).
        set: &'static str,
        /// The expected encoded length in bytes.
        expected: usize,
        /// The length that was supplied.
        found: usize,
    },

    /// The signature did not verify.
    #[error("{set} signature verification failed")]
    VerificationFailed {
        /// The parameter-set name (e.g. `"ML-DSA-65"`).
        set: &'static str,
    },

    /// AlgorithmIdentifier parameters were present where RFC 9881 /
    /// RFC 9909 require them to be absent.
    #[error("algorithm identifier parameters MUST be absent for {0}")]
    UnexpectedParameters(String),

    /// The subject name could not be parsed or encoded.
    #[error("invalid subject name: {0}")]
    SubjectName(String),

    /// X.509 certificate construction failed.
    #[error("certificate build error: {0}")]
    Certificate(String),

    /// CMS SignedData construction or resolution failed.
    #[error("CMS error: {0}")]
    Cms(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_display_round_trip() {
        let err = PqcError::InvalidPublicKey {
            set: "ML-DSA-65",
            expected: 1952,
            found: 3,
        };
        assert_eq!(
            err.to_string(),
            "invalid ML-DSA-65 public key: expected 1952 bytes, got 3"
        );
    }
}
