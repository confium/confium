//! **Internal implementation crate of [`confium`](https://docs.rs/confium):** depend
//! on `confium` and use `confium::tc_frost_ml_dsa_65` (feature `research`); this crate's API is not a
//! stable surface.
//!
//! Threshold ML-DSA-65 (FIPS 204) — research scheme.
//!
//! This crate was a 91-line skeleton; it is now a thin façade over the
//! real, parameterised implementation in [`confium_tc_ml_dsa`]. The
//! sharing and aggregation protocol, the lattice arithmetic it needs,
//! and the link-time scheme registration (`Threshold-ML-DSA-65` /
//! `Threshold-ML-DSA-65-DEALER`) all live in the core crate, compiled
//! once and instantiated for ML-DSA-44/65/87.
//!
//! The historical placeholder types ([`ThresholdPublicKey`], [`Share`],
//! [`FrostMlDsaError`], [`ALGORITHM`]) are kept for source compatibility
//! with the published 0.10 API, but they are no longer the way to use
//! the scheme; use [`confium_tc_ml_dsa::dealer`],
//! [`confium_tc_ml_dsa::inprocess`], and the re-exported scheme types.
//!
//! # Research status
//!
//! No production claims; see [`confium_tc_ml_dsa::SECURITY`]
//! for the trust model and the leakage analysis.
//!
//! # Example
//!
//! ```no_run
//! use confium_tc_frost_ml_dsa_65::inprocess;
//! use ml_dsa::{MlDsa65, SigningKey};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let ssk = SigningKey::<MlDsa65>::from_seed(&[7u8; 32].into());
//! #[allow(deprecated)]
//! let expanded = ssk.expanded_key().to_expanded().to_vec();
//!
//! let output = inprocess::dealer_keygen::<MlDsa65>(&expanded, 2, 3)?;
//! let signature = inprocess::threshold_sign::<MlDsa65>(
//!     &output.shares[..2],
//!     2,
//!     b"hello ml-dsa",
//! )?;
//! assert_eq!(signature.len(), confium_tc_frost_ml_dsa_65::signature_size());
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use serde::{Deserialize, Serialize};

pub use confium_tc_ml_dsa::{
    DealerOutput, Error as MlDsaError, ML_DSA_ERROR_BASE, Params, PartyShare,
    Result as MlDsaResult, SECURITY, SIGN_PROTOCOL_ROUNDS, SchemeSet, ThresholdMlDsa65,
    ThresholdMlDsa65Dealer, dealer, dkg, encode, inprocess, lagrange, params, poly, sampling,
    scheme, sign,
};

/// Historical algorithm identifier from the skeleton release.
///
/// The registered scheme name is [`SCHEME_NAME`]; this constant is kept
/// only so existing dependents continue to compile.
pub const ALGORITHM: &str = "FROST-ML-DSA-65";

/// ML-DSA-65 public key size in bytes (1952, FIPS 204).
///
/// Kept from the published API; [`public_key_size`] derives the same
/// value from the parameter types.
pub const PUBLIC_KEY_SIZE: usize = 1952;

/// ML-DSA-65 signature size in bytes (3309, FIPS 204).
///
/// Kept from the published API; [`signature_size`] derives the same
/// value from the parameter types.
pub const SIGNATURE_SIZE: usize = 3309;

/// The canonical name of the threshold ML-DSA-65 signing scheme.
pub const SCHEME_NAME: &str = <ml_dsa::MlDsa65 as SchemeSet>::SIGN_SCHEME;

/// The canonical name of the threshold ML-DSA-65 dealer ceremony.
pub const DEALER_SCHEME_NAME: &str = <ml_dsa::MlDsa65 as SchemeSet>::DEALER_SCHEME;

/// Derived FIPS 204 parameters for ML-DSA-65.
#[must_use]
pub fn parameters() -> Params {
    Params::of::<ml_dsa::MlDsa65>()
}

/// ML-DSA-65 public key size in bytes (derived; 1952 per FIPS 204).
#[must_use]
pub fn public_key_size() -> usize {
    parameters().public_key_bytes
}

/// ML-DSA-65 signature size in bytes (derived; 3309 per FIPS 204).
#[must_use]
pub fn signature_size() -> usize {
    parameters().signature_bytes
}

/// Historical public-key wrapper from the skeleton release.
///
/// The real API represents the aggregate key as the standard ML-DSA
/// encoded public key bytes carried by [`PartyShare::public_key`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThresholdPublicKey {
    /// Public key bytes.
    pub bytes: Vec<u8>,
}

/// Historical share wrapper from the skeleton release.
///
/// The real API represents shares as encoded share blobs produced by
/// [`confium_tc_ml_dsa::dealer::dealer_share`] and parsed into
/// [`PartyShare`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Share {
    /// Party index.
    pub party_index: u32,
    /// Share bytes.
    pub bytes: Vec<u8>,
}

/// Historical error type from the skeleton release.
///
/// The real API uses [`MlDsaError`].
#[derive(Debug, thiserror::Error)]
pub enum FrostMlDsaError {
    /// Threshold not met.
    #[error("threshold not met: have {have}, need {need}")]
    ThresholdNotMet {
        /// Have count.
        have: usize,
        /// Need count.
        need: u32,
    },
    /// The historical skeleton reported unsupported operations here;
    /// every operation is now implemented, so the variant is retained
    /// only for source compatibility and is never produced by this
    /// crate.
    #[error("historical skeleton error: {0}")]
    ResearchOnly(String),
}

/// Validate that a public key has the correct length for ML-DSA-65.
///
/// # Errors
///
/// [`FrostMlDsaError::ResearchOnly`] when the length does not match
/// [`PUBLIC_KEY_SIZE`] (the historical variant is retained for source
/// compatibility).
pub fn validate_public_key(pk: &ThresholdPublicKey) -> Result<(), FrostMlDsaError> {
    if pk.bytes.len() != PUBLIC_KEY_SIZE {
        return Err(FrostMlDsaError::ResearchOnly(format!(
            "expected public key length {PUBLIC_KEY_SIZE}, got {}",
            pk.bytes.len()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_dsa::{MlDsa65, SigningKey};

    #[test]
    fn algorithm_id_kept_for_compatibility() {
        assert_eq!(ALGORITHM, "FROST-ML-DSA-65");
        assert_eq!(SCHEME_NAME, "Threshold-ML-DSA-65");
        assert_eq!(DEALER_SCHEME_NAME, "Threshold-ML-DSA-65-DEALER");
    }

    #[test]
    fn derived_sizes_match_published_constants() {
        assert_eq!(public_key_size(), PUBLIC_KEY_SIZE);
        assert_eq!(signature_size(), SIGNATURE_SIZE);
        assert_eq!(parameters().eta, 4);
    }

    #[test]
    fn validate_correct_size() {
        let pk = ThresholdPublicKey {
            bytes: vec![0u8; PUBLIC_KEY_SIZE],
        };
        validate_public_key(&pk).unwrap();
    }

    #[test]
    fn validate_wrong_size_fails() {
        let pk = ThresholdPublicKey {
            bytes: vec![0u8; 100],
        };
        let result = validate_public_key(&pk);
        assert!(matches!(result, Err(FrostMlDsaError::ResearchOnly(_))));
    }

    #[test]
    fn real_scheme_is_reachable_from_the_facade() {
        // The re-export must carry the working dealer + sign path, and
        // the produced signature must verify with the unmodified
        // verifier.
        use ml_dsa::VerifyingKey;
        let ssk = SigningKey::<MlDsa65>::from_seed(&[3u8; 32].into());
        #[allow(deprecated)]
        let expanded = ssk.expanded_key().to_expanded().to_vec();
        let output = inprocess::dealer_keygen::<MlDsa65>(&expanded, 2, 3).expect("dealer");
        let signature =
            inprocess::threshold_sign::<MlDsa65>(&output.shares[..2], 2, b"facade").expect("sign");
        let enc: ml_dsa::EncodedVerifyingKey<MlDsa65> =
            output.public_key.as_slice().try_into().expect("pk size");
        let vk = VerifyingKey::<MlDsa65>::decode(&enc);
        let sig_enc: ml_dsa::EncodedSignature<MlDsa65> =
            signature.as_slice().try_into().expect("sig size");
        let sig = ml_dsa::Signature::<MlDsa65>::decode(&sig_enc).expect("decode signature");
        assert!(
            vk.verify_with_context(b"facade", &[], &sig),
            "signature must verify"
        );
    }
}
