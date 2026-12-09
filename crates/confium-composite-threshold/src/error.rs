//! Error type for RFC 9980 composite threshold assembly.
//!
//! Failures are typed with [`Error`] (thiserror). Every variant maps to
//! a distinct sub-code so a failure cause is identifiable by number,
//! following the scheme-plugin convention. The sub-code base `0x2400`
//! is disjoint from the other scheme plugins
//! (`confium-tc-frost-ed25519` uses `0x2100`, `confium-tc-ml-dsa` uses
//! `0x2200`, `confium-tc-frost-ed448` uses `0x2300`).

/// Base for this crate's sub-codes.
pub const COMPOSITE_THRESHOLD_ERROR_BASE: u32 = 0x2400;

/// Composite threshold assembly failure modes. Each variant maps to a
/// distinct sub-code so a failure cause is identifiable by number.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The ML-DSA-87 component signature is not exactly 4627 octets
    /// (RFC 9980 §5.1.2, Table 7).
    #[error("ML-DSA-87 component signature has invalid length: expected {expected}, got {found}")]
    MlDsaSignatureLength {
        /// Expected ML-DSA-87 signature length.
        expected: usize,
        /// Supplied length.
        found: usize,
    },

    /// The Ed448 component signature is not exactly 114 octets
    /// (RFC 9980 §5.1.1, Table 6).
    #[error("Ed448 component signature has invalid length: expected {expected}, got {found}")]
    Ed448SignatureLength {
        /// Expected Ed448 signature length.
        expected: usize,
        /// Supplied length.
        found: usize,
    },

    /// The composite artifact is not exactly
    /// [`ARTIFACT_LEN`](crate::ARTIFACT_LEN) octets.
    #[error(
        "composite artifact has invalid length: expected {expected} \
         (114-octet Ed448 || 4627-octet ML-DSA-87), got {found}"
    )]
    ArtifactLength {
        /// Expected composite artifact length.
        expected: usize,
        /// Supplied length.
        found: usize,
    },

    /// The ML-DSA-87 threshold signing ceremony failed; the source error
    /// carries the cause (below threshold, malformed share, rejection
    /// budget exhausted, ...).
    #[error("ML-DSA-87 threshold signing failed: {0}")]
    MlDsaSigning(confium_tc_ml_dsa::Error),

    /// The Ed448 threshold signing ceremony failed; the source error
    /// carries the cause (below threshold, malformed share, ...).
    #[error("Ed448 threshold signing failed: {0}")]
    Ed448Signing(confium_tc::Error),
}

/// Sub-codes for [`Error`], combined with
/// [`COMPOSITE_THRESHOLD_ERROR_BASE`].
pub mod code {
    /// ML-DSA-87 component signature length invalid.
    pub const ML_DSA_SIGNATURE_LENGTH: u32 = 0x01;
    /// Ed448 component signature length invalid.
    pub const ED448_SIGNATURE_LENGTH: u32 = 0x02;
    /// Composite artifact length invalid.
    pub const ARTIFACT_LENGTH: u32 = 0x03;
    /// ML-DSA-87 threshold signing failed.
    pub const ML_DSA_SIGNING: u32 = 0x04;
    /// Ed448 threshold signing failed.
    pub const ED448_SIGNING: u32 = 0x05;
}

impl Error {
    /// Stable sub-code for this error. Combined with
    /// [`COMPOSITE_THRESHOLD_ERROR_BASE`] it identifies the cause by
    /// number, matching the scheme-plugin convention.
    #[must_use]
    pub fn code(&self) -> u32 {
        let c = |v: u32| COMPOSITE_THRESHOLD_ERROR_BASE | v;
        match self {
            Self::MlDsaSignatureLength { .. } => c(code::ML_DSA_SIGNATURE_LENGTH),
            Self::Ed448SignatureLength { .. } => c(code::ED448_SIGNATURE_LENGTH),
            Self::ArtifactLength { .. } => c(code::ARTIFACT_LENGTH),
            Self::MlDsaSigning(_) => c(code::ML_DSA_SIGNING),
            Self::Ed448Signing(_) => c(code::ED448_SIGNING),
        }
    }
}

/// Crate result alias.
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_distinct_and_carry_base() {
        let errors = [
            Error::MlDsaSignatureLength {
                expected: 4627,
                found: 0,
            },
            Error::Ed448SignatureLength {
                expected: 114,
                found: 0,
            },
            Error::ArtifactLength {
                expected: 4741,
                found: 0,
            },
            Error::MlDsaSigning(confium_tc_ml_dsa::Error::AggregateVerificationFailed),
            Error::Ed448Signing(confium_tc::error::SchemeInternalSnafu { code: 0x1042u32 }.build()),
        ];
        let mut codes: Vec<u32> = errors.iter().map(Error::code).collect();
        codes.sort_unstable();
        for pair in codes.windows(2) {
            assert_ne!(pair[0], pair[1], "error sub-codes must be distinct");
        }
        for e in &errors {
            assert_eq!(
                e.code() & !COMPOSITE_THRESHOLD_ERROR_BASE,
                e.code() ^ COMPOSITE_THRESHOLD_ERROR_BASE
            );
            assert!(
                e.code() & COMPOSITE_THRESHOLD_ERROR_BASE == COMPOSITE_THRESHOLD_ERROR_BASE,
                "code must carry the crate base: {e:?}"
            );
        }
    }
}
