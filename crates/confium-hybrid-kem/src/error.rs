//! Error type for the PQ/T hybrid KEM combiners.
//!
//! Failures are typed with [`Error`] (thiserror), each variant carrying
//! a distinct stable sub-code combined with [`HYBRID_KEM_ERROR_BASE`] so
//! a failure cause is identifiable by number.
//!
//! The sub-code base `0x2700` is disjoint from the other scheme plugins
//! (`confium-tc-frost-ed25519` uses `0x2100`, `confium-tc-ml-dsa` uses
//! `0x2200`, `confium-tc-frost-ed448` uses `0x2300`,
//! `confium-composite-threshold` uses `0x2400`, `confium-tc-ml-kem`
//! uses `0x2500`, and `confium-tc-ecdh` / `confium-tc-slh-dsa` use
//! `0x2600`).

/// Base for this crate's error sub-codes.
pub const HYBRID_KEM_ERROR_BASE: u32 = 0x2700;

/// Hybrid KEM failure modes. Each variant maps to a distinct sub-code
/// so a failure cause is identifiable by number.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A hybrid decapsulation seed must be exactly
    /// [`crate::SEED_SIZE`] (32) bytes.
    #[error("invalid seed length: expected {expected}, found {found}")]
    InvalidSeedLength {
        /// Required seed length in bytes.
        expected: usize,
        /// Supplied seed length in bytes.
        found: usize,
    },

    /// A hybrid encapsulation key must be exactly the instance's
    /// `NEK_SIZE` bytes.
    #[error("invalid encapsulation key length: expected {expected}, found {found}")]
    InvalidEncapsulationKeyLength {
        /// Required encapsulation-key length in bytes.
        expected: usize,
        /// Supplied encapsulation-key length in bytes.
        found: usize,
    },

    /// A hybrid ciphertext must be exactly the instance's
    /// `NCT_SIZE` bytes.
    #[error("invalid ciphertext length: expected {expected}, found {found}")]
    InvalidCiphertextLength {
        /// Required ciphertext length in bytes.
        expected: usize,
        /// Supplied ciphertext length in bytes.
        found: usize,
    },

    /// Deterministic encapsulation randomness must be exactly the
    /// instance's `NRANDOM_SIZE` bytes.
    #[error("invalid encapsulation randomness length: expected {expected}, found {found}")]
    InvalidRandomnessLength {
        /// Required randomness length in bytes.
        expected: usize,
        /// Supplied randomness length in bytes.
        found: usize,
    },

    /// The seed-to-scalar derivation failed: every candidate chunk of
    /// the PRG output was rejected (non-canonical or zero). For an
    /// honest seed this is cryptographically unreachable.
    #[error("scalar derivation failed: rejection sampling exhausted the seed")]
    ScalarDerivationFailed,

    /// A traditional-component group element (the encapsulation-key or
    /// ciphertext element) failed validation: malformed SEC1 encoding,
    /// point at infinity, or off-curve.
    #[error("invalid group element in the traditional component")]
    InvalidGroupElement,

    /// The OS randomness source failed.
    #[error("randomness source failure: {0}")]
    Randomness(String),

    /// Threshold operations were requested for an instance whose
    /// traditional component has no threshold support (P-521: not yet
    /// implemented in `confium-tc-ecdh` — see its gap table).
    #[error("threshold mode is not available for this instance's traditional component")]
    ThresholdUnsupportedGroup,

    /// The number of supplied share blobs does not match the ceremony
    /// threshold.
    #[error(
        "share count mismatch: expected exactly {expected} shares per component, found {found}"
    )]
    ShareCountMismatch {
        /// Threshold the ceremony runs at (the required share count).
        expected: usize,
        /// Number of supplied share blobs.
        found: usize,
    },

    /// A share blob belongs to a different component configuration
    /// (curve or parameter set) than this instance.
    #[error("share was produced for a different component configuration")]
    ShareComponentMismatch,

    /// An error surfaced by the traditional-component crate
    /// (`confium-tc-ecdh`): one-shot DH failures, share/commitment
    /// errors, below-threshold ceremonies.
    #[error("traditional component failure: {0}")]
    Traditional(#[from] confium_tc_ecdh::Error),

    /// An error surfaced by the post-quantum component crate
    /// (`confium-tc-ml-kem`): share/commitment errors,
    /// below-threshold ceremonies.
    #[error("post-quantum component failure: {0}")]
    PostQuantum(#[from] confium_tc_ml_kem::Error),
}

/// Sub-codes for [`Error`], combined with [`HYBRID_KEM_ERROR_BASE`] at
/// the framework boundary.
pub mod code {
    /// [`Error::InvalidSeedLength`].
    pub const INVALID_SEED_LENGTH: u32 = 0x01;
    /// [`Error::InvalidEncapsulationKeyLength`].
    pub const INVALID_ENCAPSULATION_KEY_LENGTH: u32 = 0x02;
    /// [`Error::InvalidCiphertextLength`].
    pub const INVALID_CIPHERTEXT_LENGTH: u32 = 0x03;
    /// [`Error::InvalidRandomnessLength`].
    pub const INVALID_RANDOMNESS_LENGTH: u32 = 0x04;
    /// [`Error::ScalarDerivationFailed`].
    pub const SCALAR_DERIVATION_FAILED: u32 = 0x05;
    /// [`Error::InvalidGroupElement`].
    pub const INVALID_GROUP_ELEMENT: u32 = 0x06;
    /// [`Error::Randomness`].
    pub const RANDOMNESS: u32 = 0x07;
    /// [`Error::ThresholdUnsupportedGroup`].
    pub const THRESHOLD_UNSUPPORTED_GROUP: u32 = 0x08;
    /// [`Error::ShareCountMismatch`].
    pub const SHARE_COUNT_MISMATCH: u32 = 0x09;
    /// [`Error::ShareComponentMismatch`].
    pub const SHARE_COMPONENT_MISMATCH: u32 = 0x0A;
    /// [`Error::Traditional`].
    pub const TRADITIONAL: u32 = 0x0B;
    /// [`Error::PostQuantum`].
    pub const POST_QUANTUM: u32 = 0x0C;
}

/// Convenience alias for results of hybrid KEM operations.
pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    /// Stable sub-code for this error: [`HYBRID_KEM_ERROR_BASE`] with
    /// the variant-specific value in the low bits.
    #[must_use]
    pub fn code(&self) -> u32 {
        let c = |v: u32| HYBRID_KEM_ERROR_BASE | v;
        match self {
            Error::InvalidSeedLength { .. } => c(code::INVALID_SEED_LENGTH),
            Error::InvalidEncapsulationKeyLength { .. } => {
                c(code::INVALID_ENCAPSULATION_KEY_LENGTH)
            }
            Error::InvalidCiphertextLength { .. } => c(code::INVALID_CIPHERTEXT_LENGTH),
            Error::InvalidRandomnessLength { .. } => c(code::INVALID_RANDOMNESS_LENGTH),
            Error::ScalarDerivationFailed => c(code::SCALAR_DERIVATION_FAILED),
            Error::InvalidGroupElement => c(code::INVALID_GROUP_ELEMENT),
            Error::Randomness(_) => c(code::RANDOMNESS),
            Error::ThresholdUnsupportedGroup => c(code::THRESHOLD_UNSUPPORTED_GROUP),
            Error::ShareCountMismatch { .. } => c(code::SHARE_COUNT_MISMATCH),
            Error::ShareComponentMismatch => c(code::SHARE_COMPONENT_MISMATCH),
            Error::Traditional(_) => c(code::TRADITIONAL),
            Error::PostQuantum(_) => c(code::POST_QUANTUM),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_within_the_base_and_unique() {
        let e = |v: u32| HYBRID_KEM_ERROR_BASE | v;
        let all = [
            Error::ScalarDerivationFailed,
            Error::InvalidGroupElement,
            Error::ThresholdUnsupportedGroup,
            Error::ShareComponentMismatch,
            Error::InvalidSeedLength {
                expected: 32,
                found: 0,
            },
            Error::InvalidEncapsulationKeyLength {
                expected: 1216,
                found: 0,
            },
            Error::InvalidCiphertextLength {
                expected: 1120,
                found: 0,
            },
            Error::InvalidRandomnessLength {
                expected: 64,
                found: 0,
            },
            Error::Randomness("x".into()),
            Error::ShareCountMismatch {
                expected: 2,
                found: 1,
            },
        ];
        let mut seen = std::collections::BTreeSet::new();
        for err in all {
            let code = err.code();
            assert_eq!(code & !HYBRID_KEM_ERROR_BASE, code ^ HYBRID_KEM_ERROR_BASE);
            assert!(code & HYBRID_KEM_ERROR_BASE == HYBRID_KEM_ERROR_BASE);
            assert!(seen.insert(code), "duplicate code {code:#x}");
        }
        assert_eq!(Error::ScalarDerivationFailed.code(), e(0x05));
    }
}
