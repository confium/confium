//! Error types for the threshold RSA crate.

/// Stable error codes reported through the framework boundary.
pub mod code {
    /// Malformed or missing share material.
    pub const BAD_SHARE: u32 = 0x01;
    /// Malformed round message.
    pub const BAD_ROUND_MESSAGE: u32 = 0x02;
    /// Fewer than threshold partial signatures.
    pub const BELOW_THRESHOLD: u32 = 0x03;
    /// A partial signature was identified as invalid.
    pub const IDENTIFIED_BYZANTINE: u32 = 0x04;
    /// The combined signature failed verification.
    pub const BAD_SIGNATURE: u32 = 0x05;
    /// Invalid dealer key material.
    pub const INVALID_KEY_MATERIAL: u32 = 0x06;
    /// Unsupported padding mode or hash identifier.
    pub const UNSUPPORTED_PADDING: u32 = 0x07;
    /// Session not complete.
    pub const SESSION_NOT_COMPLETE: u32 = 0x08;
    /// Internal invariant violation.
    pub const INTERNAL: u32 = 0x09;
    /// Exponent not coprime to the interpolation factor.
    pub const UNSUPPORTED_EXPONENT: u32 = 0x0A;
}

/// Errors from the threshold RSA scheme.
#[derive(Debug, thiserror::Error)]
pub enum RsaError {
    /// Malformed or missing share material.
    #[error("malformed share material: {0}")]
    BadShare(&'static str),
    /// Malformed round message.
    #[error("malformed round message: {0}")]
    BadRoundMessage(&'static str),
    /// Fewer than threshold partial signatures were provided.
    #[error("below threshold: have {have}, need {need}")]
    BelowThreshold {
        /// Number of partial signatures.
        have: usize,
        /// Threshold.
        need: u32,
    },
    /// A partial signature was identified as invalid.
    #[error("identified byzantine partial signature from party {party}")]
    IdentifiedByzantine {
        /// 1-based party index.
        party: u64,
    },
    /// The combined signature failed verification.
    #[error("combined signature failed verification")]
    BadSignature,
    /// Invalid dealer key material.
    #[error("invalid key material: {0}")]
    InvalidKeyMaterial(&'static str),
    /// Unsupported padding mode or hash identifier.
    #[error("unsupported padding or hash: {0}")]
    UnsupportedPadding(&'static str),
    /// Session not complete.
    #[error("session is not complete")]
    SessionNotComplete,
    /// Internal invariant violation.
    #[error("internal error: {0}")]
    Internal(&'static str),
    /// The public exponent is not coprime to 4*(n!)^2.
    #[error("public exponent is not usable with this roster: {0}")]
    UnsupportedExponent(&'static str),
    /// Error returned by the session framework.
    #[error("framework error: {0}")]
    Framework(#[from] confium_tc::Error),
}

/// Crate result alias.
pub type Result<T> = std::result::Result<T, RsaError>;

impl RsaError {
    /// Stable sub-code for the framework boundary.
    #[must_use]
    pub fn code(&self) -> u32 {
        match self {
            Self::BadShare(_) => code::BAD_SHARE,
            Self::BadRoundMessage(_) => code::BAD_ROUND_MESSAGE,
            Self::BelowThreshold { .. } => code::BELOW_THRESHOLD,
            Self::IdentifiedByzantine { .. } => code::IDENTIFIED_BYZANTINE,
            Self::BadSignature => code::BAD_SIGNATURE,
            Self::InvalidKeyMaterial(_) => code::INVALID_KEY_MATERIAL,
            Self::UnsupportedPadding(_) => code::UNSUPPORTED_PADDING,
            Self::SessionNotComplete => code::SESSION_NOT_COMPLETE,
            Self::Internal(_) => code::INTERNAL,
            Self::UnsupportedExponent(_) => code::UNSUPPORTED_EXPONENT,
            Self::Framework(_) => code::INTERNAL,
        }
    }

    /// Wrap as the framework's scheme-internal error.
    #[must_use]
    pub fn framework(self) -> confium_tc::Error {
        confium_tc::error::SchemeInternalSnafu {
            code: 0x3100 | self.code(),
        }
        .build()
    }
}
