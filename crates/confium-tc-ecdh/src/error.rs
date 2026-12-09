//! Error type for the threshold ECDH scheme.
//!
//! Scheme-level failures are typed with [`Error`] (thiserror). At every
//! session → framework boundary they are reported through the
//! [`confium_tc::Error::SchemeInternalError`] envelope with this crate's
//! stable sub-code in the low bits, so a caller can tell a rejected
//! share apart from an invalid peer point without string matching.
//!
//! The sub-code base `0x2600` is disjoint from the other scheme plugins
//! (`confium-tc-frost-ed25519` uses `0x2100`, `confium-tc-ml-dsa` uses
//! `0x2200`, `confium-tc-frost-ed448` uses `0x2300`,
//! `confium-composite-threshold` uses `0x2400`, `confium-tc-ml-kem`
//! uses `0x2500`).

use confium_tc::error;

/// Base for this scheme's sub-codes inside
/// [`confium_tc::Error::SchemeInternalError`].
pub const ECDH_ERROR_BASE: u32 = 0x2600;

/// Threshold ECDH failure modes. Each variant maps to a distinct
/// sub-code so a failure cause is identifiable by number.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A share blob supplied to an agreement or dealer session failed to
    /// parse (bad magic, version, lengths, or bounds).
    #[error("malformed share: {0}")]
    MalformedShare(&'static str),

    /// A share's binding digest does not match its contents — the blob
    /// was corrupted or tampered with after the dealer produced it.
    #[error("share binding digest mismatch (blob corrupted or tampered)")]
    ShareBindingMismatch,

    /// A P-curve share failed the Feldman commitment check — the share
    /// is not a point on the committed splitting polynomial.
    #[error("share failed the Feldman commitment check")]
    ShareFeldmanMismatch,

    /// The share was produced for a different curve than this session.
    #[error("share curve tag {found}, expected {expected}")]
    ShareCurveMismatch {
        /// Curve tag carried by the share blob.
        found: u8,
        /// Curve tag expected by this session.
        expected: u8,
    },

    /// The share was produced under a different threshold than the
    /// session is using.
    #[error(
        "share threshold {share_threshold} does not match session threshold {session_threshold}"
    )]
    ShareThresholdMismatch {
        /// Threshold recorded in the share blob.
        share_threshold: u32,
        /// Threshold configured for the session.
        session_threshold: u32,
    },

    /// The share was produced for a different party count than the
    /// session roster.
    #[error(
        "share party count {share_party_count} does not match session party count {session_party_count}"
    )]
    SharePartyCountMismatch {
        /// Party count recorded in the share blob.
        share_party_count: u32,
        /// Party count configured for the session.
        session_party_count: u32,
    },

    /// The share's party index does not match the session roster slot.
    #[error("share party index {share_index} does not match session slot {session_index}")]
    SharePartyIndexMismatch {
        /// Party index recorded in the share blob.
        share_index: u16,
        /// 1-based roster slot of this session.
        session_index: u16,
    },

    /// Shares contributed to one agreement disagree on shared ceremony
    /// parameters (curve, threshold, party count, public key, or
    /// commitment digest).
    #[error("collected shares disagree on ceremony parameters: {0}")]
    ShareListMismatch(&'static str),

    /// Roster/threshold configuration is invalid.
    #[error("roster configuration error: {0}")]
    RosterConfig(&'static str),

    /// Fewer than T shares were contributed to an agreement round.
    #[error("below threshold: {have} participating parties, need {need}")]
    BelowThreshold {
        /// Participating party count.
        have: usize,
        /// Required threshold.
        need: u32,
    },

    /// Two parties claimed the same share index.
    #[error("duplicate share index {0}")]
    DuplicatePartyIndex(u16),

    /// A required message from a participating party is missing.
    #[error("missing message from party x={party}")]
    MissingCommitment {
        /// 1-based party (share) index of the missing party.
        party: u16,
    },

    /// A wire message failed to parse or arrived malformed.
    #[error("malformed wire message: {0}")]
    MalformedMessage(&'static str),

    /// The session was driven past its last round.
    #[error("round overflow at round {round}")]
    RoundOverflow {
        /// The round that overflowed.
        round: u8,
    },

    /// `result()` was called before the session completed.
    #[error("session is not complete")]
    SessionNotComplete,

    /// A dealer session was created without the private key in
    /// `SessionParams.message`.
    #[error("dealer ceremony requires the private key in SessionParams.message")]
    MissingKeyMaterial,

    /// The dealer-supplied private key has the wrong length for the
    /// curve.
    #[error("private key has invalid length: expected {expected}, got {found}")]
    InvalidKeyLength {
        /// Expected key length.
        expected: usize,
        /// Supplied length.
        found: usize,
    },

    /// The dealer-supplied private key is not a valid scalar for the
    /// curve (out of range, or zero where zero is not allowed).
    #[error("invalid private key encoding")]
    InvalidSecretKey,

    /// The peer's public key is invalid for the curve: wrong length, a
    /// non-canonical or off-curve SEC1 encoding, or (on the Montgomery
    /// curves) a low-order point.
    #[error("invalid peer public key: {0}")]
    InvalidPeerPoint(&'static str),

    /// The OS randomness source failed.
    #[error("system randomness unavailable: {0}")]
    Randomness(String),

    /// An internal invariant was violated. This is a bug, not an input
    /// error.
    #[error("internal error: {0}")]
    Internal(&'static str),

    /// A framework-level (session driver) error surfaced through the
    /// scheme boundary; the numeric code identifies the cause.
    #[error("framework error code {code}")]
    Framework {
        /// The framework's numeric error code.
        code: u32,
    },
}

/// Sub-codes for [`Error`], combined with [`ECDH_ERROR_BASE`] at the
/// framework boundary.
pub mod code {
    /// Malformed share blob.
    pub const MALFORMED_SHARE: u32 = 0x01;
    /// Share binding digest mismatch.
    pub const SHARE_BINDING_MISMATCH: u32 = 0x02;
    /// Share failed the Feldman commitment check.
    pub const SHARE_FELDMAN_MISMATCH: u32 = 0x03;
    /// Share produced for another curve.
    pub const SHARE_CURVE_MISMATCH: u32 = 0x04;
    /// Share threshold differs from the session threshold.
    pub const SHARE_THRESHOLD_MISMATCH: u32 = 0x05;
    /// Share party count differs from the session roster.
    pub const SHARE_PARTY_COUNT_MISMATCH: u32 = 0x06;
    /// Share party index differs from the roster slot.
    pub const SHARE_PARTY_INDEX_MISMATCH: u32 = 0x07;
    /// Shares disagree on ceremony parameters.
    pub const SHARE_LIST_MISMATCH: u32 = 0x08;
    /// Roster/threshold configuration error.
    pub const ROSTER_CONFIG: u32 = 0x09;
    /// Fewer than T contributing parties.
    pub const BELOW_THRESHOLD: u32 = 0x0A;
    /// Duplicate share index.
    pub const DUPLICATE_PARTY_INDEX: u32 = 0x0B;
    /// Missing message from a participant.
    pub const MISSING_COMMITMENT: u32 = 0x0C;
    /// Wire message failed to parse.
    pub const MALFORMED_MESSAGE: u32 = 0x0D;
    /// Round counter overflow.
    pub const ROUND_OVERFLOW: u32 = 0x0E;
    /// Session not complete.
    pub const SESSION_NOT_COMPLETE: u32 = 0x0F;
    /// Dealer ceremony lacks key material.
    pub const MISSING_KEY_MATERIAL: u32 = 0x10;
    /// Private key length invalid.
    pub const INVALID_KEY_LENGTH: u32 = 0x11;
    /// Private key encoding invalid.
    pub const INVALID_SECRET_KEY: u32 = 0x12;
    /// Peer public key invalid.
    pub const INVALID_PEER_POINT: u32 = 0x13;
    /// OS randomness failure.
    pub const RANDOMNESS: u32 = 0x14;
    /// Internal invariant violation.
    pub const INTERNAL: u32 = 0x15;
    /// Framework error pass-through.
    pub const FRAMEWORK: u32 = 0x16;
}

impl Error {
    /// Stable sub-code for this error. Combined with [`ECDH_ERROR_BASE`]
    /// it forms the value reported through the framework's
    /// `SchemeInternalError`.
    #[must_use]
    pub fn code(&self) -> u32 {
        let c = |v: u32| ECDH_ERROR_BASE | v;
        match self {
            Self::MalformedShare(_) => c(code::MALFORMED_SHARE),
            Self::ShareBindingMismatch => c(code::SHARE_BINDING_MISMATCH),
            Self::ShareFeldmanMismatch => c(code::SHARE_FELDMAN_MISMATCH),
            Self::ShareCurveMismatch { .. } => c(code::SHARE_CURVE_MISMATCH),
            Self::ShareThresholdMismatch { .. } => c(code::SHARE_THRESHOLD_MISMATCH),
            Self::SharePartyCountMismatch { .. } => c(code::SHARE_PARTY_COUNT_MISMATCH),
            Self::SharePartyIndexMismatch { .. } => c(code::SHARE_PARTY_INDEX_MISMATCH),
            Self::ShareListMismatch(_) => c(code::SHARE_LIST_MISMATCH),
            Self::RosterConfig(_) => c(code::ROSTER_CONFIG),
            Self::BelowThreshold { .. } => c(code::BELOW_THRESHOLD),
            Self::DuplicatePartyIndex(_) => c(code::DUPLICATE_PARTY_INDEX),
            Self::MissingCommitment { .. } => c(code::MISSING_COMMITMENT),
            Self::MalformedMessage(_) => c(code::MALFORMED_MESSAGE),
            Self::RoundOverflow { .. } => c(code::ROUND_OVERFLOW),
            Self::SessionNotComplete => c(code::SESSION_NOT_COMPLETE),
            Self::MissingKeyMaterial => c(code::MISSING_KEY_MATERIAL),
            Self::InvalidKeyLength { .. } => c(code::INVALID_KEY_LENGTH),
            Self::InvalidSecretKey => c(code::INVALID_SECRET_KEY),
            Self::InvalidPeerPoint(_) => c(code::INVALID_PEER_POINT),
            Self::Randomness(_) => c(code::RANDOMNESS),
            Self::Internal(_) => c(code::INTERNAL),
            Self::Framework { .. } => c(code::FRAMEWORK),
        }
    }

    /// Convert into the framework's `SchemeInternalError` with this
    /// scheme's code in the low bits. Used at every session → framework
    /// boundary.
    #[must_use]
    pub fn framework(self) -> confium_tc::Error {
        error::SchemeInternalSnafu { code: self.code() }.build()
    }
}

impl From<confium_tc::Error> for Error {
    fn from(err: confium_tc::Error) -> Self {
        Error::Framework { code: err.code() }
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
            Error::MalformedShare("x"),
            Error::ShareBindingMismatch,
            Error::ShareFeldmanMismatch,
            Error::ShareCurveMismatch {
                found: 1,
                expected: 2,
            },
            Error::ShareThresholdMismatch {
                share_threshold: 2,
                session_threshold: 3,
            },
            Error::SharePartyCountMismatch {
                share_party_count: 3,
                session_party_count: 5,
            },
            Error::SharePartyIndexMismatch {
                share_index: 1,
                session_index: 2,
            },
            Error::ShareListMismatch("x"),
            Error::RosterConfig("x"),
            Error::BelowThreshold { have: 1, need: 2 },
            Error::DuplicatePartyIndex(3),
            Error::MissingCommitment { party: 2 },
            Error::MalformedMessage("x"),
            Error::RoundOverflow { round: 5 },
            Error::SessionNotComplete,
            Error::MissingKeyMaterial,
            Error::InvalidKeyLength {
                expected: 32,
                found: 31,
            },
            Error::InvalidSecretKey,
            Error::InvalidPeerPoint("wrong length"),
            Error::Randomness("x".to_string()),
            Error::Internal("x"),
            Error::Framework { code: 0x1041 },
        ];
        let mut codes: Vec<u32> = errors.iter().map(Error::code).collect();
        codes.sort_unstable();
        for pair in codes.windows(2) {
            assert_ne!(pair[0], pair[1], "error sub-codes must be distinct");
        }
        for e in &errors {
            assert_eq!(e.code() & !ECDH_ERROR_BASE, e.code() ^ ECDH_ERROR_BASE);
            assert!(e.code() & ECDH_ERROR_BASE == ECDH_ERROR_BASE);
        }
    }

    #[test]
    fn framework_error_carries_code() {
        let e = Error::ShareBindingMismatch;
        match e.framework() {
            confium_tc::Error::SchemeInternalError { code, .. } => {
                assert_eq!(code, ECDH_ERROR_BASE | code::SHARE_BINDING_MISMATCH);
            }
            other => panic!("expected SchemeInternalError, got {other:?}"),
        }
    }
}
