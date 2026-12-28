//! Error type for the threshold SLH-DSA research scheme.
//!
//! Scheme-level failures are typed with [`Error`] (thiserror). At every
//! session → framework boundary they are reported through the
//! [`confium_tc::Error::SchemeInternalError`] envelope with this crate's
//! stable sub-code in the low bits, so a caller can tell a rejected
//! share apart from a malformed message without string matching.
//!
//! The sub-code base `0x2600` is disjoint from the other scheme plugins
//! (`confium-tc-frost-ed25519` uses `0x2100`, `confium-tc-ml-dsa` uses
//! `0x2200`, `confium-tc-frost-ed448` uses `0x2300`,
//! `confium-composite-threshold` uses `0x2400`, `confium-tc-ml-kem` uses
//! `0x2500`).

use confium_tc::error;

/// Base for this scheme's sub-codes inside
/// [`confium_tc::Error::SchemeInternalError`].
pub const SLH_DSA_ERROR_BASE: u32 = 0x2600;

/// Threshold SLH-DSA failure modes. Each variant maps to a distinct
/// sub-code so a failure cause is identifiable by number.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A share blob supplied to a signing or dealer session failed to
    /// parse (bad magic, version, lengths, or bounds).
    #[error("malformed share: {0}")]
    MalformedShare(&'static str),

    /// A share's self-commitment does not match its contents — the blob
    /// was corrupted or tampered with after the dealer produced it.
    #[error("share commitment mismatch (blob corrupted or tampered)")]
    ShareCommitmentMismatch,

    /// The share was produced for a different SLH-DSA parameter set.
    #[error("share parameter set tag {found}, expected {expected}")]
    ShareParameterMismatch {
        /// Parameter tag carried by the share blob.
        found: u16,
        /// Parameter tag expected by this session.
        expected: u16,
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
        /// Index recorded in the share blob.
        share_index: u16,
        /// 1-based roster slot of this session.
        session_index: u16,
    },

    /// Shares contributed to one signing ceremony disagree on shared
    /// ceremony parameters (parameter set, threshold, party count,
    /// verification key, or commitment digest).
    #[error("collected shares disagree on ceremony parameters: {0}")]
    ShareListMismatch(&'static str),

    /// Roster/threshold configuration is invalid.
    #[error("roster configuration error: {0}")]
    RosterConfig(&'static str),

    /// Fewer than T shares were contributed to a signing round.
    #[error("below threshold: {have} participating parties, need {need}")]
    BelowThreshold {
        /// Participating party count.
        have: usize,
        /// Required threshold.
        need: u32,
    },

    /// Two parties claimed the same share index, or a wire message had
    /// an out-of-range party index.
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

    /// A dealer session was created without the signing seed in
    /// `SessionParams.message`.
    #[error("dealer ceremony requires the signing seed in SessionParams.message")]
    MissingKeyMaterial,

    /// The signing seed has the wrong length (must be 32 bytes:
    /// `SK.seed ‖ SK.prf`).
    #[error("signing seed has invalid length: expected {expected}, got {found}")]
    InvalidSeedLength {
        /// Expected seed length.
        expected: usize,
        /// Supplied length.
        found: usize,
    },

    /// The verification key has the wrong length (must be 32 bytes:
    /// `PK.seed ‖ PK.root`).
    #[error("verification key has invalid length: expected {expected}, got {found}")]
    InvalidVerificationKeyLength {
        /// Expected key length.
        expected: usize,
        /// Supplied length.
        found: usize,
    },

    /// The verification-key bytes failed the standard decoder's
    /// validation.
    #[error("invalid verification key encoding")]
    InvalidVerificationKey,

    /// The signature bytes failed the standard decoder's validation.
    #[error("invalid signature encoding")]
    InvalidSignatureEncoding,

    /// The signature length is wrong for the parameter set.
    #[error("signature has invalid length: expected {expected}, got {found}")]
    InvalidSignatureLength {
        /// Expected signature length.
        expected: usize,
        /// Supplied length.
        found: usize,
    },

    /// The combiner's self-check failed: the reconstructed seed produced
    /// a signature the standard verifier rejects. Either the share set
    /// is inconsistent or the seed is corrupt — this aborts the ceremony.
    #[error("combiner self-check failed: reconstructed signature does not verify")]
    SignatureVerificationFailed,

    /// The OS randomness source failed.
    #[error("system randomness unavailable: {0}")]
    Randomness(String),

    /// A share or configuration named an unsupported parameter set.
    #[error("unsupported parameter set tag {0}")]
    UnsupportedParameterSet(u16),

    /// An internal invariant was violated. This is a bug, not an input
    /// error.
    #[error("internal error: {0}")]
    Internal(&'static str),

    /// The SPDZ/TinyOT batch MAC check failed: active corruption was
    /// detected in the authenticated Boolean or `Z_q` layer. `parties` lists
    /// the party indices located as corrupt by the degree-1 Shamir/RS MAC
    /// consistency check (empty when the fault cannot be attributed).
    #[error("SPDZ MAC check failed: active corruption detected (parties {parties:?})")]
    MacCheckFailed {
        /// Offending party indices, ascending.
        parties: Vec<usize>,
    },

    /// A framework-level (session driver) error surfaced through the
    /// scheme boundary; the numeric code identifies the cause.
    #[error("framework error code {code}")]
    Framework {
        /// The framework's numeric error code.
        code: u32,
    },
}

/// Sub-codes for [`Error`], combined with [`SLH_DSA_ERROR_BASE`] at the
/// framework boundary.
pub mod code {
    /// Malformed share blob.
    pub const MALFORMED_SHARE: u32 = 0x01;
    /// Share self-commitment mismatch.
    pub const SHARE_COMMITMENT_MISMATCH: u32 = 0x02;
    /// Share produced for another parameter set.
    pub const SHARE_PARAMETER_MISMATCH: u32 = 0x03;
    /// Share threshold differs from the session threshold.
    pub const SHARE_THRESHOLD_MISMATCH: u32 = 0x04;
    /// Share party count differs from the session roster.
    pub const SHARE_PARTY_COUNT_MISMATCH: u32 = 0x05;
    /// Share party index differs from the roster slot.
    pub const SHARE_PARTY_INDEX_MISMATCH: u32 = 0x06;
    /// Shares disagree on ceremony parameters.
    pub const SHARE_LIST_MISMATCH: u32 = 0x07;
    /// Roster/threshold configuration error.
    pub const ROSTER_CONFIG: u32 = 0x08;
    /// Fewer than T contributing parties.
    pub const BELOW_THRESHOLD: u32 = 0x09;
    /// Duplicate share index.
    pub const DUPLICATE_PARTY_INDEX: u32 = 0x0A;
    /// Missing message from a participant.
    pub const MISSING_COMMITMENT: u32 = 0x0B;
    /// Wire message failed to parse.
    pub const MALFORMED_MESSAGE: u32 = 0x0C;
    /// Round counter overflow.
    pub const ROUND_OVERFLOW: u32 = 0x0D;
    /// Session not complete.
    pub const SESSION_NOT_COMPLETE: u32 = 0x0E;
    /// Dealer ceremony lacks key material.
    pub const MISSING_KEY_MATERIAL: u32 = 0x0F;
    /// Seed length invalid.
    pub const INVALID_SEED_LENGTH: u32 = 0x10;
    /// Verification key length invalid.
    pub const INVALID_VERIFICATION_KEY_LENGTH: u32 = 0x11;
    /// Verification key failed decoding.
    pub const INVALID_VERIFICATION_KEY: u32 = 0x12;
    /// Signature failed decoding.
    pub const INVALID_SIGNATURE_ENCODING: u32 = 0x13;
    /// Signature length invalid.
    pub const INVALID_SIGNATURE_LENGTH: u32 = 0x14;
    /// Combiner self-check (signature verification) failed.
    pub const SIGNATURE_VERIFICATION_FAILED: u32 = 0x15;
    /// OS randomness failure.
    pub const RANDOMNESS: u32 = 0x16;
    /// Unsupported parameter set.
    pub const UNSUPPORTED_PARAMETER_SET: u32 = 0x17;
    /// Internal invariant violation.
    pub const INTERNAL: u32 = 0x18;
    /// Framework error pass-through.
    pub const FRAMEWORK: u32 = 0x19;
    /// SPDZ MAC check failure (active corruption).
    pub const MAC_CHECK_FAILED: u32 = 0x1A;
}

impl Error {
    /// Stable sub-code for this error. Combined with
    /// [`SLH_DSA_ERROR_BASE`] it forms the value reported through the
    /// framework's `SchemeInternalError`.
    #[must_use]
    pub fn code(&self) -> u32 {
        let c = |v: u32| SLH_DSA_ERROR_BASE | v;
        match self {
            Self::MalformedShare(_) => c(code::MALFORMED_SHARE),
            Self::ShareCommitmentMismatch => c(code::SHARE_COMMITMENT_MISMATCH),
            Self::ShareParameterMismatch { .. } => c(code::SHARE_PARAMETER_MISMATCH),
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
            Self::InvalidSeedLength { .. } => c(code::INVALID_SEED_LENGTH),
            Self::InvalidVerificationKeyLength { .. } => c(code::INVALID_VERIFICATION_KEY_LENGTH),
            Self::InvalidVerificationKey => c(code::INVALID_VERIFICATION_KEY),
            Self::InvalidSignatureEncoding => c(code::INVALID_SIGNATURE_ENCODING),
            Self::InvalidSignatureLength { .. } => c(code::INVALID_SIGNATURE_LENGTH),
            Self::SignatureVerificationFailed => c(code::SIGNATURE_VERIFICATION_FAILED),
            Self::MacCheckFailed { .. } => c(code::MAC_CHECK_FAILED),
            Self::Randomness(_) => c(code::RANDOMNESS),
            Self::UnsupportedParameterSet(_) => c(code::UNSUPPORTED_PARAMETER_SET),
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
            Error::ShareCommitmentMismatch,
            Error::ShareParameterMismatch {
                found: 1281,
                expected: 1282,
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
            Error::InvalidSeedLength {
                expected: 1,
                found: 2,
            },
            Error::InvalidVerificationKeyLength {
                expected: 1,
                found: 2,
            },
            Error::InvalidVerificationKey,
            Error::InvalidSignatureEncoding,
            Error::InvalidSignatureLength {
                expected: 1,
                found: 2,
            },
            Error::SignatureVerificationFailed,
            Error::Randomness("x".to_string()),
            Error::UnsupportedParameterSet(256),
            Error::Internal("x"),
            Error::Framework { code: 0x1041 },
        ];
        let mut codes: Vec<u32> = errors.iter().map(Error::code).collect();
        codes.sort_unstable();
        for pair in codes.windows(2) {
            assert_ne!(pair[0], pair[1], "error sub-codes must be distinct");
        }
        for e in &errors {
            assert_eq!(
                e.code() & !SLH_DSA_ERROR_BASE,
                e.code() ^ SLH_DSA_ERROR_BASE
            );
            assert!(e.code() & SLH_DSA_ERROR_BASE == SLH_DSA_ERROR_BASE);
        }
    }

    #[test]
    fn framework_error_carries_code() {
        let e = Error::ShareCommitmentMismatch;
        match e.framework() {
            confium_tc::Error::SchemeInternalError { code, .. } => {
                assert_eq!(code, SLH_DSA_ERROR_BASE | code::SHARE_COMMITMENT_MISMATCH);
            }
            other => panic!("expected SchemeInternalError, got {other:?}"),
        }
    }
}
