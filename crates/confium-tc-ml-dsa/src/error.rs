//! Error type for the threshold ML-DSA scheme.
//!
//! Scheme-level failures are typed with [`Error`] (thiserror). At every
//! session → framework boundary they are reported through the
//! [`confium_tc::Error::SchemeInternalError`] envelope with this crate's
//! stable sub-code in the low bits, so a caller can tell a rejected
//! aggregate apart from a malformed share without string matching.
//!
//! The sub-code base `0x2200` is disjoint from the other scheme plugins
//! (`confium-tc-frost-ed25519` uses `0x2100`).

use confium_tc::error;

/// Base for this scheme's sub-codes inside
/// [`confium_tc::Error::SchemeInternalError`].
pub const ML_DSA_ERROR_BASE: u32 = 0x2200;

/// Base for identifiable MAC-check abort codes inside
/// [`confium_tc::Error::SchemeInternalError`]. The low bits carry the
/// identified corrupt party index plus one; the bare base means the abort
/// is unattributable. Decode with [`mac_check_failed_parties`].
pub const MAC_ABORT_CODE_BASE: u32 = ML_DSA_ERROR_BASE | 0x40;

/// Scheme-error code for a MAC-check abort with the given identified corrupt
/// party (`None` for an unattributable abort).
#[must_use]
pub fn mac_abort_code(offender: Option<usize>) -> u32 {
    match offender {
        Some(party) => MAC_ABORT_CODE_BASE + 1 + u32::try_from(party).unwrap_or(u32::MAX - 1),
        None => MAC_ABORT_CODE_BASE,
    }
}

/// Decode a [`MAC_ABORT_CODE_BASE`]-based scheme-error code: `Some(vec![])`
/// for an unattributable abort, `Some(vec![p])` when party `p` is
/// identified, `None` for any other code.
#[must_use]
pub fn decode_mac_abort_code(code: u32) -> Option<Vec<usize>> {
    if code < MAC_ABORT_CODE_BASE {
        return None;
    }
    let offset = code - MAC_ABORT_CODE_BASE;
    if offset == 0 {
        Some(Vec::new())
    } else {
        Some(vec![(offset - 1) as usize])
    }
}

/// Decode the party list carried by a threshold ML-DSA MAC-check abort:
/// `Some(vec![])` for an unattributable abort, `Some(vec![p])` when party
/// `p` is identified, `None` for any other error.
#[must_use]
pub fn mac_check_failed_parties(err: &confium_tc::Error) -> Option<Vec<usize>> {
    match err {
        confium_tc::Error::SchemeInternalError { code, .. } => decode_mac_abort_code(*code),
        _ => None,
    }
}

/// Party list of an [`Error::MacCheckFailed`] raised inside this crate
/// (`Some(vec![])` when unattributable), or decoded from a framework error
/// that carried a MAC-abort code; `None` for any other error.
#[must_use]
pub fn mac_check_failed_parties_of(err: &Error) -> Option<Vec<usize>> {
    match err {
        Error::MacCheckFailed { parties } => Some(parties.clone()),
        Error::Framework { code } => decode_mac_abort_code(*code),
        _ => None,
    }
}

/// Threshold ML-DSA failure modes. Each variant maps to a distinct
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

    /// The share was produced for a different ML-DSA parameter set.
    #[error("share parameter set tag {found}, expected {expected}")]
    ShareParameterMismatch {
        /// Parameter tag carried by the share blob.
        found: u8,
        /// Parameter tag expected by this session.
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

    /// Roster/threshold configuration is invalid.
    #[error("roster configuration error: {0}")]
    RosterConfig(&'static str),

    /// Fewer than T parties contributed to a signing round.
    #[error("below threshold: {have} participating parties, need {need}")]
    BelowThreshold {
        /// Participating party count.
        have: usize,
        /// Required threshold.
        need: u32,
    },

    /// A round-1 commitment could not be matched to a revealed seed
    /// bundle, or a party broadcast inconsistent commitments.
    #[error("invalid commitment from party x={party}")]
    InvalidCommitment {
        /// 1-based party (share) index of the offender.
        party: u16,
    },

    /// A required message from a participating party is missing.
    #[error("missing message from party x={party}")]
    MissingCommitment {
        /// 1-based party (share) index of the missing party.
        party: u16,
    },

    /// Two parties claimed the same share index, or a wire message had
    /// an out-of-range party index.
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

    /// The aggregate failed one of the FIPS 204 rejection checks. The
    /// signing ceremony must be retried with fresh masks.
    #[error("aggregate rejected by FIPS 204 checks; retry with fresh masks")]
    RestartRequired,

    /// The restart budget was exhausted without producing a signature.
    #[error("rejection budget exhausted after {attempts} attempts")]
    RejectionBudgetExhausted {
        /// Number of signing attempts made.
        attempts: u32,
    },

    /// The assembled signature did not verify under the unmodified
    /// FIPS 204 verifier against the aggregate public key.
    #[error("aggregate signature failed verification")]
    AggregateVerificationFailed,

    /// A dealer session was created without the expanded signing key in
    /// `SessionParams.message`.
    #[error("dealer ceremony requires the expanded signing key in SessionParams.message")]
    MissingKeyMaterial,

    /// The expanded signing key has the wrong length for this parameter
    /// set.
    #[error("expanded signing key has invalid length: expected {expected}, got {found}")]
    InvalidKeyLength {
        /// Expected expanded key length.
        expected: usize,
        /// Supplied length.
        found: usize,
    },

    /// The OS randomness source failed.
    #[error("system randomness unavailable: {0}")]
    Randomness(String),

    /// A share or configuration named an unsupported parameter set.
    #[error("unsupported parameter set tag {0}")]
    UnsupportedParameterSet(u8),

    /// The SPDZ/TinyOT batch MAC check failed: active corruption was
    /// detected in the authenticated Boolean or `Z_q` arithmetic layer.
    /// `parties` lists the party indices located as corrupt by the degree-1
    /// Shamir/RS MAC consistency check (empty when the fault cannot be
    /// attributed to a single MAC share).
    #[error("SPDZ MAC check failed: active corruption detected (parties {parties:?})")]
    MacCheckFailed {
        /// Offending party indices, ascending.
        parties: Vec<usize>,
    },

    /// An internal invariant of the networked session scheme was violated
    /// (a bug, not an input error).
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

/// Sub-codes for [`Error`], combined with [`ML_DSA_ERROR_BASE`] at the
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
    /// Roster/threshold configuration error.
    pub const ROSTER_CONFIG: u32 = 0x07;
    /// Fewer than T contributing parties.
    pub const BELOW_THRESHOLD: u32 = 0x08;
    /// Commitment/seed mismatch.
    pub const INVALID_COMMITMENT: u32 = 0x09;
    /// Missing message from a participant.
    pub const MISSING_COMMITMENT: u32 = 0x0A;
    /// Wire message failed to parse.
    pub const MALFORMED_MESSAGE: u32 = 0x0B;
    /// Round counter overflow.
    pub const ROUND_OVERFLOW: u32 = 0x0C;
    /// Session not complete.
    pub const SESSION_NOT_COMPLETE: u32 = 0x0D;
    /// FIPS 204 rejection — restart required.
    pub const RESTART_REQUIRED: u32 = 0x0E;
    /// Rejection budget exhausted.
    pub const REJECTION_BUDGET_EXHAUSTED: u32 = 0x0F;
    /// Aggregate failed verification.
    pub const AGGREGATE_VERIFY_FAILED: u32 = 0x10;
    /// Dealer ceremony lacks key material.
    pub const MISSING_KEY_MATERIAL: u32 = 0x11;
    /// Expanded key length invalid.
    pub const INVALID_KEY_LENGTH: u32 = 0x12;
    /// OS randomness failure.
    pub const RANDOMNESS: u32 = 0x13;
    /// Unsupported parameter set.
    pub const UNSUPPORTED_PARAMETER_SET: u32 = 0x14;
    /// Framework error pass-through.
    pub const FRAMEWORK: u32 = 0x15;
    /// SPDZ MAC check failure (active corruption).
    pub const MAC_CHECK_FAILED: u32 = 0x16;
    /// Internal invariant violation.
    pub const INTERNAL: u32 = 0x17;
}

impl Error {
    /// Stable sub-code for this error. Combined with [`ML_DSA_ERROR_BASE`]
    /// it forms the value reported through the framework's
    /// `SchemeInternalError`.
    #[must_use]
    pub fn code(&self) -> u32 {
        let c = |v: u32| ML_DSA_ERROR_BASE | v;
        match self {
            Self::MalformedShare(_) => c(code::MALFORMED_SHARE),
            Self::ShareCommitmentMismatch => c(code::SHARE_COMMITMENT_MISMATCH),
            Self::ShareParameterMismatch { .. } => c(code::SHARE_PARAMETER_MISMATCH),
            Self::ShareThresholdMismatch { .. } => c(code::SHARE_THRESHOLD_MISMATCH),
            Self::SharePartyCountMismatch { .. } => c(code::SHARE_PARTY_COUNT_MISMATCH),
            Self::SharePartyIndexMismatch { .. } => c(code::SHARE_PARTY_INDEX_MISMATCH),
            Self::RosterConfig(_) => c(code::ROSTER_CONFIG),
            Self::BelowThreshold { .. } => c(code::BELOW_THRESHOLD),
            Self::InvalidCommitment { .. } => c(code::INVALID_COMMITMENT),
            Self::MissingCommitment { .. } => c(code::MISSING_COMMITMENT),
            Self::MalformedMessage(_) => c(code::MALFORMED_MESSAGE),
            Self::RoundOverflow { .. } => c(code::ROUND_OVERFLOW),
            Self::SessionNotComplete => c(code::SESSION_NOT_COMPLETE),
            Self::RestartRequired => c(code::RESTART_REQUIRED),
            Self::RejectionBudgetExhausted { .. } => c(code::REJECTION_BUDGET_EXHAUSTED),
            Self::AggregateVerificationFailed => c(code::AGGREGATE_VERIFY_FAILED),
            Self::MissingKeyMaterial => c(code::MISSING_KEY_MATERIAL),
            Self::InvalidKeyLength { .. } => c(code::INVALID_KEY_LENGTH),
            Self::MacCheckFailed { .. } => c(code::MAC_CHECK_FAILED),
            Self::Internal(_) => c(code::INTERNAL),
            Self::Randomness(_) => c(code::RANDOMNESS),
            Self::UnsupportedParameterSet(_) => c(code::UNSUPPORTED_PARAMETER_SET),
            Self::Framework { .. } => c(code::FRAMEWORK),
        }
    }

    /// Convert into the framework's `SchemeInternalError` with this
    /// scheme's code in the low bits. Used at every session → framework
    /// boundary. A [`Error::MacCheckFailed`] that identified a single
    /// corrupt party (or an unattributable one) is encoded through
    /// [`mac_abort_code`] so the session driver can decode
    /// [`mac_check_failed_parties`].
    #[must_use]
    pub fn framework(self) -> confium_tc::Error {
        match &self {
            Self::MacCheckFailed { parties } if parties.len() <= 1 => {
                let offender = parties.first().copied();
                error::SchemeInternalSnafu {
                    code: mac_abort_code(offender),
                }
                .build()
            }
            _ => error::SchemeInternalSnafu { code: self.code() }.build(),
        }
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
                found: 65,
                expected: 87,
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
            Error::RosterConfig("x"),
            Error::BelowThreshold { have: 1, need: 2 },
            Error::InvalidCommitment { party: 1 },
            Error::MissingCommitment { party: 2 },
            Error::MalformedMessage("x"),
            Error::RoundOverflow { round: 5 },
            Error::SessionNotComplete,
            Error::RestartRequired,
            Error::RejectionBudgetExhausted { attempts: 3 },
            Error::AggregateVerificationFailed,
            Error::MissingKeyMaterial,
            Error::InvalidKeyLength {
                expected: 1,
                found: 2,
            },
            Error::Randomness("x".to_string()),
            Error::UnsupportedParameterSet(9),
            Error::Framework { code: 0x1041 },
        ];
        let mut codes: Vec<u32> = errors.iter().map(Error::code).collect();
        codes.sort_unstable();
        for pair in codes.windows(2) {
            assert_ne!(pair[0], pair[1], "error sub-codes must be distinct");
        }
        for e in &errors {
            assert_eq!(e.code() & !ML_DSA_ERROR_BASE, e.code() ^ ML_DSA_ERROR_BASE);
            assert!(e.code() & ML_DSA_ERROR_BASE == ML_DSA_ERROR_BASE);
        }
    }

    #[test]
    fn framework_error_carries_code() {
        let e = Error::RestartRequired;
        let fw = e.framework();
        match fw {
            confium_tc::Error::SchemeInternalError { code, .. } => {
                assert_eq!(code, ML_DSA_ERROR_BASE | code::RESTART_REQUIRED);
            }
            other => panic!("expected SchemeInternalError, got {other:?}"),
        }
    }
}
