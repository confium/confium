//! Error type for the FROST-ed448 scheme plugin.
//!
//! The framework's [`confium_tc::Error::SchemeInternalError`] carries a
//! single `u32` code; this module gives those codes stable, disambiguating
//! values so a caller (or test) can tell a malformed commitment apart from
//! a bad Lagrange weight. Codes are reported through the FFI as
//! `0x2300 | sub`, where `sub` is the [`FrostError::code`] of the
//! underlying cause — they share the
//! [`confium_tc::error::ErrorCode::SCHEME_INTERNAL_ERROR`] envelope but
//! the low bits identify the FROST-specific failure.

use snafu::Snafu;

/// Sub-range of error codes used by this scheme. The framework reports
/// these via [`confium_tc::Error::SchemeInternalError`]'s `code` field.
/// They begin at `0x2300` to avoid colliding with the FROST-ed25519
/// (`0x2100`) and ML-DSA (`0x2200`) code ranges.
pub const FROST_ED448_ERROR_BASE: u32 = 0x2300;

/// FROST-specific failure modes. Each variant maps to a distinct code so
/// a failure cause can be identified without string-matching.
#[derive(Snafu, Debug)]
#[snafu(visibility(pub))]
pub enum FrostError {
    /// A round-1 commitment failed to decode or decompress.
    #[snafu(display("invalid commitment from party '{party}': {reason}"))]
    InvalidCommitment {
        /// Id of the offending party.
        party: String,
        /// Why the commitment was rejected.
        reason: &'static str,
        /// Stable sub-code (see [`CODE_INVALID_COMMITMENT`]).
        code: u32,
    },

    /// A round-2 share response failed to decode.
    #[snafu(display("invalid share response from party '{party}': {reason}"))]
    InvalidShareResponse {
        /// Id of the offending party.
        party: String,
        /// Why the response was rejected.
        reason: &'static str,
        /// Stable sub-code (see [`CODE_INVALID_SHARE_RESPONSE`]).
        code: u32,
    },

    /// Fewer than T distinct parties contributed to a signing round.
    #[snafu(display("below threshold: {have} contributing parties, need {need}"))]
    BelowThreshold {
        /// Contributing party count observed.
        have: u32,
        /// Threshold required.
        need: u32,
        /// Stable sub-code (see [`CODE_BELOW_THRESHOLD`]).
        code: u32,
    },

    /// A party's commitment list is missing a required participant.
    #[snafu(display("missing commitment for party '{party}'"))]
    MissingCommitment {
        /// Id of the party whose commitment / response is missing.
        party: String,
        /// Stable sub-code (see [`CODE_MISSING_COMMITMENT`]).
        code: u32,
    },

    /// A party's share response failed verification against its commitment
    /// — proof of byzantine / malicious behavior.
    #[snafu(display("party '{party}' produced an invalid share response (byzantine)"))]
    InvalidShareSignature {
        /// Id of the byzantine party.
        party: String,
        /// Stable sub-code (see [`CODE_INVALID_SHARE_SIG`]).
        code: u32,
    },

    /// The aggregate signature failed verification. Indicates either a
    /// broken implementation or coalition-level misbehavior.
    #[snafu(display("aggregate signature failed verification"))]
    AggregateVerificationFailed {
        /// Stable sub-code (see [`CODE_AGG_VERIFY_FAILED`]).
        code: u32,
    },

    /// The local share supplied to a signing session is malformed.
    #[snafu(display("local share is malformed: {reason}"))]
    MalformedShare {
        /// Why the share was rejected.
        reason: &'static str,
        /// Stable sub-code (see [`CODE_MALFORMED_SHARE`]).
        code: u32,
    },

    /// A VSS share received during DKG failed to verify against its
    /// sender's commitment polynomial.
    #[snafu(display("VSS share from party '{party}' failed verification (byzantine)"))]
    VssShareVerificationFailed {
        /// Id of the byzantine party.
        party: String,
        /// Stable sub-code (see [`CODE_VSS_VERIFY_FAILED`]).
        code: u32,
    },

    /// The roster is empty or has no party index for this party.
    #[snafu(display("roster configuration error: {reason}"))]
    RosterConfig {
        /// What is wrong with the roster / threshold configuration.
        reason: &'static str,
        /// Stable sub-code (see [`CODE_ROSTER_CONFIG`]).
        code: u32,
    },

    /// A message could not be parsed at all.
    #[snafu(display("malformed wire message: {reason}"))]
    MalformedMessage {
        /// Why the wire message was rejected.
        reason: &'static str,
        /// Stable sub-code (see [`CODE_MALFORMED_MESSAGE`]).
        code: u32,
    },

    /// The session was driven past its last round.
    #[snafu(display("round overflow at round {round}"))]
    RoundOverflow {
        /// The round that overflowed.
        round: u8,
        /// Stable sub-code (see [`CODE_ROUND_OVERFLOW`]).
        code: u32,
    },

    /// `result()` was called before the session completed.
    #[snafu(display("session is not complete"))]
    SessionNotComplete {
        /// Stable sub-code (see [`CODE_SESSION_NOT_COMPLETE`]).
        code: u32,
    },
}

impl FrostError {
    /// Stable sub-code for this error. Combined with
    /// [`FROST_ED448_ERROR_BASE`] it forms the value reported through the
    /// framework's `SchemeInternalError`.
    pub fn code(&self) -> u32 {
        match self {
            FrostError::InvalidCommitment { code, .. }
            | FrostError::InvalidShareResponse { code, .. }
            | FrostError::BelowThreshold { code, .. }
            | FrostError::MissingCommitment { code, .. }
            | FrostError::InvalidShareSignature { code, .. }
            | FrostError::AggregateVerificationFailed { code, .. }
            | FrostError::MalformedShare { code, .. }
            | FrostError::VssShareVerificationFailed { code, .. }
            | FrostError::RosterConfig { code, .. }
            | FrostError::MalformedMessage { code, .. }
            | FrostError::RoundOverflow { code, .. }
            | FrostError::SessionNotComplete { code, .. } => *code,
        }
    }

    /// Convert into the framework's `SchemeInternalError` with this
    /// scheme's code in the low bits. Used at every session → framework
    /// boundary.
    pub fn framework(self) -> confium_tc::Error {
        confium_tc::error::SchemeInternalSnafu {
            code: FROST_ED448_ERROR_BASE | self.code(),
        }
        .build()
    }
}

/// Crate-local result alias over [`FrostError`].
pub type Result<T> = std::result::Result<T, FrostError>;

// --- code constants --------------------------------------------------------
//
// Distinct sub-codes so the failure cause is identifiable by number.

/// A round-1 commitment failed to decode or decompress.
pub const CODE_INVALID_COMMITMENT: u32 = 0x01;
/// A round-2 share response failed to decode.
pub const CODE_INVALID_SHARE_RESPONSE: u32 = 0x02;
/// Fewer than T distinct parties contributed to a round.
pub const CODE_BELOW_THRESHOLD: u32 = 0x03;
/// A required participant's commitment / response is missing.
pub const CODE_MISSING_COMMITMENT: u32 = 0x04;
/// A party's share response failed verification (byzantine).
pub const CODE_INVALID_SHARE_SIG: u32 = 0x05;
/// The aggregate signature failed verification.
pub const CODE_AGG_VERIFY_FAILED: u32 = 0x06;
/// The local share supplied to a session is malformed.
pub const CODE_MALFORMED_SHARE: u32 = 0x07;
/// A VSS share failed verification against its commitment polynomial.
pub const CODE_VSS_VERIFY_FAILED: u32 = 0x08;
/// The roster / threshold configuration is invalid.
pub const CODE_ROSTER_CONFIG: u32 = 0x09;
/// A wire message could not be parsed at all.
pub const CODE_MALFORMED_MESSAGE: u32 = 0x0A;
/// The session was driven past its last round.
pub const CODE_ROUND_OVERFLOW: u32 = 0x0B;
/// `result()` was called before the session completed.
pub const CODE_SESSION_NOT_COMPLETE: u32 = 0x0C;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_disjoint() {
        let codes = [
            CODE_INVALID_COMMITMENT,
            CODE_INVALID_SHARE_RESPONSE,
            CODE_BELOW_THRESHOLD,
            CODE_MISSING_COMMITMENT,
            CODE_INVALID_SHARE_SIG,
            CODE_AGG_VERIFY_FAILED,
            CODE_MALFORMED_SHARE,
            CODE_VSS_VERIFY_FAILED,
            CODE_ROSTER_CONFIG,
            CODE_MALFORMED_MESSAGE,
            CODE_ROUND_OVERFLOW,
            CODE_SESSION_NOT_COMPLETE,
        ];
        let mut sorted = codes;
        sorted.sort_unstable();
        for w in sorted.windows(2) {
            assert_ne!(w[0], w[1], "error sub-codes must be distinct");
        }
    }

    #[test]
    fn base_does_not_collide_with_sibling_schemes() {
        assert_eq!(FROST_ED448_ERROR_BASE, 0x2300);
        assert_eq!(FROST_ED448_ERROR_BASE & 0xff, 0, "base must be aligned");
    }

    #[test]
    fn framework_code_carries_base() {
        let e = FrostError::BelowThreshold {
            have: 1,
            need: 2,
            code: CODE_BELOW_THRESHOLD,
        };
        let fw = e.framework();
        let reported = match fw {
            confium_tc::Error::SchemeInternalError { code, .. } => code,
            _ => panic!("expected SchemeInternalError"),
        };
        assert_eq!(reported, FROST_ED448_ERROR_BASE | CODE_BELOW_THRESHOLD);
    }
}
