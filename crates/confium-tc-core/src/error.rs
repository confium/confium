//! Error type for the threshold-cryptography crate.
//!
//! Mirrors the snafu-based pattern used by `confium-core`. FFI entry
//! points in [`crate::ffi`] map these into the numeric `u32` return
//! codes the C ABI expects.

use snafu::Backtrace;
use snafu::Snafu;

use crate::registry::TcSchemeKind;

#[derive(Snafu, Debug)]
/// Error type for the threshold-cryptography crate.
#[snafu(visibility(pub))]
pub enum Error {
    /// A required pointer parameter was NULL.
    #[snafu(display("NULL pointer on parameter '{}'", param))]
    NullPointer {
        /// Name of the parameter that was NULL.
        param: &'static str,
        /// Backtrace captured at the error site.
        backtrace: Backtrace,
    },
    /// A C string was not valid UTF-8.
    #[snafu(display("Invalid UTF-8"))]
    InvalidUTF8 {
        /// Backtrace captured at the error site.
        backtrace: Backtrace,
        /// Underlying conversion error.
        source: std::str::Utf8Error,
    },
    /// A C string contained an interior NUL byte.
    #[snafu(display("Interior NUL byte in C string"))]
    NulByte {
        /// Backtrace captured at the error site.
        backtrace: Backtrace,
        /// Underlying conversion error.
        source: std::ffi::NulError,
    },

    /// A party index is out of the party list's range.
    #[snafu(display("Party index {} out of range (party count {})", idx, count))]
    PartyIndexOutOfRange {
        /// Party index.
        idx: usize,
        /// Number of parties.
        count: usize,
        /// Backtrace captured at the error site.
        backtrace: Backtrace,
    },
    /// The party list has no entries.
    #[snafu(display("Party list is empty"))]
    EmptyPartyList {
        /// Backtrace captured at the error site.
        backtrace: Backtrace,
    },
    /// The requested threshold is below 1.
    #[snafu(display("Threshold {} is below the minimum of 1", threshold))]
    ThresholdTooSmall {
        /// Requested threshold.
        threshold: u32,
        /// Backtrace captured at the error site.
        backtrace: Backtrace,
    },
    /// The requested threshold exceeds the party count.
    #[snafu(display("Threshold {} exceeds party count {}", threshold, party_count))]
    ThresholdTooLarge {
        /// Requested threshold.
        threshold: u32,
        /// Number of parties in the session.
        party_count: usize,
        /// Backtrace captured at the error site.
        backtrace: Backtrace,
    },
    /// A party identifier appears more than once.
    #[snafu(display("Duplicate party id '{}'", id))]
    DuplicatePartyId {
        /// Party identifier.
        id: String,
        /// Backtrace captured at the error site.
        backtrace: Backtrace,
    },
    /// `this_party_idx` is out of the party list's range.
    #[snafu(display("this_party_idx {} out of range (party count {})", idx, party_count))]
    ThisPartyIdxOutOfRange {
        /// Party index.
        idx: usize,
        /// Number of parties in the session.
        party_count: usize,
        /// Backtrace captured at the error site.
        backtrace: Backtrace,
    },

    /// The named threshold scheme is not registered.
    #[snafu(display("Unknown threshold scheme '{}'", name))]
    SchemeNotFound {
        /// Threshold scheme name.
        name: String,
        /// Backtrace captured at the error site.
        backtrace: Backtrace,
    },
    /// The session has not reached completion.
    #[snafu(display("Session is not complete"))]
    SessionNotComplete {
        /// Backtrace captured at the error site.
        backtrace: Backtrace,
    },
    /// The session already completed.
    #[snafu(display("Session is already complete"))]
    SessionAlreadyComplete {
        /// Backtrace captured at the error site.
        backtrace: Backtrace,
    },
    /// The protocol round counter overflowed.
    #[snafu(display("Round counter overflowed at round {}", round))]
    RoundOverflow {
        /// Round number where the overflow occurred.
        round: u32,
        /// Backtrace captured at the error site.
        backtrace: Backtrace,
    },
    /// The session exists but is not a DKG session.
    #[snafu(display("Session is not a DKG session (kind {:?})", kind))]
    NotADkgSession {
        /// Kind of the non-DKG session.
        kind: TcSchemeKind,
        /// Backtrace captured at the error site.
        backtrace: Backtrace,
    },

    /// A share's scheme name does not match the expected scheme.
    #[snafu(display("Share scheme mismatch: expected '{}', got '{}'", expected, actual))]
    ShareSchemeMismatch {
        /// Scheme name expected by the caller.
        expected: String,
        /// Scheme name found in the bytes.
        actual: String,
        /// Backtrace captured at the error site.
        backtrace: Backtrace,
    },
    /// Share bytes ended before the framed length was satisfied.
    #[snafu(display("Share bytes truncated: need {} bytes, have {}", needed, have))]
    ShareTruncated {
        /// Number of bytes needed.
        needed: usize,
        /// Number of bytes actually present.
        have: usize,
        /// Backtrace captured at the error site.
        backtrace: Backtrace,
    },
    /// The share's scheme name is not valid UTF-8.
    #[snafu(display("Share scheme name is not valid UTF-8"))]
    ShareInvalidScheme {
        /// Backtrace captured at the error site.
        backtrace: Backtrace,
    },

    /// The caller-provided output buffer is too small.
    #[snafu(display("Insufficient buffer"))]
    InsufficientBuffer {
        /// Backtrace captured at the error site.
        backtrace: Backtrace,
    },
    /// The scheme plugin returned an error code.
    #[snafu(display("Scheme plugin returned error code {}", code))]
    SchemeInternalError {
        /// Error code returned by the scheme plugin.
        code: u32,
        /// Backtrace captured at the error site.
        backtrace: Backtrace,
    },
}

impl Error {
    /// Stable numeric code for this error, returned through the FFI.
    pub fn code(&self) -> u32 {
        error_code(self)
    }
}

/// Numeric error codes for the `cfm_tc_*` ABI. These are deliberately
/// disjoint from the core engine's codes (which start at 1) so a
/// caller can disambiguate the source — TC codes begin at 0x1000.
/// Numeric error codes for the `cfm_tc_*` C ABI.
#[allow(non_camel_case_types)]
#[repr(u32)]
pub enum ErrorCode {
    /// Unclassified error.
    UNKNOWN = 0x1000,
    /// A required pointer was NULL.
    NULL_POINTER = 0x1001,
    /// Invalid UTF-8 in a C string.
    INVALID_UTF8 = 0x1002,
    /// Interior NUL byte in a C string.
    NUL_BYTE = 0x1003,

    /// Party index out of range.
    PARTY_INDEX_OUT_OF_RANGE = 0x1010,
    /// Empty party list.
    EMPTY_PARTY_LIST = 0x1011,
    /// Threshold below 1.
    THRESHOLD_TOO_SMALL = 0x1012,
    /// Threshold exceeds party count.
    THRESHOLD_TOO_LARGE = 0x1013,
    /// Duplicate party identifier.
    DUPLICATE_PARTY_ID = 0x1014,
    /// `this_party_idx` out of range.
    THIS_PARTY_IDX_OUT_OF_RANGE = 0x1015,

    /// Unknown threshold scheme.
    SCHEME_NOT_FOUND = 0x1020,
    /// Session is not complete.
    SESSION_NOT_COMPLETE = 0x1021,
    /// Session is already complete.
    SESSION_ALREADY_COMPLETE = 0x1022,
    /// Round counter overflow.
    ROUND_OVERFLOW = 0x1023,
    /// Session is not a DKG session.
    NOT_A_DKG_SESSION = 0x1024,

    /// Share scheme mismatch.
    SHARE_SCHEME_MISMATCH = 0x1030,
    /// Share bytes truncated.
    SHARE_TRUNCATED = 0x1031,
    /// Share scheme name not UTF-8.
    SHARE_INVALID_SCHEME = 0x1032,

    /// Output buffer too small.
    INSUFFICIENT_BUFFER = 0x1040,
    /// Scheme plugin returned an error.
    SCHEME_INTERNAL_ERROR = 0x1041,
}

fn error_code(error: &Error) -> u32 {
    match error {
        Error::NullPointer { .. } => ErrorCode::NULL_POINTER.into(),
        Error::InvalidUTF8 { .. } => ErrorCode::INVALID_UTF8.into(),
        Error::NulByte { .. } => ErrorCode::NUL_BYTE.into(),

        Error::PartyIndexOutOfRange { .. } => ErrorCode::PARTY_INDEX_OUT_OF_RANGE.into(),
        Error::EmptyPartyList { .. } => ErrorCode::EMPTY_PARTY_LIST.into(),
        Error::ThresholdTooSmall { .. } => ErrorCode::THRESHOLD_TOO_SMALL.into(),
        Error::ThresholdTooLarge { .. } => ErrorCode::THRESHOLD_TOO_LARGE.into(),
        Error::DuplicatePartyId { .. } => ErrorCode::DUPLICATE_PARTY_ID.into(),
        Error::ThisPartyIdxOutOfRange { .. } => ErrorCode::THIS_PARTY_IDX_OUT_OF_RANGE.into(),

        Error::SchemeNotFound { .. } => ErrorCode::SCHEME_NOT_FOUND.into(),
        Error::SessionNotComplete { .. } => ErrorCode::SESSION_NOT_COMPLETE.into(),
        Error::SessionAlreadyComplete { .. } => ErrorCode::SESSION_ALREADY_COMPLETE.into(),
        Error::RoundOverflow { .. } => ErrorCode::ROUND_OVERFLOW.into(),
        Error::NotADkgSession { .. } => ErrorCode::NOT_A_DKG_SESSION.into(),

        Error::ShareSchemeMismatch { .. } => ErrorCode::SHARE_SCHEME_MISMATCH.into(),
        Error::ShareTruncated { .. } => ErrorCode::SHARE_TRUNCATED.into(),
        Error::ShareInvalidScheme { .. } => ErrorCode::SHARE_INVALID_SCHEME.into(),

        Error::InsufficientBuffer { .. } => ErrorCode::INSUFFICIENT_BUFFER.into(),
        Error::SchemeInternalError { .. } => ErrorCode::SCHEME_INTERNAL_ERROR.into(),
    }
}

impl From<ErrorCode> for u32 {
    #[inline]
    fn from(code: ErrorCode) -> u32 {
        code as u32
    }
}

impl From<Error> for u32 {
    #[inline]
    fn from(err: Error) -> u32 {
        error_code(&err)
    }
}

/// Result alias using this crate's [`Error`] type.
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_code_is_disjoint_from_core() {
        // Core codes start at 1; TC codes start at 0x1000.
        let err = SchemeNotFoundSnafu {
            name: "x".to_string(),
        }
        .build();
        assert!(err.code() >= 0x1000);
    }

    #[test]
    fn null_pointer_code() {
        let err = NullPointerSnafu { param: "x" }.build();
        assert_eq!(err.code(), ErrorCode::NULL_POINTER as u32);
    }
}
