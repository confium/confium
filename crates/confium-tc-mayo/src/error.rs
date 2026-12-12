//! Error types for Threshold MAYO.

/// Failure modes for MAYO keygen, preprocessing, threshold signing, and verification.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Invalid threshold/party count configuration (`1 <= threshold <= party_count <= 15`).
    #[error("invalid threshold configuration: {0}")]
    InvalidConfig(&'static str),

    /// Fewer than `threshold` parties participated in a signing round.
    #[error("below threshold: have {have}, need {need}")]
    BelowThreshold {
        /// Participating party count.
        have: usize,
        /// Required threshold.
        need: usize,
    },

    /// Share or message metadata mismatch across participants.
    #[error("protocol mismatch: {0}")]
    Mismatch(&'static str),

    /// Wrong byte length for a key, seed, salt, or signature.
    #[error("invalid length for {kind}: expected {expected}, got {got}")]
    InvalidLength {
        /// Name of the artifact.
        kind: &'static str,
        /// Expected byte length.
        expected: usize,
        /// Actual byte length.
        got: usize,
    },

    /// The masked linear system `R * A * S` was rank-deficient (probability < 1/16);
    /// consume the next presignature tuple and retry.
    #[error("linear system rank-deficient; retry with next presignature")]
    RestartRequired,

    /// All presignature candidates in the batch failed rank checks.
    #[error("all {attempts} presignature attempts were rank-deficient")]
    AttemptsExhausted {
        /// Number of presignatures tried.
        attempts: usize,
    },

    /// The assembled signature did not verify under the standard MAYO verifier.
    #[error("assembled MAYO signature failed verification")]
    VerificationFailed,

    /// OS randomness source failed.
    #[error("system randomness unavailable: {0}")]
    Randomness(String),
}

/// Crate result alias.
pub type Result<T> = std::result::Result<T, Error>;
