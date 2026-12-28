//! Error type of the OT preprocessing primitives.

/// Errors returned by the OT / OT-extension preprocessing primitives.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OtError {
    /// The OS randomness source failed.
    #[error("OT randomness unavailable: {0}")]
    Randomness(String),
    /// A wire message was malformed or out of range.
    #[error("invalid OT message: {0}")]
    InvalidMessage(&'static str),
}

/// Result alias for the OT preprocessing primitives.
pub type Result<T> = std::result::Result<T, OtError>;
