//! Errors raised by dealer ceremony tooling.
//!
//! This is a fresh, self-contained error vocabulary: scheme-driver
//! failures from `confium-tc`, `confium-tc-rsa`, and
//! `confium-tc-ml-dsa` are carried as formatted reasons rather than
//! being framed into the framework's error-code base.

/// Error type for split, verification, attestation, and rotation.
#[derive(Debug, thiserror::Error)]
pub enum CeremonyError {
    /// The recorded scheme name is not registered in this binary.
    #[error("threshold scheme '{name}' is not registered")]
    UnknownScheme {
        /// The scheme name that failed the registry lookup.
        name: String,
    },

    /// The scheme name is registered but is not a dealer ceremony.
    #[error("scheme '{name}' is registered but has no dealer ceremony")]
    NotADealerScheme {
        /// The scheme name that is not a dealer scheme.
        name: String,
    },

    /// Roster size outside the supported `1..=255` range.
    #[error("party count {party_count} out of range (1..=255)")]
    PartyCountOutOfRange {
        /// The rejected party count.
        party_count: u32,
    },

    /// Threshold outside `1..=party_count`.
    #[error("threshold {threshold} out of range for {party_count} parties")]
    ThresholdOutOfRange {
        /// The rejected threshold.
        threshold: u32,
        /// The party count it was checked against.
        party_count: u32,
    },

    /// The supplied key material is not usable for the named scheme.
    #[error("key material rejected by scheme '{name}': {reason}")]
    InvalidKeyMaterial {
        /// The scheme the material was submitted to.
        name: String,
        /// Why the scheme rejected it.
        reason: String,
    },

    /// The dealer ceremony itself failed after the inputs validated.
    #[error("dealer ceremony for '{name}' failed: {reason}")]
    CeremonyFailed {
        /// The scheme whose driver failed.
        name: String,
        /// The driver's failure description.
        reason: String,
    },

    /// OS randomness was unavailable, so the ceremony id could not be
    /// minted.
    #[error("OS randomness unavailable for the ceremony id")]
    EntropyUnavailable,

    /// The transcript is structurally invalid (version, roster,
    /// deliveries, or digest shape).
    #[error("invalid transcript: {reason}")]
    InvalidTranscript {
        /// What is wrong with the record.
        reason: String,
    },

    /// The recomputed hash chain does not match the recorded digest.
    #[error("transcript digest mismatch: recorded {recorded}, computed {computed}")]
    DigestMismatch {
        /// The digest stored in the transcript.
        recorded: String,
        /// The digest re-derived from the recorded content.
        computed: String,
    },

    /// The destruction attestation is structurally invalid or its
    /// binding does not re-derive.
    #[error("invalid destruction attestation: {reason}")]
    InvalidAttestation {
        /// What is wrong with the attestation.
        reason: String,
    },

    /// A keyed-hash attestation was presented without the dealer key.
    #[error("attestation is keyed-hash bound; the dealer key is required to verify it")]
    DealerKeyRequired,

    /// An unkeyed attestation was presented with a dealer key.
    #[error("attestation is unkeyed (digest-bound); it must not be verified with a dealer key")]
    UnexpectedDealerKey,
}
