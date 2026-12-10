//! ML-DSA signature schemes for TLS 1.3
//! ([draft-ietf-tls-mldsa-00](https://datatracker.ietf.org/doc/html/draft-ietf-tls-mldsa-00)),
//! as pluggable rustls signing keys — the signature half of the
//! Mode 2 PQC story alongside the [`crate::kex`] key-exchange half.
//!
//! The layer covers the three FIPS 204 parameter sets the draft
//! registers in the IANA "TLS SignatureScheme" registry, with the
//! cryptography running directly on the `ml-dsa` crate:
//!
//! | TLS scheme | IANA value | FIPS 204 set | Signature | Verifying key | Seed |
//! |------------|------------|--------------|-----------|---------------|------|
//! | [`MlDsaScheme::MlDsa44`] | `0x0904` (`mldsa44`) | ML-DSA-44 | 2420 B | 1312 B | 32 B |
//! | [`MlDsaScheme::MlDsa65`] | `0x0905` (`mldsa65`) | ML-DSA-65 | 3309 B | 1952 B | 32 B |
//! | [`MlDsaScheme::MlDsa87`] | `0x0906` (`mldsa87`) | ML-DSA-87 | 4627 B | 2592 B | 32 B |
//!
//! The codepoints are registered values, not placeholders: the IANA
//! registry lists `mldsa44`/`mldsa65`/`mldsa87` at `0x0904`–`0x0906`
//! (draft-ietf-tls-mldsa-00 §3.1, "Recommended: N"), and rustls
//! carries the same values natively as
//! [`rustls::SignatureScheme::ML_DSA_44`],
//! [`ML_DSA_65`](rustls::SignatureScheme::ML_DSA_65) and
//! [`ML_DSA_87`](rustls::SignatureScheme::ML_DSA_87).
//!
//! # Signature construction
//!
//! Pure ML-DSA per FIPS 204, exactly as rustls's own aws-lc-rs ML-DSA
//! signers produce it: the ML-DSA context string stays empty (the
//! TLS-level context — the RFC 8446 §4.4.3 CertificateVerify framing
//! with its "TLS 1.3, server CertificateVerify" prefix — is rustls's
//! job and arrives as part of the message it hands the signer), and
//! the signatures are the standard FIPS 204 byte encodings at the
//! fixed per-set lengths. Signing is deterministic (FIPS 204 §5.4,
//! the optional deterministic variant), so a seed-derived key
//! reproduces byte-identical signatures.
//!
//! # rustls integration
//!
//! [`MlDsaSigningKey`] implements [`rustls::sign::SigningKey`] and its
//! signers implement [`rustls::sign::Signer`], so the keys plug into
//! [`rustls::sign::CertifiedKey`] (`key: Arc<dyn SigningKey>`) and
//! therefore into `ResolvesServerCert`/`ResolvesClientCert`:
//!
//! ```
//! use confium_tls_signer::sig::{ErasedSigningKey, MlDsaScheme};
//! use rustls::sign::SigningKey as _;
//!
//! let scheme = MlDsaScheme::from_iana_value(0x0905).expect("mldsa65 is registered");
//! let key = ErasedSigningKey::generate(scheme);
//! let signer = key.choose_scheme(&[scheme.rustls_scheme()]).expect("our own scheme");
//! let signature = signer.sign(b"transcript hash").unwrap();
//! assert_eq!(signature.len(), scheme.signature_len());
//! ```
//!
//! The certificate-chain half is unchanged: an ML-DSA signing key
//! pairs with certificates whose SubjectPublicKeyInfo carries the
//! RFC 9881 ML-DSA algorithm identifiers
//! ([`MlDsaScheme::algorithm_identifier`]), and
//! [`rustls::sign::SigningKey::public_key`] produces exactly that
//! SPKI shape.
//!
//! # Layout
//!
//! - [`MlDsaScheme`] — the three negotiated schemes and their
//!   registry/sizing metadata.
//! - [`MlDsaSigningKey`] / [`MlDsaSigner`] / [`ErasedSigningKey`] —
//!   the rustls signing adapters.
//! - [`MlDsaVerifier`] / [`ErasedVerifier`] — signature verification
//!   against standard FIPS 204 wire bytes.
//! - [`SigError`] — the typed failure modes.

use rustls::pki_types::AlgorithmIdentifier;

mod signer;
mod verifier;

pub use crate::sig::signer::{ErasedSigningKey, MlDsaSigner, MlDsaSigningKey};
pub use crate::sig::verifier::{ErasedVerifier, MlDsaVerifier};

pub use ml_dsa::{MlDsa44, MlDsa65, MlDsa87};

/// A draft-ietf-tls-mldsa TLS signature scheme.
///
/// Each variant pairs the IANA-registered codepoint (§3.1) with its
/// FIPS 204 parameter set. Sizes are the FIPS 204 §7.2 encodings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlDsaScheme {
    /// mldsa44 (`0x0904`) — ML-DSA-44.
    MlDsa44,
    /// mldsa65 (`0x0905`) — ML-DSA-65.
    MlDsa65,
    /// mldsa87 (`0x0906`) — ML-DSA-87.
    MlDsa87,
}

impl MlDsaScheme {
    /// All schemes this layer implements.
    pub const ALL: &'static [MlDsaScheme] = &[
        MlDsaScheme::MlDsa44,
        MlDsaScheme::MlDsa65,
        MlDsaScheme::MlDsa87,
    ];

    /// The seed length FIPS 204 §5.3 fixes: the 32-byte ξ seed.
    pub const SEED_LEN: usize = 32;

    /// The scheme's IANA "TLS SignatureScheme" codepoint
    /// (draft-ietf-tls-mldsa-00 §3.1).
    pub const fn iana_value(self) -> u16 {
        match self {
            Self::MlDsa44 => 0x0904,
            Self::MlDsa65 => 0x0905,
            Self::MlDsa87 => 0x0906,
        }
    }

    /// The scheme for an IANA codepoint, if this layer implements it.
    /// The unrelated `0x0911`+ SLH-DSA range (and everything else)
    /// maps to `None`.
    pub const fn from_iana_value(value: u16) -> Option<Self> {
        match value {
            0x0904 => Some(Self::MlDsa44),
            0x0905 => Some(Self::MlDsa65),
            0x0906 => Some(Self::MlDsa87),
            _ => None,
        }
    }

    /// The rustls signature scheme: the native enum variants rustls
    /// carries for the draft's registrations.
    pub const fn rustls_scheme(self) -> rustls::SignatureScheme {
        match self {
            Self::MlDsa44 => rustls::SignatureScheme::ML_DSA_44,
            Self::MlDsa65 => rustls::SignatureScheme::ML_DSA_65,
            Self::MlDsa87 => rustls::SignatureScheme::ML_DSA_87,
        }
    }

    /// The scheme for a rustls signature scheme, if this layer
    /// implements it.
    pub const fn from_rustls_scheme(scheme: rustls::SignatureScheme) -> Option<Self> {
        match scheme {
            rustls::SignatureScheme::ML_DSA_44 => Some(Self::MlDsa44),
            rustls::SignatureScheme::ML_DSA_65 => Some(Self::MlDsa65),
            rustls::SignatureScheme::ML_DSA_87 => Some(Self::MlDsa87),
            _ => None,
        }
    }

    /// The signature length: the fixed FIPS 204 §7.2 sigEncode size
    /// (2420/3309/4627 bytes).
    pub const fn signature_len(self) -> usize {
        match self {
            Self::MlDsa44 => 2420,
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
        }
    }

    /// The verifying-key length: the fixed FIPS 204 §7.2 pkEncode
    /// size (1312/1952/2592 bytes).
    pub const fn verifying_key_len(self) -> usize {
        match self {
            Self::MlDsa44 => 1312,
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
        }
    }

    /// The RFC 9881 SPKI AlgorithmIdentifier (`id-ml-dsa-44/65/87`,
    /// no parameters): what an ML-DSA certificate's
    /// SubjectPublicKeyInfo carries.
    pub const fn algorithm_identifier(self) -> AlgorithmIdentifier {
        match self {
            Self::MlDsa44 => rustls::pki_types::alg_id::ML_DSA_44,
            Self::MlDsa65 => rustls::pki_types::alg_id::ML_DSA_65,
            Self::MlDsa87 => rustls::pki_types::alg_id::ML_DSA_87,
        }
    }
}

/// Links a FIPS 204 parameter set to its TLS signature scheme: the
/// bound [`SchemeSet::SCHEME`] is what the rustls adapters negotiate
/// and report.
///
/// Implemented for the three FIPS 204 parameter types ([`MlDsa44`],
/// [`MlDsa65`], [`MlDsa87`]) so the adapter layer stays generic over
/// the parameter set; a future FIPS 204 parameter set plugs in by
/// implementing this trait — no existing code changes.
pub trait SchemeSet: ml_dsa::MlDsaParams {
    /// The TLS signature scheme this parameter set negotiates as.
    const SCHEME: MlDsaScheme;
}

impl SchemeSet for MlDsa44 {
    const SCHEME: MlDsaScheme = MlDsaScheme::MlDsa44;
}

impl SchemeSet for MlDsa65 {
    const SCHEME: MlDsaScheme = MlDsaScheme::MlDsa65;
}

impl SchemeSet for MlDsa87 {
    const SCHEME: MlDsaScheme = MlDsaScheme::MlDsa87;
}

/// The signature half's typed failure modes.
#[derive(Debug, thiserror::Error)]
pub enum SigError {
    /// A caller-supplied seed is not the 32-byte ξ seed FIPS 204 §5.3
    /// requires ([`MlDsaSigningKey::from_seed`]).
    #[error("invalid ML-DSA seed: expected {expected} bytes, found {found}")]
    InvalidSeedLength {
        /// The seed length FIPS 204 requires (32).
        expected: usize,
        /// The supplied seed length.
        found: usize,
    },

    /// A caller-supplied verifying key does not have the parameter
    /// set's FIPS 204 §7.2 pkEncode length
    /// ([`MlDsaVerifier::from_encoded`]).
    #[error("invalid {scheme:?} verifying key: expected {expected} bytes, found {found}")]
    InvalidVerifyingKeyLength {
        /// The negotiated scheme.
        scheme: MlDsaScheme,
        /// The key length the set requires.
        expected: usize,
        /// The supplied key length.
        found: usize,
    },

    /// A signature does not have the parameter set's fixed FIPS 204
    /// §7.2 sigEncode length ([`MlDsaVerifier::verify`]). A signature
    /// of a *different* ML-DSA set always fails here first: the three
    /// lengths are pairwise distinct.
    #[error("invalid {scheme:?} signature: expected {expected} bytes, found {found}")]
    InvalidSignatureLength {
        /// The negotiated scheme.
        scheme: MlDsaScheme,
        /// The signature length the set requires.
        expected: usize,
        /// The supplied signature length.
        found: usize,
    },

    /// A correctly sized signature failed the FIPS 204 §7.2 sigDecode
    /// reconstruction (a ‖z‖∞ bound or hint-shape rejection).
    #[error("rejected {scheme:?} signature: not a valid FIPS 204 encoding")]
    MalformedSignature {
        /// The negotiated scheme.
        scheme: MlDsaScheme,
    },

    /// The signature decoded but failed verification.
    #[error("{scheme:?} verification failed")]
    VerificationFailed {
        /// The negotiated scheme.
        scheme: MlDsaScheme,
    },
}
