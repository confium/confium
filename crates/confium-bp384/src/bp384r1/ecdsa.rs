//! Elliptic Curve Digital Signature Algorithm (ECDSA)

pub use super::BrainpoolP384r1;
pub use ecdsa_core::{
    RecoveryId,
    signature::{self, Error},
};

use ecdsa_core::EcdsaCurve;

/// ECDSA/brainpoolP384r1 signature (fixed-size)
pub type Signature = ecdsa_core::Signature<BrainpoolP384r1>;

/// ECDSA/brainpoolP384r1 signature (ASN.1 DER encoded)
pub type DerSignature = ecdsa_core::der::Signature<BrainpoolP384r1>;

/// brainpoolP384r1 signing key.
pub type SigningKey = ecdsa_core::SigningKey<BrainpoolP384r1>;

/// brainpoolP384r1 verifying key.
pub type VerifyingKey = ecdsa_core::VerifyingKey<BrainpoolP384r1>;

impl EcdsaCurve for BrainpoolP384r1 {
    const NORMALIZE_S: bool = false;
}

#[cfg(feature = "sha2")]
impl ecdsa_core::DigestAlgorithm for BrainpoolP384r1 {
    type Digest = sha2::Sha384;
}
