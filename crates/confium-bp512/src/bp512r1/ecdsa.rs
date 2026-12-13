//! Elliptic Curve Digital Signature Algorithm (ECDSA)

pub use super::BrainpoolP512r1;
pub use ecdsa_core::{
    RecoveryId,
    signature::{self, Error},
};

use ecdsa_core::EcdsaCurve;

/// ECDSA/brainpoolP512r1 signature (fixed-size)
pub type Signature = ecdsa_core::Signature<BrainpoolP512r1>;

/// ECDSA/brainpoolP512r1 signature (ASN.1 DER encoded)
pub type DerSignature = ecdsa_core::der::Signature<BrainpoolP512r1>;

/// brainpoolP512r1 signing key.
pub type SigningKey = ecdsa_core::SigningKey<BrainpoolP512r1>;

/// brainpoolP512r1 verifying key.
pub type VerifyingKey = ecdsa_core::VerifyingKey<BrainpoolP512r1>;

impl EcdsaCurve for BrainpoolP512r1 {
    const NORMALIZE_S: bool = false;
}

#[cfg(feature = "sha2")]
impl ecdsa_core::DigestAlgorithm for BrainpoolP512r1 {
    type Digest = sha2::Sha512;
}
