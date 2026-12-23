//! Hardware-attestation bridge: Yubico PIV attestations as SIGNATIF
//! `identity`-dimension co-signatures.
//!
//! A verified [`PivAttestation`] (from [`confium_pki::attestation`])
//! proves that a public key is a non-exportable key generated inside a
//! YubiKey. SIGNATIF records that proof as an `identity`-dimension
//! co-signature on a [`TrustedArtifact`]: the block's public key is the
//! attested on-card key, its signer reference carries the device
//! evidence (serial, firmware, form factor, PIN/touch policy, key
//! origin, attestation-certificate fingerprint), and the signature is
//! produced by that hardware key over the artifact's co-signature
//! input.

use confium_pki::attestation::PivAttestation;

use crate::artifact::TrustedArtifact;
use crate::error::SignatifResult;
use crate::registry::{DimensionTag, Registry};

/// The `signer_cert_ref` vocabulary for a hardware-attested block:
/// device evidence summarized in one reference string.
#[must_use]
pub fn attested_signer_ref(attestation: &PivAttestation) -> String {
    format!(
        "yubikey-piv:serial={}:firmware={}:form-factor={}:pin-policy={}:touch-policy={}:key-origin={}:attestation-cert-sha256={}",
        attestation.serial,
        attestation.firmware,
        attestation.form_factor.as_str(),
        attestation.pin_policy.as_str(),
        attestation.touch_policy.as_str(),
        attestation.key_origin,
        attestation.attestation_cert_sha256,
    )
}

/// Add the `identity`-dimension co-signature backed by a verified
/// hardware attestation.
///
/// `signer` signs the artifact's co-signature input with the attested
/// hardware key (for a PIV P-256 slot: SHA-256 of the input, then
/// ECDSA P-256 on-card) and returns the signature bytes. `root_ref`
/// names the trust anchor the attestation chain verified to (e.g.
/// `yubico-attestation-root-1`).
///
/// # Errors
///
/// Propagates registry errors from [`TrustedArtifact::sign`].
pub fn sign_identity_attestation(
    artifact: &mut TrustedArtifact,
    attestation: &PivAttestation,
    algorithm: &str,
    root_ref: &str,
    signer: &dyn Fn(&[u8]) -> Vec<u8>,
    registry: &Registry,
) -> SignatifResult<()> {
    let cert_ref = attested_signer_ref(attestation);
    artifact.sign(
        DimensionTag::identity(),
        algorithm,
        cert_ref,
        attestation.attested_public_key.clone(),
        root_ref,
        signer,
        registry,
    )
}
