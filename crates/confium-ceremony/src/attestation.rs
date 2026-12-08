//! Destruction attestations binding a transcript digest.
//!
//! After the dealer destroys its key material it records a
//! [`DestructionAttestation`] that pins the transcript digest and the
//! destruction time. The binding is either an unkeyed SHA-256 digest
//! (evidence of bookkeeping only) or an HMAC-SHA256 under a
//! dealer-held key (only key holders can produce and verify it).

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use hmac::{Hmac, KeyInit, Mac};

/// Attestation format version.
pub const ATTESTATION_VERSION: u32 = 1;

/// Hash-chain domain separator for destruction attestations.
const ATTESTATION_DOMAIN: &[u8] = b"confium-ceremony/destruction/v1";

/// HMAC-SHA256 shorthand.
type HmacSha256 = Hmac<Sha256>;

/// How the dealer binds a destruction attestation.
///
/// The workspace has no in-process transcript signing facility (the
/// `confium-publish` path shells out to GnuPG), so bindings are hash
/// based:
///
/// - **Unkeyed** ([`AttestationKind::Digest`]): SHA-256 over the
///   attestation input. *Trust model: hash-bound, not
///   signature-bound.* The record provably refers to one transcript
///   digest at one time, but nothing ties it to the dealer — anyone
///   can mint an identical-looking attestation.
/// - **Keyed** ([`DealerSigner::KeyedHash`]): HMAC-SHA256 under a
///   dealer-held symmetric key. Only key holders can produce the
///   attestation, and only key holders can verify it; possession of
///   the key stands in for the dealer's identity. This is MAC trust,
///   not public verifiability.
///
/// Neither binding is a public-key signature; a future signing
/// facility can be added behind [`DealerSigner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DealerSigner {
    /// Bind with HMAC-SHA256 under a dealer-held symmetric key. The
    /// key is zeroized when the signer is dropped.
    KeyedHash(Vec<u8>),
}

impl Drop for DealerSigner {
    fn drop(&mut self) {
        let DealerSigner::KeyedHash(key) = self;
        key.zeroize();
    }
}

/// Which binding an attestation carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttestationKind {
    /// Unkeyed SHA-256 binding — hash-bound trust model.
    Digest,
    /// HMAC-SHA256 binding under the dealer key — keyed-hash trust
    /// model.
    KeyedHash,
}

/// Record that the dealer destroyed its key material for one
/// ceremony.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DestructionAttestation {
    /// Attestation format version.
    pub version: u32,
    /// Digest of the transcript whose key material was destroyed.
    pub transcript_digest: String,
    /// Which binding the `binding` value carries.
    pub kind: AttestationKind,
    /// When the dealer attested destruction.
    pub attested_at: Timestamp,
    /// Hex of the binding value: SHA-256 (unkeyed) or HMAC-SHA256
    /// (keyed) over `ATTESTATION_DOMAIN || transcript_digest || 0x00
    /// || attested_at`.
    pub binding: String,
}

/// The byte string a binding value is computed over.
fn binding_input(transcript_digest: &str, attested_at: &Timestamp) -> Vec<u8> {
    let mut input = Vec::with_capacity(ATTESTATION_DOMAIN.len() + transcript_digest.len() + 40);
    input.extend_from_slice(ATTESTATION_DOMAIN);
    input.extend_from_slice(transcript_digest.as_bytes());
    input.push(0x00);
    input.extend_from_slice(attested_at.to_string().as_bytes());
    input
}

/// Compute the binding value for an attestation.
pub(crate) fn compute_binding(
    kind: AttestationKind,
    transcript_digest: &str,
    attested_at: &Timestamp,
    dealer_key: Option<&[u8]>,
) -> Result<String, crate::error::CeremonyError> {
    let input = binding_input(transcript_digest, attested_at);
    match (kind, dealer_key) {
        (AttestationKind::Digest, None) => Ok(hex::encode(Sha256::digest(input))),
        (AttestationKind::KeyedHash, Some(key)) => {
            let mut mac = HmacSha256::new_from_slice(key).map_err(|_| {
                crate::error::CeremonyError::InvalidAttestation {
                    reason: "dealer key rejected by HMAC-SHA256".to_owned(),
                }
            })?;
            mac.update(&input);
            Ok(hex::encode(mac.finalize().into_bytes()))
        }
        (AttestationKind::Digest, Some(_)) => Err(crate::error::CeremonyError::UnexpectedDealerKey),
        (AttestationKind::KeyedHash, None) => Err(crate::error::CeremonyError::DealerKeyRequired),
    }
}
