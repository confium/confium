//! **Internal implementation crate of [`confium`](https://docs.rs/confium):** depend
//! on `confium` and use `confium::composite_threshold` (feature `pki`); this crate's API is not a
//! stable surface.
//!
//! RFC 9980 composite threshold signatures — ML-DSA-87+Ed448 assembly
//! for Confium.
//!
//! [RFC 9980] specifies the composite OpenPGP (v6) signature algorithm
//! `ML-DSA-87+Ed448` (signature algorithm ID 31, §2.1 Table 1): the
//! component algorithms are ML-DSA-87 (FIPS 204) and Ed448 (RFC 8032
//! PureEdDSA), and a composite signature multiplexes both component
//! signatures into a single fixed-layout octet string.
//!
//! Confium produces each component with a T-of-N threshold ceremony
//! that outputs a *standard* component signature:
//!
//! - ML-DSA-87 via [`confium_tc_ml_dsa`] (scheme `Threshold-ML-DSA-87`
//!   plus its DEALER ceremony) — the aggregate is a standard FIPS 204
//!   ML-DSA-87 signature verifiable by the unmodified `ml-dsa`
//!   verifier.
//! - Ed448 via [`confium_tc_frost_ed448`] (scheme `FROST-Ed448` plus
//!   its dealer ceremony) — the aggregate is a standard RFC 8032 Ed448
//!   signature verifiable by any conformant Ed448 verifier.
//!
//! This crate is the assembly layer between those component outputs
//! and the RFC 9980 wire artifact.
//!
//! # Wire format
//!
//! RFC 9980 §5.3.1 ("Signature Packet (Packet Type ID 2)") defines the
//! algorithm-specific v6 signature parameters for ML-DSA + EdDSA as
//! exactly two fixed-length octet strings, in this order:
//!
//! 1. the **EdDSA signature** — 114 octets for Ed448 (§5.1.1,
//!    Table 6);
//! 2. the **ML-DSA signature** — 4627 octets for ML-DSA-87 (§5.1.2,
//!    Table 7).
//!
//! So the composite artifact is `Ed448_sig (114) || ML-DSA-87_sig
//! (4627)` — Ed448 first — for a total of [`ARTIFACT_LEN`] octets.
//! Both lengths are fixed by the algorithm ID, so no length prefixes
//! are needed and the concatenation is unambiguous.
//!
//! **Packet framing is out of scope.** A full OpenPGP v6 signature
//! packet (RFC 9580 §5.2) additionally wraps this artifact in the
//! packet envelope: version octet, signature type, public-key and
//! hash algorithm IDs, hashed and unhashed subpacket areas, the
//! 32-octet v6 salt, and the two-octet leftmost digest prefix. The
//! artifact handled here is exactly the *algorithm-specific trailing
//! portion* of that packet; callers embedding it in real OpenPGP
//! packets build the envelope themselves (or via an OpenPGP stack
//! such as RNP). Per RFC 9980 §5.3.1 the composite scheme also MUST
//! use a hash algorithm with a digest of at least 256 bits for the
//! message digest — a constraint on the envelope's hash algorithm ID,
//! again outside this crate.
//!
//! **Common signed input.** RFC 9980 §5.2.2 signs a `dataDigest`
//! (computed per RFC 9580 §5.2.4) with *both* components, and §5.2.3
//! requires both component verifications to succeed. In this crate the
//! `message` parameter of [`verify`] and [`sign_threshold`] plays the
//! role of that common input: both threshold ceremonies sign the same
//! bytes and both component verifications run over the same bytes.
//!
//! # Example
//!
//! ```no_run
//! use confium_composite_threshold::{ARTIFACT_LEN, sign_threshold, verify};
//! use ml_dsa::{MlDsa87, SigningKey};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! // The RNP 0.19 release-key shape: an existing ML-DSA-87 key and an
//! // existing Ed448 key, dealer-split for T-of-N signing.
//! let ssk = SigningKey::<MlDsa87>::from_seed(&[7u8; 32].into());
//! #[allow(deprecated)]
//! let expanded = ssk.expanded_key().to_expanded().to_vec();
//! let ed448_scalar = ed448_goldilocks::Scalar::from(11u32).to_bytes_rfc_8032();
//!
//! let ml = confium_tc_ml_dsa::inprocess::dealer_keygen::<MlDsa87>(&expanded, 2, 3)?;
//! let ed = confium_tc_frost_ed448::inprocess::dealer_keygen(&ed448_scalar.to_vec(), 2, 3)?;
//!
//! // Any 2 of the 3 parties per component sign the same message.
//! let artifact = sign_threshold(&ml.shares[..2], &ed.shares[..2], 2, b"release 0.19")?;
//! assert_eq!(artifact.len(), ARTIFACT_LEN);
//!
//! // Verification uses the two standard public keys.
//! assert!(verify(&artifact, b"release 0.19", &ml.public_key, &ed.public_key));
//! assert!(!verify(&artifact, b"tampered", &ml.public_key, &ed.public_key));
//! # Ok(())
//! # }
//! ```
//!
//! [RFC 9980]: https://www.rfc-editor.org/rfc/rfc9980
//! [RFC 9580]: https://www.rfc-editor.org/rfc/rfc9580

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod error;

pub use crate::error::{COMPOSITE_THRESHOLD_ERROR_BASE, Error, Result};

/// Ed448 component signature length: 114 octets.
///
/// RFC 9980 §5.1.1, Table 6 ("Signature" row, Ed448 column).
pub const ED448_SIGNATURE_LEN: usize = 114;

/// ML-DSA-87 component signature length: 4627 octets.
///
/// RFC 9980 §5.1.2, Table 7 ("Signature" row, ML-DSA-87 column).
pub const ML_DSA87_SIGNATURE_LEN: usize = 4627;

/// Composite artifact length: `ED448_SIGNATURE_LEN + ML_DSA87_SIGNATURE_LEN`.
///
/// The artifact is the RFC 9980 §5.3.1 algorithm-specific v6 signature
/// part: the Ed448 signature followed by the ML-DSA-87 signature.
pub const ARTIFACT_LEN: usize = ED448_SIGNATURE_LEN + ML_DSA87_SIGNATURE_LEN;

/// Assemble an RFC 9980 §5.3.1 composite `ML-DSA-87+Ed448` signature
/// from its component signatures.
///
/// The returned artifact multiplexes the components in the RFC 9980
/// §5.3.1 order — the **Ed448 signature first** (114 octets), then the
/// **ML-DSA-87 signature** (4627 octets). Note the argument order is
/// the algorithm name order (`ML-DSA-87+Ed448`), not the wire order;
/// the strict length validation makes a swapped call fail loudly.
///
/// # Errors
///
/// [`Error::MlDsaSignatureLength`] when `ml_dsa_sig` is not exactly
/// [`ML_DSA87_SIGNATURE_LEN`] octets, [`Error::Ed448SignatureLength`]
/// when `ed448_sig` is not exactly [`ED448_SIGNATURE_LEN`] octets.
pub fn assemble(ml_dsa_sig: &[u8], ed448_sig: &[u8]) -> Result<Vec<u8>> {
    if ml_dsa_sig.len() != ML_DSA87_SIGNATURE_LEN {
        return Err(Error::MlDsaSignatureLength {
            expected: ML_DSA87_SIGNATURE_LEN,
            found: ml_dsa_sig.len(),
        });
    }
    if ed448_sig.len() != ED448_SIGNATURE_LEN {
        return Err(Error::Ed448SignatureLength {
            expected: ED448_SIGNATURE_LEN,
            found: ed448_sig.len(),
        });
    }
    // RFC 9980 §5.3.1: EdDSA signature octet string first, then the
    // ML-DSA signature octet string.
    let mut artifact = Vec::with_capacity(ARTIFACT_LEN);
    artifact.extend_from_slice(ed448_sig);
    artifact.extend_from_slice(ml_dsa_sig);
    Ok(artifact)
}

/// Split an RFC 9980 §5.3.1 composite `ML-DSA-87+Ed448` artifact into
/// its component signatures.
///
/// Returns `(ml_dsa_sig, ed448_sig)` — the same order
/// [`assemble`] takes them. The Ed448 half is the artifact's first 114
/// octets, the ML-DSA-87 half the remaining 4627.
///
/// # Errors
///
/// [`Error::ArtifactLength`] when `artifact` is not exactly
/// [`ARTIFACT_LEN`] octets.
pub fn split(artifact: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    if artifact.len() != ARTIFACT_LEN {
        return Err(Error::ArtifactLength {
            expected: ARTIFACT_LEN,
            found: artifact.len(),
        });
    }
    let (ed448_sig, ml_dsa_sig) = artifact.split_at(ED448_SIGNATURE_LEN);
    Ok((ml_dsa_sig.to_vec(), ed448_sig.to_vec()))
}

/// Verify an RFC 9980 composite `ML-DSA-87+Ed448` artifact over
/// `message` with the two standard component public keys.
///
/// The artifact is split per [`split`] and both components are
/// verified with the unmodified standard verifiers — the `ml-dsa`
/// crate's `VerifyingKey::verify_with_context` for ML-DSA-87 (empty
/// context, the RFC 9980 §5.1.2 convention) and the RFC 8032 §5.2.7
/// Ed448 verifier of [`confium_tc_frost_ed448`]. Per RFC 9980 §5.2.3
/// (and §5), a composite signature is valid **only if both** component
/// verifications succeed; any malformed input is a rejection.
///
/// `ml_dsa_vk` is the 2592-octet encoded ML-DSA-87 verifying key and
/// `ed448_vk` the 57-octet RFC 8032 Ed448 public key (RFC 9980
/// §5.3.2.1 multiplexes them in the same EdDSA-first order for the
/// composite public key).
#[must_use]
pub fn verify(artifact: &[u8], message: &[u8], ml_dsa_vk: &[u8], ed448_vk: &[u8]) -> bool {
    let Ok((ml_dsa_sig, ed448_sig)) = split(artifact) else {
        return false;
    };
    verify_ml_dsa87(ml_dsa_vk, message, &ml_dsa_sig)
        && confium_tc_frost_ed448::verify_rfc8032(ed448_vk, message, &ed448_sig)
}

/// Verify the ML-DSA-87 component with the `ml-dsa` crate's standard
/// verifier (empty context per RFC 9980 §5.1.2).
fn verify_ml_dsa87(vk_bytes: &[u8], message: &[u8], sig_bytes: &[u8]) -> bool {
    let Ok(vk_enc) = <ml_dsa::EncodedVerifyingKey<ml_dsa::MlDsa87>>::try_from(vk_bytes) else {
        return false;
    };
    let vk = ml_dsa::VerifyingKey::<ml_dsa::MlDsa87>::decode(&vk_enc);
    let Ok(sig_enc) = <ml_dsa::EncodedSignature<ml_dsa::MlDsa87>>::try_from(sig_bytes) else {
        return false;
    };
    let Some(sig) = ml_dsa::Signature::<ml_dsa::MlDsa87>::decode(&sig_enc) else {
        return false;
    };
    vk.verify_with_context(message, &[], &sig)
}

/// Threshold-sign `message` with both component schemes and assemble
/// the RFC 9980 composite artifact.
///
/// Runs the [`confium_tc_ml_dsa`] in-process driver
/// (`Threshold-ML-DSA-87`) and the [`confium_tc_frost_ed448`]
/// in-process driver (`FROST-Ed448`) over the *same* message — the
/// RFC 9980 §5.2.2 requirement that both components sign the common
/// input — and multiplexes the two standard component signatures with
/// [`assemble`].
///
/// `ml_dsa_shares` are share blobs from the ML-DSA-87 dealer/DKG
/// ceremony and `ed448_shares` share blobs from the Ed448 dealer/DKG
/// ceremony; each list must carry at least `threshold` participating
/// parties. The share counts of the two components are independent —
/// the composite does not require identical rosters, only the same
/// `threshold` semantics per component.
///
/// # Errors
///
/// [`Error::MlDsaSigning`] or [`Error::Ed448Signing`] when a component
/// ceremony fails (below threshold, malformed share, rejection budget
/// exhausted, ...), plus the [`assemble`] length errors.
pub fn sign_threshold(
    ml_dsa_shares: &[Vec<u8>],
    ed448_shares: &[Vec<u8>],
    threshold: u32,
    message: &[u8],
) -> Result<Vec<u8>> {
    let ml_dsa_sig = confium_tc_ml_dsa::inprocess::threshold_sign::<ml_dsa::MlDsa87>(
        ml_dsa_shares,
        threshold,
        message,
    )
    .map_err(Error::MlDsaSigning)?;
    let ed448_sig = confium_tc_frost_ed448::inprocess::sign(ed448_shares, threshold, message)
        .map_err(Error::Ed448Signing)?;
    assemble(&ml_dsa_sig, &ed448_sig)
}

const _: () = assert!(ARTIFACT_LEN == 4741);
const _: () = assert!(ED448_SIGNATURE_LEN == 114);
const _: () = assert!(ML_DSA87_SIGNATURE_LEN == 4627);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc9980_wire_order_is_ed448_first() {
        let ed = vec![0xAA; ED448_SIGNATURE_LEN];
        let ml = vec![0xBB; ML_DSA87_SIGNATURE_LEN];
        let artifact = assemble(&ml, &ed).expect("assemble");
        assert_eq!(artifact.len(), ARTIFACT_LEN);
        assert_eq!(&artifact[..ED448_SIGNATURE_LEN], ed.as_slice());
        assert_eq!(&artifact[ED448_SIGNATURE_LEN..], ml.as_slice());
    }

    #[test]
    fn split_inverts_assemble() {
        let ed = (0..ED448_SIGNATURE_LEN)
            .map(|i| i as u8)
            .collect::<Vec<_>>();
        let ml = (0..ML_DSA87_SIGNATURE_LEN)
            .map(|i| (i ^ 0x5A) as u8)
            .collect::<Vec<_>>();
        let artifact = assemble(&ml, &ed).expect("assemble");
        let (ml_out, ed_out) = split(&artifact).expect("split");
        assert_eq!(ml_out, ml);
        assert_eq!(ed_out, ed);
    }

    #[test]
    fn length_validation_rejects_swapped_components() {
        // A swapped call hands the 114-octet Ed448 signature in as the
        // ML-DSA-87 component: the length validation must catch it.
        let ed = vec![0u8; ED448_SIGNATURE_LEN];
        let ml = vec![0u8; ML_DSA87_SIGNATURE_LEN];
        let err = assemble(&ed, &ml).expect_err("swapped components must fail");
        assert!(matches!(err, Error::MlDsaSignatureLength { .. }));
        assert_eq!(
            err.code(),
            COMPOSITE_THRESHOLD_ERROR_BASE | error::code::ML_DSA_SIGNATURE_LENGTH
        );
    }

    #[test]
    fn length_validation_rejects_short_and_long_components() {
        let ed = vec![0u8; ED448_SIGNATURE_LEN];
        for bad in [0usize, 1, 4626, 4628] {
            let err = assemble(&vec![0u8; bad], &ed).expect_err("bad ML-DSA length");
            assert!(matches!(err, Error::MlDsaSignatureLength { found, .. } if found == bad));
        }
        let ml = vec![0u8; ML_DSA87_SIGNATURE_LEN];
        for bad in [0usize, 1, 113, 115] {
            let err = assemble(&ml, &vec![0u8; bad]).expect_err("bad Ed448 length");
            assert!(matches!(err, Error::Ed448SignatureLength { found, .. } if found == bad));
        }
    }

    #[test]
    fn split_rejects_malformed_artifacts() {
        for bad in [
            0usize,
            1,
            ED448_SIGNATURE_LEN,
            ARTIFACT_LEN - 1,
            ARTIFACT_LEN + 1,
        ] {
            let err = split(&vec![0u8; bad]).expect_err("bad artifact length");
            assert!(matches!(err, Error::ArtifactLength { found, .. } if found == bad));
        }
    }
}
