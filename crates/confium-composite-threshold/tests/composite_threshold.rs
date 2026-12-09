//! End-to-end RFC 9980 composite threshold signing for ML-DSA-87+Ed448.
//!
//! A dealer ceremony splits both components of an existing composite
//! key, T-of-N parties threshold-sign the same message, the artifact is
//! assembled per RFC 9980 §5.3.1, and each component is verified with
//! the unmodified standard verifiers (RustCrypto `ml-dsa` and the
//! RFC 8032 Ed448 verifier of `confium-tc-frost-ed448`).

use confium_composite_threshold::{
    ARTIFACT_LEN, ED448_SIGNATURE_LEN, ML_DSA87_SIGNATURE_LEN, assemble, error, sign_threshold,
    split, verify,
};
use confium_tc_frost_ed448::verify_rfc8032;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa87, Signature, SigningKey, VerifyingKey};

/// Expanded ML-DSA-87 signing key derived from a fixed seed.
fn ml_dsa_expanded(seed: u8) -> Vec<u8> {
    let ssk = SigningKey::<MlDsa87>::from_seed(&[seed; 32].into());
    #[allow(deprecated)]
    ssk.expanded_key().to_expanded().to_vec()
}

/// Canonical 57-byte RFC 8032 encoding of a small Ed448 secret scalar.
fn ed448_scalar_bytes(v: u32) -> Vec<u8> {
    ed448_goldilocks::Scalar::from(v)
        .to_bytes_rfc_8032()
        .to_vec()
}

/// Dealer-split both components of a composite key.
struct CompositeDealer {
    ml_shares: Vec<Vec<u8>>,
    ml_vk: Vec<u8>,
    ed_shares: Vec<Vec<u8>>,
    ed_vk: Vec<u8>,
}

fn dealer(seed: u8, ed_scalar: u32, threshold: u32, parties: u32) -> CompositeDealer {
    let ml = confium_tc_ml_dsa::inprocess::dealer_keygen::<MlDsa87>(
        &ml_dsa_expanded(seed),
        threshold,
        parties,
    )
    .expect("ML-DSA-87 dealer ceremony");
    let ed = confium_tc_frost_ed448::inprocess::dealer_keygen(
        &ed448_scalar_bytes(ed_scalar),
        threshold,
        parties,
    )
    .expect("Ed448 dealer ceremony");
    CompositeDealer {
        ml_shares: ml.shares,
        ml_vk: ml.public_key,
        ed_shares: ed.shares,
        ed_vk: ed.public_key.to_vec(),
    }
}

/// Verify the ML-DSA-87 component with the standard `ml-dsa` verifier.
fn verify_ml_dsa87_std(vk_bytes: &[u8], message: &[u8], sig_bytes: &[u8]) -> bool {
    let vk_enc: EncodedVerifyingKey<MlDsa87> = vk_bytes.try_into().expect("vk size");
    let vk = VerifyingKey::<MlDsa87>::decode(&vk_enc);
    let sig_enc: EncodedSignature<MlDsa87> = sig_bytes.try_into().expect("sig size");
    let Some(sig) = Signature::<MlDsa87>::decode(&sig_enc) else {
        return false;
    };
    vk.verify_with_context(message, &[], &sig)
}

/// Pick a non-prefix share subset by index list.
fn subset(shares: &[Vec<u8>], indices: &[usize]) -> Vec<Vec<u8>> {
    indices.iter().map(|&i| shares[i].clone()).collect()
}

/// The RFC 9980 §5.3.1 wire layout: Ed448 first, ML-DSA-87 second.
#[test]
fn artifact_wire_order_is_ed448_then_ml_dsa() {
    let ed = vec![0xC3; ED448_SIGNATURE_LEN];
    let ml = vec![0x1F; ML_DSA87_SIGNATURE_LEN];
    let artifact = assemble(&ml, &ed).expect("assemble");
    assert_eq!(artifact.len(), ARTIFACT_LEN);
    assert_eq!(artifact.len(), 4741);
    assert_eq!(&artifact[..ED448_SIGNATURE_LEN], &ed[..]);
    assert_eq!(&artifact[ED448_SIGNATURE_LEN..], &ml[..]);

    let (ml_out, ed_out) = split(&artifact).expect("split");
    assert_eq!(ml_out, ml);
    assert_eq!(ed_out, ed);
}

/// Swapped components are rejected by the strict length validation.
#[test]
fn swapped_components_are_rejected() {
    let ed = vec![0u8; ED448_SIGNATURE_LEN];
    let ml = vec![0u8; ML_DSA87_SIGNATURE_LEN];
    let err = assemble(&ed, &ml).expect_err("swapped assemble must fail");
    assert!(matches!(err, error::Error::MlDsaSignatureLength { .. }));
    let err = assemble(&ed[..100], &ml).expect_err("short ML-DSA must fail");
    assert!(matches!(
        err,
        error::Error::MlDsaSignatureLength { found: 100, .. }
    ));
    let err = assemble(&ml, &ed[..100]).expect_err("short Ed448 must fail");
    assert!(matches!(
        err,
        error::Error::Ed448SignatureLength { found: 100, .. }
    ));
}

/// `split` rejects artifacts that are not exactly 4741 octets.
#[test]
fn split_rejects_bad_lengths() {
    for bad in [
        0,
        1,
        ED448_SIGNATURE_LEN,
        ML_DSA87_SIGNATURE_LEN,
        ARTIFACT_LEN - 1,
        ARTIFACT_LEN + 1,
    ] {
        let err = split(&vec![0u8; bad]).expect_err("bad artifact length must fail");
        assert!(matches!(err, error::Error::ArtifactLength { found, .. } if found == bad));
    }
}

/// 2-of-3 end-to-end on both components: sign, assemble, split, and
/// verify each component with its standard verifier.
#[test]
fn threshold_2_of_3_end_to_end() {
    let msg = b"RNP 0.19 release artifact";
    let d = dealer(7, 11, 2, 3);

    let artifact = sign_threshold(&d.ml_shares[..2], &d.ed_shares[..2], 2, msg)
        .expect("composite threshold signing");
    assert_eq!(artifact.len(), ARTIFACT_LEN);

    let (ml_sig, ed_sig) = split(&artifact).expect("split");
    assert_eq!(ml_sig.len(), ML_DSA87_SIGNATURE_LEN);
    assert_eq!(ed_sig.len(), ED448_SIGNATURE_LEN);

    // Component verification with the standard verifiers.
    assert!(
        verify_ml_dsa87_std(&d.ml_vk, msg, &ml_sig),
        "ML-DSA-87 component must verify with the ml-dsa verifier"
    );
    assert!(
        verify_rfc8032(&d.ed_vk, msg, &ed_sig),
        "Ed448 component must verify with the RFC 8032 verifier"
    );

    // Composite verification.
    assert!(verify(&artifact, msg, &d.ml_vk, &d.ed_vk));
    assert!(!verify(&artifact, b"different message", &d.ml_vk, &d.ed_vk));
}

/// 3-of-5 end-to-end with non-prefix subsets on both components.
#[test]
fn threshold_3_of_5_non_prefix_subsets_end_to_end() {
    let msg = b"composite 3-of-5 ceremony";
    let d = dealer(21, 13, 3, 5);

    // Middle subset {2,3,4} for ML-DSA-87 and suffix subset {3,4,5}
    // (indices 2..5) for Ed448.
    let artifact = sign_threshold(
        &subset(&d.ml_shares, &[1, 2, 3]),
        &d.ed_shares[2..5],
        3,
        msg,
    )
    .expect("composite threshold signing");
    assert!(verify(&artifact, msg, &d.ml_vk, &d.ed_vk));
    assert!(!verify(&artifact, b"other", &d.ml_vk, &d.ed_vk));

    // Scattered subsets: ML-DSA-87 {1,3,5} and Ed448 {2,3,4}.
    let artifact = sign_threshold(
        &subset(&d.ml_shares, &[0, 2, 4]),
        &subset(&d.ed_shares, &[1, 2, 3]),
        3,
        msg,
    )
    .expect("composite threshold signing");
    assert!(verify(&artifact, msg, &d.ml_vk, &d.ed_vk));
}

/// Components signed by independent ceremonies assemble into a valid
/// artifact — assembly does not care how the component signatures were
/// produced.
#[test]
fn independent_component_signatures_assemble_and_verify() {
    let msg = b"independently signed components";
    let d = dealer(3, 5, 2, 3);

    let ml_sig = confium_tc_ml_dsa::inprocess::threshold_sign::<MlDsa87>(&d.ml_shares[..2], 2, msg)
        .expect("ML-DSA-87 threshold signing");
    let ed_sig =
        confium_tc_frost_ed448::inprocess::sign(&d.ed_shares[..2], 2, msg).expect("Ed448 signing");

    let artifact = assemble(&ml_sig, &ed_sig).expect("assemble");
    assert!(verify(&artifact, msg, &d.ml_vk, &d.ed_vk));

    // A different signing roster for one component still verifies.
    let ed_sig2 = confium_tc_frost_ed448::inprocess::sign(
        &[d.ed_shares[0].clone(), d.ed_shares[2].clone()],
        2,
        msg,
    )
    .expect("Ed448 signing, non-prefix roster");
    let artifact2 = assemble(&ml_sig, &ed_sig2).expect("assemble");
    assert!(verify(&artifact2, msg, &d.ml_vk, &d.ed_vk));
}

/// Tampering with either half of the artifact must fail verification.
#[test]
fn tampered_artifact_is_rejected() {
    let msg = b"tamper target";
    let d = dealer(9, 17, 2, 3);
    let artifact = sign_threshold(&d.ml_shares[..2], &d.ed_shares[..2], 2, msg).expect("sign");

    // Tamper inside the Ed448 half.
    let mut tampered = artifact.clone();
    tampered[10] ^= 0x01;
    assert!(!verify(&tampered, msg, &d.ml_vk, &d.ed_vk));

    // Tamper inside the ML-DSA-87 half.
    let mut tampered = artifact.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert!(!verify(&tampered, msg, &d.ml_vk, &d.ed_vk));

    // Truncated artifact is a malformed input, not a verify failure.
    assert!(!verify(
        &artifact[..ARTIFACT_LEN - 1],
        msg,
        &d.ml_vk,
        &d.ed_vk
    ));
}

/// Verification fails under the wrong message or the wrong keys.
#[test]
fn wrong_message_and_wrong_keys_are_rejected() {
    let msg = b"the real message";
    let d = dealer(31, 19, 2, 3);
    let other = dealer(32, 20, 2, 3);
    let artifact = sign_threshold(&d.ml_shares[..2], &d.ed_shares[..2], 2, msg).expect("sign");

    // Wrong message.
    assert!(!verify(&artifact, b"not the message", &d.ml_vk, &d.ed_vk));
    // Swapped verification keys (both components then fail).
    assert!(!verify(&artifact, msg, &d.ed_vk, &d.ml_vk));
    // A different composite key's public keys.
    assert!(!verify(&artifact, msg, &other.ml_vk, &other.ed_vk));
    // Malformed verifying keys.
    assert!(!verify(&artifact, msg, &d.ml_vk[..100], &d.ed_vk));
    assert!(!verify(&artifact, msg, &d.ml_vk, &[]));
}

/// Below-threshold participation on either component fails the
/// composite ceremony.
#[test]
fn below_threshold_on_either_component_fails() {
    let msg = b"below threshold";
    let d = dealer(41, 23, 3, 5);

    let err = sign_threshold(&d.ml_shares[..2], &d.ed_shares[..3], 3, msg)
        .expect_err("ML-DSA below threshold must fail");
    assert!(matches!(err, error::Error::MlDsaSigning(_)));

    let err = sign_threshold(&d.ml_shares[..3], &d.ed_shares[..2], 3, msg)
        .expect_err("Ed448 below threshold must fail");
    assert!(matches!(err, error::Error::Ed448Signing(_)));
}
