//! QR-UOV verify-only round-trip tests.
//!
//! Generates a QR-UOV key pair with the `quadric-qruov` crate, signs a
//! message and exercises the verify-only surface: valid signature
//! accepted, tampered message/signature rejected, wrong-length
//! artifacts rejected, unknown algorithm a typed error.

#![cfg(feature = "qruov")]

use confium_verify_pqc::qruov::{algorithms, verify};
use quadric_qruov::{Params, keygen_from_randomness};

#[test]
fn qruov_round_trip() {
    let params = Params::QRUOV1_Q127_L3_AES;
    let pair = keygen_from_randomness(&params, &[0x11u8; 32]).expect("keygen");
    let msg = b"confium QR-UOV verify-only test";
    let signature = pair
        .secret
        .sign_with_randomness(msg, &[0x22u8; 32], &[0x23u8; 32], &[0x24u8; 32])
        .expect("sign");

    let pk = pair.public.to_bytes();
    let sig = signature.to_bytes();

    assert!(algorithms().contains(&params.name()));
    assert!(verify(params.name(), &pk, msg, &sig).is_ok());
    assert!(confium_verify_pqc::verify_nist_round3(
        params.name(),
        &pk,
        msg,
        &sig
    ));

    // Tampered message and signature are rejected.
    assert!(verify(params.name(), &pk, b"other message", &sig).is_err());
    let mut bad = sig.clone();
    bad[0] ^= 1;
    assert!(verify(params.name(), &pk, msg, &bad).is_err());

    // Wrong-length artifacts are rejected.
    assert!(verify(params.name(), &pk[..8], msg, &sig).is_err());
    assert!(verify(params.name(), &pk, msg, &sig[..8]).is_err());

    // Unknown algorithm is a typed error.
    assert!(matches!(
        verify("QRUOV-unknown", &pk, msg, &sig),
        Err(confium_verify_pqc::Error::UnknownAlgorithm(_))
    ));
}
