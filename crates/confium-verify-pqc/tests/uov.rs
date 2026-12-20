//! UOV verify-only round-trip tests.
//!
//! Generates a UOV key pair with the `quadric-uov` crate, signs a
//! message and exercises the verify-only surface with both reference
//! public-key encodings (classic `P1 ‖ P2 ‖ P3` and compressed
//! `pk_seed ‖ P3`): valid signature accepted, tampered message/signature
//! rejected, wrong-length artifacts rejected, unknown algorithm a typed
//! error.

#![cfg(feature = "uov")]

use confium_verify_pqc::uov::{algorithms, verify};
use quadric_uov::{Params, keygen_from_seed};

#[test]
fn uov_round_trip() {
    let params = Params::IP;
    let pair = keygen_from_seed(&params, &[0x11u8; 32]);
    let msg = b"confium UOV verify-only test";
    let signature = pair
        .secret
        .sign_with_salt(msg, &[0x33u8; 16])
        .expect("sign");

    let compressed_pk = pair.public.to_bytes();
    let classic_pk = pair.public.expand().to_bytes();
    let sig = signature.to_bytes();

    assert!(algorithms().contains(&params.name()));
    assert!(verify(params.name(), &classic_pk, msg, &sig).is_ok());
    assert!(verify(params.name(), &compressed_pk, msg, &sig).is_ok());
    assert!(confium_verify_pqc::verify_nist_round3(
        params.name(),
        &classic_pk,
        msg,
        &sig
    ));

    // Tampered message and signature are rejected.
    assert!(verify(params.name(), &classic_pk, b"other message", &sig).is_err());
    let mut bad = sig.clone();
    bad[0] ^= 1;
    assert!(verify(params.name(), &classic_pk, msg, &bad).is_err());

    // Wrong-length artifacts are rejected.
    assert!(verify(params.name(), &compressed_pk[..8], msg, &sig).is_err());
    assert!(verify(params.name(), &classic_pk, msg, &sig[..8]).is_err());

    // Unknown algorithm is a typed error.
    assert!(matches!(
        verify("uov-unknown", &classic_pk, msg, &sig),
        Err(confium_verify_pqc::Error::UnknownAlgorithm(_))
    ));
}
