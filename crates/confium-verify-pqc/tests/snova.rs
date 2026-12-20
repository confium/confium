//! SNOVA verify-only round-trip tests.
//!
//! Generates a SNOVA key pair with the `snova` crate (deterministic
//! 48-byte seed), signs a message and exercises the verify-only
//! surface: valid signature accepted, tampered message/signature
//! rejected, wrong-length artifacts rejected, unknown algorithm a typed
//! error.

#![cfg(feature = "snova")]

use confium_verify_pqc::snova::{ALGORITHMS, verify};
use snova::hash::Shake;
use snova::param::{L1K, SALT_LEN, SEED_LEN};

#[test]
fn snova_round_trip() {
    let seed = [0x11u8; SEED_LEN];
    let kp = snova::shake::keygen::<L1K>(&seed);
    let msg = b"confium SNOVA verify-only test";
    let signer = snova::Snova::<L1K, Shake, snova::DefaultMode>::signer(&kp.sk).expect("signer");
    let signature = signer.sign(msg, &[0x22u8; SALT_LEN]).expect("sign");

    let pk = &*kp.pk;
    let sig = &*signature;

    assert!(ALGORITHMS.contains(&"SNOVA_I_K"));
    assert!(verify("SNOVA_I_K", pk, msg, sig).is_ok());
    assert!(confium_verify_pqc::verify_nist_round3(
        "SNOVA_I_K",
        pk,
        msg,
        sig
    ));

    // Tampered message and signature are rejected.
    assert!(verify("SNOVA_I_K", pk, b"other message", sig).is_err());
    let mut bad = sig.to_vec();
    bad[0] ^= 1;
    assert!(verify("SNOVA_I_K", pk, msg, &bad).is_err());

    // Wrong-length artifacts are rejected.
    assert!(verify("SNOVA_I_K", &pk[..8], msg, sig).is_err());
    assert!(verify("SNOVA_I_K", pk, msg, &sig[..8]).is_err());

    // Unknown algorithm is a typed error.
    assert!(matches!(
        verify("SNOVA-unknown", pk, msg, sig),
        Err(confium_verify_pqc::Error::UnknownAlgorithm(_))
    ));
}
