//! HAWK-512 verify-only round-trip tests.
//!
//! Generates a HAWK-512 key pair with the `hawk512` crate, signs a
//! message and exercises the verify-only surface: valid signature
//! accepted, tampered message/signature rejected, wrong-length
//! artifacts rejected, unknown algorithm a typed error.

#![cfg(feature = "hawk")]

use confium_verify_pqc::hawk::{HAWK_512, verify};

struct TestRng(u64);

impl hawk512::Rng for TestRng {
    fn fill(&mut self, out: &mut [u8]) {
        for b in out {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *b = (self.0 >> 33) as u8;
        }
    }
}

#[test]
fn hawk_512_round_trip() {
    let mut rng = TestRng(0x1234_5678_9ABC_DEF1);
    let (pk, sk) = hawk512::keygen(&mut rng).expect("keygen");
    let msg = b"confium HAWK verify-only test";
    let sig = hawk512::sign(msg, &sk, &mut rng).expect("sign");

    assert!(verify(HAWK_512, pk.as_bytes(), msg, sig.as_bytes()).is_ok());
    assert!(confium_verify_pqc::verify_nist_round3(
        HAWK_512,
        pk.as_bytes(),
        msg,
        sig.as_bytes()
    ));

    // Tampered message and signature are rejected.
    assert!(verify(HAWK_512, pk.as_bytes(), b"other message", sig.as_bytes()).is_err());
    let mut bad = *sig.as_bytes();
    bad[0] ^= 1;
    assert!(verify(HAWK_512, pk.as_bytes(), msg, &bad).is_err());

    // Wrong-length artifacts are rejected.
    assert!(verify(HAWK_512, &pk.as_bytes()[..16], msg, sig.as_bytes()).is_err());
    assert!(verify(HAWK_512, pk.as_bytes(), msg, &sig.as_bytes()[..16]).is_err());

    // Unknown algorithm is a typed error.
    assert!(matches!(
        verify("HAWK-1024", pk.as_bytes(), msg, sig.as_bytes()),
        Err(confium_verify_pqc::Error::UnknownAlgorithm(_))
    ));
}
