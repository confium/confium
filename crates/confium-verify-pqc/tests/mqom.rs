//! MQOM verify-only round-trip tests.
//!
//! Generates an MQOM key pair with the `quadric-mqom` crate, signs a
//! message and exercises the verify-only surface: valid signature
//! accepted, tampered message/signature rejected, wrong-length
//! artifacts rejected, unknown algorithm a typed error.

#![cfg(feature = "mqom")]

use core::convert::Infallible;
use quadric_mqom::rand_core::{TryCryptoRng, TryRng};
use quadric_mqom::{Params, keygen};

use confium_verify_pqc::mqom::{algorithms, verify};

struct TestRng(u64);

impl TryRng for TestRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.try_next_u64()? as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        Ok(self.0)
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for b in dst {
            *b = self.try_next_u64()? as u8;
        }
        Ok(())
    }
}

impl TryCryptoRng for TestRng {}

#[test]
fn mqom_round_trip() {
    let params = Params::L1_GF16_FAST_CT;
    let mut rng = TestRng(0x1234_5678_9ABC_DEF1);
    let pair = keygen(&params, &mut rng);
    let msg = b"confium MQOM verify-only test";
    let signature = pair.secret.sign(msg, &mut rng).expect("sign");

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
        verify("MQOM-unknown", &pk, msg, &sig),
        Err(confium_verify_pqc::Error::UnknownAlgorithm(_))
    ));
}
