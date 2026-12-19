//! FN-DSA verify-only round-trip tests.
//!
//! Generates an FN-DSA key pair with the `fn-dsa` crate, signs a message
//! and exercises the verify-only surface: valid signature accepted,
//! tampered message/signature rejected, wrong-degree key rejected,
//! unknown algorithm a typed error.

#![cfg(feature = "fn-dsa")]

use confium_verify_pqc::fndsa::{FNDSA_512, FNDSA_1024, verify};
use fn_dsa::{
    CryptoRng, DOMAIN_NONE, FN_DSA_LOGN_512, FN_DSA_LOGN_1024, HASH_ID_RAW, KeyPairGenerator,
    KeyPairGeneratorStandard, RngCore, RngError, SigningKey, SigningKeyStandard, sign_key_size,
    signature_size, vrfy_key_size,
};

struct TestRng(u64);

impl RngCore for TestRng {
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for b in dest {
            *b = self.next_u64() as u8;
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for TestRng {}

fn keypair(logn: u32, rng: &mut TestRng) -> (Vec<u8>, Vec<u8>) {
    let mut kg = KeyPairGeneratorStandard::default();
    let mut sk = vec![0u8; sign_key_size(logn)];
    let mut vk = vec![0u8; vrfy_key_size(logn)];
    kg.keygen(logn, rng, &mut sk, &mut vk);
    (sk, vk)
}

fn round_trip(algorithm: &str, logn: u32) {
    let mut rng = TestRng(0x1234_5678_9ABC_DEF1);
    let (sk, vk) = keypair(logn, &mut rng);

    let msg = b"confium FN-DSA verify-only test";
    let mut signing_key = SigningKeyStandard::decode(&sk).expect("decode sk");
    let mut sig = vec![0u8; signature_size(logn)];
    signing_key
        .sign(&mut rng, &DOMAIN_NONE, &HASH_ID_RAW, msg, &mut sig)
        .expect("sign");

    assert!(verify(algorithm, &vk, msg, &sig).is_ok());
    assert!(confium_verify_pqc::verify_fndsa(algorithm, &vk, msg, &sig));

    // Tampered message and signature are rejected.
    assert!(verify(algorithm, &vk, b"other message", &sig).is_err());
    let mut bad = sig.clone();
    bad[0] ^= 1;
    assert!(verify(algorithm, &vk, msg, &bad).is_err());

    // Wrong-degree key is rejected by the degree-specific decoder.
    let (_, other_vk) = keypair(
        if logn == FN_DSA_LOGN_512 {
            FN_DSA_LOGN_1024
        } else {
            FN_DSA_LOGN_512
        },
        &mut rng,
    );
    assert!(verify(algorithm, &other_vk, msg, &sig).is_err());

    // Unknown algorithm is a typed error; the bool wrapper returns false.
    assert!(matches!(
        verify("FN-DSA-2048", &vk, msg, &sig),
        Err(confium_verify_pqc::Error::UnknownAlgorithm(_))
    ));
    assert!(!confium_verify_pqc::verify_fndsa(
        "FN-DSA-2048",
        &vk,
        msg,
        &sig
    ));
}

#[test]
fn fn_dsa_512_round_trip() {
    round_trip(FNDSA_512, FN_DSA_LOGN_512);
}

#[test]
fn fn_dsa_1024_round_trip() {
    round_trip(FNDSA_1024, FN_DSA_LOGN_1024);
}
