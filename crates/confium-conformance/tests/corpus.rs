//! Replay every conformance fixture with the standard verifiers.
//!
//! This is the Rust binding's runner. The Ruby, Python, WASM, and Node
//! runners implement the same contract over the same files.

use confium_conformance::corpus_dir;
use confium_conformance::load_dir;

/// Dispatch a scheme name to its standards verifier.
fn verify(scheme: &str, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    match scheme {
        "CMP20-ECDSA-P256" => {
            let Ok(vk) = p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key) else {
                return false;
            };
            let Ok(sig) = p256::ecdsa::Signature::from_slice(signature) else {
                return false;
            };
            use p256::ecdsa::signature::Verifier as _;
            vk.verify(message, &sig).is_ok()
        }
        "CMP20-ECDSA-P384" => {
            let Ok(vk) = p384::ecdsa::VerifyingKey::from_sec1_bytes(public_key) else {
                return false;
            };
            let Ok(sig) = p384::ecdsa::Signature::from_slice(signature) else {
                return false;
            };
            use p384::ecdsa::signature::Verifier as _;
            vk.verify(message, &sig).is_ok()
        }
        "CMP20-ECDSA-P521" => {
            let Ok(vk) = p521::ecdsa::VerifyingKey::from_sec1_bytes(public_key) else {
                return false;
            };
            let Ok(sig) = p521::ecdsa::Signature::from_slice(signature) else {
                return false;
            };
            use p521::ecdsa::signature::Verifier as _;
            vk.verify(message, &sig).is_ok()
        }
        "CMP20-ECDSA-BP512" => {
            let Ok(vk) = confium_bp512::ecdsa::VerifyingKey::from_sec1_bytes(public_key) else {
                return false;
            };
            let Ok(sig) = confium_bp512::ecdsa::Signature::from_slice(signature) else {
                return false;
            };
            use confium_bp512::ecdsa::signature::Verifier as _;
            vk.verify(message, &sig).is_ok()
        }
        "CMP20-ECDSA-SECP256K1" => {
            let Ok(vk) = k256::ecdsa::VerifyingKey::from_sec1_bytes(public_key) else {
                return false;
            };
            let Ok(sig) = k256::ecdsa::Signature::from_slice(signature) else {
                return false;
            };
            use k256::ecdsa::signature::Verifier as _;
            vk.verify(message, &sig).is_ok()
        }
        "Threshold-ML-DSA-44" => ml_dsa_verify::<ml_dsa::MlDsa44>(public_key, message, signature),
        "Threshold-ML-DSA-65" => ml_dsa_verify::<ml_dsa::MlDsa65>(public_key, message, signature),
        "Threshold-ML-DSA-87" => ml_dsa_verify::<ml_dsa::MlDsa87>(public_key, message, signature),
        other => panic!("conformance runner has no verifier for scheme {other:?}"),
    }
}

fn ml_dsa_verify<P>(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool
where
    P: ml_dsa::MlDsaParams,
{
    let Ok(pk): Result<ml_dsa::EncodedVerifyingKey<P>, _> = public_key.try_into() else {
        return false;
    };
    let vk = ml_dsa::VerifyingKey::<P>::decode(&pk);
    let Ok(sig): Result<ml_dsa::EncodedSignature<P>, _> = signature.try_into() else {
        return false;
    };
    let Some(sig) = ml_dsa::Signature::<P>::decode(&sig) else {
        return false;
    };
    vk.verify_with_context(message, &[], &sig)
}

#[test]
fn every_fixture_replays_with_the_standard_verifier() {
    let corpora = load_dir(corpus_dir()).expect("load corpus");
    assert!(
        corpora.len() >= 8,
        "corpus must cover the eight production signature schemes, found {}",
        corpora.len()
    );
    let mut checked = 0usize;
    for corpus in &corpora {
        let public_key = hex::decode(&corpus.public_key_hex).expect("pk hex");
        for case in &corpus.cases {
            let message = hex::decode(&case.message_hex).expect("message hex");
            let signature = hex::decode(&case.signature_hex).expect("signature hex");
            let got = verify(&corpus.scheme, &public_key, &message, &signature);
            assert_eq!(
                got, case.verdict,
                "{} / {}: verifier returned {got}, corpus expects {}",
                corpus.scheme, case.name, case.verdict
            );
            checked += 1;
        }
    }
    assert!(checked >= 32, "expected at least 32 cases, ran {checked}");
}
