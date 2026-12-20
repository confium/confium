//! Generate the conformance corpus from fixed seeds (issue #452).
//!
//! Run with `cargo run -p confium-conformance --bin
//! generate-conformance-fixtures`. Signatures come from the threshold
//! ceremonies and are frozen as golden values; verification is
//! deterministic, so the corpus never rots.

use confium_conformance::SchemeCorpus;
use confium_conformance::VerificationCase;
use hex::encode as hexify;

fn tamper(byte: &mut u8) {
    *byte ^= 0x01;
}

fn cases_for(
    message: &[u8],
    signature: &[u8],
    verify: impl Fn(&[u8], &[u8]) -> bool,
) -> Vec<VerificationCase> {
    assert!(
        verify(message, signature),
        "generated signature must verify"
    );

    let mut tampered_message = message.to_vec();
    tampered_message[0] ^= 0x01;
    let mut tampered_signature = signature.to_vec();
    tamper(&mut tampered_signature[signature.len() - 1]);
    let truncated = &signature[..signature.len() - 1];

    let cases: Vec<(&str, &[u8], &[u8])> = vec![
        ("valid", message, signature),
        ("tampered-message", &tampered_message, signature),
        ("tampered-signature", message, &tampered_signature),
        ("truncated-signature", message, truncated),
    ];
    cases
        .into_iter()
        .map(|(name, m, s)| VerificationCase {
            name: name.to_string(),
            message_hex: hexify(m),
            signature_hex: hexify(s),
            verdict: name == "valid",
        })
        .collect()
}

fn cmp20_ecdsa(scheme: &str, secret: &[u8], generator: &str) -> SchemeCorpus {
    let message = b"confium conformance: threshold ecdsa";
    let out = match scheme {
        "CMP20-ECDSA-P256" => confium_tc_cmp20::inprocess::dealer_share(secret, 2, 3),
        "CMP20-ECDSA-P384" => confium_tc_cmp20::inprocess::dealer_share_p384(secret, 2, 3),
        "CMP20-ECDSA-P521" => confium_tc_cmp20::inprocess::dealer_share_p521(secret, 2, 3),
        "CMP20-ECDSA-BP512" => confium_tc_cmp20::inprocess::dealer_share_bp512(secret, 2, 3),
        "CMP20-ECDSA-SECP256K1" => {
            confium_tc_cmp20::inprocess::dealer_share_secp256k1(secret, 2, 3)
        }
        other => panic!("unknown cmp20 scheme {other}"),
    }
    .expect("dealer share");
    let signature = match scheme {
        "CMP20-ECDSA-P256" => confium_tc_cmp20::inprocess::sign(&out.shares[..2], 2, message),
        "CMP20-ECDSA-P384" => confium_tc_cmp20::inprocess::sign_p384(&out.shares[..2], 2, message),
        "CMP20-ECDSA-P521" => confium_tc_cmp20::inprocess::sign_p521(&out.shares[..2], 2, message),
        "CMP20-ECDSA-BP512" => {
            confium_tc_cmp20::inprocess::sign_bp512(&out.shares[..2], 2, message)
        }
        "CMP20-ECDSA-SECP256K1" => {
            confium_tc_cmp20::inprocess::sign_secp256k1(&out.shares[..2], 2, message)
        }
        other => panic!("unknown cmp20 scheme {other}"),
    }
    .expect("threshold sign");

    let verify = |m: &[u8], s: &[u8]| match scheme {
        "CMP20-ECDSA-P256" => {
            let Ok(vk) = p256::ecdsa::VerifyingKey::from_sec1_bytes(&out.public_key) else {
                return false;
            };
            let Ok(sig) = p256::ecdsa::Signature::from_slice(s) else {
                return false;
            };
            use p256::ecdsa::signature::Verifier as _;
            vk.verify(m, &sig).is_ok()
        }
        "CMP20-ECDSA-P384" => {
            let Ok(vk) = p384::ecdsa::VerifyingKey::from_sec1_bytes(&out.public_key) else {
                return false;
            };
            let Ok(sig) = p384::ecdsa::Signature::from_slice(s) else {
                return false;
            };
            use p384::ecdsa::signature::Verifier as _;
            vk.verify(m, &sig).is_ok()
        }
        "CMP20-ECDSA-P521" => {
            let Ok(vk) = p521::ecdsa::VerifyingKey::from_sec1_bytes(&out.public_key) else {
                return false;
            };
            let Ok(sig) = p521::ecdsa::Signature::from_slice(s) else {
                return false;
            };
            use p521::ecdsa::signature::Verifier as _;
            vk.verify(m, &sig).is_ok()
        }
        "CMP20-ECDSA-BP512" => {
            let Ok(vk) = confium_bp512::ecdsa::VerifyingKey::from_sec1_bytes(&out.public_key)
            else {
                return false;
            };
            let Ok(sig) = confium_bp512::ecdsa::Signature::from_slice(s) else {
                return false;
            };
            use confium_bp512::ecdsa::signature::Verifier as _;
            vk.verify(m, &sig).is_ok()
        }
        "CMP20-ECDSA-SECP256K1" => {
            let Ok(vk) = k256::ecdsa::VerifyingKey::from_sec1_bytes(&out.public_key) else {
                return false;
            };
            let Ok(sig) = k256::ecdsa::Signature::from_slice(s) else {
                return false;
            };
            use k256::ecdsa::signature::Verifier as _;
            vk.verify(m, &sig).is_ok()
        }
        _ => unreachable!(),
    };

    SchemeCorpus {
        schema: confium_conformance::CORPUS_SCHEMA,
        generator: generator.to_string(),
        scheme: scheme.to_string(),
        public_key_hex: hexify(&out.public_key),
        cases: cases_for(message, &signature, verify),
    }
}

fn ml_dsa<P>(scheme: &str, seed: u8, generator: &str) -> SchemeCorpus
where
    P: confium_tc_ml_dsa::scheme::SchemeSet,
{
    let message = b"confium conformance: threshold ml-dsa";
    let ssk = ml_dsa::SigningKey::<P>::from_seed(&[seed; 32].into());
    #[allow(deprecated)]
    let expanded = ssk.expanded_key().to_expanded().to_vec();
    let out =
        confium_tc_ml_dsa::inprocess::dealer_keygen::<P>(&expanded, 2, 3).expect("dealer keygen");
    let signature = confium_tc_ml_dsa::inprocess::threshold_sign::<P>(&out.shares[..2], 2, message)
        .expect("threshold sign");

    let pk: ml_dsa::EncodedVerifyingKey<P> = out.public_key.as_slice().try_into().expect("pk size");
    let vk = ml_dsa::VerifyingKey::<P>::decode(&pk);
    let verify = |m: &[u8], s: &[u8]| {
        let Ok(sig): Result<ml_dsa::EncodedSignature<P>, _> = s.try_into() else {
            return false;
        };
        let Some(sig) = ml_dsa::Signature::<P>::decode(&sig) else {
            return false;
        };
        vk.verify_with_context(m, &[], &sig)
    };

    SchemeCorpus {
        schema: confium_conformance::CORPUS_SCHEMA,
        generator: generator.to_string(),
        scheme: scheme.to_string(),
        public_key_hex: hexify(&out.public_key),
        cases: cases_for(message, &signature, verify),
    }
}

fn main() {
    let generator = format!(
        "generate-conformance-fixtures {}",
        env!("CARGO_PKG_VERSION")
    );
    let dir = confium_conformance::corpus_dir();
    std::fs::create_dir_all(&dir).expect("fixtures dir");

    // P-521 scalars are 521 bits: the 66-byte big-endian secret must
    // have a top byte below the order's leading byte.
    let mut p521_secret = [0x11u8; 66];
    p521_secret[0] = 0x01;

    let corpora = vec![
        cmp20_ecdsa("CMP20-ECDSA-P256", &[0x11u8; 32], &generator),
        cmp20_ecdsa("CMP20-ECDSA-P384", &[0x11u8; 48], &generator),
        cmp20_ecdsa("CMP20-ECDSA-P521", &p521_secret, &generator),
        // brainpoolP512r1: 64-byte scalar; 0x11-leading is below the
        // order's 0xAA-leading top byte.
        cmp20_ecdsa("CMP20-ECDSA-BP512", &[0x11u8; 64], &generator),
        cmp20_ecdsa("CMP20-ECDSA-SECP256K1", &[0x11u8; 32], &generator),
        ml_dsa::<ml_dsa::MlDsa44>("Threshold-ML-DSA-44", 0x21, &generator),
        ml_dsa::<ml_dsa::MlDsa65>("Threshold-ML-DSA-65", 0x22, &generator),
        ml_dsa::<ml_dsa::MlDsa87>("Threshold-ML-DSA-87", 0x23, &generator),
    ];

    for corpus in corpora {
        let file = format!(
            "{}.json",
            corpus.scheme.to_lowercase().replace(['-', '/'], "_")
        );
        let path = dir.join(&file);
        let json = serde_json::to_string_pretty(&corpus).expect("serialize");
        std::fs::write(&path, json).expect("write fixture");
        eprintln!("wrote {}", path.display());
    }
}
