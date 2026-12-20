//! Replay the shared conformance corpus through the provider dispatch
//! layer, using OpenSSL algorithm names ("ML-DSA-65", "ECDSA"+group).
//! This is the fourth binding runner (issue #452).

use confium_conformance::corpus_dir;
use confium_conformance::load_dir;
use confium_openssl_provider::ProviderError;
use confium_openssl_provider::verify;

/// Map a canonical Confium scheme name to (openssl name, curve group).
fn openssl_name_for(scheme: &str) -> (&'static str, Option<&'static str>) {
    match scheme {
        "CMP20-ECDSA-P256" => ("ECDSA", Some("P-256")),
        "CMP20-ECDSA-P384" => ("ECDSA", Some("P-384")),
        "CMP20-ECDSA-P521" => ("ECDSA", Some("P-521")),
        "CMP20-ECDSA-BP512" => ("ECDSA", Some("brainpoolP512r1")),
        "CMP20-ECDSA-SECP256K1" => ("ECDSA", Some("secp256k1")),
        "Threshold-ML-DSA-44" => ("ML-DSA-44", None),
        "Threshold-ML-DSA-65" => ("ML-DSA-65", None),
        "Threshold-ML-DSA-87" => ("ML-DSA-87", None),
        other => panic!("no OpenSSL mapping for scheme {other:?}"),
    }
}

#[test]
fn every_fixture_replays_through_the_provider_layer() {
    let corpora = load_dir(corpus_dir()).expect("load corpus");
    assert!(corpora.len() >= 8, "corpus covers the eight schemes");
    let mut checked = 0usize;
    for corpus in &corpora {
        let (openssl_name, group) = openssl_name_for(&corpus.scheme);
        let public_key = hex::decode(&corpus.public_key_hex).expect("pk hex");
        for case in &corpus.cases {
            let message = hex::decode(&case.message_hex).expect("msg hex");
            let signature = hex::decode(&case.signature_hex).expect("sig hex");
            let got = match verify(openssl_name, &public_key, &message, &signature, group) {
                Ok(v) => v,
                // Undecodable signature = rejection, per the corpus
                // verdict semantics.
                Err(ProviderError::BadInput(_)) => false,
                Err(e) => panic!("{} / {}: unexpected error {e}", corpus.scheme, case.name),
            };
            assert_eq!(
                got, case.verdict,
                "{} / {}: provider returned {got}, corpus expects {}",
                corpus.scheme, case.name, case.verdict
            );
            checked += 1;
        }
    }
    assert!(checked >= 32, "expected at least 32 cases, ran {checked}");
}

#[test]
fn provider_sign_round_trips_through_verification() {
    // CMP20 P-256: dealer-share a fixed scalar, sign with the provider
    // layer, verify with it.
    let out = confium_tc_cmp20::inprocess::dealer_share(&[0x33u8; 32], 2, 3).expect("dealer");
    let key = confium_openssl_provider::ThresholdKey {
        scheme: "CMP20-ECDSA-P256".into(),
        threshold: 2,
        shares: out.shares[..2].to_vec(),
    };
    let message = b"provider dispatch sign round trip";
    let sig = confium_openssl_provider::sign("ECDSA", &key, message, Some("P-256"))
        .expect("provider sign");
    assert!(
        verify("ECDSA", &out.public_key, message, &sig, Some("P-256")).expect("verify"),
        "ECDSA provider signature must verify"
    );

    // ML-DSA-65: dealer-share a fixed-seed expanded key, sign, verify.
    let ssk = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&[0x44u8; 32].into());
    #[allow(deprecated)]
    let expanded = ssk.expanded_key().to_expanded().to_vec();
    let out = confium_tc_ml_dsa::inprocess::dealer_keygen::<ml_dsa::MlDsa65>(&expanded, 2, 3)
        .expect("dealer keygen");
    let key = confium_openssl_provider::ThresholdKey {
        scheme: "Threshold-ML-DSA-65".into(),
        threshold: 2,
        shares: out.shares[..2].to_vec(),
    };
    let sig =
        confium_openssl_provider::sign("ML-DSA-65", &key, message, None).expect("provider sign");
    assert!(
        verify("ML-DSA-65", &out.public_key, message, &sig, None).expect("verify"),
        "ML-DSA-65 provider signature must verify"
    );
}
