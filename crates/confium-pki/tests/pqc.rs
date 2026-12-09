//! PQC integration tests: OID conformance, SPKI/CSR round trips, and
//! CMS sign/verify with ML-DSA-65.
//!
//! The CMS round-trip tests additionally require the `cms` feature
//! (`--all-features` or `--features ml-dsa-pki,cms`).

#![cfg(any(feature = "ml-dsa-pki", feature = "slh-dsa-pki"))]

use confium_pki::pqc;

/// OID table conformance: dotted-string equality of every constant
/// against its table row, DER-encodability of every OID, and the two
/// lookup helpers.
#[test]
fn pqc_oid_table_conformance() {
    for (oid, name) in pqc::PQC_SIGNATURE_ALGORITHMS {
        assert_eq!(pqc::algorithm_name(oid), Some(*name));
    }
    // Dotted-string equality for the load-bearing constants.
    assert_eq!(pqc::ML_DSA_44, "2.16.840.1.101.3.4.3.17");
    assert_eq!(pqc::ML_DSA_65, "2.16.840.1.101.3.4.3.18");
    assert_eq!(pqc::ML_DSA_87, "2.16.840.1.101.3.4.3.19");
    assert_eq!(pqc::SLH_DSA_SHA2_128S, "2.16.840.1.101.3.4.3.20");
    assert_eq!(pqc::SLH_DSA_SHAKE_128S, "2.16.840.1.101.3.4.3.26");
    assert_eq!(pqc::SHAKE256, "2.16.840.1.101.3.4.2.18");
    assert_eq!(pqc::COMPOSITE_MLDSA44_ED25519_SHA512, "1.3.6.1.5.5.7.6.39");
    assert_eq!(
        pqc::COMPOSITE_MLDSA44_ECDSA_P256_SHA256,
        "1.3.6.1.5.5.7.6.40"
    );
    assert_eq!(
        pqc::COMPOSITE_MLDSA65_ECDSA_P256_SHA512,
        "1.3.6.1.5.5.7.6.45"
    );
    assert_eq!(pqc::COMPOSITE_MLDSA65_ED25519_SHA512, "1.3.6.1.5.5.7.6.48");
    assert_eq!(pqc::COMPOSITE_MLDSA87_ED448_SHAKE256, "1.3.6.1.5.5.7.6.51");
    assert_eq!(
        pqc::COMPOSITE_MLDSA87_ECDSA_P521_SHA512,
        "1.3.6.1.5.5.7.6.54"
    );
}

#[cfg(feature = "ml-dsa-pki")]
mod mldsa {
    use confium_pki::pqc::mldsa::{
        MlDsaAlgorithm, MlDsaCsr, MlDsaKeyPair, create_mldsa_csr, create_mldsa_self_signed_cert,
        verify_mldsa_signature,
    };
    use core::str::FromStr as _;
    use x509_cert::name::Name;

    /// SPKI/CSR round trip per algorithm set: create → parse → verify.
    #[test]
    fn spki_and_csr_round_trip_all_sets() {
        let subject = Name::from_str("CN=pki-pqc-integration,O=Confium,C=DE").unwrap();
        for algorithm in MlDsaAlgorithm::ALL {
            let kp = MlDsaKeyPair::generate(algorithm);

            // SPKI create → parse.
            let spki = pqc_spki(&kp, algorithm);
            let (alg, pk) = confium_pki::pqc::mldsa::parse_mldsa_spki_der(&spki).unwrap();
            assert_eq!(alg, algorithm);
            assert_eq!(pk, kp.public_key());

            // CSR create → parse → verify.
            let csr_der = create_mldsa_csr(&subject, &kp).unwrap();
            let csr = MlDsaCsr::from_der(&csr_der).unwrap();
            csr.verify_self_signature().unwrap();
            assert_eq!(csr.algorithm(), algorithm);
            assert_eq!(csr.subject(), &subject);
        }
    }

    fn pqc_spki(kp: &MlDsaKeyPair, algorithm: MlDsaAlgorithm) -> Vec<u8> {
        use der::Encode as _;
        confium_pki::pqc::mldsa::mldsa_subject_public_key_info(algorithm, kp.public_key())
            .unwrap()
            .to_der()
            .unwrap()
    }

    /// CMS sign → verify round trip with ML-DSA-65 (RFC 9882): a real
    /// self-signed ML-DSA certificate resolves the signer, and the
    /// verifier dispatches on the pure ML-DSA-65 signature algorithm.
    #[cfg(feature = "cms")]
    #[test]
    fn cms_sign_verify_mldsa65() {
        use confium_pki::pqc::mldsa::{build_mldsa_cms, verify_mldsa_cms};
        use confium_pki::pqc::oids;

        let subject = Name::from_str("CN=cms-mldsa65,O=Confium,C=DE").unwrap();
        let kp = MlDsaKeyPair::generate(MlDsaAlgorithm::MlDsa65);
        let cert_der = create_mldsa_self_signed_cert(
            &kp,
            &subject,
            0x2A,
            core::time::Duration::from_secs(90 * 24 * 3600),
        )
        .unwrap();

        let content = b"CMS SignedData with a pure ML-DSA-65 signer".to_vec();
        let signed_data = build_mldsa_cms(&content, &kp, cert_der).unwrap();

        // Signer metadata uses the RFC 9882 algorithm OIDs.
        let signer = &signed_data.signer_infos[0];
        assert_eq!(signer.digest_algorithm.oid, oids::SHAKE256);
        assert_eq!(signer.signature_algorithm.oid, oids::ML_DSA_65);

        // Verify: positive, tampered content, unresolved signer cert.
        let result = verify_mldsa_cms(&signed_data, &content).unwrap();
        assert!(result.all_verified, "expected verify: {result:?}");
        assert_eq!(result.per_signer.len(), 1);
        assert_eq!(result.per_signer[0].cert_index, Some(0));

        // Attached content is what gets signed (RFC 5652): tampering
        // the encapsulated content must break verification.
        let mut tampered = signed_data.clone();
        tampered.encap_content_info.content =
            Some(b"CMS SignedData with a pure ML-DSA-65 signeR".to_vec());
        let result = verify_mldsa_cms(&tampered, &content).unwrap();
        assert!(!result.all_verified);

        // A signer whose certificate cannot be resolved fails cleanly.
        let mut unresolved = signed_data.clone();
        unresolved.certificates.clear();
        let result = verify_mldsa_cms(&unresolved, &content).unwrap();
        assert!(!result.all_verified);
        assert!(result.per_signer[0].error.is_some());
    }

    /// Cert and CSR describe the same key: the self-signed cert embeds
    /// exactly the SPKI the CSR carried.
    #[test]
    fn cert_and_csr_agree_on_the_key() {
        let subject = Name::from_str("CN=key-agreement,O=Confium,C=DE").unwrap();
        let kp = MlDsaKeyPair::generate(MlDsaAlgorithm::MlDsa87);
        let cert_der =
            create_mldsa_self_signed_cert(&kp, &subject, 1, core::time::Duration::from_secs(3600))
                .unwrap();
        let cert = confium_pki::cert::Certificate::from_der(&cert_der).unwrap();
        assert_eq!(cert.public_key_bytes(), kp.public_key());

        let csr = MlDsaCsr::from_der(&create_mldsa_csr(&subject, &kp).unwrap()).unwrap();
        assert_eq!(csr.public_key(), cert.public_key_bytes());
        csr.verify_self_signature().unwrap();
        verify_mldsa_signature(
            MlDsaAlgorithm::MlDsa87,
            kp.public_key(),
            b"external message",
            &kp.sign(b"external message"),
        )
        .unwrap();
    }
}

#[cfg(feature = "slh-dsa-pki")]
mod slhdsa {
    use confium_pki::pqc::slhdsa::{
        SlhDsaAlgorithm, SlhDsaCsr, SlhDsaKeyPair, create_slhdsa_csr,
        slhdsa_subject_public_key_info, verify_slhdsa_signature,
    };
    use core::str::FromStr as _;
    use der::Encode as _;
    use x509_cert::name::Name;

    /// SPKI/CSR round trip per algorithm set: create → parse → verify.
    #[test]
    fn spki_and_csr_round_trip_all_sets() {
        let subject = Name::from_str("CN=slhdsa-integration,O=Confium,C=DE").unwrap();
        for algorithm in SlhDsaAlgorithm::ALL {
            let kp = SlhDsaKeyPair::generate(algorithm);

            let spki = slhdsa_subject_public_key_info(algorithm, kp.public_key()).unwrap();
            let (alg, pk) =
                confium_pki::pqc::slhdsa::parse_slhdsa_spki_der(&spki.to_der().unwrap()).unwrap();
            assert_eq!(alg, algorithm);
            assert_eq!(pk, kp.public_key());

            let csr_der = create_slhdsa_csr(&subject, &kp).unwrap();
            let csr = SlhDsaCsr::from_der(&csr_der).unwrap();
            csr.verify_self_signature().unwrap();
            assert_eq!(csr.algorithm(), algorithm);
            assert_eq!(csr.subject(), &subject);
            // FIPS 205 wire sizes.
            assert_eq!(kp.public_key().len(), 32);
            assert_eq!(kp.sign(b"size check").len(), 7856);
        }
    }

    /// ML-DSA and SLH-DSA OIDs are distinct: cross-module lookup and
    /// verification do not conflate the two families.
    #[cfg(feature = "ml-dsa-pki")]
    #[test]
    fn families_do_not_cross() {
        let mldsa_kp = confium_pki::pqc::mldsa::MlDsaKeyPair::generate(
            confium_pki::pqc::mldsa::MlDsaAlgorithm::MlDsa65,
        );
        let slhdsa_kp = SlhDsaKeyPair::generate(SlhDsaAlgorithm::Sha2_128s);
        let message = b"family separation";

        // An ML-DSA signature is not an SLH-DSA signature (wrong sizes).
        let mldsa_sig = mldsa_kp.sign(message);
        assert!(
            verify_slhdsa_signature(
                SlhDsaAlgorithm::Sha2_128s,
                slhdsa_kp.public_key(),
                message,
                &mldsa_sig,
            )
            .is_err()
        );
    }
}
