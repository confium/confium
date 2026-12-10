//! The ML-DSA signature layer: registry codepoints and FIPS 204 §7.2
//! sizing, sign→verify round trips per parameter set through the
//! rustls adapters, cross-set signature rejection, seeded key
//! determinism (seed form vs expanded form, byte-identical
//! signatures), the wire encodings, the `signature`-crate trait
//! impls, and the negative-length handling FIPS 204 obliges.

use confium_tls_signer::sig::{
    ErasedSigningKey, ErasedVerifier, MlDsa44, MlDsa65, MlDsa87, MlDsaScheme, MlDsaSigningKey,
    MlDsaVerifier, SchemeSet, SigError,
};
use ml_dsa::Signer as _;
use rustls::sign::SigningKey as _;

/// A fixed 32-byte ξ seed: deterministic key material for the
/// seeded-construction assertions.
const SEED_A: [u8; 32] = [
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
];

/// A second, distinct seed: negative control for the determinism
/// assertions.
const SEED_B: [u8; 32] = [
    0xfe, 0xfd, 0xfc, 0xfb, 0xfa, 0xf9, 0xf8, 0xf7, 0xf6, 0xf5, 0xf4, 0xf3, 0xf2, 0xf1, 0xf0, 0xef,
    0xee, 0xed, 0xec, 0xeb, 0xea, 0xe9, 0xe8, 0xe7, 0xe6, 0xe5, 0xe4, 0xe3, 0xe2, 0xe1, 0xe0, 0xdf,
];

/// The (scheme, IANA codepoint, signature length, verifying-key
/// length) rows of the registry/FIPS 204 table.
const METADATA: [(MlDsaScheme, u16, usize, usize); 3] = [
    (MlDsaScheme::MlDsa44, 0x0904, 2420, 1312),
    (MlDsaScheme::MlDsa65, 0x0905, 3309, 1952),
    (MlDsaScheme::MlDsa87, 0x0906, 4627, 2592),
];

/// The registry codepoints and FIPS 204 §7.2 sizes match, in both
/// mapping directions, and rustls's native variants agree.
#[test]
fn scheme_metadata_matches_the_registry_and_fips204() {
    for (scheme, iana, sig_len, vk_len) in METADATA {
        assert_eq!(scheme.iana_value(), iana);
        assert_eq!(MlDsaScheme::from_iana_value(iana), Some(scheme));
        assert_eq!(u16::from(scheme.rustls_scheme()), iana);
        assert_eq!(
            MlDsaScheme::from_rustls_scheme(scheme.rustls_scheme()),
            Some(scheme)
        );
        assert_eq!(scheme.signature_len(), sig_len);
        assert_eq!(scheme.verifying_key_len(), vk_len);
    }
    // The neighbouring ranges stay unclaimed.
    assert_eq!(MlDsaScheme::from_iana_value(0x0903), None);
    assert_eq!(MlDsaScheme::from_iana_value(0x0907), None);
    assert_eq!(MlDsaScheme::from_iana_value(0x0911), None);
    assert_eq!(
        MlDsaScheme::from_rustls_scheme(rustls::SignatureScheme::ED25519),
        None
    );
    assert_eq!(MlDsaScheme::ALL.len(), 3);
    assert_eq!(MlDsaScheme::SEED_LEN, 32);
}

/// Sign→verify round trip for one parameter set, through the rustls
/// `SigningKey`/`Signer` adapters, with the wrong-message,
/// wrong-length, and tampered-signature negatives.
fn round_trip<P: SchemeSet + 'static>() {
    let key = MlDsaSigningKey::<P>::generate();
    assert_eq!(key.scheme(), P::SCHEME);

    let vk = key.verifying_key();
    assert_eq!(vk.scheme(), P::SCHEME);
    assert_eq!(
        vk.encoded_verifying_key().len(),
        P::SCHEME.verifying_key_len()
    );

    let offered = [P::SCHEME.rustls_scheme()];
    let signer = key.choose_scheme(&offered).expect("own scheme offered");
    assert_eq!(signer.scheme(), P::SCHEME.rustls_scheme());

    let message = b"TLS 1.3 CertificateVerify transcript";
    let signature = signer.sign(message).unwrap();
    assert_eq!(signature.len(), P::SCHEME.signature_len());
    vk.verify(message, &signature).expect("round trip verifies");

    // A different message must not verify.
    assert!(matches!(
        vk.verify(b"a different transcript", &signature),
        Err(SigError::VerificationFailed { .. })
    ));
    // A truncated signature is a length rejection, not a decode.
    assert!(matches!(
        vk.verify(message, &signature[..signature.len() - 1]),
        Err(SigError::InvalidSignatureLength { .. })
    ));
    // A tampered (right-length) signature must not verify.
    let mut tampered = signature.clone();
    tampered[0] ^= 0xff;
    assert!(vk.verify(message, &tampered).is_err());
    // The original still verifies after the tamper attempt.
    vk.verify(message, &signature).unwrap();
}

#[test]
fn ml_dsa_44_round_trip() {
    round_trip::<MlDsa44>();
}

#[test]
fn ml_dsa_65_round_trip() {
    round_trip::<MlDsa65>();
}

#[test]
fn ml_dsa_87_round_trip() {
    round_trip::<MlDsa87>();
}

/// A signature of one set never verifies against a verifier of
/// another: the FIPS 204 §7.2 signature lengths are pairwise
/// distinct, so a foreign signature is rejected at the length gate —
/// and a right-length tampered one at decode or verification.
#[test]
fn cross_set_signatures_are_rejected() {
    let key44 = MlDsaSigningKey::<MlDsa44>::generate();
    let key65 = MlDsaSigningKey::<MlDsa65>::generate();
    let vk44 = key44.verifying_key();
    let vk65 = key65.verifying_key();

    let message = b"cross-set";
    let sig44 = key44
        .choose_scheme(&[MlDsaScheme::MlDsa44.rustls_scheme()])
        .unwrap()
        .sign(message)
        .unwrap();
    let sig65 = key65
        .choose_scheme(&[MlDsaScheme::MlDsa65.rustls_scheme()])
        .unwrap()
        .sign(message)
        .unwrap();

    assert_ne!(sig44.len(), sig65.len());
    assert!(matches!(
        vk44.verify(message, &sig65),
        Err(SigError::InvalidSignatureLength { .. })
    ));
    assert!(matches!(
        vk65.verify(message, &sig44),
        Err(SigError::InvalidSignatureLength { .. })
    ));

    // Same-set right-length corruption is still rejected.
    let mut tampered = sig44.clone();
    tampered[7] ^= 0x5a;
    assert!(vk44.verify(message, &tampered).is_err());
    vk44.verify(message, &sig44).unwrap();
}

/// Seeded determinism for one parameter set: the same seed
/// reconstructs the same verifying key and produces byte-identical
/// (deterministic FIPS 204 §5.4) signatures; a different seed
/// produces a different key; and the expanded key form derives the
/// same verifying key and the same signatures.
fn seeded_determinism<P: SchemeSet + 'static>() {
    let a1 = MlDsaSigningKey::<P>::from_seed(&SEED_A).unwrap();
    let a2 = MlDsaSigningKey::<P>::from_seed(&SEED_A).unwrap();
    let b = MlDsaSigningKey::<P>::from_seed(&SEED_B).unwrap();

    let vk_of = |k: &MlDsaSigningKey<P>| k.verifying_key().encoded_verifying_key();
    assert_eq!(vk_of(&a1), vk_of(&a2), "same seed, same verifying key");
    assert_ne!(vk_of(&a1), vk_of(&b), "different seed, different key");

    let message = b"deterministic transcript";
    let offered = [P::SCHEME.rustls_scheme()];
    let sig1 = a1.choose_scheme(&offered).unwrap().sign(message).unwrap();
    let sig2 = a2.choose_scheme(&offered).unwrap().sign(message).unwrap();
    assert_eq!(sig1, sig2, "deterministic ML-DSA: byte-identical");

    // The expanded form is the same key with the seed dropped.
    let expanded = MlDsaSigningKey::<P>::expanded_from_seed(&SEED_A).unwrap();
    assert_eq!(vk_of(&expanded), vk_of(&a1));
    let sig_exp = expanded
        .choose_scheme(&offered)
        .unwrap()
        .sign(message)
        .unwrap();
    assert_eq!(sig_exp, sig1, "expanded form signs identically");
    a1.verifying_key().verify(message, &sig_exp).unwrap();
}

#[test]
fn ml_dsa_44_seeded_determinism() {
    seeded_determinism::<MlDsa44>();
}

#[test]
fn ml_dsa_65_seeded_determinism() {
    seeded_determinism::<MlDsa65>();
}

#[test]
fn ml_dsa_87_seeded_determinism() {
    seeded_determinism::<MlDsa87>();
}

/// Wrong-size seeds and verifying keys are rejected with the FIPS 204
/// lengths in the error, at both the generic and the erased layer.
#[test]
fn invalid_seed_and_key_lengths_are_rejected() {
    assert!(matches!(
        MlDsaSigningKey::<MlDsa65>::from_seed(&[0u8; 31]),
        Err(SigError::InvalidSeedLength {
            expected: 32,
            found: 31
        })
    ));
    assert!(matches!(
        MlDsaSigningKey::<MlDsa65>::expanded_from_seed(&[0u8; 33]),
        Err(SigError::InvalidSeedLength {
            expected: 32,
            found: 33
        })
    ));
    assert!(matches!(
        MlDsaVerifier::<MlDsa65>::from_encoded(&[0u8; 1951]),
        Err(SigError::InvalidVerifyingKeyLength {
            scheme: MlDsaScheme::MlDsa65,
            expected: 1952,
            found: 1951
        })
    ));
    assert!(matches!(
        MlDsaVerifier::<MlDsa65>::from_encoded(&[0u8; 1953]),
        Err(SigError::InvalidVerifyingKeyLength {
            scheme: MlDsaScheme::MlDsa65,
            expected: 1952,
            found: 1953
        })
    ));
    assert!(matches!(
        ErasedSigningKey::from_seed(MlDsaScheme::MlDsa44, &[0u8; 8]),
        Err(SigError::InvalidSeedLength { found: 8, .. })
    ));
    assert!(matches!(
        ErasedVerifier::from_encoded(MlDsaScheme::MlDsa87, &[0u8; 2593]),
        Err(SigError::InvalidVerifyingKeyLength {
            scheme: MlDsaScheme::MlDsa87,
            expected: 2592,
            found: 2593
        })
    ));
}

/// The erased layer dispatches per scheme: negotiation accepts only
/// the key's own scheme, signatures verify against both the derived
/// and the wire-decoded verifier, and the SPKI carries the RFC 9881
/// algorithm identifier over the FIPS 204 key bytes.
#[test]
fn erased_layer_dispatches_per_scheme() {
    for scheme in MlDsaScheme::ALL {
        let key = ErasedSigningKey::from_seed(*scheme, &SEED_A).unwrap();
        assert_eq!(key.scheme(), *scheme);

        // Negotiation: the key's own scheme is chosen, others are not.
        let signer = key
            .choose_scheme(&[scheme.rustls_scheme()])
            .expect("own scheme offered");
        assert!(key.choose_scheme(&[]).is_none());
        assert!(
            key.choose_scheme(&[rustls::SignatureScheme::ED25519])
                .is_none()
        );
        assert!(
            key.choose_scheme(&[MlDsaScheme::MlDsa65.rustls_scheme()])
                .is_none()
                || key.scheme() == MlDsaScheme::MlDsa65
        );

        let message = b"erased dispatch";
        let signature = signer.sign(message).unwrap();
        assert_eq!(signature.len(), scheme.signature_len());

        let verifier = key.verifying_key();
        assert_eq!(verifier.scheme(), *scheme);
        verifier.verify(message, &signature).unwrap();

        // The wire key reconstructs an equivalent verifier.
        let wire = verifier.encoded_verifying_key();
        let decoded = ErasedVerifier::from_encoded(*scheme, &wire).unwrap();
        decoded.verify(message, &signature).unwrap();

        // The SPKI embeds the RFC 9881 algorithm identifier and the
        // FIPS 204 key encoding (public_key_to_spki wraps both).
        let spki = key.public_key().expect("SPKI available");
        let spki = spki.as_ref();
        let alg = scheme.algorithm_identifier();
        assert!(spki.windows(alg.as_ref().len()).any(|w| w == alg.as_ref()));
        assert!(spki.windows(wire.len()).any(|w| w == wire.as_slice()));
    }
}

/// The `signature`-crate trait impls on the wrappers round trip at
/// the typed level: `Signer::sign` produces an ML-DSA signature the
/// `Verifier` accepts, and a wrong message fails.
#[test]
fn signature_trait_impls_round_trip() {
    let key = MlDsaSigningKey::<MlDsa65>::from_seed(&SEED_A).unwrap();
    let message = b"trait-level round trip";
    let sig = key.sign(message);

    let vk = key.verifying_key();
    <MlDsaVerifier<MlDsa65> as ml_dsa::Verifier<ml_dsa::Signature<MlDsa65>>>::verify(
        &vk, message, &sig,
    )
    .expect("signature::Verifier accepts");
    assert!(
        <MlDsaVerifier<MlDsa65> as ml_dsa::Verifier<ml_dsa::Signature<MlDsa65>>>::verify(
            &vk,
            b"a different message",
            &sig,
        )
        .is_err()
    );
}
