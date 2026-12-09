//! End-to-end mechanism dispatch: PKCS#11 mechanisms over real
//! threshold shares (2-of-3, in-process), verified with stock
//! RustCrypto verifiers.

use confium_pkcs11_server::{
    CKM_ECDSA, CKM_ECDSA_SHA256, CKM_ECDSA_SHA384, CKM_HASH_ML_DSA, CKM_ML_DSA,
    CKM_ML_DSA_KEY_PAIR_GEN, CKM_ML_KEM, CKM_ML_KEM_KEY_PAIR_GEN, CKM_RSA_PKCS, CKM_RSA_PKCS_PSS,
    CKM_RSA_X_509, CKM_SHA256_RSA_PKCS, CKM_SHA384_RSA_PKCS, CKM_SHA512_RSA_PKCS,
    CKM_SHA512_RSA_PKCS_PSS, DecapsulateOutcome, KemMechanism, KeyScheme, MechanismError,
    MechanismKind, MlDsaNamedHash, MlDsaParameterSet, MlKemParameterSet, SignOutcome, ThresholdKey,
    sign_digest, threshold_decapsulate,
};
use confium_tc_cmp20::inprocess as cmp20;
use confium_tc_ml_dsa::inprocess as mldsa;
use confium_tc_ml_kem::inprocess as mlkem;
use confium_tc_rsa::{RSA2048_SCHEME_NAME, RsaKeyMaterial, dealer_share as rsa_dealer_share};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, MlDsa65, MlDsaParams, Signature, SigningKey,
    VerifyingKey,
};
use ml_kem::kem::{Encapsulate, Kem, KeyExport};
use ml_kem::{EncapsulationKey, MlKem768};
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::signature::Verifier;
use sha2::{Digest, Sha256, Sha384, Sha512};

const RSA2048_PEM: &str = include_str!("../../confium-tc-rsa/tests/fixtures/rsa2048.pem");
const RSA3072_PEM: &str = include_str!("../../confium-tc-rsa/tests/fixtures/rsa3072.pem");

fn rsa_material(pem: &str) -> RsaKeyMaterial {
    use rsa::traits::{PrivateKeyParts, PublicKeyParts};
    let key = rsa::PrivateKey::from_pkcs1_pem(pem).expect("fixture key");
    RsaKeyMaterial {
        n: num_bigint::BigUint::from_bytes_be(&key.n().to_be_bytes()),
        e: num_bigint::BigUint::from_bytes_be(&key.e().to_be_bytes()),
        d: num_bigint::BigUint::from_bytes_be(&key.d().to_be_bytes()),
    }
}

fn rsa_threshold_key(pem: &str, scheme: &str, threshold: u32, parties: u32) -> ThresholdKey {
    let mat = rsa_material(pem);
    let shares = rsa_dealer_share(&mat, threshold, parties).expect("dealer ceremony");
    ThresholdKey {
        scheme: scheme.to_string(),
        threshold,
        shares,
    }
}

fn mechanism(code: u32) -> MechanismKind {
    MechanismKind::from_code(code).unwrap_or_else(|| panic!("mechanism 0x{code:08X} known"))
}

/// `CKM_SHA512_RSA_PKCS` over Shoup-RSA2048 2-of-3: signature is
/// modulus-length and verifies with the `rsa` crate's PKCS#1 v1.5
/// verifier over the submitted digest bytes.
#[test]
fn ckm_sha512_rsa_pkcs_over_shoup_rsa2048_2of3() {
    let key = rsa_threshold_key(RSA2048_PEM, RSA2048_SCHEME_NAME, 2, 3);
    let digest = Sha512::digest(b"pkcs11 sha512 rsa pkcs digest").to_vec();

    let out: SignOutcome =
        sign_digest(&key, mechanism(CKM_SHA512_RSA_PKCS), &digest).expect("threshold sign");
    assert_eq!(out.mechanism, MechanismKind::Sha512RsaPkcs);
    assert_eq!(out.scheme, "Shoup-RSA2048");
    assert_eq!(out.signature.len(), 256);

    let public = rsa::PrivateKey::from_pkcs1_pem(RSA2048_PEM)
        .expect("fixture key")
        .to_public_key();
    let vk = rsa::pkcs1v15::VerifyingKey::<rsa::sha2::Sha512>::new(public);
    let sig = rsa::pkcs1v15::Signature::try_from(out.signature.as_slice()).expect("sig parse");
    vk.verify(&digest, &sig).expect("stock pkcs1v15 verify");
}

/// `CKM_SHA512_RSA_PKCS_PSS` over Shoup-RSA3072 2-of-3: PSS salt length
/// = hash output length (PKCS#11 default); verifies with the `rsa`
/// crate's PSS verifier.
#[test]
fn ckm_sha512_rsa_pkcs_pss_over_shoup_rsa3072_2of3() {
    let key = rsa_threshold_key(RSA3072_PEM, confium_tc_rsa::RSA3072_SCHEME_NAME, 2, 3);
    let digest = Sha512::digest(b"pkcs11 sha512 rsa pss digest").to_vec();

    let out =
        sign_digest(&key, mechanism(CKM_SHA512_RSA_PKCS_PSS), &digest).expect("threshold sign");
    assert_eq!(out.mechanism, MechanismKind::Sha512RsaPkcsPss);
    assert_eq!(out.signature.len(), 384);

    let public = rsa::PrivateKey::from_pkcs1_pem(RSA3072_PEM)
        .expect("fixture key")
        .to_public_key();
    let vk = rsa::pss::VerifyingKey::<rsa::sha2::Sha512>::new(public);
    let sig = rsa::pss::Signature::try_from(out.signature.as_slice()).expect("sig parse");
    vk.verify(&digest, &sig).expect("stock pss verify");
}

/// `CKM_ECDSA_SHA256` over CMP20 P-256 2-of-3 (shares registered under
/// the DKG scheme name): raw `r||s` verifies with the p256 crate's
/// ECDSA verifier.
#[test]
fn ckm_ecdsa_sha256_over_cmp20_p256_2of3() {
    let kg = cmp20::keygen(2, 3).expect("dkg");
    let key = ThresholdKey {
        scheme: confium_tc_cmp20::DKG_SCHEME_NAME.to_string(),
        threshold: 2,
        shares: kg.shares,
    };
    let digest = Sha256::digest(b"pkcs11 ecdsa sha256 digest").to_vec();

    let out = sign_digest(&key, mechanism(CKM_ECDSA_SHA256), &digest).expect("threshold sign");
    assert_eq!(out.mechanism, MechanismKind::EcdsaSha256);
    assert_eq!(out.scheme, confium_tc_cmp20::SIGN_SCHEME_NAME);
    assert_eq!(out.signature.len(), 64);

    let vk = p256::ecdsa::VerifyingKey::from_affine(
        cmp20::decode_public_key(&kg.public_key).expect("pk decode"),
    )
    .expect("vk");
    let sig = p256::ecdsa::Signature::from_slice(&out.signature).expect("sig parse");
    vk.verify(&digest, &sig).expect("stock p256 ecdsa verify");
}

/// `CKM_ECDSA_SHA384` over CMP20 P-384 2-of-3: raw `r||s` verifies with
/// the p384 crate's ECDSA verifier over the submitted digest bytes.
#[test]
fn ckm_ecdsa_sha384_over_cmp20_p384_2of3() {
    let kg = cmp20::keygen_p384(2, 3).expect("p384 dkg");
    let key = ThresholdKey {
        scheme: confium_tc_cmp20::P384_SIGN_SCHEME_NAME.to_string(),
        threshold: 2,
        shares: kg.shares,
    };
    let digest = Sha384::digest(b"pkcs11 ecdsa sha384 digest").to_vec();

    let out = sign_digest(&key, mechanism(CKM_ECDSA_SHA384), &digest).expect("threshold sign");
    assert_eq!(out.mechanism, MechanismKind::EcdsaSha384);
    assert_eq!(out.signature.len(), 96);

    let vk = p384::ecdsa::VerifyingKey::from_affine(
        cmp20::decode_public_key_p384(&kg.public_key).expect("pk decode"),
    )
    .expect("vk");
    let sig = p384::ecdsa::Signature::from_slice(&out.signature).expect("sig parse");
    vk.verify(&digest, &sig).expect("stock p384 ecdsa verify");
}

/// SHA-512 digest-length rule: mechanisms naming a hash reject digests
/// of any other length.
#[test]
fn digest_length_mismatch_is_rejected() {
    let key = rsa_threshold_key(RSA2048_PEM, RSA2048_SCHEME_NAME, 2, 3);
    for (code, bad_len) in [
        (CKM_SHA512_RSA_PKCS, 63),
        (CKM_SHA512_RSA_PKCS_PSS, 65),
        (CKM_SHA384_RSA_PKCS, 64),
        (CKM_SHA256_RSA_PKCS, 0),
    ] {
        let err = sign_digest(&key, mechanism(code), &vec![0u8; bad_len]).expect_err("mismatch");
        match err {
            MechanismError::DigestLengthMismatch {
                kind,
                expected,
                got,
            } => {
                assert_eq!(kind.code(), code);
                assert_eq!(expected, mechanism(code).digest_len().expect("supported"));
                assert_eq!(got, bad_len);
            }
            other => panic!("expected DigestLengthMismatch for 0x{code:08X}, got {other:?}"),
        }
    }
    // ECDSA hash mechanisms enforce their curve-hash length too:
    let kg = cmp20::keygen_p384(2, 3).expect("p384 dkg");
    let key384 = ThresholdKey {
        scheme: confium_tc_cmp20::P384_SIGN_SCHEME_NAME.to_string(),
        threshold: 2,
        shares: kg.shares,
    };
    let err = sign_digest(&key384, mechanism(CKM_ECDSA_SHA384), &[0u8; 32]).expect_err("mismatch");
    assert!(matches!(err, MechanismError::DigestLengthMismatch { .. }));
}

/// The PKCS#11 v3.2 ML-DSA/ML-KEM codes are in this layer's tables
/// (they were placeholders when only the v3.0 mechanisms shipped);
/// codes outside the tables are still rejected, so the dispatch entry
/// point can never receive them (the FFI layer maps this to
/// `CKR_MECHANISM_INVALID`).
#[test]
fn v32_mechanism_codes_are_known() {
    assert_eq!(
        MechanismKind::from_code(CKM_ML_DSA),
        Some(MechanismKind::MlDsa)
    );
    assert_eq!(
        MechanismKind::from_code(CKM_ML_DSA_KEY_PAIR_GEN),
        Some(MechanismKind::MlDsaKeyPairGen)
    );
    assert_eq!(
        MechanismKind::from_code(CKM_HASH_ML_DSA),
        Some(MechanismKind::HashMlDsa)
    );
    assert_eq!(
        KemMechanism::from_code(CKM_ML_KEM),
        Some(KemMechanism::MlKem)
    );
    assert_eq!(
        KemMechanism::from_code(CKM_ML_KEM_KEY_PAIR_GEN),
        Some(KemMechanism::MlKemKeyPairGen)
    );
    assert_eq!(MechanismKind::from_code(0x0000_0051), None);
    assert_eq!(MechanismKind::from_code(0x0000_0052), None);
    assert_eq!(MechanismKind::from_code(0x0000_0055), None);
    assert_eq!(KemMechanism::from_code(0x0000_0051), None);
}

/// An expanded ML-DSA signing key for dealer ceremonies (the value
/// `confium-tc-ml-dsa` shares coefficient-wise).
fn ml_dsa_expanded<P: MlDsaParams>(seed: u8) -> Vec<u8> {
    let ssk = SigningKey::<P>::from_seed(&[seed; 32].into());
    #[allow(deprecated)]
    ssk.expanded_key().to_expanded().to_vec()
}

/// `CKM_ML_DSA` over Threshold-ML-DSA-65 2-of-3: the mechanism input is
/// the raw message (PKCS#11 v3.2 §6.67.5) and the output verifies with
/// the unmodified `ml-dsa` verifier under the aggregate public key.
/// The dealer-alias scheme name normalizes to the signing scheme.
#[test]
fn ckm_ml_dsa_over_threshold_ml_dsa_65_2of3() {
    let message = b"pkcs11 v3.2 ML-DSA threshold message";
    let out =
        mldsa::dealer_keygen::<MlDsa65>(&ml_dsa_expanded::<MlDsa65>(7), 2, 3).expect("dealer");

    // Sign with the key described under the canonical scheme name and
    // again under the dealer alias: both normalize to the same scheme.
    for scheme_name in [
        MlDsaParameterSet::MlDsa65.sign_scheme(),
        "Threshold-ML-DSA-65-DEALER",
    ] {
        let key = ThresholdKey {
            scheme: scheme_name.to_string(),
            threshold: 2,
            shares: out.shares[..2].to_vec(),
        };
        let sig_out = sign_digest(&key, mechanism(CKM_ML_DSA), message).expect("threshold sign");
        assert_eq!(sig_out.mechanism, MechanismKind::MlDsa, "{scheme_name}");
        assert_eq!(
            sig_out.scheme,
            MlDsaParameterSet::MlDsa65.sign_scheme(),
            "dealer alias must normalize"
        );
        assert_eq!(sig_out.signature.len(), 3309, "ML-DSA-65 signature size");

        let pk: EncodedVerifyingKey<MlDsa65> =
            out.public_key.as_slice().try_into().expect("pk size");
        let vk = VerifyingKey::<MlDsa65>::decode(&pk);
        let enc: EncodedSignature<MlDsa65> =
            sig_out.signature.as_slice().try_into().expect("sig size");
        let sig = Signature::<MlDsa65>::decode(&enc).expect("decode signature");
        assert!(
            vk.verify_with_context(message, &[], &sig),
            "aggregate must verify with the stock ml-dsa verifier ({scheme_name})"
        );
        assert!(
            !vk.verify_with_context(b"different message", &[], &sig),
            "signature must not verify over another message ({scheme_name})"
        );
    }
}

/// The v3.2 ML-DSA mechanism parameters bind one ML-DSA family:
/// per-set mapping (`CKP_ML_DSA_44/65/87` ↔ scheme names) and the
/// wrong-family rejection.
#[test]
fn ml_dsa_parameter_set_mapping_and_family_isolation() {
    for (ckp, set) in [
        (
            confium_pkcs11_server::CKP_ML_DSA_44,
            MlDsaParameterSet::MlDsa44,
        ),
        (
            confium_pkcs11_server::CKP_ML_DSA_65,
            MlDsaParameterSet::MlDsa65,
        ),
        (
            confium_pkcs11_server::CKP_ML_DSA_87,
            MlDsaParameterSet::MlDsa87,
        ),
    ] {
        assert_eq!(MlDsaParameterSet::from_ckp(ckp), Some(set));
        assert_eq!(set.ckp(), ckp);
        assert!(
            MechanismKind::MlDsa
                .is_compatible_with(KeyScheme::from_name(set.sign_scheme()).expect("scheme")),
            "CKM_ML_DSA accepts every ML-DSA parameter set ({set:?})"
        );
    }
    assert_eq!(MlDsaParameterSet::from_ckp(0), None);

    // CKM_ML_DSA does not accept classical schemes and vice versa.
    let rsa_key = rsa_threshold_key(RSA2048_PEM, RSA2048_SCHEME_NAME, 2, 3);
    let err = sign_digest(&rsa_key, mechanism(CKM_ML_DSA), b"message")
        .expect_err("ML-DSA mechanism on RSA key");
    assert!(matches!(err, MechanismError::SchemeMismatch { .. }));
}

/// `CKM_ML_KEM` threshold decapsulation 2-of-3 against a key the stock
/// `ml-kem` crate generated and encapsulated against: the recovered
/// shared secret equals the encapsulator's.
#[test]
fn ckm_ml_kem_threshold_decapsulation_2of3_matches_ml_kem() {
    // Standard keygen with the upstream ml-kem crate.
    let (dk, ek) = <MlKem768 as Kem>::generate_keypair();
    let seed = dk.to_seed().expect("seed");
    let ek_bytes = ek.to_bytes().to_vec();

    // Dealer-split the seed 2-of-3 (the value the threshold holders
    // reconstruct at decapsulation time).
    let out = mlkem::dealer_keygen(&seed, confium_tc_ml_kem::ParameterSet::MlKem768, 2, 3)
        .expect("dealer ceremony");

    // Encapsulate with the stock ml-kem crate against the standard key.
    let encoded =
        <ml_kem::Key<EncapsulationKey<MlKem768>>>::try_from(ek_bytes.as_slice()).expect("ek size");
    let ek = EncapsulationKey::<MlKem768>::new(&encoded).expect("ek decode");
    let (ct, ss) = ek.encapsulate();
    let ciphertext = ct.to_vec();
    assert_eq!(ciphertext.len(), 1088, "ML-KEM-768 ciphertext size");

    // Threshold decapsulation with 2 of 3 shares, under the canonical
    // scheme name and the dealer alias.
    for scheme_name in [
        MlKemParameterSet::MlKem768.scheme_name(),
        "Threshold-ML-KEM-768-DEALER",
    ] {
        let key = ThresholdKey {
            scheme: scheme_name.to_string(),
            threshold: 2,
            shares: out.shares[..2].to_vec(),
        };
        let outcome: DecapsulateOutcome =
            threshold_decapsulate(&key, KemMechanism::MlKem, &ciphertext)
                .expect("threshold decapsulation");
        assert_eq!(
            outcome.scheme,
            MlKemParameterSet::MlKem768.scheme_name(),
            "dealer alias must normalize"
        );
        assert_eq!(
            outcome.shared_secret,
            ss.as_slice(),
            "recovered secret must match the ml-kem crate's ({scheme_name})"
        );
    }

    // Wrong-size ciphertexts are rejected with the parameter set's
    // FIPS 203 ciphertext size in the error.
    let key = ThresholdKey {
        scheme: MlKemParameterSet::MlKem768.scheme_name().to_string(),
        threshold: 2,
        shares: out.shares[..2].to_vec(),
    };
    let err = threshold_decapsulate(&key, KemMechanism::MlKem, &[0u8; 32])
        .expect_err("ciphertext length");
    match err {
        MechanismError::CiphertextLengthMismatch { set, expected, got } => {
            assert_eq!(set, MlKemParameterSet::MlKem768);
            assert_eq!(expected, 1088);
            assert_eq!(got, 32);
        }
        other => panic!("expected CiphertextLengthMismatch, got {other:?}"),
    }

    // A signature-scheme key description is not a decapsulation key.
    let sig_key = ThresholdKey {
        scheme: MlDsaParameterSet::MlDsa65.sign_scheme().to_string(),
        threshold: 2,
        shares: out.shares[..2].to_vec(),
    };
    let err = threshold_decapsulate(&sig_key, KemMechanism::MlKem, &ciphertext)
        .expect_err("ML-DSA shares in the KEM slot");
    assert!(matches!(err, MechanismError::UnknownScheme(_)));
}

/// The standardized-but-unmapped v3.2 mechanisms are rejected with an
/// actionable reason (key-pair generation, pre-hash ML-DSA).
#[test]
fn v32_unsupported_mechanisms_are_rejected_with_reason() {
    let key = rsa_threshold_key(RSA2048_PEM, RSA2048_SCHEME_NAME, 2, 3);
    for kind in [
        MechanismKind::MlDsaKeyPairGen,
        MechanismKind::HashMlDsa,
        MechanismKind::HashMlDsaNamed(MlDsaNamedHash::Sha256),
        MechanismKind::HashMlDsaNamed(MlDsaNamedHash::Shake256),
    ] {
        let err = sign_digest(&key, kind, &[0u8; 64]).expect_err("unsupported");
        match err {
            MechanismError::UnsupportedMechanism { kind: got, reason } => {
                assert_eq!(got, kind);
                assert!(!reason.is_empty(), "reason must be actionable");
            }
            other => panic!("expected UnsupportedMechanism for {kind:?}, got {other:?}"),
        }
    }

    // The KEM table rejects its key-pair-generation mechanism too —
    // with an ML-KEM key, since decapsulation keys are ML-KEM shares.
    let (dk, _ek) = <MlKem768 as Kem>::generate_keypair();
    let seed = dk.to_seed().expect("seed");
    let out = mlkem::dealer_keygen(&seed, confium_tc_ml_kem::ParameterSet::MlKem768, 2, 3)
        .expect("dealer ceremony");
    let kem_key = ThresholdKey {
        scheme: MlKemParameterSet::MlKem768.scheme_name().to_string(),
        threshold: 2,
        shares: out.shares[..2].to_vec(),
    };
    let err = threshold_decapsulate(&kem_key, KemMechanism::MlKemKeyPairGen, &[0u8; 1088])
        .expect_err("unsupported KEM mechanism");
    match err {
        MechanismError::UnsupportedKemMechanism { kind, reason } => {
            assert_eq!(kind, KemMechanism::MlKemKeyPairGen);
            assert!(!reason.is_empty(), "reason must be actionable");
        }
        other => panic!("expected UnsupportedKemMechanism, got {other:?}"),
    }
}

/// Standardized-but-unmapped mechanisms are rejected with a clear
/// reason, not silently dispatched.
#[test]
fn unsupported_mechanisms_are_rejected_with_reason() {
    let key = rsa_threshold_key(RSA2048_PEM, RSA2048_SCHEME_NAME, 2, 3);
    for code in [CKM_RSA_PKCS, CKM_RSA_X_509, CKM_RSA_PKCS_PSS, CKM_ECDSA] {
        let err = sign_digest(&key, mechanism(code), &[0u8; 64]).expect_err("unsupported");
        match err {
            MechanismError::UnsupportedMechanism { kind, reason } => {
                assert_eq!(kind.code(), code);
                assert!(!reason.is_empty(), "reason must be actionable");
            }
            other => panic!("expected UnsupportedMechanism for 0x{code:08X}, got {other:?}"),
        }
    }
}

/// Mechanism and key scheme must agree in family and curve hash.
#[test]
fn scheme_mechanism_mismatch_is_rejected() {
    let rsa_key = rsa_threshold_key(RSA2048_PEM, RSA2048_SCHEME_NAME, 2, 3);
    let err = sign_digest(&rsa_key, mechanism(CKM_ECDSA_SHA256), &[0u8; 32])
        .expect_err("ECDSA mechanism on RSA key");
    assert!(matches!(err, MechanismError::SchemeMismatch { .. }));

    let kg = cmp20::keygen(2, 3).expect("dkg");
    let p256_key = ThresholdKey {
        scheme: confium_tc_cmp20::SIGN_SCHEME_NAME.to_string(),
        threshold: 2,
        shares: kg.shares,
    };
    let err = sign_digest(&p256_key, mechanism(CKM_SHA512_RSA_PKCS), &[0u8; 64])
        .expect_err("RSA mechanism on ECDSA key");
    assert!(matches!(err, MechanismError::SchemeMismatch { .. }));

    let kg384 = cmp20::keygen_p384(2, 3).expect("p384 dkg");
    let p384_key = ThresholdKey {
        scheme: confium_tc_cmp20::P384_SIGN_SCHEME_NAME.to_string(),
        threshold: 2,
        shares: kg384.shares,
    };
    let err = sign_digest(&p384_key, mechanism(CKM_ECDSA_SHA256), &[0u8; 32])
        .expect_err("SHA-256 mechanism on P-384 key (curve hash mismatch)");
    assert!(matches!(err, MechanismError::SchemeMismatch { .. }));
}

/// Unusable key descriptions fail with a clear error before any
/// ceremony runs.
#[test]
fn bad_key_descriptions_are_rejected() {
    let empty = ThresholdKey {
        scheme: RSA2048_SCHEME_NAME.to_string(),
        threshold: 2,
        shares: Vec::new(),
    };
    let err = sign_digest(&empty, mechanism(CKM_SHA512_RSA_PKCS), &[0u8; 64]).expect_err("empty");
    assert!(matches!(err, MechanismError::BadKey(_)));

    let short = ThresholdKey {
        scheme: RSA2048_SCHEME_NAME.to_string(),
        threshold: 3,
        shares: vec![vec![0u8; 8], vec![0u8; 8]],
    };
    let err = sign_digest(&short, mechanism(CKM_SHA512_RSA_PKCS), &[0u8; 64]).expect_err("below t");
    assert!(matches!(err, MechanismError::BadKey(_)));

    let unknown = ThresholdKey {
        scheme: "Mystery-Scheme".to_string(),
        threshold: 2,
        shares: vec![vec![0u8; 8], vec![0u8; 8]],
    };
    let err =
        sign_digest(&unknown, mechanism(CKM_SHA512_RSA_PKCS), &[0u8; 64]).expect_err("unknown");
    assert!(matches!(err, MechanismError::UnknownScheme(_)));
}
