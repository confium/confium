//! End-to-end mechanism dispatch: PKCS#11 mechanisms over real
//! threshold shares (2-of-3, in-process), verified with stock
//! RustCrypto verifiers.

use confium_pkcs11_server::{
    CKM_ECDSA, CKM_ECDSA_SHA256, CKM_ECDSA_SHA384, CKM_RSA_PKCS, CKM_RSA_PKCS_PSS, CKM_RSA_X_509,
    CKM_SHA256_RSA_PKCS, CKM_SHA384_RSA_PKCS, CKM_SHA512_RSA_PKCS, CKM_SHA512_RSA_PKCS_PSS,
    MechanismError, MechanismKind, SignOutcome, ThresholdKey, sign_digest,
};
use confium_tc_cmp20::inprocess as cmp20;
use confium_tc_rsa::{RSA2048_SCHEME_NAME, RsaKeyMaterial, dealer_share as rsa_dealer_share};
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

/// The PKCS#11 v3.2 ML-DSA placeholder is not in this layer's table:
/// `from_code` rejects the code, so the dispatch entry point can never
/// receive it (the FFI layer maps this to CKR_MECHANISM_INVALID).
#[test]
fn ml_dsa_placeholder_is_rejected() {
    // CKM_ML_DSA, PKCS#11 v3.2 (future work for this dispatch).
    assert_eq!(MechanismKind::from_code(0x0000_0051), None);
    // Neighbouring ML-DSA hash-mechanism placeholder codes too.
    assert_eq!(MechanismKind::from_code(0x0000_0052), None);
    assert_eq!(MechanismKind::from_code(0x0000_0055), None);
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
