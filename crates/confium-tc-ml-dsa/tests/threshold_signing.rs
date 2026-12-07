//! End-to-end threshold signing across all three FIPS 204 parameter sets.
//!
//! A dealer shares an existing expanded key, T-of-N parties sign, and the
//! aggregate must verify with the unmodified RustCrypto `ml-dsa` verifier
//! under the original public key.

use confium_tc_ml_dsa::inprocess;
use confium_tc_ml_dsa::scheme::SchemeSet;
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, Keypair, MlDsa44, MlDsa65, MlDsa87, MlDsaParams,
    Signature, SigningKey, VerifyingKey,
};

fn expanded<P: MlDsaParams>(seed: u8) -> Vec<u8> {
    let ssk = SigningKey::<P>::from_seed(&[seed; 32].into());
    #[allow(deprecated)]
    ssk.expanded_key().to_expanded().to_vec()
}

fn sign_and_verify<P: SchemeSet>(threshold: u32, parties: u32, subset_start: usize) {
    let msg = b"threshold ml-dsa integration";
    let out = inprocess::dealer_keygen::<P>(&expanded::<P>(7), threshold, parties)
        .expect("dealer ceremony");
    let shares: Vec<Vec<u8>> = out.shares[subset_start..subset_start + threshold as usize].to_vec();
    let sig_bytes =
        inprocess::threshold_sign::<P>(&shares, threshold, msg).expect("threshold signing");

    let pk: EncodedVerifyingKey<P> = out.public_key.as_slice().try_into().expect("pk size");
    let vk = VerifyingKey::<P>::decode(&pk);
    let sig: EncodedSignature<P> = sig_bytes.as_slice().try_into().expect("sig size");
    let sig = Signature::<P>::decode(&sig).expect("decode signature");
    assert!(
        vk.verify_with_context(msg, &[], &sig),
        "aggregate must verify with the standard verifier"
    );
    assert!(
        !vk.verify_with_context(b"different message", &[], &sig),
        "signature must not verify over another message"
    );
}

#[test]
fn ml_dsa_44_2_of_3_prefix_and_non_prefix_subsets() {
    sign_and_verify::<MlDsa44>(2, 3, 0);
    sign_and_verify::<MlDsa44>(2, 3, 1);
}

#[test]
fn ml_dsa_65_2_of_3_prefix_and_non_prefix_subsets() {
    sign_and_verify::<MlDsa65>(2, 3, 0);
    sign_and_verify::<MlDsa65>(2, 3, 1);
}

#[test]
fn ml_dsa_87_2_of_3_and_3_of_5() {
    sign_and_verify::<MlDsa87>(2, 3, 0);
    sign_and_verify::<MlDsa87>(3, 5, 0);
    sign_and_verify::<MlDsa87>(3, 5, 2);
}

#[test]
fn below_threshold_is_rejected() {
    let out = inprocess::dealer_keygen::<MlDsa65>(&expanded::<MlDsa65>(9), 3, 3).expect("dealer");
    let err = inprocess::threshold_sign::<MlDsa65>(&out.shares[..2], 3, b"msg")
        .expect_err("must reject below threshold");
    assert!(err.to_string().contains("below threshold") || err.to_string().contains("3"));
}

#[test]
fn tampered_share_is_rejected() {
    let out = inprocess::dealer_keygen::<MlDsa65>(&expanded::<MlDsa65>(11), 2, 3).expect("dealer");
    let mut shares: Vec<Vec<u8>> = out.shares[..2].to_vec();
    let last = shares[1].len() - 1;
    shares[1][last] ^= 0x01;
    let err = inprocess::threshold_sign::<MlDsa65>(&shares, 2, b"msg")
        .expect_err("tampered share must fail");
    assert!(!err.to_string().is_empty());
}

#[test]
fn public_key_is_unchanged_by_the_dealer_ceremony() {
    let ssk = SigningKey::<MlDsa87>::from_seed(&[21u8; 32].into());
    let expected = ssk.verifying_key().encode();
    #[allow(deprecated)]
    let expanded_bytes = ssk.expanded_key().to_expanded().to_vec();
    let out = inprocess::dealer_keygen::<MlDsa87>(&expanded_bytes, 3, 5).expect("dealer");
    assert_eq!(out.public_key.as_slice(), expected.as_slice());
}
