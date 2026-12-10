//! End-to-end threshold SLH-DSA across the SHAKE-128 parameter sets.
//!
//! A dealer shares an existing signing key, T-of-N parties sign, and
//! the signature must be **byte-identical** to what the unmodified
//! RustCrypto `slh-dsa` crate produces with the original seed (FIPS 205
//! signing is deterministic) and verify under the standard verifier.
//! The other ten parameter sets are covered by `parameter_sets.rs`.

use confium_tc_slh_dsa::error::code;
use confium_tc_slh_dsa::inprocess;
use confium_tc_slh_dsa::params::ParameterSet;
use confium_tc_slh_dsa::{Error, SLH_DSA_ERROR_BASE};
use slh_dsa::signature::{Signer as _, Verifier as _};
use slh_dsa::{Shake128f, Shake128s, SigningKey, VerifyingKey};

/// Sign with the RAW slh-dsa crate (no threshold layer) — the reference
/// implementation the threshold output is compared against.
fn reference_sign(
    params: ParameterSet,
    seed: &[u8],
    verification_key: &[u8],
    message: &[u8],
) -> Vec<u8> {
    let (sk_seed, sk_prf) = seed.split_at(params.n());
    let pk_seed = &verification_key[..params.n()];
    match params {
        ParameterSet::Shake128s => {
            SigningKey::<Shake128s>::slh_keygen_internal(sk_seed, sk_prf, pk_seed)
                .sign(message)
                .to_vec()
        }
        ParameterSet::Shake128f => {
            SigningKey::<Shake128f>::slh_keygen_internal(sk_seed, sk_prf, pk_seed)
                .sign(message)
                .to_vec()
        }
        other => unreachable!("{other:?} is covered by parameter_sets.rs, not this suite"),
    }
}

/// Verify with the RAW slh-dsa crate — the standard verifier the
/// threshold output must satisfy.
fn reference_verify(
    params: ParameterSet,
    verification_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    match params {
        ParameterSet::Shake128s => VerifyingKey::<Shake128s>::try_from(verification_key)
            .expect("vk parse")
            .verify(
                message,
                &slh_dsa::Signature::<Shake128s>::try_from(signature).expect("sig parse"),
            )
            .is_ok(),
        ParameterSet::Shake128f => VerifyingKey::<Shake128f>::try_from(verification_key)
            .expect("vk parse")
            .verify(
                message,
                &slh_dsa::Signature::<Shake128f>::try_from(signature).expect("sig parse"),
            )
            .is_ok(),
        other => unreachable!("{other:?} is covered by parameter_sets.rs, not this suite"),
    }
}

/// Extract this scheme's sub-code from an error surfaced through the
/// framework's `SchemeInternalError` envelope.
fn scheme_code(err: &Error) -> u32 {
    match err {
        Error::Framework { code } => *code,
        other => panic!("expected a framework-wrapped scheme error, got {other:?}"),
    }
}

fn round_trip(params: ParameterSet, threshold: u32, parties: u32, subset_start: usize) {
    let keypair = inprocess::keygen(params).expect("keygen");
    assert_eq!(
        keypair.verification_key.len(),
        params.verification_key_size()
    );
    assert_eq!(keypair.seed.len(), params.seed_size());

    let mut seed = keypair.seed.clone();
    let output = inprocess::dealer_keygen(
        &keypair.seed,
        &keypair.verification_key,
        params,
        threshold,
        parties,
    )
    .expect("dealer ceremony");
    inprocess::zeroize_seed(&mut seed);
    assert!(
        seed.iter().all(|&b| b == 0),
        "zeroize_seed clears the buffer"
    );

    assert_eq!(output.shares.len(), parties as usize);
    assert_eq!(output.commitments.len(), parties as usize);
    assert_eq!(output.verification_key, keypair.verification_key);

    let message = format!("threshold slh-dsa {params:?} {threshold}-of-{parties}");
    let message = message.as_bytes();

    let blobs: Vec<Vec<u8>> =
        output.shares[subset_start..subset_start + threshold as usize].to_vec();
    let signature =
        inprocess::threshold_sign(&blobs, threshold, message).expect("threshold signing");
    assert_eq!(signature.len(), params.signature_size());

    // Standard verifier acceptance: both the crate's verify and the
    // unmodified slh-dsa verifier.
    inprocess::verify(params, &output.verification_key, message, &signature).expect("crate verify");
    assert!(
        reference_verify(params, &output.verification_key, message, &signature),
        "the unmodified slh-dsa verifier must accept"
    );

    // Byte-equality with the plain single-party key: FIPS 205 signing is
    // deterministic, so the threshold output must be exactly the
    // standard signature.
    let reference = reference_sign(params, &keypair.seed, &keypair.verification_key, message);
    assert_eq!(
        signature, reference,
        "threshold signature must be byte-identical to the single-party signature"
    );

    // A different message must not verify.
    assert!(inprocess::verify(params, &output.verification_key, b"other", &signature).is_err());
}

#[test]
fn shake128s_two_of_three_prefix_and_non_prefix_subsets() {
    round_trip(ParameterSet::Shake128s, 2, 3, 0);
    round_trip(ParameterSet::Shake128s, 2, 3, 1);
}

#[test]
fn shake128s_three_of_five_non_prefix_subsets() {
    round_trip(ParameterSet::Shake128s, 3, 5, 0);
    round_trip(ParameterSet::Shake128s, 3, 5, 2);
}

#[test]
fn shake128f_two_of_three_prefix_and_non_prefix_subsets() {
    round_trip(ParameterSet::Shake128f, 2, 3, 0);
    round_trip(ParameterSet::Shake128f, 2, 3, 1);
}

#[test]
fn shake128f_three_of_five_non_prefix_subsets() {
    round_trip(ParameterSet::Shake128f, 3, 5, 0);
    round_trip(ParameterSet::Shake128f, 3, 5, 2);
}

#[test]
fn below_threshold_is_rejected() {
    let params = ParameterSet::Shake128s;
    let keypair = inprocess::keygen(params).expect("keygen");
    let output = inprocess::dealer_keygen(&keypair.seed, &keypair.verification_key, params, 3, 5)
        .expect("dealer ceremony");

    let err = inprocess::threshold_sign(&output.shares[..2], 3, b"m")
        .expect_err("must reject below threshold");
    assert!(
        err.to_string().contains("below threshold"),
        "unexpected error: {err}"
    );
}

#[test]
fn tampered_share_is_rejected() {
    let params = ParameterSet::Shake128s;
    let keypair = inprocess::keygen(params).expect("keygen");
    let output = inprocess::dealer_keygen(&keypair.seed, &keypair.verification_key, params, 2, 3)
        .expect("dealer ceremony");

    let mut shares: Vec<Vec<u8>> = output.shares[..2].to_vec();
    let last = shares[1].len() - 1;
    shares[1][last] ^= 0x01;
    let err =
        inprocess::threshold_sign(&shares, 2, b"m").expect_err("tampered share must be rejected");
    assert_eq!(
        scheme_code(&err),
        SLH_DSA_ERROR_BASE | code::SHARE_COMMITMENT_MISMATCH,
        "tampered blob must surface as a commitment mismatch"
    );
}

#[test]
fn duplicated_share_is_rejected() {
    let params = ParameterSet::Shake128f;
    let keypair = inprocess::keygen(params).expect("keygen");
    let output = inprocess::dealer_keygen(&keypair.seed, &keypair.verification_key, params, 2, 3)
        .expect("dealer ceremony");

    // Two blobs, both from party 1: the reconstruction must refuse the
    // duplicate index rather than silently count the party twice.
    let shares = vec![output.shares[0].clone(), output.shares[0].clone()];
    let err =
        inprocess::threshold_sign(&shares, 2, b"m").expect_err("duplicate share must be rejected");
    assert_eq!(
        scheme_code(&err),
        SLH_DSA_ERROR_BASE | code::DUPLICATE_PARTY_INDEX,
        "duplicate index must surface as a distinct failure"
    );
}

#[test]
fn shares_from_different_ceremonies_are_rejected() {
    let params = ParameterSet::Shake128s;
    let keypair = inprocess::keygen(params).expect("keygen");
    let a = inprocess::dealer_keygen(&keypair.seed, &keypair.verification_key, params, 2, 3)
        .expect("dealer a");
    let b = inprocess::dealer_keygen(&keypair.seed, &keypair.verification_key, params, 2, 3)
        .expect("dealer b");

    // One share from ceremony a, one from ceremony b: same key, but the
    // commitment digests differ, so the mixed set must be refused.
    let shares = vec![a.shares[0].clone(), b.shares[1].clone()];
    let err =
        inprocess::threshold_sign(&shares, 2, b"m").expect_err("mixed ceremonies must be rejected");
    assert_eq!(
        scheme_code(&err),
        SLH_DSA_ERROR_BASE | code::SHARE_LIST_MISMATCH,
        "inconsistent share sets must surface as a list mismatch"
    );
}

#[test]
fn shares_for_another_parameter_set_are_rejected() {
    let params = ParameterSet::Shake128s;
    let keypair = inprocess::keygen(params).expect("keygen");
    let output = inprocess::dealer_keygen(&keypair.seed, &keypair.verification_key, params, 2, 3)
        .expect("dealer ceremony (128s)");

    // The 128s blobs are handed to the 128f signing session through the
    // framework: the session's scheme name fixes the expected tag.
    let other = ParameterSet::Shake128f;
    let shares = output.shares[..2].to_vec();
    let result = confium_tc::inprocess::run_sign(other.scheme_name(), &shares, 2, b"m");
    match result {
        Err(confium_tc::Error::SchemeInternalError { code, .. }) => {
            assert_eq!(
                code,
                SLH_DSA_ERROR_BASE | code::SHARE_PARAMETER_MISMATCH,
                "cross-set shares must surface as a parameter mismatch"
            );
        }
        other => panic!("expected SchemeInternalError, got {other:?}"),
    }
}

#[test]
fn empty_share_list_is_rejected() {
    let err = inprocess::threshold_sign(&[], 2, b"m").expect_err("empty roster");
    assert!(matches!(err, Error::MalformedShare("no shares supplied")));
}

#[test]
fn zeroize_seed_helper_clears_caller_buffers() {
    let mut seed = vec![0xABu8; ParameterSet::Shake128s.seed_size()];
    inprocess::zeroize_seed(&mut seed);
    assert!(seed.iter().all(|&b| b == 0));
}
