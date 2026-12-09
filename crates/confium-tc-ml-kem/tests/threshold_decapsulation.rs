//! End-to-end threshold ML-KEM across all three FIPS 203 parameter sets.
//!
//! A dealer shares an existing decapsulation seed, anyone encapsulates
//! with the standard key, T-of-N parties decapsulate, and the shared
//! secret must equal the one the unmodified RustCrypto `ml-kem` crate
//! derives from the original key.

use confium_tc_ml_kem::error::code;
use confium_tc_ml_kem::inprocess;
use confium_tc_ml_kem::params::{ParameterSet, SEED_SIZE, SHARED_SECRET_SIZE};
use confium_tc_ml_kem::{Error, ML_KEM_ERROR_BASE};
use ml_kem::kem::Decapsulate as _;
use ml_kem::{DecapsulationKey, MlKem512, MlKem768, MlKem1024};
use zeroize::Zeroize as _;

/// Decapsulate with the RAW ml-kem crate (no threshold layer) — the
/// reference implementation the threshold output is compared against.
fn reference_decapsulate(params: ParameterSet, seed: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let seed: ml_kem::Seed = seed.try_into().expect("seed size");
    let mut shared = match params {
        ParameterSet::MlKem512 => {
            let dk = DecapsulationKey::<MlKem512>::from_seed(seed);
            dk.decapsulate(&ciphertext.try_into().expect("ct size"))
        }
        ParameterSet::MlKem768 => {
            let dk = DecapsulationKey::<MlKem768>::from_seed(seed);
            dk.decapsulate(&ciphertext.try_into().expect("ct size"))
        }
        ParameterSet::MlKem1024 => {
            let dk = DecapsulationKey::<MlKem1024>::from_seed(seed);
            dk.decapsulate(&ciphertext.try_into().expect("ct size"))
        }
    };
    let out = shared.as_slice().to_vec();
    shared.as_mut_slice().zeroize();
    out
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
        keypair.encapsulation_key.len(),
        params.encapsulation_key_size()
    );
    assert_eq!(keypair.decapsulation_seed.len(), SEED_SIZE);

    let mut seed = keypair.decapsulation_seed.clone();
    let output =
        inprocess::dealer_keygen(&seed, params, threshold, parties).expect("dealer ceremony");
    inprocess::zeroize_seed(&mut seed);
    assert!(
        seed.iter().all(|&b| b == 0),
        "zeroize_seed clears the buffer"
    );

    assert_eq!(output.shares.len(), parties as usize);
    assert_eq!(output.commitments.len(), parties as usize);
    assert_eq!(
        output.encapsulation_key.len(),
        params.encapsulation_key_size()
    );

    // Encrypt against the standard key: any ML-KEM implementation could
    // have produced this ciphertext.
    let (ct, ss) = inprocess::encapsulate(params, &output.encapsulation_key).expect("encapsulate");
    assert_eq!(ct.len(), params.ciphertext_size());
    assert_eq!(ss.len(), SHARED_SECRET_SIZE);

    let blobs: Vec<Vec<u8>> =
        output.shares[subset_start..subset_start + threshold as usize].to_vec();
    let recovered =
        inprocess::threshold_decapsulate(&blobs, threshold, &ct).expect("threshold decapsulation");
    assert_eq!(recovered.len(), SHARED_SECRET_SIZE);
    assert_eq!(
        recovered, ss,
        "threshold secret must match the encapsulator"
    );

    // And the ml-kem crate's own decapsulation with the original key
    // agrees — the threshold output is the standard secret.
    let reference = reference_decapsulate(params, &keypair.decapsulation_seed, &ct);
    assert_eq!(reference, ss);
}

#[test]
fn ml_kem_512_two_of_three_prefix_and_non_prefix_subsets() {
    round_trip(ParameterSet::MlKem512, 2, 3, 0);
    round_trip(ParameterSet::MlKem512, 2, 3, 1);
}

#[test]
fn ml_kem_768_two_of_three_and_three_of_five() {
    round_trip(ParameterSet::MlKem768, 2, 3, 0);
    round_trip(ParameterSet::MlKem768, 3, 5, 0);
    round_trip(ParameterSet::MlKem768, 3, 5, 2);
}

#[test]
fn ml_kem_1024_two_of_three_and_three_of_five() {
    round_trip(ParameterSet::MlKem1024, 2, 3, 0);
    round_trip(ParameterSet::MlKem1024, 3, 5, 0);
    round_trip(ParameterSet::MlKem1024, 3, 5, 2);
}

#[test]
fn below_threshold_is_rejected() {
    let params = ParameterSet::MlKem768;
    let keypair = inprocess::keygen(params).expect("keygen");
    let output = inprocess::dealer_keygen(&keypair.decapsulation_seed, params, 3, 5)
        .expect("dealer ceremony");
    let (ct, _ss) = inprocess::encapsulate(params, &output.encapsulation_key).expect("encapsulate");

    let err = inprocess::threshold_decapsulate(&output.shares[..2], 3, &ct)
        .expect_err("must reject below threshold");
    assert!(
        err.to_string().contains("below threshold"),
        "unexpected error: {err}"
    );
}

#[test]
fn tampered_share_is_rejected() {
    let params = ParameterSet::MlKem768;
    let keypair = inprocess::keygen(params).expect("keygen");
    let output = inprocess::dealer_keygen(&keypair.decapsulation_seed, params, 2, 3)
        .expect("dealer ceremony");
    let (ct, _ss) = inprocess::encapsulate(params, &output.encapsulation_key).expect("encapsulate");

    let mut shares: Vec<Vec<u8>> = output.shares[..2].to_vec();
    let last = shares[1].len() - 1;
    shares[1][last] ^= 0x01;
    let err = inprocess::threshold_decapsulate(&shares, 2, &ct)
        .expect_err("tampered share must be rejected");
    assert_eq!(
        scheme_code(&err),
        ML_KEM_ERROR_BASE | code::SHARE_COMMITMENT_MISMATCH,
        "tampered blob must surface as a commitment mismatch"
    );
}

#[test]
fn duplicated_share_is_rejected() {
    let params = ParameterSet::MlKem768;
    let keypair = inprocess::keygen(params).expect("keygen");
    let output = inprocess::dealer_keygen(&keypair.decapsulation_seed, params, 2, 3)
        .expect("dealer ceremony");
    let (ct, _ss) = inprocess::encapsulate(params, &output.encapsulation_key).expect("encapsulate");

    // Two blobs, both from party 1: the reconstruction must refuse the
    // duplicate index rather than silently count the party twice.
    let shares = vec![output.shares[0].clone(), output.shares[0].clone()];
    let err = inprocess::threshold_decapsulate(&shares, 2, &ct)
        .expect_err("duplicate share must be rejected");
    assert_eq!(
        scheme_code(&err),
        ML_KEM_ERROR_BASE | code::DUPLICATE_PARTY_INDEX,
        "duplicate index must surface as a distinct failure"
    );
}

#[test]
fn shares_from_different_ceremonies_are_rejected() {
    let params = ParameterSet::MlKem768;
    let keypair = inprocess::keygen(params).expect("keygen");
    let a = inprocess::dealer_keygen(&keypair.decapsulation_seed, params, 2, 3).expect("dealer a");
    let b = inprocess::dealer_keygen(&keypair.decapsulation_seed, params, 2, 3).expect("dealer b");
    let (ct, _ss) = inprocess::encapsulate(params, &a.encapsulation_key).expect("encapsulate");

    // One share from ceremony a, one from ceremony b: same key, but the
    // commitment digests differ, so the mixed set must be refused.
    let shares = vec![a.shares[0].clone(), b.shares[1].clone()];
    let err = inprocess::threshold_decapsulate(&shares, 2, &ct)
        .expect_err("mixed ceremonies must be rejected");
    assert_eq!(
        scheme_code(&err),
        ML_KEM_ERROR_BASE | code::SHARE_LIST_MISMATCH,
        "inconsistent share sets must surface as a list mismatch"
    );
}

#[test]
fn tampered_ciphertext_yields_a_pseudorandom_secret() {
    // FIPS 203 implicit rejection: decapsulation of a corrupted
    // ciphertext "succeeds" but returns a pseudorandom secret that
    // differs from the encapsulated one. Consumers must authenticate.
    let params = ParameterSet::MlKem768;
    let keypair = inprocess::keygen(params).expect("keygen");
    let output = inprocess::dealer_keygen(&keypair.decapsulation_seed, params, 2, 3)
        .expect("dealer ceremony");
    let (ct, ss) = inprocess::encapsulate(params, &output.encapsulation_key).expect("encapsulate");

    let mut bad = ct.clone();
    bad[0] ^= 0x01;
    let rejected = inprocess::threshold_decapsulate(&output.shares[..2], 2, &bad)
        .expect("implicit rejection yields a value");
    assert_ne!(rejected, ss, "implicit rejection must change the secret");
}

#[test]
fn wrong_size_ciphertext_is_rejected() {
    let params = ParameterSet::MlKem768;
    let keypair = inprocess::keygen(params).expect("keygen");
    let output = inprocess::dealer_keygen(&keypair.decapsulation_seed, params, 2, 3)
        .expect("dealer ceremony");
    let err = inprocess::threshold_decapsulate(&output.shares[..2], 2, &[0u8; 100])
        .expect_err("wrong-size ciphertext must be rejected");
    assert_eq!(
        scheme_code(&err),
        ML_KEM_ERROR_BASE | code::INVALID_CIPHERTEXT_LENGTH,
        "wrong-size ciphertext must surface as a length error"
    );
}

#[test]
fn zeroize_seed_helper_clears_caller_buffers() {
    let mut seed = vec![0xABu8; SEED_SIZE];
    inprocess::zeroize_seed(&mut seed);
    assert!(seed.iter().all(|&b| b == 0));
}
