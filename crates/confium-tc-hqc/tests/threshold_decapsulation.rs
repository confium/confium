//! End-to-end threshold HQC across all three FIPS 207 parameter sets.
//!
//! A dealer shares an existing key-generation seed, anyone encapsulates
//! with the standard key, T-of-N parties decapsulate, and the shared
//! secret must equal the one the unmodified `confium-hqc` crate derives
//! from the original seed.

use confium_tc_hqc::error::code;
use confium_tc_hqc::inprocess;
use confium_tc_hqc::params::{ParameterSet, SEED_SIZE, SHARED_SECRET_SIZE};
use confium_tc_hqc::{Error, HQC_ERROR_BASE};
use zeroize::Zeroize as _;

fn hqc_params(params: ParameterSet) -> confium_hqc::ParameterSet {
    match params {
        ParameterSet::Hqc128 => confium_hqc::ParameterSet::Hqc128,
        ParameterSet::Hqc192 => confium_hqc::ParameterSet::Hqc192,
        ParameterSet::Hqc256 => confium_hqc::ParameterSet::Hqc256,
    }
}

/// Decapsulate with the RAW confium-hqc crate (no threshold layer) — the
/// reference implementation the threshold output is compared against.
fn reference_decapsulate(params: ParameterSet, seed: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let mut seed: [u8; SEED_SIZE] = seed.try_into().expect("seed size");
    let mut keypair = confium_hqc::keygen_deterministic(hqc_params(params), &seed);
    seed.zeroize();
    let shared =
        confium_hqc::decapsulate(hqc_params(params), &keypair.decapsulation_key, ciphertext)
            .expect("reference decapsulate");
    keypair.decapsulation_key.zeroize();
    shared
}

/// Extract this scheme's sub-code from an error surfaced through the
/// framework's `SchemeInternalError` envelope.
fn scheme_code(err: &Error) -> u32 {
    match err {
        Error::Framework { code } => *code,
        other => panic!("expected a framework-wrapped scheme error, got {other:?}"),
    }
}

fn round_trip(params: ParameterSet, threshold: u32, parties: u32, subset: &[usize]) {
    assert_eq!(subset.len() as u32, threshold);
    let keypair = inprocess::keygen(params).expect("keygen");
    assert_eq!(
        keypair.encapsulation_key.len(),
        params.encapsulation_key_size()
    );
    assert_eq!(keypair.keygen_seed.len(), SEED_SIZE);

    let mut seed = keypair.keygen_seed.clone();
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

    // Encrypt against the standard key: any HQC implementation could have
    // produced this ciphertext.
    let (ct, ss) = inprocess::encapsulate(params, &output.encapsulation_key).expect("encapsulate");
    assert_eq!(ct.len(), params.ciphertext_size());
    assert_eq!(ss.len(), SHARED_SECRET_SIZE);

    let blobs: Vec<Vec<u8>> = subset.iter().map(|&i| output.shares[i].clone()).collect();
    let recovered =
        inprocess::threshold_decapsulate(&blobs, threshold, &ct).expect("threshold decapsulation");
    assert_eq!(recovered.len(), SHARED_SECRET_SIZE);
    assert_eq!(
        recovered, ss,
        "threshold secret must match the encapsulator"
    );

    // And the confium-hqc crate's own decapsulation with the key derived
    // from the original seed agrees — the threshold output is the
    // standard secret.
    let reference = reference_decapsulate(params, &keypair.keygen_seed, &ct);
    assert_eq!(reference, ss);
}

#[test]
fn hqc_128_two_of_three_prefix_and_non_prefix_subsets() {
    round_trip(ParameterSet::Hqc128, 2, 3, &[0, 1]);
    round_trip(ParameterSet::Hqc128, 2, 3, &[1, 2]);
    round_trip(ParameterSet::Hqc128, 2, 3, &[0, 2]);
}

#[test]
fn hqc_192_two_of_three_and_three_of_five() {
    round_trip(ParameterSet::Hqc192, 2, 3, &[0, 1]);
    round_trip(ParameterSet::Hqc192, 2, 3, &[0, 2]);
    round_trip(ParameterSet::Hqc192, 3, 5, &[0, 1, 2]);
    round_trip(ParameterSet::Hqc192, 3, 5, &[2, 3, 4]);
}

#[test]
fn hqc_256_two_of_three_and_three_of_five() {
    round_trip(ParameterSet::Hqc256, 2, 3, &[0, 1]);
    round_trip(ParameterSet::Hqc256, 2, 3, &[1, 2]);
    round_trip(ParameterSet::Hqc256, 3, 5, &[0, 1, 2]);
    round_trip(ParameterSet::Hqc256, 3, 5, &[0, 2, 4]);
}

#[test]
fn below_threshold_is_rejected() {
    let params = ParameterSet::Hqc128;
    let keypair = inprocess::keygen(params).expect("keygen");
    let output =
        inprocess::dealer_keygen(&keypair.keygen_seed, params, 3, 5).expect("dealer ceremony");
    let (ct, _ss) = inprocess::encapsulate(params, &output.encapsulation_key).expect("encapsulate");

    let err = inprocess::threshold_decapsulate(&output.shares[..2], 3, &ct)
        .expect_err("must reject below threshold");
    assert!(matches!(err, Error::BelowThreshold { have: 2, need: 3 }));
}

#[test]
fn tampered_share_is_rejected() {
    let params = ParameterSet::Hqc128;
    let keypair = inprocess::keygen(params).expect("keygen");
    let output =
        inprocess::dealer_keygen(&keypair.keygen_seed, params, 2, 3).expect("dealer ceremony");
    let (ct, _ss) = inprocess::encapsulate(params, &output.encapsulation_key).expect("encapsulate");

    let mut shares: Vec<Vec<u8>> = output.shares[..2].to_vec();
    let last = shares[1].len() - 1;
    shares[1][last] ^= 0x01;
    let err = inprocess::threshold_decapsulate(&shares, 2, &ct)
        .expect_err("tampered share must be rejected");
    assert_eq!(
        scheme_code(&err),
        HQC_ERROR_BASE | code::SHARE_COMMITMENT_MISMATCH,
        "tampered blob must surface as a commitment mismatch"
    );
}

#[test]
fn duplicated_share_is_rejected() {
    let params = ParameterSet::Hqc128;
    let keypair = inprocess::keygen(params).expect("keygen");
    let output =
        inprocess::dealer_keygen(&keypair.keygen_seed, params, 2, 3).expect("dealer ceremony");
    let (ct, _ss) = inprocess::encapsulate(params, &output.encapsulation_key).expect("encapsulate");

    // Two blobs, both from party 1: the reconstruction must refuse the
    // duplicate index rather than silently count the party twice.
    let shares = vec![output.shares[0].clone(), output.shares[0].clone()];
    let err = inprocess::threshold_decapsulate(&shares, 2, &ct)
        .expect_err("duplicate share must be rejected");
    assert_eq!(
        scheme_code(&err),
        HQC_ERROR_BASE | code::DUPLICATE_PARTY_INDEX,
        "duplicate index must surface as a distinct failure"
    );
}

#[test]
fn shares_from_different_ceremonies_are_rejected() {
    let params = ParameterSet::Hqc128;
    let keypair = inprocess::keygen(params).expect("keygen");
    let a = inprocess::dealer_keygen(&keypair.keygen_seed, params, 2, 3).expect("dealer a");
    let b = inprocess::dealer_keygen(&keypair.keygen_seed, params, 2, 3).expect("dealer b");
    let (ct, _ss) = inprocess::encapsulate(params, &a.encapsulation_key).expect("encapsulate");

    // One share from ceremony a, one from ceremony b: same key, but the
    // commitment digests differ, so the mixed set must be refused.
    let shares = vec![a.shares[0].clone(), b.shares[1].clone()];
    let err = inprocess::threshold_decapsulate(&shares, 2, &ct)
        .expect_err("mixed ceremonies must be rejected");
    assert_eq!(
        scheme_code(&err),
        HQC_ERROR_BASE | code::SHARE_LIST_MISMATCH,
        "inconsistent share sets must surface as a list mismatch"
    );
}

#[test]
fn tampered_ciphertext_yields_a_pseudorandom_secret() {
    // Implicit rejection: decapsulation of a corrupted ciphertext
    // "succeeds" but returns a pseudorandom secret that differs from the
    // encapsulated one. Consumers must authenticate.
    let params = ParameterSet::Hqc128;
    let keypair = inprocess::keygen(params).expect("keygen");
    let output =
        inprocess::dealer_keygen(&keypair.keygen_seed, params, 2, 3).expect("dealer ceremony");
    let (ct, ss) = inprocess::encapsulate(params, &output.encapsulation_key).expect("encapsulate");

    let mut bad = ct.clone();
    bad[0] ^= 0x01;
    let rejected = inprocess::threshold_decapsulate(&output.shares[..2], 2, &bad)
        .expect("implicit rejection yields a value");
    assert_ne!(rejected, ss, "implicit rejection must change the secret");
}

#[test]
fn wrong_size_ciphertext_is_rejected() {
    let params = ParameterSet::Hqc128;
    let keypair = inprocess::keygen(params).expect("keygen");
    let output =
        inprocess::dealer_keygen(&keypair.keygen_seed, params, 2, 3).expect("dealer ceremony");
    let err = inprocess::threshold_decapsulate(&output.shares[..2], 2, &[0u8; 100])
        .expect_err("wrong-size ciphertext must be rejected");
    assert_eq!(
        scheme_code(&err),
        HQC_ERROR_BASE | code::INVALID_CIPHERTEXT_LENGTH,
        "wrong-size ciphertext must surface as a length error"
    );
}

#[test]
fn bad_magic_is_rejected() {
    let params = ParameterSet::Hqc128;
    let keypair = inprocess::keygen(params).expect("keygen");
    let output =
        inprocess::dealer_keygen(&keypair.keygen_seed, params, 2, 3).expect("dealer ceremony");
    let (ct, _ss) = inprocess::encapsulate(params, &output.encapsulation_key).expect("encapsulate");

    let mut bad = output.shares[0].clone();
    bad[0] = b'X';
    let shares = vec![bad, output.shares[1].clone()];
    let err =
        inprocess::threshold_decapsulate(&shares, 2, &ct).expect_err("bad magic must be rejected");
    assert!(matches!(err, Error::MalformedShare("bad magic")));
}

#[test]
fn bad_version_is_rejected() {
    let params = ParameterSet::Hqc128;
    let keypair = inprocess::keygen(params).expect("keygen");
    let output =
        inprocess::dealer_keygen(&keypair.keygen_seed, params, 2, 3).expect("dealer ceremony");
    let (ct, _ss) = inprocess::encapsulate(params, &output.encapsulation_key).expect("encapsulate");

    let mut bad = output.shares[0].clone();
    bad[4] = 9;
    let shares = vec![bad, output.shares[1].clone()];
    let err = inprocess::threshold_decapsulate(&shares, 2, &ct)
        .expect_err("bad version must be rejected");
    assert!(matches!(
        err,
        Error::MalformedShare("unsupported blob version")
    ));
}

#[test]
fn unsupported_parameter_tag_is_rejected() {
    let params = ParameterSet::Hqc128;
    let keypair = inprocess::keygen(params).expect("keygen");
    let output =
        inprocess::dealer_keygen(&keypair.keygen_seed, params, 2, 3).expect("dealer ceremony");
    let (ct, _ss) = inprocess::encapsulate(params, &output.encapsulation_key).expect("encapsulate");

    let mut bad = output.shares[0].clone();
    bad[5..7].copy_from_slice(&512u16.to_be_bytes());
    let shares = vec![bad, output.shares[1].clone()];
    let err = inprocess::threshold_decapsulate(&shares, 2, &ct)
        .expect_err("unsupported parameter tag must be rejected");
    assert!(matches!(err, Error::UnsupportedParameterSet(512)));
}

#[test]
fn all_schemes_registered_with_expected_kinds() {
    use confium_tc::registry::{TcSchemeKind, find};

    for (name, kind) in [
        ("Threshold-HQC-128", TcSchemeKind::Kem),
        ("Threshold-HQC-128-DEALER", TcSchemeKind::Dkg),
        ("Threshold-HQC-192", TcSchemeKind::Kem),
        ("Threshold-HQC-192-DEALER", TcSchemeKind::Dkg),
        ("Threshold-HQC-256", TcSchemeKind::Kem),
        ("Threshold-HQC-256-DEALER", TcSchemeKind::Dkg),
    ] {
        let scheme = find(name).unwrap_or_else(|| panic!("{name} must be registered"));
        assert_eq!(scheme.name(), name);
        assert_eq!(scheme.kind(), kind);
    }
}

#[test]
fn zeroize_seed_helper_clears_caller_buffers() {
    let mut seed = vec![0xABu8; SEED_SIZE];
    inprocess::zeroize_seed(&mut seed);
    assert!(seed.iter().all(|&b| b == 0));
}
