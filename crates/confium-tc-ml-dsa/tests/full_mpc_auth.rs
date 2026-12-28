//! End-to-end actively-secure full-MPC threshold ML-DSA tests (#663).
//!
//! [`sign_authenticated`] runs the full-MPC protocol on SPDZ/TinyOT
//! `GF(2^64)` authenticated lanes: every signature must verify with the
//! unmodified FIPS 204 verifier and match the semi-honest protocol's
//! cost profile (same triples, same attempts).

use confium_tc_ml_dsa::inprocess;
use confium_tc_ml_dsa::mpc::{MpcKeyShare, sign, sign_authenticated};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Signature,
    SigningKey, VerifyingKey,
};

fn expanded<P: MlDsaParams>(seed: u8) -> Vec<u8> {
    let ssk = SigningKey::<P>::from_seed(&[seed; 32].into());
    #[allow(deprecated)]
    ssk.expanded_key().to_expanded().to_vec()
}

fn auth_sign_and_verify<P: MlDsaParams>(
    threshold: u32,
    parties: u32,
    subset_start: usize,
) -> confium_tc_ml_dsa::mpc::MpcSignature {
    let msg = b"actively-secure full-mpc threshold ml-dsa";
    let out = inprocess::dealer_keygen::<P>(&expanded::<P>(7), threshold, parties)
        .expect("dealer ceremony");
    let blobs: Vec<&[u8]> = out.shares[subset_start..subset_start + threshold as usize]
        .iter()
        .map(Vec::as_slice)
        .collect();
    let keys = MpcKeyShare::from_share_blobs::<P>(&blobs).expect("additive shares");

    let result = sign_authenticated::<P>(&keys, msg, &[]).expect("authenticated full-MPC signing");

    let pk: EncodedVerifyingKey<P> = out.public_key.as_slice().try_into().expect("pk size");
    let vk = VerifyingKey::<P>::decode(&pk);
    let sig: EncodedSignature<P> = result.signature.as_slice().try_into().expect("sig size");
    let sig = Signature::<P>::decode(&sig).expect("decode signature");
    assert!(
        vk.verify_with_context(msg, &[], &sig),
        "authenticated full-MPC signature must verify with the standard verifier"
    );
    assert!(
        !vk.verify_with_context(b"different message", &[], &sig),
        "signature must not verify over another message"
    );
    result
}

#[test]
fn full_mpc_authenticated_ml_dsa_44_2_of_3() {
    let out = auth_sign_and_verify::<MlDsa44>(2, 3, 0);
    assert_eq!(out.parties, 2);
    assert!(out.attempts >= 1);
}

#[test]
fn full_mpc_authenticated_ml_dsa_65_2_of_3() {
    let out = auth_sign_and_verify::<MlDsa65>(2, 3, 0);
    assert_eq!(out.parties, 2);
}

#[test]
fn full_mpc_authenticated_ml_dsa_87_3_of_5() {
    let out = auth_sign_and_verify::<MlDsa87>(3, 5, 2);
    assert_eq!(out.parties, 3);
}

#[test]
fn full_mpc_authenticated_cost_matches_semi_honest_profile() {
    let out = inprocess::dealer_keygen::<MlDsa44>(&expanded::<MlDsa44>(11), 2, 3).expect("dealer");
    let blobs: Vec<&[u8]> = out.shares[..2].iter().map(Vec::as_slice).collect();
    let keys = MpcKeyShare::from_share_blobs::<MlDsa44>(&blobs).expect("shares");
    let semi = sign::<MlDsa44>(&keys, b"cost", &[]).expect("semi-honest sign");
    let auth = sign_authenticated::<MlDsa44>(&keys, b"cost", &[]).expect("authenticated sign");
    assert_eq!(auth.parties, 2);
    // Rejection sampling makes the attempt counts random, so compare the
    // per-attempt costs. For 2 parties the Boolean gate count is identical
    // (the daBit-based A2B uses the same adder/subtract/mux gates as the
    // sequential mod-q reduction), so the authenticated backend must not
    // consume extra Boolean triples.
    assert_eq!(
        auth.triples * semi.attempts as usize,
        semi.triples * auth.attempts as usize,
        "per-attempt triples: {} / {} vs {} / {}",
        auth.triples,
        auth.attempts,
        semi.triples,
        semi.attempts
    );
    // Authenticated daBits per attempt (ML-DSA-44, k = l = 4, N = 256):
    //   mask sampling: l·N·z_bits = 18,432
    //   four A2B conversions (k + k + k + l polys): (3·4 + 4)·N·22 = 90,112
    //   total: 108,544 per attempt
    assert_eq!(
        auth.dabits,
        auth.attempts as usize * 108_544,
        "authenticated daBits per attempt: {} / {}",
        auth.dabits,
        auth.attempts
    );
}
