//! End-to-end full-MPC threshold ML-DSA tests (#628).
//!
//! Every signature produced by the in-process MPC simulator must verify
//! with the unmodified RustCrypto `ml-dsa` verifier under the original
//! public key, across all three FIPS 204 parameter sets and both
//! parameter-set moduli (`2γ₂ = (q−1)/44` and `(q−1)/16`).

use confium_tc_ml_dsa::inprocess;
use confium_tc_ml_dsa::mpc::{MpcKeyShare, sign};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Signature,
    SigningKey, VerifyingKey,
};

fn expanded<P: MlDsaParams>(seed: u8) -> Vec<u8> {
    let ssk = SigningKey::<P>::from_seed(&[seed; 32].into());
    #[allow(deprecated)]
    ssk.expanded_key().to_expanded().to_vec()
}

fn mpc_sign_and_verify<P: MlDsaParams>(
    threshold: u32,
    parties: u32,
    subset_start: usize,
) -> confium_tc_ml_dsa::mpc::MpcSignature {
    let msg = b"full-mpc threshold ml-dsa";
    let out = inprocess::dealer_keygen::<P>(&expanded::<P>(7), threshold, parties)
        .expect("dealer ceremony");
    let blobs: Vec<&[u8]> = out.shares[subset_start..subset_start + threshold as usize]
        .iter()
        .map(Vec::as_slice)
        .collect();
    let keys = MpcKeyShare::from_share_blobs::<P>(&blobs).expect("additive shares");

    let result = sign::<P>(&keys, msg, &[]).expect("full-MPC signing");

    let pk: EncodedVerifyingKey<P> = out.public_key.as_slice().try_into().expect("pk size");
    let vk = VerifyingKey::<P>::decode(&pk);
    let sig: EncodedSignature<P> = result.signature.as_slice().try_into().expect("sig size");
    let sig = Signature::<P>::decode(&sig).expect("decode signature");
    assert!(
        vk.verify_with_context(msg, &[], &sig),
        "full-MPC signature must verify with the standard verifier"
    );
    assert!(
        !vk.verify_with_context(b"different message", &[], &sig),
        "signature must not verify over another message"
    );
    result
}

#[test]
fn full_mpc_ml_dsa_44_2_of_3_prefix_subset() {
    let out = mpc_sign_and_verify::<MlDsa44>(2, 3, 0);
    assert_eq!(out.parties, 2);
    assert!(out.attempts >= 1);
}

#[test]
fn full_mpc_ml_dsa_44_2_of_3_non_prefix_subset() {
    let out = mpc_sign_and_verify::<MlDsa44>(2, 3, 1);
    assert_eq!(out.parties, 2);
}

#[test]
fn full_mpc_ml_dsa_65_2_of_3() {
    let out = mpc_sign_and_verify::<MlDsa65>(2, 3, 0);
    assert_eq!(out.parties, 2);
}

#[test]
fn full_mpc_ml_dsa_87_3_of_5() {
    let out = mpc_sign_and_verify::<MlDsa87>(3, 5, 2);
    assert_eq!(out.parties, 3);
}

#[test]
fn full_mpc_signatures_are_fresh_and_context_bound() {
    let out = inprocess::dealer_keygen::<MlDsa44>(&expanded::<MlDsa44>(21), 2, 3).expect("dealer");
    let blobs: Vec<&[u8]> = out.shares[..2].iter().map(Vec::as_slice).collect();
    let keys = MpcKeyShare::from_share_blobs::<MlDsa44>(&blobs).expect("shares");

    let ctx = b"confium-test-context";
    let a = sign::<MlDsa44>(&keys, b"message", ctx).expect("sign a");
    let b = sign::<MlDsa44>(&keys, b"message", ctx).expect("sign b");
    assert_ne!(a.signature, b.signature, "masks must be fresh per signing");

    let pk: EncodedVerifyingKey<MlDsa44> = out.public_key.as_slice().try_into().expect("pk");
    let vk = VerifyingKey::<MlDsa44>::decode(&pk);
    for sig_bytes in [&a.signature, &b.signature] {
        let enc: EncodedSignature<MlDsa44> = sig_bytes.as_slice().try_into().expect("sig");
        let sig = Signature::<MlDsa44>::decode(&enc).expect("decode");
        assert!(vk.verify_with_context(b"message", ctx, &sig));
        assert!(!vk.verify_with_context(b"message", &[], &sig));
    }
}

#[test]
fn full_mpc_accepts_every_qualifying_subset() {
    let out = inprocess::dealer_keygen::<MlDsa65>(&expanded::<MlDsa65>(33), 2, 3).expect("dealer");
    for start in 0..2 {
        let blobs: Vec<&[u8]> = out.shares[start..start + 2]
            .iter()
            .map(Vec::as_slice)
            .collect();
        let keys = MpcKeyShare::from_share_blobs::<MlDsa65>(&blobs).expect("shares");
        let result = sign::<MlDsa65>(&keys, b"subset", &[]).expect("sign");
        let pk: EncodedVerifyingKey<MlDsa65> = out.public_key.as_slice().try_into().expect("pk");
        let vk = VerifyingKey::<MlDsa65>::decode(&pk);
        let enc: EncodedSignature<MlDsa65> = result.signature.as_slice().try_into().expect("sig");
        let sig = Signature::<MlDsa65>::decode(&enc).expect("decode");
        assert!(vk.verify_with_context(b"subset", &[], &sig));
    }
}

#[test]
fn full_mpc_accepts_all_shares_and_rejects_bad_sets() {
    let out = inprocess::dealer_keygen::<MlDsa44>(&expanded::<MlDsa44>(5), 2, 3).expect("dealer");
    let pk: EncodedVerifyingKey<MlDsa44> = out.public_key.as_slice().try_into().expect("pk");
    let vk = VerifyingKey::<MlDsa44>::decode(&pk);

    // Any qualifying subset (>= T shares) interpolates; 3 of 3 is accepted.
    let all: Vec<&[u8]> = out.shares.iter().map(Vec::as_slice).collect();
    let keys = MpcKeyShare::from_share_blobs::<MlDsa44>(&all).expect("3-share set");
    let result = sign::<MlDsa44>(&keys, b"all shares", &[]).expect("sign with 3 shares");
    let enc: EncodedSignature<MlDsa44> = result.signature.as_slice().try_into().expect("sig");
    let sig = Signature::<MlDsa44>::decode(&enc).expect("decode");
    assert!(vk.verify_with_context(b"all shares", &[], &sig));

    // Below threshold.
    let one: Vec<&[u8]> = vec![out.shares[0].as_slice()];
    assert!(MpcKeyShare::from_share_blobs::<MlDsa44>(&one).is_err());

    // Duplicate party index.
    let dup: Vec<&[u8]> = vec![out.shares[0].as_slice(), out.shares[0].as_slice()];
    assert!(MpcKeyShare::from_share_blobs::<MlDsa44>(&dup).is_err());
}

fn cost_budget<P: MlDsaParams>(
    seed: u8,
    threshold: u32,
    parties: u32,
    max_triples_per_attempt: usize,
) {
    // Per-attempt circuit cost model: docs/FULL-MPC-RESEARCH.md §5.
    let out =
        inprocess::dealer_keygen::<P>(&expanded::<P>(seed), threshold, parties).expect("dealer");
    let blobs: Vec<&[u8]> = out.shares[..threshold as usize]
        .iter()
        .map(Vec::as_slice)
        .collect();
    let keys = MpcKeyShare::from_share_blobs::<P>(&blobs).expect("shares");
    let params = keys[0].params();
    let rounds = 2u32;
    let (mut attempts, mut triples, mut dabits) = (0u32, 0usize, 0usize);
    for _ in 0..rounds {
        let r = sign::<P>(&keys, b"cost", &[]).expect("sign");
        attempts += r.attempts;
        triples += r.triples;
        dabits += r.dabits;
    }
    let triples_per_attempt = triples / attempts as usize;
    let dabits_per_attempt = dabits / attempts as usize;
    println!(
        "ML-DSA-{}: {attempts} attempts over {rounds} signatures; \
         triples/attempt={triples_per_attempt}, dabits/attempt={dabits_per_attempt}",
        params.tag
    );
    assert_eq!(dabits_per_attempt, params.l * 256 * params.z_bits);
    assert!(
        triples_per_attempt < max_triples_per_attempt,
        "per-attempt circuit cost drifted: {triples_per_attempt}"
    );
}

#[test]
fn full_mpc_cost_is_within_the_documented_budget() {
    cost_budget::<MlDsa44>(41, 2, 3, 35_000);
    cost_budget::<MlDsa65>(43, 2, 3, 50_000);
    cost_budget::<MlDsa87>(47, 3, 5, 70_000);
}
