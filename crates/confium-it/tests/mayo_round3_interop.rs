#![cfg(feature = "mayo-interop")]

use confium_tc_mayo::{
    MayoKeyShare, ParamSet, PresignatureShare, dealer_keygen, preprocess_presignatures,
    threshold_sign,
};

#[test]
fn threshold_mayo_signatures_verify_with_official_nist_round3_c_reference() {
    for (set, t, n, subset) in [
        (ParamSet::Mayo1, 2, 3, &[0usize, 2][..]),
        (ParamSet::Mayo2, 3, 5, &[0, 2, 4]),
        (ParamSet::Mayo3, 2, 3, &[1, 2]),
        (ParamSet::Mayo5, 2, 3, &[0, 1]),
    ] {
        let dealer = dealer_keygen(set, t, n).expect("dealer keygen");
        let mut queues =
            preprocess_presignatures(&dealer.preprocessing_context, 4).expect("preprocess");
        let keys: Vec<&MayoKeyShare> = subset.iter().map(|&i| &dealer.shares[i]).collect();
        let chosen: Vec<Vec<PresignatureShare>> = subset
            .iter()
            .map(|&i| std::mem::take(&mut queues[i]))
            .collect();

        let msg = b"cross-verify threshold mayo against official NIST Round 3 C verifier";
        let sig = threshold_sign(&keys, chosen, msg).expect("threshold sign");

        assert!(
            confium_verify_pqc::verify_nist_round3(set.name(), &dealer.public_key, msg, &sig),
            "{}: official NIST Round 3 C reference verifier rejected threshold MAYO signature",
            set.name()
        );
        assert!(
            !confium_verify_pqc::verify_nist_round3(
                set.name(),
                &dealer.public_key,
                b"tampered",
                &sig
            ),
            "{}: official NIST Round 3 C reference verifier accepted tampered message",
            set.name()
        );
    }
}
