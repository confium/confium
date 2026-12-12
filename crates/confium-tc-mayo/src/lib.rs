//! Threshold MAYO (NIST Round 3 multivariate signatures, ePrint 2026/710) —
//! pure-Rust research prototype.
//!
//! Produces byte-standard NIST on-ramp Round 3 MAYO-1, MAYO-2, MAYO-3, and
//! MAYO-5 public keys and signatures using T-of-N Shamir sharing over `GF(16)`
//! (`1 <= T <= N <= 15`) and an oblivious linear solve via preprocessed Beaver
//! matrix triples.
//!
//! See [`SECURITY`] for the research trust boundary.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod error;
pub mod gf16;
pub mod mayo;
pub mod params;
pub mod threshold;

pub use crate::error::{Error, Result};
pub use crate::mayo::{ExpandedPublicKey, verify};
pub use crate::params::{MAYO_1, MAYO_2, MAYO_3, MAYO_5, ParamSet, Params};
pub use crate::threshold::{
    DealerOutput, MayoKeyShare, OnlineSigner, PreprocessingContext, PresignatureShare,
    Round1Message, Round2Message, Round3Message, Round4Message, assemble_signature, dealer_keygen,
    dealer_share_existing, preprocess_presignatures, solve_masked_system, threshold_sign,
};

/// Research status, trust model, and security caveats for this crate.
#[doc = include_str!("../SECURITY.md")]
#[allow(non_snake_case)]
pub struct SECURITY;

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip_threshold(set: ParamSet, threshold: usize, parties: usize, subset: &[usize]) {
        let dealer = dealer_keygen(set, threshold, parties).expect("dealer keygen");
        assert_eq!(dealer.public_key.len(), set.params().cpk_bytes);

        let mut queues =
            preprocess_presignatures(&dealer.preprocessing_context, 4).expect("preprocess");
        let chosen_keys: Vec<&MayoKeyShare> = subset.iter().map(|&i| &dealer.shares[i]).collect();
        let chosen_queues: Vec<Vec<PresignatureShare>> = subset
            .iter()
            .map(|&i| std::mem::take(&mut queues[i]))
            .collect();

        let msg = b"confium threshold mayo nist round 3";
        let sig = threshold_sign(&chosen_keys, chosen_queues, msg).expect("threshold sign");
        assert_eq!(sig.len(), set.params().sig_bytes);

        verify(set, &dealer.public_key, msg, &sig).expect("standard MAYO verify");
        assert!(verify(set, &dealer.public_key, b"tampered", &sig).is_err());

        let mut bad_sig = sig.clone();
        bad_sig[0] ^= 0x01;
        assert!(verify(set, &dealer.public_key, msg, &bad_sig).is_err());
    }

    #[test]
    fn threshold_mayo_2_2_of_3() {
        roundtrip_threshold(ParamSet::Mayo2, 2, 3, &[0, 2]);
    }

    #[test]
    fn threshold_mayo_1_3_of_5_non_prefix() {
        roundtrip_threshold(ParamSet::Mayo1, 3, 5, &[0, 2, 4]);
    }

    #[test]
    fn threshold_mayo_3_2_of_3() {
        roundtrip_threshold(ParamSet::Mayo3, 2, 3, &[1, 2]);
    }

    #[test]
    fn threshold_mayo_5_2_of_3() {
        roundtrip_threshold(ParamSet::Mayo5, 2, 3, &[0, 1]);
    }

    #[test]
    fn rejects_invalid_config_and_below_threshold() {
        assert!(matches!(
            dealer_keygen(ParamSet::Mayo2, 0, 3),
            Err(Error::InvalidConfig(_))
        ));
        assert!(matches!(
            dealer_keygen(ParamSet::Mayo2, 4, 3),
            Err(Error::InvalidConfig(_))
        ));
        assert!(matches!(
            dealer_keygen(ParamSet::Mayo2, 2, 16),
            Err(Error::InvalidConfig(_))
        ));

        let dealer = dealer_keygen(ParamSet::Mayo2, 3, 5).expect("keygen");
        let mut queues = preprocess_presignatures(&dealer.preprocessing_context, 1).expect("prep");
        let two_keys = vec![&dealer.shares[0], &dealer.shares[1]];
        let two_queues = vec![
            std::mem::take(&mut queues[0]),
            std::mem::take(&mut queues[1]),
        ];
        assert!(matches!(
            threshold_sign(&two_keys, two_queues, b"m"),
            Err(Error::BelowThreshold { have: 2, need: 3 })
        ));
    }
}
