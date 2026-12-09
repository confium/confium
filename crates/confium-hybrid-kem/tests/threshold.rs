//! Threshold tests per instance:
//!
//! - threshold key generation reproduces the single-holder
//!   encapsulation key byte for byte;
//! - threshold encapsulation (the T-of-N ECDH demonstration) matches
//!   the single-holder `encapsulate_derand` output for the same
//!   randomness;
//! - threshold decapsulation is byte-equal to single-holder
//!   decapsulation for 2-of-3 (all subsets) and 3-of-5 non-prefix
//!   subsets;
//! - a tampered PQ ciphertext implicitly rejects **identically** on
//!   both paths (the pseudorandom secrets are byte-equal);
//! - a tampered traditional element behaves identically on both paths;
//! - a wrong seed decapsulates to a different secret;
//! - share-count and foreign-blob mismatches are typed errors.

/// Draft-vector-style fixed randomness (`0x64`-repeated, like the
/// draft vectors; any bytes are valid `EncapsDerand` input).
fn randomness_for(nrandom: usize) -> Vec<u8> {
    vec![0x64; nrandom]
}

macro_rules! threshold_suite {
    ($mod_name:ident, $inst:ident) => {
        mod $mod_name {
            use super::randomness_for;
            use confium_hybrid_kem::$inst as inst;

            /// The seed every ceremony in this suite derives from.
            fn seed() -> [u8; 32] {
                [0x11u8; 32]
            }

            /// 2-of-3 threshold keygen equals the single-holder ek;
            /// threshold encapsulation equals the single-holder output
            /// for the same randomness.
            #[test]
            fn keygen_and_encapsulation_match_the_single_holder() {
                let (_, ek) = inst::derive_key_pair(&seed()).expect("single keygen");
                let dealt =
                    inst::threshold_derive_key_pair(&seed(), 2, 3).expect("threshold keygen");
                assert_eq!(dealt.encapsulation_key, ek);
                assert_eq!(dealt.ecdh_shares.len(), 3);
                assert_eq!(dealt.ml_kem_shares.len(), 3);

                let randomness = randomness_for(inst::NRANDOM_SIZE);
                let (single_ss, single_ct) =
                    inst::encapsulate_derand(&ek, &randomness).expect("single encaps");
                let threshold = inst::threshold_encapsulate_derand(&ek, &randomness, 2, 3)
                    .expect("threshold encaps");
                assert_eq!(
                    threshold.shared_secret, single_ss,
                    "encapsulation secrets match"
                );
                assert_eq!(threshold.ciphertext, single_ct, "ciphertexts match");
                assert_eq!(threshold.ecdh_shares.len(), 3);
            }

            /// 2-of-3 with every subset and 3-of-5 with non-prefix
            /// subsets: threshold decapsulation is byte-equal to the
            /// single-holder decapsulation.
            #[test]
            fn threshold_decapsulation_matches_the_single_holder() {
                let (_, ek) = inst::derive_key_pair(&seed()).expect("single keygen");
                let randomness = randomness_for(inst::NRANDOM_SIZE);
                let (ss, ct) = inst::encapsulate_derand(&ek, &randomness).expect("encaps");

                let dealt = inst::threshold_derive_key_pair(&seed(), 2, 3).expect("2-of-3 deal");
                for subset in [[0usize, 1], [1, 2], [0, 2]] {
                    let ecdh: Vec<Vec<u8>> = subset
                        .iter()
                        .map(|&i| dealt.ecdh_shares[i].clone())
                        .collect();
                    let mlkem: Vec<Vec<u8>> = subset
                        .iter()
                        .map(|&i| dealt.ml_kem_shares[i].clone())
                        .collect();
                    let recovered =
                        inst::threshold_decapsulate(&ecdh, &mlkem, 2, &ct).expect("2-of-3 decap");
                    assert_eq!(recovered, ss, "2-of-3 subset {subset:?}");
                }

                let dealt5 = inst::threshold_derive_key_pair(&seed(), 3, 5).expect("3-of-5 deal");
                for subset in [[1usize, 2, 4], [0, 3, 4], [0, 2, 3]] {
                    let ecdh: Vec<Vec<u8>> = subset
                        .iter()
                        .map(|&i| dealt5.ecdh_shares[i].clone())
                        .collect();
                    let mlkem: Vec<Vec<u8>> = subset
                        .iter()
                        .map(|&i| dealt5.ml_kem_shares[i].clone())
                        .collect();
                    let recovered =
                        inst::threshold_decapsulate(&ecdh, &mlkem, 3, &ct).expect("3-of-5 decap");
                    assert_eq!(recovered, ss, "3-of-5 subset {subset:?}");
                }
            }

            /// A tampered PQ ciphertext implicitly rejects identically
            /// on the single-holder and threshold paths: both derive
            /// the same pseudorandom secret, distinct from the true one.
            #[test]
            fn tampered_pq_ciphertext_rejects_identically_on_both_paths() {
                let (dk, ek) = inst::derive_key_pair(&seed()).expect("single keygen");
                let randomness = randomness_for(inst::NRANDOM_SIZE);
                let (ss, mut ct) = inst::encapsulate_derand(&ek, &randomness).expect("encaps");
                ct[7] ^= 0x20; // corrupt the PQ component only

                let single = inst::decapsulate(&dk, &ct).expect("implicit rejection (single)");
                assert_ne!(single, ss);

                let dealt = inst::threshold_derive_key_pair(&seed(), 2, 3).expect("deal");
                let ecdh: Vec<Vec<u8>> = dealt.ecdh_shares[..2].to_vec();
                let mlkem: Vec<Vec<u8>> = dealt.ml_kem_shares[..2].to_vec();
                let threshold = inst::threshold_decapsulate(&ecdh, &mlkem, 2, &ct)
                    .expect("implicit rejection (threshold)");
                assert_eq!(threshold, single, "both paths reject identically");
                assert_ne!(threshold, ss);
            }

            /// A tampered traditional element behaves identically on
            /// both paths: on Curve25519 both derive the same (wrong)
            /// secret; on the P-curves both explicitly reject the
            /// invalid element.
            #[test]
            fn tampered_traditional_element_agrees_on_both_paths() {
                let (dk, ek) = inst::derive_key_pair(&seed()).expect("single keygen");
                let randomness = randomness_for(inst::NRANDOM_SIZE);
                let (ss, mut ct) = inst::encapsulate_derand(&ek, &randomness).expect("encaps");
                // Corrupt the final byte of the traditional component.
                let last = ct.len() - 1;
                ct[last] ^= 0x01;

                let dealt = inst::threshold_derive_key_pair(&seed(), 2, 3).expect("deal");
                let ecdh: Vec<Vec<u8>> = dealt.ecdh_shares[..2].to_vec();
                let mlkem: Vec<Vec<u8>> = dealt.ml_kem_shares[..2].to_vec();

                let single = inst::decapsulate(&dk, &ct);
                let threshold = inst::threshold_decapsulate(&ecdh, &mlkem, 2, &ct);
                match (single, threshold) {
                    (Ok(a), Ok(b)) => {
                        assert_eq!(a, b, "both paths agree on the corrupted element");
                        assert_ne!(a, ss);
                    }
                    // P-curve path: both paths explicitly reject the
                    // invalid element (the error flavors may differ
                    // between the one-shot driver and the framework
                    // session envelope; the rejection itself agrees).
                    (Err(_), Err(_)) => {}
                    (other1, other2) => panic!("paths disagree: {other1:?} vs {other2:?}"),
                }
            }

            /// A wrong seed decapsulates to a different secret.
            #[test]
            fn wrong_seed_yields_a_different_secret() {
                let (_, ek) = inst::derive_key_pair(&seed()).expect("keygen");
                let randomness = randomness_for(inst::NRANDOM_SIZE);
                let (ss, ct) = inst::encapsulate_derand(&ek, &randomness).expect("encaps");
                let wrong = inst::decapsulate(&[0x22u8; 32], &ct).expect("decaps");
                assert_ne!(wrong, ss);
            }

            /// Below-threshold ceremonies are typed errors, and share
            /// blobs from the wrong slot (foreign format) are rejected
            /// by the component parser.
            #[test]
            fn share_mismatches_are_typed_errors() {
                let (_, ek) = inst::derive_key_pair(&seed()).expect("keygen");
                let randomness = randomness_for(inst::NRANDOM_SIZE);
                let (_, ct) = inst::encapsulate_derand(&ek, &randomness).expect("encaps");
                let dealt = inst::threshold_derive_key_pair(&seed(), 2, 3).expect("deal");

                let err = inst::threshold_decapsulate(
                    &dealt.ecdh_shares[..1],
                    &dealt.ml_kem_shares[..1],
                    2,
                    &ct,
                )
                .expect_err("below threshold");
                assert_eq!(
                    err.code(),
                    confium_hybrid_kem::HYBRID_KEM_ERROR_BASE | 0x09,
                    "share-count mismatch sub-code"
                );

                // ML-KEM share blobs in the ECDH slot fail the ECDH
                // share parser (a wrapped component error).
                let err = inst::threshold_decapsulate(
                    &dealt.ml_kem_shares[..2],
                    &dealt.ml_kem_shares[..2],
                    2,
                    &ct,
                )
                .expect_err("foreign share format");
                let code = err.code() & !confium_hybrid_kem::HYBRID_KEM_ERROR_BASE;
                assert!(
                    code == 0x0B || code == 0x0C,
                    "foreign shares must surface as component errors, got {err:?}"
                );
            }
        }
    };
}

#[cfg(feature = "x25519")]
threshold_suite!(mlkem768_x25519, MlKem768X25519);

#[cfg(feature = "p256")]
threshold_suite!(mlkem768_p256, MlKem768P256);

#[cfg(feature = "p384")]
threshold_suite!(mlkem1024_p384, MlKem1024P384);

/// A share blob dealt for a different curve is a typed
/// `ShareComponentMismatch` (both curves must be enabled).
#[cfg(all(feature = "x25519", feature = "p256"))]
#[test]
fn foreign_curve_shares_are_component_mismatches() {
    use confium_hybrid_kem::{Error, MlKem768P256, MlKem768X25519};

    let (_, ek) = MlKem768X25519::derive_key_pair(&[0x11u8; 32]).expect("keygen");
    let randomness = randomness_for(MlKem768X25519::NRANDOM_SIZE);
    let (_, ct) = MlKem768X25519::encapsulate_derand(&ek, &randomness).expect("encaps");

    // Deal a P-256 ECDH component and feed it to the X25519 instance.
    let dealt_p256 = MlKem768P256::threshold_derive_key_pair(&[0x11u8; 32], 2, 3).expect("deal");
    let dealt_x25519 =
        MlKem768X25519::threshold_derive_key_pair(&[0x11u8; 32], 2, 3).expect("deal");
    let err = MlKem768X25519::threshold_decapsulate(
        &dealt_p256.ecdh_shares[..2],
        &dealt_x25519.ml_kem_shares[..2],
        2,
        &ct,
    )
    .expect_err("P-256 shares into the X25519 instance");
    assert!(matches!(err, Error::ShareComponentMismatch));
    assert_eq!(err.code(), confium_hybrid_kem::HYBRID_KEM_ERROR_BASE | 0x0A,);
}

/// P-521 has no threshold support yet: every threshold entry point
/// returns the typed `ThresholdUnsupportedGroup` error while the
/// single-holder path works.
#[cfg(feature = "p521")]
mod mlkem1024_p521 {
    use super::randomness_for;
    use confium_hybrid_kem::{Error, MlKem1024P521 as inst};

    #[test]
    fn threshold_is_explicitly_unsupported() {
        let (_, ek) = inst::derive_key_pair(&[0x11u8; 32]).expect("single keygen");
        let err = inst::threshold_derive_key_pair(&[0x11u8; 32], 2, 3)
            .expect_err("P-521 has no threshold support");
        assert!(matches!(err, Error::ThresholdUnsupportedGroup));
        let err = inst::threshold_encapsulate(&ek, 2, 3).expect_err("P-521 has no threshold");
        assert!(matches!(err, Error::ThresholdUnsupportedGroup));
        let err = inst::threshold_decapsulate(&[Vec::new()], &[Vec::new()], 1, &ek)
            .expect_err("P-521 has no threshold");
        assert!(matches!(err, Error::ThresholdUnsupportedGroup));
    }

    #[test]
    fn single_holder_round_trip_still_works() {
        let (dk, ek) = inst::derive_key_pair(&[0x11u8; 32]).expect("keygen");
        let randomness = randomness_for(inst::NRANDOM_SIZE);
        let (ss, ct) = inst::encapsulate_derand(&ek, &randomness).expect("encaps");
        let back = inst::decapsulate(&dk, &ct).expect("decaps");
        assert_eq!(back, ss);
    }
}
