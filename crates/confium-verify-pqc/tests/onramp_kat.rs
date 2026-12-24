//! Known-answer tests for the NIST on-ramp Round 3 verify-only
//! surface, driven by the official submission KAT vectors.
//!
//! Each `tests/vectors/*.rsp` file carries the first KATs of the
//! upstream submission package's `PQCsignKAT_*` file for its scheme
//! and parameter set, in the standard NIST `.rsp` format (`seed`,
//! `mlen`, `msg`, `pk`, `sk`, `smlen`, `sm`). The KAT RNG seed and
//! secret keys are parsed but unused: this surface is verify-only.
//!
//! Wire-order note: SQIsign and MAYO `sm` values are
//! `signature || message` (the reference `crypto_sign` combined
//! format), while FAEST and SDitH `sm` values are `message || signature`
//! (the submission's KAT convention). Both are asserted against the `msg`
//! field before verification.
//!
//! These tests drive the vendored reference C / `faest` backends and
//! only run under `--features onramp` (the -sys crates live outside
//! the workspace; their C is not MSVC-clean).
#![cfg(feature = "onramp")]

use std::fs;
use std::path::Path;

/// How the KAT `sm` byte string lays out signature and message.
#[derive(Clone, Copy)]
enum SmLayout {
    /// `sm = signature || message` (SQIsign, MAYO reference `crypto_sign`).
    SignatureFirst,
    /// `sm = message || signature` (FAEST submission KAT).
    MessageFirst,
}

struct Kat {
    mlen: usize,
    msg: Vec<u8>,
    pk: Vec<u8>,
    sm: Vec<u8>,
}

fn parse_hex(value: &str) -> Vec<u8> {
    hex::decode(value.trim()).expect("valid hex KAT value")
}

fn read_kats(file: &str) -> Vec<Kat> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors")
        .join(file);
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));

    let mut kats = Vec::new();
    let mut kat = Kat {
        mlen: 0,
        msg: Vec::new(),
        pk: Vec::new(),
        sm: Vec::new(),
    };
    for line in text.lines() {
        let Some((kind, value)) = line.split_once(" = ") else {
            continue;
        };
        match kind {
            "count" | "seed" | "sk" => {}
            "mlen" => kat.mlen = value.trim().parse().expect("mlen"),
            "msg" => {
                kat.msg = parse_hex(value);
                assert_eq!(kat.msg.len(), kat.mlen, "msg length matches mlen");
            }
            "pk" => kat.pk = parse_hex(value),
            "smlen" => {}
            "sm" => {
                kat.sm = parse_hex(value);
                kats.push(std::mem::replace(
                    &mut kat,
                    Kat {
                        mlen: 0,
                        msg: Vec::new(),
                        pk: Vec::new(),
                        sm: Vec::new(),
                    },
                ));
            }
            other => panic!("unexpected KAT field {other:?} in {file}"),
        }
    }
    assert!(!kats.is_empty(), "{file} yielded no KATs");
    kats
}

/// Splits the KAT combined signature and checks the layout against the
/// independent `msg` field.
fn split_sm(kat: &Kat, layout: SmLayout) -> (Vec<u8>, Vec<u8>) {
    assert!(kat.sm.len() > kat.msg.len(), "sm carries sig and msg");
    match layout {
        SmLayout::SignatureFirst => {
            let sig_len = kat.sm.len() - kat.msg.len();
            assert_eq!(&kat.sm[sig_len..], &kat.msg, "sm tail is the message");
            (kat.sm[..sig_len].to_vec(), kat.msg.clone())
        }
        SmLayout::MessageFirst => {
            assert_eq!(&kat.sm[..kat.msg.len()], &kat.msg, "sm head is the message");
            (kat.pk.clone(), kat.sm[kat.msg.len()..].to_vec())
        }
    }
}

fn all_kats(file: &str, layout: SmLayout) -> Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    read_kats(file)
        .into_iter()
        .map(|kat| {
            let (pk, msg, sig) = match layout {
                SmLayout::SignatureFirst => {
                    let (sig, msg) = split_sm(&kat, layout);
                    (kat.pk, msg, sig)
                }
                SmLayout::MessageFirst => {
                    let (pk, sig) = split_sm(&kat, layout);
                    (pk, kat.msg.clone(), sig)
                }
            };
            (pk, msg, sig)
        })
        .collect()
}

fn expect_verified(algorithm: &str, pk: &[u8], msg: &[u8], sig: &[u8]) {
    assert!(
        confium_verify_pqc::verify_nist_round3(algorithm, pk, msg, sig),
        "{algorithm}: KAT signature must verify"
    );
}

fn expect_rejected(algorithm: &str, pk: &[u8], msg: &[u8], sig: &[u8]) {
    assert!(
        !confium_verify_pqc::verify_nist_round3(algorithm, pk, msg, sig),
        "{algorithm}: tampered signature must be rejected"
    );
}

/// Flips the last byte of the signature to defeat the KAT.
fn tamper(sig: &mut [u8]) {
    let last = sig.len() - 1;
    sig[last] ^= 0x01;
}

macro_rules! kat_matrix {
    ($test_name:ident, [$($algorithm:literal => $file:literal, $layout:expr);+ $(;)?]) => {
        #[test]
        fn $test_name() {
            $(
                for (mut pk, mut msg, mut sig) in all_kats($file, $layout) {
                    expect_verified($algorithm, &pk, &msg, &sig);

                    tamper(&mut sig);
                    expect_rejected($algorithm, &pk, &msg, &sig);

                    tamper(&mut sig); // restore the KAT bytes
                    tamper(&mut msg);
                    expect_rejected($algorithm, &pk, &msg, &sig);

                    tamper(&mut msg); // restore
                    tamper(&mut pk);
                    expect_rejected($algorithm, &pk, &msg, &sig);

                    // Truncation must not verify either.
                    sig.pop();
                    expect_rejected($algorithm, &pk, &msg, &sig);
                }
            )+
        }
    };
}

kat_matrix!(sqisign_kats, [
    "SQIsign_p324_3" => "sqisign_p324_3.rsp", SmLayout::SignatureFirst;
    "SQIsign_p500_27" => "sqisign_p500_27.rsp", SmLayout::SignatureFirst;
    "SQIsign_p664_17" => "sqisign_p664_17.rsp", SmLayout::SignatureFirst;
]);

kat_matrix!(mayo_kats, [
    "MAYO-1" => "mayo_1.rsp", SmLayout::SignatureFirst;
    "MAYO-2" => "mayo_2.rsp", SmLayout::SignatureFirst;
    "MAYO-3" => "mayo_3.rsp", SmLayout::SignatureFirst;
    "MAYO-5" => "mayo_5.rsp", SmLayout::SignatureFirst;
]);

kat_matrix!(sdith_kats, [
    "SDiTH-CAT1-SHORT" => "sdith_cat1_short.rsp", SmLayout::MessageFirst;
    "SDiTH-CAT1-SHORT-CIPHERPOW" => "sdith_cat1_short_cipherpow.rsp", SmLayout::MessageFirst;
    "SDiTH-CAT1-FAST" => "sdith_cat1_fast.rsp", SmLayout::MessageFirst;
    "SDiTH-CAT1-FAST-CIPHERPOW" => "sdith_cat1_fast_cipherpow.rsp", SmLayout::MessageFirst;
    "SDiTH-CAT3-SHORT" => "sdith_cat3_short.rsp", SmLayout::MessageFirst;
    "SDiTH-CAT3-SHORT-CIPHERPOW" => "sdith_cat3_short_cipherpow.rsp", SmLayout::MessageFirst;
    "SDiTH-CAT3-FAST" => "sdith_cat3_fast.rsp", SmLayout::MessageFirst;
    "SDiTH-CAT3-FAST-CIPHERPOW" => "sdith_cat3_fast_cipherpow.rsp", SmLayout::MessageFirst;
    "SDiTH-CAT5-SHORT" => "sdith_cat5_short.rsp", SmLayout::MessageFirst;
    "SDiTH-CAT5-SHORT-CIPHERPOW" => "sdith_cat5_short_cipherpow.rsp", SmLayout::MessageFirst;
    "SDiTH-CAT5-FAST" => "sdith_cat5_fast.rsp", SmLayout::MessageFirst;
    "SDiTH-CAT5-FAST-CIPHERPOW" => "sdith_cat5_fast_cipherpow.rsp", SmLayout::MessageFirst;
]);

kat_matrix!(faest_kats, [
    "FAEST-128s" => "faest_128s.rsp", SmLayout::MessageFirst;
    "FAEST-128f" => "faest_128f.rsp", SmLayout::MessageFirst;
    "FAEST-192s" => "faest_192s.rsp", SmLayout::MessageFirst;
    "FAEST-192f" => "faest_192f.rsp", SmLayout::MessageFirst;
    "FAEST-256s" => "faest_256s.rsp", SmLayout::MessageFirst;
    "FAEST-256f" => "faest_256f.rsp", SmLayout::MessageFirst;
    "FAEST-EM-128s" => "faest_em_128s.rsp", SmLayout::MessageFirst;
    "FAEST-EM-128f" => "faest_em_128f.rsp", SmLayout::MessageFirst;
    "FAEST-EM-192s" => "faest_em_192s.rsp", SmLayout::MessageFirst;
    "FAEST-EM-192f" => "faest_em_192f.rsp", SmLayout::MessageFirst;
    "FAEST-EM-256s" => "faest_em_256s.rsp", SmLayout::MessageFirst;
    "FAEST-EM-256f" => "faest_em_256f.rsp", SmLayout::MessageFirst;
]);

#[test]
fn unknown_algorithms_are_rejected() {
    let pk = [0u8; 8];
    assert!(
        !confium_verify_pqc::verify_nist_round3("ML-DSA-87", &pk, &pk, &pk),
        "non-on-ramp schemes are not this crate's business"
    );
    assert!(
        !confium_verify_pqc::verify_nist_round3("", &pk, &pk, &pk),
        "empty identifier must be rejected"
    );
    assert!(
        !confium_verify_pqc::verify_nist_round3("FAEST-999s", &pk, &pk, &pk),
        "unknown FAEST set must be rejected"
    );
}

#[test]
fn typed_length_mismatch_errors() {
    use confium_verify_pqc::{Error, mayo, sdith, sqisign};

    let pk = vec![0u8; 10];
    let msg = b"length check";
    let sig = vec![0u8; 10];

    for algorithm in sqisign::ALGORITHMS {
        match sqisign::verify(algorithm, &pk, msg, &sig) {
            Err(Error::LengthMismatch { algorithm: got, .. }) => {
                assert_eq!(got, *algorithm);
            }
            other => panic!("{algorithm}: expected LengthMismatch, got {other:?}"),
        }
    }
    for algorithm in mayo::ALGORITHMS {
        match mayo::verify(algorithm, &pk, msg, &sig) {
            Err(Error::LengthMismatch { algorithm: got, .. }) => {
                assert_eq!(got, *algorithm);
            }
            other => panic!("{algorithm}: expected LengthMismatch, got {other:?}"),
        }
    }
    for algorithm in sdith::ALGORITHMS {
        match sdith::verify(algorithm, &pk, msg, &sig) {
            Err(Error::LengthMismatch { algorithm: got, .. }) => {
                assert_eq!(got, *algorithm);
            }
            other => panic!("{algorithm}: expected LengthMismatch, got {other:?}"),
        }
    }
}

#[test]
fn supported_algorithms_is_complete() {
    use confium_verify_pqc::{
        faest, hawk, mayo, mqom, qruov, sdith, snova, sqisign, supported_algorithms, uov,
    };

    let algorithms = supported_algorithms();
    let mqom_algorithms = mqom::algorithms();
    let qruov_algorithms = qruov::algorithms();
    let uov_algorithms = uov::algorithms();
    for expected in sqisign::ALGORITHMS
        .iter()
        .chain(mayo::ALGORITHMS)
        .chain(sdith::ALGORITHMS)
        .chain(faest::ALGORITHMS)
        .chain(hawk::ALGORITHMS)
        .chain(mqom_algorithms.iter())
        .chain(qruov_algorithms.iter())
        .chain(snova::ALGORITHMS.iter())
        .chain(uov_algorithms.iter())
    {
        assert!(
            algorithms.contains(expected),
            "{expected} missing from supported_algorithms()"
        );
    }
    // 3 SQIsign + 4 MAYO + 12 SDitH + 12 FAEST + 1 HAWK + 18 MQOM
    // + 30 QR-UOV + 18 SNOVA + 4 UOV.
    assert_eq!(algorithms.len(), 102);
}
